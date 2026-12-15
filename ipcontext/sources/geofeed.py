"""Geofeeds: the file format (RFC 8805) and how to find and use the files (RFC 9632).

:func:`parse` reads one feed, :func:`references` finds the feed URLs in a registry's bulk dump of
``inetnum``/``inet6num`` objects, and :func:`collect` puts the two together. Nothing here does
I/O: the dump arrives as lines and the feeds through a ``fetch`` callable.

The dump and the feeds are untrusted input.

Not implemented:

* RPKI authentication of feeds (RFC 9632 section 5). Signature comments are ignored, so every feed
  is treated as unsigned, and the "signed is preferred" rule of section 3 never applies.
* HTTP matters, which belong to ``fetch``: how often to refetch (RFC 9632 section 6, RFC 8805
  section 3.4), and checking redirects and the addresses a DNS name resolves to. Only the URL text
  is checked here.
* The list of assigned ISO 3166 codes: country and region are checked for shape only.
* Ignoring ``country:``, ``geoloc:`` and other hints for a range that has a geofeed (RFC 9632
  section 4). That is for whoever combines the datasets.
"""

from __future__ import annotations

import csv
import logging
import re
from bisect import bisect_left
from collections.abc import Callable, Iterable, Iterator
from ipaddress import (
    IPv4Address,
    IPv4Network,
    IPv6Address,
    IPv6Network,
    ip_address,
    ip_network,
    summarize_address_range,
)
from itertools import islice
from urllib.parse import urlsplit

from bgpspy.irr.parser import parse_lenient

from ipcontext.records import Network, Record

__all__ = ["MAX_ENTRIES", "MAX_FEED_BYTES", "collect", "parse", "references"]

MAX_ENTRIES = 100_000
"""Entries taken from one feed by :func:`collect`."""
MAX_FEED_BYTES = 16 * 1024 * 1024
"""A larger feed is not read by :func:`collect`."""

_MAX_LINE = 1024
_MAX_OBJECT_LINES = 10_000
_ALPHA2 = re.compile(r"[A-Za-z]{2}")
_REGION = re.compile(r"[A-Za-z]{2}-[A-Za-z0-9]{1,3}")
_NUMERIC_LABEL = re.compile(r"[0-9]+|0[xX][0-9A-Fa-f]*")

_log = logging.getLogger(__name__)


def _prefix(text: str) -> Network | None:
    """A single address or a CIDR prefix without host bits (RFC 8805 section 2.1.1.1)."""
    _, slash, length = text.partition("/")
    if "%" in text or (slash and not (length.isascii() and length.isdigit())):
        return None
    try:
        return ip_network(text)
    except ValueError:
        return None


def _entry(line: str) -> Record | None:
    """One line without its comment, or None when it has to be discarded."""
    try:
        fields = next(csv.reader([line], strict=True))
    except (csv.Error, StopIteration):
        return None
    # Fields after the city are the deprecated postal code and unknown extensions.
    prefix, country, region, city = ([field.strip() for field in fields] + [""] * 3)[:4]
    network = _prefix(prefix)
    if (
        network is None
        or (country and not _ALPHA2.fullmatch(country))
        or (region and not _REGION.fullmatch(region))
        or "," in city
        or (city and not city.isprintable())
    ):
        return None
    country = country.upper()
    data = {
        # "ZZ" has been used to say "no location" (RFC 8805 section 2.1.2).
        "country": None if country in ("", "ZZ") else country,
        "region": region.upper() or None,
        "city": city or None,
    }
    return network, data


def parse(lines: Iterable[str], *, within: Network | None = None) -> Iterator[Record]:
    """The entries of one feed (RFC 8805 section 2.1), only those inside ``within`` if given.

    An entry with every location field empty is kept: it says the prefix has no location, which
    overrides a broader entry. Of repeated prefixes the first is kept and the rest are logged.
    """
    seen: set[Network] = set()
    for number, raw in enumerate(lines, start=1):
        text = raw.removeprefix("﻿") if number == 1 else raw
        text = text.partition("#")[0].strip()
        if not text:
            continue
        entry = _entry(text) if len(text) <= _MAX_LINE else None
        if entry is None:
            _log.debug("geofeed line %d discarded: %r", number, text[:80])
            continue
        network = entry[0]
        if network in seen:
            _log.debug("geofeed line %d repeats %s", number, network)
            continue
        seen.add(network)
        if within is None or _inside(network, within):
            yield entry


def _inside(network: Network, outer: Network) -> bool:
    return (
        network.version == outer.version
        and network.prefixlen >= outer.prefixlen
        and network.supernet(new_prefix=outer.prefixlen) == outer
    )


def _blocks(lines: Iterable[str]) -> Iterator[str]:
    """The text of each object that mentions a geofeed, so a dump is never held whole."""
    block: list[str] = []
    size = 0
    wanted = False
    for raw in lines:
        line = raw.rstrip("\r\n")
        if line.strip(" \t"):
            size += 1
            if size <= _MAX_OBJECT_LINES:
                block.append(line)
                wanted = wanted or "geofeed" in line.lower()
            continue
        if wanted and size <= _MAX_OBJECT_LINES:
            yield "\n".join(block)
        block, size, wanted = [], 0, False
    if wanted and size <= _MAX_OBJECT_LINES:
        yield "\n".join(block)


def _ranges(value: str) -> list[Network]:
    """The prefixes of an ``inetnum``/``inet6num`` value: ``first - last`` or a prefix."""
    first, dash, last = value.partition("-")
    if not dash:
        network = _prefix(value.strip())
        return [] if network is None else [network]
    try:
        start, end = ip_address(first.strip()), ip_address(last.strip())
        if isinstance(start, IPv4Address) and isinstance(end, IPv4Address):
            return list(summarize_address_range(start, end))
        if isinstance(start, IPv6Address) and isinstance(end, IPv6Address):
            return list(summarize_address_range(start, end))
    except ValueError:
        pass
    return []


def references(lines: Iterable[str]) -> Iterator[tuple[Network, str]]:
    """The geofeed URL of each ``inetnum``/``inet6num`` object that has one (RFC 9632 section 3).

    A ``geofeed:`` attribute is used in preference to ``remarks: Geofeed <url>``. A range that is
    not one prefix yields each of its prefixes. Of objects with the same range the one with the
    latest ``last-modified:`` is used, so nothing is yielded until the whole dump has been read.
    URLs are yielded as written; :func:`collect` decides which to fetch.
    """
    found: dict[Network, tuple[str, str]] = {}
    for block in _blocks(lines):
        # The RPSL parser takes ASCII only, and dumps carry other bytes in names and descriptions.
        objects, _ = parse_lenient(block.encode("ascii", "replace").decode("ascii"), "dump")
        for obj in objects:
            if obj.cls not in ("inetnum", "inet6num"):
                continue
            values = obj.get("geofeed")[:1]
            if not values:
                # The token "Geofeed " is case sensitive.
                values = [
                    r.removeprefix("Geofeed ")
                    for r in obj.get("remarks")
                    if r.startswith("Geofeed ")
                ][:1]
            words = values[0].split() if values else []
            if len(words) != 1 or "://" not in words[0]:
                continue
            modified = next(iter(obj.get("last-modified")), "")
            for network in _ranges(obj.attributes[0].value):
                if network not in found or modified > found[network][0]:
                    found[network] = (modified, words[0])
    for network, (_, url) in found.items():
        yield network, url


def fetchable(url: str) -> bool:
    """An HTTPS URL whose host is not visibly this machine or a private network."""
    if not (url.isascii() and url.isprintable()) or " " in url or "\\" in url:
        return False
    try:
        parts = urlsplit(url)
        host = (parts.hostname or "").rstrip(".")
        _ = parts.port  # raises on a port that is not a number in range
    except ValueError:
        return False
    if parts.scheme != "https" or not host or "@" in parts.netloc or "%" in parts.netloc:
        return False
    if host == "localhost" or host.endswith(".localhost"):
        return False
    try:
        address = ip_address(host)
    except ValueError:
        # Resolvers also read 127.1, 2130706433 and 0x7f.0.0.1 as addresses.
        return not _NUMERIC_LABEL.fullmatch(host.rpartition(".")[2])
    if isinstance(address, IPv6Address) and address.ipv4_mapped is not None:
        address = address.ipv4_mapped
    return address.is_global and not address.is_multicast


class _Referenced:
    """The ranges that have a geofeed reference, each with its URL."""

    def __init__(self, references: Iterable[tuple[Network, str]]) -> None:
        self.urls: dict[Network, str] = {}
        for network, url in references:
            self.urls.setdefault(network, url)
        self._starts: dict[int, list[tuple[int, int]]] = {4: [], 6: []}
        for network in self.urls:
            self._starts[network.version].append((int(network.network_address), network.prefixlen))
        for starts in self._starts.values():
            starts.sort()
        self._lengths = {
            version: sorted({plen for _, plen in starts}, reverse=True)
            for version, starts in self._starts.items()
        }

    def owner(self, network: Network) -> str | None:
        """The URL of the most specific referenced range that holds all of ``network``."""
        for plen in self._lengths[network.version]:
            if plen <= network.prefixlen:
                url = self.urls.get(network.supernet(new_prefix=plen))
                if url is not None:
                    return url
        return None

    def remainder(self, network: Network) -> Iterator[Network]:
        """``network`` without the more specific referenced ranges inside it."""
        starts = self._starts[network.version]
        first, last = int(network.network_address), int(network.broadcast_address)
        free = first
        index = bisect_left(starts, (first, network.prefixlen + 1))
        while index < len(starts) and starts[index][0] <= last:
            start, plen = starts[index]
            index += 1
            end = start + (1 << (network.max_prefixlen - plen)) - 1
            if end < free:  # nested inside a range already cut out
                continue
            if start > free:
                yield from _span(network.version, free, start - 1)
            free = end + 1
        if free == first:
            yield network
        elif free <= last:
            yield from _span(network.version, free, last)


def _span(version: int, first: int, last: int) -> Iterator[IPv4Network] | Iterator[IPv6Network]:
    if version == 4:
        return summarize_address_range(IPv4Address(first), IPv4Address(last))
    return summarize_address_range(IPv6Address(first), IPv6Address(last))


def _lines(url: str, body: bytes) -> list[str]:
    try:
        return body.decode("utf-8").splitlines()
    except UnicodeDecodeError:
        _log.debug("geofeed %s is not UTF-8", url)
        return []


def collect(
    references: Iterable[tuple[Network, str]],
    fetch: Callable[[str], bytes | None],
    *,
    max_entries: int = MAX_ENTRIES,
) -> Iterator[Record]:
    """The location records of every referenced feed, ready for the ``geofeed`` dataset.

    Each URL is fetched at most once; ``fetch`` returns None for a feed it could not get. Only the
    entries inside the referencing range are used (RFC 9632 section 6), and only where that range
    is the most specific one with a reference (section 4): a broader entry is cut around more
    specific ranges, even when their feed cannot be had. A URL that is not fetched still counts as
    a reference for that purpose.
    """
    referenced = _Referenced(references)
    for url in dict.fromkeys(referenced.urls.values()):
        if not fetchable(url):
            _log.debug("geofeed URL not fetched: %r", url[:200])
            continue
        body = fetch(url)
        if body is None:
            continue
        if len(body) > MAX_FEED_BYTES:
            _log.debug("geofeed %s is larger than %d bytes", url, MAX_FEED_BYTES)
            continue
        entries = list(islice(parse(_lines(url, body)), max_entries + 1))
        if len(entries) > max_entries:
            _log.debug("geofeed %s cut at %d entries", url, max_entries)
            del entries[max_entries:]
        # Most specific first, so that of two equal pieces the longer entry's data is kept.
        entries.sort(key=lambda entry: entry[0].prefixlen, reverse=True)
        seen: set[Network] = set()
        for network, data in entries:
            if referenced.owner(network) != url:
                continue
            for piece in referenced.remainder(network):
                if piece not in seen:
                    seen.add(piece)
                    yield piece, data
