"""Optional lookups that ask the network about one address: reverse DNS, RDAP and DNS blocklists.

Each needs a sibling project, imported on first use. All send the address to third parties (DNS
servers, a registry, a blocklist's operator), which the rest of ipcontext does not. What comes back
is untrusted text.
"""

from __future__ import annotations

import importlib
import re
from collections.abc import Callable, Iterable, Sequence
from dataclasses import asdict, dataclass
from ipaddress import IPv4Address, IPv4Network, IPv6Address, ip_address
from pathlib import Path
from typing import Any

DEFAULT_TIMEOUT = 10.0
MAX_ZONES = 8
"""Blocklists asked in one call: each is a third party that sees the address."""
_A, _PTR = 1, 12
_NOERROR, _NXDOMAIN = 0, 3


class LiveError(RuntimeError):
    """The lookup could not be made or was not answered."""


def _sibling(module: str, project: str) -> Any:
    try:
        return importlib.import_module(module)
    except ImportError as exc:
        raise LiveError(
            f"this lookup needs the sibling project {project!r}: pip install -e <path to {project}>"
        ) from exc


def _clean(value: object) -> str | None:
    if not isinstance(value, str):
        return None
    return "".join(c for c in value if c.isprintable()).strip() or None


def _resolver() -> Callable[..., Any]:
    """namespy's `lookup`, imported on first use. A function so that tests can replace it."""
    lookup: Callable[..., Any] = _sibling("namespy.apps.lookup", "namespy").lookup
    return lookup


def reverse_dns(
    address: str | IPv4Address | IPv6Address,
    *,
    via: str | None = None,
    timeout: float = DEFAULT_TIMEOUT,
    lookup: Callable[..., Any] | None = None,
) -> list[str]:
    """The PTR names of an address, empty when there are none.

    namespy resolves from the root unless `via` names a recursive server. The names are whatever
    the holder of the reverse zone published; nothing here confirms them with a forward lookup.
    """
    pointer = ip_address(address).reverse_pointer
    ask = lookup or _sibling("namespy.apps.lookup", "namespy").lookup
    try:
        result = ask(pointer, "PTR", via=via, timeout=timeout)
    except (OSError, ValueError, RuntimeError) as exc:
        raise LiveError(
            f"reverse DNS for {address} failed: {str(exc) or type(exc).__name__}"
        ) from exc
    if result.response is None:
        raise LiveError(f"reverse DNS for {address} failed: no server answered")
    rcode = int(result.response.RCODE)
    if rcode not in (_NOERROR, _NXDOMAIN):
        raise LiveError(f"reverse DNS for {address} failed: response code {rcode}")
    # A classless delegation puts CNAMEs in the answer beside the PTR records.
    names = (str(record.rdata) for record in result.records if int(record.rtype) == _PTR)
    return list(dict.fromkeys(names))


def _geofeed_link(data: dict[str, Any]) -> str | None:
    """The first https `href` of a link object whose `rel` is "geofeed".

    RFC 9877 section 2.2: the object's "links" member may hold zero or more such links, and the
    target is the HTTPS URL of the geofeed file; more than one means other languages, so the
    first is reported. A link that is not https is skipped. Nothing is fetched here, and the
    value is untrusted until fetch.py has vetted it.
    """
    links = data.get("links")
    if not isinstance(links, list):
        return None
    for link in links:
        if not isinstance(link, dict) or link.get("rel") != "geofeed":
            continue
        href = _clean(link.get("href"))
        if href and href.lower().startswith("https://"):
            return href
    return None


_LABEL = re.compile(r"[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?")
_LOOPBACK = IPv4Network("127.0.0.0/8")


def _public(address: IPv4Address | IPv6Address) -> bool:
    """Whether an address may be sent to a third party: the same rule that decides whether it is looked up.

    Not `is_global` alone: `ipaddress` calls multicast addresses global. A function so that tests can
    open documentation ranges.
    """
    from ipcontext.enrich import scope_of

    return scope_of(address) is None


def check_zones(zones: Iterable[str]) -> list[str]:
    """The zones as host names, lower case without a trailing dot, in order and once each.

    Raises `ValueError` for no zone, too many, or one that is not a host name. Nothing is asked.
    """
    given = list(zones)
    if not given:
        raise ValueError("a DNS blocklist lookup needs at least one zone")
    names: list[str] = []
    for zone in given:
        name = zone.removesuffix(".").lower() if isinstance(zone, str) else ""
        labels = name.split(".")
        if (
            len(name) > 253
            or len(labels) < 2
            or not all(_LABEL.fullmatch(label) for label in labels)
            or labels[-1].isdigit()
        ):
            raise ValueError(f"not a blocklist zone name: {zone!r}")
        if name not in names:
            names.append(name)
    if len(names) > MAX_ZONES:
        raise ValueError(f"at most {MAX_ZONES} blocklist zones in one lookup")
    return names


@dataclass(frozen=True, slots=True)
class DnsblResult:
    """What one blocklist said about one address, as it answered.

    `status` is `listed`, `not_listed` (as asked: not a clean bill), `unexpected` (an answer outside
    127.0.0.0/8, which RFC 5782 says is not a listing), `unusable` (the zone failed the RFC 5782
    section 5 self-check), `unavailable` (it could not be asked) or `not_asked`. `answers` are the
    list's own values, never interpreted: RFC 5782 section 2.3 says no convention maps them to meanings.
    """

    zone: str
    status: str
    answers: tuple[str, ...] = ()
    reason: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return asdict(self) | {"answers": list(self.answers)}


def _why(error: BaseException | None) -> str:
    """A closed reason: the library's text can carry an address or a path."""
    if error is None:
        return "no answer"
    return "timed out" if isinstance(error, TimeoutError) else "failed"


def _ask(
    ask: Callable[..., Any], name: str, via: str | None, timeout: float
) -> tuple[str, tuple[str, ...]]:
    """One A query: `("answered" | "nxdomain" | "failed", values)`, the values being the A records as text."""
    try:
        result = ask(name, "A", via=via, timeout=timeout)
    except (OSError, ValueError, RuntimeError) as exc:
        return _why(exc), ()
    if result.response is None:
        return _why(None), ()
    rcode = int(result.response.RCODE)
    if rcode == _NXDOMAIN:
        return "nxdomain", ()
    if rcode != _NOERROR:
        return "failed", ()
    return "answered", tuple(str(r.rdata) for r in result.records if int(r.rtype) == _A)


def _in_loopback(value: str) -> bool:
    try:
        found = ip_address(value)
    except ValueError:
        return False
    return isinstance(found, IPv4Address) and found in _LOOPBACK


def _self_check(
    ask: Callable[..., Any], zone: str, via: str | None, timeout: float
) -> DnsblResult | None:
    """RFC 5782 section 5: 127.0.0.2 is listed and 127.0.0.1 is not. None when the zone passes."""
    state, values = _ask(ask, f"2.0.0.127.{zone}", via, timeout)
    if state not in ("answered", "nxdomain"):
        return DnsblResult(zone, "unavailable", reason=state)
    if not any(_in_loopback(v) for v in values):
        return DnsblResult(
            zone, "unusable", reason="127.0.0.2 is not listed, so this is not a working blocklist"
        )
    state, values = _ask(ask, f"1.0.0.127.{zone}", via, timeout)
    if state not in ("answered", "nxdomain"):
        return DnsblResult(zone, "unavailable", reason=state)
    if any(_in_loopback(v) for v in values):
        return DnsblResult(
            zone, "unusable", reason="127.0.0.1 is listed: the zone lists everything"
        )
    return None


def dnsbl_many(
    addresses: Sequence[str | IPv4Address | IPv6Address],
    zones: Iterable[str],
    *,
    via: str | None = None,
    timeout: float = DEFAULT_TIMEOUT,
    lookup: Callable[..., Any] | None = None,
) -> dict[str, list[DnsblResult]]:
    """What each blocklist says about each address. Each zone's self-check is made once.

    Sends each public IPv4 address to each usable zone's operator (RFC 5782 section 7). An IPv6 address
    and a non-public address are never sent; they say `not_asked`. Raises `ValueError` for a bad zone
    before anything is asked. `via` names a recursive resolver; some lists refuse the large public ones.
    """
    names = check_zones(zones)
    parsed = [ip_address(a) if isinstance(a, str) else a for a in addresses]
    ask = lookup or _resolver()
    checked: dict[str, DnsblResult | None] = {}
    out: dict[str, list[DnsblResult]] = {}
    for address in parsed:
        results: list[DnsblResult] = []
        for zone in names:
            if not isinstance(address, IPv4Address):
                results.append(
                    DnsblResult(
                        zone, "not_asked", reason="only IPv4 is asked: few lists publish IPv6 names"
                    )
                )
                continue
            if not _public(address):
                results.append(
                    DnsblResult(zone, "not_asked", reason="a non-public address is never sent")
                )
                continue
            if zone not in checked:
                checked[zone] = _self_check(ask, zone, via, timeout)
            if (failed := checked[zone]) is not None:
                results.append(failed)
                continue
            name = ".".join(reversed(str(address).split("."))) + "." + zone
            state, values = _ask(ask, name, via, timeout)
            if state == "nxdomain":
                results.append(DnsblResult(zone, "not_listed"))
            elif state != "answered":
                results.append(DnsblResult(zone, "unavailable", reason=state))
            else:
                listed = tuple(sorted({v for v in values if _in_loopback(v)}, key=ip_address))
                if listed:
                    results.append(DnsblResult(zone, "listed", listed))
                elif values:
                    results.append(
                        DnsblResult(
                            zone,
                            "unexpected",
                            reason="an answer outside 127.0.0.0/8 is not a listing",
                        )
                    )
                else:
                    results.append(DnsblResult(zone, "not_listed"))
        out[str(address)] = results
    return out


def dnsbl(
    address: str | IPv4Address | IPv6Address,
    zones: Iterable[str],
    *,
    via: str | None = None,
    timeout: float = DEFAULT_TIMEOUT,
    lookup: Callable[..., Any] | None = None,
) -> list[DnsblResult]:
    """What each blocklist says about one address. See `dnsbl_many`."""
    addr = ip_address(address) if isinstance(address, str) else address
    return dnsbl_many([addr], zones, via=via, timeout=timeout, lookup=lookup)[str(addr)]


def rdap(
    address: str | IPv4Address | IPv6Address,
    *,
    cache_dir: Path | str | None = None,
    timeout: float = DEFAULT_TIMEOUT,
    lookup: Callable[..., Any] | None = None,
) -> dict[str, str | None]:
    """`holder`, `handle`, `country`, `range` and `geofeed` of the network holding a public address.

    `geofeed` is the operator's own feed URL when the answer carries a link of relation "geofeed"
    (RFC 9877 section 2.2), else None.

    `cache_dir` keeps the IANA bootstrap file between calls.
    """
    addr = ip_address(address)
    if not addr.is_global:
        raise LiveError(f"{addr} is not a public address: no registry holds a record for it")
    ask = lookup or _sibling("registrata.experimental.rdap", "registrata").lookup_rdap
    model = _sibling("registrata.model", "registrata")
    try:
        # A host prefix, not a bare address: registrata 0.1.0 finds no server for the latter.
        result = ask(f"{addr}/{addr.max_prefixlen}", cache_dir=cache_dir, timeout=timeout)
    except (OSError, ValueError, RuntimeError) as exc:
        raise LiveError(f"RDAP for {addr} failed: {str(exc) or type(exc).__name__}") from exc
    if not result.ok:
        raise LiveError(f"RDAP for {addr} failed: {result.error or f'HTTP {result.status}'}")

    record = model.from_rdap(result.data)
    data: dict[str, Any] = result.data if isinstance(result.data, dict) else {}
    registrant = next(
        (
            _clean(contact.get("name")) or _clean(contact.get("organization"))
            for contact in record.contacts
            if "registrant" in contact.get("roles", ())
        ),
        None,
    )
    start, end = _clean(data.get("startAddress")), _clean(data.get("endAddress"))
    return {
        "holder": registrant or _clean(data.get("name")),
        "handle": _clean(record.handle),
        "country": _clean(data.get("country")),
        "range": f"{start} - {end}" if start and end else None,
        "geofeed": _geofeed_link(data),
    }
