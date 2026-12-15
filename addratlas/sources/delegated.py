"""The RIR "delegated-extended" statistics exchange format, and the NRO's combined file of all five.

A record is `registry|cc|type|start|value|date|status[|extensions...]`. For IPv4 `value` counts
addresses and need not be a power of two, so one line can give several prefixes; for IPv6 it is the
prefix length. The version line, the summary lines and the ASN records are skipped.

`available` and `reserved` records are kept, although they delegate nothing: their status is what
tells unallocated space (which should not be routed) from space the file says nothing about.
"""

from __future__ import annotations

from collections.abc import Iterable, Iterator
from datetime import date
from ipaddress import IPv4Address, IPv4Network, IPv6Network, summarize_address_range

from addratlas.records import Record

_STATUSES = frozenset({"allocated", "assigned", "available", "reserved"})


def parse(lines: Iterable[str]) -> Iterator[Record]:
    for line in lines:
        if line.lstrip().startswith("#"):
            continue
        fields = [field.strip() for field in line.split("|")]
        if len(fields) < 7:
            continue
        registry, country, kind, start, value, day, status = fields[:7]
        if not registry or kind not in ("ipv4", "ipv6") or status not in _STATUSES:
            continue
        try:
            networks = _networks(kind, start, value)
        except ValueError:
            continue
        data = {
            "registry": registry,
            "country": _country(country),
            "status": status,
            "date": _date(day),
        }
        for network in networks:
            yield network, dict(data)


def _networks(kind: str, start: str, value: str) -> list[IPv4Network] | list[IPv6Network]:
    if not (value.isascii() and value.isdigit()) or "%" in start:
        raise ValueError(value)
    number = int(value)
    if kind == "ipv6":
        return [IPv6Network((start, number))]
    if number < 1:
        raise ValueError(value)
    first = IPv4Address(start)
    return list(summarize_address_range(first, IPv4Address(int(first) + number - 1)))


def _country(text: str) -> str | None:
    """The two-letter code as written (the RIRs also use AP, EU and UK); `ZZ` means none."""
    if len(text) != 2 or not (text.isascii() and text.isalpha()):
        return None
    code = text.upper()
    return None if code == "ZZ" else code


def _date(text: str) -> str | None:
    if len(text) != 8 or not (text.isascii() and text.isdigit()):
        return None
    try:
        return date(int(text[:4]), int(text[4:6]), int(text[6:])).isoformat()
    except ValueError:
        return None
