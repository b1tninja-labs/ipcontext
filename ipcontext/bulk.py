"""Store-backed bulk tools: extract addresses from text, test membership, group by announced prefix.

`ipcontext.tools` stays free of the store; everything here may read it, and nothing here opens a
socket. Input is bounded: `read_inputs` refuses more than `MAX_BYTES` and `extract_addresses`
more than `MAX_ADDRESSES` distinct addresses.
"""

from __future__ import annotations

import csv
import io
import json
import re
import sys
from collections.abc import Iterable, Sequence
from dataclasses import dataclass, field
from ipaddress import IPv4Address, IPv6Address, ip_address
from pathlib import Path
from typing import Any, Literal, TextIO

from ipcontext.enrich import Enrichment, _best_route, enrich, scope_of
from ipcontext.store import Store

type Address = IPv4Address | IPv6Address

MAX_BYTES = 16 * 1024 * 1024
MAX_ADDRESSES = 100_000
FORMATS = ("table", "csv", "json")

_TOKEN = re.compile(r"(?<![\w:.])[0-9A-Fa-f:.]*[.:][0-9A-Fa-f:.]*(?!\w)")
_V4_PORT = re.compile(r"^(\d{1,3}(?:\.\d{1,3}){3}):\d{1,5}$")


def _parse(token: str) -> Address | None:
    token = token.rstrip(".:")
    if (port := _V4_PORT.match(token)) is not None:
        token = port.group(1)
    if token.count(":") == 1 or not token:
        return None
    try:
        return ip_address(token)
    except ValueError:
        return None


def extract_addresses(text: str, *, limit: int = MAX_ADDRESSES) -> list[Address]:
    """Every distinct IPv4 and IPv6 address in the text, in order of first appearance.

    Log lines are free text: `1.2.3.4:80`, `[2001:db8::1]:443` and a trailing full stop are
    handled; timestamps, version numbers and dates are not addresses and are skipped.
    """
    seen: dict[Address, None] = {}
    for match in _TOKEN.finditer(text):
        address = _parse(match.group())
        if address is None or address in seen:
            continue
        if len(seen) >= limit:
            raise ValueError(f"more than {limit} distinct addresses in the input")
        seen[address] = None
    return list(seen)


def read_inputs(
    files: Sequence[Path], *, stdin: TextIO | None = None, max_bytes: int = MAX_BYTES
) -> str:
    """The text of the files, or of stdin when there are none or the only one is `-`."""
    if not files or [str(f) for f in files] == ["-"]:
        stream = stdin if stdin is not None else sys.stdin
        text = stream.read(max_bytes + 1)
        if len(text) > max_bytes:
            raise ValueError(f"input is larger than {max_bytes} bytes")
        return text
    parts: list[str] = []
    left = max_bytes
    for path in files:
        with path.open("rb") as handle:
            data = handle.read(left + 1)
        if len(data) > left:
            raise ValueError(f"input is larger than {max_bytes} bytes (at {path})")
        left -= len(data)
        parts.append(data.decode("utf-8", errors="replace"))
    return "\n".join(parts)


# -- membership ---------------------------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class Member:
    address: str
    member: bool
    matched: tuple[str, ...]
    """Why: `country:NL (registration)`, `country:NL (operator)`, `country:NL (estimate)`, `asn:64496`."""
    scope: str | None = None


def _country(text: str) -> str:
    code = text.strip().upper()
    if len(code) != 2 or not code.isalpha():
        raise ValueError(f"not a two-letter country code: {text!r}")
    return code


def _asn(value: int | str) -> int:
    text = str(value).strip().upper().removeprefix("AS")
    if not text.isdigit() or not 0 <= int(text) < 2**32:
        raise ValueError(f"not an AS number: {value!r}")
    return int(text)


def _matches(found: Enrichment, countries: set[str], asns: set[int]) -> tuple[list[str], list[str]]:
    by_country: list[str] = []
    claims = (
        ("registration", found.registration.country if found.registration else None),
        ("operator", found.location.country if found.location else None),
        ("estimate", found.estimate.country if found.estimate else None),
    )
    for basis, code in claims:
        if code and code.upper() in countries:
            by_country.append(f"country:{code.upper()} ({basis})")
    by_asn = [f"asn:{o.asn}" for o in found.route.origins if o.asn in asns] if found.route else []
    return by_country, by_asn


def membership(
    store: Store,
    addresses: Iterable[str | Address],
    *,
    countries: Iterable[str] = (),
    asns: Iterable[int | str] = (),
    require_all: bool = False,
) -> list[Member]:
    """For each address, whether it is in any (or with `require_all`, every) of the given sets.

    A country matches on the RIR registration, the operator's geofeed or the DB-IP estimate, and
    the answer says which; they can disagree and that is the user's to judge. An AS matches when it
    is an origin of the announced route. Addresses with no public scope answer `False`.
    """
    wanted_countries = {_country(c) for c in countries}
    wanted_asns = {_asn(a) for a in asns}
    if not wanted_countries and not wanted_asns:
        raise ValueError("give at least one country or AS number")
    out = []
    for item in addresses:
        found = enrich(store, item)
        by_country, by_asn = _matches(found, wanted_countries, wanted_asns)
        checks = []
        if wanted_countries:
            checks.append(bool(by_country))
        if wanted_asns:
            checks.append(bool(by_asn))
        inside = (all(checks) if require_all else any(checks)) and found.scope is None
        out.append(Member(found.address, inside, tuple(by_country + by_asn), found.scope))
    return out


# -- grouping by announced prefix ---------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class AnnouncedGroup:
    prefix: str | None
    """The announced prefix, or None for addresses with no route (or no public scope)."""
    count: int
    """Distinct member addresses."""
    members: tuple[str, ...]
    enrichment: Enrichment | None
    """One lookup for the whole prefix, made on its first member. None for addresses out of scope."""
    scope: str | None = None


@dataclass(slots=True)
class _Bucket:
    members: list[str] = field(default_factory=list)


def group_announced(store: Store, addresses: Iterable[str | Address]) -> list[AnnouncedGroup]:
    """Group addresses by the announced prefix that covers them, largest group first.

    The prefix is found with one cheap store query per address; the full `enrich` join runs once per
    prefix, on its first member. Registration, origin AS and RPKI state belong to the prefix, so the
    result stands for every member; the operator and estimate parts are the first member's own.
    """
    buckets: dict[tuple[str | None, str | None], _Bucket] = {}
    firsts: dict[tuple[str | None, str | None], Address] = {}
    for item in addresses:
        addr = ip_address(item) if isinstance(item, str) else item
        mapped = getattr(addr, "ipv4_mapped", None)
        if mapped is not None:
            addr = mapped
        scope = scope_of(addr)
        best = _best_route(store.covering("bgp", addr)) if scope is None else None
        key = (str(best[0]) if best else None, scope)
        bucket = buckets.setdefault(key, _Bucket())
        if str(addr) not in bucket.members:
            bucket.members.append(str(addr))
        firsts.setdefault(key, addr)
    groups = []
    for key, bucket in buckets.items():
        prefix, scope = key
        found = enrich(store, firsts[key]) if scope is None else None
        groups.append(
            AnnouncedGroup(prefix, len(bucket.members), tuple(bucket.members), found, scope)
        )
    groups.sort(key=lambda g: (-g.count, g.prefix is None, g.prefix or ""))
    return groups


def _origins(group: AnnouncedGroup) -> str:
    route = group.enrichment.route if group.enrichment else None
    return " ".join(f"AS{o.asn}" for o in route.origins) if route else ""


# -- output -------------------------------------------------------------------------------------


def summary_rows(store: Store, addresses: Iterable[str | Address]) -> list[dict[str, Any]]:
    """One flat row per address: registration country, announced prefix, origins, operator country."""
    rows = []
    for item in addresses:
        found = enrich(store, item)
        route = found.route
        rows.append(
            {
                "address": found.address,
                "scope": found.scope or "",
                "country": found.registration.country or "" if found.registration else "",
                "prefix": route.prefix if route else "",
                "asn": " ".join(f"AS{o.asn}" for o in route.origins) if route else "",
                "name": " ".join(o.name or "" for o in route.origins).strip() if route else "",
                "operator_country": found.location.country or "" if found.location else "",
                "estimate_country": found.estimate.country if found.estimate else "",
            }
        )
    return rows


def member_rows(members: Sequence[Member]) -> list[dict[str, Any]]:
    return [
        {
            "address": m.address,
            "member": m.member,
            "matched": "; ".join(m.matched),
            "scope": m.scope or "",
        }
        for m in members
    ]


def group_rows(
    groups: Sequence[AnnouncedGroup], *, with_members: bool = False
) -> list[dict[str, Any]]:
    rows = []
    for g in groups:
        row: dict[str, Any] = {
            "prefix": g.prefix or "",
            "count": g.count,
            "asn": _origins(g),
            "scope": g.scope or "",
        }
        if with_members:
            row["members"] = " ".join(g.members)
        rows.append(row)
    return rows


def render(rows: Sequence[dict[str, Any]], fmt: Literal["table", "csv", "json"] | str) -> str:
    """The rows as an aligned table, CSV (with a header) or one JSON array."""
    if fmt == "json":
        return json.dumps(list(rows))
    if fmt == "csv":
        if not rows:
            return ""
        buffer = io.StringIO()
        writer = csv.DictWriter(buffer, fieldnames=list(rows[0]), lineterminator="\n")
        writer.writeheader()
        writer.writerows(rows)
        return buffer.getvalue().rstrip("\n")
    if fmt != "table":
        raise ValueError(f"unknown format {fmt!r}; use one of {', '.join(FORMATS)}")
    if not rows:
        return ""
    names = list(rows[0])
    cells = [[str(r[n]) for n in names] for r in rows]
    widths = [max(len(n), *(len(c[i]) for c in cells)) for i, n in enumerate(names)]
    lines = ["  ".join(n.ljust(w) for n, w in zip(names, widths, strict=True)).rstrip()]
    lines += ["  ".join(v.ljust(w) for v, w in zip(c, widths, strict=True)).rstrip() for c in cells]
    return "\n".join(lines)


__all__ = [
    "AnnouncedGroup",
    "Member",
    "extract_addresses",
    "group_announced",
    "group_rows",
    "member_rows",
    "membership",
    "read_inputs",
    "render",
    "summary_rows",
]
