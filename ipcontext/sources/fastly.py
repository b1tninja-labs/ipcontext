"""Fastly's published ranges: <https://api.fastly.com/public-ip-list>.

`{"addresses": [...], "ipv6_addresses": [...]}`. Fastly does not divide them by service or Region, so
the only service recorded is `EDGE`: this project's label for "a Fastly proxy range".
"""

from __future__ import annotations

from collections.abc import Iterator

from ipcontext.records import Record
from ipcontext.sources import _published as p

EDGE = "EDGE"


def parse(data: bytes) -> Iterator[Record]:
    document = p.load(data, "Fastly ranges")
    if not isinstance(document, dict) or not any(
        isinstance(document.get(key), list) for key in ("addresses", "ipv6_addresses")
    ):
        raise ValueError('Fastly ranges JSON has no "addresses" list')
    table: p.Merged = {}
    for key in ("addresses", "ipv6_addresses"):
        members = document.get(key)
        for member in members if isinstance(members, list) else ():
            p.add(table, p.network_of(member), {EDGE}, set())
    yield from p.records(table, "Fastly ranges JSON")
