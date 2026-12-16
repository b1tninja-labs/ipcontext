"""Google Cloud's published ranges: <https://www.gstatic.com/ipranges/cloud.json>.

`{"prefixes": [{"ipv4Prefix" or "ipv6Prefix", "service", "scope"}]}`; `scope` is the Region, or `global`.
It says who publishes a prefix, not who is using an address in it.
"""

from __future__ import annotations

from collections.abc import Iterator

from ipcontext.records import Record
from ipcontext.sources import _published as p


def parse(data: bytes) -> Iterator[Record]:
    document = p.load(data, "Google Cloud ranges")
    rows = document.get("prefixes") if isinstance(document, dict) else None
    if not isinstance(rows, list):
        raise ValueError('Google Cloud ranges JSON has no "prefixes" list')
    table: p.Merged = {}
    for entry in rows:
        if isinstance(entry, dict):
            network = p.network_of(entry.get("ipv4Prefix") or entry.get("ipv6Prefix"))
            p.add(table, network, p.text(entry.get("service")), p.text(entry.get("scope")))
    yield from p.records(table, "Google Cloud ranges JSON")
