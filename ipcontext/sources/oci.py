"""Oracle Cloud's published ranges: <https://docs.oracle.com/iaas/tools/public_ip_ranges.json>.

`{"regions": [{"region", "cidrs": [{"cidr", "tags": ["OCI", "OSN", "OBJECT_STORAGE"]}]}]}`. A tag is
the nearest thing to a service. It says who publishes a prefix, not who is using an address in it.
"""

from __future__ import annotations

from collections.abc import Iterator

from ipcontext.records import Record
from ipcontext.sources import _published as p


def parse(data: bytes) -> Iterator[Record]:
    document = p.load(data, "Oracle Cloud ranges")
    regions = document.get("regions") if isinstance(document, dict) else None
    if not isinstance(regions, list):
        raise ValueError('Oracle Cloud ranges JSON has no "regions" list')
    table: p.Merged = {}
    for region in regions:
        if not isinstance(region, dict) or not isinstance(region.get("cidrs"), list):
            continue
        name = p.text(region.get("region"))
        for entry in region["cidrs"]:
            if isinstance(entry, dict):
                tags = entry.get("tags")
                services = (
                    set().union(*(p.text(tag) for tag in tags)) if isinstance(tags, list) else set()
                )
                p.add(table, p.network_of(entry.get("cidr")), services, name)
    yield from p.records(table, "Oracle Cloud ranges JSON")
