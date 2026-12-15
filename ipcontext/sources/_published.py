"""What the published-range parsers share: one strict reading of a prefix, and merging the repeats.

A provider's file lists a prefix once per service or Region, so the same prefix recurs. They are merged
into one record carrying everything it was listed under. A document that yields no prefix at all raises
`ValueError`, so that a failed download (a web page, an empty body, a truncated file) does not replace
the stored ranges with nothing.
"""

from __future__ import annotations

import json
from collections.abc import Iterator
from ipaddress import ip_network
from typing import Any

from ipcontext.records import Network, Record

Merged = dict[Network, tuple[set[str], set[str]]]


def network_of(prefix: Any) -> Network | None:
    """A prefix as written in the file, or None. Host bits, a zone (`%`) and non-text are refused."""
    if not isinstance(prefix, str) or "/" not in prefix or "%" in prefix:
        return None
    try:
        return ip_network(prefix.strip())
    except ValueError:
        return None


def load(data: bytes, what: str) -> Any:
    try:
        return json.loads(data)
    except RecursionError as error:
        raise ValueError(f"{what} JSON is nested too deeply") from error


def text(value: Any) -> set[str]:
    return {value} if isinstance(value, str) and value else set()


def add(table: Merged, network: Network | None, services: set[str], regions: set[str]) -> None:
    if network is None:
        return
    held_services, held_regions = table.setdefault(network, (set(), set()))
    held_services.update(services)
    held_regions.update(regions)


def records(table: Merged, what: str) -> Iterator[Record]:
    if not table:
        raise ValueError(f"{what} has no usable prefix; anything loaded before is kept")
    for network, (services, regions) in table.items():
        yield network, {"services": sorted(services), "regions": sorted(regions)}
