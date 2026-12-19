"""AWS's published IP ranges: ``https://ip-ranges.amazonaws.com/ip-ranges.json``.

``{"prefixes": [{"ip_prefix", "region", "service", "network_border_group"}], "ipv6_prefixes": [{"ipv6_prefix", ...}]}``;
other members (``syncToken``, ``createDate``) are ignored. One entry per prefix per service, so the
same prefix appears several times; they are merged here into one record carrying every service,
region and border group it was listed under.

A bad entry is skipped. A document that is not this shape, or that yields no prefix at all, raises
``ValueError``, so that a failed download (a web page, an empty body, a truncated file) does not
replace the stored ranges with nothing.

The ranges say which provider and service *publish* a prefix, not who is using an address in it:
an EC2 address belongs to some customer. That is the claim, and the answer says so.
"""

from __future__ import annotations

import json
from collections.abc import Iterator
from ipaddress import ip_network
from typing import Any

from ipcontext.records import Network, Record

#: ``service`` of an entry that only says "Amazon's": every other entry is repeated under it.
GENERIC = "AMAZON"

_KEYS = (("prefixes", "ip_prefix", 4), ("ipv6_prefixes", "ipv6_prefix", 6))


def parse(data: bytes) -> Iterator[Record]:
    try:
        document = json.loads(data)
    except RecursionError as error:
        raise ValueError("AWS ranges JSON is nested too deeply") from error
    if not isinstance(document, dict) or not any(
        isinstance(document.get(member), list) for member, _, _ in _KEYS
    ):
        raise ValueError('AWS ranges JSON has no "prefixes" list')
    table: dict[Network, tuple[set[str], set[str], set[str]]] = {}
    for member, key, version in _KEYS:
        rows = document.get(member)
        for entry in rows if isinstance(rows, list) else ():
            found = _entry(entry, key, version)
            if found is not None:
                network, service, region, group = found
                services, regions, groups = table.setdefault(network, (set(), set(), set()))
                services.add(service)
                regions.update(region)
                groups.update(group)
    if not table:
        raise ValueError("AWS ranges JSON has no usable prefix; anything loaded before is kept")
    for network, (services, regions, groups) in table.items():
        yield (
            network,
            {
                "services": sorted(services),
                "regions": sorted(regions),
                "border_groups": sorted(groups),
            },
        )


def _entry(entry: Any, key: str, version: int) -> tuple[Network, str, set[str], set[str]] | None:
    if not isinstance(entry, dict):
        return None
    prefix, service = entry.get(key), entry.get("service")
    if not isinstance(prefix, str) or "/" not in prefix or "%" in prefix:
        return None
    if not isinstance(service, str) or not service:
        return None
    try:
        network = ip_network(prefix)
    except ValueError:
        return None
    if network.version != version:
        return None
    region, group = _text(entry.get("region")), _text(entry.get("network_border_group"))
    return network, service, region, group


def _text(value: Any) -> set[str]:
    return {value} if isinstance(value, str) and value else set()
