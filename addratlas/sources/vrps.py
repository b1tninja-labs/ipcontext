"""Validated ROA Payloads from the JSON of rpki-client, Cloudflare or Routinator-style validators.

`{"roas": [{"prefix": ..., "maxLength": ..., "asn": 64496 or "AS64496"}]}`; other members are
ignored. A bad entry is skipped. A document that is not this shape raises `ValueError`, so that a
failed download does not replace the stored VRPs with nothing.
"""

from __future__ import annotations

import json
from collections.abc import Iterator
from ipaddress import ip_network
from typing import Any

from addratlas.records import Network, Record

_MAX_ASN = 2**32 - 1


def parse(data: bytes) -> Iterator[Record]:
    try:
        document = json.loads(data)
    except RecursionError as error:
        raise ValueError("VRP JSON is nested too deeply") from error
    roas = document.get("roas") if isinstance(document, dict) else None
    if not isinstance(roas, list):
        raise ValueError('VRP JSON has no "roas" list')
    table: dict[Network, set[tuple[int, int]]] = {}
    for entry in roas:
        found = _vrp(entry)
        if found is not None:
            network, max_length, asn = found
            table.setdefault(network, set()).add((max_length, asn))
    for network, vrps in table.items():
        yield network, {"vrps": [list(vrp) for vrp in sorted(vrps)]}


def _vrp(entry: Any) -> tuple[Network, int, int] | None:
    if not isinstance(entry, dict):
        return None
    prefix, max_length, asn = entry.get("prefix"), entry.get("maxLength"), entry.get("asn")
    if isinstance(asn, str):
        digits = asn.removeprefix("AS")
        if not (digits.isascii() and digits.isdigit() and len(digits) <= 10):
            return None
        asn = int(digits)
    # type(), not isinstance: JSON true and false are not numbers here.
    if type(asn) is not int or not 0 <= asn <= _MAX_ASN or type(max_length) is not int:
        return None
    if not isinstance(prefix, str) or "/" not in prefix or "%" in prefix:
        return None
    try:
        network = ip_network(prefix)
    except ValueError:
        return None
    if not network.prefixlen <= max_length <= network.max_prefixlen:
        return None
    return network, max_length, asn
