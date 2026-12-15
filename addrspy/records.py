"""The contract between the source parsers and the store.

A parser yields `(network, data)`: an `ipaddress` network without host bits, and a JSON-serialisable
dict whose keys are fixed per dataset.

| dataset | parser | data |
|---|---|---|
| `delegated` | `sources.delegated.parse(lines)` | `registry`, `country` (or None), `status`, `date` (YYYY-MM-DD or None) |
| `bgp` | `sources.riswhois.parse(lines)`, `sources.riswhois.from_mrt(stream)` | `origins`: list of `[asn, peers]`, most peers first |
| `vrp` | `sources.vrps.parse(data)` | `vrps`: list of `[max_length, asn]` |
| `geofeed` | `sources.geofeed.parse(lines, within=None)` | `country`, `region`, `city` (each str or None) |

`sources.asnames.parse(lines)` is the one keyed by AS number, not prefix: it yields
`(asn, {"name": str, "country": str | None})` for the `asnames` dataset.
"""

from __future__ import annotations

from ipaddress import IPv4Network, IPv6Network
from typing import Any

Network = IPv4Network | IPv6Network
Record = tuple[Network, dict[str, Any]]
