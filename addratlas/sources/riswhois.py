"""Which ASes originate each prefix, from a RIPE RIS whois dump or an MRT RIB.

A dump line is `origin <tab> prefix <tab> number of RIS peers that see it`; `%` starts a comment.

An AS_SET origin (`{64496,64497}`) names no single AS, and route origin validation must not count
any member of it (RFC 6811 section 2, RFC 9774 section 4), so it adds no origin. The prefix is
still yielded, with an empty `origins` when it has nothing else: it is routed, and dropping it would
hand its addresses to a shorter prefix. Default routes (length 0) are skipped, because they would
make every unrouted address look routed.

Both readers hold the whole table in memory to gather the origins of a prefix.
"""

from __future__ import annotations

from collections.abc import Iterable, Iterator
from ipaddress import ip_network
from typing import IO

from bgpspy.archive.mrt import PeerEntry
from bgpspy.archive.rib import AsPathError, iter_rib_entries

from addratlas.records import Network, Record

_MAX_ASN = 2**32 - 1


def parse(lines: Iterable[str]) -> Iterator[Record]:
    table: dict[Network, dict[int, int]] = {}
    for line in lines:
        fields = line.split()
        if len(fields) != 3 or fields[0].startswith("%"):
            continue
        origin, prefix, seen = fields
        if "/" not in prefix or "%" in prefix or not (seen.isascii() and seen.isdigit()):
            continue
        is_set = origin.startswith("{") and origin.endswith("}")
        try:
            network = ip_network(prefix)
            peers = int(seen)
            asns = [_asn(part) for part in (origin[1:-1].split(",") if is_set else [origin])]
        except ValueError:
            continue
        if network.prefixlen == 0:
            continue
        origins = table.setdefault(network, {})
        if not is_set:
            origins[asns[0]] = max(peers, origins.get(asns[0], 0))
    for network, origins in table.items():
        yield _record(network, origins)


def from_mrt(stream: IO[bytes]) -> Iterator[Record]:
    """The same records from the unicast entries of a TABLE_DUMP_V2 RIB, already decompressed.

    `peers` counts the distinct peers of this one dump. An entry without a readable AS_PATH is
    skipped; a truncated or misframed dump raises `bgpspy.archive.mrt.MrtError`.
    """
    peer_bits: dict[PeerEntry, int] = {}
    table: dict[Network, dict[int, int]] = {}  # origin -> bit set of the peers that see it
    for row in iter_rib_entries(stream, on_skip=lambda *_: None):
        if row.safi != 1 or row.prefix.prefixlen == 0:
            continue
        try:
            origin = row.origin()
        except AsPathError:
            continue
        origins = table.setdefault(row.prefix, {})
        if origin.asn is not None:
            bit = 1 << peer_bits.setdefault(row.peer, len(peer_bits))
            origins[origin.asn] = origins.get(origin.asn, 0) | bit
    for network, origins in table.items():
        yield _record(network, {asn: seen.bit_count() for asn, seen in origins.items()})


def _asn(text: str) -> int:
    if not (text.isascii() and text.isdigit()) or int(text) > _MAX_ASN:
        raise ValueError(f"not an AS number: {text[:20]!r}")
    return int(text)


def _record(network: Network, origins: dict[int, int]) -> Record:
    ordered = sorted(origins.items(), key=lambda item: (-item[1], item[0]))
    return network, {"origins": [[asn, peers] for asn, peers in ordered]}
