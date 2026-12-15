from __future__ import annotations

import io
import struct
from ipaddress import IPv4Address, ip_network

import pytest
from bgpspy.archive.mrt import MrtError

from ipcontext.sources.riswhois import from_mrt, parse


def test_parse() -> None:
    lines = [
        "% comment\n",
        "\n",
        "64496\t192.0.2.0/24\t3\n",
        "64498\t2001:db8::/32\t7\n",
        "64497\t192.0.2.0/24\t40\n",
        "{64499,64500}\t192.0.2.0/24\t90\n",
        "{64499,64500}\t198.51.100.0/24\t5\n",
        "64496\t0.0.0.0/0\t4\n",
    ]
    assert list(parse(lines)) == [
        (ip_network("192.0.2.0/24"), {"origins": [[64497, 40], [64496, 3]]}),
        (ip_network("2001:db8::/32"), {"origins": [[64498, 7]]}),
        (ip_network("198.51.100.0/24"), {"origins": []}),
    ]


def test_malformed_lines_are_skipped() -> None:
    bad = [
        "64496 192.0.2.0/24",
        "AS64496 192.0.2.0/24 1",
        "4294967296 192.0.2.0/24 1",
        "64496 192.0.2.1/24 1",
        "64496 192.0.2.1 1",
        "64496 192.0.2.0/24 -1",
        "{} 192.0.2.0/24 1",
        "64496 nonsense/24 1",
    ]
    assert list(parse(bad)) == []


def _record(subtype: int, body: bytes) -> bytes:
    return struct.pack(">IHHI", 0, 13, subtype, len(body)) + body


def _peers(*asns: int) -> bytes:
    body = IPv4Address("192.0.2.1").packed + struct.pack(">HH", 0, len(asns))
    for index, asn in enumerate(asns, 1):
        address = IPv4Address(f"192.0.2.{index}").packed
        body += bytes([2]) + address + address + struct.pack(">I", asn)
    return _record(1, body)


def _rib(prefix: str, *entries: tuple[int, int, list[int]]) -> bytes:
    """A RIB_IPV4_UNICAST record; each entry is (peer index, AS_PATH segment type, ASNs)."""
    network = ip_network(prefix)
    body = struct.pack(">IB", 0, network.prefixlen)
    body += network.network_address.packed[: (network.prefixlen + 7) // 8]
    body += struct.pack(">H", len(entries))
    for peer, kind, asns in entries:
        value = struct.pack(f">BB{len(asns)}I", kind, len(asns), *asns)
        attributes = bytes([0x40, 2, len(value)]) + value
        body += struct.pack(">HIH", peer, 0, len(attributes)) + attributes
    return _record(2, body)


def test_from_mrt() -> None:
    dump = (
        _peers(64501, 64502, 64503)
        + _rib(
            "192.0.2.0/24",
            (0, 2, [64501, 64496]),
            (1, 2, [64502, 64497]),
            (2, 2, [64503, 64497]),
            (2, 2, [64497]),
        )
        + _rib("198.51.100.0/24", (0, 1, [64499, 64500]))
        + _rib("0.0.0.0/0", (0, 2, [64501]))
    )
    assert list(from_mrt(io.BytesIO(dump))) == [
        (ip_network("192.0.2.0/24"), {"origins": [[64497, 2], [64496, 1]]}),
        (ip_network("198.51.100.0/24"), {"origins": []}),
    ]


def test_truncated_mrt_raises() -> None:
    dump = _peers(64501) + _rib("192.0.2.0/24", (0, 2, [64496]))
    with pytest.raises(MrtError):
        list(from_mrt(io.BytesIO(dump[:-1])))
