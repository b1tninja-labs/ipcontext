from __future__ import annotations

import ipaddress
import random

import pytest

from ipcontext import tools


def test_ip_info() -> None:
    v4 = tools.ip_info("192.0.2.1")
    assert v4["version"] == 4
    assert v4["integer"] == 0xC0000201
    assert v4["hex"] == "0xc0000201"
    assert v4["reverse_pointer"] == "1.2.0.192.in-addr.arpa"
    assert v4["is_private"] is True  # documentation range is not global
    assert v4["is_global"] is False
    assert tools.ip_info("8.8.8.8")["is_global"] is True
    assert tools.ip_info("224.0.0.1")["is_multicast"] is True
    assert tools.ip_info("127.0.0.1")["is_loopback"] is True
    assert tools.ip_info("169.254.1.1")["is_link_local"] is True
    assert tools.ip_info("240.0.0.1")["is_reserved"] is True

    v6 = tools.ip_info("2001:DB8:0:0:0:0:0:1")
    assert v6["compressed"] == "2001:db8::1"
    assert v6["exploded"] == "2001:0db8:0000:0000:0000:0000:0000:0001"
    assert str(v6["reverse_pointer"]).endswith(".8.b.d.0.1.0.0.2.ip6.arpa")
    assert v6["ipv4_mapped"] is None

    assert tools.ip_info("::ffff:192.0.2.9")["ipv4_mapped"] == "192.0.2.9"
    assert tools.ip_info("2002:c000:0204::1")["sixtofour"] == "192.0.2.4"
    teredo = tools.ip_info("2001:0:4136:e378:8000:63bf:3fff:fdd2")["teredo"]
    assert teredo == {"server": "65.54.227.120", "client": "192.0.2.45"}
    with pytest.raises(ValueError, match="does not appear"):
        tools.ip_info("not an address")


def test_subnet() -> None:
    s = tools.subnet("192.0.2.77/24")
    assert s["network"] == "192.0.2.0/24"
    assert s["broadcast"] == "192.0.2.255"
    assert s["netmask"] == "255.255.255.0"
    assert s["hostmask"] == "0.0.0.255"
    assert (s["first_host"], s["last_host"]) == ("192.0.2.1", "192.0.2.254")
    assert s["num_addresses"] == 256
    assert "subnets" not in s

    assert tools.subnet("192.0.2.0/31")["first_host"] == "192.0.2.0"
    assert tools.subnet("192.0.2.5/32")["last_host"] == "192.0.2.5"
    v6 = tools.subnet("2001:db8::/64")
    assert v6["broadcast"] is None
    assert v6["num_addresses"] == 2**64
    assert v6["last_host"] == "2001:db8::ffff:ffff:ffff:ffff"

    split = tools.subnet("10.0.0.0/22", 24)
    assert split["subnets"] == ["10.0.0.0/24", "10.0.1.0/24", "10.0.2.0/24", "10.0.3.0/24"]
    assert len(tools.subnet("10.0.0.0/8", 24)["subnets"]) == 65536  # type: ignore[arg-type]
    with pytest.raises(ValueError, match="more than the limit"):
        tools.subnet("10.0.0.0/8", 25)
    with pytest.raises(ValueError, match="more than the limit"):
        tools.subnet("2001:db8::/32", 64)
    with pytest.raises(ValueError, match="outside"):
        tools.subnet("10.0.0.0/24", 16)
    with pytest.raises(ValueError, match="outside"):
        tools.subnet("10.0.0.0/24", 33)

    assert tools.range_to_cidrs("10.0.0.1", "10.0.0.6") == [
        "10.0.0.1/32",
        "10.0.0.2/31",
        "10.0.0.4/31",
        "10.0.0.6/32",
    ]
    with pytest.raises(ValueError, match="different IP versions"):
        tools.range_to_cidrs("10.0.0.1", "::1")


def test_membership() -> None:
    nets = [
        "10.0.0.0/8",
        "10.1.0.0/16",
        "10.1.2.0/24",
        "192.0.2.0/24",
        "2001:db8::/32",
        "10.0.0.0/8",
    ]
    assert tools.in_set("10.1.2.3", nets) == ["10.0.0.0/8", "10.1.0.0/16", "10.1.2.0/24"]
    assert tools.in_set("10.1.3.3", nets) == ["10.0.0.0/8", "10.1.0.0/16"]
    assert tools.in_set("10.1.2.0/25", nets) == ["10.0.0.0/8", "10.1.0.0/16", "10.1.2.0/24"]
    assert tools.in_set("11.0.0.1", nets) == []
    assert tools.in_set("2001:db8::1", nets) == ["2001:db8::/32"]
    assert tools.in_set("10.0.0.0/7", nets) == []  # a wider prefix is not contained

    q = tools.NetworkSet(nets).query("10.1.0.0/16")
    assert [str(n) for n in q.containing] == ["10.0.0.0/8", "10.1.0.0/16"]
    assert [str(n) for n in q.contained] == ["10.1.2.0/24"]
    assert len(q.overlapping) == 3
    assert not tools.NetworkSet(nets).query("172.16.0.1")
    assert len(tools.NetworkSet(nets)) == 5

    assert tools.covers("10.0.0.0/8", "10.9.9.9")
    assert tools.covers("10.0.0.0/8", "10.0.0.0/8")
    assert not tools.covers("10.0.0.0/24", "10.0.0.0/8")
    assert not tools.covers("10.0.0.0/8", "::1")
    assert tools.overlaps("10.0.0.0/8", "10.2.0.0/16")
    assert not tools.overlaps("10.0.0.0/16", "10.1.0.0/16")

    # agrees with a brute-force scan on a random nested set
    rng = random.Random(7)
    pool = {
        ipaddress.ip_network(
            (rng.randrange(1 << 16) << 16, rng.choice([8, 12, 16, 20, 24])), strict=False
        )
        for _ in range(300)
    }
    index = tools.NetworkSet(pool)
    for _ in range(300):
        a = ipaddress.ip_address(rng.randrange(1 << 32))
        want = sorted((n for n in pool if a in n), key=lambda n: n.prefixlen)
        assert list(index.query(a).containing) == want


def test_group() -> None:
    addrs = [
        "10.0.0.1",
        "10.0.0.2",
        "10.0.0.2",
        "10.0.0.200",
        "10.0.1.5",
        "2001:db8::1",
        "2001:db8::2",
    ]
    got = tools.group(addrs)
    summary = [(str(g.prefix), g.count, g.occurrences) for g in got]
    assert summary == [
        ("10.0.0.0/24", 3, 4),
        ("10.0.1.5/32", 1, 1),
        ("2001:db8::/126", 2, 2),
    ]
    assert (str(got[0].first), str(got[0].last)) == ("10.0.0.1", "10.0.0.200")

    tight = tools.group(["10.0.0.1", "10.0.0.2"])
    assert str(tight[0].prefix) == "10.0.0.0/30"

    assert [str(g.prefix) for g in tools.group(addrs[:5], max_spread=0)] == [
        "10.0.0.1/32",
        "10.0.0.2/32",
        "10.0.0.200/32",
        "10.0.1.5/32",
    ]
    wide = tools.group(["10.0.0.1", "10.0.1.5"], max_spread=9)
    assert [(str(g.prefix), g.count) for g in wide] == [("10.0.0.0/23", 2)]
    assert tools.group([]) == []
    with pytest.raises(ValueError, match="negative"):
        tools.group(["10.0.0.1"], max_spread=-1)

    # every address is covered by exactly its group, and no group is wider than allowed
    rng = random.Random(3)
    sample = [ipaddress.ip_address(rng.randrange(1 << 14)) for _ in range(500)]
    for spread in (0, 4, 8):
        groups = tools.group(sample, max_spread=spread)
        assert sum(g.occurrences for g in groups) == len(sample)
        assert all(g.prefix.max_prefixlen - g.prefix.prefixlen <= spread for g in groups)
        for a in set(sample):
            assert sum(a in g.prefix for g in groups) == 1


def test_merge() -> None:
    r = tools.merge(
        [
            "10.0.0.0/25",
            "10.0.0.128/25",
            "10.0.1.0/24",
            "10.0.1.64/26",
            "192.0.2.0/24",
            "192.0.2.0/24",
            "::/128",
        ]
    )
    assert r.as_strings() == ["10.0.0.0/23", "192.0.2.0/24", "::/128"]
    assert [str(n) for n in r.absorbed[ipaddress.ip_network("10.0.0.0/23")]] == [
        "10.0.0.0/25",
        "10.0.0.128/25",
        "10.0.1.0/24",
        "10.0.1.64/26",
    ]
    assert ipaddress.ip_network("192.0.2.0/24") not in r.absorbed
    assert r.duplicates == (ipaddress.ip_network("192.0.2.0/24"),)
    assert tools.merge([]).merged == ()

    rest = tools.subtract(["10.0.0.0/24"], ["10.0.0.64/26", "10.0.0.0/30"])
    total = sum(n.num_addresses for n in rest)
    assert total == 256 - 64 - 4
    assert not any(ipaddress.ip_address("10.0.0.2") in n for n in rest)
    assert tools.subtract(["10.0.0.0/24"], ["10.0.0.0/16"]) == []
    assert tools.subtract(["10.0.0.0/24"], ["::/0"]) == [ipaddress.ip_network("10.0.0.0/24")]
