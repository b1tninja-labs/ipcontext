from __future__ import annotations

from ipaddress import ip_network

from ipcontext.sources.delegated import parse

SAMPLE = """\
2|nro|20260101|9|19830101|20260101|+0000
# a comment|x|ipv4|192.0.2.0|256|20200101|allocated
nro|*|ipv4|*|3|summary
ripencc|NL|asn|64496|1|20200101|allocated|abc
ripencc|NL|ipv4|192.0.2.0|192|20200102|allocated|abc|e-stats
arin|ZZ|ipv4|198.51.100.0|256|00000000|reserved|ietf|iana
apnic||ipv4|203.0.113.0|256||available
ripencc|EU|ipv6|2001:db8::|32|20200230|assigned
"""


def test_parse() -> None:
    records = list(parse(SAMPLE.splitlines(keepends=True)))
    assert [str(network) for network, _ in records] == [
        "192.0.2.0/25",
        "192.0.2.128/26",
        "198.51.100.0/24",
        "203.0.113.0/24",
        "2001:db8::/32",
    ]
    assert records[0][1] == {
        "registry": "ripencc",
        "country": "NL",
        "status": "allocated",
        "date": "2020-01-02",
    }
    assert records[2][1] == {
        "registry": "arin",
        "country": None,
        "status": "reserved",
        "date": None,
    }
    assert records[3][1]["status"] == "available"
    assert records[4] == (
        ip_network("2001:db8::/32"),
        {"registry": "ripencc", "country": "EU", "status": "assigned", "date": None},
    )


def test_malformed_lines_are_skipped() -> None:
    bad = [
        "",
        "garbage",
        "r|NL|ipv4|192.0.2.0|0|20200101|allocated",
        "r|NL|ipv4|192.0.2.0|-1|20200101|allocated",
        "r|NL|ipv4|255.255.255.0|512|20200101|allocated",
        "r|NL|ipv4|192.0.2.999|256|20200101|allocated",
        "r|NL|ipv4|192.0.2.0|" + "9" * 5000 + "|20200101|allocated",
        "r|NL|ipv6|2001:db8::1|32|20200101|allocated",
        "r|NL|ipv6|2001:db8::|129|20200101|allocated",
        "r|NL|ipv4|192.0.2.0|256|20200101|unknown",
    ]
    assert list(parse(bad)) == []
