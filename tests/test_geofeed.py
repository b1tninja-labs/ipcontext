from __future__ import annotations

from collections.abc import Iterable
from ipaddress import ip_network

import pytest

from ipcontext.records import Network, Record
from ipcontext.sources.geofeed import collect, parse, references

A = "https://example.com/a.csv"
B = "https://example.net/b.csv"


def net(text: str) -> Network:
    return ip_network(text)


def nets(records: Iterable[Record]) -> dict[str, str | None]:
    return {str(network): data["city"] for network, data in records}


def test_parse_fields_comments_and_addresses() -> None:
    feed = [
        "﻿# comment\r\n",
        "\r\n",
        "192.0.2.0/25,us,us-al,, # trailing\r\n",
        "192.0.2.200,US,US-AL,São Paulo,12345,future\r\n",
        "2001:db8::/32\r\n",
        "198.51.100.0/24,ZZ,,,\r\n",
    ]
    assert list(parse(feed)) == [
        (net("192.0.2.0/25"), {"country": "US", "region": "US-AL", "city": None}),
        (net("192.0.2.200/32"), {"country": "US", "region": "US-AL", "city": "São Paulo"}),
        (net("2001:db8::/32"), {"country": None, "region": None, "city": None}),
        (net("198.51.100.0/24"), {"country": None, "region": None, "city": None}),
    ]


@pytest.mark.parametrize(
    "line",
    [
        "not-a-prefix,US",
        "192.0.2.1/24,US",
        "192.0.2.0/255.255.255.0,US",
        "fe80::1%eth0,US",
        "192.0.2.0/24,USA",
        "192.0.2.0/24,US,Alabama",
        '192.0.2.0/24,US,,"a, b"',
        "192.0.2.0/24,US,,\x1b[2J",
        '192.0.2.0/24,"US',
    ],
)
def test_parse_discards(line: str) -> None:
    assert list(parse([line])) == []


def test_parse_duplicate_keeps_first(caplog: pytest.LogCaptureFixture) -> None:
    caplog.set_level("DEBUG", logger="ipcontext.sources.geofeed")
    records = list(parse(["192.0.2.0/24,US,,One", "192.0.2.0/24,US,,Two"]))
    assert nets(records) == {"192.0.2.0/24": "One"}
    assert "repeats" in caplog.text


def test_parse_within() -> None:
    feed = [
        "192.0.2.0/25,US,,in",
        "192.0.0.0/16,US,,broader",
        "198.51.100.0/24,US,,out",
        "2001:db8::/32,US,,v6",
    ]
    assert nets(parse(feed, within=net("192.0.2.0/24"))) == {"192.0.2.0/25": "in"}


DUMP = """\
# A dump header

inetnum:        192.0.2.0 - 192.0.2.191
netname:        EXAMPLE-NET
descr:          Réseau d'exemple
remarks:        Geofeed https://example.com/a.csv

inet6num:       2001:db8::/32 # example
remarks:        Geofeed https://example.com/old.csv
geofeed:        https://example.net/b.csv

inetnum:        198.51.100.0 - 198.51.100.255
remarks:        geofeed https://example.com/lower-case.csv
remarks:        Geofeed data is available on request

route:          203.0.113.0/24
geofeed:        https://example.com/route.csv

inetnum:        203.0.113.0 - 203.0.113.255
geofeed:        https://example.com/older.csv
last-modified:  2020-01-01T00:00:00Z

inetnum:        203.0.113.0 - 203.0.113.255
geofeed:        https://example.com/newer.csv
last-modified:  2021-01-01T00:00:00Z
"""


def test_references() -> None:
    assert list(references(DUMP.splitlines(keepends=True))) == [
        (net("192.0.2.0/25"), A),
        (net("192.0.2.128/26"), A),
        (net("2001:db8::/32"), B),
        (net("203.0.113.0/24"), "https://example.com/newer.csv"),
    ]


def test_collect_restricts_and_fetches_once() -> None:
    calls = []

    def fetch(url: str) -> bytes | None:
        calls.append(url)
        return b"192.0.2.0/26,US,,in\r\n203.0.113.0/24,US,,elsewhere\r\n192.0.2.128/26,US,,also\r\n"

    refs = [(net("192.0.2.0/25"), A), (net("192.0.2.128/26"), A)]
    assert nets(collect(refs, fetch)) == {"192.0.2.0/26": "in", "192.0.2.128/26": "also"}
    assert calls == [A]


@pytest.mark.parametrize("specific_feed", [b"192.0.2.0/25,PL,,specific\n", None])
def test_collect_most_specific_object_wins(specific_feed: bytes | None) -> None:
    broad = b"192.0.2.0/23,US,,wide\n192.0.2.0/29,US,,hidden\n192.0.2.0/24,US,,covered\n"
    refs = [(net("192.0.2.0/23"), A), (net("192.0.2.0/24"), B)]
    result = nets(collect(refs, {A: broad, B: specific_feed}.get))
    expected = {"192.0.3.0/24": "wide"}
    if specific_feed:
        expected["192.0.2.0/25"] = "specific"
    assert result == expected


def test_collect_cut_keeps_longest_match() -> None:
    feed = b"192.0.2.0/23,US,,wide\n192.0.2.0/24,US,,narrow\n"
    refs = [(net("192.0.2.0/23"), A), (net("192.0.2.64/26"), B), (net("192.0.3.0/26"), B)]
    assert nets(collect(refs, {A: feed}.get)) == {
        "192.0.2.0/26": "narrow",
        "192.0.2.128/25": "narrow",
        "192.0.3.64/26": "wide",
        "192.0.3.128/25": "wide",
    }


@pytest.mark.parametrize(
    "url",
    [
        "http://example.com/a.csv",
        "file:///etc/passwd",
        "https://localhost/a.csv",
        "https://127.0.0.1/a.csv",
        "https://127.1/a.csv",
        "https://2130706433/a.csv",
        "https://0x7f.0.0.1/a.csv",
        "https://10.0.0.1./a.csv",
        "https://169.254.0.1/a.csv",
        "https://[::1]/a.csv",
        "https://[::ffff:127.0.0.1]/a.csv",
        "https://[fd00::1]/a.csv",
        "https://user@example.com/a.csv",
        "https://%31%32%37.0.0.1/a.csv",
        "https://example.com:99999/a.csv",
        "https:///a.csv",
    ],
)
def test_collect_does_not_fetch(url: str) -> None:
    def fetch(url: str) -> bytes | None:
        raise AssertionError(url)

    assert list(collect([(net("192.0.2.0/24"), url)], fetch)) == []


def test_collect_caps_entries_and_refuses_non_utf8() -> None:
    refs = [(net("192.0.2.0/24"), A)]
    feed = b"192.0.2.0/32,US\n192.0.2.1/32,US\n192.0.2.2/32,US\n"
    assert len(list(collect(refs, {A: feed}.get, max_entries=2))) == 2
    assert list(collect(refs, {A: b"192.0.2.0/24,US,,\xff\n"}.get)) == []
