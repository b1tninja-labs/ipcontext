from __future__ import annotations

import sys
from types import SimpleNamespace
from typing import Any

import pytest

from ipcontext import live


def ptr_result(*records: tuple[int, str], rcode: int = 0) -> SimpleNamespace:
    return SimpleNamespace(
        response=SimpleNamespace(RCODE=rcode),
        records=tuple(SimpleNamespace(rtype=t, rdata=name) for t, name in records),
    )


@pytest.mark.parametrize(
    ("address", "name"),
    [
        ("193.0.6.139", "139.6.0.193.in-addr.arpa"),
        ("2001:db8::1", "1." + "0." * 23 + "8.b.d.0.1.0.0.2.ip6.arpa"),
    ],
)
def test_reverse_dns(address: str, name: str) -> None:
    asked: list[Any] = []

    def lookup(*args: Any, **kwargs: Any) -> SimpleNamespace:
        asked.append((args, kwargs))
        return ptr_result((5, "alias.example"), (12, "www.example"), (12, "www.example"))

    assert live.reverse_dns(address, lookup=lookup) == ["www.example"]
    assert asked == [((name, "PTR"), {"via": None, "timeout": live.DEFAULT_TIMEOUT})]


def test_reverse_dns_no_such_name() -> None:
    assert live.reverse_dns("193.0.6.1", lookup=lambda *_, **__: ptr_result(rcode=3)) == []


@pytest.mark.parametrize(
    "answer",
    [ptr_result(rcode=2), SimpleNamespace(response=None, records=()), TimeoutError()],
    ids=["servfail", "silence", "timeout"],
)
def test_reverse_dns_failure(answer: Any) -> None:
    def lookup(*args: Any, **kwargs: Any) -> Any:
        if isinstance(answer, Exception):
            raise answer
        return answer

    with pytest.raises(live.LiveError):
        live.reverse_dns("193.0.6.1", lookup=lookup)


def rdap_result(data: dict[str, Any], ok: bool = True) -> SimpleNamespace:
    return SimpleNamespace(ok=ok, data=data, error=None if ok else "refused", status=200)


def test_rdap() -> None:
    body = {
        "objectClassName": "ip network",
        "handle": "193.0.0.0 - 193.0.7.255",
        "name": "RIPE-NCC",
        "country": "NL",
        "startAddress": "193.0.0.0",
        "endAddress": "193.0.7.255",
        "entities": [
            {"roles": ["abuse"], "vcardArray": ["vcard", [["fn", {}, "text", "Abuse Desk"]]]},
            {
                "roles": ["registrant"],
                "vcardArray": ["vcard", [["fn", {}, "text", "Example\x1b Org"]]],
            },
        ],
    }
    assert live.rdap("193.0.6.139", lookup=lambda *_, **__: rdap_result(body)) == {
        "holder": "Example Org",
        "handle": "193.0.0.0 - 193.0.7.255",
        "country": "NL",
        "range": "193.0.0.0 - 193.0.7.255",
        "geofeed": None,
    }


def test_rdap_without_a_registrant_uses_the_network_name() -> None:
    found = live.rdap("193.0.6.139", lookup=lambda *_, **__: rdap_result({"name": "NET"}))
    assert found == {
        "holder": "NET",
        "handle": None,
        "country": None,
        "range": None,
        "geofeed": None,
    }


def test_rdap_failures() -> None:
    with pytest.raises(live.LiveError, match="refused"):
        live.rdap("193.0.6.139", lookup=lambda *_, **__: rdap_result({}, ok=False))
    with pytest.raises(live.LiveError, match="not a public"):
        live.rdap("10.0.0.1", lookup=lambda *_, **__: pytest.fail("must not ask"))


@pytest.mark.parametrize(
    ("call", "module", "project"),
    [
        (live.reverse_dns, "namespy.apps.lookup", "namespy"),
        (live.rdap, "registrata.experimental.rdap", "registrata"),
    ],
)
def test_missing_sibling(
    monkeypatch: pytest.MonkeyPatch, call: Any, module: str, project: str
) -> None:
    monkeypatch.setitem(sys.modules, module, None)
    with pytest.raises(live.LiveError, match=project):
        call("193.0.6.139")


def test_a_timeout_with_no_message_is_still_named() -> None:
    def slow(*args: object, **kwargs: object) -> None:
        raise TimeoutError

    with pytest.raises(live.LiveError, match="TimeoutError"):
        live.reverse_dns("192.0.2.1", lookup=slow)


def test_rdap_asks_for_a_host_prefix() -> None:
    asked: list[str] = []

    def lookup(resource: str, **kwargs: object) -> SimpleNamespace:
        asked.append(resource)
        return rdap_result({}, ok=False)

    for address in ("193.0.6.139", "2001:67c:2e8::1"):
        with pytest.raises(live.LiveError):
            live.rdap(address, lookup=lookup)
    assert asked == ["193.0.6.139/32", "2001:67c:2e8::1/128"]


def test_rdap_geofeed_link() -> None:
    # Shape of the RFC 9877 section 2.4 example.
    body = {
        "objectClassName": "ip network",
        "name": "NET-RTR-1",
        "rdapConformance": ["rdap_level_0", "geofeed1"],
        "links": [
            {"value": "x", "rel": "self", "href": "https://example.net/ip/2001:db8::/48"},
            {
                "value": "x",
                "rel": "geofeed",
                "href": "https://example.com/geofeed",
                "type": "application/geofeed+csv",
            },
        ],
    }
    found = live.rdap("2001:67c:2e8::1", lookup=lambda *_, **__: rdap_result(body))
    assert found["geofeed"] == "https://example.com/geofeed"


@pytest.mark.parametrize(
    "links",
    [
        None,
        "geofeed",
        [],
        ["geofeed", 3],
        [{"rel": "self", "href": "https://example.com/a"}],
        [{"rel": "geofeed", "href": "http://example.com/geofeed"}],
        [{"rel": "geofeed", "href": "ftp://example.com/geofeed"}],
        [{"rel": "geofeed"}],
        [{"rel": "geofeed", "href": 7}],
    ],
)
def test_rdap_without_a_usable_geofeed_link(links: Any) -> None:
    body = {"name": "NET", "links": links}
    assert live.rdap("193.0.6.139", lookup=lambda *_, **__: rdap_result(body))["geofeed"] is None


def test_rdap_geofeed_link_skips_http_and_takes_the_first_https() -> None:
    body = {
        "links": [
            {"rel": "geofeed", "href": "http://example.com/plain"},
            {"rel": "geofeed", "href": "https://example.com/en", "hreflang": "en"},
            {"rel": "geofeed", "href": "https://example.com/fr", "hreflang": "fr"},
        ]
    }
    found = live.rdap("193.0.6.139", lookup=lambda *_, **__: rdap_result(body))
    assert found["geofeed"] == "https://example.com/en"
