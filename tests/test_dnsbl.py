"""DNS blocklist lookups (RFC 5782): which lists an address is on, as the lists answered.

A DNSBL is asked over DNS, so this sends the address to the list's operator (RFC 5782 section 7: the
operator can read query volume from its logs). It is opt-in, zone by zone, with no default zones: the
terms of the public lists differ and restrict volume and use, and choosing for you would be choosing
terms for you.

What the answer is and is not:

* A zone is used only if it passes the RFC 5782 section 5 self-check: 127.0.0.2 is listed and 127.0.0.1
  is not. A zone that lists everything (an abandoned domain re-registered with a wildcard, section 7) or
  nothing, or does not answer, is reported as unusable and its answer is not read.
* An answer outside 127.0.0.0/8 is not a listing (sections 2.3 and 7): it may be the address of a web
  server.
* The meaning of an answer is the list's own and there is no convention (section 2.3), so it is reported
  verbatim beside the zone, never as a verdict. Not listed is "not listed on that zone as asked", not clean.
* IPv4 only. The IPv6 name form exists (section 2.4) but few lists publish it; an IPv6 address is not
  asked and says so.
"""

from __future__ import annotations

from ipaddress import ip_network
from types import SimpleNamespace
from typing import Any

import pytest

from ipcontext import enrich as enrich_module
from ipcontext import live


@pytest.fixture(autouse=True)
def documentation_addresses_are_public(monkeypatch: pytest.MonkeyPatch) -> None:
    """The documentation range (192.0.2.0/24) stands in for a public address; real private ones stay private."""
    documentation = ip_network("192.0.2.0/24")
    real_public, real_scope = live._public, enrich_module.scope_of
    del real_public
    monkeypatch.setattr(
        enrich_module, "scope_of", lambda a: None if a in documentation else real_scope(a)
    )


A = 1
NOERROR, NXDOMAIN, SERVFAIL = 0, 3, 2


def answer(*values: str, rcode: int = NOERROR) -> SimpleNamespace:
    return SimpleNamespace(
        response=SimpleNamespace(RCODE=rcode),
        records=tuple(SimpleNamespace(rtype=A, rdata=value) for value in values),
    )


def silence() -> SimpleNamespace:
    return SimpleNamespace(response=None, records=())


class Zones:
    """A stand-in for namespy: answers by name, and keeps what was asked."""

    def __init__(self, table: dict[str, Any]) -> None:
        self.table = table
        self.asked: list[tuple[str, str]] = []

    def __call__(self, name: str, rtype: str, **kwargs: Any) -> SimpleNamespace:
        self.asked.append((name, rtype))
        found = self.table.get(name, answer(rcode=NXDOMAIN))
        if isinstance(found, Exception):
            raise found
        return found  # type: ignore[no-any-return]


def good(zone: str, *, listed: dict[str, list[str]] | None = None) -> dict[str, Any]:
    """A well-formed zone: 127.0.0.2 listed, 127.0.0.1 not, plus the given listings."""
    table: dict[str, Any] = {f"2.0.0.127.{zone}": answer("127.0.0.2")}
    for address, values in (listed or {}).items():
        reversed_address = ".".join(reversed(address.split(".")))
        table[f"{reversed_address}.{zone}"] = answer(*values)
    return table


# ---- the query name --------------------------------------------------------------------------
def test_the_name_is_the_reversed_octets_then_the_zone() -> None:
    zones = Zones(good("bl.example") | good("bl.example", listed={"192.0.2.99": ["127.0.0.2"]}))
    live.dnsbl("192.0.2.99", ["bl.example"], lookup=zones)
    assert ("99.2.0.192.bl.example", "A") in zones.asked


def test_a_zone_given_with_a_trailing_dot_or_capitals_is_the_same_zone() -> None:
    zones = Zones(good("bl.example"))
    got = live.dnsbl("192.0.2.99", ["BL.Example."], lookup=zones)
    assert got[0].zone == "bl.example"
    assert ("99.2.0.192.bl.example", "A") in zones.asked


# ---- what a good zone says -------------------------------------------------------------------
def test_a_listed_address_is_reported_with_the_raw_answer() -> None:
    zones = Zones(good("bl.example", listed={"192.0.2.99": ["127.0.0.2"]}))
    [result] = live.dnsbl("192.0.2.99", ["bl.example"], lookup=zones)
    assert (result.zone, result.status, result.answers) == ("bl.example", "listed", ("127.0.0.2",))


def test_several_answers_are_all_kept_in_order_without_duplicates() -> None:
    zones = Zones(
        good("bl.example", listed={"192.0.2.99": ["127.0.1.2", "127.0.1.1", "127.0.1.2"]})
    )
    [result] = live.dnsbl("192.0.2.99", ["bl.example"], lookup=zones)
    assert result.answers == ("127.0.1.1", "127.0.1.2")


def test_an_address_the_zone_does_not_hold_is_not_listed_and_says_it_was_checked() -> None:
    [result] = live.dnsbl("192.0.2.99", ["bl.example"], lookup=Zones(good("bl.example")))
    assert (result.status, result.answers) == ("not_listed", ())


def test_several_zones_are_each_asked_and_reported_in_the_order_given() -> None:
    zones = Zones(good("a.example", listed={"192.0.2.99": ["127.0.0.2"]}) | good("b.example"))
    got = live.dnsbl("192.0.2.99", ["b.example", "a.example"], lookup=zones)
    assert [(r.zone, r.status) for r in got] == [
        ("b.example", "not_listed"),
        ("a.example", "listed"),
    ]


def test_the_same_zone_twice_is_asked_once() -> None:
    zones = Zones(good("bl.example"))
    got = live.dnsbl("192.0.2.99", ["bl.example", "BL.example."], lookup=zones)
    assert len(got) == 1


# ---- the self-check (RFC 5782 section 5) -----------------------------------------------------
def test_a_zone_that_lists_everything_is_unusable_and_its_answer_is_not_read() -> None:
    """The abandoned-domain-with-a-wildcard case from section 7: even 127.0.0.1 is listed."""
    table = {
        "2.0.0.127.bl.example": answer("127.0.0.2"),
        "1.0.0.127.bl.example": answer("127.0.0.2"),
        "99.2.0.192.bl.example": answer("127.0.0.2"),
    }
    [result] = live.dnsbl("192.0.2.99", ["bl.example"], lookup=Zones(table))
    assert result.status == "unusable"
    assert result.answers == ()
    assert "1" in (result.reason or "")


def test_a_zone_with_no_test_entry_is_unusable() -> None:
    [result] = live.dnsbl(
        "192.0.2.99", ["bl.example"], lookup=Zones({"99.2.0.192.bl.example": answer("127.0.0.2")})
    )
    assert result.status == "unusable"
    assert result.answers == ()


def test_the_self_check_asks_both_test_addresses_and_runs_before_the_real_query() -> None:
    zones = Zones(good("bl.example"))
    live.dnsbl("192.0.2.99", ["bl.example"], lookup=zones)
    names = [n for n, _ in zones.asked]
    assert names.index("2.0.0.127.bl.example") < names.index("99.2.0.192.bl.example")
    assert names.index("1.0.0.127.bl.example") < names.index("99.2.0.192.bl.example")


def test_the_self_check_is_not_repeated_for_every_address_of_one_call() -> None:
    zones = Zones(good("bl.example"))
    live.dnsbl_many(["192.0.2.1", "192.0.2.2", "192.0.2.3"], ["bl.example"], lookup=zones)
    assert [n for n, _ in zones.asked].count("2.0.0.127.bl.example") == 1


# ---- an answer that is not a listing ---------------------------------------------------------
@pytest.mark.parametrize("value", ["192.0.2.5", "10.0.0.1", "128.0.0.2", "8.8.8.8"])
def test_an_answer_outside_127_8_is_not_a_listing(value: str) -> None:
    """Section 2.3 and 7: it could be a web server's address."""
    zones = Zones(good("bl.example") | {"99.2.0.192.bl.example": answer(value)})
    [result] = live.dnsbl("192.0.2.99", ["bl.example"], lookup=zones)
    assert result.status == "unexpected"
    assert result.answers == ()


def test_a_mixed_answer_keeps_only_the_127_8_values() -> None:
    zones = Zones(good("bl.example") | {"99.2.0.192.bl.example": answer("127.0.0.4", "192.0.2.5")})
    [result] = live.dnsbl("192.0.2.99", ["bl.example"], lookup=zones)
    assert (result.status, result.answers) == ("listed", ("127.0.0.4",))


def test_answers_that_are_not_addresses_are_dropped() -> None:
    zones = Zones(
        good("bl.example") | {"99.2.0.192.bl.example": answer("127.0.0.2", "not an ip", "")}
    )
    [result] = live.dnsbl("192.0.2.99", ["bl.example"], lookup=zones)
    assert result.answers == ("127.0.0.2",)


def test_a_record_of_another_type_is_not_read_as_an_answer() -> None:
    other = SimpleNamespace(
        response=SimpleNamespace(RCODE=NOERROR),
        records=(SimpleNamespace(rtype=16, rdata="127.0.0.2"),),
    )
    zones = Zones(good("bl.example") | {"99.2.0.192.bl.example": other})
    [result] = live.dnsbl("192.0.2.99", ["bl.example"], lookup=zones)
    assert result.status == "not_listed"


# ---- failures are states, not "clean" --------------------------------------------------------
@pytest.mark.parametrize(
    "failure",
    [
        silence(),
        answer(rcode=SERVFAIL),
        TimeoutError("no reply from 203.0.113.9 /secret"),
        OSError("boom"),
    ],
    ids=["silence", "servfail", "timeout", "oserror"],
)
def test_a_zone_that_cannot_be_asked_is_unavailable_and_never_not_listed(failure: Any) -> None:
    [result] = live.dnsbl(
        "192.0.2.99", ["bl.example"], lookup=Zones({"2.0.0.127.bl.example": failure})
    )
    assert result.status == "unavailable"
    assert result.answers == ()


def test_a_failure_in_the_real_query_after_a_good_self_check_is_unavailable() -> None:
    zones = Zones(good("bl.example") | {"99.2.0.192.bl.example": TimeoutError()})
    [result] = live.dnsbl("192.0.2.99", ["bl.example"], lookup=zones)
    assert result.status == "unavailable"


def test_the_reason_is_a_closed_word_and_leaks_no_address_or_path() -> None:
    err = TimeoutError("no reply from 203.0.113.9 at /secret/resolv.conf for bl.example")
    [result] = live.dnsbl("192.0.2.99", ["bl.example"], lookup=Zones({"2.0.0.127.bl.example": err}))
    assert result.reason in {"timed out", "no answer", "failed"}
    assert "203.0.113.9" not in (result.reason or "")
    assert "secret" not in (result.reason or "")


def test_one_bad_zone_does_not_stop_the_others() -> None:
    zones = Zones(
        {"2.0.0.127.bad.example": TimeoutError()}
        | good("ok.example", listed={"192.0.2.99": ["127.0.0.2"]})
    )
    got = live.dnsbl("192.0.2.99", ["bad.example", "ok.example"], lookup=zones)
    assert [(r.zone, r.status) for r in got] == [
        ("bad.example", "unavailable"),
        ("ok.example", "listed"),
    ]


# ---- what is never asked ---------------------------------------------------------------------
def test_an_ipv6_address_is_not_asked_and_says_so() -> None:
    zones = Zones(good("bl.example"))
    [result] = live.dnsbl("2001:db8::1", ["bl.example"], lookup=zones)
    assert result.status == "not_asked"
    assert "IPv4" in (result.reason or "")
    assert zones.asked == []


NOT_PUBLIC = ["10.0.0.5", "127.0.0.1", "192.168.1.1", "169.254.1.1", "0.0.0.0", "224.0.0.1"]  # noqa: S104


@pytest.mark.parametrize("address", NOT_PUBLIC)
def test_a_non_public_address_is_never_sent(address: str) -> None:
    """A private address sent to a third party's resolver tells it about your network."""
    zones = Zones(good("bl.example"))
    [result] = live.dnsbl(address, ["bl.example"], lookup=zones)
    assert result.status == "not_asked"
    assert zones.asked == []


@pytest.mark.parametrize(
    "zone",
    [
        "",
        " ",
        "a b.example",
        "bl.example/x",
        "bl..example",
        "-bad.example",
        "x" * 64 + ".example",
        "bl.example\n",
        "127.0.0.2",
        "localhost",
    ],
)
def test_a_zone_that_is_not_a_hostname_is_refused_before_anything_is_asked(zone: str) -> None:
    zones = Zones({})
    with pytest.raises(ValueError, match="zone"):
        live.dnsbl("192.0.2.99", [zone], lookup=zones)
    assert zones.asked == []


def test_a_name_over_253_characters_is_refused_even_when_every_label_is_fine() -> None:
    """Only the total length decides: every label here is a legal 1 to 63 characters."""
    label = "a" * 62
    fits = ".".join([label, label, label, "c" * 63])  # 62*3 + 63 + 3 dots = 252
    over = fits + ".d"  # 254
    assert (len(fits), len(over)) == (252, 254)
    assert all(0 < len(part) <= 63 for part in over.split("."))
    assert live.check_zones([fits]) == [fits]
    with pytest.raises(ValueError, match="zone"):
        live.check_zones([over])


def test_no_zone_at_all_is_an_error_not_an_empty_answer() -> None:
    with pytest.raises(ValueError, match="zone"):
        live.dnsbl("192.0.2.99", [], lookup=Zones({}))


def test_too_many_zones_are_refused() -> None:
    with pytest.raises(ValueError, match="at most"):
        live.dnsbl(
            "192.0.2.99", [f"z{i}.example" for i in range(live.MAX_ZONES + 1)], lookup=Zones({})
        )


# ---- the resolver ----------------------------------------------------------------------------
def test_the_resolver_and_timeout_are_passed_on() -> None:
    seen: list[dict[str, Any]] = []

    def lookup(name: str, rtype: str, **kwargs: Any) -> SimpleNamespace:
        seen.append(kwargs)
        return answer(rcode=NXDOMAIN)

    live.dnsbl("192.0.2.99", ["bl.example"], via="192.0.2.53", timeout=3.0, lookup=lookup)
    assert seen
    assert all(k == {"via": "192.0.2.53", "timeout": 3.0} for k in seen)


# ---- the command -----------------------------------------------------------------------------
def test_the_command_says_listed_not_listed_and_unusable_in_words(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str], tmp_path: Any
) -> None:
    from ipcontext.cli import main

    table = (
        good("hit.example", listed={"192.0.2.99": ["127.0.0.4"]})
        | good("miss.example")
        | {"2.0.0.127.dead.example": silence()}
    )
    monkeypatch.setattr(live, "_resolver", lambda: Zones(table))
    assert (
        main(
            [
                "--dir",
                str(tmp_path),
                "lookup",
                "--dnsbl",
                "hit.example",
                "--dnsbl",
                "miss.example",
                "--dnsbl",
                "dead.example",
                "192.0.2.99",
            ]
        )
        == 0
    )
    out = capsys.readouterr().out
    assert "hit.example" in out
    assert "listed" in out
    assert "127.0.0.4" in out
    assert "miss.example" in out
    assert "not listed" in out
    assert "dead.example" in out
    assert "could not be asked" in out
    assert "the list's own meaning" in out, "the answer is not interpreted"


def test_the_command_sends_nothing_without_the_flag(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Any
) -> None:
    from ipcontext.cli import main

    zones = Zones({})
    monkeypatch.setattr(live, "_resolver", lambda: zones)
    main(["--dir", str(tmp_path), "lookup", "192.0.2.99"])
    assert zones.asked == []


def test_the_command_json_carries_each_zone_status_and_answers(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str], tmp_path: Any
) -> None:
    import json

    from ipcontext.cli import main

    monkeypatch.setattr(
        live, "_resolver", lambda: Zones(good("hit.example", listed={"192.0.2.99": ["127.0.0.4"]}))
    )
    main(["--dir", str(tmp_path), "lookup", "--json", "--dnsbl", "hit.example", "192.0.2.99"])
    out = json.loads(capsys.readouterr().out)
    assert out["dnsbl"] == [
        {"zone": "hit.example", "status": "listed", "answers": ["127.0.0.4"], "reason": None}
    ]


def test_a_bad_zone_on_the_command_line_is_an_error_not_a_traceback(
    capsys: pytest.CaptureFixture[str], tmp_path: Any
) -> None:
    from ipcontext.cli import main

    assert main(["--dir", str(tmp_path), "lookup", "--dnsbl", "bad zone", "192.0.2.99"]) == 2
    assert "zone" in capsys.readouterr().err


def test_a_private_address_on_the_command_line_says_it_was_not_sent(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str], tmp_path: Any
) -> None:
    from ipcontext.cli import main

    zones = Zones(good("bl.example"))
    monkeypatch.setattr(live, "_resolver", lambda: zones)
    main(["--dir", str(tmp_path), "lookup", "--dnsbl", "bl.example", "10.0.0.5"])
    assert zones.asked == []
    out = capsys.readouterr().out
    assert "nothing to look up" in out
    assert "blocklist" not in out, "no blocklist line for an address that was never sent"


def test_a_private_address_has_no_dnsbl_member_in_the_json_answer(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str], tmp_path: Any
) -> None:
    """In JSON the extras are merged into the object, so the guard shows here and not in the text."""
    import json

    from ipcontext.cli import main

    monkeypatch.setattr(live, "_resolver", lambda: Zones(good("bl.example")))
    main(
        [
            "--dir",
            str(tmp_path),
            "lookup",
            "--json",
            "--dnsbl",
            "bl.example",
            "10.0.0.5",
            "192.0.2.99",
        ]
    )
    private, public = (json.loads(line) for line in capsys.readouterr().out.splitlines())
    assert "dnsbl" not in private
    assert public["dnsbl"][0]["zone"] == "bl.example"
