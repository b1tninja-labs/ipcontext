"""End to end over tiny hand-written files: load through the CLI, then look up."""

from __future__ import annotations

import gzip
import json
from ipaddress import ip_address, ip_network
from pathlib import Path

import pytest

from addratlas import enrich as enrich_module
from addratlas.cli import main
from addratlas.enrich import enrich
from addratlas.store import Store

DELEGATED = """2|ripencc|20261214|3|19830705|20261214|+0000
ripencc|NL|ipv4|192.0.2.0|256|20200102|allocated|x
ripencc|SE|ipv6|2001:db8::|32|20200102|allocated|x
"""
RISWHOIS = """% comment
64496\t192.0.2.0/24\t300
64497\t192.0.2.0/25\t12
64497\t192.0.2.128/26\t2
64497\t2001:db8:1::/48\t1
64496\t2001:db8::/32\t50
"""
VRPS = json.dumps({"roas": [{"prefix": "192.0.2.0/24", "maxLength": 24, "asn": "AS64496"}]})
ASNAMES = "64496 EXAMPLE-NET Example, NL\n64497 OTHER-NET Other, SE\n"


@pytest.fixture
def loaded(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    # Documentation addresses are not global, so the scope check is opened for them.
    real = enrich_module.scope_of
    documentation = (ip_network("192.0.2.0/24"), ip_network("2001:db8::/32"))
    monkeypatch.setattr(
        enrich_module, "scope_of", lambda a: None if any(a in n for n in documentation) else real(a)
    )
    directory = tmp_path / "data"
    for name, text in (
        ("delegated", DELEGATED),
        ("bgp", RISWHOIS),
        ("vrp", VRPS),
        ("asnames", ASNAMES),
    ):
        source = tmp_path / f"{name}.gz"
        source.write_bytes(gzip.compress(text.encode()))
        assert main(["--dir", str(directory), "load", name, str(source)]) == 0
    return directory


def test_joins_registration_route_name_and_rpki(loaded: Path) -> None:
    with Store(loaded / "addratlas.sqlite") as store:
        found = enrich(store, "192.0.2.200")
    assert found.registration is not None
    assert (found.registration.country, found.registration.registry) == ("NL", "ripencc")
    assert found.route is not None
    assert found.route.prefix == "192.0.2.0/24"
    assert [(o.asn, o.name, o.rpki) for o in found.route.origins] == [
        (64496, found.route.origins[0].name, "Valid")
    ]
    assert found.route.origins[0].name is not None
    assert found.location is None


def test_longest_prefix_wins_and_a_longer_announcement_is_invalid(loaded: Path) -> None:
    with Store(loaded / "addratlas.sqlite") as store:
        found = enrich(store, "192.0.2.1")
    assert found.route is not None
    assert found.route.prefix == "192.0.2.0/25"
    assert [(o.asn, o.rpki) for o in found.route.origins] == [(64497, "Invalid")]


def test_ipv6_and_mapped_addresses(loaded: Path, capsys: pytest.CaptureFixture[str]) -> None:
    capsys.readouterr()
    assert (
        main(["--dir", str(loaded), "lookup", "--json", "2001:db8::1", "::ffff:192.0.2.200"]) == 0
    )
    six, mapped = (json.loads(line) for line in capsys.readouterr().out.splitlines())
    assert six["route"]["origins"][0]["rpki"] == "NotFound"
    assert mapped["address"] == "192.0.2.200"


def test_private_addresses_are_not_looked_up(
    loaded: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    assert main(["--dir", str(loaded), "lookup", "10.0.0.1", "127.0.0.1"]) == 0
    out = capsys.readouterr().out
    assert "scope       private" in out
    assert "scope       loopback" in out


def test_a_bad_file_keeps_what_was_loaded(loaded: Path, tmp_path: Path) -> None:
    bad = tmp_path / "bad"
    bad.write_text("not a delegation file\n", encoding="utf-8")
    assert main(["--dir", str(loaded), "load", "delegated", str(bad)]) == 1
    with Store(loaded / "addratlas.sqlite") as store:
        assert store.datasets()["delegated"].rows == 2
        assert store.covering("delegated", ip_address("192.0.2.1"))


def test_bad_input_is_an_error_not_a_traceback(tmp_path: Path) -> None:
    assert main(["--dir", str(tmp_path), "lookup", "nonsense"]) == 2
    assert main(["--dir", str(tmp_path), "load", "nonsense", __file__]) == 1


def test_a_barely_seen_more_specific_does_not_hide_the_route(loaded: Path) -> None:
    with Store(loaded / "addratlas.sqlite") as store:
        found = enrich(store, "192.0.2.150")
        six = enrich(store, "2001:db8:1::1")
    assert found.route is not None
    assert found.route.prefix == "192.0.2.0/24"
    assert six.route is not None
    assert six.route.prefix == "2001:db8::/32"


def test_a_barely_seen_route_is_still_used_when_there_is_no_other() -> None:
    only = [(ip_network("192.0.2.0/24"), {"origins": [[64496, 1]]})]
    assert enrich_module._best_route(only) == only[0]
    assert enrich_module._best_route([]) is None
