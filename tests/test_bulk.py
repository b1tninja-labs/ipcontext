"""Bulk tools over a small loaded store: log extraction, membership, grouping by announced prefix."""

from __future__ import annotations

import gzip
import io
import json
from collections.abc import Iterator
from ipaddress import ip_network
from pathlib import Path

import pytest

from ipcontext import bulk
from ipcontext import enrich as enrich_module
from ipcontext.cli import main
from ipcontext.enrich import Enrichment
from ipcontext.enrich import enrich as real_enrich
from ipcontext.store import Store
from tests.test_enrich import ASNAMES, DELEGATED, RISWHOIS, VRPS

LOG = """\
2026-12-19T10:20:30Z conn from 192.0.2.200:443 ok v1.2.3.4.5
GET / 192.0.2.1 "-" [2001:db8::1]:8443 and again 192.0.2.200.
10.0.0.1 -> 192.0.2.1 at 12:30:45 on 2026.12.19 sha dead:beef
"""


@pytest.fixture
def directory(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    real = enrich_module.scope_of
    documentation = (ip_network("192.0.2.0/24"), ip_network("2001:db8::/32"))
    monkeypatch.setattr(
        enrich_module, "scope_of", lambda a: None if any(a in n for n in documentation) else real(a)
    )
    monkeypatch.setattr(bulk, "scope_of", enrich_module.scope_of)
    data = tmp_path / "data"
    for name, text in (
        ("delegated", DELEGATED),
        ("bgp", RISWHOIS),
        ("vrp", VRPS),
        ("asnames", ASNAMES),
    ):
        source = tmp_path / f"{name}.gz"
        source.write_bytes(gzip.compress(text.encode()))
        assert main(["--dir", str(data), "load", name, str(source)]) == 0
    return data


@pytest.fixture
def store(directory: Path) -> Iterator[Store]:
    with Store(directory / "ipcontext.sqlite") as opened:
        yield opened


def test_extract_addresses_from_log_lines() -> None:
    found = [str(a) for a in bulk.extract_addresses(LOG)]
    assert found == ["192.0.2.200", "192.0.2.1", "2001:db8::1", "10.0.0.1"]


def test_extract_is_bounded() -> None:
    with pytest.raises(ValueError, match="distinct addresses"):
        bulk.extract_addresses("192.0.2.1 192.0.2.2 192.0.2.3", limit=2)
    with pytest.raises(ValueError, match="larger than"):
        bulk.read_inputs([], stdin=io.StringIO("x" * 11), max_bytes=10)


def test_read_inputs_bounds_files(tmp_path: Path) -> None:
    one, two = tmp_path / "a.log", tmp_path / "b.log"
    one.write_text("192.0.2.1\n")
    two.write_text("192.0.2.2\n")
    assert bulk.read_inputs([one, two]).split() == ["192.0.2.1", "192.0.2.2"]
    with pytest.raises(ValueError, match="larger than"):
        bulk.read_inputs([one, two], max_bytes=15)


def test_membership_by_country_and_asn(store: Store) -> None:
    addresses = ["192.0.2.1", "192.0.2.200", "2001:db8::1", "10.0.0.1"]
    by_country = bulk.membership(store, addresses, countries=["nl"])
    assert [(m.address, m.member) for m in by_country] == [
        ("192.0.2.1", True),
        ("192.0.2.200", True),
        ("2001:db8::1", False),
        ("10.0.0.1", False),
    ]
    assert by_country[0].matched == ("country:NL (registration)",)
    assert by_country[3].scope == "private"
    by_asn = bulk.membership(store, addresses, asns=["AS64497"])
    assert [m.member for m in by_asn] == [True, False, False, False]
    assert by_asn[0].matched == ("asn:64497",)
    either = bulk.membership(store, addresses, countries=["SE"], asns=[64496])
    assert [m.member for m in either] == [False, True, True, False]
    both = bulk.membership(store, addresses, countries=["NL"], asns=[64496], require_all=True)
    assert [m.member for m in both] == [False, True, False, False]


def test_membership_refuses_bad_criteria(store: Store) -> None:
    with pytest.raises(ValueError, match="at least one"):
        bulk.membership(store, ["192.0.2.1"])
    with pytest.raises(ValueError, match="two-letter"):
        bulk.membership(store, ["192.0.2.1"], countries=["Netherlands"])
    with pytest.raises(ValueError, match="AS number"):
        bulk.membership(store, ["192.0.2.1"], asns=["ASx"])
    with pytest.raises(ValueError, match="AS number"):
        bulk.membership(store, ["192.0.2.1"], asns=[2**32])


def test_group_announced_looks_up_once_per_prefix(
    store: Store, monkeypatch: pytest.MonkeyPatch
) -> None:
    calls: list[str] = []

    def counting(s: Store, address: object) -> Enrichment:
        calls.append(str(address))
        return real_enrich(s, address)  # type: ignore[arg-type]

    monkeypatch.setattr(bulk, "enrich", counting)
    addresses = [f"192.0.2.{n}" for n in (200, 201, 202, 150, 151)] + ["2001:db8::5", "10.0.0.1"]
    groups = bulk.group_announced(store, [*addresses, "192.0.2.200"])
    by_prefix = {g.prefix: g for g in groups}
    assert by_prefix["192.0.2.0/24"].count == 5
    assert by_prefix["2001:db8::/32"].count == 1
    assert by_prefix[None].scope == "private"
    assert len(calls) == 2  # one per announced prefix; the private one is not looked up
    assert groups[0].prefix == "192.0.2.0/24"
    route = by_prefix["192.0.2.0/24"].enrichment
    assert route is not None
    assert route.route is not None
    assert route.route.origins[0].asn == 64496


def test_render_formats() -> None:
    rows = [{"a": "x", "b": 1}, {"a": "yy,z", "b": 22}]
    assert bulk.render(rows, "csv").splitlines() == ["a,b", "x,1", '"yy,z",22']
    assert json.loads(bulk.render(rows, "json")) == rows
    table = bulk.render(rows, "table").splitlines()
    assert table[0].split() == ["a", "b"]
    assert len(table) == 3
    assert bulk.render([], "table") == "" == bulk.render([], "csv")
    with pytest.raises(ValueError, match="unknown format"):
        bulk.render(rows, "xml")


def test_cli_members_reads_stdin(
    directory: Path, capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr("sys.stdin", io.StringIO(LOG))
    code = main(
        ["--dir", str(directory), "members", "--country", "NL", "--only", "--format", "json"]
    )
    assert code == 0
    rows = json.loads(capsys.readouterr().out)
    assert [r["address"] for r in rows] == ["192.0.2.200", "192.0.2.1"]


def test_cli_announced_and_scan_from_a_file(
    directory: Path, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    log = tmp_path / "access.log"
    log.write_text(LOG, encoding="utf-8")
    assert main(["--dir", str(directory), "announced", str(log), "--format", "csv"]) == 0
    lines = capsys.readouterr().out.splitlines()
    assert lines[0] == "prefix,count,asn,scope"
    assert lines[1:] == [
        "192.0.2.0/24,1,AS64496,",
        "192.0.2.0/25,1,AS64497,",
        "2001:db8::/32,1,AS64496,",
        ",1,,private",
    ]
    assert main(["--dir", str(directory), "scan", str(log), "--format", "table"]) == 0
    assert "192.0.2.200" in capsys.readouterr().out


def test_cli_bulk_never_creates_the_directory_and_bounds_input(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    never = tmp_path / "never"
    monkeypatch.setattr("sys.stdin", io.StringIO("192.0.2.1\n"))
    assert main(["--dir", str(never), "scan"]) == 1
    assert not never.exists()
    monkeypatch.setattr("sys.stdin", io.StringIO("192.0.2.1 " * 10))
    assert main(["--dir", str(never), "scan", "--max-bytes", "5"]) == 2
    assert not never.exists()
    assert "larger than" in capsys.readouterr().err
    monkeypatch.setattr("sys.stdin", io.StringIO("192.0.2.1\n"))
    assert main(["--dir", str(never), "members"]) == 1
    assert not never.exists()
