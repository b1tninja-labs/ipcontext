"""The offline commands: no store, no data directory."""

from __future__ import annotations

import io
import json
from pathlib import Path

import pytest

from ipcontext import cli


def run(args: list[str], capsys: pytest.CaptureFixture[str], tmp_path: Path) -> tuple[int, str]:
    code = cli.main(["--dir", str(tmp_path / "never"), *args])
    assert not (tmp_path / "never").exists()
    return code, capsys.readouterr().out


def test_ip(capsys: pytest.CaptureFixture[str], tmp_path: Path) -> None:
    code, out = run(["ip", "--json", "192.0.2.1"], capsys, tmp_path)
    assert code == 0
    assert json.loads(out)["version"] == 4


def test_subnet_split(capsys: pytest.CaptureFixture[str], tmp_path: Path) -> None:
    code, out = run(["subnet", "--json", "192.0.2.0/24", "--split", "26"], capsys, tmp_path)
    assert code == 0
    assert len(json.loads(out)["subnets"]) == 4
    assert run(["subnet", "192.0.2.0/24", "--split", "8"], capsys, tmp_path)[0] == 2


def test_in_exit_status(capsys: pytest.CaptureFixture[str], tmp_path: Path) -> None:
    code, out = run(["in", "192.0.2.9", "192.0.2.0/24", "198.51.100.0/24"], capsys, tmp_path)
    assert (code, out.split()) == (0, ["192.0.2.0/24"])
    assert run(["in", "203.0.113.1", "192.0.2.0/24"], capsys, tmp_path)[0] == 1


def test_group_and_merge_read_stdin(
    capsys: pytest.CaptureFixture[str], tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr("sys.stdin", io.StringIO("192.0.2.1\n192.0.2.200  # a\n\n198.51.100.7\n"))
    code, out = run(["group", "--spread", "8"], capsys, tmp_path)
    assert code == 0
    assert out.splitlines()[0].startswith("192.0.2.0/24\t2")
    monkeypatch.setattr("sys.stdin", io.StringIO("192.0.2.0/25\n192.0.2.128/25\n"))
    assert run(["merge"], capsys, tmp_path)[1].split() == ["192.0.2.0/24"]


def test_a_bad_address_is_a_usage_error(capsys: pytest.CaptureFixture[str], tmp_path: Path) -> None:
    assert run(["ip", "not-an-address"], capsys, tmp_path)[0] == 2
