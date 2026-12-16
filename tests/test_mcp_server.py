"""The MCP server's tools, tested without the `mcp` package except where it is importable."""

from __future__ import annotations

import asyncio
import gzip
import sys
from collections.abc import Callable
from ipaddress import ip_network
from pathlib import Path
from typing import Any

import pytest

from ipcontext import enrich as enrich_module
from ipcontext import live, mcp_server
from ipcontext.cli import main as cli_main
from ipcontext.mcp_server import MAX_ADDRESSES, Lookups, McpUnavailableError

DELEGATED = """2|ripencc|20261214|1|19830705|20261214|+0000
ripencc|NL|ipv4|192.0.2.0|256|20200102|allocated|x
"""
RISWHOIS = "64496\t192.0.2.0/24\t300\n"
ASNAMES = "64496 EXAMPLE-NET Example, NL\n"


@pytest.fixture
def loaded(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    real = enrich_module.scope_of
    documentation = ip_network("192.0.2.0/24")
    monkeypatch.setattr(
        enrich_module, "scope_of", lambda a: None if a in documentation else real(a)
    )
    directory = tmp_path / "data"
    for name, text in (("delegated", DELEGATED), ("bgp", RISWHOIS), ("asnames", ASNAMES)):
        source = tmp_path / f"{name}.gz"
        source.write_bytes(gzip.compress(text.encode()))
        assert cli_main(["--dir", str(directory), "load", name, str(source)]) == 0
    return directory


class FakeServer:
    """Records what `register` hands to the SDK's `tool` decorator."""

    def __init__(self) -> None:
        self.tools: dict[str, tuple[Callable[..., Any], str]] = {}

    def tool(self, *, name: str, description: str) -> Callable[[Callable[..., Any]], Any]:
        def add(function: Callable[..., Any]) -> Callable[..., Any]:
            self.tools[name] = (function, description)
            return function

        return add


def test_tools_listed(loaded: Path) -> None:
    server = FakeServer()
    mcp_server.register(server, Lookups(loaded))
    assert set(server.tools) == {"lookup", "lookup_many"} | {n for n, _, _ in mcp_server.PURE_TOOLS}
    for name in ("lookup", "lookup_many"):
        description = server.tools[name][1]
        assert "untrusted" in description
        assert "Offline" in description


def test_pure_tools_answer_without_a_store() -> None:
    by_name = {name: function for name, function, _ in mcp_server.PURE_TOOLS}
    assert by_name["ip_info"]("192.0.2.1")["version"] == 4
    assert by_name["in_set"]("192.0.2.9", ["192.0.2.0/24", "198.51.100.0/24"]) == ["192.0.2.0/24"]
    assert by_name["merge"](["192.0.2.0/25", "192.0.2.128/25"]) == ["192.0.2.0/24"]
    assert by_name["group"](["192.0.2.1", "192.0.2.200"])[0]["count"] == 2
    with pytest.raises(ValueError, match="at most"):
        by_name["merge"](["192.0.2.0/32"] * (mcp_server.MAX_ITEMS + 1))


def test_extra_tools_hook(loaded: Path) -> None:
    server = FakeServer()
    mcp_server.register(server, Lookups(loaded), [("ip", lambda _address: {}, "pure tool")])
    assert "ip" in server.tools


def test_lookup_answers_from_the_store(loaded: Path) -> None:
    answer = Lookups(loaded).lookup(" 192.0.2.7 ")
    assert answer["address"] == "192.0.2.7"
    assert answer["registration"]["country"] == "NL"
    assert answer["route"]["origins"][0]["name"].startswith("EXAMPLE-NET")
    assert "reverse_dns" not in answer
    assert "rdap" not in answer


def test_lookup_rejects_a_bad_address(loaded: Path) -> None:
    with pytest.raises(ValueError, match="does not appear"):
        Lookups(loaded).lookup("not-an-address")


def test_lookup_many_reports_each_bad_address(loaded: Path) -> None:
    results = Lookups(loaded).lookup_many(["192.0.2.7", "nope", "10.0.0.1"])["results"]
    assert results[0]["registration"]["registry"] == "ripencc"
    assert results[1]["address"] == "nope"
    assert "error" in results[1]
    assert results[2]["scope"] == "private"


def test_lookup_many_is_bounded(loaded: Path) -> None:
    with pytest.raises(ValueError, match="at most"):
        Lookups(loaded).lookup_many(["192.0.2.1"] * (MAX_ADDRESSES + 1))


def test_a_missing_store_is_an_error_and_is_not_created(tmp_path: Path) -> None:
    with pytest.raises(FileNotFoundError):
        Lookups(tmp_path).lookup("192.0.2.1")
    assert not (tmp_path / "ipcontext.sqlite").exists()


def test_no_network_unless_started_with_the_flags(
    loaded: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    def boom(*args: object, **kwargs: object) -> None:
        raise AssertionError("network lookup attempted")

    monkeypatch.setattr(live, "reverse_dns", boom)
    monkeypatch.setattr(live, "rdap", boom)
    assert "registration" in Lookups(loaded).lookup("192.0.2.7")


def test_live_lookups_run_only_when_asked_and_failures_sit_beside_the_answer(
    loaded: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(live, "reverse_dns", lambda _address, via=None: [f"host.{via}"])

    def failing(address: str, **kwargs: object) -> dict[str, str | None]:
        raise live.LiveError("no registry")

    monkeypatch.setattr(live, "rdap", failing)
    answer = Lookups(loaded, rdns=True, rdap=True, dns_server="1.1.1.1").lookup("192.0.2.7")
    assert answer["reverse_dns"] == ["host.1.1.1.1"]
    assert answer["rdap_error"] == "no registry"
    # An address with a scope has nothing to ask a third party about.
    assert "reverse_dns" not in Lookups(loaded, rdns=True).lookup("10.0.0.1")


def test_main_without_the_sdk_exits_with_a_hint(
    loaded: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    for name in ("mcp", "mcp.server", "mcp.server.mcpserver", "mcp.server.fastmcp"):
        monkeypatch.setitem(sys.modules, name, None)
    with pytest.raises(McpUnavailableError):
        mcp_server.build_server(Lookups(loaded))
    assert mcp_server.main(["--dir", str(loaded)]) == 2
    assert "ipcontext[mcp]" in capsys.readouterr().err


def test_real_sdk_lists_and_calls_the_tools(loaded: Path) -> None:
    pytest.importorskip("mcp")
    server = mcp_server.build_server(Lookups(loaded))

    async def run() -> tuple[list[str], Any]:
        tools = await server.list_tools()
        result = await server.call_tool("lookup", {"address": "192.0.2.7"})
        return [t.name for t in tools], result

    names, result = asyncio.run(run())
    assert {"lookup", "lookup_many", "ip_info", "merge"} <= set(names)
    assert "EXAMPLE-NET" in str(result)
