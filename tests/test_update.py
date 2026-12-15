from __future__ import annotations

import gzip
from collections.abc import Iterator
from ipaddress import ip_address
from pathlib import Path
from typing import Any
from urllib.request import Request

import pytest

from ipcontext import update
from ipcontext.store import Store

from .test_fetch import PUBLIC, Response

DELEGATED = b"ripencc|NL|ipv4|193.0.0.0|256|19930901|allocated\n"
BGP = b"3333\t193.0.0.0/21\t300\n"
ASNAMES = b"3333 RIPE-NCC-AS, NL\n"
VRPS = b'{"roas": [{"prefix": "193.0.0.0/21", "maxLength": 21, "asn": 3333}]}'
INETNUM = b"inetnum: 193.0.0.0 - 193.0.0.255\ngeofeed: https://feeds.example/geo.csv\n\n"
FEED = b"193.0.0.0/24,NL,NL-NH,Amsterdam\n"
DATE = "Mon, 14 Dec 2026 03:00:00 GMT"


class Web:
    """Answers by URL; anything not listed fails."""

    def __init__(self, bodies: dict[str, bytes]) -> None:
        self.bodies = bodies
        self.asked: list[str] = []

    def open(self, fullurl: Request, *, timeout: float) -> Response:
        url = fullurl.full_url
        self.asked.append(url)
        if url not in self.bodies:
            raise OSError("unreachable")
        return Response(self.bodies[url], {"Last-Modified": DATE}, url)


def bodies(name: str, body: bytes) -> dict[str, bytes]:
    return {
        url: gzip.compress(body) if url.endswith(".gz") else body
        for url in update.DATASETS[name].urls
    }


@pytest.fixture
def store() -> Iterator[Store]:
    with Store(":memory:") as opened:
        yield opened


def run(store: Store, tmp_path: Path, web: Web, names: list[str] | None = None) -> Any:
    return update.update(store, tmp_path, names, opener=web, resolve=PUBLIC)


def test_registry() -> None:
    assert update.DEFAULT_DATASETS == ("delegated", "bgp", "asnames")
    assert set(update.DATASETS) == {
        "delegated",
        "bgp",
        "asnames",
        "vrp",
        "aws",
        "azure",
        "gcp",
        "oci",
        "github",
        "cloudflare",
        "fastly",
        "tor",
        "geofeed",
        "dbip",
    }
    for dataset in update.DATASETS.values():
        assert dataset.terms
        assert all(url.startswith("https://") for url in dataset.urls)


def test_default_set(store: Store, tmp_path: Path) -> None:
    web = Web(bodies("delegated", DELEGATED) | bodies("bgp", BGP) | bodies("asnames", ASNAMES))
    results = run(store, tmp_path, web)
    assert [(r.name, r.error) for r in results] == [
        ("delegated", None),
        ("bgp", None),
        ("asnames", None),
    ]
    assert results[0].rows == 5
    assert len(web.asked) == 8
    address = ip_address("193.0.0.1")
    assert store.covering("bgp", address)
    assert store.key("asnames", 3333)
    assert store.datasets()["delegated"].data_date == "2026-12-14"


def test_vrp(store: Store, tmp_path: Path) -> None:
    [result] = run(store, tmp_path, Web(bodies("vrp", VRPS)), ["vrp"])
    assert (result.rows, result.error) == (1, None)


def test_geofeed(store: Store, tmp_path: Path) -> None:
    dumps = bodies("geofeed", b"")
    dumps[update.DATASETS["geofeed"].urls[0]] = gzip.compress(INETNUM)
    web = Web(dumps | {"https://feeds.example/geo.csv": FEED})
    [result] = run(store, tmp_path, web, ["geofeed"])
    assert (result.rows, result.error) == (1, None)
    assert store.covering("geofeed", ip_address("193.0.0.9"))[0][1]["city"] == "Amsterdam"


def test_geofeed_from_a_local_dump_ignores_a_feed_that_fails(store: Store, tmp_path: Path) -> None:
    dump = tmp_path / "inetnum"
    dump.write_bytes(
        INETNUM + b"inetnum: 194.0.0.0 - 194.0.0.255\ngeofeed: https://down.example/g.csv\n\n"
    )
    web = Web({"https://feeds.example/geo.csv": FEED})
    rows = update.load_files(
        store, "geofeed", [dump], cache_dir=tmp_path / "cache", opener=web, resolve=PUBLIC
    )
    assert rows == 1
    assert len(web.asked) == 2


def test_one_failure_does_not_stop_the_rest(store: Store, tmp_path: Path) -> None:
    results = run(store, tmp_path, Web(bodies("asnames", ASNAMES)), ["bgp", "asnames"])
    assert results[0].rows is None
    assert "unreachable" in results[0].error
    assert results[1].rows == 1


@pytest.mark.parametrize(
    "bad",
    [b"<html>maintenance</html>\n", gzip.compress(ASNAMES * 100)[:-12]],
    ids=["no-records", "truncated-gzip"],
)
def test_bad_data_keeps_what_was_loaded(store: Store, tmp_path: Path, bad: bytes) -> None:
    run(store, tmp_path, Web(bodies("asnames", ASNAMES)), ["asnames"])
    [result] = run(store, tmp_path, Web(bodies("asnames", bad)), ["asnames"])
    assert result.error
    assert store.key("asnames", 3333)


def test_one_empty_file_of_several_is_an_error(store: Store, tmp_path: Path) -> None:
    web = Web(bodies("delegated", DELEGATED) | {update.DATASETS["delegated"].urls[2]: b""})
    [result] = run(store, tmp_path, web, ["delegated"])
    assert "no records" in result.error
    assert "delegated" not in store.datasets()


def test_local_files_plain_and_gzipped(
    store: Store, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr("ipcontext.fetch.download", None)
    plain, packed = tmp_path / "a", tmp_path / "b"
    plain.write_bytes(BGP)
    packed.write_bytes(gzip.compress(b"3333\t2001:67c:2e8::/48\t300\n"))
    assert update.load_files(store, "bgp", [plain, str(packed)]) == 2
    info = store.datasets()["bgp"]
    assert info.data_date is None
    assert str(plain) in info.source
    vrps = tmp_path / "vrps.json"
    vrps.write_bytes(VRPS)
    assert update.load_files(store, "vrp", [vrps]) == 1


def test_bad_arguments(store: Store, tmp_path: Path) -> None:
    web = Web({})
    with pytest.raises(ValueError, match="unknown dataset"):
        run(store, tmp_path, web, ["delegated", "nope"])
    assert web.asked == []
    with pytest.raises(ValueError, match="unknown dataset"):
        update.load_files(store, "nope", [tmp_path])
    with pytest.raises(ValueError, match="no file"):
        update.load_files(store, "bgp", [])
    with pytest.raises(ValueError, match="cache directory"):
        update.load_files(store, "geofeed", [tmp_path])
    with pytest.raises(FileNotFoundError):
        update.load_files(store, "bgp", [tmp_path / "absent"])
