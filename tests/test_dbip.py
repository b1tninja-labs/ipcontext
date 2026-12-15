"""DB-IP Lite rows, range lookup and the month in its URL."""

from __future__ import annotations

from datetime import date
from pathlib import Path
from typing import Any

import pytest

from addratlas import fetch, update
from addratlas.enrich import Enrichment, enrich
from addratlas.sources import dbip, geofeed
from addratlas.store import Store

CSV = [
    "1.0.0.0,1.0.0.255,OC,AU,Queensland,South Brisbane,-27.47,153.02",
    "1.0.1.0,1.0.3.255,AS,CN,Fujian,Fuzhou,26.07,119.30",
    "1.0.8.0,1.0.8.255,ZZ,ZZ,,,0,0",
    "2001:200::,2001:200:ffff:ffff:ffff:ffff:ffff:ffff,AS,JP,Tokyo,Tokyo,35.69,139.69",
    "bad,row",
    "1.0.9.9,1.0.9.0,AS,JP,,,x,999",
]


def found(tmp_path: Path, address: str) -> Enrichment:
    with Store(tmp_path / "s.sqlite") as store:
        store.replace_ranges("dbip", dbip.parse(CSV), source="test")
        return enrich(store, address)


@pytest.mark.parametrize(
    ("address", "city"),
    [("1.0.0.0", "South Brisbane"), ("1.0.3.255", "Fuzhou"), ("2001:200::1", "Tokyo")],
)
def test_range_lookup(tmp_path: Path, address: str, city: str) -> None:
    estimate = found(tmp_path, address).estimate
    assert estimate is not None
    assert estimate.city == city
    assert "db-ip.com" in estimate.attribution


@pytest.mark.parametrize("address", ["0.255.255.255", "1.0.4.0", "1.0.8.1", "2001:201::"])
def test_gaps_and_unknown_ranges_give_nothing(tmp_path: Path, address: str) -> None:
    assert found(tmp_path, address).estimate is None


@pytest.mark.parametrize(
    ("published", "wanted"),
    [({"2026-12"}, ["2026-12"]), ({"2026-11"}, ["2026-12", "2026-11"])],
)
def test_month_falls_back_to_the_previous_one(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, published: set[str], wanted: list[str]
) -> None:
    asked: list[str] = []

    def download(url: str, cache_dir: Any, **kwargs: Any) -> str:
        asked.append(url)
        if url not in published:
            raise fetch.FetchError(f"{url}: HTTP 404 Not Found")
        return url

    monkeypatch.setattr(fetch, "download", download)
    update._download("{month}", tmp_path, 1, None, None, today=date(2026, 12, 3))
    assert asked == wanted


def test_a_geofeed_object_with_other_bytes_in_it_is_still_read() -> None:
    dump = [
        "inetnum: 192.0.2.0 - 192.0.2.255",
        "descr: Z\u00fcrich \ufffd",
        "geofeed: https://example.net/geofeed.csv",
        "",
    ]
    assert [(str(n), u) for n, u in geofeed.references(dump)] == [
        ("192.0.2.0/24", "https://example.net/geofeed.csv")
    ]
