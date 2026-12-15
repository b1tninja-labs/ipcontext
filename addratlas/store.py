"""A SQLite store of prefix-keyed datasets with longest-prefix match."""

from __future__ import annotations

import json
import sqlite3
from collections.abc import Iterable
from dataclasses import dataclass
from datetime import UTC, datetime
from ipaddress import IPv4Address, IPv6Address, ip_address, ip_network
from pathlib import Path
from typing import Any

from addratlas.records import Network, RangeRecord, Record

_SCHEMA = """
CREATE TABLE IF NOT EXISTS prefixes (dataset TEXT, family INTEGER, plen INTEGER, net BLOB, data TEXT);
CREATE INDEX IF NOT EXISTS prefixes_key ON prefixes (dataset, family, plen, net);
CREATE TABLE IF NOT EXISTS ranges (dataset TEXT, family INTEGER, first BLOB, last BLOB, data TEXT);
CREATE INDEX IF NOT EXISTS ranges_key ON ranges (dataset, family, first);
CREATE TABLE IF NOT EXISTS keys (dataset TEXT, key INTEGER, data TEXT, PRIMARY KEY (dataset, key));
CREATE TABLE IF NOT EXISTS datasets (dataset TEXT PRIMARY KEY, source TEXT, data_date TEXT, loaded_at TEXT, rows INTEGER);
"""


@dataclass(frozen=True, slots=True)
class DatasetInfo:
    dataset: str
    source: str
    data_date: str | None
    loaded_at: str
    rows: int


class Store:
    def __init__(self, path: Path | str) -> None:
        self._db = sqlite3.connect(path)
        self._db.executescript(_SCHEMA)
        self._lengths: dict[tuple[str, int], tuple[int, ...]] = {}

    def close(self) -> None:
        self._db.close()

    def __enter__(self) -> Store:
        return self

    def __exit__(self, *exc: object) -> None:
        self.close()

    def replace(
        self, dataset: str, records: Iterable[Record], *, source: str, data_date: str | None = None
    ) -> int:
        """Replace a dataset in one transaction: a parser that raises leaves the old data in place."""
        count = 0

        def rows() -> Iterable[tuple[str, int, int, bytes, str]]:
            nonlocal count
            for network, data in records:
                count += 1
                yield (
                    dataset,
                    network.version,
                    network.prefixlen,
                    network.network_address.packed,
                    json.dumps(data),
                )

        with self._db:
            self._db.execute("DELETE FROM prefixes WHERE dataset = ?", (dataset,))
            self._db.executemany("INSERT INTO prefixes VALUES (?, ?, ?, ?, ?)", rows())
            self._record(dataset, source, data_date, count)
        self._lengths.clear()
        return count

    def replace_ranges(
        self,
        dataset: str,
        records: Iterable[RangeRecord],
        *,
        source: str,
        data_date: str | None = None,
    ) -> int:
        """Replace a dataset of non-overlapping address ranges, in one transaction."""
        count = 0

        def rows() -> Iterable[tuple[str, int, bytes, bytes, str]]:
            nonlocal count
            for first, last, data in records:
                count += 1
                yield dataset, first.version, first.packed, last.packed, json.dumps(data)

        with self._db:
            self._db.execute("DELETE FROM ranges WHERE dataset = ?", (dataset,))
            self._db.executemany("INSERT INTO ranges VALUES (?, ?, ?, ?, ?)", rows())
            self._record(dataset, source, data_date, count)
        return count

    def range_of(self, dataset: str, address: IPv4Address | IPv6Address) -> RangeRecord | None:
        """The range holding the address. Ranges of a dataset must not overlap."""
        row = self._db.execute(
            "SELECT first, last, data FROM ranges WHERE dataset = ? AND family = ? AND first <= ?"
            " ORDER BY first DESC LIMIT 1",
            (dataset, address.version, address.packed),
        ).fetchone()
        if row is None or row[1] < address.packed:
            return None
        return ip_address(row[0]), ip_address(row[1]), json.loads(row[2])

    def replace_keys(
        self,
        dataset: str,
        records: Iterable[tuple[int, dict[str, Any]]],
        *,
        source: str,
        data_date: str | None = None,
    ) -> int:
        with self._db:
            self._db.execute("DELETE FROM keys WHERE dataset = ?", (dataset,))
            self._db.executemany(
                "INSERT OR REPLACE INTO keys VALUES (?, ?, ?)",
                ((dataset, key, json.dumps(data)) for key, data in records),
            )
            (count,) = self._db.execute(
                "SELECT COUNT(*) FROM keys WHERE dataset = ?", (dataset,)
            ).fetchone()
            self._record(dataset, source, data_date, count)
        return int(count)

    def _record(self, dataset: str, source: str, data_date: str | None, rows: int) -> None:
        loaded = datetime.now(UTC).isoformat(timespec="seconds")
        self._db.execute(
            "INSERT OR REPLACE INTO datasets VALUES (?, ?, ?, ?, ?)",
            (dataset, source, data_date, loaded, rows),
        )

    def covering(self, dataset: str, address: IPv4Address | IPv6Address) -> list[Record]:
        """Every entry whose prefix holds the address, most specific first."""
        family = address.version
        lengths = self._lengths.get((dataset, family))
        if lengths is None:
            found = self._db.execute(
                "SELECT DISTINCT plen FROM prefixes WHERE dataset = ? AND family = ? ORDER BY plen DESC",
                (dataset, family),
            )
            lengths = self._lengths[(dataset, family)] = tuple(row[0] for row in found)
        result: list[Record] = []
        for plen in lengths:
            network: Network = ip_network((address, plen), strict=False)
            for (data,) in self._db.execute(
                "SELECT data FROM prefixes WHERE dataset = ? AND family = ? AND plen = ? AND net = ?",
                (dataset, family, plen, network.network_address.packed),
            ):
                result.append((network, json.loads(data)))
        return result

    def key(self, dataset: str, key: int) -> dict[str, Any] | None:
        row = self._db.execute(
            "SELECT data FROM keys WHERE dataset = ? AND key = ?", (dataset, key)
        ).fetchone()
        return None if row is None else json.loads(row[0])

    def datasets(self) -> dict[str, DatasetInfo]:
        return {
            row[0]: DatasetInfo(*row)
            for row in self._db.execute("SELECT * FROM datasets ORDER BY dataset")
        }
