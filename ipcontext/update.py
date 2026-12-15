"""The datasets ipcontext knows, where each comes from, and loading them into a `Store`.

A dataset is replaced in one transaction: a download or parse that fails, or a file that yields no
records at all, leaves what was loaded before.
"""

from __future__ import annotations

import gzip
import importlib
import io
import zlib
from collections.abc import Iterable, Iterator, Mapping, Sequence
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
from datetime import UTC, date, datetime, timedelta
from email.utils import parsedate_to_datetime
from pathlib import Path
from typing import IO, Any, cast

from ipcontext import fetch
from ipcontext.store import Store

# A feed is a small CSV file on a server anyone may name: give it little room and little time.
_FEED_MAX_BYTES = 16 << 20
_FEED_TIMEOUT = 15.0
_FEED_MAX_SECONDS = 60.0
_FEED_WORKERS = 24
# RFC 9632 section 6: with no cache header saying otherwise, not more often than weekly.
_FEED_REUSE = 7 * 86400.0


@dataclass(frozen=True, slots=True)
class Dataset:
    name: str
    urls: tuple[str, ...]
    terms: str
    """One line on whose data it is and under what terms."""
    max_bytes: int
    """The largest download accepted for each URL."""
    default: bool = False
    """Whether `update` loads it when no names are given."""


@dataclass(frozen=True, slots=True)
class Result:
    name: str
    rows: int | None
    error: str | None = None
    note: str | None = None
    """Something worth telling the user about a load that worked."""


DATASETS: Mapping[str, Dataset] = {
    dataset.name: dataset
    for dataset in (
        Dataset(
            "delegated",
            (
                "https://ftp.ripe.net/pub/stats/ripencc/delegated-ripencc-extended-latest",
                "https://ftp.arin.net/pub/stats/arin/delegated-arin-extended-latest",
                "https://ftp.apnic.net/stats/apnic/delegated-apnic-extended-latest",
                "https://ftp.lacnic.net/pub/stats/lacnic/delegated-lacnic-extended-latest",
                "https://ftp.afrinic.net/pub/stats/afrinic/delegated-afrinic-extended-latest",
            ),
            "RIR delegation statistics; each registry's own terms and disclaimer apply.",
            64 << 20,
            default=True,
        ),
        Dataset(
            "bgp",
            (
                "https://www.ris.ripe.net/dumps/riswhoisdump.IPv4.gz",
                "https://www.ris.ripe.net/dumps/riswhoisdump.IPv6.gz",
            ),
            "RIPE NCC RIS (RISwhois) routing data; the RIPE NCC's RIS terms of use apply.",
            128 << 20,
            default=True,
        ),
        Dataset(
            "asnames",
            ("https://ftp.ripe.net/ripe/asnames/asn.txt",),
            "AS names compiled by the RIPE NCC from registry data; RIPE NCC and registry terms apply.",
            32 << 20,
            default=True,
        ),
        Dataset(
            "vrp",
            ("https://console.rpki-client.org/vrps.json",),
            "Validated RPKI payloads from the rpki-client console; trust anchor terms (e.g. ARIN's) apply.",
            512 << 20,
        ),
        Dataset(
            "aws",
            ("https://ip-ranges.amazonaws.com/ip-ranges.json",),
            "AWS's published IP ranges; Amazon's terms apply. They say who publishes a prefix, not who is using an address in it.",
            64 << 20,
        ),
        Dataset(
            "gcp",
            ("https://www.gstatic.com/ipranges/cloud.json",),
            "Google Cloud's published IP ranges; Google's terms apply. They say who publishes a prefix, not who uses an address in it.",
            16 << 20,
        ),
        Dataset(
            "oci",
            ("https://docs.oracle.com/iaas/tools/public_ip_ranges.json",),
            "Oracle Cloud's published IP ranges; Oracle's terms apply. They say who publishes a prefix, not who uses an address in it.",
            16 << 20,
        ),
        Dataset(
            "github",
            ("https://api.github.com/meta",),
            "GitHub's published IP ranges (api.github.com/meta); GitHub's terms apply. `actions` covers GitHub-hosted runners.",
            16 << 20,
        ),
        Dataset(
            "cloudflare",
            ("https://www.cloudflare.com/ips-v4", "https://www.cloudflare.com/ips-v6"),
            "Cloudflare's published proxy ranges; Cloudflare's terms apply. Both lists are needed.",
            1 << 20,
        ),
        Dataset(
            "fastly",
            ("https://api.fastly.com/public-ip-list",),
            "Fastly's published proxy ranges; Fastly's terms apply.",
            1 << 20,
        ),
        Dataset(
            "tor",
            ("https://check.torproject.org/torbulkexitlist",),
            "The Tor Project's exit list: an address is an exit relay as of the list's date, and relays change hourly.",
            8 << 20,
        ),
        Dataset(
            "geofeed",
            (
                "https://ftp.ripe.net/ripe/dbase/split/ripe.db.inetnum.gz",
                "https://ftp.ripe.net/ripe/dbase/split/ripe.db.inet6num.gz",
                "https://ftp.apnic.net/apnic/whois/apnic.db.inetnum.gz",
                "https://ftp.apnic.net/apnic/whois/apnic.db.inet6num.gz",
                "https://ftp.afrinic.net/pub/dbase/afrinic.db.gz",
            ),
            "Registry database dumps (each registry's database terms) and operators' own geofeed files.",
            1 << 30,
        ),
        Dataset(
            "dbip",
            ("https://download.db-ip.com/free/dbip-city-lite-{month}.csv.gz",),
            "DB-IP IP to City Lite, CC BY 4.0: show 'IP Geolocation by DB-IP' with a link to db-ip.com.",
            1 << 30,
        ),
    )
}

# How each prefix dataset is read: a JSON document (all of it, as bytes) or text lines.
_JSON = {
    "vrp": "vrps",
    "aws": "aws",
    "gcp": "gcp",
    "oci": "oci",
    "github": "github",
    "fastly": "fastly",
}
_TEXT = {"delegated": "delegated", "bgp": "riswhois", "cloudflare": "cloudflare", "tor": "tor"}

DEFAULT_DATASETS: tuple[str, ...] = tuple(name for name, d in DATASETS.items() if d.default)


def update(
    store: Store,
    cache_dir: Path | str,
    names: Iterable[str] | None = None,
    *,
    opener: fetch.Opener | None = None,
    resolve: fetch.Resolver | None = None,
) -> list[Result]:
    """Download and load each named dataset (the default set when `names` is None).

    One dataset failing does not stop the others: its `Result` carries the error.
    """
    wanted = tuple(dict.fromkeys(DEFAULT_DATASETS if names is None else names))
    datasets = [_dataset(name) for name in wanted]
    results = []
    for dataset in datasets:
        try:
            downloads = [
                _download(url, cache_dir, dataset.max_bytes, opener, resolve)
                for url in dataset.urls
            ]
            rows, note = _load(
                store,
                dataset.name,
                [d.path for d in downloads],
                source=" ".join(dataset.urls),
                data_date=_oldest_date(d.last_modified for d in downloads),
                cache_dir=cache_dir,
                opener=opener,
                resolve=resolve,
            )
        except (OSError, ValueError, EOFError, zlib.error) as exc:
            results.append(Result(dataset.name, None, str(exc) or type(exc).__name__))
        else:
            results.append(Result(dataset.name, rows, note=note))
    return results


def _download(
    url: str,
    cache_dir: Path | str,
    max_bytes: int,
    opener: fetch.Opener | None,
    resolve: fetch.Resolver | None,
    today: date | None = None,
) -> fetch.Download:
    """Download one URL. A `{month}` in it is this month, or last month before this one is out."""
    today = today or datetime.now(UTC).date()
    months = [today, today.replace(day=1) - timedelta(days=1)] if "{month}" in url else [today]
    for month in months[:-1]:
        try:
            return fetch.download(
                url.replace("{month}", f"{month:%Y-%m}"),
                cache_dir,
                max_bytes=max_bytes,
                opener=opener,
                resolve=resolve,
            )
        except fetch.FetchError as exc:
            if "HTTP 404" not in str(exc):
                raise
    return fetch.download(
        url.replace("{month}", f"{months[-1]:%Y-%m}"),
        cache_dir,
        max_bytes=max_bytes,
        opener=opener,
        resolve=resolve,
    )


def load_files(
    store: Store,
    name: str,
    paths: Sequence[Path | str],
    *,
    cache_dir: Path | str | None = None,
    opener: fetch.Opener | None = None,
    resolve: fetch.Resolver | None = None,
) -> int:
    """Load a dataset from local files, plain or gzipped, in place of its URLs.

    The files are taken together as the whole dataset. For `geofeed` they are registry dumps, and
    the feeds they name are still downloaded, which needs `cache_dir`.
    """
    _dataset(name)
    files = [Path(path) for path in paths]
    if not files:
        raise ValueError(f"no file given for {name}")
    if name == "geofeed" and cache_dir is None:
        raise ValueError("geofeed needs a cache directory for the feeds the dumps name")
    rows, _ = _load(
        store,
        name,
        files,
        source=" ".join(str(path) for path in files),
        data_date=None,
        cache_dir=cache_dir,
        opener=opener,
        resolve=resolve,
    )
    return rows


def _dataset(name: str) -> Dataset:
    try:
        return DATASETS[name]
    except KeyError:
        raise ValueError(f"unknown dataset {name!r}; known: {', '.join(DATASETS)}") from None


def _oldest_date(headers: Iterable[str | None]) -> str | None:
    """The date of the stalest file, or None unless every server dated its file."""
    dates = []
    for header in headers:
        if header is None:
            return None
        try:
            dates.append(parsedate_to_datetime(header).date().isoformat())
        except ValueError:
            return None
    return min(dates, default=None)


def _parser(module: str) -> Any:
    return importlib.import_module(f"ipcontext.sources.{module}")


def _open(path: Path) -> IO[bytes]:
    with path.open("rb") as probe:
        compressed = probe.read(2) == b"\x1f\x8b"
    return cast("IO[bytes]", gzip.open(path, "rb")) if compressed else path.open("rb")


def _lines(path: Path) -> Iterator[str]:
    with _open(path) as raw:
        yield from io.TextIOWrapper(raw, encoding="utf-8", errors="replace")


def _not_empty[T](records: Iterable[T], what: str) -> Iterator[T]:
    """Raise at the end of an empty stream, inside the store's transaction, so it rolls back."""
    empty = True
    for record in records:
        empty = False
        yield record
    if empty:
        raise ValueError(f"no records in {what}; anything loaded before is kept")


def _load(
    store: Store,
    name: str,
    paths: Sequence[Path],
    *,
    source: str,
    data_date: str | None,
    cache_dir: Path | str | None,
    opener: fetch.Opener | None,
    resolve: fetch.Resolver | None,
) -> tuple[int, str | None]:
    if name == "geofeed":
        geofeed = _parser("geofeed")
        assert cache_dir is not None  # noqa: S101 - both callers provide it
        feeds = Path(cache_dir) / "feeds"

        def feed(url: str) -> Path | None:
            try:
                return fetch.download(
                    url,
                    feeds,
                    max_bytes=_FEED_MAX_BYTES,
                    opener=opener,
                    resolve=resolve,
                    timeout=_FEED_TIMEOUT,
                    max_seconds=_FEED_MAX_SECONDS,
                    reuse_for=_FEED_REUSE,
                ).path
            except (OSError, ValueError):
                return None

        references = [ref for path in paths for ref in geofeed.references(_lines(path))]
        urls = list(dict.fromkeys(url for _, url in references if geofeed.fetchable(url)))
        with ThreadPoolExecutor(_FEED_WORKERS) as pool:
            bodies = dict(zip(urls, pool.map(feed, urls), strict=True))

        def body(url: str) -> bytes | None:
            path = bodies.get(url)
            return None if path is None else path.read_bytes()

        # Everything is fetched and parsed before the store is locked for writing.
        located = list(_not_empty(geofeed.collect(references, body), "the geofeeds"))
        got = sum(path is not None for path in bodies.values())
        rows = store.replace(name, located, source=source, data_date=data_date)
        return rows, f"{got} of {len(urls)} feeds fetched"

    if name == "asnames":
        parse = _parser("asnames").parse
        keyed = (r for path in paths for r in _not_empty(parse(_lines(path)), path.name))
        return store.replace_keys(name, keyed, source=source, data_date=data_date), None

    if name == "dbip":
        parse = _parser("dbip").parse
        ranges = (r for path in paths for r in _not_empty(parse(_lines(path)), path.name))
        return store.replace_ranges(name, ranges, source=source, data_date=data_date), None

    if name in _JSON:
        parse = _parser(_JSON[name]).parse

        def parsed(path: Path) -> Iterable[Any]:
            with _open(path) as raw:
                return cast("Iterable[Any]", parse(raw.read()))

    else:
        parse = _parser(_TEXT[name]).parse

        def parsed(path: Path) -> Iterable[Any]:
            return cast("Iterable[Any]", parse(_lines(path)))

    prefixed = (r for path in paths for r in _not_empty(parsed(path), path.name))
    return store.replace(name, prefixed, source=source, data_date=data_date), None
