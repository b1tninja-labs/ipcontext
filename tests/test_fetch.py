from __future__ import annotations

import io
import json
import os
import socket
from http.client import HTTPMessage
from pathlib import Path
from typing import Any
from urllib.error import HTTPError
from urllib.request import Request

import pytest

from ipcontext import fetch

URL = "https://data.example/dir/file.txt"


def resolver(*addresses: str) -> fetch.Resolver:
    def resolve(host: str, port: int, **kwargs: Any) -> list[tuple[Any, ...]]:
        return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", (a, port)) for a in addresses]

    return resolve


PUBLIC = resolver("93.184.216.34")


class Response(io.BytesIO):
    def __init__(self, body: bytes, headers: dict[str, str] | None = None, url: str = URL) -> None:
        super().__init__(body)
        self.headers = headers or {}
        self.url = url

    def geturl(self) -> str:
        return self.url


class Opener:
    def __init__(self, *answers: Response | Exception) -> None:
        self.answers = list(answers)
        self.requests: list[Request] = []

    def open(self, fullurl: Request, *, timeout: float) -> Response:
        self.requests.append(fullurl)
        answer = self.answers.pop(0)
        if isinstance(answer, Exception):
            raise answer
        return answer


def get(tmp_path: Path, opener: Opener, **kwargs: Any) -> fetch.Download:
    kwargs.setdefault("max_bytes", 100)
    return fetch.download(URL, tmp_path, opener=opener, resolve=PUBLIC, **kwargs)


def not_modified() -> HTTPError:
    return HTTPError(URL, 304, "Not Modified", HTTPMessage(), None)


def files(path: Path) -> list[str]:
    return sorted(p.name for p in path.iterdir())


def test_download_then_conditional_request(tmp_path: Path) -> None:
    headers = {"ETag": '"v1"', "Last-Modified": "Mon, 14 Dec 2026 00:00:00 GMT"}
    opener = Opener(Response(b"one", headers), not_modified())
    first = get(tmp_path, opener)
    second = get(tmp_path, opener)
    assert first.modified
    assert not second.modified
    assert second.path.read_bytes() == b"one"
    assert second.last_modified == headers["Last-Modified"]
    sent = opener.requests
    assert sent[0].get_header("User-agent") == fetch.USER_AGENT
    assert sent[0].get_header("If-none-match") is None
    assert sent[1].get_header("If-none-match") == '"v1"'
    assert sent[1].get_header("If-modified-since") == headers["Last-Modified"]


def test_missing_cached_file_is_not_asked_for_conditionally(tmp_path: Path) -> None:
    opener = Opener(Response(b"one", {"ETag": '"v1"'}), Response(b"two"))
    get(tmp_path, opener).path.unlink()
    assert get(tmp_path, opener).path.read_bytes() == b"two"
    assert opener.requests[1].get_header("If-none-match") is None


@pytest.mark.parametrize(
    "response",
    [
        Response(b"x" * 101),
        Response(b"", {"Content-Length": "101"}),
        Response(b"short", {"Content-Length": "50"}),
    ],
    ids=["streamed-too-large", "declared-too-large", "truncated"],
)
def test_failed_download_keeps_the_old_copy(tmp_path: Path, response: Response) -> None:
    opener = Opener(Response(b"old", {"ETag": '"v1"'}), response)
    path = get(tmp_path, opener).path
    with pytest.raises(fetch.FetchError):
        get(tmp_path, opener)
    assert path.read_bytes() == b"old"
    meta = json.loads(path.with_name(path.name + ".meta.json").read_text())
    assert meta["etag"] == '"v1"'
    assert not [name for name in files(tmp_path) if name.endswith(".part")]


@pytest.mark.parametrize("code", [304, 404])
def test_http_error_without_a_cached_copy(tmp_path: Path, code: int) -> None:
    with pytest.raises(fetch.FetchError, match=str(code)):
        get(tmp_path, Opener(HTTPError(URL, code, "no", HTTPMessage(), None)))


def test_slow_body_is_abandoned(tmp_path: Path) -> None:
    with pytest.raises(fetch.FetchError, match="too long"):
        get(tmp_path, Opener(Response(b"data")), max_seconds=-1.0)
    assert files(tmp_path) == []


@pytest.mark.parametrize(
    "url",
    [
        "http://data.example/f",
        "ftp://data.example/f",
        "file:///etc/passwd",
        "https:///f",
        "https://user:pw@data.example/f",
        "https://data.example:99999/f",
    ],
)
def test_refused_urls(tmp_path: Path, url: str) -> None:
    with pytest.raises(fetch.FetchError):
        fetch.download(url, tmp_path, max_bytes=1, opener=Opener(), resolve=PUBLIC)


@pytest.mark.parametrize(
    "address",
    [
        "127.0.0.1",
        "10.1.2.3",
        "192.168.0.1",
        "169.254.169.254",
        "0.0.0.0",  # noqa: S104
        "100.64.0.1",
        "224.0.0.1",
        "::1",
        "fe80::1%3",
        "fd00::1",
        "::ffff:127.0.0.1",
    ],
)
def test_non_public_addresses_are_refused(address: str) -> None:
    with pytest.raises(fetch.FetchError, match="non-public"):
        fetch.check_url(URL, resolver("93.184.216.34", address))


def test_redirects_are_checked(tmp_path: Path) -> None:
    with pytest.raises(fetch.FetchError, match="only https"):
        get(tmp_path, Opener(Response(b"x", url="http://data.example/f")))
    handler = fetch.CheckedRedirects(resolver("10.0.0.1"))
    with pytest.raises(fetch.FetchError, match="non-public"):
        handler.redirect_request(
            Request(URL),  # noqa: S310, RUF100  (ruff versions disagree on whether this is needed)
            io.BytesIO(),
            302,
            "Found",
            HTTPMessage(),
            URL + "2",
        )


def test_the_connection_checks_the_address_it_uses(monkeypatch: pytest.MonkeyPatch) -> None:
    def connect(*args: Any, **kwargs: Any) -> None:
        raise AssertionError("must not connect")

    monkeypatch.setattr(socket, "create_connection", connect)
    connection = fetch._PinnedConnection("data.example", resolve=resolver("127.0.0.1"))
    with pytest.raises(fetch.FetchError, match="non-public"):
        connection.connect()


def test_cache_names_are_safe_and_distinct(tmp_path: Path) -> None:
    urls = [
        "https://a.example/x.csv",
        "https://b.example/x.csv",
        "https://a.example/..",
        "https://a.example/a%2F..\\b",
    ]
    paths = [fetch.cache_path(url, tmp_path) for url in urls]
    assert len(set(paths)) == len(urls)
    assert all(path.parent == tmp_path for path in paths)


def test_the_built_in_opener_connects_to_the_checked_address(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    tried: list[tuple[str, int]] = []

    def connect(address: tuple[str, int], *args: Any, **kwargs: Any) -> None:
        tried.append(address)
        raise OSError("no network in tests")

    monkeypatch.setattr(socket, "create_connection", connect)
    monkeypatch.setenv("https_proxy", "http://127.0.0.1:9")
    with pytest.raises(fetch.FetchError, match="no network in tests"):
        fetch.download(URL, tmp_path, max_bytes=1, resolve=PUBLIC)
    assert tried == [("93.184.216.34", 443)]


def test_connections_share_one_tls_context() -> None:
    first = fetch._PinnedConnection("example.net", resolve=None)
    second = fetch._PinnedConnection("example.org", resolve=None)
    assert first._tls is second._tls
    assert first._tls.check_hostname


def test_a_recent_copy_is_reused_without_a_request(tmp_path: Path) -> None:
    url = "https://example.net/geofeed.csv"
    target = fetch.cache_path(url, tmp_path)
    target.write_bytes(b"192.0.2.0/24,NL,,\n")
    target.with_name(target.name + ".meta.json").write_text('{"url": "x"}', encoding="utf-8")

    class NoRequests:
        def open(self, *args: object, **kwargs: object) -> None:
            raise AssertionError("asked the server")

    def resolve(*args: object, **kwargs: object) -> list[tuple[object, ...]]:
        return [(0, 0, 0, "", ("93.184.216.34", 443))]

    got = fetch.download(
        url, tmp_path, max_bytes=100, opener=NoRequests(), resolve=resolve, reuse_for=60
    )
    assert (got.path, got.modified) == (target, False)


def _age(path: Path, seconds: float) -> None:
    """Make the cached copy look `seconds` old, by the meta file's mtime."""
    meta = next(path.glob("*.meta.json"))
    then = meta.stat().st_mtime - seconds
    os.utime(meta, (then, then))


def test_expires_header_sets_the_refetch_time(tmp_path: Path) -> None:
    # RFC 9632 section 6 and RFC 8805 section 3.4: Cache-Control max-age beats Expires, and either
    # replaces the weekly default, but never lengthens it.
    week = 7 * 86400.0
    got = get(tmp_path, Opener(Response(b"a", {"Cache-Control": "max-age=3600"})), reuse_for=week)
    assert got.modified
    _age(tmp_path, 1800)
    again = get(tmp_path, Opener(), reuse_for=week)  # no request is made: the opener has no answers
    assert not again.modified
    _age(tmp_path, 3600)
    second = get(tmp_path, Opener(Response(b"b")), reuse_for=week)
    assert second.modified
    assert second.path.read_bytes() == b"b"
    # With no header the weekly interval is back.
    _age(tmp_path, 86400)
    assert not get(tmp_path, Opener(), reuse_for=week).modified


def test_an_expires_header_is_measured_from_the_date_header(tmp_path: Path) -> None:
    headers = {
        "Date": "Mon, 01 Jan 2029 00:00:00 GMT",
        "Expires": "Mon, 01 Jan 2029 02:00:00 GMT",
    }
    assert fetch.freshness(headers) == 7200.0
    assert fetch.freshness({"Expires": "0"}) == 0.0
    assert (
        fetch.freshness({"Expires": "Mon, 01 Jan 2029 00:00:00 GMT", "Cache-Control": "max-age=5"})
        == 5.0
    )
    assert fetch.freshness({"Cache-Control": "public, no-cache"}) == 0.0
    assert fetch.freshness({"Cache-Control": "max-age=junk"}) is None
    assert fetch.freshness({}) is None
    got = get(tmp_path, Opener(Response(b"a", headers)), reuse_for=7 * 86400.0)
    _age(tmp_path, 3600)
    assert not get(tmp_path, Opener(), reuse_for=7 * 86400.0).modified
    _age(tmp_path, 3700)
    assert got.path.is_file()
    assert get(tmp_path, Opener(Response(b"b")), reuse_for=7 * 86400.0).modified


def test_a_longer_lifetime_than_the_default_is_capped(tmp_path: Path) -> None:
    get(tmp_path, Opener(Response(b"a", {"Cache-Control": "max-age=99999999"})), reuse_for=3600)
    _age(tmp_path, 7200)
    assert get(tmp_path, Opener(Response(b"b")), reuse_for=3600).modified


def test_a_304_renews_the_lifetime(tmp_path: Path) -> None:
    get(
        tmp_path,
        Opener(Response(b"a", {"ETag": '"x"', "Cache-Control": "max-age=60"})),
        reuse_for=600,
    )
    _age(tmp_path, 120)
    assert not get(tmp_path, Opener(not_modified()), reuse_for=600).modified
    assert not get(tmp_path, Opener(), reuse_for=600).modified  # touched: fresh for another 60 s
