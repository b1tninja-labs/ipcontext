"""Download a public dataset into a cache directory, over https only.

Some URLs come from third parties (a geofeed URL is whatever an address holder wrote in a registry),
so every host is resolved and refused unless all of its addresses are public. That is checked for the
first URL and every redirect, and the built-in opener connects to the very address it checked.
Proxy environment variables are ignored: through a proxy there is no address to check.
"""

from __future__ import annotations

import contextlib
import functools
import hashlib
import http.client
import json
import os
import re
import socket
import ssl
import tempfile
import time
import urllib.request
from collections.abc import Callable, Iterable
from dataclasses import dataclass
from email.utils import parsedate_to_datetime
from ipaddress import ip_address
from pathlib import Path
from typing import IO, Any, Protocol
from urllib.error import HTTPError
from urllib.parse import urlsplit

from ipcontext import __version__

USER_AGENT = f"ipcontext/{__version__}"
DEFAULT_TIMEOUT = 60.0
DEFAULT_MAX_SECONDS = 3600.0
_CHUNK = 1 << 16

Resolver = Callable[..., Iterable[tuple[Any, ...]]]
"""The shape of `socket.getaddrinfo`."""


class Opener(Protocol):
    def open(self, fullurl: urllib.request.Request, *, timeout: float) -> Any: ...


class FetchError(OSError):
    """A URL that is refused, or a download that did not complete."""


@dataclass(frozen=True, slots=True)
class Download:
    path: Path
    last_modified: str | None
    """The server's Last-Modified header, if it sent one."""
    modified: bool
    """False when the server answered 304 and the cached copy was kept."""


def public_addresses(host: str, port: int, resolve: Resolver | None = None) -> list[str]:
    """The addresses of a host, or FetchError if any of them is not a public unicast address."""
    try:
        found = (resolve or socket.getaddrinfo)(host, port, type=socket.SOCK_STREAM)
        addresses = [str(entry[4][0]) for entry in found]
    except (OSError, UnicodeError) as exc:
        raise FetchError(f"cannot resolve {host!r}: {exc}") from exc
    if not addresses:
        raise FetchError(f"{host!r} has no address")
    for text in addresses:
        address = ip_address(text.split("%", 1)[0])
        address = getattr(address, "ipv4_mapped", None) or address
        if not address.is_global or address.is_multicast:
            raise FetchError(f"refusing {host!r}: it resolves to the non-public address {address}")
    return addresses


def check_url(url: str, resolve: Resolver | None = None) -> None:
    try:
        parts = urlsplit(url)
        port = parts.port or 443
    except ValueError as exc:
        raise FetchError(f"not a usable URL: {url!r}") from exc
    if parts.scheme != "https":
        raise FetchError(f"refusing {url!r}: only https is fetched")
    if not parts.hostname or parts.username is not None or parts.password is not None:
        raise FetchError(f"refusing {url!r}: it needs a host and no user name")
    public_addresses(parts.hostname, port, resolve)


@functools.cache
def _tls_context() -> ssl.SSLContext:
    """One for the process: each holds its own copy of the system certificate store, and a geofeed
    crawl opens thousands of connections."""
    return ssl.create_default_context()


class _PinnedConnection(http.client.HTTPSConnection):
    """Connects to an address that has just passed the check, so a second DNS answer cannot differ."""

    def __init__(self, host: str, *, resolve: Resolver | None, **kwargs: Any) -> None:
        self._tls = _tls_context()
        self._resolve = resolve
        super().__init__(host, context=self._tls, **kwargs)

    def connect(self) -> None:
        failure: OSError = FetchError(f"cannot connect to {self.host!r}")
        for address in public_addresses(self.host, self.port, self._resolve):
            try:
                raw = socket.create_connection((address, self.port), self.timeout)
            except OSError as exc:
                failure = exc
                continue
            self.sock = self._tls.wrap_socket(raw, server_hostname=self.host)
            return
        raise failure


class _PinnedHandler(urllib.request.HTTPSHandler):
    def __init__(self, resolve: Resolver | None) -> None:
        super().__init__(context=_tls_context())
        self._resolve = resolve

    def https_open(self, req: urllib.request.Request) -> http.client.HTTPResponse:
        def connection(host: str, **kwargs: Any) -> _PinnedConnection:
            return _PinnedConnection(host, resolve=self._resolve, **kwargs)

        return self.do_open(connection, req)


class CheckedRedirects(urllib.request.HTTPRedirectHandler):
    def __init__(self, resolve: Resolver | None) -> None:
        self._resolve = resolve

    def redirect_request(
        self,
        req: urllib.request.Request,
        fp: IO[bytes],
        code: int,
        msg: str,
        headers: http.client.HTTPMessage,
        newurl: str,
    ) -> urllib.request.Request | None:
        check_url(newurl, self._resolve)
        return super().redirect_request(req, fp, code, msg, headers, newurl)


def _default_opener(resolve: Resolver | None) -> Opener:
    return urllib.request.build_opener(
        urllib.request.ProxyHandler({}), _PinnedHandler(resolve), CheckedRedirects(resolve)
    )


def cache_path(url: str, cache_dir: Path | str) -> Path:
    name = re.sub(r"[^A-Za-z0-9._-]", "_", urlsplit(url).path.rsplit("/", 1)[-1])[-64:]
    digest = hashlib.sha256(url.encode()).hexdigest()[:16]
    return Path(cache_dir) / f"{digest}-{name.strip('.') or 'download'}"


def _read_meta(path: Path) -> dict[str, str]:
    try:
        meta = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {}
    if not isinstance(meta, dict):
        return {}
    return {key: value for key, value in meta.items() if isinstance(value, str)}


def freshness(headers: Any, now: float | None = None) -> float | None:
    """Seconds a response may be reused, from Cache-Control max-age or Expires (RFC 8805 section 3.4).

    max-age wins over Expires (RFC 9111 section 5.3). `no-cache` and `no-store` give 0. None means the
    server said nothing usable, and the caller's own interval applies. Expires is measured from the
    response's Date header when there is one, so a skewed local clock does not matter.
    """
    now = time.time() if now is None else now
    get_all = getattr(headers, "get_all", None)
    control = ",".join(
        (get_all("Cache-Control") if get_all else None) or [headers.get("Cache-Control", "")]
    )
    ttl: float | None = None
    for part in control.split(","):
        name, _, value = part.strip().partition("=")
        name = name.strip().lower()
        if name in ("no-cache", "no-store"):
            return 0.0
        if name == "max-age" and ttl is None:
            digits = value.strip().strip('"')
            if digits.isdigit():
                ttl = float(digits)
    if ttl is not None:
        return ttl
    expires = headers.get("Expires")
    if not expires:
        return None
    try:
        until = parsedate_to_datetime(expires).timestamp()
    except (TypeError, ValueError):
        return 0.0  # RFC 9111 section 5.3: an invalid Expires, such as "0", is already past
    start = now
    if date := headers.get("Date"):
        with contextlib.suppress(TypeError, ValueError):
            start = parsedate_to_datetime(date).timestamp()
    return max(0.0, until - start)


def _lifetime(meta: dict[str, str], reuse_for: float) -> float:
    try:
        return min(float(meta["fresh_for"]), reuse_for)
    except (KeyError, ValueError):
        return reuse_for


def download(
    url: str,
    cache_dir: Path | str,
    *,
    max_bytes: int,
    opener: Opener | None = None,
    resolve: Resolver | None = None,
    timeout: float = DEFAULT_TIMEOUT,
    max_seconds: float = DEFAULT_MAX_SECONDS,
    reuse_for: float = 0.0,
) -> Download:
    """Fetch `url` into the cache, sending the cached copy's validators so an unchanged file is not resent.

    The cached file is replaced only by a complete download no larger than `max_bytes`.
    `timeout` limits each socket operation, `max_seconds` the whole body. A copy fetched or confirmed
    less than `reuse_for` seconds ago is returned without asking the server at all. When the server
    sent Cache-Control max-age or Expires, that lifetime replaces `reuse_for` for that copy, but never
    lengthens it (a feed is refreshed at least that often).
    """
    check_url(url, resolve)
    target = cache_path(url, cache_dir)
    meta_path = target.with_name(target.name + ".meta.json")
    meta = _read_meta(meta_path) if target.is_file() else {}
    if (
        meta
        and reuse_for > 0
        and time.time() - meta_path.stat().st_mtime < _lifetime(meta, reuse_for)
    ):
        return Download(target, meta.get("last_modified"), modified=False)

    headers = {"User-Agent": USER_AGENT}
    if "etag" in meta:
        headers["If-None-Match"] = meta["etag"]
    if "last_modified" in meta:
        headers["If-Modified-Since"] = meta["last_modified"]
    request = urllib.request.Request(url, headers=headers)  # noqa: S310 - https only, checked above

    target.parent.mkdir(parents=True, exist_ok=True)
    deadline = time.monotonic() + max_seconds
    try:
        with (opener or _default_opener(resolve)).open(request, timeout=timeout) as response:
            final = response.geturl()
            if final != url:
                check_url(final, resolve)
            etag = response.headers.get("ETag")
            last_modified = response.headers.get("Last-Modified")
            ttl = freshness(response.headers)
            temporary = _save(url, response, target.parent, max_bytes, deadline)
    except HTTPError as exc:
        exc.close()
        if exc.code == 304 and meta:
            meta_path.touch()
            if (ttl := freshness(exc.headers)) is not None:
                meta["fresh_for"] = repr(ttl)
            else:
                meta.pop("fresh_for", None)
            meta_path.write_text(json.dumps(meta), encoding="utf-8")
            return Download(target, meta.get("last_modified"), modified=False)
        raise FetchError(f"{url}: HTTP {exc.code} {exc.reason}") from exc
    except FetchError:
        raise
    except (OSError, http.client.HTTPException, ValueError) as exc:
        raise FetchError(f"{url}: {exc}") from exc

    fresh = {"url": url}
    if etag:
        fresh["etag"] = etag
    if last_modified:
        fresh["last_modified"] = last_modified
    if ttl is not None:
        fresh["fresh_for"] = repr(ttl)
    try:
        # Old validators must not outlive the old file.
        meta_path.unlink(missing_ok=True)
        os.replace(temporary, target)
        meta_path.write_text(json.dumps(fresh), encoding="utf-8")
    finally:
        temporary.unlink(missing_ok=True)
    return Download(target, last_modified, modified=True)


def _save(url: str, response: Any, directory: Path, max_bytes: int, deadline: float) -> Path:
    """Stream the body to a temporary file beside the target, which is removed on any failure."""
    declared = response.headers.get("Content-Length")
    length = int(declared) if declared is not None and declared.isdigit() else None
    if length is not None and length > max_bytes:
        raise FetchError(f"{url}: {length} bytes is over the {max_bytes} byte limit")
    handle, name = tempfile.mkstemp(dir=directory, suffix=".part")
    temporary = Path(name)
    try:
        size = 0
        with os.fdopen(handle, "wb") as out:
            read = getattr(response, "read1", response.read)
            while chunk := read(_CHUNK):
                size += len(chunk)
                if size > max_bytes:
                    raise FetchError(f"{url}: over the {max_bytes} byte limit")
                if time.monotonic() > deadline:
                    raise FetchError(f"{url}: the download took too long")
                out.write(chunk)
        if length is not None and size != length:
            raise FetchError(f"{url}: got {size} of {length} bytes")
    except BaseException:
        with contextlib.suppress(OSError):
            temporary.unlink()
        raise
    return temporary
