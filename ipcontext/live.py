"""Optional lookups that ask the network about one address: reverse DNS and RDAP.

Each needs a sibling project, imported on first use. Both send the address to third parties (DNS
servers, a registry), which the rest of ipcontext does not. What comes back is untrusted text.
"""

from __future__ import annotations

import importlib
from collections.abc import Callable
from ipaddress import IPv4Address, IPv6Address, ip_address
from pathlib import Path
from typing import Any

DEFAULT_TIMEOUT = 10.0
_PTR = 12
_NOERROR, _NXDOMAIN = 0, 3


class LiveError(RuntimeError):
    """The lookup could not be made or was not answered."""


def _sibling(module: str, project: str) -> Any:
    try:
        return importlib.import_module(module)
    except ImportError as exc:
        raise LiveError(
            f"this lookup needs the sibling project {project!r}: pip install -e <path to {project}>"
        ) from exc


def _clean(value: object) -> str | None:
    if not isinstance(value, str):
        return None
    return "".join(c for c in value if c.isprintable()).strip() or None


def reverse_dns(
    address: str | IPv4Address | IPv6Address,
    *,
    via: str | None = None,
    timeout: float = DEFAULT_TIMEOUT,
    lookup: Callable[..., Any] | None = None,
) -> list[str]:
    """The PTR names of an address, empty when there are none.

    namespy resolves from the root unless `via` names a recursive server. The names are whatever
    the holder of the reverse zone published; nothing here confirms them with a forward lookup.
    """
    pointer = ip_address(address).reverse_pointer
    ask = lookup or _sibling("namespy.apps.lookup", "namespy").lookup
    try:
        result = ask(pointer, "PTR", via=via, timeout=timeout)
    except (OSError, ValueError, RuntimeError) as exc:
        raise LiveError(
            f"reverse DNS for {address} failed: {str(exc) or type(exc).__name__}"
        ) from exc
    if result.response is None:
        raise LiveError(f"reverse DNS for {address} failed: no server answered")
    rcode = int(result.response.RCODE)
    if rcode not in (_NOERROR, _NXDOMAIN):
        raise LiveError(f"reverse DNS for {address} failed: response code {rcode}")
    # A classless delegation puts CNAMEs in the answer beside the PTR records.
    names = (str(record.rdata) for record in result.records if int(record.rtype) == _PTR)
    return list(dict.fromkeys(names))


def _geofeed_link(data: dict[str, Any]) -> str | None:
    """The first https `href` of a link object whose `rel` is "geofeed".

    RFC 9877 section 2.2: the object's "links" member may hold zero or more such links, and the
    target is the HTTPS URL of the geofeed file; more than one means other languages, so the
    first is reported. A link that is not https is skipped. Nothing is fetched here, and the
    value is untrusted until fetch.py has vetted it.
    """
    links = data.get("links")
    if not isinstance(links, list):
        return None
    for link in links:
        if not isinstance(link, dict) or link.get("rel") != "geofeed":
            continue
        href = _clean(link.get("href"))
        if href and href.lower().startswith("https://"):
            return href
    return None


def rdap(
    address: str | IPv4Address | IPv6Address,
    *,
    cache_dir: Path | str | None = None,
    timeout: float = DEFAULT_TIMEOUT,
    lookup: Callable[..., Any] | None = None,
) -> dict[str, str | None]:
    """`holder`, `handle`, `country`, `range` and `geofeed` of the network holding a public address.

    `geofeed` is the operator's own feed URL when the answer carries a link of relation "geofeed"
    (RFC 9877 section 2.2), else None.

    `cache_dir` keeps the IANA bootstrap file between calls.
    """
    addr = ip_address(address)
    if not addr.is_global:
        raise LiveError(f"{addr} is not a public address: no registry holds a record for it")
    ask = lookup or _sibling("registrata.experimental.rdap", "registrata").lookup_rdap
    model = _sibling("registrata.model", "registrata")
    try:
        # A host prefix, not a bare address: registrata 0.1.0 finds no server for the latter.
        result = ask(f"{addr}/{addr.max_prefixlen}", cache_dir=cache_dir, timeout=timeout)
    except (OSError, ValueError, RuntimeError) as exc:
        raise LiveError(f"RDAP for {addr} failed: {str(exc) or type(exc).__name__}") from exc
    if not result.ok:
        raise LiveError(f"RDAP for {addr} failed: {result.error or f'HTTP {result.status}'}")

    record = model.from_rdap(result.data)
    data: dict[str, Any] = result.data if isinstance(result.data, dict) else {}
    registrant = next(
        (
            _clean(contact.get("name")) or _clean(contact.get("organization"))
            for contact in record.contacts
            if "registrant" in contact.get("roles", ())
        ),
        None,
    )
    start, end = _clean(data.get("startAddress")), _clean(data.get("endAddress"))
    return {
        "holder": registrant or _clean(data.get("name")),
        "handle": _clean(record.handle),
        "country": _clean(data.get("country")),
        "range": f"{start} - {end}" if start and end else None,
        "geofeed": _geofeed_link(data),
    }
