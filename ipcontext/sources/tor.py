"""The Tor Project's published exit list: <https://check.torproject.org/torbulkexitlist>, one address a line.

Each address becomes a host prefix. The list says an address is an exit relay as of its date; relays come
and go, so it says nothing about the address before or after. `#` comments, blanks, prefixes and anything
that is not a bare address are skipped.
"""

from __future__ import annotations

from collections.abc import Iterable, Iterator
from ipaddress import ip_address, ip_network

from ipcontext.records import Record


def parse(lines: Iterable[str]) -> Iterator[Record]:
    for line in lines:
        text = line.partition("#")[0].strip()
        if not text or "/" in text or "%" in text:
            continue
        try:
            address = ip_address(text)
        except ValueError:
            continue
        yield ip_network(address), {"role": "exit"}
