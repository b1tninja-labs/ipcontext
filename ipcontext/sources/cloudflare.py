"""Cloudflare's published ranges: <https://www.cloudflare.com/ips-v4> and `ips-v6`, one CIDR a line.

Cloudflare does not divide them by service or Region, so the only service recorded is `EDGE`: this
project's label for "a Cloudflare proxy range". `#` comments, blank lines and anything that is not a
prefix are skipped.
"""

from __future__ import annotations

from collections.abc import Iterable, Iterator

from ipcontext.records import Record
from ipcontext.sources import _published as p

EDGE = "EDGE"


def parse(lines: Iterable[str]) -> Iterator[Record]:
    for line in lines:
        network = p.network_of(line.partition("#")[0].strip())
        if network is not None:
            yield network, {"services": [EDGE], "regions": []}
