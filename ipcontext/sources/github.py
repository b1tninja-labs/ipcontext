"""GitHub's published ranges: <https://api.github.com/meta>.

An object whose list members that hold CIDR strings (`hooks`, `web`, `api`, `git`, `packages`, `pages`,
`actions`, `codespaces`, `copilot` and others) are ranges, the member name being the purpose. Members that
are not lists of ranges (`domains`, key fingerprints, a boolean) are ignored. It says who publishes a
prefix, not who is using an address in it: `actions` covers GitHub-hosted runners.
"""

from __future__ import annotations

from collections.abc import Iterator

from ipcontext.records import Record
from ipcontext.sources import _published as p


def parse(data: bytes) -> Iterator[Record]:
    document = p.load(data, "GitHub meta")
    if not isinstance(document, dict):
        raise ValueError("GitHub meta JSON is not an object")
    table: p.Merged = {}
    for purpose, members in document.items():
        if isinstance(members, list):
            for member in members:
                p.add(table, p.network_of(member), {purpose}, set())
    yield from p.records(table, "GitHub meta JSON")
