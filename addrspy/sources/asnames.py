"""AS names from RIPE's `asn.txt`: one `<asn> <name>, <CC>` per line."""

from __future__ import annotations

from collections.abc import Iterable, Iterator
from typing import Any

_MAX_ASN = 2**32 - 1


def parse(lines: Iterable[str]) -> Iterator[tuple[int, dict[str, Any]]]:
    for line in lines:
        number, _, rest = line.strip().partition(" ")
        if not (number.isascii() and number.isdigit() and len(number) <= 10):
            continue
        asn = int(number)
        if asn > _MAX_ASN:
            continue
        name, comma, code = rest.strip().rpartition(",")
        code = code.strip()
        country: str | None = None
        if comma and len(code) == 2 and code.isascii() and code.isalpha() and code.isupper():
            name = name.strip()
            country = None if code == "ZZ" else code
        else:
            name = rest.strip()
        if name:
            yield asn, {"name": name, "country": country}
