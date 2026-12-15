"""DB-IP's "IP to City Lite" CSV: an estimate of where each address range is used.

Columns: first, last, continent, country, region, city, latitude, longitude. The file has no header.
The data is (c) DB-IP.com under CC BY 4.0, which requires attribution wherever it is shown.
"""

from __future__ import annotations

import csv
import math
from collections.abc import Iterable, Iterator
from ipaddress import ip_address

from ipcontext.records import RangeRecord

ATTRIBUTION = "IP Geolocation by DB-IP (https://db-ip.com), CC BY 4.0"


def _text(value: str) -> str | None:
    return "".join(c for c in value if c.isprintable()).strip() or None


def _degrees(value: str, limit: float) -> float | None:
    try:
        number = float(value)
    except ValueError:
        return None
    return number if math.isfinite(number) and abs(number) <= limit else None


def parse(lines: Iterable[str]) -> Iterator[RangeRecord]:
    """Ranges with a known country. Malformed rows and unknown (`ZZ`) ranges are skipped."""
    for row in csv.reader(lines):
        if len(row) != 8:
            continue
        try:
            first, last = ip_address(row[0]), ip_address(row[1])
        except ValueError:
            continue
        country = row[3].upper()
        if first.version != last.version or first.packed > last.packed:
            continue
        if len(country) != 2 or not country.isalpha() or country == "ZZ":
            continue
        yield (
            first,
            last,
            {
                "country": country,
                "region": _text(row[4]),
                "city": _text(row[5]),
                "latitude": _degrees(row[6], 90),
                "longitude": _degrees(row[7], 180),
            },
        )
