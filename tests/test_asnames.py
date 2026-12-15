from __future__ import annotations

from addratlas.sources.asnames import parse


def test_parse() -> None:
    lines = [
        "64496 EXAMPLE-AS - Example Networks, Inc., NL\n",
        "64497 -Reserved AS-, ZZ\n",
        "64498 NO-COUNTRY\n",
        "64499 Example, Inc.\n",
    ]
    assert list(parse(lines)) == [
        (64496, {"name": "EXAMPLE-AS - Example Networks, Inc.", "country": "NL"}),
        (64497, {"name": "-Reserved AS-", "country": None}),
        (64498, {"name": "NO-COUNTRY", "country": None}),
        (64499, {"name": "Example, Inc.", "country": None}),
    ]


def test_malformed_lines_are_skipped() -> None:
    bad = ["", "AS64496 X, NL", "4294967296 X, NL", "64496", "64496 , NL", "9" * 5000 + " X"]
    assert list(parse(bad)) == []
