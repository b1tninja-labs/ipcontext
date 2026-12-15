from __future__ import annotations

import json
from ipaddress import ip_network

import pytest

from ipcontext.sources.vrps import parse


def test_parse() -> None:
    roas = [
        {"asn": 64497, "prefix": "192.0.2.0/24", "maxLength": 24, "ta": "x"},
        {"asn": "AS64496", "prefix": "192.0.2.0/24", "maxLength": 28},
        {"asn": 64497, "prefix": "192.0.2.0/24", "maxLength": 24, "ta": "y"},
        {"asn": 0, "prefix": "2001:db8::/32", "maxLength": 48},
    ]
    assert list(parse(json.dumps({"metadata": {}, "roas": roas}).encode())) == [
        (ip_network("192.0.2.0/24"), {"vrps": [[24, 64497], [28, 64496]]}),
        (ip_network("2001:db8::/32"), {"vrps": [[48, 0]]}),
    ]


def test_bad_entries_are_skipped() -> None:
    good = {"asn": 64496, "prefix": "192.0.2.0/24", "maxLength": 24}
    bad = [
        None,
        "x",
        {},
        good | {"asn": "ASx"},
        good | {"asn": True},
        good | {"asn": 2**32},
        good | {"maxLength": 23},
        good | {"maxLength": 33},
        good | {"maxLength": "24"},
        good | {"prefix": "192.0.2.1/24"},
        good | {"prefix": "192.0.2.0"},
        good | {"prefix": 5},
    ]
    assert list(parse(json.dumps({"roas": bad}).encode())) == []


@pytest.mark.parametrize(
    "data",
    [b"", b"<html>", b"[]", b"{}", b'{"roas": 1}', b'{"roas": [', b"\xff", b"[" * 100_000],
    ids=["empty", "html", "list", "no-roas", "not-list", "truncated", "not-utf8", "deep"],
)
def test_bad_document_raises(data: bytes) -> None:
    with pytest.raises(ValueError):  # noqa: PT011
        list(parse(data))
