"""AWS's published ranges: the parser, the dataset, and what an address in one of them is told.

Fixtures are hand-written with documentation addresses. AWS's own file carries real ones; its shape
(`prefixes` with `ip_prefix`, `ipv6_prefixes` with `ipv6_prefix`, and `region`, `service` and
`network_border_group` on each) was checked against the 2026-12 file.
"""

from __future__ import annotations

import gzip
import json
from ipaddress import ip_address, ip_network
from pathlib import Path
from typing import Any
from urllib.request import Request

import pytest

from ipcontext import enrich as enrich_module
from ipcontext import update
from ipcontext.cli import main
from ipcontext.enrich import enrich
from ipcontext.sources import aws
from ipcontext.store import Store

from .test_fetch import PUBLIC, Response

DOC = {
    "syncToken": "1",
    "createDate": "2026-12-15-07-27-03",
    "prefixes": [
        {
            "ip_prefix": "192.0.2.0/24",
            "region": "eu-west-1",
            "service": "AMAZON",
            "network_border_group": "eu-west-1",
        },
        {
            "ip_prefix": "192.0.2.0/24",
            "region": "eu-west-1",
            "service": "EC2",
            "network_border_group": "eu-west-1",
        },
        {
            "ip_prefix": "192.0.2.0/24",
            "region": "eu-west-1",
            "service": "S3",
            "network_border_group": "eu-west-1",
        },
        {
            "ip_prefix": "198.51.100.0/24",
            "region": "GLOBAL",
            "service": "CLOUDFRONT",
            "network_border_group": "GLOBAL",
        },
        {
            "ip_prefix": "192.0.2.128/25",
            "region": "eu-west-1",
            "service": "ROUTE53_HEALTHCHECKS",
            "network_border_group": "eu-west-1",
        },
    ],
    "ipv6_prefixes": [
        {
            "ipv6_prefix": "2001:db8::/32",
            "region": "us-east-1",
            "service": "EC2",
            "network_border_group": "us-east-1",
        },
    ],
}


def _bytes(doc: Any) -> bytes:
    return json.dumps(doc).encode()


# ---- the parser ------------------------------------------------------------------------------
def test_parse_merges_services_per_prefix_and_reads_both_families() -> None:
    got = dict(aws.parse(_bytes(DOC)))
    assert got[ip_network("192.0.2.0/24")] == {
        "services": ["AMAZON", "EC2", "S3"],
        "regions": ["eu-west-1"],
        "border_groups": ["eu-west-1"],
    }
    assert got[ip_network("198.51.100.0/24")]["regions"] == ["GLOBAL"]
    assert got[ip_network("2001:db8::/32")]["services"] == ["EC2"]
    assert len(got) == 4


def test_the_same_prefix_in_two_regions_keeps_both() -> None:
    doc = {
        "prefixes": [
            {
                "ip_prefix": "192.0.2.0/24",
                "region": "eu-west-1",
                "service": "EC2",
                "network_border_group": "a",
            },
            {
                "ip_prefix": "192.0.2.0/24",
                "region": "eu-west-2",
                "service": "EC2",
                "network_border_group": "b",
            },
        ]
    }
    [(_, data)] = aws.parse(_bytes(doc))
    assert data["regions"] == ["eu-west-1", "eu-west-2"]
    assert data["border_groups"] == ["a", "b"]


def test_a_document_with_only_one_family_is_fine() -> None:
    only4 = {"prefixes": DOC["prefixes"]}
    only6 = {"prefixes": [], "ipv6_prefixes": DOC["ipv6_prefixes"]}
    assert len(list(aws.parse(_bytes(only4)))) == 3
    assert len(list(aws.parse(_bytes(only6)))) == 1


def test_bad_entries_are_skipped_and_good_ones_kept() -> None:
    good = {
        "ip_prefix": "192.0.2.0/24",
        "region": "eu-west-1",
        "service": "EC2",
        "network_border_group": "x",
    }
    bad: list[Any] = [
        None,
        "x",
        {},
        good | {"ip_prefix": "192.0.2.1/24"},
        good | {"ip_prefix": "192.0.2.0"},
        good | {"ip_prefix": 5},
        good | {"ip_prefix": "2001:db8::/32"},
        good | {"ip_prefix": "192.0.2.0/24%eth0"},
        good | {"service": None},
        good | {"service": ""},
        good | {"service": 7},
    ]
    assert [n for n, _ in aws.parse(_bytes({"prefixes": [*bad, good]}))] == [
        ip_network("192.0.2.0/24")
    ]


def test_a_scoped_ipv6_prefix_is_skipped_not_loaded_under_a_name_the_store_cannot_match() -> None:
    """``fe80::%eth0/64`` is a valid network to ``ipaddress``; it is not a published range."""
    doc = {
        "ipv6_prefixes": [
            {"ipv6_prefix": "fe80::%eth0/64", "service": "EC2"},
            {"ipv6_prefix": "2001:db8::/32", "service": "EC2"},
        ]
    }
    assert [n for n, _ in aws.parse(_bytes(doc))] == [ip_network("2001:db8::/32")]


def test_an_entry_with_host_bits_is_skipped_not_rounded_to_a_different_network() -> None:
    """``192.0.2.130/25`` would silently become ``192.0.2.128/25`` and claim a range AWS never listed."""
    doc = {"prefixes": [{"ip_prefix": "192.0.2.130/25", "service": "EC2", "region": "r"}]}
    with pytest.raises(ValueError, match="no usable"):
        list(aws.parse(_bytes(doc)))


def test_an_entry_with_no_service_is_not_recorded_under_an_empty_one() -> None:
    doc = {
        "prefixes": [
            {"ip_prefix": "192.0.2.0/24", "service": "", "region": "r"},
            {"ip_prefix": "192.0.2.0/24", "service": "EC2", "region": "r"},
        ]
    }
    [(_, data)] = aws.parse(_bytes(doc))
    assert data["services"] == ["EC2"]


def test_a_missing_region_or_border_group_is_left_out_not_invented() -> None:
    doc = {"prefixes": [{"ip_prefix": "192.0.2.0/24", "service": "EC2"}]}
    [(_, data)] = aws.parse(_bytes(doc))
    assert data == {"services": ["EC2"], "regions": [], "border_groups": []}


@pytest.mark.parametrize(
    "data",
    [
        b"",
        b"<html>503</html>",
        b"[]",
        b"{}",
        b'{"prefixes": 1}',
        b'{"prefixes": "x"}',
        b'{"prefixes": [',
        b"\xff",
        b"[" * 100_000,
        b'{"createDate": "2026-12-15-07-27-03"}',
    ],
    ids=[
        "empty",
        "html",
        "list",
        "no-prefixes",
        "not-list",
        "string",
        "truncated",
        "not-utf8",
        "deep",
        "no-list",
    ],
)
def test_a_document_that_is_not_the_file_raises_so_a_failed_download_replaces_nothing(
    data: bytes,
) -> None:
    with pytest.raises(ValueError):  # noqa: PT011
        list(aws.parse(data))


def test_a_file_with_an_empty_prefix_list_raises_rather_than_loading_nothing() -> None:
    """AWS never publishes an empty file; an empty one is a failure, and loading it would blank the dataset."""
    with pytest.raises(ValueError, match="no usable"):
        list(aws.parse(_bytes({"prefixes": [], "ipv6_prefixes": []})))


# ---- the dataset -----------------------------------------------------------------------------
def test_the_dataset_is_registered_but_not_in_the_default_set() -> None:
    dataset = update.DATASETS["aws"]
    assert dataset.urls == ("https://ip-ranges.amazonaws.com/ip-ranges.json",)
    assert dataset.terms
    assert "aws" not in update.DEFAULT_DATASETS
    assert dataset.max_bytes <= 64 << 20


class Web:
    def __init__(self, bodies: dict[str, bytes]) -> None:
        self.bodies, self.asked = bodies, []  # type: ignore[var-annotated]

    def open(self, fullurl: Request, *, timeout: float) -> Response:
        url = fullurl.full_url
        self.asked.append(url)
        if url not in self.bodies:
            raise OSError("unreachable")
        return Response(self.bodies[url], {"Last-Modified": "Tue, 15 Dec 2026 07:27:03 GMT"}, url)


def test_update_loads_it_and_dates_it_from_the_server(tmp_path: Path) -> None:
    web = Web({update.DATASETS["aws"].urls[0]: _bytes(DOC)})
    with Store(":memory:") as store:
        [result] = update.update(store, tmp_path, ["aws"], opener=web, resolve=PUBLIC)
        assert (result.name, result.rows, result.error) == ("aws", 4, None)
        assert store.datasets()["aws"].data_date == "2026-12-15"
        assert store.covering("aws", ip_address("192.0.2.9"))


def test_a_failed_download_keeps_what_was_loaded(tmp_path: Path) -> None:
    url = update.DATASETS["aws"].urls[0]
    with Store(":memory:") as store:
        update.update(store, tmp_path, ["aws"], opener=Web({url: _bytes(DOC)}), resolve=PUBLIC)
        [bad] = update.update(
            store, tmp_path / "again", ["aws"], opener=Web({url: b"<html>"}), resolve=PUBLIC
        )
        assert bad.error
        assert store.covering("aws", ip_address("192.0.2.9"))


def test_one_provider_failing_does_not_stop_the_defaults(tmp_path: Path) -> None:
    web = Web(dict.fromkeys(update.DATASETS["bgp"].urls, b"3333\t193.0.0.0/21\t300\n"))
    with Store(":memory:") as store:
        results = update.update(store, tmp_path, ["aws", "bgp"], opener=web, resolve=PUBLIC)
        assert results[0].error
        assert results[1].error is None


def test_a_local_file_loads_plain_or_gzipped(tmp_path: Path) -> None:
    plain, packed = tmp_path / "a.json", tmp_path / "b.json.gz"
    plain.write_bytes(_bytes(DOC))
    packed.write_bytes(gzip.compress(_bytes(DOC)))
    with Store(":memory:") as store:
        assert update.load_files(store, "aws", [plain]) == 4
        assert update.load_files(store, "aws", [packed]) == 4


# ---- what an address is told -----------------------------------------------------------------
@pytest.fixture
def stored(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Store:
    real = enrich_module.scope_of
    documentation = (
        ip_network("192.0.2.0/24"),
        ip_network("198.51.100.0/24"),
        ip_network("2001:db8::/32"),
    )
    monkeypatch.setattr(
        enrich_module,
        "scope_of",
        lambda addr: None if any(addr in n for n in documentation) else real(addr),
    )
    store = Store(tmp_path / "s.sqlite")
    store.replace("aws", aws.parse(_bytes(DOC)), source="test")
    return store


def test_an_address_in_a_range_gets_provider_services_and_regions(stored: Store) -> None:
    [cloud] = enrich(stored, "192.0.2.9").cloud
    assert (cloud.provider, cloud.prefix) == ("aws", "192.0.2.0/24")
    assert cloud.services == ("EC2", "S3")
    assert cloud.regions == ("eu-west-1",)


def test_the_catch_all_is_left_out_when_something_more_specific_matched(stored: Store) -> None:
    assert "AMAZON" not in enrich(stored, "192.0.2.9").cloud[0].services


def test_the_catch_all_is_kept_when_it_is_the_only_thing_that_matched(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(enrich_module, "scope_of", lambda _addr: None)
    doc = {
        "prefixes": [
            {
                "ip_prefix": "192.0.2.0/24",
                "region": "r",
                "service": "AMAZON",
                "network_border_group": "r",
            }
        ]
    }
    with Store(tmp_path / "s.sqlite") as store:
        store.replace("aws", aws.parse(_bytes(doc)), source="test")
        assert enrich(store, "192.0.2.1").cloud[0].services == ("AMAZON",)


def test_every_containing_prefix_counts_not_only_the_longest(stored: Store) -> None:
    """192.0.2.200 is in the /24 (EC2, S3) and the /25 health-check range: both are said."""
    [cloud] = enrich(stored, "192.0.2.200").cloud
    assert cloud.services == ("EC2", "ROUTE53_HEALTHCHECKS", "S3")
    assert cloud.prefix == "192.0.2.128/25", "the most specific one is named"


def test_regions_come_from_every_holding_range_not_only_the_longest(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A /24 in one Region and a /25 inside it in another: an address in the /25 is told both."""
    monkeypatch.setattr(enrich_module, "scope_of", lambda _addr: None)
    doc = {
        "prefixes": [
            {
                "ip_prefix": "192.0.2.0/24",
                "region": "eu-west-1",
                "service": "EC2",
                "network_border_group": "a",
            },
            {
                "ip_prefix": "192.0.2.128/25",
                "region": "eu-west-2",
                "service": "EC2",
                "network_border_group": "b",
            },
        ]
    }
    with Store(tmp_path / "s.sqlite") as store:
        store.replace("aws", aws.parse(_bytes(doc)), source="test")
        [cloud] = enrich(store, "192.0.2.200").cloud
    assert cloud.regions == ("eu-west-1", "eu-west-2")
    assert cloud.prefix == "192.0.2.128/25"


def test_an_address_outside_every_range_has_no_cloud_entry(stored: Store) -> None:
    assert enrich(stored, "203.0.113.1").cloud == ()


def test_ipv6_is_read(stored: Store) -> None:
    [cloud] = enrich(stored, "2001:db8::1").cloud
    assert (cloud.services, cloud.regions) == (("EC2",), ("us-east-1",))


def test_global_services_say_global_not_a_region(stored: Store) -> None:
    assert enrich(stored, "198.51.100.5").cloud[0].regions == ("GLOBAL",)


def test_with_the_dataset_not_loaded_there_is_nothing_to_say_and_it_is_not_listed_as_consulted(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(enrich_module, "scope_of", lambda _addr: None)
    with Store(tmp_path / "s.sqlite") as store:
        found = enrich(store, "192.0.2.1")
    assert found.cloud == ()
    assert "aws" not in found.data


def test_a_loaded_dataset_is_listed_with_its_date(stored: Store) -> None:
    assert "aws" in enrich(stored, "192.0.2.9").data


def test_a_private_address_is_not_looked_up(tmp_path: Path) -> None:
    with Store(tmp_path / "s.sqlite") as store:
        store.replace(
            "aws",
            aws.parse(_bytes({"prefixes": [{"ip_prefix": "10.0.0.0/8", "service": "EC2"}]})),
            source="t",
        )
        found = enrich(store, "10.0.0.5")
    assert found.scope == "private"
    assert found.cloud == ()


def test_the_answer_is_json_with_the_cloud_entry(stored: Store) -> None:
    out = json.loads(json.dumps(enrich(stored, "192.0.2.9").to_dict()))
    assert out["cloud"][0]["provider"] == "aws"
    assert out["cloud"][0]["services"] == ["EC2", "S3"]


# ---- the command -----------------------------------------------------------------------------
def test_the_command_says_it_in_words_and_marks_it_as_published_ranges(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    real = enrich_module.scope_of
    monkeypatch.setattr(
        enrich_module,
        "scope_of",
        lambda addr: None if addr in ip_network("192.0.2.0/24") else real(addr),
    )
    source = tmp_path / "aws.json"
    source.write_bytes(_bytes(DOC))
    directory = tmp_path / "data"
    assert main(["--dir", str(directory), "load", "aws", str(source)]) == 0
    capsys.readouterr()
    assert main(["--dir", str(directory), "lookup", "192.0.2.9"]) == 0
    out = capsys.readouterr().out
    assert "aws" in out
    assert "EC2, S3" in out
    assert "eu-west-1" in out
    assert "a published range, not who is using the address" in out, (
        "it says what kind of claim this is"
    )


def test_the_sources_command_lists_it_with_its_url(capsys: pytest.CaptureFixture[str]) -> None:
    assert main(["sources"]) == 0
    out = capsys.readouterr().out
    assert "https://ip-ranges.amazonaws.com/ip-ranges.json" in out
