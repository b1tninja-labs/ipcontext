"""Azure's published ranges (the Public cloud's "Service Tags"): the parser, the weekly discovery, the join.

Microsoft publishes `ServiceTags_Public_YYYYMMDD.json` behind a download page, and the file name changes every
week, so `update` reads the page, takes the link from it and downloads that. The fixtures are hand-written with
documentation addresses; the shape (`values` holding `name` and `properties` with `region`, `systemService`
and `addressPrefixes`) and the page's link were checked against the 2026-12-07 file.

What the data says: Microsoft publishes a prefix for a service tag. `AzureCloud.*` is the umbrella tag that
holds most of Azure's space (16,095 prefixes are in it and in nothing else), so it is dropped when something
more specific matched and kept when it is all there is. A published range is not who is using an address in it.
"""

from __future__ import annotations

import json
from ipaddress import ip_network
from pathlib import Path
from typing import Any
from urllib.request import Request

import pytest

from ipcontext import enrich as enrich_module
from ipcontext import fetch, update
from ipcontext.cli import main
from ipcontext.enrich import enrich
from ipcontext.sources import azure, gcp
from ipcontext.store import Store

from .test_fetch import PUBLIC, Response

PAGE = "https://www.microsoft.com/en-us/download/details.aspx?id=56519"
HOST = "https://download.microsoft.com/download/7/1/d/71d86715-5596-4529-9b13-da13a5de5b63"


def link(date: str, folder: str = "7/1/d/71d86715-5596-4529-9b13-da13a5de5b63") -> str:
    return f"https://download.microsoft.com/download/{folder}/ServiceTags_Public_{date}.json"


def tag(name: str, service: str, region: str, *prefixes: Any) -> dict[str, Any]:
    return {
        "name": name,
        "id": name,
        "properties": {
            "changeNumber": 1,
            "region": region,
            "platform": "Azure",
            "systemService": service,
            "addressPrefixes": list(prefixes),
        },
    }


DOC = {
    "changeNumber": 430,
    "cloud": "Public",
    "values": [
        tag("AzureCloud.westeurope", "", "westeurope", "192.0.2.0/24", "2001:db8::/32"),
        tag("Storage.WestEurope", "AzureStorage", "westeurope", "192.0.2.0/25"),
        tag("Sql", "AzureSQL", "", "198.51.100.0/24"),
        tag("AzureFrontDoor.Frontend", "", "", "198.51.100.0/25"),
    ],
}


def _b(doc: Any) -> bytes:
    return json.dumps(doc).encode()


def rules() -> update.Discover:
    found = update.DATASETS["azure"].discover
    assert found is not None
    return found


def page(*links: str) -> bytes:
    body = "".join(f'<a href="{u}">Download</a>' for u in links)
    return f"<html><head><title>Download Azure IP Ranges</title></head><body>{body}</body></html>".encode()


# ---- the parser ------------------------------------------------------------------------------
def test_the_service_is_microsofts_systemservice_and_the_region_is_its_field() -> None:
    got = dict(azure.parse(_b(DOC)))
    assert got[ip_network("192.0.2.0/25")] == {
        "services": ["AzureStorage"],
        "regions": ["westeurope"],
    }
    assert got[ip_network("198.51.100.0/24")] == {"services": ["AzureSQL"], "regions": []}


def test_a_tag_with_no_systemservice_is_named_by_the_part_of_its_tag_before_the_dot() -> None:
    """AzureCloud.westeurope is the umbrella; AzureFrontDoor.Frontend is Front Door. Neither has a systemService."""
    got = dict(azure.parse(_b(DOC)))
    assert got[ip_network("192.0.2.0/24")]["services"] == ["AzureCloud"]
    assert got[ip_network("198.51.100.0/25")]["services"] == ["AzureFrontDoor"]


def test_both_families_are_read() -> None:
    assert ip_network("2001:db8::/32") in dict(azure.parse(_b(DOC)))


def test_the_region_is_the_field_and_not_guessed_from_the_name() -> None:
    """508 real tags have a name suffix that disagrees with their region code (ActionGroup.ChileCentral is chilec)."""
    doc = {"values": [tag("ActionGroup.ChileCentral", "ActionGroup", "chilec", "192.0.2.0/24")]}
    assert dict(azure.parse(_b(doc)))[ip_network("192.0.2.0/24")]["regions"] == ["chilec"]


def test_a_prefix_under_several_tags_keeps_every_service_and_region() -> None:
    doc = {
        "values": [
            tag("Storage.WestEurope", "AzureStorage", "westeurope", "192.0.2.0/24"),
            tag("Storage.NorthEurope", "AzureStorage", "northeurope", "192.0.2.0/24"),
            tag("Sql.WestEurope", "AzureSQL", "westeurope", "192.0.2.0/24"),
        ]
    }
    [(_, data)] = azure.parse(_b(doc))
    assert data["services"] == ["AzureSQL", "AzureStorage"]
    assert data["regions"] == ["northeurope", "westeurope"]


def test_a_tag_with_no_name_and_no_service_is_skipped_not_recorded_under_nothing() -> None:
    doc = {
        "values": [
            {"properties": {"addressPrefixes": ["192.0.2.0/24"]}},
            tag("X", "Svc", "r", "198.51.100.0/24"),
        ]
    }
    assert [n for n, _ in azure.parse(_b(doc))] == [ip_network("198.51.100.0/24")]


def test_bad_entries_are_skipped_and_good_ones_kept() -> None:
    good = tag("Storage", "AzureStorage", "r", "192.0.2.0/24")
    bad: list[Any] = [
        None,
        "x",
        {},
        {"name": "A", "properties": None},
        {"name": "A", "properties": {"addressPrefixes": "192.0.2.0/24"}},
        tag("A", "S", "r", "192.0.2.1/24", "192.0.2.0", "fe80::%eth0/64", 5, None, ""),
    ]
    assert [n for n, _ in azure.parse(_b({"values": [*bad, good]}))] == [ip_network("192.0.2.0/24")]


@pytest.mark.parametrize(
    "data",
    [
        b"",
        b"<html>503</html>",
        b"[]",
        b"{}",
        b'{"values": 1}',
        b'{"values": []}',
        b'{"values": [{"name": "A", "properties": {"addressPrefixes": []}}]}',
        b'{"values": [',
        b"\xff",
        b"[" * 100_000,
    ],
    ids=[
        "empty",
        "html",
        "list",
        "no-values",
        "not-list",
        "empty-list",
        "no-prefix",
        "truncated",
        "not-utf8",
        "deep",
    ],
)
def test_a_document_that_is_not_the_file_or_holds_nothing_raises(data: bytes) -> None:
    """A failed download must not replace the stored ranges with nothing."""
    with pytest.raises(ValueError):  # noqa: PT011
        list(azure.parse(data))


def test_another_providers_file_is_not_taken_for_azures() -> None:
    with pytest.raises(ValueError):  # noqa: PT011
        list(
            azure.parse(
                _b(
                    {
                        "prefixes": [
                            {"ipv4Prefix": "192.0.2.0/24", "service": "Google Cloud", "scope": "r"}
                        ]
                    }
                )
            )
        )
    with pytest.raises(ValueError):  # noqa: PT011
        list(gcp.parse(_b(DOC)))


# ---- finding the file: the page ---------------------------------------------------------------
def test_the_link_is_the_one_the_page_names() -> None:
    assert update.discover_link(page(link("20261207")), rules()) == link("20261207")


def test_when_the_page_names_several_files_the_newest_date_wins() -> None:
    body = page(
        link("20261130", "1/a/b/aaaaaaaa"),
        link("20261214", "2/b/c/bbbbbbbb"),
        link("20261207", "3/c/d/cccccccc"),
    )
    assert update.discover_link(body, rules()) == link("20261214", "2/b/c/bbbbbbbb")


def test_the_same_link_twice_is_one_link() -> None:
    assert update.discover_link(page(link("20261207"), link("20261207")), rules()) == link(
        "20261207"
    )


@pytest.mark.parametrize(
    "href",
    [
        "https://evil.example/download/7/1/d/x/ServiceTags_Public_20261207.json",
        "https://download.microsoft.com.evil.example/download/7/ServiceTags_Public_20261207.json",
        "https://download.microsoft.com@evil.example/download/7/ServiceTags_Public_20261207.json",
        "http://download.microsoft.com/download/7/1/ServiceTags_Public_20261207.json",
        "https://download.microsoft.com/other/7/ServiceTags_Public_20261207.json",
        "https://download.microsoft.com/download/7/1/ServiceTags_China_20261207.json",
        "https://download.microsoft.com/download/7/1/ServiceTags_Public_2026.json",
        "https://download.microsoft.com/download/7/1/ServiceTags_Public_20261207.json.exe",
        "https://download.microsoft.com/download/../../ServiceTags_Public_20261207.json",
        "//download.microsoft.com/download/7/ServiceTags_Public_20261207.json",
    ],
)
def test_a_link_to_anywhere_but_microsofts_download_host_or_to_another_file_is_not_followed(
    href: str,
) -> None:
    with pytest.raises(ValueError, match="no link"):
        update.discover_link(page(href), rules())


@pytest.mark.parametrize(
    ("what", "href"),
    [
        (
            "a port",
            "https://download.microsoft.com:8443/download/7/1/d/x/ServiceTags_Public_20261207.json",
        ),
        (
            "a port that is the default",
            "https://download.microsoft.com:443/download/7/1/d/x/ServiceTags_Public_20261207.json",
        ),
        (
            "userinfo",
            "https://user:pw@download.microsoft.com/download/7/1/d/x/ServiceTags_Public_20261207.json",
        ),
        (
            "a name as userinfo",
            "https://download.microsoft.com:x@download.microsoft.com/download/7/1/d/x/ServiceTags_Public_20261207.json",
        ),
        (
            "a query",
            "https://download.microsoft.com/download/7/1/d/x/ServiceTags_Public_20261207.json?redirect=evil",
        ),
        (
            "a fragment",
            "https://download.microsoft.com/download/7/1/d/x/ServiceTags_Public_20261207.json#x",
        ),
        (
            "a month that does not exist",
            "https://download.microsoft.com/download/7/1/d/x/ServiceTags_Public_20261307.json",
        ),
        (
            "a day that does not exist",
            "https://download.microsoft.com/download/7/1/d/x/ServiceTags_Public_20260230.json",
        ),
        (
            "a year of zeros",
            "https://download.microsoft.com/download/7/1/d/x/ServiceTags_Public_00000000.json",
        ),
    ],
)
def test_each_part_of_a_link_that_is_not_the_plain_file_is_refused_on_its_own(
    what: str, href: str
) -> None:
    """Every other part of these links is right, so only the named part can be what refuses them."""
    with pytest.raises(ValueError, match="no link"):
        update.discover_link(page(href), rules())


def test_a_good_link_on_the_same_page_as_each_bad_one_is_still_found() -> None:
    bad = "https://download.microsoft.com:8443/download/7/1/d/x/ServiceTags_Public_20271231.json"
    assert update.discover_link(page(bad, link("20261207")), rules()) == link("20261207")


def test_a_page_larger_than_its_limit_is_refused_by_the_cap_and_not_by_something_else(
    tmp_path: Path,
) -> None:
    """The file is fine and the page links it: only the page's own size cap can be what stops this."""
    padded = page(link("20261207")) + b" " * (rules().page_max_bytes + 10)
    web = Web({PAGE: padded, link("20261207"): _b(DOC)})
    with Store(":memory:") as store:
        [result] = run(store, tmp_path, web)
    assert result.error
    assert "byte limit" in result.error
    assert web.asked == [PAGE], "the file is never asked for"


def test_the_prune_pattern_matches_the_public_cloud_file_and_its_metadata_and_nothing_else() -> (
    None
):
    prune = rules().prune
    mine = [
        "0123456789abcdef-ServiceTags_Public_20261207.json",
        "0123456789abcdef-ServiceTags_Public_20261207.json.meta.json",
    ]
    other = [
        "0123456789abcdef-ServiceTags_China_20261207.json",
        "0123456789abcdef-ServiceTags_AzureGovernment_20261207.json",
        "0123456789abcdef-ServiceTags_Public_20261207.json.bak",
        "0123456789abcdef-details.aspx",
        "ServiceTags_Public_20261207.json",
        "xyz-ServiceTags_Public_20261207.json",
    ]
    assert all(prune.fullmatch(name) for name in mine)
    assert not any(prune.fullmatch(name) for name in other)


def test_a_prefix_list_that_is_a_string_is_not_read_as_a_list_of_characters() -> None:
    doc = {
        "values": [
            {"name": "A", "properties": {"systemService": "S", "addressPrefixes": "192.0.2.0/24"}},
            tag("B", "S", "r", "198.51.100.0/24"),
        ]
    }
    assert [n for n, _ in azure.parse(_b(doc))] == [ip_network("198.51.100.0/24")]


def test_a_page_with_no_link_says_so_and_names_what_it_looked_for() -> None:
    with pytest.raises(ValueError, match=r"no link .*ServiceTags_Public"):
        update.discover_link(b"<html>moved</html>", rules())


@pytest.mark.parametrize(
    "junk",
    [
        "//]]",
        "//[",
        "//[::1",
        "https://[",
        "https://[::1]:99999/x",
        "https://download.microsoft.com:bad/x",
        "//" + "[" * 50,
    ],
)
def test_text_that_looks_like_a_link_but_does_not_parse_is_skipped_not_a_crash(junk: str) -> None:
    """The real page carries `//]]` (a CDATA closer): urlsplit raises on it, and discovery must go on."""
    body = page(link("20261207")) + junk.encode() + b" " + page(link("20261214", "2/b/c/bbbbbbbb"))
    assert update.discover_link(body, rules()) == link("20261214", "2/b/c/bbbbbbbb")


def test_a_page_of_nothing_but_junk_links_says_no_link_and_not_a_parse_error() -> None:
    with pytest.raises(ValueError, match="no link"):
        update.discover_link(b"<script>//]] //[ https://[</script>", rules())


def test_a_page_that_is_not_text_is_not_a_crash() -> None:
    with pytest.raises(ValueError, match="no link"):
        update.discover_link(b"\xff\xfe\x00bad", rules())


# ---- the dataset, end to end through update ----------------------------------------------------
class Web:
    """Answers by URL and keeps the order it was asked in; anything not listed fails."""

    def __init__(self, bodies: dict[str, bytes], dated: bool = True) -> None:
        self.bodies, self.dated = bodies, dated
        self.asked: list[str] = []

    def open(self, fullurl: Request, *, timeout: float) -> Response:
        url = fullurl.full_url
        self.asked.append(url)
        if url not in self.bodies:
            raise OSError("unreachable")
        headers = {"Last-Modified": "Tue, 08 Dec 2026 18:26:44 GMT"} if self.dated else {}
        return Response(self.bodies[url], headers, url)


def run(store: Store, tmp_path: Path, web: Web) -> Any:
    return update.update(store, tmp_path, ["azure"], opener=web, resolve=PUBLIC)


def test_the_dataset_is_registered_with_the_page_and_is_not_default() -> None:
    dataset = update.DATASETS["azure"]
    assert dataset.urls == (PAGE,)
    assert dataset.discover is not None
    assert dataset.terms
    assert "azure" not in update.DEFAULT_DATASETS
    assert dataset.max_bytes <= 64 << 20


def test_update_reads_the_page_then_the_file_and_records_the_file_as_the_source(
    tmp_path: Path,
) -> None:
    web = Web({PAGE: page(link("20261207")), link("20261207"): _b(DOC)})
    with Store(":memory:") as store:
        [result] = run(store, tmp_path, web)
        assert (result.name, result.rows, result.error) == ("azure", 5, None)
        assert web.asked == [PAGE, link("20261207")]
        assert "ServiceTags_Public_20261207.json" in store.datasets()["azure"].source
        assert store.datasets()["azure"].data_date == "2026-12-08"


def test_a_file_the_server_does_not_date_is_undated_not_dated_from_its_name(tmp_path: Path) -> None:
    web = Web({PAGE: page(link("20261207")), link("20261207"): _b(DOC)}, dated=False)
    with Store(":memory:") as store:
        run(store, tmp_path, web)
        assert store.datasets()["azure"].data_date is None


def test_a_page_with_no_link_is_an_error_and_keeps_what_was_loaded(tmp_path: Path) -> None:
    good = Web({PAGE: page(link("20261207")), link("20261207"): _b(DOC)})
    with Store(":memory:") as store:
        run(store, tmp_path, good)
        [bad] = run(store, tmp_path / "2", Web({PAGE: b"<html>moved</html>"}))
        assert bad.error
        assert "no link" in bad.error
        assert store.datasets()["azure"].rows == 5


def test_a_page_that_cannot_be_fetched_is_an_error_and_the_file_is_never_asked_for(
    tmp_path: Path,
) -> None:
    web = Web({link("20261207"): _b(DOC)})
    with Store(":memory:") as store:
        [result] = run(store, tmp_path, web)
        assert result.error
        assert web.asked == [PAGE]
        assert "azure" not in store.datasets()


def test_a_file_that_fails_keeps_what_was_loaded(tmp_path: Path) -> None:
    with Store(":memory:") as store:
        run(store, tmp_path, Web({PAGE: page(link("20261207")), link("20261207"): _b(DOC)}))
        [bad] = run(
            store,
            tmp_path / "2",
            Web({PAGE: page(link("20261214")), link("20261214"): b"<html>503</html>"}),
        )
        assert bad.error
        assert store.datasets()["azure"].rows == 5


def test_an_oversized_page_is_refused(tmp_path: Path) -> None:
    big = b"<html>" + b"x" * (rules().page_max_bytes + 1)
    with Store(":memory:") as store:
        [result] = run(store, tmp_path, Web({PAGE: big}))
        assert result.error


def test_this_week_s_file_replaces_last_week_s_and_last_week_s_download_is_pruned(
    tmp_path: Path,
) -> None:
    week1, week2 = link("20261207"), link("20261214", "9/9/9/99999999")
    with Store(":memory:") as store:
        run(store, tmp_path, Web({PAGE: page(week1), week1: _b(DOC)}))
        old = fetch.cache_path(week1, tmp_path)
        assert old.is_file()
        stranger = tmp_path / "abc123-ServiceTags_Other_20261207.json"
        stranger.write_text("not ours", encoding="utf-8")
        run(store, tmp_path, Web({PAGE: page(week2), week2: _b(DOC)}))
    assert not old.exists()
    assert not old.with_name(old.name + ".meta.json").exists()
    assert fetch.cache_path(week2, tmp_path).is_file()
    assert fetch.cache_path(PAGE, tmp_path).is_file(), (
        "the page's own cache entry stays: it is replaced in place"
    )
    assert stranger.read_text(encoding="utf-8") == "not ours", (
        "only this dataset's own files are pruned"
    )


def test_a_failed_load_does_not_prune_the_download_that_is_still_in_use(tmp_path: Path) -> None:
    week1, week2 = link("20261207"), link("20261214", "9/9/9/99999999")
    with Store(":memory:") as store:
        run(store, tmp_path, Web({PAGE: page(week1), week1: _b(DOC)}))
        run(store, tmp_path, Web({PAGE: page(week2), week2: b"<html>503</html>"}))
    assert fetch.cache_path(week1, tmp_path).is_file()


def test_a_local_file_loads_by_name_without_the_page(tmp_path: Path) -> None:
    source = tmp_path / "ServiceTags_Public_20261207.json"
    source.write_bytes(_b(DOC))
    with Store(":memory:") as store:
        assert update.load_files(store, "azure", [source]) == 5


# ---- the join --------------------------------------------------------------------------------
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
    store.replace("azure", azure.parse(_b(DOC)), source="t")
    return store


def test_the_umbrella_tag_is_dropped_when_something_more_specific_matched(stored: Store) -> None:
    [cloud] = enrich(stored, "192.0.2.9").cloud
    assert (cloud.provider, cloud.prefix) == ("azure", "192.0.2.0/25")
    assert cloud.services == ("AzureStorage",)
    assert cloud.regions == ("westeurope",)


def test_the_umbrella_tag_is_kept_when_it_is_all_there_is(stored: Store) -> None:
    [cloud] = enrich(stored, "192.0.2.200").cloud
    assert cloud.services == ("AzureCloud",)
    assert cloud.prefix == "192.0.2.0/24"


def test_the_catch_all_map_has_exactly_aws_and_azure() -> None:
    assert enrich_module.CATCH_ALL == {"aws": "AMAZON", "azure": "AzureCloud"}


def test_azure_sits_second_in_the_provider_order() -> None:
    assert enrich_module.PROVIDERS[:2] == ("aws", "azure")


def test_a_service_with_no_region_says_no_region_and_not_a_made_up_one(stored: Store) -> None:
    [cloud] = enrich(stored, "198.51.100.200").cloud
    assert (cloud.services, cloud.regions) == (("AzureSQL",), ())


def test_ipv6_is_read(stored: Store) -> None:
    [cloud] = enrich(stored, "2001:db8::1").cloud
    assert (cloud.provider, cloud.services) == ("azure", ("AzureCloud",))


def test_an_address_in_two_providers_gets_both_in_order(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from ipcontext.sources import aws

    monkeypatch.setattr(enrich_module, "scope_of", lambda _addr: None)
    with Store(tmp_path / "s.sqlite") as store:
        store.replace("azure", azure.parse(_b(DOC)), source="t")
        aws_doc = {"prefixes": [{"ip_prefix": "192.0.2.0/24", "service": "EC2", "region": "r"}]}
        store.replace("aws", aws.parse(_b(aws_doc)), source="t")
        assert [c.provider for c in enrich(store, "192.0.2.9").cloud] == ["aws", "azure"]


# ---- the command -----------------------------------------------------------------------------
def test_the_command_says_it_in_words(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    real = enrich_module.scope_of
    monkeypatch.setattr(
        enrich_module,
        "scope_of",
        lambda addr: None if addr in ip_network("192.0.2.0/24") else real(addr),
    )
    source = tmp_path / "tags.json"
    source.write_bytes(_b(DOC))
    directory = tmp_path / "data"
    assert main(["--dir", str(directory), "load", "azure", str(source)]) == 0
    capsys.readouterr()
    assert main(["--dir", str(directory), "lookup", "192.0.2.9"]) == 0
    out = capsys.readouterr().out
    assert "azure AzureStorage in westeurope (192.0.2.0/25)" in out
    assert "a published range, not who is using the address" in out


def test_sources_lists_the_page_and_says_the_file_is_found_there(
    capsys: pytest.CaptureFixture[str],
) -> None:
    assert main(["sources"]) == 0
    out = capsys.readouterr().out
    assert PAGE in out
    assert "page" in out.lower()
