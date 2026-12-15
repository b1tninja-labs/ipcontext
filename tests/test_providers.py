"""Published ranges of cloud and edge providers, and the Tor exit list: parsers, datasets and the join.

Fixtures are hand-written with documentation addresses. The shapes (GCP `ipv4Prefix`/`ipv6Prefix` with
`service` and `scope`; OCI `regions` holding `cidrs` with `tags`; GitHub's `/meta` keyed by purpose;
Fastly's `addresses`; Cloudflare's plain lists; the Tor bulk exit list) were checked against the
2026-12 files.
"""

from __future__ import annotations

import json
from ipaddress import ip_network
from pathlib import Path
from typing import Any
from urllib.request import Request

import pytest

from ipcontext import enrich as enrich_module
from ipcontext import update
from ipcontext.cli import main
from ipcontext.enrich import enrich
from ipcontext.sources import aws, cloudflare, fastly, gcp, github, oci, tor
from ipcontext.store import Store

from .test_fetch import PUBLIC, Response


def _b(doc: Any) -> bytes:
    return json.dumps(doc).encode()


GCP = {
    "syncToken": "1",
    "creationTime": "2026-12-15T06:05:30",
    "prefixes": [
        {"ipv4Prefix": "192.0.2.0/24", "service": "Google Cloud", "scope": "europe-west1"},
        {"ipv4Prefix": "192.0.2.0/24", "service": "Google Cloud", "scope": "europe-west4"},
        {"ipv6Prefix": "2001:db8::/32", "service": "Google Cloud", "scope": "global"},
    ],
}
OCI = {
    "last_updated_timestamp": "2026-12-15T00:00:00",
    "regions": [
        {
            "region": "eu-frankfurt-1",
            "cidrs": [
                {"cidr": "192.0.2.0/24", "tags": ["OCI"]},
                {"cidr": "198.51.100.0/24", "tags": ["OSN", "OBJECT_STORAGE"]},
            ],
        },
        {"region": "uk-london-1", "cidrs": [{"cidr": "192.0.2.0/24", "tags": ["OCI"]}]},
    ],
}
GITHUB = {
    "verifiable_password_authentication": True,
    "hooks": ["192.0.2.0/24"],
    "actions": ["192.0.2.0/25", "2001:db8::/32", "not a cidr"],
    "ssh_keys": ["ssh-ed25519 AAAA/x", "198.51.100.0/24"],
    "domains": {"website": ["*.github.com"]},
    "ssh_key_fingerprints": {"SHA256_RSA": "x"},
}
FASTLY = {"addresses": ["192.0.2.0/24"], "ipv6_addresses": ["2001:db8::/32"]}


# ---- the parsers -----------------------------------------------------------------------------
def test_gcp_merges_regions_per_prefix_and_reads_both_families() -> None:
    got = dict(gcp.parse(_b(GCP)))
    assert got[ip_network("192.0.2.0/24")] == {
        "services": ["Google Cloud"],
        "regions": ["europe-west1", "europe-west4"],
    }
    assert got[ip_network("2001:db8::/32")]["regions"] == ["global"]


def test_oci_reads_the_region_a_prefix_sits_under_and_its_tags() -> None:
    got = dict(oci.parse(_b(OCI)))
    assert got[ip_network("192.0.2.0/24")] == {
        "services": ["OCI"],
        "regions": ["eu-frankfurt-1", "uk-london-1"],
    }
    assert got[ip_network("198.51.100.0/24")]["services"] == ["OBJECT_STORAGE", "OSN"]


def test_github_uses_the_key_as_the_purpose_and_skips_what_is_not_a_range() -> None:
    got = dict(github.parse(_b(GITHUB)))
    assert got[ip_network("192.0.2.0/24")]["services"] == ["hooks"]
    assert got[ip_network("192.0.2.0/25")]["services"] == ["actions"]
    assert ip_network("2001:db8::/32") in got
    assert got[ip_network("198.51.100.0/24")]["services"] == ["ssh_keys"]
    assert all(data["regions"] == [] for data in got.values())
    assert len(got) == 4, "domains, fingerprints, the boolean and the key material are not ranges"


def test_fastly_reads_both_lists_and_labels_them_edge() -> None:
    got = dict(fastly.parse(_b(FASTLY)))
    assert got == {
        ip_network("192.0.2.0/24"): {"services": ["EDGE"], "regions": []},
        ip_network("2001:db8::/32"): {"services": ["EDGE"], "regions": []},
    }


def test_cloudflare_reads_plain_lines_skipping_comments_blanks_and_junk() -> None:
    lines = [
        "192.0.2.0/24",
        "# a comment",
        "",
        "  198.51.100.0/24  ",
        "bad",
        "192.0.2.1/24",
        "2001:db8::/32",
    ]
    got = [n for n, _ in cloudflare.parse(lines)]
    assert got == [
        ip_network("192.0.2.0/24"),
        ip_network("198.51.100.0/24"),
        ip_network("2001:db8::/32"),
    ]


def test_tor_lists_addresses_as_host_prefixes() -> None:
    got = dict(tor.parse(["192.0.2.7", "2001:db8::7", "# c", "", "nope", "192.0.2.0/24"]))
    assert got == {
        ip_network("192.0.2.7/32"): {"role": "exit"},
        ip_network("2001:db8::7/128"): {"role": "exit"},
    }


def test_a_scoped_ipv6_prefix_is_skipped_in_every_parser() -> None:
    """``fe80::%eth0/64`` is a valid network to ``ipaddress`` and is not a published range."""
    scoped = "fe80::%eth0/64"
    good = "2001:db8::/32"
    assert [
        n
        for n, _ in gcp.parse(
            _b({"prefixes": [{"ipv6Prefix": scoped}, {"ipv6Prefix": good, "service": "S"}]})
        )
    ] == [ip_network(good)]
    assert [n for n, _ in github.parse(_b({"hooks": [scoped, good]}))] == [ip_network(good)]
    assert [n for n, _ in fastly.parse(_b({"ipv6_addresses": [scoped, good]}))] == [
        ip_network(good)
    ]
    assert [n for n, _ in cloudflare.parse([scoped, good])] == [ip_network(good)]
    assert [n for n, _ in tor.parse(["fe80::1%eth0", "2001:db8::7"])] == [
        ip_network("2001:db8::7/128")
    ]


def test_a_range_listed_under_two_purposes_keeps_both() -> None:
    """GitHub lists one range under several members; the second must not replace the first."""
    got = dict(
        github.parse(
            _b({"web": ["192.0.2.0/24"], "api": ["192.0.2.0/24"], "git": ["192.0.2.0/24"]})
        )
    )
    assert got[ip_network("192.0.2.0/24")]["services"] == ["api", "git", "web"]


def test_a_range_listed_in_two_regions_keeps_both_in_every_parser() -> None:
    assert dict(gcp.parse(_b(GCP)))[ip_network("192.0.2.0/24")]["regions"] == [
        "europe-west1",
        "europe-west4",
    ]
    assert dict(oci.parse(_b(OCI)))[ip_network("192.0.2.0/24")]["regions"] == [
        "eu-frankfurt-1",
        "uk-london-1",
    ]


def test_a_service_that_is_not_text_is_not_recorded() -> None:
    gcp_doc = {
        "prefixes": [
            {"ipv4Prefix": "192.0.2.0/24", "service": 7, "scope": "r"},
            {"ipv4Prefix": "192.0.2.0/24", "service": "Google Cloud", "scope": "r"},
        ]
    }
    assert dict(gcp.parse(_b(gcp_doc)))[ip_network("192.0.2.0/24")]["services"] == ["Google Cloud"]
    oci_doc = {
        "regions": [
            {"region": "r", "cidrs": [{"cidr": "192.0.2.0/24", "tags": [1, None, "OCI", ""]}]}
        ]
    }
    assert dict(oci.parse(_b(oci_doc)))[ip_network("192.0.2.0/24")]["services"] == ["OCI"]
    assert (
        dict(
            oci.parse(
                _b(
                    {
                        "regions": [
                            {"region": "r", "cidrs": [{"cidr": "192.0.2.0/24", "tags": "OCI"}]}
                        ]
                    }
                )
            )
        )[ip_network("192.0.2.0/24")]["services"]
        == []
    )


def test_a_cloudflare_line_with_a_trailing_comment_is_still_read() -> None:
    assert [n for n, _ in cloudflare.parse(["192.0.2.0/24   # the edge", "198.51.100.0/24#x"])] == [
        ip_network("192.0.2.0/24"),
        ip_network("198.51.100.0/24"),
    ]


def test_a_tor_line_with_a_trailing_comment_is_still_read() -> None:
    assert [n for n, _ in tor.parse(["192.0.2.7 # exit"])] == [ip_network("192.0.2.7/32")]


def test_only_the_two_umbrella_services_are_dropped_and_only_for_their_provider() -> None:
    """Another provider's service of the same name, or any other, must not be dropped."""
    assert enrich_module.CATCH_ALL == {"aws": "AMAZON", "azure": "AzureCloud"}


@pytest.mark.parametrize("module", [gcp, oci, github, fastly])
@pytest.mark.parametrize(
    "data",
    [
        b"",
        b"<html>503</html>",
        b"[]",
        b"{}",
        b'{"x": [',
        b"\xff",
        b"[" * 100_000,
        b'{"prefixes": []}',
    ],
    ids=["empty", "html", "list", "no-members", "truncated", "not-utf8", "deep", "empty-list"],
)
def test_a_document_that_is_not_the_file_or_holds_nothing_raises(module: Any, data: bytes) -> None:
    """A failed download must not replace the stored ranges with nothing."""
    with pytest.raises(ValueError):  # noqa: PT011
        list(module.parse(data))


def test_a_provider_file_holding_the_wrong_shape_is_not_taken_for_another() -> None:
    """GCP's file parsed as OCI's, and the reverse, yields nothing usable and raises."""
    with pytest.raises(ValueError):  # noqa: PT011
        list(oci.parse(_b(GCP)))
    with pytest.raises(ValueError):  # noqa: PT011
        list(gcp.parse(_b(OCI)))


# ---- the datasets ----------------------------------------------------------------------------
NEW = {
    "gcp": ("https://www.gstatic.com/ipranges/cloud.json",),
    "oci": ("https://docs.oracle.com/iaas/tools/public_ip_ranges.json",),
    "github": ("https://api.github.com/meta",),
    "cloudflare": ("https://www.cloudflare.com/ips-v4", "https://www.cloudflare.com/ips-v6"),
    "fastly": ("https://api.fastly.com/public-ip-list",),
    "tor": ("https://check.torproject.org/torbulkexitlist",),
}


@pytest.mark.parametrize("name", sorted(NEW))
def test_each_dataset_is_registered_with_its_url_and_is_not_default(name: str) -> None:
    dataset = update.DATASETS[name]
    assert dataset.urls == NEW[name]
    assert dataset.terms
    assert name not in update.DEFAULT_DATASETS
    assert dataset.max_bytes <= 64 << 20


class Web:
    def __init__(self, bodies: dict[str, bytes]) -> None:
        self.bodies = bodies
        self.asked: list[str] = []

    def open(self, fullurl: Request, *, timeout: float) -> Response:
        url = fullurl.full_url
        self.asked.append(url)
        if url not in self.bodies:
            raise OSError("unreachable")
        return Response(self.bodies[url], {"Last-Modified": "Tue, 15 Dec 2026 07:27:03 GMT"}, url)


BODIES: dict[str, dict[str, bytes]] = {
    "gcp": {NEW["gcp"][0]: _b(GCP)},
    "oci": {NEW["oci"][0]: _b(OCI)},
    "github": {NEW["github"][0]: _b(GITHUB)},
    "fastly": {NEW["fastly"][0]: _b(FASTLY)},
    "cloudflare": {
        NEW["cloudflare"][0]: b"192.0.2.0/24\n",
        NEW["cloudflare"][1]: b"2001:db8::/32\n",
    },
    "tor": {NEW["tor"][0]: b"192.0.2.7\n2001:db8::7\n"},
}


@pytest.mark.parametrize("name", sorted(NEW))
def test_update_loads_each_and_dates_it_from_the_server(name: str, tmp_path: Path) -> None:
    with Store(":memory:") as store:
        [result] = update.update(store, tmp_path, [name], opener=Web(BODIES[name]), resolve=PUBLIC)
        assert (result.name, result.error) == (name, None)
        assert result.rows
        assert store.datasets()[name].data_date == "2026-12-15"


@pytest.mark.parametrize("name", ["gcp", "oci", "github", "fastly"])
def test_a_failed_download_keeps_what_was_loaded(name: str, tmp_path: Path) -> None:
    (url,) = NEW[name]
    with Store(":memory:") as store:
        update.update(store, tmp_path, [name], opener=Web(BODIES[name]), resolve=PUBLIC)
        before = store.datasets()[name].rows
        [bad] = update.update(
            store, tmp_path / "2", [name], opener=Web({url: b"<html>"}), resolve=PUBLIC
        )
        assert bad.error
        assert store.datasets()[name].rows == before


def test_cloudflare_needs_both_lists_and_a_half_load_is_an_error(tmp_path: Path) -> None:
    only4 = {NEW["cloudflare"][0]: b"192.0.2.0/24\n"}
    with Store(":memory:") as store:
        [result] = update.update(store, tmp_path, ["cloudflare"], opener=Web(only4), resolve=PUBLIC)
        assert result.error
        assert "cloudflare" not in store.datasets()


# ---- the join --------------------------------------------------------------------------------
@pytest.fixture
def everything(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Store:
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
    store.replace(
        "aws",
        aws.parse(
            _b({"prefixes": [{"ip_prefix": "192.0.2.0/24", "service": "EC2", "region": "r"}]})
        ),
        source="t",
    )
    store.replace("gcp", gcp.parse(_b(GCP)), source="t")
    store.replace("oci", oci.parse(_b(OCI)), source="t")
    store.replace("github", github.parse(_b(GITHUB)), source="t")
    store.replace("fastly", fastly.parse(_b(FASTLY)), source="t")
    store.replace("cloudflare", cloudflare.parse(["192.0.2.0/24"]), source="t")
    store.replace("tor", tor.parse(["192.0.2.7"]), source="t")
    return store


def test_an_address_in_several_providers_ranges_gets_one_entry_each_in_a_fixed_order(
    everything: Store,
) -> None:
    got = enrich(everything, "192.0.2.9").cloud
    assert [c.provider for c in got] == ["aws", "gcp", "oci", "github", "cloudflare", "fastly"]


def test_each_entry_carries_its_own_services_and_regions(everything: Store) -> None:
    by = {c.provider: c for c in enrich(everything, "192.0.2.9").cloud}
    assert by["gcp"].regions == ("europe-west1", "europe-west4")
    assert by["oci"].regions == ("eu-frankfurt-1", "uk-london-1")
    assert by["github"].services == ("actions", "hooks"), (
        "the /24 is hooks and the /25 inside it is actions: both"
    )
    assert by["cloudflare"].services == ("EDGE",)
    assert by["cloudflare"].regions == ()


def test_the_amazon_catch_all_rule_is_aws_only(everything: Store) -> None:
    """GCP's only service is "Google Cloud": nothing is dropped from a provider with no catch-all."""
    by = {c.provider: c for c in enrich(everything, "192.0.2.9").cloud}
    assert by["gcp"].services == ("Google Cloud",)


def test_an_address_in_one_provider_only_is_told_one(everything: Store) -> None:
    assert [c.provider for c in enrich(everything, "198.51.100.5").cloud] == ["oci", "github"]


def test_a_provider_that_is_not_loaded_is_silent_not_an_error(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(enrich_module, "scope_of", lambda _addr: None)
    with Store(tmp_path / "s.sqlite") as store:
        store.replace("gcp", gcp.parse(_b(GCP)), source="t")
        assert [c.provider for c in enrich(store, "192.0.2.9").cloud] == ["gcp"]


def test_the_tor_exit_list_says_so_with_the_date_of_the_list(everything: Store) -> None:
    found = enrich(everything, "192.0.2.7")
    assert found.relay is not None
    assert (found.relay.kind, found.relay.prefix) == ("tor-exit", "192.0.2.7/32")
    assert "tor" in found.data


def test_an_address_not_on_the_list_has_no_relay_entry_and_an_unloaded_list_has_none_either(
    everything: Store, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    assert enrich(everything, "192.0.2.8").relay is None
    monkeypatch.setattr(enrich_module, "scope_of", lambda _addr: None)
    with Store(tmp_path / "empty.sqlite") as store:
        assert enrich(store, "192.0.2.7").relay is None


def test_a_private_address_gets_neither(tmp_path: Path) -> None:
    with Store(tmp_path / "s.sqlite") as store:
        store.replace("tor", tor.parse(["10.0.0.5"]), source="t")
        store.replace("github", github.parse(_b({"hooks": ["10.0.0.0/8"]})), source="t")
        found = enrich(store, "10.0.0.5")
    assert (found.scope, found.cloud, found.relay) == ("private", (), None)


def test_the_json_answer_carries_both(everything: Store) -> None:
    out = json.loads(json.dumps(enrich(everything, "192.0.2.7").to_dict()))
    assert out["relay"] == {"kind": "tor-exit", "prefix": "192.0.2.7/32"}
    assert out["cloud"][0]["provider"] == "aws"


def test_the_command_says_each_in_words(
    everything: Store,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    del everything
    real = enrich_module.scope_of
    monkeypatch.setattr(
        enrich_module,
        "scope_of",
        lambda addr: None if addr in ip_network("192.0.2.0/24") else real(addr),
    )
    directory = tmp_path / "data"
    for name, body in (("gcp", GCP), ("github", GITHUB)):
        source = tmp_path / f"{name}.json"
        source.write_bytes(_b(body))
        assert main(["--dir", str(directory), "load", name, str(source)]) == 0
    listing = tmp_path / "tor.txt"
    listing.write_text("192.0.2.7\n")
    assert main(["--dir", str(directory), "load", "tor", str(listing)]) == 0
    capsys.readouterr()
    assert main(["--dir", str(directory), "lookup", "192.0.2.7"]) == 0
    out = capsys.readouterr().out
    assert "gcp Google Cloud in europe-west1, europe-west4" in out
    assert "github actions, hooks" in out
    assert "Tor exit relay" in out
    assert "published exit list" in out


def test_sources_lists_every_new_url(capsys: pytest.CaptureFixture[str]) -> None:
    assert main(["sources"]) == 0
    out = capsys.readouterr().out
    for urls in NEW.values():
        for url in urls:
            assert url in out
