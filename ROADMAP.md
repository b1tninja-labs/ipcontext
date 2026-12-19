# Specification completeness -- and the roadmap it implies

Every obligation ipcontext has taken on or could plausibly take on, with an honest status against the code at `HEAD`.

**The honesty rule:** a row may read `[ok]` only when a named test would fail if the behaviour regressed.

Legend: `[ok]` implemented and pinned by a named test -- `[part]` partial, with what is missing stated -- `[ ]` not implemented -- `[no]` deliberate non-goal.

A Where cell marked `(to be written)` names the test that will pin the row once it exists. Update the affected row in the same commit that changes the behaviour. A test over a hand-written fixture pins the behaviour, not the publisher's format: section 4 records what has met real data.

## 1. Obligations

### Sources

| Obligation | Spec | Status | Where | Milestone |
|---|---|---|---|---|
| `sources.delegated.parse()` | RIR Statistics Exchange Format | `[ok]` | `tests/test_delegated.py::test_parse`, `tests/test_delegated.py::test_malformed_lines_are_skipped` | M1 |
| `sources.riswhois.parse()` | RIS whois dump header (origin, prefix, peers) | `[ok]` | `tests/test_riswhois.py::test_parse`, `tests/test_riswhois.py::test_malformed_lines_are_skipped` | M1 |
| `sources.riswhois.from_mrt()` | RFC 6396 section 4.3, through bgpspy | `[ok]` | `tests/test_riswhois.py::test_from_mrt`, `tests/test_riswhois.py::test_truncated_mrt_raises` | M1 |
| `sources.asnames.parse()` | RIPE NCC asn.txt | `[ok]` | `tests/test_asnames.py::test_parse`, `tests/test_asnames.py::test_malformed_lines_are_skipped` | M1 |
| `sources.vrps.parse()` | validator VRP JSON (`roas`) | `[ok]` | `tests/test_vrps.py::test_parse`, `tests/test_vrps.py::test_bad_document_raises` | M2 |
| `sources.geofeed.parse()` | RFC 8805 section 2.1 | `[ok]` | `tests/test_geofeed.py::test_parse_fields_comments_and_addresses`, `tests/test_geofeed.py::test_parse_discards` | M2 |
| `sources.geofeed.references()` | RFC 9632 section 3 | `[ok]` | `tests/test_geofeed.py::test_references`, `tests/test_dbip.py::test_a_geofeed_object_with_other_bytes_in_it_is_still_read` | M2 |
| `sources.geofeed.collect()` | RFC 9632 sections 4 and 6 | `[ok]` | `tests/test_geofeed.py::test_collect_restricts_and_fetches_once`, `tests/test_geofeed.py::test_collect_most_specific_object_wins` | M2 |
| `sources.aws.parse()` | AWS `ip-ranges.json`: merged per prefix, both families; a non-file or empty document raises | `[ok]` | `tests/test_aws.py::test_parse_merges_services_per_prefix_and_reads_both_families`, `tests/test_aws.py::test_a_document_that_is_not_the_file_raises_so_a_failed_download_replaces_nothing`, `tests/test_aws.py::test_a_file_with_an_empty_prefix_list_raises_rather_than_loading_nothing` | M2 |
| `sources.azure.parse()` | Azure Service Tags: `systemService` is the service, a tag with none is named by its part before the dot, the region is the field and never guessed from the name; a non-file or empty document raises | `[ok]` | `tests/test_azure.py::test_the_service_is_microsofts_systemservice_and_the_region_is_its_field`, `tests/test_azure.py::test_a_tag_with_no_systemservice_is_named_by_the_part_of_its_tag_before_the_dot`, `tests/test_azure.py::test_the_region_is_the_field_and_not_guessed_from_the_name`, `tests/test_azure.py::test_a_document_that_is_not_the_file_or_holds_nothing_raises` | M2 |
| `update.discover_link()` | the file is found on a download page: https, exactly `download.microsoft.com`, under `/download/`, a real date, the newest wins; a page with no such link is an error | `[ok]` | `tests/test_azure.py::test_a_link_to_anywhere_but_microsofts_download_host_or_to_another_file_is_not_followed`, `tests/test_azure.py::test_when_the_page_names_several_files_the_newest_date_wins`, `tests/test_azure.py::test_a_page_with_no_link_says_so_and_names_what_it_looked_for` | M2 |
| `update.prune` | last week's weekly download is removed after a good load and only then, and only this dataset's own files | `[ok]` | `tests/test_azure.py::test_this_week_s_file_replaces_last_week_s_and_last_week_s_download_is_pruned`, `tests/test_azure.py::test_a_failed_load_does_not_prune_the_download_that_is_still_in_use` | M2 |
| `update.discover_link()` (untrusted page text) | a script's `//]]` or a stray bracket is skipped and not a crash; a port, userinfo, query, fragment or an impossible date each refuse a link on their own | `[ok]` | `tests/test_azure.py::test_text_that_looks_like_a_link_but_does_not_parse_is_skipped_not_a_crash`, `tests/test_azure.py::test_each_part_of_a_link_that_is_not_the_plain_file_is_refused_on_its_own` | M2 |
| `sources.gcp.parse()` | Google Cloud `cloud.json`: `ipv4Prefix`/`ipv6Prefix`, `service`, `scope`; a non-file or empty document raises | `[ok]` | `tests/test_providers.py::test_gcp_merges_regions_per_prefix_and_reads_both_families`, `tests/test_providers.py::test_a_document_that_is_not_the_file_or_holds_nothing_raises` | M2 |
| `sources.oci.parse()` | Oracle `public_ip_ranges.json`: `regions` holding `cidrs` with `tags` | `[ok]` | `tests/test_providers.py::test_oci_reads_the_region_a_prefix_sits_under_and_its_tags` | M2 |
| `sources.github.parse()` | GitHub `/meta`: each list member of CIDR strings is a purpose; the rest is ignored | `[ok]` | `tests/test_providers.py::test_github_uses_the_key_as_the_purpose_and_skips_what_is_not_a_range`, `tests/test_providers.py::test_a_range_listed_under_two_purposes_keeps_both` | M2 |
| `sources.fastly.parse()`, `sources.cloudflare.parse()` | proxy ranges, no service or Region; labelled `EDGE` by this project | `[ok]` | `tests/test_providers.py::test_fastly_reads_both_lists_and_labels_them_edge`, `tests/test_providers.py::test_cloudflare_reads_plain_lines_skipping_comments_blanks_and_junk` | M2 |
| `sources.tor.parse()` | the Tor Project's bulk exit list: addresses become host prefixes | `[ok]` | `tests/test_providers.py::test_tor_lists_addresses_as_host_prefixes` | M2 |
| `sources.dbip.parse()` | DB-IP "IP to City Lite" CSV | `[ok]` | `tests/test_dbip.py::test_range_lookup`, `tests/test_dbip.py::test_gaps_and_unknown_ranges_give_nothing` | M2 |

### Lookup

| Obligation | Spec | Status | Where | Milestone |
|---|---|---|---|---|
| `enrich.enrich()` | joins the loaded datasets; longest prefix wins (RFC 8805 section 2.1) | `[ok]` | `tests/test_enrich.py::test_joins_registration_route_name_and_rpki`, `tests/test_enrich.py::test_ipv6_and_mapped_addresses` | M1 |
| `enrich.cloud` | published provider ranges: every holding prefix counts, the catch-all `AMAZON` only when alone, never for a non-global address; says who publishes a prefix, not who uses the address | `[ok]` | `tests/test_aws.py::test_every_containing_prefix_counts_not_only_the_longest`, `tests/test_aws.py::test_the_catch_all_is_left_out_when_something_more_specific_matched`, `tests/test_aws.py::test_a_private_address_is_not_looked_up` | M2 |
| `enrich.cloud` (several providers) | one entry per provider in a fixed order; the catch-all rule is `aws` only; an unloaded provider is silent | `[ok]` | `tests/test_providers.py::test_an_address_in_several_providers_ranges_gets_one_entry_each_in_a_fixed_order`, `tests/test_providers.py::test_only_the_two_umbrella_services_are_dropped_and_only_for_their_provider` | M2 |
| `enrich.relay` | on the Tor exit list as of its date; not for a private address; absent when the list is not loaded | `[ok]` | `tests/test_providers.py::test_the_tor_exit_list_says_so_with_the_date_of_the_list`, `tests/test_providers.py::test_a_private_address_gets_neither` | M2 |
| `enrich.scope_of()` | non-global addresses are not looked up | `[ok]` | `tests/test_enrich.py::test_private_addresses_are_not_looked_up` | M1 |
| `lookup.rpki-state` | RFC 6811 section 2, through bgpspy | `[ok]` | `tests/test_enrich.py::test_longest_prefix_wins_and_a_longer_announcement_is_invalid` | M2 |
| `lookup.widely-seen-route` | project policy: at least 10 peers, else the most specific | `[ok]` | `tests/test_enrich.py::test_a_barely_seen_more_specific_does_not_hide_the_route`, `tests/test_enrich.py::test_a_barely_seen_route_is_still_used_when_there_is_no_other` | M1 |
| `live.reverse_dns()` | RFC 1035 section 3.5; RFC 3596 section 2.5, through namespy | `[part]` | `tests/test_live.py::test_reverse_dns`, `tests/test_live.py::test_reverse_dns_failure`; never answered against a real server | M3 |
| `live.dnsbl()` | RFC 5782 sections 2.1 and 5: reversed octets then the zone; a zone is used only if 127.0.0.2 is listed and 127.0.0.1 is not; an answer outside 127/8 is not a listing; IPv4 and public addresses only | `[ok]` | `tests/test_dnsbl.py::test_the_name_is_the_reversed_octets_then_the_zone`, `tests/test_dnsbl.py::test_a_zone_that_lists_everything_is_unusable_and_its_answer_is_not_read`, `tests/test_dnsbl.py::test_an_answer_outside_127_8_is_not_a_listing`, `tests/test_dnsbl.py::test_a_non_public_address_is_never_sent` | M3 |
| `live.dnsbl.unavailable` | a zone that cannot be asked is `unavailable` and never "not listed"; the reason is a closed word | `[ok]` | `tests/test_dnsbl.py::test_a_zone_that_cannot_be_asked_is_unavailable_and_never_not_listed`, `tests/test_dnsbl.py::test_the_reason_is_a_closed_word_and_leaks_no_address_or_path` | M3 |
| `cli.dnsbl` | `--dnsbl ZONE` repeated, no default zones, nothing sent without the flag; the answer is the list's own and is not interpreted | `[ok]` | `tests/test_dnsbl.py::test_the_command_sends_nothing_without_the_flag`, `tests/test_dnsbl.py::test_the_command_says_listed_not_listed_and_unusable_in_words` | M3 |
| `dnsbl.ipv6` | RFC 5782 section 2.4 nibble names | `[no]` | not asked; few lists publish IPv6 names, and the answer says so | M4 |
| `live.rdap()` | RFC 9083, through registrata | `[ok]` | `tests/test_live.py::test_rdap`, `tests/test_live.py::test_rdap_failures` | M3 |
| `cli.main()` | load, update, status, sources, lookup | `[ok]` | `tests/test_enrich.py::test_a_bad_file_keeps_what_was_loaded`, `tests/test_enrich.py::test_bad_input_is_an_error_not_a_traceback` | M1 |

### Downloads

| Obligation | Spec | Status | Where | Milestone |
|---|---|---|---|---|
| `fetch.download()` | https only, size cap, conditional requests, atomic replace | `[ok]` | `tests/test_fetch.py::test_download_then_conditional_request`, `tests/test_fetch.py::test_failed_download_keeps_the_old_copy` | M1 |
| `fetch.public_addresses()` | refuses hosts that resolve to non-public addresses, on redirects too | `[ok]` | `tests/test_fetch.py::test_non_public_addresses_are_refused`, `tests/test_fetch.py::test_redirects_are_checked` | M1 |
| `update.update()` | a failed or empty load keeps the old data | `[ok]` | `tests/test_update.py::test_one_failure_does_not_stop_the_rest`, `tests/test_update.py::test_bad_data_keeps_what_was_loaded` | M1 |
| `geofeed.weekly-refetch` | RFC 9632 section 6 | `[ok]` | `tests/test_fetch.py::test_a_recent_copy_is_reused_without_a_request` | M2 |
| `geofeed.expires-header` | RFC 9632 section 6; RFC 8805 section 3.4 | `[ok]` | `tests/test_fetch.py::test_expires_header_sets_the_refetch_time`, `tests/test_fetch.py::test_an_expires_header_is_measured_from_the_date_header`, `tests/test_fetch.py::test_a_longer_lifetime_than_the_default_is_capped`, `tests/test_fetch.py::test_a_304_renews_the_lifetime` | M4 |
| `geofeed.rpki-signature` | RFC 9632 section 5 | `[part]` | `tests/test_geofeed_sig.py::test_signed_feed_is_verified`, `tests/test_geofeed_sig.py::test_changed_content_fails_the_digest`, `tests/test_geofeed_sig.py::test_prefix_outside_the_certificate_is_invalid`; `sources/geofeed_sig.check()` is offline and standard library only, tested on the RFC's Appendix A signature. Checked: block shape, CMS structure and content types, signer SKI against the EE certificate, no AS identifiers or `inherit`, messageDigest over the canonical feed, every prefix and the header range inside the EE certificate's resources, and the RSA signature against the key embedded in the EE certificate. **Not checked**: the certification path to an RPKI trust anchor (RFC 5280/3779), validity times, revocation, the manifest (RFC 9286), non-RSA signatures. The result is always `signature not verified`, never trusted; it is not yet called from `geofeed.collect`, so "signed is preferred" (section 3) still never applies | M4 |
| `geofeed.rdap-discovery` | RFC 9877 section 2.2 (link object, `rel` "geofeed", https `href`) | `[ok]` | `tests/test_live.py::test_rdap_geofeed_link`, `tests/test_live.py::test_rdap_without_a_usable_geofeed_link`; fake bodies only, no live registry run | M4 |
| `geofeed.crawl-memory` | the crawl stays under 1 GB | `[ ]` | `tools/measure_crawl_memory.py` (needs the cached `data/`, so it is not a CI test). Measured 2026-12-19 on the cached downloads of 2026-12-14, offline: 5 registry dumps, 678905 references, 6446 feed URLs (5577 cached, 869 not), 458270 records, 477 s, peak working set 465 MiB. That is the parse step only: it excludes the 24 download threads, TLS and the store write, so the full crawl is not yet re-measured (it peaked at 5.5 GB before the TLS context was shared) | M4 |

### Tools and interfaces

Proposed 2026-12-14. All offline, standard library only.

| Obligation | Spec | Status | Where | Milestone |
|---|---|---|---|---|
| `tools.ip-info` | scope, integer and hex forms, reverse name, embedded IPv4 (mapped, 6to4, Teredo) | `[ok]` | `tests/test_tools.py::test_ip_info` | M5 |
| `tools.subnet` | network, mask, broadcast, size, split (refused above 65536 results), range to CIDR | `[ok]` | `tests/test_tools.py::test_subnet` | M5 |
| `tools.membership` | which addresses are in a set of CIDRs, ranges, countries or AS numbers | `[part]` | CIDR sets and covers/overlaps: `tests/test_tools.py::test_membership`; country (registration, geofeed or DB-IP estimate, reported per basis) and AS-origin membership from the store, any or all: `tests/test_bulk.py::test_membership_by_country_and_asn`; ranges only through `range_to_cidrs`, not accepted as a membership set; the MCP server does not offer it yet | M5 |
| `tools.group` | collapse many addresses into shared announced prefixes with counts, one lookup per prefix | `[ok]` | covering prefixes with a spread limit: `tests/test_tools.py::test_group`; by announced prefix from the store, one `enrich` per prefix, with counts and members: `tests/test_bulk.py::test_group_announced_looks_up_once_per_prefix` (`ipcontext announced`) | M5 |
| `tools.merge` | smallest equivalent CIDR list, with what was absorbed; subtract one set from another | `[ok]` | `tests/test_tools.py::test_merge` | M5 |
| `cli.bulk-input` | addresses from a file or pipe, extracted from log lines; table, CSV and JSON output | `[ok]` | `tests/test_bulk.py::test_extract_addresses_from_log_lines` (ports, brackets, punctuation; timestamps and versions skipped), `tests/test_bulk.py::test_extract_is_bounded`, `tests/test_bulk.py::test_render_formats`, `tests/test_bulk.py::test_cli_announced_and_scan_from_a_file`; `scan`, `members` and `announced` read files or stdin and refuse input over `--max-bytes`; the older offline commands still take one item per line | M5 |
| `mcp.server` | optional MCP server with the same operations, offline unless a live lookup is asked for | `[ok]` | `tests/test_mcp_server.py::test_tools_listed`, `tests/test_mcp_server.py::test_pure_tools_answer_without_a_store`, `tests/test_mcp_server.py::test_no_network_unless_started_with_the_flags`; `lookup`, `lookup_many` and the five offline tools (`PURE_TOOLS`); country and AS membership are not offered because the `tools.*` rows for them are `[part]` | M6 |

## 2. Milestones

- M1 -- registry, route and AS name from the default datasets, offline.
- M2 -- RPKI state, operator locations and DB-IP estimates.
- M3 -- live reverse DNS and RDAP, verified against real servers.
- M4 -- the open download and geofeed rows of section 1.
- M5 -- the address and subnet tools and bulk input on the command line.
- M6 -- the optional MCP server.

## 3. Decisions for the owner

- **D1.** Tier and wave: the project is untiered and unsequenced.
- **D2.** The 10-peer threshold for a route to be preferred is this project's own choice.
- **D3.** Resolved 2026-12-14: CI installs `bgpspy` from PyPI, so no token is needed.
- **D4.** Publication: decided 2026-12-14 (PyPI, after `bgpspy`). The data terms still restrict redistributing the store.
- **D5.** The name: decided 2026-12-14, `ipcontext` (created as `addrspy`), since the tools of M5 make it more than address lookup.

## 4. What has met real data (2026-12-14)

- `update` with `delegated`, `bgp`, `asnames`: 0.67 million, 1.57 million and 0.12 million entries; 51 s, 708 MB peak.
- `dbip`: 7.5 million ranges; 84 s, 41 MB peak.
- `geofeed`: 458,270 entries from 5,577 of 6,446 feeds; 17 minutes, 5.5 GB peak.
- `rdap`: one lookup of 1.1.1.1.
- `dnsbl` (2026-12-15): one real zone, `b.barracudacentral.org`, through 1.1.1.1: it passed the self-check (127.0.0.2 listed, 127.0.0.1 not) and 8.8.8.8 came back not listed. Root resolution is blocked on that network, so `--dns-server` was needed. Spamhaus's zen, SORBS and SpamCop gave no answer for the test entry from that network, reason unknown. A real listing of a real address was not seen.
- `aws`: 17,954 entries merged to 11,597 prefixes from `ip-ranges.json` 2026-12-15; a second update 0.7 s (conditional request).
- `azure` (2026-12-15): the download page then `ServiceTags_Public_20261207.json` (4.6 MB, 3,398 service tags): 66,604 prefixes, 12.4 s, dated 2026-12-08 by the server. The first real run failed with `Invalid IPv6 URL` on the page's `//]]` and is the reason for the test above. A real prune removed a stand-in for last week's file and kept a China file and an unrelated one.
- `gcp`, `oci`, `github`, `cloudflare`, `fastly`, `tor` (2026-12-15): 1,169, 1,121, 7,894, 22, 24 and 1,362 entries; all seven provider datasets 12.7 s. `fastly` and `github` send no `Last-Modified`, so they are undated.
- `vrp` and a full MRT RIB: not run.
