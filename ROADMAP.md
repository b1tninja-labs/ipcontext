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
| `sources.dbip.parse()` | DB-IP "IP to City Lite" CSV | `[ok]` | `tests/test_dbip.py::test_range_lookup`, `tests/test_dbip.py::test_gaps_and_unknown_ranges_give_nothing` | M2 |

### Lookup

| Obligation | Spec | Status | Where | Milestone |
|---|---|---|---|---|
| `enrich.enrich()` | joins the loaded datasets; longest prefix wins (RFC 8805 section 2.1) | `[ok]` | `tests/test_enrich.py::test_joins_registration_route_name_and_rpki`, `tests/test_enrich.py::test_ipv6_and_mapped_addresses` | M1 |
| `enrich.scope_of()` | non-global addresses are not looked up | `[ok]` | `tests/test_enrich.py::test_private_addresses_are_not_looked_up` | M1 |
| `lookup.rpki-state` | RFC 6811 section 2, through bgpspy | `[ok]` | `tests/test_enrich.py::test_longest_prefix_wins_and_a_longer_announcement_is_invalid` | M2 |
| `lookup.widely-seen-route` | project policy: at least 10 peers, else the most specific | `[ok]` | `tests/test_enrich.py::test_a_barely_seen_more_specific_does_not_hide_the_route`, `tests/test_enrich.py::test_a_barely_seen_route_is_still_used_when_there_is_no_other` | M1 |
| `live.reverse_dns()` | RFC 1035 section 3.5; RFC 3596 section 2.5, through namespy | `[part]` | `tests/test_live.py::test_reverse_dns`, `tests/test_live.py::test_reverse_dns_failure`; never answered against a real server | M3 |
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
| `geofeed.crawl-memory` | the crawl stays under 1 GB | `[part]` | `tools/measure_crawl_memory.py` (needs the cached `data/`, so it is not a CI test). Measured 2026-12-19 on the cached downloads of 2026-12-14, offline: 5 registry dumps, 678905 references, 6446 feed URLs (5577 cached, 869 not), 458270 records, 477 s, peak working set 465 MiB. That is the parse step only: it excludes the 24 download threads, TLS and the store write, so the full crawl is not yet re-measured (it peaked at 5.5 GB before the TLS context was shared) | M4 |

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
- `vrp` and a full MRT RIB: not run.
