# Changelog

## Unreleased

- `aws` dataset: AWS's published ranges (`ip-ranges.json`), loaded with `ipcontext update aws`. A lookup now says which services and Regions publish the prefix an address is in (`Enrichment.cloud`, one entry per provider), and says that a published range is not who is using the address. Not in the default set.
- More published ranges as datasets: `gcp`, `oci`, `github`, `cloudflare`, `fastly`, and `tor` (the Tor Project's exit list). `Enrichment.cloud` lists one entry per provider whose ranges hold the address, and `Enrichment.relay` says an address is on the exit list. None is in the default set.
- `lookup --dnsbl ZONE`: ask a DNS blocklist (RFC 5782), with the zone self-check, no default zones, IPv4 and public addresses only, and the list's answer reported as it came. `live.dnsbl` and `live.dnsbl_many`.
- First version: registry, origin AS, AS name and RPKI state; geofeed locations and DB-IP estimates; live reverse DNS and RDAP; the `ipcontext` command.
