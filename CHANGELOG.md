# Changelog

## Unreleased

- `aws` dataset: AWS's published ranges (`ip-ranges.json`), loaded with `ipcontext update aws`. A lookup now says which services and Regions publish the prefix an address is in (`Enrichment.cloud`, one entry per provider), and says that a published range is not who is using the address. Not in the default set.
- First version: registry, origin AS, AS name and RPKI state; geofeed locations and DB-IP estimates; live reverse DNS and RDAP; the `ipcontext` command.
