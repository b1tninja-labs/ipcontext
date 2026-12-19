# ipcontext

What is known about an IP address, from open data kept on your own disk: the registry that delegated it and the holder's registration country, the announced prefix and origin AS, the AS name, the RPKI state of that announcement, and the location the operator publishes. Reverse DNS and a registry (RDAP) lookup are available on request.

This is pre-alpha. The registration country is where the holder registered, not where the address is used. Location comes from two other places, shown separately: what the operator publishes in a geofeed, and, if you load it, the estimate in DB-IP's free city database ("IP Geolocation by DB-IP", https://db-ip.com, CC BY 4.0; its terms require that credit wherever the data is shown).

## Install

Python 3.12 or newer.

    pip install ipcontext
    pip install "ipcontext[rdns,rdap]"   # for --rdns and --rdap

## Use

    ipcontext update                 # delegated, bgp, asnames
    ipcontext update vrp             # RPKI state (about 109 MB)
    ipcontext update dbip            # DB-IP Lite city estimates (CC BY 4.0, attribution required)
    ipcontext update aws             # AWS's published ranges: which service and Region publish a prefix (about 3 MB)
    ipcontext update azure           # Azure's Service Tags (about 5 MB; found on Microsoft's download page, a new file each week)
    ipcontext update gcp oci github cloudflare fastly   # more providers' published ranges
    ipcontext update tor             # the Tor Project's exit list
    ipcontext update geofeed         # operator locations (registry dumps of several hundred MB, then each feed)
    ipcontext lookup 1.1.1.1
    ipcontext lookup --json --rdns --rdap 1.1.1.1
    ipcontext lookup --dnsbl bl.example.org 192.0.2.99     # ask a DNS blocklist you choose (see Limits)
    ipcontext lookup --rdns --dns-server 1.1.1.1 8.8.8.8   # if resolving from the root is blocked
    ipcontext status
    ipcontext sources                # URLs and terms

Data goes to `--dir`, else `IPCONTEXT_DIR`, else the user cache directory. `ipcontext load DATASET FILE...` loads files you already have. Lookups are offline unless `--rdns` or `--rdap` is given; `lookup --rdap` and `--rdns` send the address to a DNS server or a registry.

In Python:

```python
from ipcontext.enrich import enrich
from ipcontext.store import Store

with Store("ipcontext.sqlite") as store:
    print(enrich(store, "1.1.1.1").to_dict())
```

## Address tools

These need no data and never create the data directory. With no arguments they read one item per line from stdin (`#` starts a comment).

    ipcontext ip 2001:db8::1                       # forms, scope, reverse name
    ipcontext subnet 192.0.2.0/24 --split 26       # describe a prefix, list its subnets
    ipcontext in 192.0.2.9 192.0.2.0/24 10.0.0.0/8 # which networks contain it (exit 1 if none)
    ipcontext group < addresses.txt                # shared covering prefixes with counts
    ipcontext merge < prefixes.txt                 # collapse adjacent and contained prefixes

The MCP server offers the same five as tools.

The next three read the store (they never create the data directory) and take log text, not one item per line: files or stdin, addresses extracted and deduplicated, at most `--max-bytes` (16 MiB) of input, output as `--format table`, `csv` or `json`. The commands are `scan` (country, announced prefix, origin AS per address), `members --country NL --asn 64496` (which addresses are in any of the given countries or ASes, or all with `--all`; a country matches the registration, the operator's geofeed or the estimate, and the answer says which) and `announced` (counts per announced prefix, one lookup per prefix; `--members` lists the addresses).

## MCP server

`pip install "ipcontext[mcp]"` adds `ipcontext-mcp`, a Model Context Protocol server over stdio with two read-only tools, `lookup` (one address) and `lookup_many` (at most 50), answering from the store that `ipcontext update` filled (`--dir` or `IPCONTEXT_DIR`). It is offline unless you start it with `--rdns` or `--rdap`; a client cannot turn those on. Everything it returns is third-party data and untrusted. Configure it as a stdio server in your MCP client with the command `ipcontext-mcp`.

## Data and terms

No data ships with this package. Each dataset is downloaded by you from its publisher and is used under that publisher's terms; several restrict redistribution. Do not redistribute the store without checking them. RFC 9632 section 6 advises against publishing aggregated geofeed data.

## Limits

- A cloud provider's published range says who publishes a prefix and for which services and Regions, not who is using an address in it: an EC2 address belongs to some customer. The `aws` file lists one prefix under several services, so "EC2, S3" means the range is in both lists, not that the address is both.
- `azure` finds its file by reading Microsoft's download page, because the file name changes every week; only an https link on exactly `download.microsoft.com` that names `ServiceTags_Public_YYYYMMDD.json` is followed, and the newest wins. If Microsoft changes the page, `update azure` says it found no link and keeps what was loaded. `AzureCloud` is Azure's umbrella tag (about a quarter of its prefixes are in nothing else), so it is shown only when nothing more specific matched, and a region is Azure's own code (`brazilse`), not a name. Earlier weekly downloads are removed after a good load.
- `github` lists GitHub-hosted runners under `actions` (about 7,500 prefixes); `fastly` and `github` send no `Last-Modified`, so their data date is unknown. `cloudflare` and `fastly` do not divide their ranges by service or Region, so they carry this project's label `EDGE`. The Tor list says an address was an exit relay when the list was made.
- `--dnsbl ZONE` asks a DNS blocklist (RFC 5782) and sends each public IPv4 address to that list's operator, who can read the volume. There are no default zones, because public lists restrict volume and use and this project has not read their terms. A zone is used only if `127.0.0.2` is listed and `127.0.0.1` is not; an answer outside `127.0.0.0/8` is not a listing. The answer is the list's own value and is not interpreted: it means whatever that list says it means. Not listed is not a clean bill. IPv6 and non-public addresses are not asked. Some lists refuse the large public resolvers; use `--dns-server` for your own.
- A route seen by fewer than 10 peers is passed over for a shorter, widely seen one. The threshold is this project's choice.
- One route source, RIPE RIS whois (or an MRT RIB through `ipcontext.sources.riswhois.from_mrt`). It shows what those collectors saw.
- An announcement whose origin is an AS set is shown with no origin.
- `update geofeed` asks thousands of operators' servers for their files; some answer with a web page instead. A fetched feed is reused for a week (RFC 9632 section 6). HTTP `Expires` is not read.
- Geofeed RPKI signatures (RFC 9632 section 5) are not verified.
- No RPKI validation of its own: `vrp` is another validator's output.
- The default datasets on 2026-12-14: 0.67 million delegation, 1.57 million route and 0.12 million AS name entries; `update` took 51 s, peaked at 708 MB of memory and made a 238 MB store (Windows 11, Python 3.14). `dbip` added 7.5 million ranges in 84 s using 41 MB of memory. `geofeed` added 458,270 entries from 5,577 of 6,446 feeds in 17 minutes and peaked at 5.5 GB of memory; parsing the same files again from the cache peaked at 514 MB, and the crawl now shares one TLS context, but it has not been re-measured. With all of these the store is 1.66 GB and the downloads 610 MB. `vrp` has not been run on published data.
