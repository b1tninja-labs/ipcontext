# Where every claim in this repository comes from

Status checked with the `rfc_info` tool of the `primarysource` MCP server on 2026-12-14.

| Document | Status | Used for |
|---|---|---|
| RFC 8805 | Informational | geofeed file format (`sources/geofeed.py`); read |
| RFC 9632 (obsoletes RFC 9092) | Proposed Standard | geofeed discovery and use; read; section 6 quoted for the weekly refetch |
| RFC 6811 (updated by RFC 8481, RFC 8893) | Proposed Standard | origin validation states, implemented in `bgpspy.validate` |
| RFC 6396 | Proposed Standard | MRT RIB input, parsed by `bgpspy.archive` |
| RFC 9083 (STD 95) | Internet Standard | RDAP responses, read by `registrata` |
| RFC 1035 (STD 13), RFC 3596 (STD 88) | Internet Standard | reverse DNS names, resolved by `namespy` |
| RFC 5782 | Informational | DNS blocklists: name form (section 2.1), the test entries and the self-check (section 5), answers in 127/8 (sections 2.3 and 7), the operator can read query volume (section 7); sections 1 to 7 read; section 2.4 (IPv6 names) is read and not implemented; section 8 (references) not read |
| RFC 9877 | Proposed Standard | RDAP geofeed link; not implemented, text not read here |

Not RFCs:

- RIR Statistics Exchange Format: <https://ftp.ripe.net/pub/stats/ripencc/RIR-Statistics-Exchange-Format.txt>. The published files also carry `reserved` records, `iana` rows and `nro` headers that it does not list.
- RIS whois dumps: the column format is stated in the header of <https://www.ris.ripe.net/dumps/riswhoisdump.IPv4.gz>.
- AWS published ranges: <https://docs.aws.amazon.com/vpc/latest/userguide/aws-ip-ranges.html>, the file <https://ip-ranges.amazonaws.com/ip-ranges.json>. Members and the repeat-per-service shape were checked against the 2026-12 file. The documentation page was not read for terms beyond the file's own.
- Azure's published ranges (Service Tags, Public cloud): the download page <https://www.microsoft.com/en-us/download/details.aspx?id=56519> links `ServiceTags_Public_YYYYMMDD.json` on `download.microsoft.com`; the page's markup and the file's shape (`values`, `name`, `properties.region`, `systemService`, `addressPrefixes`) were checked against the 2026-12-07 file, and the 82 tags with no `systemService` were listed. Microsoft's terms and its Service Tag Discovery API were not read.
- Other published ranges, each a file the publisher serves; shapes checked against the 2026-12 files, terms not read beyond each file: Google Cloud <https://www.gstatic.com/ipranges/cloud.json>; Oracle Cloud <https://docs.oracle.com/iaas/tools/public_ip_ranges.json>; GitHub <https://api.github.com/meta>; Cloudflare <https://www.cloudflare.com/ips-v4> and `ips-v6`; Fastly <https://api.fastly.com/public-ip-list>; the Tor Project's exit list <https://check.torproject.org/torbulkexitlist>.
- DB-IP IP to City Lite: <https://db-ip.com/db/download/ip-to-city-lite>, CC BY 4.0. Columns were checked against the 2026-12 file.
