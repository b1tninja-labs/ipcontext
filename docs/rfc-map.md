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
| RFC 9877 | Proposed Standard | RDAP geofeed link; not implemented, text not read here |

Not RFCs:

- RIR Statistics Exchange Format: <https://ftp.ripe.net/pub/stats/ripencc/RIR-Statistics-Exchange-Format.txt>. The published files also carry `reserved` records, `iana` rows and `nro` headers that it does not list.
- RIS whois dumps: the column format is stated in the header of <https://www.ris.ripe.net/dumps/riswhoisdump.IPv4.gz>.
- AWS published ranges: <https://docs.aws.amazon.com/vpc/latest/userguide/aws-ip-ranges.html>, the file <https://ip-ranges.amazonaws.com/ip-ranges.json>. Members and the repeat-per-service shape were checked against the 2026-12 file. The documentation page was not read for terms beyond the file's own.
- DB-IP IP to City Lite: <https://db-ip.com/db/download/ip-to-city-lite>, CC BY 4.0. Columns were checked against the 2026-12 file.
