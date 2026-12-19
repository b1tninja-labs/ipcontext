"""`ipcontext`: fill the local store, then ask it about addresses."""

from __future__ import annotations

import argparse
import json
import os
import sys
from collections.abc import Sequence
from ipaddress import ip_address
from pathlib import Path
from typing import Any

from ipcontext import bulk, live, tools, update
from ipcontext.enrich import Enrichment, enrich
from ipcontext.store import Store


def default_dir() -> Path:
    if override := os.environ.get("IPCONTEXT_DIR"):
        return Path(override)
    if sys.platform == "win32" and (local := os.environ.get("LOCALAPPDATA")):
        return Path(local) / "ipcontext"
    return Path(os.environ.get("XDG_CACHE_HOME") or Path.home() / ".cache") / "ipcontext"


def _parser() -> argparse.ArgumentParser:
    names = ", ".join(update.DATASETS)
    parser = argparse.ArgumentParser(
        prog="ipcontext", description="What is known about an IP address."
    )
    parser.add_argument(
        "--dir", type=Path, help="data directory (default: IPCONTEXT_DIR or the user cache)"
    )
    commands = parser.add_subparsers(dest="command", required=True)

    up = commands.add_parser("update", help="download datasets into the store")
    up.add_argument(
        "names",
        nargs="*",
        metavar="DATASET",
        help=f"{names}; default: {' '.join(update.DEFAULT_DATASETS)}",
    )

    load = commands.add_parser("load", help="load a dataset from local files")
    load.add_argument("name", metavar="DATASET", help=names)
    load.add_argument("files", nargs="+", type=Path, metavar="FILE")

    commands.add_parser("status", help="what is loaded")
    commands.add_parser("sources", help="where each dataset comes from and on what terms")

    look = commands.add_parser("lookup", help="report on addresses")
    look.add_argument("addresses", nargs="+", metavar="ADDRESS")
    look.add_argument("--json", action="store_true", help="one JSON object per address")
    look.add_argument(
        "--rdns", action="store_true", help="also ask DNS for the name (network; needs namespy)"
    )
    look.add_argument(
        "--dns-server",
        metavar="ADDRESS",
        help="send --rdns and --dnsbl to this resolver, not the root servers",
    )
    look.add_argument(
        "--dnsbl",
        action="append",
        metavar="ZONE",
        help="also ask this DNS blocklist (network; needs namespy; repeat for more, at most "
        f"{live.MAX_ZONES}). Sends each public IPv4 address to the list's operator, who can see "
        "the query. There are no default zones: public lists restrict volume and use, so you choose",
    )
    look.add_argument(
        "--rdap",
        action="store_true",
        help="also ask the registry for the holder (network; needs registrata)",
    )

    def listing(sub: argparse.ArgumentParser, name: str, help_text: str) -> None:
        sub.add_argument(
            name, nargs="*", help=f"{help_text}; with none, or `-`, read one per line from stdin"
        )
        sub.add_argument("--json", action="store_true", help="JSON instead of text")

    ipc = commands.add_parser("ip", help="describe addresses without any data (offline)")
    listing(ipc, "addresses", "addresses")
    sub = commands.add_parser("subnet", help="describe a prefix, optionally split it (offline)")
    sub.add_argument("prefix")
    sub.add_argument("--split", type=int, metavar="LEN", help="list the subnets of this length")
    sub.add_argument("--json", action="store_true", help="JSON instead of text")
    inn = commands.add_parser("in", help="which of the given networks contain an address or prefix")
    inn.add_argument("query", help="an address or prefix")
    inn.add_argument("networks", nargs="*", help="networks; with none, or `-`, read from stdin")
    inn.add_argument("--json", action="store_true", help="JSON instead of text")
    grp = commands.add_parser("group", help="reduce addresses to the prefixes that cover them")
    listing(grp, "addresses", "addresses")
    grp.add_argument(
        "--spread", type=int, default=8, metavar="BITS", help="host bits one group may span (8)"
    )
    mrg = commands.add_parser("merge", help="collapse adjacent and contained prefixes")
    listing(mrg, "prefixes", "prefixes")

    def logs(sub: argparse.ArgumentParser) -> None:
        sub.add_argument(
            "files",
            nargs="*",
            type=Path,
            metavar="FILE",
            help="text files; with none, or `-`, stdin",
        )
        sub.add_argument("--format", choices=bulk.FORMATS, default="table", help="output (table)")
        sub.add_argument(
            "--max-bytes",
            type=int,
            default=bulk.MAX_BYTES,
            metavar="N",
            help=f"refuse more input than this ({bulk.MAX_BYTES})",
        )

    scan = commands.add_parser(
        "scan", help="find the addresses in log text and report on each (needs the store)"
    )
    logs(scan)
    mem = commands.add_parser(
        "members", help="which addresses in log text are in a country or AS (needs the store)"
    )
    logs(mem)
    mem.add_argument("--country", action="append", default=[], metavar="CC", help="repeatable")
    mem.add_argument("--asn", action="append", default=[], metavar="ASN", help="repeatable")
    mem.add_argument("--all", action="store_true", help="in every given set, not any")
    mem.add_argument("--only", action="store_true", help="print only the members")
    ann = commands.add_parser(
        "announced",
        help="group the addresses in log text by announced prefix, one lookup per prefix",
    )
    logs(ann)
    ann.add_argument("--members", action="store_true", help="list the addresses of each group")
    return parser


def _text(found: Enrichment, extra: dict[str, Any]) -> str:
    lines = [found.address]
    if found.scope:
        lines.append(f"  scope       {found.scope} (nothing to look up)")
        return "\n".join(lines)
    if reg := found.registration:
        lines.append(
            f"  registered  {reg.country or '??'} by {reg.registry}, {reg.status} {reg.prefix} {reg.date or ''}".rstrip()
        )
    if route := found.route:
        if not route.origins:
            lines.append(f"  announced   {route.prefix} with no single origin AS")
        for origin in route.origins:
            rpki = f", RPKI {origin.rpki}" if origin.rpki else ""
            lines.append(
                f"  announced   {route.prefix} by AS{origin.asn} {origin.name or ''} ({origin.peers} peers{rpki})"
            )
    if place := found.location:
        where = (
            ", ".join(part for part in (place.city, place.region, place.country) if part)
            or "location withheld"
        )
        lines.append(f"  operator says {where} ({place.prefix})")
    for cloud in found.cloud:
        regions = f" in {', '.join(cloud.regions)}" if cloud.regions else ""
        lines.append(
            f"  published   {cloud.provider} {', '.join(cloud.services)}{regions} ({cloud.prefix})"
            " - a published range, not who is using the address"
        )
    if found.relay:
        lines.append(
            f"  relay       Tor exit relay ({found.relay.prefix})"
            " - on the Tor Project's published exit list; relays change hourly"
        )
    if guess := found.estimate:
        where = ", ".join(part for part in (guess.city, guess.region, guess.country) if part)
        point = ""
        if guess.latitude is not None and guess.longitude is not None:
            point = f" [{guess.latitude:.3f}, {guess.longitude:.3f}]"
        lines.append(f"  estimated   {where}{point}")
    for key, value in extra.items():
        if key == "dnsbl":
            lines.extend(_blocklist_lines(value))
        else:
            lines.append(f"  {key:<11} {value}")
    if len(lines) == 1:
        lines.append(
            "  nothing known" if found.data else "  no data loaded: run `ipcontext update`"
        )
    if found.estimate:
        lines.append(f"  {found.estimate.attribution}")
    return "\n".join(lines)


def _blocklist_lines(results: list[dict[str, Any]]) -> list[str]:
    """Each blocklist's answer in words. The values are the list's own and are not interpreted."""
    lines = []
    for r in results:
        zone, status = r["zone"], r["status"]
        if status == "listed":
            what = f"listed, answered {', '.join(r['answers'])} (the list's own meaning; not interpreted)"
        elif status == "not_listed":
            what = "not listed (as asked; that is not a clean bill)"
        elif status == "unavailable":
            what = f"could not be asked ({r['reason']})"
        elif status == "unusable":
            what = f"not used: {r['reason']}"
        elif status == "unexpected":
            what = f"answered something that is not a listing ({r['reason']})"
        else:
            what = f"not asked ({r['reason']})"
        lines.append(f"  blocklist   {zone}: {what}")
    return lines


def _live(found: Enrichment, args: argparse.Namespace, directory: Path) -> dict[str, Any]:
    """The network lookups that were asked for. A failure is reported beside the offline answer."""
    extra: dict[str, Any] = {}
    if found.scope:
        return extra
    if args.rdns:
        try:
            extra["reverse_dns"] = live.reverse_dns(found.address, via=args.dns_server)
        except live.LiveError as exc:
            extra["reverse_dns_error"] = str(exc)
    if args.rdap:
        try:
            extra["rdap"] = live.rdap(found.address, cache_dir=directory / "rdap")
        except live.LiveError as exc:
            extra["rdap_error"] = str(exc)
    return extra


def _items(given: list[str]) -> list[str]:
    """Arguments, or one per line from stdin when none are given or the only one is `-`."""
    if given and given != ["-"]:
        return given
    return [line.split("#")[0].strip() for line in sys.stdin if line.split("#")[0].strip()]


def _offline(args: argparse.Namespace) -> int:
    """The commands that need no store: they never create the data directory."""
    try:
        if args.command == "ip":
            results = [tools.ip_info(text) for text in _items(args.addresses)]
            for info in results:
                print(
                    json.dumps(info)
                    if args.json
                    else "\n".join(f"{k}: {v}" for k, v in info.items()) + "\n"
                )
        elif args.command == "subnet":
            info = tools.subnet(args.prefix, args.split)
            print(
                json.dumps(info) if args.json else "\n".join(f"{k}: {v}" for k, v in info.items())
            )
        elif args.command == "in":
            found = tools.NetworkSet(_items(args.networks)).query(args.query)
            if args.json:
                print(
                    json.dumps(
                        {
                            "containing": [str(n) for n in found.containing],
                            "contained": [str(n) for n in found.contained],
                        }
                    )
                )
            else:
                for network in found.overlapping:
                    print(network)
            return 0 if found else 1
        elif args.command == "group":
            for g in tools.group(_items(args.addresses), max_spread=args.spread):
                if args.json:
                    print(
                        json.dumps(
                            {
                                "prefix": str(g.prefix),
                                "count": g.count,
                                "occurrences": g.occurrences,
                                "first": str(g.first),
                                "last": str(g.last),
                            }
                        )
                    )
                else:
                    print(f"{g.prefix}\t{g.count}")
        elif args.command == "merge":
            merged = tools.merge(_items(args.prefixes))
            if args.json:
                print(
                    json.dumps(
                        {
                            "merged": merged.as_strings(),
                            "duplicates": [str(n) for n in merged.duplicates],
                        }
                    )
                )
            else:
                print("\n".join(merged.as_strings()))
    except ValueError as exc:
        print(f"ipcontext: {exc}", file=sys.stderr)
        return 2
    return 0


def _bulk(args: argparse.Namespace) -> int:
    """The log-text commands. They read the store but never create the data directory."""
    path = (args.dir or default_dir()) / "ipcontext.sqlite"
    try:
        text = bulk.read_inputs(args.files, max_bytes=args.max_bytes)
        addresses = bulk.extract_addresses(text)
        if not path.is_file():
            print("ipcontext: no data loaded: run `ipcontext update`", file=sys.stderr)
            return 1
        with Store(path) as store:
            if args.command == "scan":
                rows = bulk.summary_rows(store, addresses)
            elif args.command == "members":
                members = bulk.membership(
                    store, addresses, countries=args.country, asns=args.asn, require_all=args.all
                )
                rows = bulk.member_rows([m for m in members if m.member or not args.only])
            else:
                rows = bulk.group_rows(
                    bulk.group_announced(store, addresses), with_members=args.members
                )
    except (OSError, ValueError) as exc:
        print(f"ipcontext: {exc}", file=sys.stderr)
        return 2
    if out := bulk.render(rows, args.format):
        print(out)
    return 0


def main(argv: Sequence[str] | None = None) -> int:
    args = _parser().parse_args(argv)
    if args.command in {"scan", "members", "announced"}:
        return _bulk(args)
    if args.command in {"ip", "subnet", "in", "group", "merge"}:
        return _offline(args)
    if args.command == "sources":
        for dataset in update.DATASETS.values():
            print(f"{dataset.name}{' (default)' if dataset.default else ''}\n  {dataset.terms}")
            for url in dataset.urls:
                print(f"  {url}")
            if dataset.discover:
                print(f"  (a page: the file, {dataset.discover.what}, is found on it)")
        return 0

    if args.command == "lookup":
        try:
            addresses = [ip_address(text) for text in args.addresses]
        except ValueError as exc:
            print(f"ipcontext: {exc}", file=sys.stderr)
            return 2

    directory = args.dir or default_dir()
    directory.mkdir(parents=True, exist_ok=True)
    with Store(directory / "ipcontext.sqlite") as store:
        if args.command == "update":
            try:
                results = update.update(store, directory / "downloads", args.names or None)
            except ValueError as exc:
                print(f"ipcontext: {exc}", file=sys.stderr)
                return 2
            for result in results:
                note = f" ({result.note})" if result.note else ""
                print(f"{result.name}: {result.error or f'{result.rows} entries{note}'}")
            return 1 if any(result.error for result in results) else 0
        if args.command == "load":
            try:
                rows = update.load_files(
                    store, args.name, args.files, cache_dir=directory / "downloads"
                )
            except (OSError, ValueError, EOFError) as exc:
                print(f"ipcontext: {exc}", file=sys.stderr)
                return 1
            print(f"{args.name}: {rows} entries")
            return 0
        if args.command == "status":
            for info in store.datasets().values():
                print(
                    f"{info.dataset}: {info.rows} entries, data {info.data_date or 'undated'}, loaded {info.loaded_at}"
                )
            return 0
        blocklists: dict[str, list[live.DnsblResult]] = {}
        if args.command == "lookup" and args.dnsbl:
            try:
                blocklists = live.dnsbl_many(addresses, args.dnsbl, via=args.dns_server)
            except ValueError as exc:
                print(f"ipcontext: {exc}", file=sys.stderr)
                return 2
            except live.LiveError as exc:
                print(f"ipcontext: {exc}", file=sys.stderr)
                return 1
        for address in addresses:
            found = enrich(store, address)
            extra = _live(found, args, directory)
            if blocklists and not found.scope:
                extra["dnsbl"] = [r.to_dict() for r in blocklists[str(address)]]
            print(json.dumps(found.to_dict() | extra) if args.json else _text(found, extra))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
