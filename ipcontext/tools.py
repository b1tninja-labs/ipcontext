"""Offline address and prefix tools: nothing here opens a socket or reads the store.

Only the standard library's `ipaddress` is used. Every function takes strings or
`ipaddress` objects and returns plain dicts, lists and dataclasses, so a caller can
print or serialise the result without knowing the module.
"""

from __future__ import annotations

import bisect
import ipaddress
from collections import Counter
from collections.abc import Iterable, Sequence
from dataclasses import dataclass, field

type Address = ipaddress.IPv4Address | ipaddress.IPv6Address
type Network = ipaddress.IPv4Network | ipaddress.IPv6Network

MAX_SPLIT = 65536
_TEREDO_NET = ipaddress.IPv6Network("2001::/32")
_SIXTOFOUR_NET = ipaddress.IPv6Network("2002::/16")


def _addr(value: str | Address) -> Address:
    return value if not isinstance(value, str) else ipaddress.ip_address(value.strip())


def _net(value: str | Network | Address) -> Network:
    if isinstance(value, ipaddress.IPv4Network | ipaddress.IPv6Network):
        return value
    if isinstance(value, ipaddress.IPv4Address | ipaddress.IPv6Address):
        return ipaddress.ip_network(value)
    return ipaddress.ip_network(value.strip(), strict=False)


def ip_info(addr: str | Address) -> dict[str, object]:
    """Describe one address.

    Keys: version, canonical, compressed, exploded, reverse_pointer, integer, hex,
    is_private, is_global, is_multicast, is_loopback, is_link_local, is_reserved,
    is_unspecified, ipv4_mapped, sixtofour, teredo (the last three are None unless
    the address embeds an IPv4 address in that way).
    """
    a = _addr(addr)
    info: dict[str, object] = {
        "version": a.version,
        "canonical": str(a),
        "compressed": a.compressed,
        "exploded": a.exploded,
        "reverse_pointer": a.reverse_pointer,
        "integer": int(a),
        "hex": f"0x{int(a):0{a.max_prefixlen // 4}x}",
        "is_private": a.is_private,
        "is_global": a.is_global,
        "is_multicast": a.is_multicast,
        "is_loopback": a.is_loopback,
        "is_link_local": a.is_link_local,
        "is_reserved": a.is_reserved,
        "is_unspecified": a.is_unspecified,
        "ipv4_mapped": None,
        "sixtofour": None,
        "teredo": None,
    }
    if isinstance(a, ipaddress.IPv6Address):
        if a.ipv4_mapped is not None:
            info["ipv4_mapped"] = str(a.ipv4_mapped)
        if a.sixtofour is not None:
            info["sixtofour"] = str(a.sixtofour)
        if a.teredo is not None:
            server, client = a.teredo
            info["teredo"] = {"server": str(server), "client": str(client)}
    return info


def subnet(
    prefix: str | Network, new_prefix: int | None = None, *, limit: int = MAX_SPLIT
) -> dict[str, object]:
    """Describe a prefix and optionally split it into subnets of length `new_prefix`.

    A host bit set in `prefix` is tolerated (192.0.2.7/24 is read as 192.0.2.0/24).
    A split that would produce more than `limit` (default 65536) subnets raises
    ValueError before any subnet is built; so does a `new_prefix` shorter than the
    prefix or longer than the address length.
    """
    n = _net(prefix)
    size = n.num_addresses
    v4 = n.version == 4
    if size > 2 and v4:
        first, last = n[1], n[-2]
    elif size == 2 and v4:
        first, last = n[0], n[-1]  # /31, RFC 3021: both addresses are hosts
    elif v4:
        first = last = n[0]  # /32
    else:
        first, last = n[0], n[-1]  # IPv6 has no broadcast address and no reserved host
    out: dict[str, object] = {
        "version": n.version,
        "network": str(n),
        "network_address": str(n.network_address),
        "broadcast": str(n.broadcast_address) if v4 else None,
        "last_address": str(n.broadcast_address),
        "netmask": str(n.netmask),
        "hostmask": str(n.hostmask),
        "prefixlen": n.prefixlen,
        "first_host": str(first),
        "last_host": str(last),
        "num_addresses": size,
    }
    if new_prefix is not None:
        if not n.prefixlen <= new_prefix <= n.max_prefixlen:
            raise ValueError(
                f"new prefix /{new_prefix} is outside /{n.prefixlen}../{n.max_prefixlen}"
            )
        count = 1 << (new_prefix - n.prefixlen)
        if count > limit:
            raise ValueError(f"split would produce {count} subnets, more than the limit of {limit}")
        out["subnets"] = [str(s) for s in n.subnets(new_prefix=new_prefix)]
    return out


def range_to_cidrs(first: str | Address, last: str | Address) -> list[str]:
    """The smallest list of prefixes covering exactly first..last inclusive."""
    a, b = _addr(first), _addr(last)
    if a.version != b.version:
        raise ValueError("range ends are of different IP versions")
    return [str(n) for n in ipaddress.summarize_address_range(a, b)]


@dataclass(frozen=True)
class Membership:
    """Result of a query against a `NetworkSet`.

    `containing`: networks that contain the whole query, shortest prefix first.
    `contained`: networks lying inside the query (empty for a single address).
    `overlapping` is the union; for CIDR blocks two prefixes overlap exactly when one
    contains the other, so there is no partial overlap.
    """

    containing: tuple[Network, ...] = field(default_factory=tuple)
    contained: tuple[Network, ...] = field(default_factory=tuple)

    @property
    def overlapping(self) -> tuple[Network, ...]:
        return self.containing + tuple(n for n in self.contained if n not in self.containing)

    def __bool__(self) -> bool:
        return bool(self.containing or self.contained)


class NetworkSet:
    """A set of networks indexed for containment queries.

    Build: O(n log n) to sort and de-duplicate, then one stack sweep to give each
    network its enclosing network (CIDR blocks are either nested or disjoint, so the
    enclosing relation is a forest). Query: one bisect, O(log n), plus the depth of
    the chain that contains the query, plus the number of networks reported as inside
    it. There is never a scan of the whole set.
    """

    def __init__(self, networks: Iterable[str | Network]) -> None:
        self._starts: dict[int, list[int]] = {4: [], 6: []}
        self._nets: dict[int, list[Network]] = {4: [], 6: []}
        self._parent: dict[int, list[int]] = {4: [], 6: []}
        unique = sorted(
            {_net(n) for n in networks},
            key=lambda n: (n.version, int(n.network_address), n.prefixlen),
        )
        stacks: dict[int, list[int]] = {4: [], 6: []}
        for n in unique:
            v = n.version
            stack = stacks[v]
            start = int(n.network_address)
            while stack and int(self._nets[v][stack[-1]].broadcast_address) < start:
                stack.pop()
            self._parent[v].append(stack[-1] if stack else -1)
            stack.append(len(self._nets[v]))
            self._nets[v].append(n)
            self._starts[v].append(start)

    def __len__(self) -> int:
        return len(self._nets[4]) + len(self._nets[6])

    def query(self, item: str | Address | Network) -> Membership:
        q = _net(item)
        v = q.version
        nets, starts, parent = self._nets[v], self._starts[v], self._parent[v]
        q_start, q_end = int(q.network_address), int(q.broadcast_address)
        i = bisect.bisect_right(starts, q_start) - 1
        chain: list[Network] = []
        while i >= 0:
            n = nets[i]
            if int(n.broadcast_address) >= q_end:
                chain.append(n)
            elif int(n.broadcast_address) < q_start:
                i = parent[i]
                continue
            i = parent[i]
        chain.sort(key=lambda n: n.prefixlen)
        lo = bisect.bisect_left(starts, q_start)
        hi = bisect.bisect_right(starts, q_end)
        inside = [n for n in nets[lo:hi] if int(n.broadcast_address) <= q_end and n != q]
        return Membership(tuple(chain), tuple(inside))


def in_set(addr_or_prefix: str | Address | Network, networks: Iterable[str | Network]) -> list[str]:
    """Which of `networks` contain the address or prefix (all of it), shortest first."""
    return [str(n) for n in NetworkSet(networks).query(addr_or_prefix).containing]


def covers(outer: str | Network, inner: str | Address | Network) -> bool:
    """True when every address of `inner` lies in `outer` (equal prefixes cover each other)."""
    o, i = _net(outer), _net(inner)
    return o.version == i.version and i.subnet_of(o)  # type: ignore[arg-type]


def overlaps(a: str | Network, b: str | Network) -> bool:
    """True when the two prefixes share at least one address."""
    x, y = _net(a), _net(b)
    return x.version == y.version and x.overlaps(y)


@dataclass(frozen=True)
class Group:
    prefix: Network
    count: int  # distinct addresses in the group
    occurrences: int  # input lines, duplicates included
    first: Address
    last: Address


def group(addrs: Iterable[str | Address], *, max_spread: int = 8) -> list[Group]:
    """Reduce addresses to the tightest prefixes that cover them, with member counts.

    `max_spread` is the most host bits a covering prefix may have: a group is never
    wider than /32-max_spread (IPv4) or /128-max_spread (IPv6); the default 8 gives
    /24 and /120. 0 yields one /32 or /128 per distinct address.

    Algorithm. Parse and de-duplicate, split by IP version, sort each version as
    integers. Cut the sorted run into buckets by `addr >> max_spread`: two addresses
    share a bucket exactly when one aligned block of 2**max_spread addresses holds
    both, and no prefix with at most max_spread host bits can span two buckets, so
    the bucket count is the minimum number of prefixes. Each bucket is then
    tightened to the longest prefix common to its lowest and highest member, so a
    bucket holding 10.0.0.1 and 10.0.0.2 reports 10.0.0.0/30, not /24. Output is
    ordered by version then address.

    Worst case: O(n log n) time for the sort and O(n) memory; the bucketing and the
    tightening are one linear pass, so n addresses all in different buckets give n
    groups, one per address. Invalid input raises ValueError from `ipaddress`.
    """
    if max_spread < 0:
        raise ValueError("max_spread must not be negative")
    counts: Counter[Address] = Counter(_addr(a) for a in addrs)
    result: list[Group] = []
    for version in (4, 6):
        members = sorted((int(a), a, c) for a, c in counts.items() if a.version == version)
        if not members:
            continue
        bits = 32 if version == 4 else 128
        spread = min(max_spread, bits)
        i = 0
        while i < len(members):
            bucket = members[i][0] >> spread
            j = i
            while j < len(members) and members[j][0] >> spread == bucket:
                j += 1
            lo, hi = members[i], members[j - 1]
            free = (lo[0] ^ hi[0]).bit_length()
            net = ipaddress.ip_network((lo[0] >> free << free, bits - free))
            result.append(Group(net, j - i, sum(m[2] for m in members[i:j]), lo[1], hi[1]))
            i = j
    return result


@dataclass(frozen=True)
class MergeResult:
    merged: tuple[Network, ...]
    absorbed: dict[Network, tuple[Network, ...]]  # merged network -> inputs folded into it
    duplicates: tuple[Network, ...]  # inputs that repeated an earlier input

    def as_strings(self) -> list[str]:
        return [str(n) for n in self.merged]


def merge(prefixes: Iterable[str | Network]) -> MergeResult:
    """Collapse contained and adjacent prefixes (`ipaddress.collapse_addresses` semantics).

    `absorbed` maps each merged network that replaced two or more distinct inputs to
    those inputs, sorted; a network that came through unchanged is not listed.
    """
    seen: set[Network] = set()
    dups: list[Network] = []
    nets: list[Network] = []
    for p in prefixes:
        n = _net(p)
        if n in seen:
            dups.append(n)
            continue
        seen.add(n)
        nets.append(n)
    merged: list[Network] = []
    absorbed: dict[Network, tuple[Network, ...]] = {}
    for version in (4, 6):
        same = [n for n in nets if n.version == version]
        for m in ipaddress.collapse_addresses(same):  # type: ignore[type-var]
            parts = sorted(
                (n for n in same if n.subnet_of(m)),  # type: ignore[arg-type]
                key=lambda n: (int(n.network_address), n.prefixlen),
            )
            merged.append(m)
            if len(parts) > 1:
                absorbed[m] = tuple(parts)
    return MergeResult(tuple(merged), absorbed, tuple(dups))


def subtract(base: Iterable[str | Network], remove: Iterable[str | Network]) -> list[Network]:
    """The smallest prefix list covering `base` minus every address of `remove`."""
    result = list(merge(base).merged)
    for r in merge(remove).merged:
        nxt: list[Network] = []
        for n in result:
            if n.version != r.version or not n.overlaps(r):
                nxt.append(n)
            elif not n.subnet_of(r):  # type: ignore[arg-type]
                nxt.extend(n.address_exclude(r))  # type: ignore[arg-type]
        result = nxt
    return list(merge(result).merged)


__all__: Sequence[str] = [
    "Group",
    "Membership",
    "MergeResult",
    "NetworkSet",
    "covers",
    "group",
    "in_set",
    "ip_info",
    "merge",
    "overlaps",
    "range_to_cidrs",
    "subnet",
    "subtract",
]
