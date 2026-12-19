"""Join the stored datasets into one answer about an address. Offline: nothing here opens a socket."""

from __future__ import annotations

from dataclasses import asdict, dataclass
from ipaddress import IPv4Address, IPv6Address, ip_address
from typing import Any

from bgpspy.validate.origin import Vrp, rov_state

from ipcontext.records import Network, Record
from ipcontext.sources import aws
from ipcontext.sources.dbip import ATTRIBUTION
from ipcontext.store import Store

PROVIDERS = ("aws", "azure", "gcp", "oci", "github", "cloudflare", "fastly")
"""The published-range datasets, in the order an answer lists them."""

CATCH_ALL = {"aws": aws.GENERIC, "azure": "AzureCloud"}
"""A provider whose file repeats every range under one umbrella service, which is dropped when something more specific matched."""

MIN_PEERS = 10
"""A route seen by fewer collector peers gives way to a shorter one seen by at least this many."""


@dataclass(frozen=True, slots=True)
class Registration:
    """What the RIR delegated. The country is the holder's registration, not where the address is."""

    prefix: str
    registry: str
    country: str | None
    status: str
    date: str | None


@dataclass(frozen=True, slots=True)
class Origin:
    asn: int
    name: str | None
    peers: int
    rpki: str | None
    """`Valid`, `Invalid` or `NotFound`; None when no VRP data is loaded."""


@dataclass(frozen=True, slots=True)
class Route:
    prefix: str
    origins: tuple[Origin, ...]


@dataclass(frozen=True, slots=True)
class Location:
    """The operator's own claim about where a prefix is used (a geofeed)."""

    prefix: str
    country: str | None
    region: str | None
    city: str | None


@dataclass(frozen=True, slots=True)
class Estimate:
    """A third party's estimate (DB-IP Lite). Show `attribution` wherever this is shown."""

    first: str
    last: str
    country: str
    region: str | None
    city: str | None
    latitude: float | None
    longitude: float | None
    attribution: str


@dataclass(frozen=True, slots=True)
class Cloud:
    """A cloud provider's published range that holds the address.

    This says who *publishes* the prefix and for which services and Regions, not who is using the
    address: an EC2 address is some customer's. `prefix` is the most specific range that held it;
    `services` and `regions` are everything every holding range lists.
    """

    provider: str
    prefix: str
    services: tuple[str, ...]
    regions: tuple[str, ...]


@dataclass(frozen=True, slots=True)
class Relay:
    """An address on a published list of relays. Today that is the Tor Project's exit list.

    It says the address was an exit relay when the list was made, not that it is now or was before.
    """

    kind: str
    prefix: str


@dataclass(frozen=True, slots=True)
class Enrichment:
    address: str
    scope: str | None
    """Why there is nothing to look up (`private`, `loopback`, ...), or None for a public address."""
    registration: Registration | None
    route: Route | None
    location: Location | None
    estimate: Estimate | None
    cloud: tuple[Cloud, ...]
    """One entry per provider whose published ranges hold the address; empty when none do."""
    relay: Relay | None
    data: dict[str, str]
    """Each dataset consulted, with its data date or else the time it was loaded."""

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def scope_of(address: IPv4Address | IPv6Address) -> str | None:
    for name in ("unspecified", "loopback", "link_local", "multicast", "private", "reserved"):
        if getattr(address, f"is_{name}"):
            return name.replace("_", "-")
    return None if address.is_global else "not-global"


def enrich(store: Store, address: str | IPv4Address | IPv6Address) -> Enrichment:
    addr = ip_address(address) if isinstance(address, str) else address
    mapped = getattr(addr, "ipv4_mapped", None)
    if mapped is not None:
        addr = mapped
    scope = scope_of(addr)
    if scope is not None:
        return Enrichment(str(addr), scope, None, None, None, None, (), None, {})
    loaded = store.datasets()
    return Enrichment(
        str(addr),
        None,
        _registration(store, addr),
        _route(store, addr, rpki="vrp" in loaded),
        _location(store, addr),
        _estimate(store, addr),
        _cloud(store, addr),
        _relay(store, addr),
        {name: info.data_date or info.loaded_at for name, info in loaded.items()},
    )


def _registration(store: Store, addr: IPv4Address | IPv6Address) -> Registration | None:
    for network, data in store.covering("delegated", addr):
        return Registration(
            str(network), data["registry"], data["country"], data["status"], data["date"]
        )
    return None


def _best_route(covering: list[Record]) -> Record | None:
    """The most specific widely seen route, else the most specific one there is.

    A leak or a more-specific known to a few peers would otherwise hide the route that the rest of
    the table uses. A route with no origin (an AS set) carries no peer count and is taken as it is.
    """
    for network, data in covering:
        if not data["origins"] or max(peers for _, peers in data["origins"]) >= MIN_PEERS:
            return network, data
    return covering[0] if covering else None


def _route(store: Store, addr: IPv4Address | IPv6Address, *, rpki: bool) -> Route | None:
    best = _best_route(store.covering("bgp", addr))
    if best is None:
        return None
    network, data = best
    vrps = _vrps(store, network) if rpki else []
    origins = []
    for asn, peers in data["origins"]:
        known = store.key("asnames", asn)
        state = rov_state(network, asn, vrps).state.value if rpki else None
        origins.append(Origin(asn, known["name"] if known else None, peers, state))
    return Route(str(network), tuple(origins))


def _vrps(store: Store, route: Network) -> list[Vrp]:
    """The VRPs that cover the route: those on prefixes holding its first address and no longer than it."""
    return [
        Vrp(network, max_length, asn)
        for network, data in store.covering("vrp", route.network_address)
        if network.prefixlen <= route.prefixlen
        for max_length, asn in data["vrps"]
    ]


def _location(store: Store, addr: IPv4Address | IPv6Address) -> Location | None:
    for network, data in store.covering("geofeed", addr):
        return Location(str(network), data["country"], data["region"], data["city"])
    return None


def _cloud(store: Store, addr: IPv4Address | IPv6Address) -> tuple[Cloud, ...]:
    """Every provider dataset's answer for the address. A dataset that is not loaded has none."""
    found = []
    for provider in PROVIDERS:
        covering = store.covering(provider, addr)
        if not covering:
            continue
        services = {s for _, data in covering for s in data["services"]}
        generic = CATCH_ALL.get(provider)
        if generic is not None:
            services = services - {generic} or services  # the catch-all, unless it is all there is
        regions = {r for _, data in covering for r in data["regions"]}
        found.append(
            Cloud(provider, str(covering[0][0]), tuple(sorted(services)), tuple(sorted(regions)))
        )
    return tuple(found)


def _relay(store: Store, addr: IPv4Address | IPv6Address) -> Relay | None:
    for network, _ in store.covering("tor", addr):
        return Relay("tor-exit", str(network))
    return None


def _estimate(store: Store, addr: IPv4Address | IPv6Address) -> Estimate | None:
    found = store.range_of("dbip", addr)
    if found is None:
        return None
    first, last, data = found
    return Estimate(str(first), str(last), attribution=ATTRIBUTION, **data)
