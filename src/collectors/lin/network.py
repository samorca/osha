"""
Linux network inventory and telemetry collector.

Coverage:

- network interfaces and interface indexes
- administrative and operational link state
- interface type, MTU, MAC address, broadcast address, and queue length
- IPv4 and IPv6 addresses
- IPv4 and IPv6 routes
- default gateways
- routing tables, route protocols, scopes, types, preferences, and metrics
- neighbor and ARP entries
- DNS resolver configuration
- interface statistics from sysfs
- interface aliases, master links, and virtual-device relationships
- host-to-interface and interface-to-address relationships
- route-to-interface and route-to-gateway relationships
- network inventory and traffic metrics

Primary sources:

- /sys/class/net
- /proc/net/dev
- /proc/net/route
- /proc/net/ipv6_route
- /proc/net/arp
- /etc/resolv.conf
- ip -j link
- ip -j address
- ip -j route
- ip -j -6 route
- ip -j neigh

The iproute2 JSON interface is optional enrichment. Basic interface,
statistics, IPv4 route, ARP, and resolver collection still works when the
`ip` executable is unavailable.

Security boundary:

Addresses, routes, interface identifiers, gateways, DNS resolver addresses,
and traffic counters are operational evidence.

This collector does not:

- capture packet payloads
- actively scan the network
- query remote hosts
- retain DNS search traffic or application request contents
- read VPN credentials, wireless passphrases, or private keys
"""

from __future__ import annotations

import hashlib
import ipaddress
import json
import os
import re
import shutil
import socket
import struct
import subprocess
from collections import Counter
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from pathlib import Path
from types import MappingProxyType
from typing import Any

from .schema import (
    LinuxCollectionResult,
    LinuxCollectorIssue,
    LinuxCollectorIssueSeverity,
    LinuxDomain,
    LinuxMetric,
    LinuxMetricType,
    LinuxRelationship,
    LinuxRelationshipType,
    LinuxResource,
    LinuxResourceKind,
    LinuxState,
    utc_now,
)
from .system import (
    LinuxSystemIdentity,
    collect_system_identity,
)


# ---------------------------------------------------------------------------
# Paths and limits
# ---------------------------------------------------------------------------

SYS_CLASS_NET = Path("/sys/class/net")
PROC_NET_DEV = Path("/proc/net/dev")
PROC_NET_ROUTE = Path("/proc/net/route")
PROC_NET_IPV6_ROUTE = Path("/proc/net/ipv6_route")
PROC_NET_ARP = Path("/proc/net/arp")
ETC_RESOLV_CONF = Path("/etc/resolv.conf")

MAX_FILE_BYTES = 64 * 1024 * 1024
MAX_COMMAND_OUTPUT_BYTES = 64 * 1024 * 1024
COMMAND_TIMEOUT_SECONDS = 20.0

MAX_INTERFACES = 100_000
MAX_ADDRESSES = 1_000_000
MAX_ROUTES = 1_000_000
MAX_NEIGHBORS = 1_000_000
MAX_DNS_SERVERS = 1_000
MAX_DNS_SEARCH_DOMAINS = 10_000


# ---------------------------------------------------------------------------
# Interface constants
# ---------------------------------------------------------------------------

_ARPHRD_TYPES = MappingProxyType(
    {
        0: "netrom",
        1: "ethernet",
        6: "ieee802",
        19: "atm",
        24: "loopback",
        32: "infiniband",
        256: "slip",
        512: "ppp",
        768: "tunnel",
        769: "tunnel6",
        772: "loopback",
        776: "sit",
        778: "ipip",
        783: "irda",
        801: "ieee80211",
        824: "netlink",
    }
)

_OPERSTATE_TO_STATE = MappingProxyType(
    {
        "up": LinuxState.ACTIVE,
        "down": LinuxState.INACTIVE,
        "dormant": LinuxState.WAITING,
        "lowerlayerdown": LinuxState.DEGRADED,
        "notpresent": LinuxState.INACTIVE,
        "testing": LinuxState.WAITING,
        "unknown": LinuxState.UNKNOWN,
    }
)


# ---------------------------------------------------------------------------
# Models
# ---------------------------------------------------------------------------

@dataclass(
    frozen=True,
    slots=True,
    kw_only=True,
)
class LinuxNetworkInterface:
    """One Linux network interface."""

    name: str
    index: int | None = None

    interface_type: str | None = None
    interface_type_number: int | None = None

    mac_address: str | None = None
    broadcast_address: str | None = None

    mtu: int | None = None
    tx_queue_length: int | None = None

    operational_state: str | None = None
    carrier: bool | None = None
    dormant: bool | None = None

    flags: tuple[str, ...] = ()
    alias: str | None = None
    qdisc: str | None = None

    master_interface: str | None = None
    parent_interface: str | None = None

    link_mode: int | None = None
    speed_mbps: int | None = None
    duplex: str | None = None

    namespace_id: str | None = None

    statistics: Mapping[str, int] = field(
        default_factory=lambda: MappingProxyType({})
    )

    observed_at: Any = field(
        default_factory=utc_now
    )

    def __post_init__(self) -> None:
        object.__setattr__(
            self,
            "flags",
            tuple(self.flags),
        )

        object.__setattr__(
            self,
            "statistics",
            MappingProxyType(
                {
                    str(key): int(value)
                    for key, value
                    in self.statistics.items()
                }
            ),
        )


@dataclass(
    frozen=True,
    slots=True,
    kw_only=True,
)
class LinuxNetworkAddress:
    """One address assigned to an interface."""

    interface: str
    family: str
    address: str
    prefix_length: int

    broadcast: str | None = None
    peer: str | None = None
    scope: str | None = None
    label: str | None = None

    valid_lifetime_seconds: int | None = None
    preferred_lifetime_seconds: int | None = None

    flags: tuple[str, ...] = ()
    dynamic: bool | None = None
    temporary: bool | None = None
    deprecated: bool | None = None

    observed_at: Any = field(
        default_factory=utc_now
    )

    @property
    def network(
        self,
    ) -> str | None:
        """Return the containing network."""

        try:
            network = ipaddress.ip_network(
                (
                    self.address,
                    self.prefix_length,
                ),
                strict=False,
            )
        except ValueError:
            return None

        return str(network)


@dataclass(
    frozen=True,
    slots=True,
    kw_only=True,
)
class LinuxNetworkRoute:
    """One Linux routing-table entry."""

    family: str
    destination: str

    interface: str | None = None
    gateway: str | None = None
    source: str | None = None
    preferred_source: str | None = None

    table: str | int | None = None
    protocol: str | None = None
    scope: str | None = None
    route_type: str | None = None

    metric: int | None = None
    preference: str | None = None
    flags: tuple[str, ...] = ()

    observed_at: Any = field(
        default_factory=utc_now
    )

    @property
    def default(
        self,
    ) -> bool:
        """Return whether this is a default route."""

        return self.destination in {
            "default",
            "0.0.0.0/0",
            "::/0",
        }


@dataclass(
    frozen=True,
    slots=True,
    kw_only=True,
)
class LinuxNetworkNeighbor:
    """One neighbor-cache or ARP entry."""

    interface: str
    destination: str

    link_layer_address: str | None = None
    state: tuple[str, ...] = ()
    flags: tuple[str, ...] = ()
    router: bool = False
    proxy: bool = False

    observed_at: Any = field(
        default_factory=utc_now
    )


@dataclass(
    frozen=True,
    slots=True,
    kw_only=True,
)
class LinuxDNSConfiguration:
    """Resolver configuration."""

    nameservers: tuple[str, ...] = ()
    search_domains: tuple[str, ...] = ()
    sortlist: tuple[str, ...] = ()
    options: tuple[str, ...] = ()

    source_path: str | None = None
    source_target: str | None = None

    observed_at: Any = field(
        default_factory=utc_now
    )


@dataclass(
    frozen=True,
    slots=True,
    kw_only=True,
)
class LinuxNetworkCollection:
    """Detailed network-domain collection."""

    identity: LinuxSystemIdentity

    interfaces: tuple[
        LinuxNetworkInterface,
        ...
    ] = ()

    addresses: tuple[
        LinuxNetworkAddress,
        ...
    ] = ()

    routes: tuple[
        LinuxNetworkRoute,
        ...
    ] = ()

    neighbors: tuple[
        LinuxNetworkNeighbor,
        ...
    ] = ()

    dns: LinuxDNSConfiguration | None = None

    resources: tuple[
        LinuxResource,
        ...
    ] = ()

    relationships: tuple[
        LinuxRelationship,
        ...
    ] = ()

    metrics: tuple[
        LinuxMetric,
        ...
    ] = ()

    issues: tuple[
        LinuxCollectorIssue,
        ...
    ] = ()

    attributes: Mapping[str, Any] = field(
        default_factory=lambda: MappingProxyType({})
    )

    def __post_init__(self) -> None:
        for name in (
            "interfaces",
            "addresses",
            "routes",
            "neighbors",
            "resources",
            "relationships",
            "metrics",
            "issues",
        ):
            object.__setattr__(
                self,
                name,
                tuple(
                    getattr(
                        self,
                        name,
                    )
                ),
            )

        object.__setattr__(
            self,
            "attributes",
            MappingProxyType(
                dict(
                    self.attributes
                )
            ),
        )


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def _read_bytes(
    path: Path,
    *,
    maximum_bytes: int = MAX_FILE_BYTES,
) -> bytes | None:
    """Read one bounded Linux system file."""

    try:
        with path.open("rb") as stream:
            return stream.read(
                maximum_bytes
            )
    except (
        FileNotFoundError,
        PermissionError,
        IsADirectoryError,
        OSError,
    ):
        return None


def _read_text(
    path: Path,
    *,
    maximum_bytes: int = MAX_FILE_BYTES,
) -> str | None:
    """Read one bounded Linux text file."""

    content = _read_bytes(
        path,
        maximum_bytes=maximum_bytes,
    )

    if content is None:
        return None

    return content.decode(
        "utf-8",
        errors="replace",
    ).strip()


def _read_link(
    path: Path,
) -> str | None:
    """Read one symbolic-link target."""

    try:
        return os.readlink(path)
    except (
        FileNotFoundError,
        PermissionError,
        OSError,
    ):
        return None


def _optional_text(
    value: Any,
) -> str | None:
    """Normalize optional text."""

    if value is None:
        return None

    text = str(value).strip()
    return text if text else None


def _safe_int(
    value: Any,
    *,
    base: int = 10,
) -> int | None:
    """Parse optional integer."""

    if value is None:
        return None

    try:
        return int(
            str(value).strip(),
            base,
        )
    except ValueError:
        return None


def _safe_bool(
    value: Any,
) -> bool | None:
    """Parse kernel/sysfs boolean."""

    numeric = _safe_int(value)

    if numeric is None:
        return None

    return numeric != 0


def _digest(
    value: str,
) -> str:
    """Return a short deterministic digest."""

    return hashlib.sha256(
        value.encode(
            "utf-8",
            errors="replace",
        )
    ).hexdigest()[:32]


def interface_resource_id(
    host_id: str,
    interface_name: str,
) -> str:
    """Build stable interface resource ID."""

    return (
        f"{host_id}/network-interface/"
        f"{_digest(interface_name)}"
    )


def address_resource_id(
    host_id: str,
    address: LinuxNetworkAddress,
) -> str:
    """Build stable address resource ID."""

    material = (
        address.interface
        + "|"
        + address.family
        + "|"
        + address.address
        + "/"
        + str(address.prefix_length)
    )

    return (
        f"{host_id}/network-address/"
        f"{_digest(material)}"
    )


def route_resource_id(
    host_id: str,
    route: LinuxNetworkRoute,
) -> str:
    """Build stable route resource ID."""

    material = "|".join(
        (
            route.family,
            route.destination,
            route.interface or "",
            route.gateway or "",
            str(route.table or ""),
            str(route.metric or ""),
        )
    )

    return (
        f"{host_id}/network-route/"
        f"{_digest(material)}"
    )


def neighbor_resource_id(
    host_id: str,
    neighbor: LinuxNetworkNeighbor,
) -> str:
    """Build stable neighbor resource ID."""

    return (
        f"{host_id}/network-neighbor/"
        f"{_digest(neighbor.interface + '|' + neighbor.destination)}"
    )


def gateway_resource_id(
    host_id: str,
    route: LinuxNetworkRoute,
) -> str:
    """Build stable gateway-address resource ID."""

    return (
        f"{host_id}/gateway/"
        f"{_digest(route.family + '|' + str(route.gateway))}"
    )


def dns_resource_id(
    host_id: str,
) -> str:
    """Build resolver-configuration resource ID."""

    return f"{host_id}/dns"


# ---------------------------------------------------------------------------
# Optional iproute2 command
# ---------------------------------------------------------------------------

def _run_ip_json(
    arguments: Sequence[str],
) -> Any | None:
    """Run an iproute2 command and parse JSON output."""

    executable = shutil.which("ip")

    if executable is None:
        return None

    try:
        completed = subprocess.run(
            (
                executable,
                "-j",
                *arguments,
            ),
            check=False,
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            timeout=COMMAND_TIMEOUT_SECONDS,
            env={
                "PATH": os.environ.get(
                    "PATH",
                    "/usr/sbin:/usr/bin:/sbin:/bin",
                ),
                "LC_ALL": "C",
                "LANG": "C",
            },
        )
    except (
        OSError,
        subprocess.TimeoutExpired,
    ):
        return None

    if completed.returncode != 0:
        return None

    content = completed.stdout[
        :MAX_COMMAND_OUTPUT_BYTES
    ]

    try:
        return json.loads(
            content.decode(
                "utf-8",
                errors="replace",
            )
        )
    except (
        json.JSONDecodeError,
        UnicodeError,
    ):
        return None


# ---------------------------------------------------------------------------
# Interface collection
# ---------------------------------------------------------------------------

def _interface_statistics(
    interface_path: Path,
) -> Mapping[str, int]:
    """Read interface statistics from sysfs."""

    statistics_path = (
        interface_path / "statistics"
    )

    output: dict[str, int] = {}

    try:
        entries = tuple(
            statistics_path.iterdir()
        )
    except (
        FileNotFoundError,
        PermissionError,
        OSError,
    ):
        return MappingProxyType({})

    for path in entries:
        numeric = _safe_int(
            _read_text(
                path,
                maximum_bytes=4096,
            )
        )

        if numeric is not None:
            output[path.name] = numeric

    return MappingProxyType(output)


def collect_sysfs_interfaces(
    *,
    observed_at: Any | None = None,
) -> tuple[
    LinuxNetworkInterface,
    ...
]:
    """Collect all visible interfaces from sysfs."""

    observed_at = (
        observed_at
        or utc_now()
    )

    try:
        entries = tuple(
            SYS_CLASS_NET.iterdir()
        )
    except (
        FileNotFoundError,
        PermissionError,
        OSError,
    ):
        return ()

    output: list[
        LinuxNetworkInterface
    ] = []

    for path in sorted(
        entries,
        key=lambda item: item.name,
    )[
        :MAX_INTERFACES
    ]:
        interface_type_number = _safe_int(
            _read_text(
                path / "type",
                maximum_bytes=4096,
            )
        )

        speed = _safe_int(
            _read_text(
                path / "speed",
                maximum_bytes=4096,
            )
        )

        if (
            speed is not None
            and speed < 0
        ):
            speed = None

        master_target = _read_link(
            path / "master"
        )

        parent_target = _read_link(
            path / "parent"
        )

        output.append(
            LinuxNetworkInterface(
                name=path.name,
                index=_safe_int(
                    _read_text(
                        path / "ifindex",
                        maximum_bytes=4096,
                    )
                ),
                interface_type=(
                    _ARPHRD_TYPES.get(
                        interface_type_number,
                        (
                            "type_"
                            + str(
                                interface_type_number
                            )
                            if interface_type_number
                            is not None
                            else None
                        ),
                    )
                ),
                interface_type_number=(
                    interface_type_number
                ),
                mac_address=_optional_text(
                    _read_text(
                        path / "address",
                        maximum_bytes=4096,
                    )
                ),
                broadcast_address=(
                    _optional_text(
                        _read_text(
                            path / "broadcast",
                            maximum_bytes=4096,
                        )
                    )
                ),
                mtu=_safe_int(
                    _read_text(
                        path / "mtu",
                        maximum_bytes=4096,
                    )
                ),
                tx_queue_length=_safe_int(
                    _read_text(
                        path / "tx_queue_len",
                        maximum_bytes=4096,
                    )
                ),
                operational_state=(
                    _optional_text(
                        _read_text(
                            path / "operstate",
                            maximum_bytes=4096,
                        )
                    )
                ),
                carrier=_safe_bool(
                    _read_text(
                        path / "carrier",
                        maximum_bytes=4096,
                    )
                ),
                dormant=_safe_bool(
                    _read_text(
                        path / "dormant",
                        maximum_bytes=4096,
                    )
                ),
                alias=_optional_text(
                    _read_text(
                        path / "ifalias",
                        maximum_bytes=64 * 1024,
                    )
                ),
                master_interface=(
                    Path(master_target).name
                    if master_target
                    else None
                ),
                parent_interface=(
                    Path(parent_target).name
                    if parent_target
                    else None
                ),
                link_mode=_safe_int(
                    _read_text(
                        path / "link_mode",
                        maximum_bytes=4096,
                    )
                ),
                speed_mbps=speed,
                duplex=_optional_text(
                    _read_text(
                        path / "duplex",
                        maximum_bytes=4096,
                    )
                ),
                statistics=(
                    _interface_statistics(path)
                ),
                observed_at=observed_at,
            )
        )

    return tuple(output)


def collect_ip_link_details(
) -> Mapping[str, Mapping[str, Any]]:
    """Collect iproute2 interface enrichment."""

    data = _run_ip_json(
        (
            "-details",
            "-statistics",
            "link",
            "show",
        )
    )

    if not isinstance(data, list):
        return MappingProxyType({})

    output: dict[
        str,
        Mapping[str, Any],
    ] = {}

    for item in data:
        if not isinstance(
            item,
            Mapping,
        ):
            continue

        name = _optional_text(
            item.get("ifname")
        )

        if name is None:
            continue

        output[name] = (
            MappingProxyType(dict(item))
        )

    return MappingProxyType(output)


def merge_interface_details(
    interfaces: Sequence[
        LinuxNetworkInterface
    ],
    details: Mapping[
        str,
        Mapping[str, Any]
    ],
) -> tuple[
    LinuxNetworkInterface,
    ...
]:
    """Merge optional iproute2 link metadata."""

    output: list[
        LinuxNetworkInterface
    ] = []

    for interface in interfaces:
        detail = details.get(
            interface.name,
            {},
        )

        flags_value = detail.get(
            "flags",
            (),
        )

        flags = (
            tuple(
                str(value)
                for value
                in flags_value
            )
            if isinstance(
                flags_value,
                list,
            )
            else interface.flags
        )

        link_info = detail.get(
            "linkinfo",
            {},
        )

        if not isinstance(
            link_info,
            Mapping,
        ):
            link_info = {}

        statistics = dict(
            interface.statistics
        )

        stats64 = detail.get(
            "stats64",
            {},
        )

        if isinstance(
            stats64,
            Mapping,
        ):
            for key, value in stats64.items():
                if isinstance(
                    value,
                    int,
                ):
                    statistics[
                        str(key)
                    ] = value

        output.append(
            LinuxNetworkInterface(
                name=interface.name,
                index=(
                    _safe_int(
                        detail.get(
                            "ifindex"
                        )
                    )
                    or interface.index
                ),
                interface_type=(
                    _optional_text(
                        link_info.get(
                            "info_kind"
                        )
                    )
                    or interface.interface_type
                ),
                interface_type_number=(
                    interface.interface_type_number
                ),
                mac_address=(
                    _optional_text(
                        detail.get(
                            "address"
                        )
                    )
                    or interface.mac_address
                ),
                broadcast_address=(
                    _optional_text(
                        detail.get(
                            "broadcast"
                        )
                    )
                    or interface.broadcast_address
                ),
                mtu=(
                    _safe_int(
                        detail.get("mtu")
                    )
                    or interface.mtu
                ),
                tx_queue_length=(
                    _safe_int(
                        detail.get(
                            "txqlen"
                        )
                    )
                    or interface.tx_queue_length
                ),
                operational_state=(
                    _optional_text(
                        detail.get(
                            "operstate"
                        )
                    )
                    or interface.operational_state
                ),
                carrier=interface.carrier,
                dormant=interface.dormant,
                flags=flags,
                alias=(
                    _optional_text(
                        detail.get(
                            "ifalias"
                        )
                    )
                    or interface.alias
                ),
                qdisc=_optional_text(
                    detail.get("qdisc")
                ),
                master_interface=(
                    _optional_text(
                        detail.get("master")
                    )
                    or interface.master_interface
                ),
                parent_interface=(
                    _optional_text(
                        detail.get(
                            "link"
                        )
                    )
                    or interface.parent_interface
                ),
                link_mode=(
                    interface.link_mode
                ),
                speed_mbps=(
                    interface.speed_mbps
                ),
                duplex=interface.duplex,
                namespace_id=(
                    _optional_text(
                        detail.get(
                            "link_netnsid"
                        )
                    )
                ),
                statistics=statistics,
                observed_at=(
                    interface.observed_at
                ),
            )
        )

    return tuple(output)


# ---------------------------------------------------------------------------
# Address collection
# ---------------------------------------------------------------------------

def _lifetime_seconds(
    value: Any,
) -> int | None:
    """Parse an iproute2 address lifetime."""

    if value in {
        None,
        "forever",
    }:
        return None

    return _safe_int(value)


def collect_ip_addresses(
    *,
    observed_at: Any | None = None,
) -> tuple[
    LinuxNetworkAddress,
    ...
]:
    """Collect interface addresses using iproute2 JSON."""

    observed_at = (
        observed_at
        or utc_now()
    )

    data = _run_ip_json(
        (
            "address",
            "show",
        )
    )

    if not isinstance(data, list):
        return ()

    output: list[
        LinuxNetworkAddress
    ] = []

    for interface in data:
        if not isinstance(
            interface,
            Mapping,
        ):
            continue

        interface_name = _optional_text(
            interface.get(
                "ifname"
            )
        )

        if interface_name is None:
            continue

        address_info = interface.get(
            "addr_info",
            (),
        )

        if not isinstance(
            address_info,
            list,
        ):
            continue

        for item in address_info:
            if not isinstance(
                item,
                Mapping,
            ):
                continue

            family = _optional_text(
                item.get("family")
            )

            address = _optional_text(
                item.get("local")
            )

            prefix_length = _safe_int(
                item.get(
                    "prefixlen"
                )
            )

            if (
                family is None
                or address is None
                or prefix_length is None
            ):
                continue

            flags_value = item.get(
                "flags",
                (),
            )

            flags = (
                tuple(
                    str(value)
                    for value
                    in flags_value
                )
                if isinstance(
                    flags_value,
                    list,
                )
                else ()
            )

            output.append(
                LinuxNetworkAddress(
                    interface=(
                        interface_name
                    ),
                    family=family,
                    address=address,
                    prefix_length=(
                        prefix_length
                    ),
                    broadcast=_optional_text(
                        item.get(
                            "broadcast"
                        )
                    ),
                    peer=_optional_text(
                        item.get("peer")
                    ),
                    scope=_optional_text(
                        item.get("scope")
                    ),
                    label=_optional_text(
                        item.get("label")
                    ),
                    valid_lifetime_seconds=(
                        _lifetime_seconds(
                            item.get(
                                "valid_life_time"
                            )
                        )
                    ),
                    preferred_lifetime_seconds=(
                        _lifetime_seconds(
                            item.get(
                                "preferred_life_time"
                            )
                        )
                    ),
                    flags=flags,
                    dynamic=(
                        True
                        if "dynamic" in flags
                        or item.get("dynamic")
                        is True
                        else False
                    ),
                    temporary=(
                        True
                        if "temporary" in flags
                        or item.get("temporary")
                        is True
                        else False
                    ),
                    deprecated=(
                        True
                        if "deprecated" in flags
                        or item.get("deprecated")
                        is True
                        else False
                    ),
                    observed_at=(
                        observed_at
                    ),
                )
            )

            if len(
                output
            ) >= MAX_ADDRESSES:
                return tuple(output)

    return tuple(output)


# ---------------------------------------------------------------------------
# Route collection
# ---------------------------------------------------------------------------

def _normalize_destination(
    value: Any,
    *,
    family: str,
) -> str:
    """Normalize an iproute2 destination."""

    text = _optional_text(value)

    if text in {
        None,
        "default",
    }:
        return (
            "0.0.0.0/0"
            if family == "inet"
            else "::/0"
        )

    return text


def collect_ip_routes(
    *,
    family: str,
    observed_at: Any | None = None,
) -> tuple[
    LinuxNetworkRoute,
    ...
]:
    """Collect routes using iproute2 JSON."""

    observed_at = (
        observed_at
        or utc_now()
    )

    arguments = (
        (
            "-6",
            "route",
            "show",
            "table",
            "all",
        )
        if family == "inet6"
        else (
            "-4",
            "route",
            "show",
            "table",
            "all",
        )
    )

    data = _run_ip_json(arguments)

    if not isinstance(data, list):
        return ()

    output: list[
        LinuxNetworkRoute
    ] = []

    for item in data:
        if not isinstance(
            item,
            Mapping,
        ):
            continue

        flags_value = item.get(
            "flags",
            (),
        )

        flags = (
            tuple(
                str(value)
                for value
                in flags_value
            )
            if isinstance(
                flags_value,
                list,
            )
            else ()
        )

        output.append(
            LinuxNetworkRoute(
                family=family,
                destination=(
                    _normalize_destination(
                        item.get("dst"),
                        family=family,
                    )
                ),
                interface=_optional_text(
                    item.get("dev")
                ),
                gateway=_optional_text(
                    item.get("gateway")
                    or item.get("via")
                ),
                source=_optional_text(
                    item.get("src")
                ),
                preferred_source=(
                    _optional_text(
                        item.get("prefsrc")
                    )
                ),
                table=(
                    item.get("table")
                ),
                protocol=_optional_text(
                    item.get("protocol")
                ),
                scope=_optional_text(
                    item.get("scope")
                ),
                route_type=_optional_text(
                    item.get("type")
                ),
                metric=_safe_int(
                    item.get("metric")
                ),
                preference=_optional_text(
                    item.get("pref")
                ),
                flags=flags,
                observed_at=observed_at,
            )
        )

        if len(
            output
        ) >= MAX_ROUTES:
            break

    return tuple(output)


def decode_proc_ipv4(
    value: str,
) -> str | None:
    """Decode little-endian IPv4 route fields."""

    if len(value) != 8:
        return None

    try:
        return socket.inet_ntoa(
            struct.pack(
                "<I",
                int(value, 16),
            )
        )
    except (
        ValueError,
        OSError,
        struct.error,
    ):
        return None


def _prefix_length_from_mask(
    mask: str,
) -> int | None:
    """Derive IPv4 prefix length from a hexadecimal mask."""

    decoded = decode_proc_ipv4(mask)

    if decoded is None:
        return None

    try:
        network = ipaddress.IPv4Network(
            (
                "0.0.0.0",
                decoded,
            )
        )
    except ValueError:
        return None

    return network.prefixlen


def parse_proc_ipv4_routes(
    text: str,
    *,
    observed_at: Any | None = None,
) -> tuple[
    LinuxNetworkRoute,
    ...
]:
    """Parse /proc/net/route as an iproute2 fallback."""

    observed_at = (
        observed_at
        or utc_now()
    )

    output: list[
        LinuxNetworkRoute
    ] = []

    for line in text.splitlines()[1:]:
        fields = line.split()

        if len(fields) < 11:
            continue

        interface = fields[0]
        destination = decode_proc_ipv4(
            fields[1]
        )
        gateway = decode_proc_ipv4(
            fields[2]
        )
        flags_value = _safe_int(
            fields[3],
            base=16,
        )
        metric = _safe_int(fields[6])
        prefix_length = (
            _prefix_length_from_mask(
                fields[7]
            )
        )

        if (
            destination is None
            or prefix_length is None
        ):
            continue

        if (
            gateway == "0.0.0.0"
        ):
            gateway = None

        route_flags: list[str] = []

        if flags_value is not None:
            if flags_value & 0x1:
                route_flags.append("up")
            if flags_value & 0x2:
                route_flags.append("gateway")
            if flags_value & 0x4:
                route_flags.append("host")
            if flags_value & 0x10:
                route_flags.append("reinstate")
            if flags_value & 0x200:
                route_flags.append("reject")

        output.append(
            LinuxNetworkRoute(
                family="inet",
                destination=(
                    destination
                    + "/"
                    + str(prefix_length)
                ),
                interface=interface,
                gateway=gateway,
                table="main",
                protocol="kernel",
                scope=(
                    "global"
                    if gateway
                    else "link"
                ),
                route_type="unicast",
                metric=metric,
                flags=tuple(route_flags),
                observed_at=observed_at,
            )
        )

        if len(output) >= MAX_ROUTES:
            break

    return tuple(output)


# ---------------------------------------------------------------------------
# Neighbor collection
# ---------------------------------------------------------------------------

def collect_ip_neighbors(
    *,
    observed_at: Any | None = None,
) -> tuple[
    LinuxNetworkNeighbor,
    ...
]:
    """Collect neighbor table using iproute2 JSON."""

    observed_at = (
        observed_at
        or utc_now()
    )

    data = _run_ip_json(
        (
            "neigh",
            "show",
        )
    )

    if not isinstance(data, list):
        return ()

    output: list[
        LinuxNetworkNeighbor
    ] = []

    for item in data:
        if not isinstance(
            item,
            Mapping,
        ):
            continue

        interface = _optional_text(
            item.get("dev")
        )

        destination = _optional_text(
            item.get("dst")
        )

        if (
            interface is None
            or destination is None
        ):
            continue

        state_value = item.get(
            "state",
            (),
        )

        if isinstance(
            state_value,
            list,
        ):
            states = tuple(
                str(value).lower()
                for value
                in state_value
            )
        elif state_value:
            states = (
                str(state_value).lower(),
            )
        else:
            states = ()

        flags_value = item.get(
            "flags",
            (),
        )

        flags = (
            tuple(
                str(value).lower()
                for value
                in flags_value
            )
            if isinstance(
                flags_value,
                list,
            )
            else ()
        )

        output.append(
            LinuxNetworkNeighbor(
                interface=interface,
                destination=destination,
                link_layer_address=(
                    _optional_text(
                        item.get("lladdr")
                    )
                ),
                state=states,
                flags=flags,
                router=(
                    item.get("router")
                    is True
                    or "router" in flags
                ),
                proxy=(
                    item.get("proxy")
                    is True
                    or "proxy" in flags
                ),
                observed_at=observed_at,
            )
        )

        if len(output) >= MAX_NEIGHBORS:
            break

    return tuple(output)


def parse_proc_arp(
    text: str,
    *,
    observed_at: Any | None = None,
) -> tuple[
    LinuxNetworkNeighbor,
    ...
]:
    """Parse /proc/net/arp fallback data."""

    observed_at = (
        observed_at
        or utc_now()
    )

    output: list[
        LinuxNetworkNeighbor
    ] = []

    for line in text.splitlines()[1:]:
        fields = line.split()

        if len(fields) < 6:
            continue

        ip_address = fields[0]
        flags = _safe_int(
            fields[2],
            base=16,
        )
        mac_address = fields[3]
        interface = fields[5]

        state: list[str] = []

        if flags is not None:
            if flags & 0x2:
                state.append("reachable")
            else:
                state.append("incomplete")

            if flags & 0x4:
                state.append("permanent")

        output.append(
            LinuxNetworkNeighbor(
                interface=interface,
                destination=ip_address,
                link_layer_address=(
                    None
                    if mac_address
                    == "00:00:00:00:00:00"
                    else mac_address
                ),
                state=tuple(state),
                observed_at=observed_at,
            )
        )

        if len(output) >= MAX_NEIGHBORS:
            break

    return tuple(output)


# ---------------------------------------------------------------------------
# DNS
# ---------------------------------------------------------------------------

def parse_resolv_conf(
    text: str,
    *,
    source_path: str | None = None,
    source_target: str | None = None,
    observed_at: Any | None = None,
) -> LinuxDNSConfiguration:
    """Parse resolv.conf."""

    nameservers: list[str] = []
    search_domains: list[str] = []
    sortlist: list[str] = []
    options: list[str] = []

    for raw_line in text.splitlines():
        line = raw_line.strip()

        if (
            not line
            or line.startswith("#")
            or line.startswith(";")
        ):
            continue

        # Remove trailing comments while preserving IPv6 colons.
        line = re.split(
            r"\s[#;]",
            line,
            maxsplit=1,
        )[0].strip()

        fields = line.split()

        if not fields:
            continue

        directive = fields[0].lower()
        values = fields[1:]

        if directive == "nameserver":
            for value in values:
                try:
                    normalized = str(
                        ipaddress.ip_address(
                            value
                        )
                    )
                except ValueError:
                    continue

                nameservers.append(
                    normalized
                )

        elif directive in {
            "search",
            "domain",
        }:
            search_domains.extend(
                values
            )

        elif directive == "sortlist":
            sortlist.extend(values)

        elif directive == "options":
            options.extend(values)

    return LinuxDNSConfiguration(
        nameservers=tuple(
            dict.fromkeys(
                nameservers
            )
        )[
            :MAX_DNS_SERVERS
        ],
        search_domains=tuple(
            dict.fromkeys(
                search_domains
            )
        )[
            :MAX_DNS_SEARCH_DOMAINS
        ],
        sortlist=tuple(
            dict.fromkeys(sortlist)
        ),
        options=tuple(
            dict.fromkeys(options)
        ),
        source_path=source_path,
        source_target=source_target,
        observed_at=(
            observed_at
            or utc_now()
        ),
    )


def collect_dns_configuration(
    *,
    observed_at: Any | None = None,
) -> LinuxDNSConfiguration:
    """Collect resolver configuration."""

    observed_at = (
        observed_at
        or utc_now()
    )

    text = _read_text(
        ETC_RESOLV_CONF,
        maximum_bytes=4 * 1024 * 1024,
    )

    source_target = _read_link(
        ETC_RESOLV_CONF
    )

    return parse_resolv_conf(
        text or "",
        source_path=str(
            ETC_RESOLV_CONF
        ),
        source_target=source_target,
        observed_at=observed_at,
    )


# ---------------------------------------------------------------------------
# Resource transformation
# ---------------------------------------------------------------------------

def _interface_state(
    interface: LinuxNetworkInterface,
) -> LinuxState:
    """Map interface operational state."""

    return _OPERSTATE_TO_STATE.get(
        (
            interface.operational_state
            or "unknown"
        ).lower(),
        LinuxState.UNKNOWN,
    )


def _neighbor_state(
    neighbor: LinuxNetworkNeighbor,
) -> LinuxState:
    """Map neighbor-cache state."""

    states = {
        state.lower()
        for state
        in neighbor.state
    }

    if states & {
        "reachable",
        "permanent",
        "stale",
        "delay",
        "probe",
    }:
        return LinuxState.ACTIVE

    if states & {
        "failed",
        "incomplete",
    }:
        return LinuxState.DEGRADED

    return LinuxState.UNKNOWN


def _interface_metrics(
    host_id: str,
    interface: LinuxNetworkInterface,
) -> tuple[
    LinuxMetric,
    ...
]:
    """Build per-interface metrics from sysfs counters."""

    resource_id = interface_resource_id(
        host_id,
        interface.name,
    )

    metric_rules = {
        "rx_bytes": (
            "system.network.io.receive",
            "By",
            LinuxMetricType.COUNTER,
        ),
        "tx_bytes": (
            "system.network.io.transmit",
            "By",
            LinuxMetricType.COUNTER,
        ),
        "rx_packets": (
            "system.network.packets.receive",
            "{packet}",
            LinuxMetricType.COUNTER,
        ),
        "tx_packets": (
            "system.network.packets.transmit",
            "{packet}",
            LinuxMetricType.COUNTER,
        ),
        "rx_errors": (
            "system.network.errors.receive",
            "{error}",
            LinuxMetricType.COUNTER,
        ),
        "tx_errors": (
            "system.network.errors.transmit",
            "{error}",
            LinuxMetricType.COUNTER,
        ),
        "rx_dropped": (
            "system.network.dropped.receive",
            "{packet}",
            LinuxMetricType.COUNTER,
        ),
        "tx_dropped": (
            "system.network.dropped.transmit",
            "{packet}",
            LinuxMetricType.COUNTER,
        ),
        "collisions": (
            "system.network.collisions",
            "{collision}",
            LinuxMetricType.COUNTER,
        ),
        "multicast": (
            "system.network.multicast",
            "{packet}",
            LinuxMetricType.COUNTER,
        ),
    }

    output: list[
        LinuxMetric
    ] = []

    for (
        source_name,
        (
            metric_name,
            unit,
            metric_type,
        ),
    ) in metric_rules.items():
        value = interface.statistics.get(
            source_name
        )

        if value is None:
            continue

        output.append(
            LinuxMetric(
                resource_id=resource_id,
                name=metric_name,
                value=float(value),
                unit=unit,
                metric_type=metric_type,
                timestamp=(
                    interface.observed_at
                ),
                dimensions={
                    "network.interface.name": (
                        interface.name
                    ),
                },
            )
        )

    if interface.mtu is not None:
        output.append(
            LinuxMetric(
                resource_id=resource_id,
                name="system.network.mtu",
                value=float(
                    interface.mtu
                ),
                unit="By",
                timestamp=(
                    interface.observed_at
                ),
                dimensions={
                    "network.interface.name": (
                        interface.name
                    ),
                },
            )
        )

    if interface.speed_mbps is not None:
        output.append(
            LinuxMetric(
                resource_id=resource_id,
                name="system.network.speed",
                value=float(
                    interface.speed_mbps
                    * 1_000_000
                ),
                unit="bit/s",
                timestamp=(
                    interface.observed_at
                ),
                dimensions={
                    "network.interface.name": (
                        interface.name
                    ),
                },
            )
        )

    return tuple(output)


# ---------------------------------------------------------------------------
# Primary collection
# ---------------------------------------------------------------------------

def collect_network_domain(
    *,
    identity: LinuxSystemIdentity | None = None,
) -> LinuxNetworkCollection:
    """Collect Linux network inventory and metrics."""

    observed_at = utc_now()

    identity = (
        identity
        or collect_system_identity()
    )

    issues: list[
        LinuxCollectorIssue
    ] = []

    interfaces = collect_sysfs_interfaces(
        observed_at=observed_at
    )

    link_details = (
        collect_ip_link_details()
    )

    if link_details:
        interfaces = merge_interface_details(
            interfaces,
            link_details,
        )

    addresses = collect_ip_addresses(
        observed_at=observed_at
    )

    routes = (
        *collect_ip_routes(
            family="inet",
            observed_at=observed_at,
        ),
        *collect_ip_routes(
            family="inet6",
            observed_at=observed_at,
        ),
    )

    if not routes:
        route_text = _read_text(
            PROC_NET_ROUTE
        )

        if route_text:
            routes = parse_proc_ipv4_routes(
                route_text,
                observed_at=observed_at,
            )

    neighbors = collect_ip_neighbors(
        observed_at=observed_at
    )

    if not neighbors:
        arp_text = _read_text(
            PROC_NET_ARP
        )

        if arp_text:
            neighbors = parse_proc_arp(
                arp_text,
                observed_at=observed_at,
            )

    dns = collect_dns_configuration(
        observed_at=observed_at
    )

    if not interfaces:
        issues.append(
            LinuxCollectorIssue(
                domain=LinuxDomain.NETWORK,
                code="interfaces_unavailable",
                message=(
                    "No Linux network interfaces "
                    "could be collected."
                ),
                severity=(
                    LinuxCollectorIssueSeverity.WARNING
                ),
                observed_at=observed_at,
            )
        )

    if shutil.which("ip") is None:
        issues.append(
            LinuxCollectorIssue(
                domain=LinuxDomain.NETWORK,
                code="iproute2_unavailable",
                message=(
                    "The iproute2 `ip` command was unavailable; "
                    "network address, IPv6 route, and detailed "
                    "neighbor coverage may be incomplete."
                ),
                severity=(
                    LinuxCollectorIssueSeverity.INFO
                ),
                observed_at=observed_at,
            )
        )

    resources: list[
        LinuxResource
    ] = []

    relationships: list[
        LinuxRelationship
    ] = []

    metrics: list[
        LinuxMetric
    ] = []

    interface_names = {
        interface.name
        for interface
        in interfaces
    }

    for interface in interfaces:
        resource_id = interface_resource_id(
            identity.host_id,
            interface.name,
        )

        resources.append(
            LinuxResource(
                resource_id=resource_id,
                kind=(
                    LinuxResourceKind.INTERFACE
                ),
                name=interface.name,
                state=_interface_state(
                    interface
                ),
                observed_at=observed_at,
                parent_resource_id=(
                    identity.host_id
                ),
                attributes={
                    "index": interface.index,
                    "interface_type": (
                        interface.interface_type
                    ),
                    "interface_type_number": (
                        interface.interface_type_number
                    ),
                    "mac_address": (
                        interface.mac_address
                    ),
                    "broadcast_address": (
                        interface.broadcast_address
                    ),
                    "mtu": interface.mtu,
                    "tx_queue_length": (
                        interface.tx_queue_length
                    ),
                    "operational_state": (
                        interface.operational_state
                    ),
                    "carrier": interface.carrier,
                    "dormant": (
                        interface.dormant
                    ),
                    "flags": interface.flags,
                    "alias": interface.alias,
                    "qdisc": interface.qdisc,
                    "master_interface": (
                        interface.master_interface
                    ),
                    "parent_interface": (
                        interface.parent_interface
                    ),
                    "link_mode": (
                        interface.link_mode
                    ),
                    "speed_mbps": (
                        interface.speed_mbps
                    ),
                    "duplex": interface.duplex,
                    "namespace_id": (
                        interface.namespace_id
                    ),
                    "statistics": dict(
                        interface.statistics
                    ),
                },
                labels={
                    "network.interface.name": (
                        interface.name
                    ),
                    **(
                        {
                            "network.interface.type": (
                                interface.interface_type
                            ),
                        }
                        if interface.interface_type
                        else {}
                    ),
                },
            )
        )

        relationships.append(
            LinuxRelationship(
                source_resource_id=(
                    identity.host_id
                ),
                target_resource_id=(
                    resource_id
                ),
                relationship=(
                    LinuxRelationshipType.CONTAINS
                ),
                observed_at=observed_at,
            )
        )

        if (
            interface.master_interface
            and interface.master_interface
            in interface_names
        ):
            relationships.append(
                LinuxRelationship(
                    source_resource_id=(
                        resource_id
                    ),
                    target_resource_id=(
                        interface_resource_id(
                            identity.host_id,
                            interface.master_interface,
                        )
                    ),
                    relationship=(
                        LinuxRelationshipType.MEMBER_OF
                    ),
                    observed_at=observed_at,
                    attributes={
                        "network.relationship": (
                            "master"
                        ),
                    },
                )
            )

        if (
            interface.parent_interface
            and interface.parent_interface
            in interface_names
        ):
            relationships.append(
                LinuxRelationship(
                    source_resource_id=(
                        resource_id
                    ),
                    target_resource_id=(
                        interface_resource_id(
                            identity.host_id,
                            interface.parent_interface,
                        )
                    ),
                    relationship=(
                        LinuxRelationshipType.DEPENDS_ON
                    ),
                    observed_at=observed_at,
                    attributes={
                        "network.relationship": (
                            "parent_link"
                        ),
                    },
                )
            )

        metrics.extend(
            _interface_metrics(
                identity.host_id,
                interface,
            )
        )

    for address in addresses:
        resource_id = address_resource_id(
            identity.host_id,
            address,
        )

        resources.append(
            LinuxResource(
                resource_id=resource_id,
                kind=(
                    LinuxResourceKind.ADDRESS
                ),
                name=(
                    address.address
                    + "/"
                    + str(
                        address.prefix_length
                    )
                ),
                state=(
                    LinuxState.DEGRADED
                    if address.deprecated
                    else LinuxState.ACTIVE
                ),
                observed_at=observed_at,
                parent_resource_id=(
                    interface_resource_id(
                        identity.host_id,
                        address.interface,
                    )
                ),
                attributes={
                    "interface": (
                        address.interface
                    ),
                    "family": address.family,
                    "address": address.address,
                    "prefix_length": (
                        address.prefix_length
                    ),
                    "network": address.network,
                    "broadcast": (
                        address.broadcast
                    ),
                    "peer": address.peer,
                    "scope": address.scope,
                    "label": address.label,
                    "valid_lifetime_seconds": (
                        address.valid_lifetime_seconds
                    ),
                    "preferred_lifetime_seconds": (
                        address.preferred_lifetime_seconds
                    ),
                    "flags": address.flags,
                    "dynamic": address.dynamic,
                    "temporary": (
                        address.temporary
                    ),
                    "deprecated": (
                        address.deprecated
                    ),
                },
                labels={
                    "network.interface.name": (
                        address.interface
                    ),
                    "network.type": (
                        address.family
                    ),
                },
            )
        )

        relationships.append(
            LinuxRelationship(
                source_resource_id=(
                    interface_resource_id(
                        identity.host_id,
                        address.interface,
                    )
                ),
                target_resource_id=(
                    resource_id
                ),
                relationship=(
                    LinuxRelationshipType.HAS_ADDRESS
                ),
                observed_at=observed_at,
            )
        )

    gateway_ids: set[str] = set()

    for route in routes:
        resource_id = route_resource_id(
            identity.host_id,
            route,
        )

        resources.append(
            LinuxResource(
                resource_id=resource_id,
                kind=(
                    LinuxResourceKind.ROUTE
                ),
                name=route.destination,
                state=LinuxState.ACTIVE,
                observed_at=observed_at,
                parent_resource_id=(
                    identity.host_id
                ),
                attributes={
                    "family": route.family,
                    "destination": (
                        route.destination
                    ),
                    "interface": (
                        route.interface
                    ),
                    "gateway": route.gateway,
                    "source": route.source,
                    "preferred_source": (
                        route.preferred_source
                    ),
                    "table": route.table,
                    "protocol": (
                        route.protocol
                    ),
                    "scope": route.scope,
                    "route_type": (
                        route.route_type
                    ),
                    "metric": route.metric,
                    "preference": (
                        route.preference
                    ),
                    "flags": route.flags,
                    "default": route.default,
                },
                labels={
                    "network.type": (
                        route.family
                    ),
                    **(
                        {
                            "network.interface.name": (
                                route.interface
                            ),
                        }
                        if route.interface
                        else {}
                    ),
                },
            )
        )

        relationships.append(
            LinuxRelationship(
                source_resource_id=(
                    identity.host_id
                ),
                target_resource_id=(
                    resource_id
                ),
                relationship=(
                    LinuxRelationshipType.CONTAINS
                ),
                observed_at=observed_at,
            )
        )

        if route.interface:
            relationships.append(
                LinuxRelationship(
                    source_resource_id=(
                        resource_id
                    ),
                    target_resource_id=(
                        interface_resource_id(
                            identity.host_id,
                            route.interface,
                        )
                    ),
                    relationship=(
                        LinuxRelationshipType.BOUND_TO
                    ),
                    observed_at=observed_at,
                )
            )

        if route.gateway:
            gateway_id = (
                gateway_resource_id(
                    identity.host_id,
                    route,
                )
            )

            if gateway_id not in gateway_ids:
                gateway_ids.add(gateway_id)

                resources.append(
                    LinuxResource(
                        resource_id=gateway_id,
                        kind=(
                            LinuxResourceKind.ADDRESS
                        ),
                        name=route.gateway,
                        state=(
                            LinuxState.ACTIVE
                        ),
                        observed_at=(
                            observed_at
                        ),
                        attributes={
                            "address": (
                                route.gateway
                            ),
                            "family": (
                                route.family
                            ),
                            "address_role": (
                                "gateway"
                            ),
                        },
                    )
                )

            relationships.append(
                LinuxRelationship(
                    source_resource_id=(
                        resource_id
                    ),
                    target_resource_id=(
                        gateway_id
                    ),
                    relationship=(
                        LinuxRelationshipType.ROUTES_VIA
                    ),
                    observed_at=observed_at,
                )
            )

    for neighbor in neighbors:
        resource_id = neighbor_resource_id(
            identity.host_id,
            neighbor,
        )

        resources.append(
            LinuxResource(
                resource_id=resource_id,
                kind=(
                    LinuxResourceKind.NEIGHBOR
                ),
                name=neighbor.destination,
                state=_neighbor_state(
                    neighbor
                ),
                observed_at=observed_at,
                parent_resource_id=(
                    interface_resource_id(
                        identity.host_id,
                        neighbor.interface,
                    )
                ),
                attributes={
                    "interface": (
                        neighbor.interface
                    ),
                    "destination": (
                        neighbor.destination
                    ),
                    "link_layer_address": (
                        neighbor.link_layer_address
                    ),
                    "state": neighbor.state,
                    "flags": neighbor.flags,
                    "router": neighbor.router,
                    "proxy": neighbor.proxy,
                },
                labels={
                    "network.interface.name": (
                        neighbor.interface
                    ),
                },
            )
        )

        relationships.append(
            LinuxRelationship(
                source_resource_id=(
                    interface_resource_id(
                        identity.host_id,
                        neighbor.interface,
                    )
                ),
                target_resource_id=(
                    resource_id
                ),
                relationship=(
                    LinuxRelationshipType.CONNECTS_TO
                ),
                observed_at=observed_at,
                attributes={
                    "network.relationship": (
                        "neighbor"
                    ),
                },
            )
        )

    dns_id = dns_resource_id(
        identity.host_id
    )

    resources.append(
        LinuxResource(
            resource_id=dns_id,
            kind=LinuxResourceKind.DNS,
            name="DNS resolver configuration",
            state=(
                LinuxState.ACTIVE
                if dns.nameservers
                else LinuxState.UNKNOWN
            ),
            observed_at=observed_at,
            parent_resource_id=(
                identity.host_id
            ),
            attributes={
                "nameservers": (
                    dns.nameservers
                ),
                "search_domains": (
                    dns.search_domains
                ),
                "sortlist": dns.sortlist,
                "options": dns.options,
                "source_path": (
                    dns.source_path
                ),
                "source_target": (
                    dns.source_target
                ),
            },
        )
    )

    relationships.append(
        LinuxRelationship(
            source_resource_id=(
                identity.host_id
            ),
            target_resource_id=dns_id,
            relationship=(
                LinuxRelationshipType.USES
            ),
            observed_at=observed_at,
            attributes={
                "usage_type": (
                    "dns_resolver"
                ),
            },
        )
    )

    interface_states = Counter(
        _interface_state(
            interface
        ).value
        for interface
        in interfaces
    )

    default_routes = sum(
        1
        for route
        in routes
        if route.default
    )

    metrics.extend(
        (
            LinuxMetric(
                resource_id=(
                    identity.host_id
                ),
                name=(
                    "system.network.interfaces"
                ),
                value=float(
                    len(interfaces)
                ),
                unit="{interface}",
                timestamp=observed_at,
            ),
            LinuxMetric(
                resource_id=(
                    identity.host_id
                ),
                name=(
                    "system.network.addresses"
                ),
                value=float(
                    len(addresses)
                ),
                unit="{address}",
                timestamp=observed_at,
            ),
            LinuxMetric(
                resource_id=(
                    identity.host_id
                ),
                name=(
                    "system.network.routes"
                ),
                value=float(len(routes)),
                unit="{route}",
                timestamp=observed_at,
            ),
            LinuxMetric(
                resource_id=(
                    identity.host_id
                ),
                name=(
                    "system.network.default_routes"
                ),
                value=float(
                    default_routes
                ),
                unit="{route}",
                timestamp=observed_at,
            ),
            LinuxMetric(
                resource_id=(
                    identity.host_id
                ),
                name=(
                    "system.network.neighbors"
                ),
                value=float(
                    len(neighbors)
                ),
                unit="{neighbor}",
                timestamp=observed_at,
            ),
            LinuxMetric(
                resource_id=(
                    identity.host_id
                ),
                name=(
                    "system.network.dns_servers"
                ),
                value=float(
                    len(
                        dns.nameservers
                    )
                ),
                unit="{server}",
                timestamp=observed_at,
            ),
        )
    )

    for state_name, count in sorted(
        interface_states.items()
    ):
        metrics.append(
            LinuxMetric(
                resource_id=(
                    identity.host_id
                ),
                name=(
                    "system.network.interfaces.by_state"
                ),
                value=float(count),
                unit="{interface}",
                timestamp=observed_at,
                dimensions={
                    "network.interface.state": (
                        state_name
                    ),
                },
            )
        )

    return LinuxNetworkCollection(
        identity=identity,
        interfaces=interfaces,
        addresses=addresses,
        routes=tuple(routes),
        neighbors=neighbors,
        dns=dns,
        resources=tuple(resources),
        relationships=tuple(
            relationships
        ),
        metrics=tuple(metrics),
        issues=tuple(issues),
        attributes={
            "interface_count": len(
                interfaces
            ),
            "address_count": len(
                addresses
            ),
            "route_count": len(
                routes
            ),
            "default_route_count": (
                default_routes
            ),
            "neighbor_count": len(
                neighbors
            ),
            "dns_server_count": len(
                dns.nameservers
            ),
            "iproute2_available": (
                shutil.which("ip")
                is not None
            ),
        },
    )


def collect_network_result(
    *,
    identity: LinuxSystemIdentity | None = None,
) -> LinuxCollectionResult:
    """Collect networking through the shared domain contract."""

    collected = collect_network_domain(
        identity=identity
    )

    return LinuxCollectionResult(
        domain=LinuxDomain.NETWORK,
        resources=collected.resources,
        relationships=(
            collected.relationships
        ),
        metrics=collected.metrics,
        issues=collected.issues,
        attributes={
            "host_id": (
                collected.identity.host_id
            ),
            **dict(
                collected.attributes
            ),
        },
    )


# ---------------------------------------------------------------------------
# Public API
# ---------------------------------------------------------------------------

__all__ = [
    "LinuxDNSConfiguration",
    "LinuxNetworkAddress",
    "LinuxNetworkCollection",
    "LinuxNetworkInterface",
    "LinuxNetworkNeighbor",
    "LinuxNetworkRoute",
    "address_resource_id",
    "collect_dns_configuration",
    "collect_ip_addresses",
    "collect_ip_link_details",
    "collect_ip_neighbors",
    "collect_ip_routes",
    "collect_network_domain",
    "collect_network_result",
    "collect_sysfs_interfaces",
    "decode_proc_ipv4",
    "dns_resource_id",
    "gateway_resource_id",
    "interface_resource_id",
    "merge_interface_details",
    "neighbor_resource_id",
    "parse_proc_arp",
    "parse_proc_ipv4_routes",
    "parse_resolv_conf",
    "route_resource_id",
]
