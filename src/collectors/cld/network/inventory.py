"""
Network inventory models for the OSHA cloud collector.

This module defines provider-neutral representations for cloud networking.

It covers:

- virtual networks / VPCs
- subnets
- network interfaces
- private and public IP addresses
- routers
- gateways
- NAT gateways
- route tables
- routes
- load balancers
- listeners
- backend targets
- firewalls
- security groups
- security rules
- VPN connections
- network peerings

Provider adapters should translate provider-native objects such as AWS VPC,
Azure VNet, GCP VPC, IBM VPC, or OpenStack Neutron objects into these
normalized structures.

Provider SDK objects must not escape into this module.
"""

from __future__ import annotations

import ipaddress
from collections import Counter, defaultdict
from collections.abc import Iterable, Mapping
from dataclasses import dataclass, field
from datetime import datetime, timezone
from enum import StrEnum
from types import MappingProxyType
from typing import Any

from ..core.errors import (
    CloudErrorContext,
    CloudNormalizationError,
)
from ..core.models import (
    Attributes,
    CloudProvider,
    CloudResource,
    HealthStatus,
    OperationalState,
    ResourceKind,
    ResourceRef,
)


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def utc_now() -> datetime:
    """Return timezone-aware UTC time."""

    return datetime.now(timezone.utc)


def _require_text(
    name: str,
    value: str,
) -> str:
    """Validate and normalize required text."""

    value = value.strip()

    if not value:
        raise ValueError(
            f"{name} must not be empty"
        )

    return value


def _freeze_mapping(
    values: Mapping[str, Any] | None,
) -> Mapping[str, Any]:
    """Return immutable shallow mapping."""

    if not values:
        return MappingProxyType({})

    return MappingProxyType(
        dict(values)
    )


def _validate_ip(
    value: str,
) -> str:
    """Validate an IP address."""

    return str(
        ipaddress.ip_address(
            value
        )
    )


def _validate_network(
    value: str,
) -> str:
    """Validate and normalize a network CIDR."""

    return str(
        ipaddress.ip_network(
            value,
            strict=False,
        )
    )


def _validate_port(
    value: int,
) -> int:
    """Validate TCP/UDP-style port."""

    if not 0 <= value <= 65535:
        raise ValueError(
            "port must be between 0 "
            "and 65535"
        )

    return value


# ---------------------------------------------------------------------------
# Address family
# ---------------------------------------------------------------------------

class AddressFamily(StrEnum):
    """IP address family."""

    IPV4 = "ipv4"

    IPV6 = "ipv6"


# ---------------------------------------------------------------------------
# IP address type
# ---------------------------------------------------------------------------

class IPAddressType(StrEnum):
    """Nature of an IP address."""

    PRIVATE = "private"

    PUBLIC = "public"

    FLOATING = "floating"

    ELASTIC = "elastic"

    VIRTUAL = "virtual"

    UNKNOWN = "unknown"


# ---------------------------------------------------------------------------
# Network scope
# ---------------------------------------------------------------------------

class NetworkScope(StrEnum):
    """Logical network scope."""

    PRIVATE = "private"

    PUBLIC = "public"

    SHARED = "shared"

    PROVIDER = "provider"

    TRANSIT = "transit"

    UNKNOWN = "unknown"


# ---------------------------------------------------------------------------
# Network protocol
# ---------------------------------------------------------------------------

class NetworkProtocol(StrEnum):
    """Common transport/network protocols."""

    ANY = "any"

    TCP = "tcp"

    UDP = "udp"

    ICMP = "icmp"

    ICMPV6 = "icmpv6"

    SCTP = "sctp"

    GRE = "gre"

    ESP = "esp"

    AH = "ah"

    OTHER = "other"


# ---------------------------------------------------------------------------
# Rule direction
# ---------------------------------------------------------------------------

class TrafficDirection(StrEnum):
    """Network rule direction."""

    INGRESS = "ingress"

    EGRESS = "egress"

    BOTH = "both"


# ---------------------------------------------------------------------------
# Rule action
# ---------------------------------------------------------------------------

class RuleAction(StrEnum):
    """Firewall/security rule action."""

    ALLOW = "allow"

    DENY = "deny"

    REJECT = "reject"

    LOG = "log"

    UNKNOWN = "unknown"


# ---------------------------------------------------------------------------
# Route origin
# ---------------------------------------------------------------------------

class RouteOrigin(StrEnum):
    """Origin of a network route."""

    STATIC = "static"

    CONNECTED = "connected"

    PROPAGATED = "propagated"

    DYNAMIC = "dynamic"

    DEFAULT = "default"

    PROVIDER = "provider"

    UNKNOWN = "unknown"


# ---------------------------------------------------------------------------
# Load-balancing algorithm
# ---------------------------------------------------------------------------

class LoadBalancingAlgorithm(StrEnum):
    """Normalized load-balancing algorithms."""

    ROUND_ROBIN = "round_robin"

    LEAST_CONNECTIONS = (
        "least_connections"
    )

    SOURCE_IP = "source_ip"

    HASH = "hash"

    RANDOM = "random"

    PROVIDER_DEFAULT = (
        "provider_default"
    )

    UNKNOWN = "unknown"


# ---------------------------------------------------------------------------
# IP address
# ---------------------------------------------------------------------------

@dataclass(
    frozen=True,
    slots=True,
    kw_only=True,
)
class NetworkAddress:
    """IP address attached to a network resource."""

    address: str

    address_type: IPAddressType = (
        IPAddressType.UNKNOWN
    )

    family: AddressFamily | None = None

    prefix_length: int | None = None

    primary: bool = False

    dns_name: str | None = None

    floating_from: str | None = None

    attributes: Mapping[str, Any] = field(
        default_factory=lambda: MappingProxyType({})
    )

    def __post_init__(self) -> None:
        normalized = _validate_ip(
            self.address
        )

        object.__setattr__(
            self,
            "address",
            normalized,
        )

        parsed = ipaddress.ip_address(
            normalized
        )

        detected_family = (
            AddressFamily.IPV4
            if parsed.version == 4
            else AddressFamily.IPV6
        )

        if self.family is None:
            object.__setattr__(
                self,
                "family",
                detected_family,
            )

        elif self.family != detected_family:
            raise ValueError(
                "network address family "
                "does not match IP address"
            )

        if self.prefix_length is not None:
            maximum = (
                32
                if parsed.version == 4
                else 128
            )

            if not (
                0
                <= self.prefix_length
                <= maximum
            ):
                raise ValueError(
                    "invalid prefix_length"
                )

        if self.floating_from is not None:
            object.__setattr__(
                self,
                "floating_from",
                _validate_ip(
                    self.floating_from
                ),
            )

        object.__setattr__(
            self,
            "attributes",
            _freeze_mapping(
                self.attributes
            ),
        )


# ---------------------------------------------------------------------------
# Virtual network
# ---------------------------------------------------------------------------

@dataclass(
    frozen=True,
    slots=True,
    kw_only=True,
)
class VirtualNetwork:
    """Provider-neutral virtual network/VPC."""

    resource: CloudResource

    cidrs: tuple[str, ...] = ()

    scope: NetworkScope = (
        NetworkScope.UNKNOWN
    )

    shared: bool = False

    external: bool = False

    mtu: int | None = None

    dns_servers: tuple[str, ...] = ()

    metadata: Mapping[str, Any] = field(
        default_factory=lambda: MappingProxyType({})
    )

    def __post_init__(self) -> None:
        if (
            self.resource.kind
            != ResourceKind.NETWORK
        ):
            raise ValueError(
                "VirtualNetwork requires "
                "network.virtual_network resource"
            )

        object.__setattr__(
            self,
            "cidrs",
            tuple(
                _validate_network(cidr)
                for cidr in self.cidrs
            ),
        )

        object.__setattr__(
            self,
            "dns_servers",
            tuple(
                _validate_ip(address)
                for address
                in self.dns_servers
            ),
        )

        if (
            self.mtu is not None
            and self.mtu <= 0
        ):
            raise ValueError(
                "mtu must be greater than zero"
            )

        object.__setattr__(
            self,
            "metadata",
            _freeze_mapping(
                self.metadata
            ),
        )


# ---------------------------------------------------------------------------
# Subnet
# ---------------------------------------------------------------------------

@dataclass(
    frozen=True,
    slots=True,
    kw_only=True,
)
class NetworkSubnet:
    """Provider-neutral network subnet."""

    resource: CloudResource

    network_id: str

    cidr: str

    gateway_ip: str | None = None

    dns_servers: tuple[str, ...] = ()

    dhcp_enabled: bool | None = None

    public: bool = False

    route_table_id: str | None = None

    metadata: Mapping[str, Any] = field(
        default_factory=lambda: MappingProxyType({})
    )

    def __post_init__(self) -> None:
        if (
            self.resource.kind
            != ResourceKind.SUBNET
        ):
            raise ValueError(
                "NetworkSubnet requires "
                "network.subnet resource"
            )

        object.__setattr__(
            self,
            "network_id",
            _require_text(
                "network_id",
                self.network_id,
            ),
        )

        object.__setattr__(
            self,
            "cidr",
            _validate_network(
                self.cidr
            ),
        )

        network = ipaddress.ip_network(
            self.cidr
        )

        if self.gateway_ip is not None:
            gateway = ipaddress.ip_address(
                self.gateway_ip
            )

            if (
                gateway.version
                != network.version
            ):
                raise ValueError(
                    "gateway IP family does not "
                    "match subnet CIDR"
                )

            object.__setattr__(
                self,
                "gateway_ip",
                str(gateway),
            )

        object.__setattr__(
            self,
            "dns_servers",
            tuple(
                _validate_ip(address)
                for address
                in self.dns_servers
            ),
        )

        object.__setattr__(
            self,
            "metadata",
            _freeze_mapping(
                self.metadata
            ),
        )


# ---------------------------------------------------------------------------
# Interface
# ---------------------------------------------------------------------------

@dataclass(
    frozen=True,
    slots=True,
    kw_only=True,
)
class NetworkInterface:
    """Provider-neutral network interface."""

    resource: CloudResource

    network_id: str | None = None

    subnet_ids: tuple[str, ...] = ()

    device_id: str | None = None

    device_type: str | None = None

    mac_address: str | None = None

    addresses: tuple[
        NetworkAddress,
        ...
    ] = ()

    security_group_ids: tuple[str, ...] = ()

    primary: bool = False

    admin_up: bool | None = None

    port_security_enabled: bool | None = None

    metadata: Mapping[str, Any] = field(
        default_factory=lambda: MappingProxyType({})
    )

    def __post_init__(self) -> None:
        if (
            self.resource.kind
            != ResourceKind.INTERFACE
        ):
            raise ValueError(
                "NetworkInterface requires "
                "network.interface resource"
            )

        object.__setattr__(
            self,
            "subnet_ids",
            tuple(
                self.subnet_ids
            ),
        )

        object.__setattr__(
            self,
            "addresses",
            tuple(
                self.addresses
            ),
        )

        object.__setattr__(
            self,
            "security_group_ids",
            tuple(
                self.security_group_ids
            ),
        )

        if self.mac_address is not None:
            object.__setattr__(
                self,
                "mac_address",
                self.mac_address.lower(),
            )

        object.__setattr__(
            self,
            "metadata",
            _freeze_mapping(
                self.metadata
            ),
        )

    @property
    def private_ips(
        self,
    ) -> tuple[str, ...]:
        """Return private addresses."""

        return tuple(
            address.address
            for address
            in self.addresses
            if (
                address.address_type
                == IPAddressType.PRIVATE
            )
        )

    @property
    def public_ips(
        self,
    ) -> tuple[str, ...]:
        """Return public/floating addresses."""

        public_types = {
            IPAddressType.PUBLIC,
            IPAddressType.FLOATING,
            IPAddressType.ELASTIC,
        }

        return tuple(
            address.address
            for address
            in self.addresses
            if address.address_type
            in public_types
        )


# ---------------------------------------------------------------------------
# Route
# ---------------------------------------------------------------------------

@dataclass(
    frozen=True,
    slots=True,
    kw_only=True,
)
class NetworkRoute:
    """One normalized network route."""

    destination: str

    next_hop: str | None = None

    next_hop_resource_id: str | None = None

    metric: int | None = None

    priority: int | None = None

    origin: RouteOrigin = (
        RouteOrigin.UNKNOWN
    )

    active: bool = True

    attributes: Mapping[str, Any] = field(
        default_factory=lambda: MappingProxyType({})
    )

    def __post_init__(self) -> None:
        object.__setattr__(
            self,
            "destination",
            _validate_network(
                self.destination
            ),
        )

        if self.next_hop is not None:
            try:
                normalized = (
                    _validate_ip(
                        self.next_hop
                    )
                )

            except ValueError:
                normalized = (
                    _require_text(
                        "next_hop",
                        self.next_hop,
                    )
                )

            object.__setattr__(
                self,
                "next_hop",
                normalized,
            )

        if (
            self.metric is not None
            and self.metric < 0
        ):
            raise ValueError(
                "metric must not be negative"
            )

        if (
            self.priority is not None
            and self.priority < 0
        ):
            raise ValueError(
                "priority must not be negative"
            )

        object.__setattr__(
            self,
            "attributes",
            _freeze_mapping(
                self.attributes
            ),
        )


# ---------------------------------------------------------------------------
# Route table
# ---------------------------------------------------------------------------

@dataclass(
    frozen=True,
    slots=True,
    kw_only=True,
)
class RouteTable:
    """Normalized route table."""

    resource: CloudResource

    network_id: str | None = None

    subnet_ids: tuple[str, ...] = ()

    routes: tuple[
        NetworkRoute,
        ...
    ] = ()

    default: bool = False

    metadata: Mapping[str, Any] = field(
        default_factory=lambda: MappingProxyType({})
    )

    def __post_init__(self) -> None:
        if (
            self.resource.kind
            != ResourceKind.ROUTE_TABLE
        ):
            raise ValueError(
                "RouteTable requires "
                "network.route_table resource"
            )

        object.__setattr__(
            self,
            "subnet_ids",
            tuple(
                self.subnet_ids
            ),
        )

        object.__setattr__(
            self,
            "routes",
            tuple(
                self.routes
            ),
        )

        object.__setattr__(
            self,
            "metadata",
            _freeze_mapping(
                self.metadata
            ),
        )


# ---------------------------------------------------------------------------
# Security rule
# ---------------------------------------------------------------------------

@dataclass(
    frozen=True,
    slots=True,
    kw_only=True,
)
class NetworkSecurityRule:
    """Normalized firewall/security-group rule."""

    rule_id: str

    direction: TrafficDirection

    action: RuleAction

    protocol: NetworkProtocol = (
        NetworkProtocol.ANY
    )

    source_cidrs: tuple[str, ...] = ()

    destination_cidrs: tuple[str, ...] = ()

    source_security_group_ids: tuple[
        str,
        ...
    ] = ()

    destination_security_group_ids: tuple[
        str,
        ...
    ] = ()

    port_min: int | None = None

    port_max: int | None = None

    icmp_type: int | None = None

    icmp_code: int | None = None

    priority: int | None = None

    enabled: bool = True

    description: str | None = None

    attributes: Mapping[str, Any] = field(
        default_factory=lambda: MappingProxyType({})
    )

    def __post_init__(self) -> None:
        object.__setattr__(
            self,
            "rule_id",
            _require_text(
                "rule_id",
                self.rule_id,
            ),
        )

        object.__setattr__(
            self,
            "source_cidrs",
            tuple(
                _validate_network(cidr)
                for cidr
                in self.source_cidrs
            ),
        )

        object.__setattr__(
            self,
            "destination_cidrs",
            tuple(
                _validate_network(cidr)
                for cidr
                in self.destination_cidrs
            ),
        )

        object.__setattr__(
            self,
            "source_security_group_ids",
            tuple(
                self.source_security_group_ids
            ),
        )

        object.__setattr__(
            self,
            "destination_security_group_ids",
            tuple(
                self.destination_security_group_ids
            ),
        )

        if self.port_min is not None:
            _validate_port(
                self.port_min
            )

        if self.port_max is not None:
            _validate_port(
                self.port_max
            )

        if (
            self.port_min is not None
            and self.port_max is not None
            and self.port_max < self.port_min
        ):
            raise ValueError(
                "port_max must not be lower "
                "than port_min"
            )

        if (
            self.priority is not None
            and self.priority < 0
        ):
            raise ValueError(
                "priority must not be negative"
            )

        object.__setattr__(
            self,
            "attributes",
            _freeze_mapping(
                self.attributes
            ),
        )

    @property
    def internet_exposed(
        self,
    ) -> bool:
        """
        Return whether this rule allows ingress from the full IPv4/IPv6
        Internet.
        """

        if (
            not self.enabled
            or self.action
            != RuleAction.ALLOW
            or self.direction
            not in {
                TrafficDirection.INGRESS,
                TrafficDirection.BOTH,
            }
        ):
            return False

        return any(
            cidr
            in {
                "0.0.0.0/0",
                "::/0",
            }
            for cidr
            in self.source_cidrs
        )


# ---------------------------------------------------------------------------
# Security group
# ---------------------------------------------------------------------------

@dataclass(
    frozen=True,
    slots=True,
    kw_only=True,
)
class NetworkSecurityGroup:
    """Normalized network security group."""

    resource: CloudResource

    rules: tuple[
        NetworkSecurityRule,
        ...
    ] = ()

    network_id: str | None = None

    stateful: bool | None = None

    metadata: Mapping[str, Any] = field(
        default_factory=lambda: MappingProxyType({})
    )

    def __post_init__(self) -> None:
        if (
            self.resource.kind
            != ResourceKind.SECURITY_GROUP
        ):
            raise ValueError(
                "NetworkSecurityGroup requires "
                "network.security_group resource"
            )

        object.__setattr__(
            self,
            "rules",
            tuple(
                self.rules
            ),
        )

        object.__setattr__(
            self,
            "metadata",
            _freeze_mapping(
                self.metadata
            ),
        )

    @property
    def exposed_rules(
        self,
    ) -> tuple[
        NetworkSecurityRule,
        ...
    ]:
        """Return Internet-exposed ingress rules."""

        return tuple(
            rule
            for rule
            in self.rules
            if rule.internet_exposed
        )


# ---------------------------------------------------------------------------
# Firewall
# ---------------------------------------------------------------------------

@dataclass(
    frozen=True,
    slots=True,
    kw_only=True,
)
class NetworkFirewall:
    """Normalized network firewall."""

    resource: CloudResource

    rules: tuple[
        NetworkSecurityRule,
        ...
    ] = ()

    network_id: str | None = None

    managed: bool = False

    metadata: Mapping[str, Any] = field(
        default_factory=lambda: MappingProxyType({})
    )

    def __post_init__(self) -> None:
        if (
            self.resource.kind
            != ResourceKind.FIREWALL
        ):
            raise ValueError(
                "NetworkFirewall requires "
                "network.firewall resource"
            )

        object.__setattr__(
            self,
            "rules",
            tuple(
                self.rules
            ),
        )

        object.__setattr__(
            self,
            "metadata",
            _freeze_mapping(
                self.metadata
            ),
        )


# ---------------------------------------------------------------------------
# Router
# ---------------------------------------------------------------------------

@dataclass(
    frozen=True,
    slots=True,
    kw_only=True,
)
class NetworkRouter:
    """Normalized virtual router."""

    resource: CloudResource

    network_ids: tuple[str, ...] = ()

    interface_ids: tuple[str, ...] = ()

    route_table_id: str | None = None

    external_gateway_id: str | None = None

    distributed: bool | None = None

    high_availability: bool | None = None

    metadata: Mapping[str, Any] = field(
        default_factory=lambda: MappingProxyType({})
    )

    def __post_init__(self) -> None:
        if (
            self.resource.kind
            != ResourceKind.ROUTER
        ):
            raise ValueError(
                "NetworkRouter requires "
                "network.router resource"
            )

        object.__setattr__(
            self,
            "network_ids",
            tuple(
                self.network_ids
            ),
        )

        object.__setattr__(
            self,
            "interface_ids",
            tuple(
                self.interface_ids
            ),
        )

        object.__setattr__(
            self,
            "metadata",
            _freeze_mapping(
                self.metadata
            ),
        )


# ---------------------------------------------------------------------------
# Gateway
# ---------------------------------------------------------------------------

@dataclass(
    frozen=True,
    slots=True,
    kw_only=True,
)
class NetworkGateway:
    """Normalized gateway or NAT gateway."""

    resource: CloudResource

    network_id: str | None = None

    subnet_id: str | None = None

    addresses: tuple[
        NetworkAddress,
        ...
    ] = ()

    nat_enabled: bool = False

    internet_access: bool = False

    metadata: Mapping[str, Any] = field(
        default_factory=lambda: MappingProxyType({})
    )

    def __post_init__(self) -> None:
        if self.resource.kind not in {
            ResourceKind.GATEWAY,
            ResourceKind.NAT_GATEWAY,
        }:
            raise ValueError(
                "NetworkGateway requires "
                "network.gateway or "
                "network.nat_gateway resource"
            )

        object.__setattr__(
            self,
            "addresses",
            tuple(
                self.addresses
            ),
        )

        object.__setattr__(
            self,
            "metadata",
            _freeze_mapping(
                self.metadata
            ),
        )


# ---------------------------------------------------------------------------
# Load balancer target
# ---------------------------------------------------------------------------

@dataclass(
    frozen=True,
    slots=True,
    kw_only=True,
)
class LoadBalancerTarget:
    """Normalized load-balancer backend target."""

    target_id: str

    address: str | None = None

    port: int | None = None

    healthy: bool | None = None

    weight: int | None = None

    zone: str | None = None

    attributes: Mapping[str, Any] = field(
        default_factory=lambda: MappingProxyType({})
    )

    def __post_init__(self) -> None:
        object.__setattr__(
            self,
            "target_id",
            _require_text(
                "target_id",
                self.target_id,
            ),
        )

        if self.address is not None:
            object.__setattr__(
                self,
                "address",
                _validate_ip(
                    self.address
                ),
            )

        if self.port is not None:
            _validate_port(
                self.port
            )

        if (
            self.weight is not None
            and self.weight < 0
        ):
            raise ValueError(
                "weight must not be negative"
            )

        object.__setattr__(
            self,
            "attributes",
            _freeze_mapping(
                self.attributes
            ),
        )


# ---------------------------------------------------------------------------
# Load balancer listener
# ---------------------------------------------------------------------------

@dataclass(
    frozen=True,
    slots=True,
    kw_only=True,
)
class LoadBalancerListener:
    """Normalized load-balancer listener."""

    listener_id: str

    protocol: str

    port: int

    tls_enabled: bool = False

    certificate_ids: tuple[str, ...] = ()

    backend_pool_id: str | None = None

    attributes: Mapping[str, Any] = field(
        default_factory=lambda: MappingProxyType({})
    )

    def __post_init__(self) -> None:
        object.__setattr__(
            self,
            "listener_id",
            _require_text(
                "listener_id",
                self.listener_id,
            ),
        )

        object.__setattr__(
            self,
            "protocol",
            _require_text(
                "protocol",
                self.protocol,
            ).lower(),
        )

        _validate_port(
            self.port
        )

        object.__setattr__(
            self,
            "certificate_ids",
            tuple(
                self.certificate_ids
            ),
        )

        object.__setattr__(
            self,
            "attributes",
            _freeze_mapping(
                self.attributes
            ),
        )


# ---------------------------------------------------------------------------
# Load balancer
# ---------------------------------------------------------------------------

@dataclass(
    frozen=True,
    slots=True,
    kw_only=True,
)
class NetworkLoadBalancer:
    """Normalized cloud load balancer."""

    resource: CloudResource

    addresses: tuple[
        NetworkAddress,
        ...
    ] = ()

    listeners: tuple[
        LoadBalancerListener,
        ...
    ] = ()

    targets: tuple[
        LoadBalancerTarget,
        ...
    ] = ()

    network_ids: tuple[str, ...] = ()

    subnet_ids: tuple[str, ...] = ()

    algorithm: LoadBalancingAlgorithm = (
        LoadBalancingAlgorithm.UNKNOWN
    )

    public: bool = False

    metadata: Mapping[str, Any] = field(
        default_factory=lambda: MappingProxyType({})
    )

    def __post_init__(self) -> None:
        if (
            self.resource.kind
            != ResourceKind.LOAD_BALANCER
        ):
            raise ValueError(
                "NetworkLoadBalancer requires "
                "network.load_balancer resource"
            )

        object.__setattr__(
            self,
            "addresses",
            tuple(
                self.addresses
            ),
        )

        object.__setattr__(
            self,
            "listeners",
            tuple(
                self.listeners
            ),
        )

        object.__setattr__(
            self,
            "targets",
            tuple(
                self.targets
            ),
        )

        object.__setattr__(
            self,
            "network_ids",
            tuple(
                self.network_ids
            ),
        )

        object.__setattr__(
            self,
            "subnet_ids",
            tuple(
                self.subnet_ids
            ),
        )

        object.__setattr__(
            self,
            "metadata",
            _freeze_mapping(
                self.metadata
            ),
        )

    @property
    def healthy_targets(
        self,
    ) -> int:
        """Return explicitly healthy target count."""

        return sum(
            1
            for target
            in self.targets
            if target.healthy is True
        )

    @property
    def unhealthy_targets(
        self,
    ) -> int:
        """Return explicitly unhealthy target count."""

        return sum(
            1
            for target
            in self.targets
            if target.healthy is False
        )


# ---------------------------------------------------------------------------
# Peering
# ---------------------------------------------------------------------------

@dataclass(
    frozen=True,
    slots=True,
    kw_only=True,
)
class NetworkPeering:
    """Normalized virtual-network peering."""

    resource: CloudResource

    local_network_id: str

    remote_network_id: str

    local_cidrs: tuple[str, ...] = ()

    remote_cidrs: tuple[str, ...] = ()

    cross_account: bool = False

    cross_region: bool = False

    metadata: Mapping[str, Any] = field(
        default_factory=lambda: MappingProxyType({})
    )

    def __post_init__(self) -> None:
        if (
            self.resource.kind
            != ResourceKind.PEERING
        ):
            raise ValueError(
                "NetworkPeering requires "
                "network.peering resource"
            )

        object.__setattr__(
            self,
            "local_network_id",
            _require_text(
                "local_network_id",
                self.local_network_id,
            ),
        )

        object.__setattr__(
            self,
            "remote_network_id",
            _require_text(
                "remote_network_id",
                self.remote_network_id,
            ),
        )

        if (
            self.local_network_id
            == self.remote_network_id
        ):
            raise ValueError(
                "peering networks must differ"
            )

        object.__setattr__(
            self,
            "local_cidrs",
            tuple(
                _validate_network(cidr)
                for cidr
                in self.local_cidrs
            ),
        )

        object.__setattr__(
            self,
            "remote_cidrs",
            tuple(
                _validate_network(cidr)
                for cidr
                in self.remote_cidrs
            ),
        )

        object.__setattr__(
            self,
            "metadata",
            _freeze_mapping(
                self.metadata
            ),
        )


# ---------------------------------------------------------------------------
# VPN
# ---------------------------------------------------------------------------

@dataclass(
    frozen=True,
    slots=True,
    kw_only=True,
)
class NetworkVPN:
    """Normalized VPN connection."""

    resource: CloudResource

    local_network_ids: tuple[str, ...] = ()

    remote_cidrs: tuple[str, ...] = ()

    remote_gateway: str | None = None

    tunnel_count: int | None = None

    encrypted: bool = True

    metadata: Mapping[str, Any] = field(
        default_factory=lambda: MappingProxyType({})
    )

    def __post_init__(self) -> None:
        if (
            self.resource.kind
            != ResourceKind.VPN
        ):
            raise ValueError(
                "NetworkVPN requires "
                "network.vpn resource"
            )

        object.__setattr__(
            self,
            "local_network_ids",
            tuple(
                self.local_network_ids
            ),
        )

        object.__setattr__(
            self,
            "remote_cidrs",
            tuple(
                _validate_network(cidr)
                for cidr
                in self.remote_cidrs
            ),
        )

        if self.remote_gateway is not None:
            object.__setattr__(
                self,
                "remote_gateway",
                _validate_ip(
                    self.remote_gateway
                ),
            )

        if (
            self.tunnel_count is not None
            and self.tunnel_count < 0
        ):
            raise ValueError(
                "tunnel_count must not be negative"
            )

        object.__setattr__(
            self,
            "metadata",
            _freeze_mapping(
                self.metadata
            ),
        )


# ---------------------------------------------------------------------------
# Network inventory
# ---------------------------------------------------------------------------

@dataclass(
    frozen=True,
    slots=True,
    kw_only=True,
)
class NetworkInventory:
    """Immutable detailed network inventory."""

    networks: tuple[
        VirtualNetwork,
        ...
    ] = ()

    subnets: tuple[
        NetworkSubnet,
        ...
    ] = ()

    interfaces: tuple[
        NetworkInterface,
        ...
    ] = ()

    route_tables: tuple[
        RouteTable,
        ...
    ] = ()

    routers: tuple[
        NetworkRouter,
        ...
    ] = ()

    gateways: tuple[
        NetworkGateway,
        ...
    ] = ()

    load_balancers: tuple[
        NetworkLoadBalancer,
        ...
    ] = ()

    security_groups: tuple[
        NetworkSecurityGroup,
        ...
    ] = ()

    firewalls: tuple[
        NetworkFirewall,
        ...
    ] = ()

    peerings: tuple[
        NetworkPeering,
        ...
    ] = ()

    vpns: tuple[
        NetworkVPN,
        ...
    ] = ()

    collected_at: datetime = field(
        default_factory=utc_now
    )

    metadata: Mapping[str, Any] = field(
        default_factory=lambda: MappingProxyType({})
    )

    def __post_init__(self) -> None:
        for name in (
            "networks",
            "subnets",
            "interfaces",
            "route_tables",
            "routers",
            "gateways",
            "load_balancers",
            "security_groups",
            "firewalls",
            "peerings",
            "vpns",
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

        if (
            self.collected_at.tzinfo is None
            or self.collected_at.utcoffset()
            is None
        ):
            raise ValueError(
                "collected_at must be "
                "timezone-aware"
            )

        object.__setattr__(
            self,
            "collected_at",
            self.collected_at.astimezone(
                timezone.utc
            ),
        )

        object.__setattr__(
            self,
            "metadata",
            _freeze_mapping(
                self.metadata
            ),
        )

        self._validate_uniqueness()

    def _validate_uniqueness(
        self,
    ) -> None:
        """Ensure canonical resource IDs are unique."""

        seen: set[str] = set()

        for resource in self.resources:
            if (
                resource.resource_id
                in seen
            ):
                raise ValueError(
                    "duplicate network resource: "
                    f"{resource.resource_id}"
                )

            seen.add(
                resource.resource_id
            )

    @property
    def resources(
        self,
    ) -> tuple[
        CloudResource,
        ...
    ]:
        """Return every underlying canonical resource."""

        return tuple(
            item.resource
            for collection in (
                self.networks,
                self.subnets,
                self.interfaces,
                self.route_tables,
                self.routers,
                self.gateways,
                self.load_balancers,
                self.security_groups,
                self.firewalls,
                self.peerings,
                self.vpns,
            )
            for item
            in collection
        )

    def summary(
        self,
    ) -> dict[str, Any]:
        """Return chart/API-friendly network inventory summary."""

        public_addresses = {
            address.address
            for interface
            in self.interfaces
            for address
            in interface.addresses
            if address.address_type
            in {
                IPAddressType.PUBLIC,
                IPAddressType.FLOATING,
                IPAddressType.ELASTIC,
            }
        }

        private_addresses = {
            address.address
            for interface
            in self.interfaces
            for address
            in interface.addresses
            if address.address_type
            == IPAddressType.PRIVATE
        }

        exposed_rules = sum(
            len(
                group.exposed_rules
            )
            for group
            in self.security_groups
        )

        states = Counter(
            resource.state.value
            for resource
            in self.resources
        )

        health = Counter(
            resource.health.value
            for resource
            in self.resources
        )

        return {
            "resource_count": (
                len(
                    self.resources
                )
            ),
            "networks": (
                len(
                    self.networks
                )
            ),
            "subnets": (
                len(
                    self.subnets
                )
            ),
            "interfaces": (
                len(
                    self.interfaces
                )
            ),
            "route_tables": (
                len(
                    self.route_tables
                )
            ),
            "routers": (
                len(
                    self.routers
                )
            ),
            "gateways": (
                len(
                    self.gateways
                )
            ),
            "load_balancers": (
                len(
                    self.load_balancers
                )
            ),
            "security_groups": (
                len(
                    self.security_groups
                )
            ),
            "firewalls": (
                len(
                    self.firewalls
                )
            ),
            "peerings": (
                len(
                    self.peerings
                )
            ),
            "vpns": (
                len(
                    self.vpns
                )
            ),
            "public_ip_count": (
                len(
                    public_addresses
                )
            ),
            "private_ip_count": (
                len(
                    private_addresses
                )
            ),
            "internet_exposed_rules": (
                exposed_rules
            ),
            "healthy_lb_targets": sum(
                balancer.healthy_targets
                for balancer
                in self.load_balancers
            ),
            "unhealthy_lb_targets": sum(
                balancer.unhealthy_targets
                for balancer
                in self.load_balancers
            ),
            "by_state": dict(
                sorted(
                    states.items()
                )
            ),
            "by_health": dict(
                sorted(
                    health.items()
                )
            ),
            "collected_at": (
                self.collected_at.isoformat()
            ),
        }


# ---------------------------------------------------------------------------
# Network inventory index
# ---------------------------------------------------------------------------

class NetworkInventoryIndex:
    """Fast lookup structure for NetworkInventory."""

    __slots__ = (
        "_inventory",
        "_resources",
        "_interfaces_by_device",
        "_interfaces_by_network",
        "_interfaces_by_subnet",
        "_addresses",
    )

    def __init__(
        self,
        inventory: NetworkInventory,
    ) -> None:
        self._inventory = (
            inventory
        )

        self._resources = {
            resource.resource_id: resource
            for resource
            in inventory.resources
        }

        self._interfaces_by_device: dict[
            str,
            list[NetworkInterface],
        ] = defaultdict(
            list
        )

        self._interfaces_by_network: dict[
            str,
            list[NetworkInterface],
        ] = defaultdict(
            list
        )

        self._interfaces_by_subnet: dict[
            str,
            list[NetworkInterface],
        ] = defaultdict(
            list
        )

        self._addresses: dict[
            str,
            NetworkInterface,
        ] = {}

        for interface in (
            inventory.interfaces
        ):
            if interface.device_id:
                self._interfaces_by_device[
                    interface.device_id
                ].append(
                    interface
                )

            if interface.network_id:
                self._interfaces_by_network[
                    interface.network_id
                ].append(
                    interface
                )

            for subnet_id in (
                interface.subnet_ids
            ):
                self._interfaces_by_subnet[
                    subnet_id
                ].append(
                    interface
                )

            for address in (
                interface.addresses
            ):
                self._addresses[
                    address.address
                ] = interface

    @property
    def inventory(
        self,
    ) -> NetworkInventory:
        return self._inventory

    def resource(
        self,
        resource_id: str,
    ) -> CloudResource | None:
        """Lookup canonical network resource."""

        return self._resources.get(
            resource_id
        )

    def interfaces_for_device(
        self,
        device_id: str,
    ) -> tuple[
        NetworkInterface,
        ...
    ]:
        """Return interfaces attached to a device."""

        return tuple(
            self._interfaces_by_device.get(
                device_id,
                (),
            )
        )

    def interfaces_for_network(
        self,
        network_id: str,
    ) -> tuple[
        NetworkInterface,
        ...
    ]:
        """Return interfaces in a virtual network."""

        return tuple(
            self._interfaces_by_network.get(
                network_id,
                (),
            )
        )

    def interfaces_for_subnet(
        self,
        subnet_id: str,
    ) -> tuple[
        NetworkInterface,
        ...
    ]:
        """Return interfaces connected to a subnet."""

        return tuple(
            self._interfaces_by_subnet.get(
                subnet_id,
                (),
            )
        )

    def interface_for_ip(
        self,
        address: str,
    ) -> NetworkInterface | None:
        """Find interface owning an IP address."""

        normalized = (
            _validate_ip(
                address
            )
        )

        return self._addresses.get(
            normalized
        )


# ---------------------------------------------------------------------------
# Builder
# ---------------------------------------------------------------------------

class NetworkInventoryBuilder:
    """Incremental network inventory builder."""

    __slots__ = (
        "_networks",
        "_subnets",
        "_interfaces",
        "_route_tables",
        "_routers",
        "_gateways",
        "_load_balancers",
        "_security_groups",
        "_firewalls",
        "_peerings",
        "_vpns",
        "_metadata",
    )

    def __init__(
        self,
        *,
        metadata: Mapping[str, Any] | None = None,
    ) -> None:
        self._networks = {}
        self._subnets = {}
        self._interfaces = {}
        self._route_tables = {}
        self._routers = {}
        self._gateways = {}
        self._load_balancers = {}
        self._security_groups = {}
        self._firewalls = {}
        self._peerings = {}
        self._vpns = {}

        self._metadata = dict(
            metadata
            or {}
        )

    @staticmethod
    def _add(
        collection: dict[
            str,
            Any,
        ],
        item: Any,
        *,
        replace: bool,
    ) -> None:
        resource_id = (
            item.resource.resource_id
        )

        if (
            resource_id in collection
            and not replace
        ):
            raise ValueError(
                "network resource already "
                f"registered: {resource_id}"
            )

        collection[
            resource_id
        ] = item

    def add_network(
        self,
        item: VirtualNetwork,
        *,
        replace: bool = False,
    ) -> NetworkInventoryBuilder:
        self._add(
            self._networks,
            item,
            replace=replace,
        )

        return self

    def add_subnet(
        self,
        item: NetworkSubnet,
        *,
        replace: bool = False,
    ) -> NetworkInventoryBuilder:
        self._add(
            self._subnets,
            item,
            replace=replace,
        )

        return self

    def add_interface(
        self,
        item: NetworkInterface,
        *,
        replace: bool = False,
    ) -> NetworkInventoryBuilder:
        self._add(
            self._interfaces,
            item,
            replace=replace,
        )

        return self

    def add_route_table(
        self,
        item: RouteTable,
        *,
        replace: bool = False,
    ) -> NetworkInventoryBuilder:
        self._add(
            self._route_tables,
            item,
            replace=replace,
        )

        return self

    def add_router(
        self,
        item: NetworkRouter,
        *,
        replace: bool = False,
    ) -> NetworkInventoryBuilder:
        self._add(
            self._routers,
            item,
            replace=replace,
        )

        return self

    def add_gateway(
        self,
        item: NetworkGateway,
        *,
        replace: bool = False,
    ) -> NetworkInventoryBuilder:
        self._add(
            self._gateways,
            item,
            replace=replace,
        )

        return self

    def add_load_balancer(
        self,
        item: NetworkLoadBalancer,
        *,
        replace: bool = False,
    ) -> NetworkInventoryBuilder:
        self._add(
            self._load_balancers,
            item,
            replace=replace,
        )

        return self

    def add_security_group(
        self,
        item: NetworkSecurityGroup,
        *,
        replace: bool = False,
    ) -> NetworkInventoryBuilder:
        self._add(
            self._security_groups,
            item,
            replace=replace,
        )

        return self

    def add_firewall(
        self,
        item: NetworkFirewall,
        *,
        replace: bool = False,
    ) -> NetworkInventoryBuilder:
        self._add(
            self._firewalls,
            item,
            replace=replace,
        )

        return self

    def add_peering(
        self,
        item: NetworkPeering,
        *,
        replace: bool = False,
    ) -> NetworkInventoryBuilder:
        self._add(
            self._peerings,
            item,
            replace=replace,
        )

        return self

    def add_vpn(
        self,
        item: NetworkVPN,
        *,
        replace: bool = False,
    ) -> NetworkInventoryBuilder:
        self._add(
            self._vpns,
            item,
            replace=replace,
        )

        return self

    def build(
        self,
    ) -> NetworkInventory:
        """Build immutable network inventory."""

        sort_key = lambda item: (
            item.resource.region or "",
            item.resource.name or "",
            item.resource.resource_id,
        )

        return NetworkInventory(
            networks=tuple(
                sorted(
                    self._networks.values(),
                    key=sort_key,
                )
            ),
            subnets=tuple(
                sorted(
                    self._subnets.values(),
                    key=sort_key,
                )
            ),
            interfaces=tuple(
                sorted(
                    self._interfaces.values(),
                    key=sort_key,
                )
            ),
            route_tables=tuple(
                sorted(
                    self._route_tables.values(),
                    key=sort_key,
                )
            ),
            routers=tuple(
                sorted(
                    self._routers.values(),
                    key=sort_key,
                )
            ),
            gateways=tuple(
                sorted(
                    self._gateways.values(),
                    key=sort_key,
                )
            ),
            load_balancers=tuple(
                sorted(
                    self._load_balancers.values(),
                    key=sort_key,
                )
            ),
            security_groups=tuple(
                sorted(
                    self._security_groups.values(),
                    key=sort_key,
                )
            ),
            firewalls=tuple(
                sorted(
                    self._firewalls.values(),
                    key=sort_key,
                )
            ),
            peerings=tuple(
                sorted(
                    self._peerings.values(),
                    key=sort_key,
                )
            ),
            vpns=tuple(
                sorted(
                    self._vpns.values(),
                    key=sort_key,
                )
            ),
            metadata=self._metadata,
        )


# ---------------------------------------------------------------------------
# Canonical network resource helper
# ---------------------------------------------------------------------------

def make_network_resource(
    *,
    resource_id: str,
    native_id: str,
    kind: ResourceKind,
    provider: CloudProvider,
    platform: str,
    account_id: str,
    name: str | None = None,
    region: str | None = None,
    availability_zone: str | None = None,
    state: OperationalState = (
        OperationalState.UNKNOWN
    ),
    health: HealthStatus = (
        HealthStatus.UNKNOWN
    ),
    tags: Attributes | None = None,
    labels: Attributes | None = None,
    attributes: Attributes | None = None,
    provider_data: Attributes | None = None,
) -> CloudResource:
    """Create canonical network CloudResource."""

    allowed = {
        ResourceKind.NETWORK,
        ResourceKind.SUBNET,
        ResourceKind.INTERFACE,
        ResourceKind.IP_ADDRESS,
        ResourceKind.PUBLIC_IP,
        ResourceKind.ROUTER,
        ResourceKind.GATEWAY,
        ResourceKind.NAT_GATEWAY,
        ResourceKind.LOAD_BALANCER,
        ResourceKind.FIREWALL,
        ResourceKind.SECURITY_GROUP,
        ResourceKind.ROUTE_TABLE,
        ResourceKind.DNS_ZONE,
        ResourceKind.DNS_RECORD,
        ResourceKind.VPN,
        ResourceKind.PEERING,
    }

    if kind not in allowed:
        raise ValueError(
            f"{kind.value} is not a network "
            "resource kind"
        )

    return CloudResource(
        resource_id=_require_text(
            "resource_id",
            resource_id,
        ),
        native_id=_require_text(
            "native_id",
            native_id,
        ),
        kind=kind,
        provider=provider,
        platform=_require_text(
            "platform",
            platform,
        ),
        account_id=_require_text(
            "account_id",
            account_id,
        ),
        name=name,
        region=region,
        availability_zone=(
            availability_zone
        ),
        state=state,
        health=health,
        tags=tags or {},
        labels=labels or {},
        attributes=attributes or {},
        provider_data=(
            provider_data
            or {}
        ),
    )


# ---------------------------------------------------------------------------
# Validation
# ---------------------------------------------------------------------------

def validate_network_inventory(
    inventory: NetworkInventory,
) -> None:
    """
    Perform cross-resource network validation.
    """

    network_ids = {
        item.resource.resource_id
        for item
        in inventory.networks
    }

    subnet_ids = {
        item.resource.resource_id
        for item
        in inventory.subnets
    }

    route_table_ids = {
        item.resource.resource_id
        for item
        in inventory.route_tables
    }

    security_group_ids = {
        item.resource.resource_id
        for item
        in inventory.security_groups
    }

    for subnet in inventory.subnets:
        if (
            subnet.network_id
            not in network_ids
        ):
            raise CloudNormalizationError(
                "subnet references unknown network",
                context=CloudErrorContext(
                    provider=(
                        subnet.resource.provider
                    ),
                    account_id=(
                        subnet.resource.account_id
                    ),
                    region=(
                        subnet.resource.region
                    ),
                    resource_id=(
                        subnet.resource.resource_id
                    ),
                    operation=(
                        "validate_network_inventory"
                    ),
                    metadata={
                        "network_id": (
                            subnet.network_id
                        ),
                    },
                ),
            )

        if (
            subnet.route_table_id is not None
            and subnet.route_table_id
            not in route_table_ids
        ):
            raise CloudNormalizationError(
                "subnet references unknown "
                "route table",
                context=CloudErrorContext(
                    provider=(
                        subnet.resource.provider
                    ),
                    resource_id=(
                        subnet.resource.resource_id
                    ),
                    operation=(
                        "validate_network_inventory"
                    ),
                ),
            )

    for interface in (
        inventory.interfaces
    ):
        if (
            interface.network_id is not None
            and interface.network_id
            not in network_ids
        ):
            raise CloudNormalizationError(
                "network interface references "
                "unknown network",
                context=CloudErrorContext(
                    provider=(
                        interface.resource.provider
                    ),
                    resource_id=(
                        interface.resource.resource_id
                    ),
                    operation=(
                        "validate_network_inventory"
                    ),
                ),
            )

        for subnet_id in (
            interface.subnet_ids
        ):
            if subnet_id not in subnet_ids:
                raise CloudNormalizationError(
                    "network interface references "
                    "unknown subnet",
                    context=CloudErrorContext(
                        provider=(
                            interface.resource.provider
                        ),
                        resource_id=(
                            interface.resource.resource_id
                        ),
                        operation=(
                            "validate_network_inventory"
                        ),
                        metadata={
                            "subnet_id": (
                                subnet_id
                            ),
                        },
                    ),
                )

        for security_group_id in (
            interface.security_group_ids
        ):
            if (
                security_group_id
                not in security_group_ids
            ):
                raise CloudNormalizationError(
                    "network interface references "
                    "unknown security group",
                    context=CloudErrorContext(
                        provider=(
                            interface.resource.provider
                        ),
                        resource_id=(
                            interface.resource.resource_id
                        ),
                        operation=(
                            "validate_network_inventory"
                        ),
                        metadata={
                            "security_group_id": (
                                security_group_id
                            ),
                        },
                    ),
                )


# ---------------------------------------------------------------------------
# Public API
# ---------------------------------------------------------------------------

__all__ = [
    "AddressFamily",
    "IPAddressType",
    "LoadBalancerListener",
    "LoadBalancerTarget",
    "LoadBalancingAlgorithm",
    "NetworkAddress",
    "NetworkFirewall",
    "NetworkGateway",
    "NetworkInterface",
    "NetworkInventory",
    "NetworkInventoryBuilder",
    "NetworkInventoryIndex",
    "NetworkLoadBalancer",
    "NetworkPeering",
    "NetworkProtocol",
    "NetworkRoute",
    "NetworkRouter",
    "NetworkScope",
    "NetworkSecurityGroup",
    "NetworkSecurityRule",
    "NetworkSubnet",
    "NetworkVPN",
    "RouteOrigin",
    "RouteTable",
    "RuleAction",
    "TrafficDirection",
    "VirtualNetwork",
    "make_network_resource",
    "validate_network_inventory",
]
