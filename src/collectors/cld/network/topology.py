"""
Network topology construction for the OSHA cloud collector.

This module converts normalized NetworkInventory into CloudRelationship
records suitable for OSHA's global topology graph.

It understands relationships between:

- virtual networks
- subnets
- interfaces
- attached compute/services
- routers
- gateways
- NAT gateways
- route tables
- routes
- security groups
- firewalls
- load balancers
- listeners and targets
- VPN connections
- network peerings

Responsibilities:

- infer conservative network relationships from inventory
- validate network topology
- index connectivity
- expose resource neighbors
- derive network paths
- detect disconnected network resources
- detect subnet/network containment
- map interfaces to devices
- map load balancers to targets
- map routes to known resources
- expose topology summaries for the OSHA console

Provider-specific topology information should be normalized into
NetworkInventory first. This module does not import provider SDKs.
"""

from __future__ import annotations

from collections import Counter, defaultdict, deque
from collections.abc import Mapping, Sequence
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
    CloudProvider,
    CloudRelationship,
    CloudResource,
    RelationshipType,
    ResourceKind,
    ResourceRef,
)
from .inventory import (
    NetworkGateway,
    NetworkInventory,
    NetworkInventoryIndex,
    NetworkInterface,
    NetworkLoadBalancer,
    NetworkRouter,
    NetworkSubnet,
    VirtualNetwork,
)


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def utc_now() -> datetime:
    """Return timezone-aware UTC time."""

    return datetime.now(
        timezone.utc
    )


def _require_text(
    name: str,
    value: str,
) -> str:
    """Validate required text."""

    value = value.strip()

    if not value:
        raise ValueError(
            f"{name} must not be empty"
        )

    return value


def _as_utc(
    name: str,
    value: datetime,
) -> datetime:
    """Normalize timezone-aware datetime to UTC."""

    if (
        value.tzinfo is None
        or value.utcoffset() is None
    ):
        raise ValueError(
            f"{name} must be timezone-aware"
        )

    return value.astimezone(
        timezone.utc
    )


def _freeze_mapping(
    values: Mapping[str, Any] | None,
) -> Mapping[str, Any]:
    """Return immutable shallow mapping."""

    if not values:
        return MappingProxyType({})

    return MappingProxyType(
        dict(values)
    )


# ---------------------------------------------------------------------------
# Network relationship source
# ---------------------------------------------------------------------------

class NetworkRelationshipSource(StrEnum):
    """How a network relationship was established."""

    INVENTORY = "inventory"

    ROUTE = "route"

    INTERFACE = "interface"

    LOAD_BALANCER = "load_balancer"

    SECURITY = "security"

    PEERING = "peering"

    VPN = "vpn"

    INFERRED = "inferred"


# ---------------------------------------------------------------------------
# Topology configuration
# ---------------------------------------------------------------------------

@dataclass(
    frozen=True,
    slots=True,
    kw_only=True,
)
class NetworkTopologyConfig:
    """Network topology derivation configuration."""

    network_membership_confidence: float = 1.0

    subnet_membership_confidence: float = 1.0

    interface_attachment_confidence: float = 1.0

    routing_confidence: float = 0.90

    load_balancer_confidence: float = 1.0

    security_confidence: float = 1.0

    peering_confidence: float = 1.0

    vpn_confidence: float = 0.95

    include_security_relationships: bool = True

    include_route_relationships: bool = True

    include_load_balancer_relationships: bool = True

    include_external_targets: bool = False

    def __post_init__(self) -> None:
        for name in (
            "network_membership_confidence",
            "subnet_membership_confidence",
            "interface_attachment_confidence",
            "routing_confidence",
            "load_balancer_confidence",
            "security_confidence",
            "peering_confidence",
            "vpn_confidence",
        ):
            value = float(
                getattr(
                    self,
                    name,
                )
            )

            if not (
                0.0
                <= value
                <= 1.0
            ):
                raise ValueError(
                    f"{name} must be between "
                    "0.0 and 1.0"
                )


# ---------------------------------------------------------------------------
# External topology endpoint
# ---------------------------------------------------------------------------

@dataclass(
    frozen=True,
    slots=True,
    kw_only=True,
)
class ExternalNetworkEndpoint:
    """
    Network endpoint referenced by inventory but absent from the current
    canonical resource inventory.
    """

    endpoint_id: str

    kind: str

    address: str | None = None

    description: str | None = None

    attributes: Mapping[str, Any] = field(
        default_factory=lambda: MappingProxyType({})
    )

    def __post_init__(self) -> None:
        object.__setattr__(
            self,
            "endpoint_id",
            _require_text(
                "endpoint_id",
                self.endpoint_id,
            ),
        )

        object.__setattr__(
            self,
            "kind",
            _require_text(
                "kind",
                self.kind,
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
# Topology edge
# ---------------------------------------------------------------------------

@dataclass(
    frozen=True,
    slots=True,
    kw_only=True,
)
class NetworkTopologyEdge:
    """
    Network-specific wrapper around a canonical CloudRelationship.
    """

    relationship: CloudRelationship

    source: NetworkRelationshipSource

    reason: str

    def __post_init__(self) -> None:
        object.__setattr__(
            self,
            "reason",
            _require_text(
                "reason",
                self.reason,
            ),
        )


# ---------------------------------------------------------------------------
# Network topology snapshot
# ---------------------------------------------------------------------------

@dataclass(
    frozen=True,
    slots=True,
    kw_only=True,
)
class NetworkTopology:
    """Immutable derived network topology."""

    inventory: NetworkInventory

    edges: tuple[
        NetworkTopologyEdge,
        ...
    ]

    external_endpoints: tuple[
        ExternalNetworkEndpoint,
        ...
    ] = ()

    built_at: datetime = field(
        default_factory=utc_now
    )

    metadata: Mapping[str, Any] = field(
        default_factory=lambda: MappingProxyType({})
    )

    def __post_init__(self) -> None:
        object.__setattr__(
            self,
            "edges",
            tuple(
                self.edges
            ),
        )

        object.__setattr__(
            self,
            "external_endpoints",
            tuple(
                self.external_endpoints
            ),
        )

        object.__setattr__(
            self,
            "built_at",
            _as_utc(
                "built_at",
                self.built_at,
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
    def relationships(
        self,
    ) -> tuple[
        CloudRelationship,
        ...
    ]:
        """Return canonical relationships."""

        return tuple(
            edge.relationship
            for edge
            in self.edges
        )

    def summary(
        self,
    ) -> dict[str, Any]:
        """Return dashboard-friendly topology summary."""

        by_relationship = Counter(
            edge.relationship.relationship.value
            for edge
            in self.edges
        )

        by_source = Counter(
            edge.source.value
            for edge
            in self.edges
        )

        return {
            "resource_count": (
                len(
                    self.inventory.resources
                )
            ),
            "edge_count": (
                len(
                    self.edges
                )
            ),
            "external_endpoint_count": (
                len(
                    self.external_endpoints
                )
            ),
            "by_relationship": dict(
                sorted(
                    by_relationship.items()
                )
            ),
            "by_source": dict(
                sorted(
                    by_source.items()
                )
            ),
            "built_at": (
                self.built_at.isoformat()
            ),
        }


# ---------------------------------------------------------------------------
# Topology index
# ---------------------------------------------------------------------------

class NetworkTopologyIndex:
    """
    Indexed network topology for fast network navigation.
    """

    __slots__ = (
        "_topology",
        "_resources",
        "_outgoing",
        "_incoming",
    )

    def __init__(
        self,
        topology: NetworkTopology,
    ) -> None:
        self._topology = (
            topology
        )

        self._resources: dict[
            str,
            CloudResource,
        ] = {
            resource.resource_id: resource
            for resource
            in topology.inventory.resources
        }

        self._outgoing: dict[
            str,
            list[NetworkTopologyEdge],
        ] = defaultdict(
            list
        )

        self._incoming: dict[
            str,
            list[NetworkTopologyEdge],
        ] = defaultdict(
            list
        )

        for edge in topology.edges:
            relationship = (
                edge.relationship
            )

            self._outgoing[
                relationship.source.resource_id
            ].append(
                edge
            )

            self._incoming[
                relationship.target.resource_id
            ].append(
                edge
            )

    @property
    def topology(
        self,
    ) -> NetworkTopology:
        return self._topology

    def resource(
        self,
        resource_id: str,
    ) -> CloudResource | None:
        """Return canonical network resource."""

        return self._resources.get(
            resource_id
        )

    def outgoing(
        self,
        resource_id: str,
    ) -> tuple[
        NetworkTopologyEdge,
        ...
    ]:
        """Return outgoing network edges."""

        return tuple(
            self._outgoing.get(
                resource_id,
                (),
            )
        )

    def incoming(
        self,
        resource_id: str,
    ) -> tuple[
        NetworkTopologyEdge,
        ...
    ]:
        """Return incoming network edges."""

        return tuple(
            self._incoming.get(
                resource_id,
                (),
            )
        )

    def neighbors(
        self,
        resource_id: str,
    ) -> tuple[
        CloudResource,
        ...
    ]:
        """Return directly connected canonical resources."""

        ids: set[
            str
        ] = set()

        for edge in self.outgoing(
            resource_id
        ):
            ids.add(
                edge.relationship.target.resource_id
            )

        for edge in self.incoming(
            resource_id
        ):
            ids.add(
                edge.relationship.source.resource_id
            )

        return tuple(
            resource
            for resource_id
            in sorted(
                ids
            )
            if (
                resource := self.resource(
                    resource_id
                )
            )
            is not None
        )

    def path(
        self,
        source_resource_id: str,
        target_resource_id: str,
        *,
        max_depth: int = 20,
    ) -> tuple[
        NetworkTopologyEdge,
        ...
    ] | None:
        """
        Return an unweighted shortest network-topology path.
        """

        if max_depth < 0:
            raise ValueError(
                "max_depth must not be negative"
            )

        if (
            source_resource_id
            not in self._resources
        ):
            raise KeyError(
                source_resource_id
            )

        if (
            target_resource_id
            not in self._resources
        ):
            raise KeyError(
                target_resource_id
            )

        if (
            source_resource_id
            == target_resource_id
        ):
            return ()

        queue: deque[
            tuple[
                str,
                tuple[
                    NetworkTopologyEdge,
                    ...
                ],
                int,
            ]
        ] = deque(
            (
                (
                    source_resource_id,
                    (),
                    0,
                ),
            )
        )

        visited = {
            source_resource_id
        }

        while queue:
            (
                current,
                path,
                depth,
            ) = queue.popleft()

            if depth >= max_depth:
                continue

            candidates: list[
                tuple[
                    NetworkTopologyEdge,
                    str,
                ]
            ] = []

            for edge in self.outgoing(
                current
            ):
                candidates.append(
                    (
                        edge,
                        edge.relationship.target.resource_id,
                    )
                )

            for edge in self.incoming(
                current
            ):
                candidates.append(
                    (
                        edge,
                        edge.relationship.source.resource_id,
                    )
                )

            for (
                edge,
                next_id,
            ) in candidates:
                if next_id in visited:
                    continue

                next_path = (
                    *path,
                    edge,
                )

                if (
                    next_id
                    == target_resource_id
                ):
                    return next_path

                if next_id in self._resources:
                    visited.add(
                        next_id
                    )

                    queue.append(
                        (
                            next_id,
                            next_path,
                            depth + 1,
                        )
                    )

        return None

    def isolated_resources(
        self,
    ) -> tuple[
        CloudResource,
        ...
    ]:
        """Return resources without derived network relationships."""

        return tuple(
            resource
            for resource
            in self._resources.values()
            if (
                not self._incoming.get(
                    resource.resource_id
                )
                and not self._outgoing.get(
                    resource.resource_id
                )
            )
        )


# ---------------------------------------------------------------------------
# Topology builder
# ---------------------------------------------------------------------------

class NetworkTopologyBuilder:
    """
    Build network topology relationships from normalized NetworkInventory.

    Inference here must remain conservative. Provider-specific collectors can
    add stronger topology information before or after this layer.
    """

    __slots__ = (
        "_config",
        "_inventory",
        "_inventory_index",
        "_resources",
        "_native_to_resource",
        "_edges",
        "_external",
    )

    def __init__(
        self,
        inventory: NetworkInventory,
        *,
        config: NetworkTopologyConfig | None = None,
    ) -> None:
        self._config = (
            config
            or NetworkTopologyConfig()
        )

        self._inventory = (
            inventory
        )

        self._inventory_index = (
            NetworkInventoryIndex(
                inventory
            )
        )

        self._resources: dict[
            str,
            CloudResource,
        ] = {
            resource.resource_id: resource
            for resource
            in inventory.resources
        }

        self._native_to_resource: dict[
            str,
            CloudResource,
        ] = {
            resource.native_id: resource
            for resource
            in inventory.resources
        }

        self._edges: dict[
            tuple[
                str,
                str,
                RelationshipType,
            ],
            NetworkTopologyEdge,
        ] = {}

        self._external: dict[
            str,
            ExternalNetworkEndpoint,
        ] = {}

    # ------------------------------------------------------------------
    # Build
    # ------------------------------------------------------------------

    def build(
        self,
    ) -> NetworkTopology:
        """Derive network topology."""

        self._derive_network_subnet_relationships()

        self._derive_interface_relationships()

        self._derive_route_table_relationships()

        self._derive_router_relationships()

        self._derive_gateway_relationships()

        if (
            self._config.include_security_relationships
        ):
            self._derive_security_relationships()

        if (
            self._config.include_route_relationships
        ):
            self._derive_route_relationships()

        if (
            self._config.include_load_balancer_relationships
        ):
            self._derive_load_balancer_relationships()

        self._derive_peering_relationships()

        self._derive_vpn_relationships()

        return NetworkTopology(
            inventory=self._inventory,
            edges=tuple(
                sorted(
                    self._edges.values(),
                    key=lambda edge: (
                        edge.relationship.source.resource_id,
                        edge.relationship.relationship.value,
                        edge.relationship.target.resource_id,
                    ),
                )
            ),
            external_endpoints=tuple(
                sorted(
                    self._external.values(),
                    key=lambda item: (
                        item.endpoint_id
                    ),
                )
            ),
            metadata={
                "network_count": (
                    len(
                        self._inventory.networks
                    )
                ),
                "subnet_count": (
                    len(
                        self._inventory.subnets
                    )
                ),
                "interface_count": (
                    len(
                        self._inventory.interfaces
                    )
                ),
            },
        )

    # ------------------------------------------------------------------
    # Relationship creation
    # ------------------------------------------------------------------

    def _add_edge(
        self,
        *,
        source: ResourceRef,
        target: ResourceRef,
        relationship: RelationshipType,
        confidence: float,
        evidence: str,
        relationship_source: NetworkRelationshipSource,
        attributes: Mapping[str, Any] | None = None,
    ) -> None:
        """Create or merge one topology edge."""

        if (
            source.resource_id
            == target.resource_id
        ):
            return

        key = (
            source.resource_id,
            target.resource_id,
            relationship,
        )

        existing = (
            self._edges.get(
                key
            )
        )

        if existing is None:
            cloud_relationship = (
                CloudRelationship(
                    source=source,
                    target=target,
                    relationship=relationship,
                    confidence=confidence,
                    evidence=(evidence,),
                    attributes=(
                        attributes
                        or {}
                    ),
                )
            )

            self._edges[
                key
            ] = NetworkTopologyEdge(
                relationship=(
                    cloud_relationship
                ),
                source=(
                    relationship_source
                ),
                reason=evidence,
            )

            return

        merged_evidence = tuple(
            dict.fromkeys(
                (
                    *existing.relationship.evidence,
                    evidence,
                )
            )
        )

        merged_attributes = {
            **dict(
                existing.relationship.attributes
            ),
            **dict(
                attributes
                or {}
            ),
        }

        merged = CloudRelationship(
            source=(
                existing.relationship.source
            ),
            target=(
                existing.relationship.target
            ),
            relationship=(
                existing.relationship.relationship
            ),
            confidence=max(
                existing.relationship.confidence,
                confidence,
            ),
            evidence=(
                merged_evidence
            ),
            attributes=(
                merged_attributes
            ),
        )

        self._edges[
            key
        ] = NetworkTopologyEdge(
            relationship=merged,
            source=(
                existing.source
            ),
            reason=(
                existing.reason
            ),
        )

    # ------------------------------------------------------------------
    # Resource lookup
    # ------------------------------------------------------------------

    def _resource(
        self,
        identifier: str | None,
    ) -> CloudResource | None:
        """
        Resolve an OSHA canonical resource ID first and provider-native ID
        second.
        """

        if identifier is None:
            return None

        resource = (
            self._resources.get(
                identifier
            )
        )

        if resource is not None:
            return resource

        return self._native_to_resource.get(
            identifier
        )

    # ------------------------------------------------------------------
    # Network -> subnet
    # ------------------------------------------------------------------

    def _derive_network_subnet_relationships(
        self,
    ) -> None:
        """Derive subnet membership in virtual networks."""

        for subnet in (
            self._inventory.subnets
        ):
            network = self._resource(
                subnet.network_id
            )

            if network is None:
                self._missing_reference(
                    identifier=(
                        subnet.network_id
                    ),
                    kind="network",
                    description=(
                        "subnet references network "
                        "outside collected inventory"
                    ),
                )

                continue

            self._add_edge(
                source=(
                    subnet.resource.ref
                ),
                target=(
                    network.ref
                ),
                relationship=(
                    RelationshipType.BELONGS_TO
                ),
                confidence=(
                    self._config.subnet_membership_confidence
                ),
                evidence=(
                    "subnet network_id matches "
                    "virtual network"
                ),
                relationship_source=(
                    NetworkRelationshipSource.INVENTORY
                ),
            )

            self._add_edge(
                source=(
                    network.ref
                ),
                target=(
                    subnet.resource.ref
                ),
                relationship=(
                    RelationshipType.CONTAINS
                ),
                confidence=(
                    self._config.network_membership_confidence
                ),
                evidence=(
                    "virtual network contains "
                    "referenced subnet"
                ),
                relationship_source=(
                    NetworkRelationshipSource.INVENTORY
                ),
            )

    # ------------------------------------------------------------------
    # Interfaces
    # ------------------------------------------------------------------

    def _derive_interface_relationships(
        self,
    ) -> None:
        """Derive interface/network/subnet/device attachment."""

        for interface in (
            self._inventory.interfaces
        ):
            if interface.network_id:
                network = self._resource(
                    interface.network_id
                )

                if network is not None:
                    self._add_edge(
                        source=(
                            interface.resource.ref
                        ),
                        target=(
                            network.ref
                        ),
                        relationship=(
                            RelationshipType.BELONGS_TO
                        ),
                        confidence=(
                            self._config.interface_attachment_confidence
                        ),
                        evidence=(
                            "network interface "
                            "references virtual network"
                        ),
                        relationship_source=(
                            NetworkRelationshipSource.INTERFACE
                        ),
                    )

            for subnet_id in (
                interface.subnet_ids
            ):
                subnet = self._resource(
                    subnet_id
                )

                if subnet is not None:
                    self._add_edge(
                        source=(
                            interface.resource.ref
                        ),
                        target=(
                            subnet.ref
                        ),
                        relationship=(
                            RelationshipType.CONNECTED_TO
                        ),
                        confidence=(
                            self._config.interface_attachment_confidence
                        ),
                        evidence=(
                            "network interface "
                            "references subnet"
                        ),
                        relationship_source=(
                            NetworkRelationshipSource.INTERFACE
                        ),
                    )

            if interface.device_id:
                device = self._resource(
                    interface.device_id
                )

                if device is not None:
                    self._add_edge(
                        source=(
                            interface.resource.ref
                        ),
                        target=(
                            device.ref
                        ),
                        relationship=(
                            RelationshipType.ATTACHED_TO
                        ),
                        confidence=(
                            self._config.interface_attachment_confidence
                        ),
                        evidence=(
                            "network interface "
                            "references attached device"
                        ),
                        relationship_source=(
                            NetworkRelationshipSource.INTERFACE
                        ),
                    )

                else:
                    self._missing_reference(
                        identifier=(
                            interface.device_id
                        ),
                        kind="device",
                        description=(
                            "network interface device "
                            "is outside network inventory"
                        ),
                    )

    # ------------------------------------------------------------------
    # Route tables
    # ------------------------------------------------------------------

    def _derive_route_table_relationships(
        self,
    ) -> None:
        """Derive route-table attachment relationships."""

        for table in (
            self._inventory.route_tables
        ):
            if table.network_id:
                network = self._resource(
                    table.network_id
                )

                if network is not None:
                    self._add_edge(
                        source=(
                            table.resource.ref
                        ),
                        target=(
                            network.ref
                        ),
                        relationship=(
                            RelationshipType.BELONGS_TO
                        ),
                        confidence=1.0,
                        evidence=(
                            "route table references "
                            "virtual network"
                        ),
                        relationship_source=(
                            NetworkRelationshipSource.ROUTE
                        ),
                    )

            for subnet_id in (
                table.subnet_ids
            ):
                subnet = self._resource(
                    subnet_id
                )

                if subnet is not None:
                    self._add_edge(
                        source=(
                            subnet.ref
                        ),
                        target=(
                            table.resource.ref
                        ),
                        relationship=(
                            RelationshipType.ROUTES_TO
                        ),
                        confidence=1.0,
                        evidence=(
                            "subnet is associated "
                            "with route table"
                        ),
                        relationship_source=(
                            NetworkRelationshipSource.ROUTE
                        ),
                    )

    # ------------------------------------------------------------------
    # Routes
    # ------------------------------------------------------------------

    def _derive_route_relationships(
        self,
    ) -> None:
        """Derive known route next-hop relationships."""

        for table in (
            self._inventory.route_tables
        ):
            for route in (
                table.routes
            ):
                if not (
                    route.active
                    and route.next_hop_resource_id
                ):
                    continue

                target = self._resource(
                    route.next_hop_resource_id
                )

                if target is None:
                    self._missing_reference(
                        identifier=(
                            route.next_hop_resource_id
                        ),
                        kind="route-next-hop",
                        description=(
                            "route next-hop resource "
                            "outside network inventory"
                        ),
                    )

                    continue

                self._add_edge(
                    source=(
                        table.resource.ref
                    ),
                    target=target.ref,
                    relationship=(
                        RelationshipType.ROUTES_TO
                    ),
                    confidence=(
                        self._config.routing_confidence
                    ),
                    evidence=(
                        "active route references "
                        "next-hop resource"
                    ),
                    relationship_source=(
                        NetworkRelationshipSource.ROUTE
                    ),
                    attributes={
                        "network.route.destination": (
                            route.destination
                        ),
                        "network.route.origin": (
                            route.origin.value
                        ),
                    },
                )

    # ------------------------------------------------------------------
    # Routers
    # ------------------------------------------------------------------

    def _derive_router_relationships(
        self,
    ) -> None:
        """Derive router connectivity."""

        for router in (
            self._inventory.routers
        ):
            for network_id in (
                router.network_ids
            ):
                network = self._resource(
                    network_id
                )

                if network is not None:
                    self._add_edge(
                        source=(
                            router.resource.ref
                        ),
                        target=network.ref,
                        relationship=(
                            RelationshipType.CONNECTED_TO
                        ),
                        confidence=1.0,
                        evidence=(
                            "router references "
                            "virtual network"
                        ),
                        relationship_source=(
                            NetworkRelationshipSource.INVENTORY
                        ),
                    )

            for interface_id in (
                router.interface_ids
            ):
                interface = self._resource(
                    interface_id
                )

                if interface is not None:
                    self._add_edge(
                        source=(
                            router.resource.ref
                        ),
                        target=(
                            interface.ref
                        ),
                        relationship=(
                            RelationshipType.CONNECTED_TO
                        ),
                        confidence=1.0,
                        evidence=(
                            "router references "
                            "network interface"
                        ),
                        relationship_source=(
                            NetworkRelationshipSource.INTERFACE
                        ),
                    )

            if router.external_gateway_id:
                gateway = self._resource(
                    router.external_gateway_id
                )

                if gateway is not None:
                    self._add_edge(
                        source=(
                            router.resource.ref
                        ),
                        target=(
                            gateway.ref
                        ),
                        relationship=(
                            RelationshipType.ROUTES_TO
                        ),
                        confidence=1.0,
                        evidence=(
                            "router references "
                            "external gateway"
                        ),
                        relationship_source=(
                            NetworkRelationshipSource.ROUTE
                        ),
                    )

    # ------------------------------------------------------------------
    # Gateways
    # ------------------------------------------------------------------

    def _derive_gateway_relationships(
        self,
    ) -> None:
        """Derive gateway network/subnet attachment."""

        for gateway in (
            self._inventory.gateways
        ):
            if gateway.network_id:
                network = self._resource(
                    gateway.network_id
                )

                if network is not None:
                    self._add_edge(
                        source=(
                            gateway.resource.ref
                        ),
                        target=(
                            network.ref
                        ),
                        relationship=(
                            RelationshipType.ATTACHED_TO
                        ),
                        confidence=1.0,
                        evidence=(
                            "gateway references "
                            "virtual network"
                        ),
                        relationship_source=(
                            NetworkRelationshipSource.INVENTORY
                        ),
                    )

            if gateway.subnet_id:
                subnet = self._resource(
                    gateway.subnet_id
                )

                if subnet is not None:
                    self._add_edge(
                        source=(
                            gateway.resource.ref
                        ),
                        target=subnet.ref,
                        relationship=(
                            RelationshipType.ATTACHED_TO
                        ),
                        confidence=1.0,
                        evidence=(
                            "gateway references subnet"
                        ),
                        relationship_source=(
                            NetworkRelationshipSource.INVENTORY
                        ),
                    )

    # ------------------------------------------------------------------
    # Security
    # ------------------------------------------------------------------

    def _derive_security_relationships(
        self,
    ) -> None:
        """Derive interface-to-security-group relationships."""

        for interface in (
            self._inventory.interfaces
        ):
            for group_id in (
                interface.security_group_ids
            ):
                group = self._resource(
                    group_id
                )

                if group is None:
                    self._missing_reference(
                        identifier=group_id,
                        kind="security-group",
                        description=(
                            "interface references "
                            "security group outside "
                            "collected inventory"
                        ),
                    )

                    continue

                self._add_edge(
                    source=(
                        interface.resource.ref
                    ),
                    target=group.ref,
                    relationship=(
                        RelationshipType.SECURED_BY
                    ),
                    confidence=(
                        self._config.security_confidence
                    ),
                    evidence=(
                        "network interface references "
                        "security group"
                    ),
                    relationship_source=(
                        NetworkRelationshipSource.SECURITY
                    ),
                )

    # ------------------------------------------------------------------
    # Load balancers
    # ------------------------------------------------------------------

    def _derive_load_balancer_relationships(
        self,
    ) -> None:
        """Derive load-balancer network and backend relationships."""

        for balancer in (
            self._inventory.load_balancers
        ):
            for network_id in (
                balancer.network_ids
            ):
                network = self._resource(
                    network_id
                )

                if network is not None:
                    self._add_edge(
                        source=(
                            balancer.resource.ref
                        ),
                        target=network.ref,
                        relationship=(
                            RelationshipType.ATTACHED_TO
                        ),
                        confidence=(
                            self._config.load_balancer_confidence
                        ),
                        evidence=(
                            "load balancer references "
                            "virtual network"
                        ),
                        relationship_source=(
                            NetworkRelationshipSource.LOAD_BALANCER
                        ),
                    )

            for subnet_id in (
                balancer.subnet_ids
            ):
                subnet = self._resource(
                    subnet_id
                )

                if subnet is not None:
                    self._add_edge(
                        source=(
                            balancer.resource.ref
                        ),
                        target=subnet.ref,
                        relationship=(
                            RelationshipType.ATTACHED_TO
                        ),
                        confidence=(
                            self._config.load_balancer_confidence
                        ),
                        evidence=(
                            "load balancer references "
                            "subnet"
                        ),
                        relationship_source=(
                            NetworkRelationshipSource.LOAD_BALANCER
                        ),
                    )

            for target in (
                balancer.targets
            ):
                target_resource = (
                    self._resource(
                        target.target_id
                    )
                )

                if target_resource is None:
                    self._missing_reference(
                        identifier=(
                            target.target_id
                        ),
                        kind=(
                            "load-balancer-target"
                        ),
                        description=(
                            "load-balancer target "
                            "outside network inventory"
                        ),
                        address=(
                            target.address
                        ),
                    )

                    continue

                self._add_edge(
                    source=(
                        balancer.resource.ref
                    ),
                    target=(
                        target_resource.ref
                    ),
                    relationship=(
                        RelationshipType.LOAD_BALANCES
                    ),
                    confidence=(
                        self._config.load_balancer_confidence
                    ),
                    evidence=(
                        "load balancer backend "
                        "references target resource"
                    ),
                    relationship_source=(
                        NetworkRelationshipSource.LOAD_BALANCER
                    ),
                    attributes={
                        "network.backend.healthy": (
                            target.healthy
                        ),
                        "network.backend.port": (
                            target.port
                        ),
                    },
                )

    # ------------------------------------------------------------------
    # Peering
    # ------------------------------------------------------------------

    def _derive_peering_relationships(
        self,
    ) -> None:
        """Derive network-peering connectivity."""

        for peering in (
            self._inventory.peerings
        ):
            local = self._resource(
                peering.local_network_id
            )

            remote = self._resource(
                peering.remote_network_id
            )

            if (
                local is None
                or remote is None
            ):
                if local is None:
                    self._missing_reference(
                        identifier=(
                            peering.local_network_id
                        ),
                        kind="peering-network",
                        description=(
                            "local peering network "
                            "outside inventory"
                        ),
                    )

                if remote is None:
                    self._missing_reference(
                        identifier=(
                            peering.remote_network_id
                        ),
                        kind="peering-network",
                        description=(
                            "remote peering network "
                            "outside inventory"
                        ),
                    )

                continue

            self._add_edge(
                source=local.ref,
                target=remote.ref,
                relationship=(
                    RelationshipType.CONNECTED_TO
                ),
                confidence=(
                    self._config.peering_confidence
                ),
                evidence=(
                    "network peering connects "
                    "virtual networks"
                ),
                relationship_source=(
                    NetworkRelationshipSource.PEERING
                ),
                attributes={
                    "network.peering.id": (
                        peering.resource.resource_id
                    ),
                    "network.peering.cross_account": (
                        peering.cross_account
                    ),
                    "network.peering.cross_region": (
                        peering.cross_region
                    ),
                },
            )

            self._add_edge(
                source=remote.ref,
                target=local.ref,
                relationship=(
                    RelationshipType.CONNECTED_TO
                ),
                confidence=(
                    self._config.peering_confidence
                ),
                evidence=(
                    "network peering connects "
                    "virtual networks"
                ),
                relationship_source=(
                    NetworkRelationshipSource.PEERING
                ),
                attributes={
                    "network.peering.id": (
                        peering.resource.resource_id
                    ),
                },
            )

    # ------------------------------------------------------------------
    # VPN
    # ------------------------------------------------------------------

    def _derive_vpn_relationships(
        self,
    ) -> None:
        """Derive VPN attachment relationships."""

        for vpn in (
            self._inventory.vpns
        ):
            for network_id in (
                vpn.local_network_ids
            ):
                network = self._resource(
                    network_id
                )

                if network is None:
                    self._missing_reference(
                        identifier=network_id,
                        kind="vpn-network",
                        description=(
                            "VPN references network "
                            "outside inventory"
                        ),
                    )

                    continue

                self._add_edge(
                    source=(
                        vpn.resource.ref
                    ),
                    target=network.ref,
                    relationship=(
                        RelationshipType.CONNECTED_TO
                    ),
                    confidence=(
                        self._config.vpn_confidence
                    ),
                    evidence=(
                        "VPN references local "
                        "virtual network"
                    ),
                    relationship_source=(
                        NetworkRelationshipSource.VPN
                    ),
                )

    # ------------------------------------------------------------------
    # Missing references
    # ------------------------------------------------------------------

    def _missing_reference(
        self,
        *,
        identifier: str,
        kind: str,
        description: str,
        address: str | None = None,
    ) -> None:
        """Record optional external endpoint reference."""

        if (
            not self._config.include_external_targets
        ):
            return

        endpoint_id = (
            f"external://{kind}/{identifier}"
        )

        self._external.setdefault(
            endpoint_id,
            ExternalNetworkEndpoint(
                endpoint_id=endpoint_id,
                kind=kind,
                address=address,
                description=description,
                attributes={
                    "source_identifier": (
                        identifier
                    ),
                },
            ),
        )


# ---------------------------------------------------------------------------
# Validation
# ---------------------------------------------------------------------------

def validate_network_topology(
    topology: NetworkTopology,
) -> None:
    """
    Validate derived network topology.

    Internal endpoints must refer to resources available in the associated
    NetworkInventory.
    """

    known = {
        resource.resource_id
        for resource
        in topology.inventory.resources
    }

    for edge in topology.edges:
        relationship = (
            edge.relationship
        )

        if (
            relationship.source.resource_id
            not in known
        ):
            raise CloudNormalizationError(
                "network topology edge has "
                "unknown source resource",
                context=CloudErrorContext(
                    provider=(
                        relationship.source.provider
                    ),
                    resource_id=(
                        relationship.source.resource_id
                    ),
                    operation=(
                        "validate_network_topology"
                    ),
                ),
            )

        if (
            relationship.target.resource_id
            not in known
        ):
            raise CloudNormalizationError(
                "network topology edge has "
                "unknown target resource",
                context=CloudErrorContext(
                    provider=(
                        relationship.target.provider
                    ),
                    resource_id=(
                        relationship.target.resource_id
                    ),
                    operation=(
                        "validate_network_topology"
                    ),
                ),
            )


# ---------------------------------------------------------------------------
# Dashboard representation
# ---------------------------------------------------------------------------

def network_topology_graph_data(
    topology: NetworkTopology,
) -> dict[str, Any]:
    """Return network topology data suitable for the OSHA API/console."""

    nodes = [
        {
            "id": (
                resource.resource_id
            ),
            "native_id": (
                resource.native_id
            ),
            "name": (
                resource.name
                or resource.native_id
            ),
            "kind": (
                resource.kind.value
            ),
            "provider": (
                resource.provider.value
            ),
            "region": (
                resource.region
            ),
            "availability_zone": (
                resource.availability_zone
            ),
            "state": (
                resource.state.value
            ),
            "health": (
                resource.health.value
            ),
        }
        for resource
        in topology.inventory.resources
    ]

    edges = [
        {
            "id": (
                f"{edge.relationship.source.resource_id}"
                "::"
                f"{edge.relationship.relationship.value}"
                "::"
                f"{edge.relationship.target.resource_id}"
            ),
            "source": (
                edge.relationship.source.resource_id
            ),
            "target": (
                edge.relationship.target.resource_id
            ),
            "relationship": (
                edge.relationship.relationship.value
            ),
            "confidence": (
                edge.relationship.confidence
            ),
            "origin": (
                edge.source.value
            ),
            "reason": (
                edge.reason
            ),
            "evidence": list(
                edge.relationship.evidence
            ),
            "attributes": dict(
                edge.relationship.attributes
            ),
        }
        for edge
        in topology.edges
    ]

    return {
        "nodes": nodes,
        "edges": edges,
        "external_endpoints": [
            {
                "id": (
                    endpoint.endpoint_id
                ),
                "kind": (
                    endpoint.kind
                ),
                "address": (
                    endpoint.address
                ),
                "description": (
                    endpoint.description
                ),
                "attributes": dict(
                    endpoint.attributes
                ),
            }
            for endpoint
            in topology.external_endpoints
        ],
        "summary": (
            topology.summary()
        ),
    }


# ---------------------------------------------------------------------------
# Public API
# ---------------------------------------------------------------------------

__all__ = [
    "ExternalNetworkEndpoint",
    "NetworkRelationshipSource",
    "NetworkTopology",
    "NetworkTopologyBuilder",
    "NetworkTopologyConfig",
    "NetworkTopologyEdge",
    "NetworkTopologyIndex",
    "network_topology_graph_data",
    "validate_network_topology",
]
