"""
Network flow models and analysis for the OSHA cloud collector.

This module models observed network communication.

Network topology answers:

    What can connect to what?

Network flows answer:

    What actually communicated with what?

This module normalizes flow information such as:

- source IP
- destination IP
- source port
- destination port
- protocol
- traffic direction
- allow / deny / reject action
- bytes transferred
- packets transferred
- flow start and end times
- interface/resource identity
- network/subnet identity
- mapped OSHA source and destination resources
- provider flow identifiers

Potential sources include provider flow logs, firewall observations,
network telemetry, appliance telemetry, and other authorized network flow
sources.

Provider-specific formats must be normalized before entering this module.

This module must not collect or store packet payloads.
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

from ..core.models import (
    CloudRelationship,
    RelationshipType,
    ResourceRef,
)
from .inventory import (
    NetworkInventory,
    NetworkInventoryIndex,
)


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def utc_now() -> datetime:
    """Return current timezone-aware UTC time."""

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


def _validate_ip(
    name: str,
    value: str,
) -> str:
    """Validate and normalize an IP address."""

    try:
        return str(
            ipaddress.ip_address(
                value.strip()
            )
        )

    except ValueError as exc:
        raise ValueError(
            f"{name} is not a valid IP address"
        ) from exc


def _validate_port(
    name: str,
    value: int,
) -> int:
    """Validate TCP/UDP-style port."""

    if not (
        0
        <= value
        <= 65535
    ):
        raise ValueError(
            f"{name} must be between "
            "0 and 65535"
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


# ---------------------------------------------------------------------------
# Flow protocol
# ---------------------------------------------------------------------------

class FlowProtocol(StrEnum):
    """Normalized network flow protocol."""

    TCP = "tcp"

    UDP = "udp"

    ICMP = "icmp"

    ICMPV6 = "icmpv6"

    SCTP = "sctp"

    GRE = "gre"

    ESP = "esp"

    AH = "ah"

    OTHER = "other"

    UNKNOWN = "unknown"


# ---------------------------------------------------------------------------
# Flow direction
# ---------------------------------------------------------------------------

class FlowDirection(StrEnum):
    """Flow direction relative to the observed resource."""

    INGRESS = "ingress"

    EGRESS = "egress"

    INTERNAL = "internal"

    TRANSIT = "transit"

    UNKNOWN = "unknown"


# ---------------------------------------------------------------------------
# Flow action
# ---------------------------------------------------------------------------

class FlowAction(StrEnum):
    """Observed traffic decision."""

    ACCEPT = "accept"

    DENY = "deny"

    REJECT = "reject"

    DROP = "drop"

    UNKNOWN = "unknown"


# ---------------------------------------------------------------------------
# Flow state
# ---------------------------------------------------------------------------

class FlowState(StrEnum):
    """Observed connection/flow state."""

    STARTED = "started"

    ACTIVE = "active"

    COMPLETED = "completed"

    RESET = "reset"

    TIMEOUT = "timeout"

    FAILED = "failed"

    UNKNOWN = "unknown"


# ---------------------------------------------------------------------------
# Endpoint scope
# ---------------------------------------------------------------------------

class EndpointScope(StrEnum):
    """Approximate scope of a flow endpoint."""

    PRIVATE = "private"

    PUBLIC = "public"

    LOOPBACK = "loopback"

    LINK_LOCAL = "link_local"

    MULTICAST = "multicast"

    UNSPECIFIED = "unspecified"

    UNKNOWN = "unknown"


# ---------------------------------------------------------------------------
# Flow endpoint
# ---------------------------------------------------------------------------

@dataclass(
    frozen=True,
    slots=True,
    kw_only=True,
)
class FlowEndpoint:
    """
    One side of a network flow.

    resource may be populated when the endpoint has been mapped to an OSHA
    resource.
    """

    address: str

    port: int | None = None

    resource: ResourceRef | None = None

    interface_id: str | None = None

    network_id: str | None = None

    subnet_id: str | None = None

    hostname: str | None = None

    attributes: Mapping[str, Any] = field(
        default_factory=lambda: MappingProxyType({})
    )

    def __post_init__(self) -> None:
        object.__setattr__(
            self,
            "address",
            _validate_ip(
                "address",
                self.address,
            ),
        )

        if self.port is not None:
            _validate_port(
                "port",
                self.port,
            )

        object.__setattr__(
            self,
            "attributes",
            _freeze_mapping(
                self.attributes
            ),
        )

    @property
    def scope(
        self,
    ) -> EndpointScope:
        """Classify endpoint IP scope."""

        address = ipaddress.ip_address(
            self.address
        )

        if address.is_loopback:
            return EndpointScope.LOOPBACK

        if address.is_multicast:
            return EndpointScope.MULTICAST

        if address.is_link_local:
            return EndpointScope.LINK_LOCAL

        if address.is_unspecified:
            return EndpointScope.UNSPECIFIED

        if address.is_private:
            return EndpointScope.PRIVATE

        if address.is_global:
            return EndpointScope.PUBLIC

        return EndpointScope.UNKNOWN

    @property
    def canonical(
        self,
    ) -> str:
        """Return normalized endpoint string."""

        if self.port is None:
            return self.address

        if (
            ipaddress.ip_address(
                self.address
            ).version
            == 6
        ):
            return (
                f"[{self.address}]"
                f":{self.port}"
            )

        return (
            f"{self.address}"
            f":{self.port}"
        )


# ---------------------------------------------------------------------------
# Network flow
# ---------------------------------------------------------------------------

@dataclass(
    frozen=True,
    slots=True,
    kw_only=True,
)
class NetworkFlow:
    """
    One normalized network flow observation.

    This represents metadata about communication, not packet payloads.
    """

    flow_id: str

    source: FlowEndpoint

    destination: FlowEndpoint

    protocol: FlowProtocol

    started_at: datetime

    ended_at: datetime

    direction: FlowDirection = (
        FlowDirection.UNKNOWN
    )

    action: FlowAction = (
        FlowAction.UNKNOWN
    )

    state: FlowState = (
        FlowState.UNKNOWN
    )

    bytes: int = 0

    packets: int = 0

    tcp_flags: tuple[str, ...] = ()

    observer: ResourceRef | None = None

    provider_flow_id: str | None = None

    sampling_rate: float | None = None

    attributes: Mapping[str, Any] = field(
        default_factory=lambda: MappingProxyType({})
    )

    def __post_init__(self) -> None:
        object.__setattr__(
            self,
            "flow_id",
            _require_text(
                "flow_id",
                self.flow_id,
            ),
        )

        object.__setattr__(
            self,
            "started_at",
            _as_utc(
                "started_at",
                self.started_at,
            ),
        )

        object.__setattr__(
            self,
            "ended_at",
            _as_utc(
                "ended_at",
                self.ended_at,
            ),
        )

        if (
            self.ended_at
            < self.started_at
        ):
            raise ValueError(
                "ended_at must not be earlier "
                "than started_at"
            )

        if self.bytes < 0:
            raise ValueError(
                "bytes must not be negative"
            )

        if self.packets < 0:
            raise ValueError(
                "packets must not be negative"
            )

        if self.sampling_rate is not None:
            if (
                self.sampling_rate <= 0
            ):
                raise ValueError(
                    "sampling_rate must be "
                    "greater than zero"
                )

        object.__setattr__(
            self,
            "tcp_flags",
            tuple(
                str(flag).upper()
                for flag
                in self.tcp_flags
            ),
        )

        object.__setattr__(
            self,
            "attributes",
            _freeze_mapping(
                self.attributes
            ),
        )

    @property
    def duration_seconds(
        self,
    ) -> float:
        """Return observed flow duration."""

        return (
            self.ended_at
            - self.started_at
        ).total_seconds()

    @property
    def allowed(
        self,
    ) -> bool:
        """Return whether flow was explicitly accepted."""

        return (
            self.action
            == FlowAction.ACCEPT
        )

    @property
    def blocked(
        self,
    ) -> bool:
        """Return whether flow was denied, rejected, or dropped."""

        return self.action in {
            FlowAction.DENY,
            FlowAction.REJECT,
            FlowAction.DROP,
        }

    @property
    def internal(
        self,
    ) -> bool:
        """Return whether both endpoints use private addresses."""

        return (
            self.source.scope
            == EndpointScope.PRIVATE
            and self.destination.scope
            == EndpointScope.PRIVATE
        )

    @property
    def internet_bound(
        self,
    ) -> bool:
        """Return whether destination is a public IP."""

        return (
            self.destination.scope
            == EndpointScope.PUBLIC
        )


# ---------------------------------------------------------------------------
# Flow batch
# ---------------------------------------------------------------------------

@dataclass(
    frozen=True,
    slots=True,
    kw_only=True,
)
class NetworkFlowBatch:
    """Immutable network flow observation batch."""

    flows: tuple[
        NetworkFlow,
        ...
    ]

    collected_at: datetime = field(
        default_factory=utc_now
    )

    metadata: Mapping[str, Any] = field(
        default_factory=lambda: MappingProxyType({})
    )

    def __post_init__(self) -> None:
        object.__setattr__(
            self,
            "flows",
            tuple(
                self.flows
            ),
        )

        object.__setattr__(
            self,
            "collected_at",
            _as_utc(
                "collected_at",
                self.collected_at,
            ),
        )

        object.__setattr__(
            self,
            "metadata",
            _freeze_mapping(
                self.metadata
            ),
        )

        seen: set[str] = set()

        for flow in self.flows:
            if flow.flow_id in seen:
                raise ValueError(
                    "duplicate network flow ID: "
                    f"{flow.flow_id}"
                )

            seen.add(
                flow.flow_id
            )

    def __len__(
        self,
    ) -> int:
        return len(
            self.flows
        )

    def __bool__(
        self,
    ) -> bool:
        return bool(
            self.flows
        )

    # ------------------------------------------------------------------
    # Filters
    # ------------------------------------------------------------------

    def accepted(
        self,
    ) -> tuple[
        NetworkFlow,
        ...
    ]:
        """Return accepted flows."""

        return tuple(
            flow
            for flow
            in self.flows
            if flow.allowed
        )

    def blocked(
        self,
    ) -> tuple[
        NetworkFlow,
        ...
    ]:
        """Return denied/rejected/dropped flows."""

        return tuple(
            flow
            for flow
            in self.flows
            if flow.blocked
        )

    def internal(
        self,
    ) -> tuple[
        NetworkFlow,
        ...
    ]:
        """Return private-to-private flows."""

        return tuple(
            flow
            for flow
            in self.flows
            if flow.internal
        )

    def internet_bound(
        self,
    ) -> tuple[
        NetworkFlow,
        ...
    ]:
        """Return flows with public destinations."""

        return tuple(
            flow
            for flow
            in self.flows
            if flow.internet_bound
        )

    def for_resource(
        self,
        resource_id: str,
    ) -> tuple[
        NetworkFlow,
        ...
    ]:
        """Return flows involving a resource."""

        return tuple(
            flow
            for flow
            in self.flows
            if (
                (
                    flow.source.resource
                    is not None
                    and (
                        flow.source.resource.resource_id
                        == resource_id
                    )
                )
                or (
                    flow.destination.resource
                    is not None
                    and (
                        flow.destination.resource.resource_id
                        == resource_id
                    )
                )
                or (
                    flow.observer is not None
                    and (
                        flow.observer.resource_id
                        == resource_id
                    )
                )
            )
        )

    # ------------------------------------------------------------------
    # Summary
    # ------------------------------------------------------------------

    def summary(
        self,
    ) -> dict[str, Any]:
        """Return aggregate network-flow information."""

        protocols = Counter(
            flow.protocol.value
            for flow
            in self.flows
        )

        actions = Counter(
            flow.action.value
            for flow
            in self.flows
        )

        directions = Counter(
            flow.direction.value
            for flow
            in self.flows
        )

        source_resources = {
            flow.source.resource.resource_id
            for flow
            in self.flows
            if flow.source.resource
            is not None
        }

        destination_resources = {
            flow.destination.resource.resource_id
            for flow
            in self.flows
            if flow.destination.resource
            is not None
        }

        return {
            "flow_count": (
                len(
                    self.flows
                )
            ),
            "accepted_flows": (
                len(
                    self.accepted()
                )
            ),
            "blocked_flows": (
                len(
                    self.blocked()
                )
            ),
            "internal_flows": (
                len(
                    self.internal()
                )
            ),
            "internet_bound_flows": (
                len(
                    self.internet_bound()
                )
            ),
            "bytes": sum(
                flow.bytes
                for flow
                in self.flows
            ),
            "packets": sum(
                flow.packets
                for flow
                in self.flows
            ),
            "source_resource_count": (
                len(
                    source_resources
                )
            ),
            "destination_resource_count": (
                len(
                    destination_resources
                )
            ),
            "by_protocol": dict(
                sorted(
                    protocols.items()
                )
            ),
            "by_action": dict(
                sorted(
                    actions.items()
                )
            ),
            "by_direction": dict(
                sorted(
                    directions.items()
                )
            ),
            "collected_at": (
                self.collected_at.isoformat()
            ),
        }


# ---------------------------------------------------------------------------
# Flow builder
# ---------------------------------------------------------------------------

class NetworkFlowBuilder:
    """Incremental normalized flow builder."""

    __slots__ = (
        "_flows",
        "_metadata",
    )

    def __init__(
        self,
        *,
        metadata: Mapping[str, Any] | None = None,
    ) -> None:
        self._flows: dict[
            str,
            NetworkFlow,
        ] = {}

        self._metadata = dict(
            metadata
            or {}
        )

    def add(
        self,
        flow: NetworkFlow,
        *,
        replace: bool = False,
    ) -> NetworkFlowBuilder:
        """Add one flow."""

        if (
            flow.flow_id
            in self._flows
            and not replace
        ):
            raise ValueError(
                "network flow already "
                f"registered: {flow.flow_id}"
            )

        self._flows[
            flow.flow_id
        ] = flow

        return self

    def extend(
        self,
        flows: Iterable[
            NetworkFlow
        ],
        *,
        replace: bool = False,
    ) -> NetworkFlowBuilder:
        """Add multiple flows."""

        for flow in flows:
            self.add(
                flow,
                replace=replace,
            )

        return self

    def build(
        self,
    ) -> NetworkFlowBatch:
        """Build immutable flow batch."""

        return NetworkFlowBatch(
            flows=tuple(
                sorted(
                    self._flows.values(),
                    key=lambda flow: (
                        flow.started_at,
                        flow.source.address,
                        (
                            flow.source.port
                            or 0
                        ),
                        flow.destination.address,
                        (
                            flow.destination.port
                            or 0
                        ),
                        flow.flow_id,
                    ),
                )
            ),
            metadata=self._metadata,
        )


# ---------------------------------------------------------------------------
# Resource mapper
# ---------------------------------------------------------------------------

class NetworkFlowMapper:
    """
    Maps flow IP addresses to normalized network inventory resources.

    Mapping is intentionally conservative. It uses exact observed IP ownership
    from NetworkInventory.
    """

    __slots__ = (
        "_inventory",
        "_index",
    )

    def __init__(
        self,
        inventory: NetworkInventory,
    ) -> None:
        self._inventory = inventory

        self._index = (
            NetworkInventoryIndex(
                inventory
            )
        )

    def map_endpoint(
        self,
        endpoint: FlowEndpoint,
    ) -> FlowEndpoint:
        """Map endpoint IP to interface resource when possible."""

        if endpoint.resource is not None:
            return endpoint

        interface = (
            self._index.interface_for_ip(
                endpoint.address
            )
        )

        if interface is None:
            return endpoint

        return FlowEndpoint(
            address=(
                endpoint.address
            ),
            port=(
                endpoint.port
            ),
            resource=(
                interface.resource.ref
            ),
            interface_id=(
                interface.resource.resource_id
            ),
            network_id=(
                interface.network_id
                or endpoint.network_id
            ),
            subnet_id=(
                endpoint.subnet_id
                or (
                    interface.subnet_ids[0]
                    if (
                        len(
                            interface.subnet_ids
                        )
                        == 1
                    )
                    else None
                )
            ),
            hostname=(
                endpoint.hostname
            ),
            attributes=(
                endpoint.attributes
            ),
        )

    def map_flow(
        self,
        flow: NetworkFlow,
    ) -> NetworkFlow:
        """Map both endpoints of one flow."""

        source = self.map_endpoint(
            flow.source
        )

        destination = self.map_endpoint(
            flow.destination
        )

        return NetworkFlow(
            flow_id=(
                flow.flow_id
            ),
            source=source,
            destination=destination,
            protocol=(
                flow.protocol
            ),
            started_at=(
                flow.started_at
            ),
            ended_at=(
                flow.ended_at
            ),
            direction=(
                flow.direction
            ),
            action=(
                flow.action
            ),
            state=(
                flow.state
            ),
            bytes=flow.bytes,
            packets=(
                flow.packets
            ),
            tcp_flags=(
                flow.tcp_flags
            ),
            observer=(
                flow.observer
            ),
            provider_flow_id=(
                flow.provider_flow_id
            ),
            sampling_rate=(
                flow.sampling_rate
            ),
            attributes=(
                flow.attributes
            ),
        )

    def map_batch(
        self,
        batch: NetworkFlowBatch,
    ) -> NetworkFlowBatch:
        """Map all endpoints in a flow batch."""

        return NetworkFlowBatch(
            flows=tuple(
                self.map_flow(
                    flow
                )
                for flow
                in batch.flows
            ),
            collected_at=(
                batch.collected_at
            ),
            metadata=(
                batch.metadata
            ),
        )


# ---------------------------------------------------------------------------
# Flow aggregation key
# ---------------------------------------------------------------------------

@dataclass(
    frozen=True,
    slots=True,
)
class FlowAggregationKey:
    """Canonical grouping key for communication aggregation."""

    source_resource_id: str | None

    source_address: str

    destination_resource_id: str | None

    destination_address: str

    destination_port: int | None

    protocol: FlowProtocol

    action: FlowAction


# ---------------------------------------------------------------------------
# Aggregated communication
# ---------------------------------------------------------------------------

@dataclass(
    frozen=True,
    slots=True,
    kw_only=True,
)
class AggregatedFlow:
    """Aggregated communication statistics."""

    key: FlowAggregationKey

    first_seen_at: datetime

    last_seen_at: datetime

    flow_count: int

    bytes: int

    packets: int

    source: FlowEndpoint

    destination: FlowEndpoint

    def __post_init__(self) -> None:
        object.__setattr__(
            self,
            "first_seen_at",
            _as_utc(
                "first_seen_at",
                self.first_seen_at,
            ),
        )

        object.__setattr__(
            self,
            "last_seen_at",
            _as_utc(
                "last_seen_at",
                self.last_seen_at,
            ),
        )

        if (
            self.last_seen_at
            < self.first_seen_at
        ):
            raise ValueError(
                "last_seen_at must not be "
                "earlier than first_seen_at"
            )

        if self.flow_count <= 0:
            raise ValueError(
                "flow_count must be greater "
                "than zero"
            )

        if self.bytes < 0:
            raise ValueError(
                "bytes must not be negative"
            )

        if self.packets < 0:
            raise ValueError(
                "packets must not be negative"
            )


# ---------------------------------------------------------------------------
# Flow analyzer
# ---------------------------------------------------------------------------

class NetworkFlowAnalyzer:
    """
    Analyze normalized network flows.

    This class provides aggregated communication information without making
    security or incident claims by itself.
    """

    __slots__ = (
        "_batch",
    )

    def __init__(
        self,
        batch: NetworkFlowBatch,
    ) -> None:
        self._batch = batch

    @property
    def batch(
        self,
    ) -> NetworkFlowBatch:
        """Return source flow batch."""

        return self._batch

    # ------------------------------------------------------------------
    # Aggregation
    # ------------------------------------------------------------------

    def aggregate(
        self,
    ) -> tuple[
        AggregatedFlow,
        ...
    ]:
        """Aggregate flows by communication tuple."""

        groups: dict[
            FlowAggregationKey,
            list[
                NetworkFlow
            ],
        ] = defaultdict(
            list
        )

        for flow in (
            self._batch.flows
        ):
            source_resource_id = (
                flow.source.resource.resource_id
                if flow.source.resource
                is not None
                else None
            )

            destination_resource_id = (
                flow.destination.resource.resource_id
                if flow.destination.resource
                is not None
                else None
            )

            key = FlowAggregationKey(
                source_resource_id=(
                    source_resource_id
                ),
                source_address=(
                    flow.source.address
                ),
                destination_resource_id=(
                    destination_resource_id
                ),
                destination_address=(
                    flow.destination.address
                ),
                destination_port=(
                    flow.destination.port
                ),
                protocol=(
                    flow.protocol
                ),
                action=(
                    flow.action
                ),
            )

            groups[
                key
            ].append(
                flow
            )

        result: list[
            AggregatedFlow
        ] = []

        for key, flows in (
            groups.items()
        ):
            result.append(
                AggregatedFlow(
                    key=key,
                    first_seen_at=min(
                        flow.started_at
                        for flow
                        in flows
                    ),
                    last_seen_at=max(
                        flow.ended_at
                        for flow
                        in flows
                    ),
                    flow_count=(
                        len(
                            flows
                        )
                    ),
                    bytes=sum(
                        flow.bytes
                        for flow
                        in flows
                    ),
                    packets=sum(
                        flow.packets
                        for flow
                        in flows
                    ),
                    source=(
                        flows[0].source
                    ),
                    destination=(
                        flows[0].destination
                    ),
                )
            )

        return tuple(
            sorted(
                result,
                key=lambda item: (
                    -item.bytes,
                    -item.packets,
                    item.key.source_address,
                    item.key.destination_address,
                ),
            )
        )

    # ------------------------------------------------------------------
    # Resource communication
    # ------------------------------------------------------------------

    def communications(
        self,
    ) -> tuple[
        AggregatedFlow,
        ...
    ]:
        """
        Return aggregated flows where both endpoints map to OSHA resources.
        """

        return tuple(
            item
            for item
            in self.aggregate()
            if (
                item.source.resource
                is not None
                and item.destination.resource
                is not None
            )
        )

    # ------------------------------------------------------------------
    # Top communication pairs
    # ------------------------------------------------------------------

    def top_by_bytes(
        self,
        *,
        limit: int = 20,
    ) -> tuple[
        AggregatedFlow,
        ...
    ]:
        """Return highest-volume aggregated communications."""

        if limit <= 0:
            raise ValueError(
                "limit must be greater than zero"
            )

        return tuple(
            sorted(
                self.aggregate(),
                key=lambda item: (
                    -item.bytes,
                    -item.packets,
                ),
            )[:limit]
        )

    # ------------------------------------------------------------------
    # Relationships
    # ------------------------------------------------------------------

    def communication_relationships(
        self,
        *,
        minimum_flows: int = 1,
        minimum_bytes: int = 0,
        accepted_only: bool = True,
    ) -> tuple[
        CloudRelationship,
        ...
    ]:
        """
        Convert observed resource-to-resource communication into canonical
        topology relationships.

        A relationship is created only when both endpoints have an OSHA
        ResourceRef.
        """

        if minimum_flows <= 0:
            raise ValueError(
                "minimum_flows must be greater "
                "than zero"
            )

        if minimum_bytes < 0:
            raise ValueError(
                "minimum_bytes must not "
                "be negative"
            )

        relationships: list[
            CloudRelationship
        ] = []

        seen: set[
            tuple[
                str,
                str,
            ]
        ] = set()

        for item in (
            self.communications()
        ):
            if (
                accepted_only
                and item.key.action
                != FlowAction.ACCEPT
            ):
                continue

            if (
                item.flow_count
                < minimum_flows
            ):
                continue

            if (
                item.bytes
                < minimum_bytes
            ):
                continue

            source = (
                item.source.resource
            )

            destination = (
                item.destination.resource
            )

            if (
                source is None
                or destination is None
            ):
                continue

            if (
                source.resource_id
                == destination.resource_id
            ):
                continue

            key = (
                source.resource_id,
                destination.resource_id,
            )

            if key in seen:
                continue

            seen.add(
                key
            )

            relationships.append(
                CloudRelationship(
                    source=source,
                    target=destination,
                    relationship=(
                        RelationshipType.COMMUNICATES_WITH
                    ),
                    confidence=1.0,
                    evidence=(
                        "observed normalized "
                        "network flow metadata",
                    ),
                    attributes={
                        "network.flow.count": (
                            item.flow_count
                        ),
                        "network.flow.bytes": (
                            item.bytes
                        ),
                        "network.flow.packets": (
                            item.packets
                        ),
                        "network.transport": (
                            item.key.protocol.value
                        ),
                        "network.destination.port": (
                            item.key.destination_port
                        ),
                        "network.flow.action": (
                            item.key.action.value
                        ),
                    },
                )
            )

        return tuple(
            relationships
        )

    # ------------------------------------------------------------------
    # Dashboard data
    # ------------------------------------------------------------------

    def dashboard_data(
        self,
        *,
        top_limit: int = 20,
    ) -> dict[str, Any]:
        """Return flow information useful to OSHA's console."""

        top = self.top_by_bytes(
            limit=top_limit
        )

        return {
            "summary": (
                self._batch.summary()
            ),
            "top_communications": [
                {
                    "source": (
                        item.source.canonical
                    ),
                    "source_resource_id": (
                        item.source.resource.resource_id
                        if item.source.resource
                        else None
                    ),
                    "destination": (
                        item.destination.canonical
                    ),
                    "destination_resource_id": (
                        item.destination.resource.resource_id
                        if item.destination.resource
                        else None
                    ),
                    "protocol": (
                        item.key.protocol.value
                    ),
                    "action": (
                        item.key.action.value
                    ),
                    "flows": (
                        item.flow_count
                    ),
                    "bytes": (
                        item.bytes
                    ),
                    "packets": (
                        item.packets
                    ),
                    "first_seen_at": (
                        item.first_seen_at.isoformat()
                    ),
                    "last_seen_at": (
                        item.last_seen_at.isoformat()
                    ),
                }
                for item
                in top
            ],
        }


# ---------------------------------------------------------------------------
# Public API
# ---------------------------------------------------------------------------

__all__ = [
    "AggregatedFlow",
    "EndpointScope",
    "FlowAction",
    "FlowAggregationKey",
    "FlowDirection",
    "FlowEndpoint",
    "FlowProtocol",
    "FlowState",
    "NetworkFlow",
    "NetworkFlowAnalyzer",
    "NetworkFlowBatch",
    "NetworkFlowBuilder",
    "NetworkFlowMapper",
]
