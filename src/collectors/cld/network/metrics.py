"""
Network metrics for the OSHA cloud collector.

This module defines provider-neutral network telemetry.

It standardizes metrics for:

- network interfaces
- virtual networks
- subnets
- routers
- gateways
- NAT gateways
- load balancers
- VPNs
- network peerings
- firewalls

Metrics include:

- bytes
- throughput
- packets
- packet rate
- packet loss
- dropped packets
- interface errors
- latency
- jitter
- retransmissions
- connections
- connection failures
- connection resets
- bandwidth utilization
- load-balancer requests
- load-balancer backend health
- response codes
- VPN tunnel state
- availability

Provider-specific metric names must be normalized into the canonical names
defined here before entering OSHA's telemetry pipeline.

Provider SDK objects must not escape into this module.
"""

from __future__ import annotations

import math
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
    CloudMetric,
    MetricType,
    ResourceKind,
    ResourceRef,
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


def _validate_number(
    name: str,
    value: int | float,
) -> float:
    """Validate finite numeric metric value."""

    numeric = float(
        value
    )

    if not math.isfinite(
        numeric
    ):
        raise ValueError(
            f"{name} must be finite"
        )

    return numeric


def _validate_percentage(
    name: str,
    value: int | float,
) -> float:
    """Validate percentage value."""

    numeric = _validate_number(
        name,
        value,
    )

    if not (
        0.0
        <= numeric
        <= 100.0
    ):
        raise ValueError(
            f"{name} must be between "
            "0 and 100"
        )

    return numeric


# ---------------------------------------------------------------------------
# Metric categories
# ---------------------------------------------------------------------------

class NetworkMetricCategory(StrEnum):
    """High-level network metric category."""

    TRAFFIC = "traffic"

    THROUGHPUT = "throughput"

    PACKETS = "packets"

    ERRORS = "errors"

    DROPS = "drops"

    LATENCY = "latency"

    LOSS = "loss"

    CONNECTIONS = "connections"

    BANDWIDTH = "bandwidth"

    LOAD_BALANCER = "load_balancer"

    VPN = "vpn"

    FIREWALL = "firewall"

    AVAILABILITY = "availability"


# ---------------------------------------------------------------------------
# Metric names
# ---------------------------------------------------------------------------

class NetworkMetricName(StrEnum):
    """
    Canonical OSHA network metric names.

    Units are stored separately from metric names.
    """

    # Traffic counters
    RECEIVE_BYTES = (
        "network.receive.bytes"
    )

    TRANSMIT_BYTES = (
        "network.transmit.bytes"
    )

    # Throughput
    RECEIVE_THROUGHPUT = (
        "network.receive.throughput"
    )

    TRANSMIT_THROUGHPUT = (
        "network.transmit.throughput"
    )

    TOTAL_THROUGHPUT = (
        "network.throughput"
    )

    # Packets
    RECEIVE_PACKETS = (
        "network.receive.packets"
    )

    TRANSMIT_PACKETS = (
        "network.transmit.packets"
    )

    RECEIVE_PACKET_RATE = (
        "network.receive.packet_rate"
    )

    TRANSMIT_PACKET_RATE = (
        "network.transmit.packet_rate"
    )

    # Errors
    RECEIVE_ERRORS = (
        "network.receive.errors"
    )

    TRANSMIT_ERRORS = (
        "network.transmit.errors"
    )

    # Drops
    RECEIVE_DROPPED = (
        "network.receive.dropped"
    )

    TRANSMIT_DROPPED = (
        "network.transmit.dropped"
    )

    # Loss
    PACKET_LOSS = (
        "network.packet_loss"
    )

    # Latency
    LATENCY = (
        "network.latency"
    )

    RTT = (
        "network.rtt"
    )

    JITTER = (
        "network.jitter"
    )

    # TCP / connections
    RETRANSMISSIONS = (
        "network.retransmissions"
    )

    ACTIVE_CONNECTIONS = (
        "network.connections.active"
    )

    NEW_CONNECTIONS = (
        "network.connections.new"
    )

    FAILED_CONNECTIONS = (
        "network.connections.failed"
    )

    RESET_CONNECTIONS = (
        "network.connections.reset"
    )

    CONNECTION_RATE = (
        "network.connections.rate"
    )

    # Bandwidth
    BANDWIDTH_CAPACITY = (
        "network.bandwidth.capacity"
    )

    BANDWIDTH_UTILIZATION = (
        "network.bandwidth.utilization"
    )

    # Load balancer
    LB_REQUESTS = (
        "network.load_balancer.requests"
    )

    LB_REQUEST_RATE = (
        "network.load_balancer.request_rate"
    )

    LB_RESPONSE_TIME = (
        "network.load_balancer.response_time"
    )

    LB_ACTIVE_CONNECTIONS = (
        "network.load_balancer.connections.active"
    )

    LB_HEALTHY_TARGETS = (
        "network.load_balancer.targets.healthy"
    )

    LB_UNHEALTHY_TARGETS = (
        "network.load_balancer.targets.unhealthy"
    )

    LB_HTTP_2XX = (
        "network.load_balancer.http.2xx"
    )

    LB_HTTP_3XX = (
        "network.load_balancer.http.3xx"
    )

    LB_HTTP_4XX = (
        "network.load_balancer.http.4xx"
    )

    LB_HTTP_5XX = (
        "network.load_balancer.http.5xx"
    )

    LB_BACKEND_ERRORS = (
        "network.load_balancer.backend_errors"
    )

    # VPN
    VPN_TUNNELS_UP = (
        "network.vpn.tunnels.up"
    )

    VPN_TUNNELS_DOWN = (
        "network.vpn.tunnels.down"
    )

    VPN_RECEIVE_BYTES = (
        "network.vpn.receive.bytes"
    )

    VPN_TRANSMIT_BYTES = (
        "network.vpn.transmit.bytes"
    )

    # Firewall
    FIREWALL_ALLOWED_PACKETS = (
        "network.firewall.packets.allowed"
    )

    FIREWALL_DENIED_PACKETS = (
        "network.firewall.packets.denied"
    )

    FIREWALL_DROPPED_PACKETS = (
        "network.firewall.packets.dropped"
    )

    # Availability
    AVAILABILITY = (
        "network.availability"
    )


# ---------------------------------------------------------------------------
# Units
# ---------------------------------------------------------------------------

class NetworkMetricUnit(StrEnum):
    """Units for normalized network metrics."""

    BYTE = "By"

    BYTE_PER_SECOND = "By/s"

    BIT_PER_SECOND = "bit/s"

    PACKET = "{packet}"

    PACKET_PER_SECOND = (
        "{packet}/s"
    )

    CONNECTION = "{connection}"

    CONNECTION_PER_SECOND = (
        "{connection}/s"
    )

    REQUEST = "{request}"

    REQUEST_PER_SECOND = (
        "{request}/s"
    )

    SECOND = "s"

    MILLISECOND = "ms"

    MICROSECOND = "us"

    PERCENT = "%"

    COUNT = "{count}"

    RATIO = "1"


# ---------------------------------------------------------------------------
# Metric specification
# ---------------------------------------------------------------------------

@dataclass(
    frozen=True,
    slots=True,
    kw_only=True,
)
class NetworkMetricSpec:
    """Canonical definition of one network metric."""

    name: NetworkMetricName

    category: NetworkMetricCategory

    unit: NetworkMetricUnit

    metric_type: MetricType

    description: str

    monotonic: bool = False

    percentage: bool = False

    non_negative: bool = True

    attributes: Mapping[str, Any] = field(
        default_factory=lambda: MappingProxyType({})
    )

    def __post_init__(self) -> None:
        object.__setattr__(
            self,
            "description",
            _require_text(
                "description",
                self.description,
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
# Specification helper
# ---------------------------------------------------------------------------

def _spec(
    name: NetworkMetricName,
    category: NetworkMetricCategory,
    unit: NetworkMetricUnit,
    metric_type: MetricType,
    description: str,
    *,
    monotonic: bool = False,
    percentage: bool = False,
    non_negative: bool = True,
) -> NetworkMetricSpec:
    """Create a metric specification."""

    return NetworkMetricSpec(
        name=name,
        category=category,
        unit=unit,
        metric_type=metric_type,
        description=description,
        monotonic=monotonic,
        percentage=percentage,
        non_negative=non_negative,
    )


# ---------------------------------------------------------------------------
# Metric specifications
# ---------------------------------------------------------------------------

NETWORK_METRIC_SPECS: Mapping[
    NetworkMetricName,
    NetworkMetricSpec,
] = MappingProxyType(
    {
        # Traffic
        NetworkMetricName.RECEIVE_BYTES:
            _spec(
                NetworkMetricName.RECEIVE_BYTES,
                NetworkMetricCategory.TRAFFIC,
                NetworkMetricUnit.BYTE,
                MetricType.COUNTER,
                "Total received bytes.",
                monotonic=True,
            ),

        NetworkMetricName.TRANSMIT_BYTES:
            _spec(
                NetworkMetricName.TRANSMIT_BYTES,
                NetworkMetricCategory.TRAFFIC,
                NetworkMetricUnit.BYTE,
                MetricType.COUNTER,
                "Total transmitted bytes.",
                monotonic=True,
            ),

        NetworkMetricName.RECEIVE_THROUGHPUT:
            _spec(
                NetworkMetricName.RECEIVE_THROUGHPUT,
                NetworkMetricCategory.THROUGHPUT,
                NetworkMetricUnit.BYTE_PER_SECOND,
                MetricType.GAUGE,
                "Receive throughput.",
            ),

        NetworkMetricName.TRANSMIT_THROUGHPUT:
            _spec(
                NetworkMetricName.TRANSMIT_THROUGHPUT,
                NetworkMetricCategory.THROUGHPUT,
                NetworkMetricUnit.BYTE_PER_SECOND,
                MetricType.GAUGE,
                "Transmit throughput.",
            ),

        NetworkMetricName.TOTAL_THROUGHPUT:
            _spec(
                NetworkMetricName.TOTAL_THROUGHPUT,
                NetworkMetricCategory.THROUGHPUT,
                NetworkMetricUnit.BYTE_PER_SECOND,
                MetricType.GAUGE,
                "Combined network throughput.",
            ),

        # Packets
        NetworkMetricName.RECEIVE_PACKETS:
            _spec(
                NetworkMetricName.RECEIVE_PACKETS,
                NetworkMetricCategory.PACKETS,
                NetworkMetricUnit.PACKET,
                MetricType.COUNTER,
                "Total received packets.",
                monotonic=True,
            ),

        NetworkMetricName.TRANSMIT_PACKETS:
            _spec(
                NetworkMetricName.TRANSMIT_PACKETS,
                NetworkMetricCategory.PACKETS,
                NetworkMetricUnit.PACKET,
                MetricType.COUNTER,
                "Total transmitted packets.",
                monotonic=True,
            ),

        NetworkMetricName.RECEIVE_PACKET_RATE:
            _spec(
                NetworkMetricName.RECEIVE_PACKET_RATE,
                NetworkMetricCategory.PACKETS,
                NetworkMetricUnit.PACKET_PER_SECOND,
                MetricType.GAUGE,
                "Receive packet rate.",
            ),

        NetworkMetricName.TRANSMIT_PACKET_RATE:
            _spec(
                NetworkMetricName.TRANSMIT_PACKET_RATE,
                NetworkMetricCategory.PACKETS,
                NetworkMetricUnit.PACKET_PER_SECOND,
                MetricType.GAUGE,
                "Transmit packet rate.",
            ),

        # Errors
        NetworkMetricName.RECEIVE_ERRORS:
            _spec(
                NetworkMetricName.RECEIVE_ERRORS,
                NetworkMetricCategory.ERRORS,
                NetworkMetricUnit.COUNT,
                MetricType.COUNTER,
                "Network receive errors.",
                monotonic=True,
            ),

        NetworkMetricName.TRANSMIT_ERRORS:
            _spec(
                NetworkMetricName.TRANSMIT_ERRORS,
                NetworkMetricCategory.ERRORS,
                NetworkMetricUnit.COUNT,
                MetricType.COUNTER,
                "Network transmit errors.",
                monotonic=True,
            ),

        # Drops
        NetworkMetricName.RECEIVE_DROPPED:
            _spec(
                NetworkMetricName.RECEIVE_DROPPED,
                NetworkMetricCategory.DROPS,
                NetworkMetricUnit.PACKET,
                MetricType.COUNTER,
                "Dropped receive packets.",
                monotonic=True,
            ),

        NetworkMetricName.TRANSMIT_DROPPED:
            _spec(
                NetworkMetricName.TRANSMIT_DROPPED,
                NetworkMetricCategory.DROPS,
                NetworkMetricUnit.PACKET,
                MetricType.COUNTER,
                "Dropped transmit packets.",
                monotonic=True,
            ),

        NetworkMetricName.PACKET_LOSS:
            _spec(
                NetworkMetricName.PACKET_LOSS,
                NetworkMetricCategory.LOSS,
                NetworkMetricUnit.PERCENT,
                MetricType.GAUGE,
                "Observed packet loss.",
                percentage=True,
            ),

        # Latency
        NetworkMetricName.LATENCY:
            _spec(
                NetworkMetricName.LATENCY,
                NetworkMetricCategory.LATENCY,
                NetworkMetricUnit.MILLISECOND,
                MetricType.GAUGE,
                "Observed network latency.",
            ),

        NetworkMetricName.RTT:
            _spec(
                NetworkMetricName.RTT,
                NetworkMetricCategory.LATENCY,
                NetworkMetricUnit.MILLISECOND,
                MetricType.GAUGE,
                "Round-trip time.",
            ),

        NetworkMetricName.JITTER:
            _spec(
                NetworkMetricName.JITTER,
                NetworkMetricCategory.LATENCY,
                NetworkMetricUnit.MILLISECOND,
                MetricType.GAUGE,
                "Network jitter.",
            ),

        # Connections
        NetworkMetricName.RETRANSMISSIONS:
            _spec(
                NetworkMetricName.RETRANSMISSIONS,
                NetworkMetricCategory.CONNECTIONS,
                NetworkMetricUnit.COUNT,
                MetricType.COUNTER,
                "Transport retransmissions.",
                monotonic=True,
            ),

        NetworkMetricName.ACTIVE_CONNECTIONS:
            _spec(
                NetworkMetricName.ACTIVE_CONNECTIONS,
                NetworkMetricCategory.CONNECTIONS,
                NetworkMetricUnit.CONNECTION,
                MetricType.GAUGE,
                "Active connections.",
            ),

        NetworkMetricName.NEW_CONNECTIONS:
            _spec(
                NetworkMetricName.NEW_CONNECTIONS,
                NetworkMetricCategory.CONNECTIONS,
                NetworkMetricUnit.CONNECTION,
                MetricType.COUNTER,
                "New connections.",
                monotonic=True,
            ),

        NetworkMetricName.FAILED_CONNECTIONS:
            _spec(
                NetworkMetricName.FAILED_CONNECTIONS,
                NetworkMetricCategory.CONNECTIONS,
                NetworkMetricUnit.CONNECTION,
                MetricType.COUNTER,
                "Failed connections.",
                monotonic=True,
            ),

        NetworkMetricName.RESET_CONNECTIONS:
            _spec(
                NetworkMetricName.RESET_CONNECTIONS,
                NetworkMetricCategory.CONNECTIONS,
                NetworkMetricUnit.CONNECTION,
                MetricType.COUNTER,
                "Reset connections.",
                monotonic=True,
            ),

        NetworkMetricName.CONNECTION_RATE:
            _spec(
                NetworkMetricName.CONNECTION_RATE,
                NetworkMetricCategory.CONNECTIONS,
                NetworkMetricUnit.CONNECTION_PER_SECOND,
                MetricType.GAUGE,
                "Connection establishment rate.",
            ),

        # Bandwidth
        NetworkMetricName.BANDWIDTH_CAPACITY:
            _spec(
                NetworkMetricName.BANDWIDTH_CAPACITY,
                NetworkMetricCategory.BANDWIDTH,
                NetworkMetricUnit.BIT_PER_SECOND,
                MetricType.GAUGE,
                "Network bandwidth capacity.",
            ),

        NetworkMetricName.BANDWIDTH_UTILIZATION:
            _spec(
                NetworkMetricName.BANDWIDTH_UTILIZATION,
                NetworkMetricCategory.BANDWIDTH,
                NetworkMetricUnit.PERCENT,
                MetricType.GAUGE,
                "Network bandwidth utilization.",
                percentage=True,
            ),

        # Load balancer
        NetworkMetricName.LB_REQUESTS:
            _spec(
                NetworkMetricName.LB_REQUESTS,
                NetworkMetricCategory.LOAD_BALANCER,
                NetworkMetricUnit.REQUEST,
                MetricType.COUNTER,
                "Load-balancer requests.",
                monotonic=True,
            ),

        NetworkMetricName.LB_REQUEST_RATE:
            _spec(
                NetworkMetricName.LB_REQUEST_RATE,
                NetworkMetricCategory.LOAD_BALANCER,
                NetworkMetricUnit.REQUEST_PER_SECOND,
                MetricType.GAUGE,
                "Load-balancer request rate.",
            ),

        NetworkMetricName.LB_RESPONSE_TIME:
            _spec(
                NetworkMetricName.LB_RESPONSE_TIME,
                NetworkMetricCategory.LOAD_BALANCER,
                NetworkMetricUnit.MILLISECOND,
                MetricType.GAUGE,
                "Load-balancer response time.",
            ),

        NetworkMetricName.LB_ACTIVE_CONNECTIONS:
            _spec(
                NetworkMetricName.LB_ACTIVE_CONNECTIONS,
                NetworkMetricCategory.LOAD_BALANCER,
                NetworkMetricUnit.CONNECTION,
                MetricType.GAUGE,
                "Active load-balancer connections.",
            ),

        NetworkMetricName.LB_HEALTHY_TARGETS:
            _spec(
                NetworkMetricName.LB_HEALTHY_TARGETS,
                NetworkMetricCategory.LOAD_BALANCER,
                NetworkMetricUnit.COUNT,
                MetricType.GAUGE,
                "Healthy load-balancer targets.",
            ),

        NetworkMetricName.LB_UNHEALTHY_TARGETS:
            _spec(
                NetworkMetricName.LB_UNHEALTHY_TARGETS,
                NetworkMetricCategory.LOAD_BALANCER,
                NetworkMetricUnit.COUNT,
                MetricType.GAUGE,
                "Unhealthy load-balancer targets.",
            ),

        NetworkMetricName.LB_HTTP_2XX:
            _spec(
                NetworkMetricName.LB_HTTP_2XX,
                NetworkMetricCategory.LOAD_BALANCER,
                NetworkMetricUnit.REQUEST,
                MetricType.COUNTER,
                "Load-balancer HTTP 2xx responses.",
                monotonic=True,
            ),

        NetworkMetricName.LB_HTTP_3XX:
            _spec(
                NetworkMetricName.LB_HTTP_3XX,
                NetworkMetricCategory.LOAD_BALANCER,
                NetworkMetricUnit.REQUEST,
                MetricType.COUNTER,
                "Load-balancer HTTP 3xx responses.",
                monotonic=True,
            ),

        NetworkMetricName.LB_HTTP_4XX:
            _spec(
                NetworkMetricName.LB_HTTP_4XX,
                NetworkMetricCategory.LOAD_BALANCER,
                NetworkMetricUnit.REQUEST,
                MetricType.COUNTER,
                "Load-balancer HTTP 4xx responses.",
                monotonic=True,
            ),

        NetworkMetricName.LB_HTTP_5XX:
            _spec(
                NetworkMetricName.LB_HTTP_5XX,
                NetworkMetricCategory.LOAD_BALANCER,
                NetworkMetricUnit.REQUEST,
                MetricType.COUNTER,
                "Load-balancer HTTP 5xx responses.",
                monotonic=True,
            ),

        NetworkMetricName.LB_BACKEND_ERRORS:
            _spec(
                NetworkMetricName.LB_BACKEND_ERRORS,
                NetworkMetricCategory.LOAD_BALANCER,
                NetworkMetricUnit.COUNT,
                MetricType.COUNTER,
                "Load-balancer backend errors.",
                monotonic=True,
            ),

        # VPN
        NetworkMetricName.VPN_TUNNELS_UP:
            _spec(
                NetworkMetricName.VPN_TUNNELS_UP,
                NetworkMetricCategory.VPN,
                NetworkMetricUnit.COUNT,
                MetricType.GAUGE,
                "VPN tunnels currently up.",
            ),

        NetworkMetricName.VPN_TUNNELS_DOWN:
            _spec(
                NetworkMetricName.VPN_TUNNELS_DOWN,
                NetworkMetricCategory.VPN,
                NetworkMetricUnit.COUNT,
                MetricType.GAUGE,
                "VPN tunnels currently down.",
            ),

        NetworkMetricName.VPN_RECEIVE_BYTES:
            _spec(
                NetworkMetricName.VPN_RECEIVE_BYTES,
                NetworkMetricCategory.VPN,
                NetworkMetricUnit.BYTE,
                MetricType.COUNTER,
                "VPN received bytes.",
                monotonic=True,
            ),

        NetworkMetricName.VPN_TRANSMIT_BYTES:
            _spec(
                NetworkMetricName.VPN_TRANSMIT_BYTES,
                NetworkMetricCategory.VPN,
                NetworkMetricUnit.BYTE,
                MetricType.COUNTER,
                "VPN transmitted bytes.",
                monotonic=True,
            ),

        # Firewall
        NetworkMetricName.FIREWALL_ALLOWED_PACKETS:
            _spec(
                NetworkMetricName.FIREWALL_ALLOWED_PACKETS,
                NetworkMetricCategory.FIREWALL,
                NetworkMetricUnit.PACKET,
                MetricType.COUNTER,
                "Firewall allowed packets.",
                monotonic=True,
            ),

        NetworkMetricName.FIREWALL_DENIED_PACKETS:
            _spec(
                NetworkMetricName.FIREWALL_DENIED_PACKETS,
                NetworkMetricCategory.FIREWALL,
                NetworkMetricUnit.PACKET,
                MetricType.COUNTER,
                "Firewall denied packets.",
                monotonic=True,
            ),

        NetworkMetricName.FIREWALL_DROPPED_PACKETS:
            _spec(
                NetworkMetricName.FIREWALL_DROPPED_PACKETS,
                NetworkMetricCategory.FIREWALL,
                NetworkMetricUnit.PACKET,
                MetricType.COUNTER,
                "Firewall dropped packets.",
                monotonic=True,
            ),

        NetworkMetricName.AVAILABILITY:
            _spec(
                NetworkMetricName.AVAILABILITY,
                NetworkMetricCategory.AVAILABILITY,
                NetworkMetricUnit.PERCENT,
                MetricType.GAUGE,
                "Observed network resource availability.",
                percentage=True,
            ),
    }
)


# ---------------------------------------------------------------------------
# Supported network resource kinds
# ---------------------------------------------------------------------------

NETWORK_RESOURCE_KINDS: frozenset[
    ResourceKind
] = frozenset(
    {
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
        ResourceKind.VPN,
        ResourceKind.PEERING,
    }
)


# ---------------------------------------------------------------------------
# Metric point
# ---------------------------------------------------------------------------

@dataclass(
    frozen=True,
    slots=True,
    kw_only=True,
)
class NetworkMetricPoint:
    """One normalized network metric observation."""

    resource: ResourceRef

    name: NetworkMetricName

    value: int | float

    timestamp: datetime = field(
        default_factory=utc_now
    )

    start_time: datetime | None = None

    dimensions: Mapping[str, str] = field(
        default_factory=lambda: MappingProxyType({})
    )

    attributes: Mapping[str, Any] = field(
        default_factory=lambda: MappingProxyType({})
    )

    def __post_init__(self) -> None:
        if (
            self.resource.kind
            not in NETWORK_RESOURCE_KINDS
        ):
            raise ValueError(
                "network metric resource has "
                "unsupported resource kind: "
                f"{self.resource.kind.value}"
            )

        spec = NETWORK_METRIC_SPECS[
            self.name
        ]

        numeric = _validate_number(
            "value",
            self.value,
        )

        if spec.percentage:
            _validate_percentage(
                "value",
                numeric,
            )

        elif (
            spec.non_negative
            and numeric < 0
        ):
            raise ValueError(
                "network metric value must "
                "not be negative"
            )

        object.__setattr__(
            self,
            "timestamp",
            _as_utc(
                "timestamp",
                self.timestamp,
            ),
        )

        if self.start_time is not None:
            object.__setattr__(
                self,
                "start_time",
                _as_utc(
                    "start_time",
                    self.start_time,
                ),
            )

            if (
                self.start_time
                > self.timestamp
            ):
                raise ValueError(
                    "start_time must not be later "
                    "than timestamp"
                )

        object.__setattr__(
            self,
            "dimensions",
            MappingProxyType(
                {
                    _require_text(
                        "dimension name",
                        str(key),
                    ): str(value)
                    for key, value
                    in self.dimensions.items()
                }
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
    def spec(
        self,
    ) -> NetworkMetricSpec:
        """Return metric specification."""

        return NETWORK_METRIC_SPECS[
            self.name
        ]

    @property
    def category(
        self,
    ) -> NetworkMetricCategory:
        """Return metric category."""

        return self.spec.category

    @property
    def unit(
        self,
    ) -> NetworkMetricUnit:
        """Return metric unit."""

        return self.spec.unit

    def to_cloud_metric(
        self,
    ) -> CloudMetric:
        """Convert to the shared CloudMetric type."""

        merged = dict(
            self.attributes
        )

        merged.update(
            self.dimensions
        )

        return CloudMetric(
            resource=self.resource,
            name=self.name.value,
            value=self.value,
            unit=self.spec.unit.value,
            metric_type=(
                self.spec.metric_type
            ),
            timestamp=(
                self.timestamp
            ),
            start_time=(
                self.start_time
            ),
            monotonic=(
                self.spec.monotonic
            ),
            attributes=merged,
        )


# ---------------------------------------------------------------------------
# Metric batch
# ---------------------------------------------------------------------------

@dataclass(
    frozen=True,
    slots=True,
    kw_only=True,
)
class NetworkMetricBatch:
    """Immutable collection of network telemetry."""

    points: tuple[
        NetworkMetricPoint,
        ...
    ] = ()

    collected_at: datetime = field(
        default_factory=utc_now
    )

    metadata: Mapping[str, Any] = field(
        default_factory=lambda: MappingProxyType({})
    )

    def __post_init__(self) -> None:
        object.__setattr__(
            self,
            "points",
            tuple(
                self.points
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

    def __len__(
        self,
    ) -> int:
        return len(
            self.points
        )

    def __bool__(
        self,
    ) -> bool:
        return bool(
            self.points
        )

    def for_resource(
        self,
        resource_id: str,
    ) -> tuple[
        NetworkMetricPoint,
        ...
    ]:
        """Return metrics for one resource."""

        return tuple(
            point
            for point
            in self.points
            if (
                point.resource.resource_id
                == resource_id
            )
        )

    def by_name(
        self,
        name: NetworkMetricName,
    ) -> tuple[
        NetworkMetricPoint,
        ...
    ]:
        """Return points for one metric name."""

        return tuple(
            point
            for point
            in self.points
            if point.name == name
        )

    def by_category(
        self,
        category: NetworkMetricCategory,
    ) -> tuple[
        NetworkMetricPoint,
        ...
    ]:
        """Return metrics from one category."""

        return tuple(
            point
            for point
            in self.points
            if point.category
            == category
        )

    def as_cloud_metrics(
        self,
    ) -> tuple[
        CloudMetric,
        ...
    ]:
        """Convert batch to generic telemetry model."""

        return tuple(
            point.to_cloud_metric()
            for point
            in self.points
        )

    def summary(
        self,
    ) -> dict[str, Any]:
        """Return API/chart-friendly telemetry summary."""

        resources = {
            point.resource.resource_id
            for point
            in self.points
        }

        categories = Counter(
            point.category.value
            for point
            in self.points
        )

        metrics = Counter(
            point.name.value
            for point
            in self.points
        )

        return {
            "point_count": (
                len(
                    self.points
                )
            ),
            "resource_count": (
                len(resources)
            ),
            "by_category": dict(
                sorted(
                    categories.items()
                )
            ),
            "by_metric": dict(
                sorted(
                    metrics.items()
                )
            ),
            "collected_at": (
                self.collected_at.isoformat()
            ),
        }


# ---------------------------------------------------------------------------
# Builder
# ---------------------------------------------------------------------------

class NetworkMetricBuilder:
    """Incremental network metric builder."""

    __slots__ = (
        "_points",
        "_metadata",
    )

    def __init__(
        self,
        *,
        metadata: Mapping[str, Any] | None = None,
    ) -> None:
        self._points: list[
            NetworkMetricPoint
        ] = []

        self._metadata = dict(
            metadata
            or {}
        )

    def add(
        self,
        point: NetworkMetricPoint,
    ) -> NetworkMetricBuilder:
        """Add one metric point."""

        self._points.append(
            point
        )

        return self

    def metric(
        self,
        *,
        resource: ResourceRef,
        name: NetworkMetricName,
        value: int | float,
        timestamp: datetime | None = None,
        start_time: datetime | None = None,
        dimensions: Mapping[str, str] | None = None,
        attributes: Mapping[str, Any] | None = None,
    ) -> NetworkMetricBuilder:
        """Construct and add one metric."""

        return self.add(
            NetworkMetricPoint(
                resource=resource,
                name=name,
                value=value,
                timestamp=(
                    timestamp
                    or utc_now()
                ),
                start_time=start_time,
                dimensions=(
                    dimensions
                    or {}
                ),
                attributes=(
                    attributes
                    or {}
                ),
            )
        )

    def extend(
        self,
        points: Iterable[
            NetworkMetricPoint
        ],
    ) -> NetworkMetricBuilder:
        """Add multiple metric points."""

        self._points.extend(
            points
        )

        return self

    def build(
        self,
    ) -> NetworkMetricBatch:
        """Build immutable metric batch."""

        return NetworkMetricBatch(
            points=tuple(
                sorted(
                    self._points,
                    key=lambda point: (
                        point.timestamp,
                        point.resource.resource_id,
                        point.name.value,
                        tuple(
                            sorted(
                                point.dimensions.items()
                            )
                        ),
                    ),
                )
            ),
            metadata=self._metadata,
        )


# ---------------------------------------------------------------------------
# Metric index
# ---------------------------------------------------------------------------

class NetworkMetricIndex:
    """Fast lookup index for network telemetry."""

    __slots__ = (
        "_batch",
        "_by_resource",
        "_by_name",
        "_by_category",
    )

    def __init__(
        self,
        batch: NetworkMetricBatch,
    ) -> None:
        self._batch = batch

        self._by_resource: dict[
            str,
            list[NetworkMetricPoint],
        ] = defaultdict(
            list
        )

        self._by_name: dict[
            NetworkMetricName,
            list[NetworkMetricPoint],
        ] = defaultdict(
            list
        )

        self._by_category: dict[
            NetworkMetricCategory,
            list[NetworkMetricPoint],
        ] = defaultdict(
            list
        )

        for point in batch.points:
            self._by_resource[
                point.resource.resource_id
            ].append(
                point
            )

            self._by_name[
                point.name
            ].append(
                point
            )

            self._by_category[
                point.category
            ].append(
                point
            )

    @property
    def batch(
        self,
    ) -> NetworkMetricBatch:
        """Return indexed batch."""

        return self._batch

    def resource(
        self,
        resource_id: str,
    ) -> tuple[
        NetworkMetricPoint,
        ...
    ]:
        """Return metrics for one resource."""

        return tuple(
            self._by_resource.get(
                resource_id,
                (),
            )
        )

    def metric(
        self,
        name: NetworkMetricName,
    ) -> tuple[
        NetworkMetricPoint,
        ...
    ]:
        """Return all observations for one metric."""

        return tuple(
            self._by_name.get(
                name,
                (),
            )
        )

    def category(
        self,
        category: NetworkMetricCategory,
    ) -> tuple[
        NetworkMetricPoint,
        ...
    ]:
        """Return observations from one category."""

        return tuple(
            self._by_category.get(
                category,
                (),
            )
        )

    def latest(
        self,
        *,
        resource_id: str,
        name: NetworkMetricName,
    ) -> NetworkMetricPoint | None:
        """Return latest point for a resource/metric."""

        points = [
            point
            for point
            in self._by_resource.get(
                resource_id,
                (),
            )
            if point.name == name
        ]

        if not points:
            return None

        return max(
            points,
            key=lambda point: (
                point.timestamp
            ),
        )

    def latest_by_dimensions(
        self,
        *,
        resource_id: str,
        name: NetworkMetricName,
    ) -> tuple[
        NetworkMetricPoint,
        ...
    ]:
        """
        Return latest point for each dimension series.

        Example:

            same interface resource
            + different remote endpoint
            + different protocol
        """

        groups: dict[
            tuple[
                tuple[str, str],
                ...
            ],
            NetworkMetricPoint,
        ] = {}

        for point in self._by_resource.get(
            resource_id,
            (),
        ):
            if point.name != name:
                continue

            key = tuple(
                sorted(
                    point.dimensions.items()
                )
            )

            current = groups.get(
                key
            )

            if (
                current is None
                or point.timestamp
                > current.timestamp
            ):
                groups[
                    key
                ] = point

        return tuple(
            groups.values()
        )


# ---------------------------------------------------------------------------
# Derived metrics
# ---------------------------------------------------------------------------

def derive_throughput(
    *,
    previous_bytes: int | float,
    current_bytes: int | float,
    elapsed_seconds: float,
) -> float:
    """
    Derive bytes-per-second throughput from a monotonic byte counter.
    """

    previous = _validate_number(
        "previous_bytes",
        previous_bytes,
    )

    current = _validate_number(
        "current_bytes",
        current_bytes,
    )

    elapsed = _validate_number(
        "elapsed_seconds",
        elapsed_seconds,
    )

    if previous < 0 or current < 0:
        raise ValueError(
            "byte counters must not "
            "be negative"
        )

    if elapsed <= 0:
        raise ValueError(
            "elapsed_seconds must be "
            "greater than zero"
        )

    delta = (
        current - previous
    )

    if delta < 0:
        # Counter reset after interface/resource restart.
        delta = current

    return (
        delta
        / elapsed
    )


def derive_packet_rate(
    *,
    previous_packets: int | float,
    current_packets: int | float,
    elapsed_seconds: float,
) -> float:
    """Derive packets per second."""

    return derive_throughput(
        previous_bytes=(
            previous_packets
        ),
        current_bytes=(
            current_packets
        ),
        elapsed_seconds=(
            elapsed_seconds
        ),
    )


def derive_packet_loss(
    *,
    lost_packets: int | float,
    total_packets: int | float,
) -> float:
    """Derive packet-loss percentage."""

    lost = _validate_number(
        "lost_packets",
        lost_packets,
    )

    total = _validate_number(
        "total_packets",
        total_packets,
    )

    if lost < 0:
        raise ValueError(
            "lost_packets must not "
            "be negative"
        )

    if total < 0:
        raise ValueError(
            "total_packets must not "
            "be negative"
        )

    if total == 0:
        return 0.0

    if lost > total:
        raise ValueError(
            "lost_packets must not "
            "exceed total_packets"
        )

    return (
        lost
        / total
        * 100.0
    )


def derive_bandwidth_utilization(
    *,
    throughput_bits_per_second: int | float,
    capacity_bits_per_second: int | float,
) -> float:
    """Derive network bandwidth utilization percentage."""

    throughput = _validate_number(
        "throughput_bits_per_second",
        throughput_bits_per_second,
    )

    capacity = _validate_number(
        "capacity_bits_per_second",
        capacity_bits_per_second,
    )

    if throughput < 0:
        raise ValueError(
            "throughput must not "
            "be negative"
        )

    if capacity <= 0:
        raise ValueError(
            "capacity must be greater "
            "than zero"
        )

    value = (
        throughput
        / capacity
        * 100.0
    )

    # Utilization may transiently exceed configured capacity because of
    # measurement windows or provider reporting. Preserve that fact rather
    # than silently clamping it.
    return value


# ---------------------------------------------------------------------------
# Validation
# ---------------------------------------------------------------------------

def validate_network_metric(
    point: NetworkMetricPoint,
) -> None:
    """Perform normalized network metric validation."""

    context = CloudErrorContext(
        provider=(
            point.resource.provider
        ),
        account_id=(
            point.resource.account_id
        ),
        region=(
            point.resource.region
        ),
        resource_id=(
            point.resource.resource_id
        ),
        operation=(
            "validate_network_metric"
        ),
    )

    try:
        spec = (
            point.spec
        )

        numeric = _validate_number(
            "value",
            point.value,
        )

        if spec.percentage:
            _validate_percentage(
                "value",
                numeric,
            )

        elif (
            spec.non_negative
            and numeric < 0
        ):
            raise ValueError(
                "value must not be negative"
            )

    except ValueError as exc:
        raise CloudNormalizationError(
            "invalid network metric "
            f"{point.name.value}: {exc}",
            context=context,
            cause=exc,
        ) from exc


# ---------------------------------------------------------------------------
# Dashboard time-series helpers
# ---------------------------------------------------------------------------

def network_chart_series(
    batch: NetworkMetricBatch,
    *,
    resource_id: str,
    names: Iterable[
        NetworkMetricName
    ],
) -> dict[
    str,
    list[
        dict[str, Any]
    ],
]:
    """
    Convert selected network metrics into simple timestamp/value series.

    This preserves the normalized telemetry without imposing a frontend chart
    library or visualization framework.
    """

    requested = set(
        names
    )

    result: dict[
        str,
        list[
            dict[str, Any]
        ],
    ] = defaultdict(
        list
    )

    for point in batch.points:
        if (
            point.resource.resource_id
            != resource_id
            or point.name
            not in requested
        ):
            continue

        result[
            point.name.value
        ].append(
            {
                "timestamp": (
                    point.timestamp.isoformat()
                ),
                "value": (
                    point.value
                ),
                "unit": (
                    point.unit.value
                ),
                "dimensions": dict(
                    point.dimensions
                ),
            }
        )

    for series in result.values():
        series.sort(
            key=lambda entry: (
                entry["timestamp"]
            )
        )

    return dict(
        result
    )


# ---------------------------------------------------------------------------
# Public API
# ---------------------------------------------------------------------------

__all__ = [
    "NETWORK_METRIC_SPECS",
    "NETWORK_RESOURCE_KINDS",
    "NetworkMetricBatch",
    "NetworkMetricBuilder",
    "NetworkMetricCategory",
    "NetworkMetricIndex",
    "NetworkMetricName",
    "NetworkMetricPoint",
    "NetworkMetricSpec",
    "NetworkMetricUnit",
    "derive_bandwidth_utilization",
    "derive_packet_loss",
    "derive_packet_rate",
    "derive_throughput",
    "network_chart_series",
    "validate_network_metric",
]
