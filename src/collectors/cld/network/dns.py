"""
DNS inventory, telemetry, and relationship models for the OSHA cloud collector.

This module provides provider-neutral DNS representations for cloud
environments.

It covers:

- DNS zones
- public and private zones
- DNS records
- A / AAAA records
- CNAME records
- MX records
- TXT records
- NS records
- PTR records
- SRV records
- CAA records
- aliases
- DNS target/resource mapping
- DNS query metrics
- query latency
- DNS response codes
- successful and failed queries
- DNS topology relationships

Provider-specific DNS systems such as AWS Route 53, Azure DNS,
Google Cloud DNS, IBM Cloud DNS Services, and OpenStack Designate should
normalize their provider-native records into these models.

The module deliberately stores DNS metadata rather than DNS packet payloads.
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
    Attributes,
    CloudMetric,
    CloudProvider,
    CloudRelationship,
    CloudResource,
    HealthStatus,
    MetricType,
    OperationalState,
    RelationshipType,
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


def _normalize_dns_name(
    value: str,
) -> str:
    """
    Normalize a DNS name.

    Root is represented as ".".
    Other names are normalized to lower-case without a trailing dot.
    """

    value = _require_text(
        "DNS name",
        value,
    )

    if value == ".":
        return value

    return value.rstrip(
        "."
    ).lower()


# ---------------------------------------------------------------------------
# DNS zone visibility
# ---------------------------------------------------------------------------

class DNSZoneVisibility(StrEnum):
    """DNS zone visibility."""

    PUBLIC = "public"

    PRIVATE = "private"

    SPLIT_HORIZON = "split_horizon"

    UNKNOWN = "unknown"


# ---------------------------------------------------------------------------
# DNS record type
# ---------------------------------------------------------------------------

class DNSRecordType(StrEnum):
    """Common DNS resource record types."""

    A = "A"

    AAAA = "AAAA"

    CNAME = "CNAME"

    ALIAS = "ALIAS"

    MX = "MX"

    TXT = "TXT"

    NS = "NS"

    SOA = "SOA"

    PTR = "PTR"

    SRV = "SRV"

    CAA = "CAA"

    NAPTR = "NAPTR"

    SVCB = "SVCB"

    HTTPS = "HTTPS"

    OTHER = "OTHER"


# ---------------------------------------------------------------------------
# DNS routing policy
# ---------------------------------------------------------------------------

class DNSRoutingPolicy(StrEnum):
    """Traffic/routing policy used by a record."""

    SIMPLE = "simple"

    WEIGHTED = "weighted"

    LATENCY = "latency"

    FAILOVER = "failover"

    GEOLOCATION = "geolocation"

    GEOPROXIMITY = "geoproximity"

    MULTIVALUE = "multivalue"

    PROVIDER = "provider_specific"

    UNKNOWN = "unknown"


# ---------------------------------------------------------------------------
# DNS health state
# ---------------------------------------------------------------------------

class DNSRecordHealth(StrEnum):
    """Health state associated with a DNS record."""

    HEALTHY = "healthy"

    UNHEALTHY = "unhealthy"

    UNKNOWN = "unknown"


# ---------------------------------------------------------------------------
# DNS response code
# ---------------------------------------------------------------------------

class DNSResponseCode(StrEnum):
    """Common DNS response codes."""

    NOERROR = "NOERROR"

    FORMERR = "FORMERR"

    SERVFAIL = "SERVFAIL"

    NXDOMAIN = "NXDOMAIN"

    NOTIMP = "NOTIMP"

    REFUSED = "REFUSED"

    OTHER = "OTHER"

    UNKNOWN = "UNKNOWN"


# ---------------------------------------------------------------------------
# DNS zone
# ---------------------------------------------------------------------------

@dataclass(
    frozen=True,
    slots=True,
    kw_only=True,
)
class DNSZone:
    """Normalized DNS zone."""

    resource: CloudResource

    name: str

    visibility: DNSZoneVisibility = (
        DNSZoneVisibility.UNKNOWN
    )

    authoritative: bool | None = None

    name_servers: tuple[str, ...] = ()

    associated_network_ids: tuple[
        str,
        ...
    ] = ()

    record_count: int | None = None

    dnssec_enabled: bool | None = None

    description: str | None = None

    metadata: Mapping[str, Any] = field(
        default_factory=lambda: MappingProxyType({})
    )

    def __post_init__(self) -> None:
        if (
            self.resource.kind
            != ResourceKind.DNS_ZONE
        ):
            raise ValueError(
                "DNSZone requires "
                "network.dns_zone resource"
            )

        object.__setattr__(
            self,
            "name",
            _normalize_dns_name(
                self.name
            ),
        )

        object.__setattr__(
            self,
            "name_servers",
            tuple(
                _normalize_dns_name(
                    server
                )
                for server
                in self.name_servers
            ),
        )

        object.__setattr__(
            self,
            "associated_network_ids",
            tuple(
                self.associated_network_ids
            ),
        )

        if (
            self.record_count is not None
            and self.record_count < 0
        ):
            raise ValueError(
                "record_count must not "
                "be negative"
            )

        object.__setattr__(
            self,
            "metadata",
            _freeze_mapping(
                self.metadata
            ),
        )


# ---------------------------------------------------------------------------
# DNS target
# ---------------------------------------------------------------------------

@dataclass(
    frozen=True,
    slots=True,
    kw_only=True,
)
class DNSTarget:
    """
    Target represented by a DNS record.

    resource may be populated after mapping the record target to a canonical
    OSHA cloud resource.
    """

    value: str

    resource: ResourceRef | None = None

    port: int | None = None

    priority: int | None = None

    weight: int | None = None

    attributes: Mapping[str, Any] = field(
        default_factory=lambda: MappingProxyType({})
    )

    def __post_init__(self) -> None:
        object.__setattr__(
            self,
            "value",
            _require_text(
                "value",
                self.value,
            ),
        )

        if self.port is not None:
            if not (
                0
                <= self.port
                <= 65535
            ):
                raise ValueError(
                    "port must be between "
                    "0 and 65535"
                )

        if (
            self.priority is not None
            and self.priority < 0
        ):
            raise ValueError(
                "priority must not be negative"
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

    @property
    def ip_address(
        self,
    ) -> str | None:
        """Return normalized IP address when target is an IP."""

        try:
            return str(
                ipaddress.ip_address(
                    self.value
                )
            )

        except ValueError:
            return None

    @property
    def dns_name(
        self,
    ) -> str | None:
        """Return normalized hostname for non-IP DNS targets."""

        if self.ip_address is not None:
            return None

        if " " in self.value:
            return None

        return _normalize_dns_name(
            self.value
        )


# ---------------------------------------------------------------------------
# DNS record
# ---------------------------------------------------------------------------

@dataclass(
    frozen=True,
    slots=True,
    kw_only=True,
)
class DNSRecord:
    """Normalized DNS record."""

    resource: CloudResource

    zone_id: str

    name: str

    record_type: DNSRecordType

    targets: tuple[
        DNSTarget,
        ...
    ]

    ttl_seconds: int | None = None

    routing_policy: DNSRoutingPolicy = (
        DNSRoutingPolicy.SIMPLE
    )

    health: DNSRecordHealth = (
        DNSRecordHealth.UNKNOWN
    )

    evaluate_target_health: bool = False

    set_identifier: str | None = None

    metadata: Mapping[str, Any] = field(
        default_factory=lambda: MappingProxyType({})
    )

    def __post_init__(self) -> None:
        if (
            self.resource.kind
            != ResourceKind.DNS_RECORD
        ):
            raise ValueError(
                "DNSRecord requires "
                "network.dns_record resource"
            )

        object.__setattr__(
            self,
            "zone_id",
            _require_text(
                "zone_id",
                self.zone_id,
            ),
        )

        object.__setattr__(
            self,
            "name",
            _normalize_dns_name(
                self.name
            ),
        )

        object.__setattr__(
            self,
            "targets",
            tuple(
                self.targets
            ),
        )

        if not self.targets:
            raise ValueError(
                "DNS record must contain "
                "at least one target"
            )

        if (
            self.ttl_seconds is not None
            and self.ttl_seconds < 0
        ):
            raise ValueError(
                "ttl_seconds must not "
                "be negative"
            )

        self._validate_targets()

        object.__setattr__(
            self,
            "metadata",
            _freeze_mapping(
                self.metadata
            ),
        )

    def _validate_targets(
        self,
    ) -> None:
        """Validate type-specific target formats."""

        if (
            self.record_type
            == DNSRecordType.A
        ):
            for target in self.targets:
                address = (
                    target.ip_address
                )

                if address is None:
                    raise ValueError(
                        "A record target must "
                        "be an IPv4 address"
                    )

                if (
                    ipaddress.ip_address(
                        address
                    ).version
                    != 4
                ):
                    raise ValueError(
                        "A record target must "
                        "use IPv4"
                    )

        if (
            self.record_type
            == DNSRecordType.AAAA
        ):
            for target in self.targets:
                address = (
                    target.ip_address
                )

                if address is None:
                    raise ValueError(
                        "AAAA record target must "
                        "be an IPv6 address"
                    )

                if (
                    ipaddress.ip_address(
                        address
                    ).version
                    != 6
                ):
                    raise ValueError(
                        "AAAA record target must "
                        "use IPv6"
                    )

        if self.record_type in {
            DNSRecordType.CNAME,
            DNSRecordType.NS,
            DNSRecordType.PTR,
        }:
            for target in self.targets:
                if (
                    target.dns_name
                    is None
                ):
                    raise ValueError(
                        f"{self.record_type.value} "
                        "record requires DNS-name "
                        "targets"
                    )


# ---------------------------------------------------------------------------
# DNS inventory
# ---------------------------------------------------------------------------

@dataclass(
    frozen=True,
    slots=True,
    kw_only=True,
)
class DNSInventory:
    """Immutable DNS inventory."""

    zones: tuple[
        DNSZone,
        ...
    ] = ()

    records: tuple[
        DNSRecord,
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
            "zones",
            tuple(
                self.zones
            ),
        )

        object.__setattr__(
            self,
            "records",
            tuple(
                self.records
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

        self._validate_uniqueness()

    def _validate_uniqueness(
        self,
    ) -> None:
        """Validate unique resource identities."""

        seen: set[str] = set()

        for resource in (
            *(
                zone.resource
                for zone
                in self.zones
            ),
            *(
                record.resource
                for record
                in self.records
            ),
        ):
            if (
                resource.resource_id
                in seen
            ):
                raise ValueError(
                    "duplicate DNS resource ID: "
                    f"{resource.resource_id}"
                )

            seen.add(
                resource.resource_id
            )

    def records_for_zone(
        self,
        zone_id: str,
    ) -> tuple[
        DNSRecord,
        ...
    ]:
        """Return records belonging to a zone."""

        return tuple(
            record
            for record
            in self.records
            if record.zone_id
            == zone_id
        )

    def lookup(
        self,
        name: str,
        *,
        record_type: DNSRecordType | None = None,
    ) -> tuple[
        DNSRecord,
        ...
    ]:
        """Find normalized DNS records by name."""

        normalized = (
            _normalize_dns_name(
                name
            )
        )

        return tuple(
            record
            for record
            in self.records
            if (
                record.name
                == normalized
                and (
                    record_type is None
                    or record.record_type
                    == record_type
                )
            )
        )

    def summary(
        self,
    ) -> dict[str, Any]:
        """Return DNS inventory summary."""

        types = Counter(
            record.record_type.value
            for record
            in self.records
        )

        visibility = Counter(
            zone.visibility.value
            for zone
            in self.zones
        )

        mapped_targets = sum(
            1
            for record
            in self.records
            for target
            in record.targets
            if target.resource
            is not None
        )

        return {
            "zone_count": (
                len(
                    self.zones
                )
            ),
            "record_count": (
                len(
                    self.records
                )
            ),
            "mapped_target_count": (
                mapped_targets
            ),
            "by_record_type": dict(
                sorted(
                    types.items()
                )
            ),
            "by_visibility": dict(
                sorted(
                    visibility.items()
                )
            ),
            "collected_at": (
                self.collected_at.isoformat()
            ),
        }


# ---------------------------------------------------------------------------
# DNS inventory index
# ---------------------------------------------------------------------------

class DNSInventoryIndex:
    """Fast DNS inventory lookup."""

    __slots__ = (
        "_inventory",
        "_zones",
        "_records_by_name",
        "_records_by_zone",
    )

    def __init__(
        self,
        inventory: DNSInventory,
    ) -> None:
        self._inventory = (
            inventory
        )

        self._zones = {
            zone.resource.resource_id: zone
            for zone
            in inventory.zones
        }

        self._records_by_name: dict[
            str,
            list[DNSRecord],
        ] = defaultdict(
            list
        )

        self._records_by_zone: dict[
            str,
            list[DNSRecord],
        ] = defaultdict(
            list
        )

        for record in (
            inventory.records
        ):
            self._records_by_name[
                record.name
            ].append(
                record
            )

            self._records_by_zone[
                record.zone_id
            ].append(
                record
            )

    @property
    def inventory(
        self,
    ) -> DNSInventory:
        return self._inventory

    def zone(
        self,
        resource_id: str,
    ) -> DNSZone | None:
        """Lookup DNS zone."""

        return self._zones.get(
            resource_id
        )

    def records(
        self,
        name: str,
    ) -> tuple[
        DNSRecord,
        ...
    ]:
        """Lookup records by normalized DNS name."""

        return tuple(
            self._records_by_name.get(
                _normalize_dns_name(
                    name
                ),
                (),
            )
        )

    def zone_records(
        self,
        zone_id: str,
    ) -> tuple[
        DNSRecord,
        ...
    ]:
        """Return records belonging to a zone."""

        return tuple(
            self._records_by_zone.get(
                zone_id,
                (),
            )
        )


# ---------------------------------------------------------------------------
# DNS metrics
# ---------------------------------------------------------------------------

class DNSMetricName(StrEnum):
    """Canonical DNS telemetry metrics."""

    QUERIES = (
        "network.dns.queries"
    )

    QUERY_RATE = (
        "network.dns.query_rate"
    )

    RESPONSE_LATENCY = (
        "network.dns.response_latency"
    )

    RESPONSES = (
        "network.dns.responses"
    )

    ERRORS = (
        "network.dns.errors"
    )

    NXDOMAIN = (
        "network.dns.nxdomain"
    )

    SERVFAIL = (
        "network.dns.servfail"
    )

    REFUSED = (
        "network.dns.refused"
    )

    CACHE_HITS = (
        "network.dns.cache_hits"
    )

    CACHE_MISSES = (
        "network.dns.cache_misses"
    )

    AVAILABILITY = (
        "network.dns.availability"
    )


@dataclass(
    frozen=True,
    slots=True,
    kw_only=True,
)
class DNSMetricPoint:
    """Normalized DNS telemetry observation."""

    resource: ResourceRef

    name: DNSMetricName

    value: int | float

    timestamp: datetime = field(
        default_factory=utc_now
    )

    response_code: DNSResponseCode | None = None

    dimensions: Mapping[str, str] = field(
        default_factory=lambda: MappingProxyType({})
    )

    attributes: Mapping[str, Any] = field(
        default_factory=lambda: MappingProxyType({})
    )

    def __post_init__(self) -> None:
        if self.resource.kind not in {
            ResourceKind.DNS_ZONE,
            ResourceKind.DNS_RECORD,
        }:
            raise ValueError(
                "DNS metric resource must be "
                "DNS zone or DNS record"
            )

        numeric = float(
            self.value
        )

        if numeric < 0:
            raise ValueError(
                "DNS metric value must not "
                "be negative"
            )

        if (
            self.name
            == DNSMetricName.AVAILABILITY
            and not (
                0.0
                <= numeric
                <= 100.0
            )
        ):
            raise ValueError(
                "DNS availability must be "
                "between 0 and 100"
            )

        object.__setattr__(
            self,
            "timestamp",
            _as_utc(
                "timestamp",
                self.timestamp,
            ),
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

    def to_cloud_metric(
        self,
    ) -> CloudMetric:
        """Convert to common CloudMetric."""

        specifications: dict[
            DNSMetricName,
            tuple[
                str,
                MetricType,
                bool,
            ],
        ] = {
            DNSMetricName.QUERIES: (
                "{query}",
                MetricType.COUNTER,
                True,
            ),
            DNSMetricName.QUERY_RATE: (
                "{query}/s",
                MetricType.GAUGE,
                False,
            ),
            DNSMetricName.RESPONSE_LATENCY: (
                "ms",
                MetricType.GAUGE,
                False,
            ),
            DNSMetricName.RESPONSES: (
                "{response}",
                MetricType.COUNTER,
                True,
            ),
            DNSMetricName.ERRORS: (
                "{error}",
                MetricType.COUNTER,
                True,
            ),
            DNSMetricName.NXDOMAIN: (
                "{response}",
                MetricType.COUNTER,
                True,
            ),
            DNSMetricName.SERVFAIL: (
                "{response}",
                MetricType.COUNTER,
                True,
            ),
            DNSMetricName.REFUSED: (
                "{response}",
                MetricType.COUNTER,
                True,
            ),
            DNSMetricName.CACHE_HITS: (
                "{query}",
                MetricType.COUNTER,
                True,
            ),
            DNSMetricName.CACHE_MISSES: (
                "{query}",
                MetricType.COUNTER,
                True,
            ),
            DNSMetricName.AVAILABILITY: (
                "%",
                MetricType.GAUGE,
                False,
            ),
        }

        (
            unit,
            metric_type,
            monotonic,
        ) = specifications[
            self.name
        ]

        attributes = {
            **dict(
                self.attributes
            ),
            **dict(
                self.dimensions
            ),
        }

        if self.response_code is not None:
            attributes[
                "dns.response.code"
            ] = (
                self.response_code.value
            )

        return CloudMetric(
            resource=self.resource,
            name=self.name.value,
            value=self.value,
            unit=unit,
            metric_type=metric_type,
            timestamp=(
                self.timestamp
            ),
            monotonic=monotonic,
            attributes=attributes,
        )


# ---------------------------------------------------------------------------
# Resource mapping
# ---------------------------------------------------------------------------

class DNSResourceMapper:
    """
    Map DNS targets to known cloud/network resources.

    Mapping uses observed IP ownership first.
    """

    __slots__ = (
        "_network_index",
    )

    def __init__(
        self,
        network_inventory: NetworkInventory,
    ) -> None:
        self._network_index = (
            NetworkInventoryIndex(
                network_inventory
            )
        )

    def map_target(
        self,
        target: DNSTarget,
    ) -> DNSTarget:
        """Map DNS target to a network resource where possible."""

        if target.resource is not None:
            return target

        address = (
            target.ip_address
        )

        if address is None:
            return target

        interface = (
            self._network_index.interface_for_ip(
                address
            )
        )

        if interface is None:
            return target

        return DNSTarget(
            value=target.value,
            resource=(
                interface.resource.ref
            ),
            port=target.port,
            priority=(
                target.priority
            ),
            weight=target.weight,
            attributes=(
                target.attributes
            ),
        )

    def map_record(
        self,
        record: DNSRecord,
    ) -> DNSRecord:
        """Map every target in a DNS record."""

        return DNSRecord(
            resource=record.resource,
            zone_id=record.zone_id,
            name=record.name,
            record_type=(
                record.record_type
            ),
            targets=tuple(
                self.map_target(
                    target
                )
                for target
                in record.targets
            ),
            ttl_seconds=(
                record.ttl_seconds
            ),
            routing_policy=(
                record.routing_policy
            ),
            health=record.health,
            evaluate_target_health=(
                record.evaluate_target_health
            ),
            set_identifier=(
                record.set_identifier
            ),
            metadata=record.metadata,
        )

    def map_inventory(
        self,
        inventory: DNSInventory,
    ) -> DNSInventory:
        """Map all DNS record targets."""

        return DNSInventory(
            zones=inventory.zones,
            records=tuple(
                self.map_record(
                    record
                )
                for record
                in inventory.records
            ),
            collected_at=(
                inventory.collected_at
            ),
            metadata=inventory.metadata,
        )


# ---------------------------------------------------------------------------
# DNS relationships
# ---------------------------------------------------------------------------

def dns_relationships(
    inventory: DNSInventory,
) -> tuple[
    CloudRelationship,
    ...
]:
    """
    Convert normalized DNS inventory into topology relationships.

    Relationships produced:

        DNS record -> zone       BELONGS_TO
        DNS record -> resource   ROUTES_TO
    """

    relationships: list[
        CloudRelationship
    ] = []

    zones = {
        zone.resource.resource_id: zone
        for zone
        in inventory.zones
    }

    seen: set[
        tuple[
            str,
            str,
            RelationshipType,
        ]
    ] = set()

    for record in (
        inventory.records
    ):
        zone = zones.get(
            record.zone_id
        )

        if zone is not None:
            key = (
                record.resource.resource_id,
                zone.resource.resource_id,
                RelationshipType.BELONGS_TO,
            )

            if key not in seen:
                seen.add(
                    key
                )

                relationships.append(
                    CloudRelationship(
                        source=(
                            record.resource.ref
                        ),
                        target=(
                            zone.resource.ref
                        ),
                        relationship=(
                            RelationshipType.BELONGS_TO
                        ),
                        confidence=1.0,
                        evidence=(
                            "DNS record belongs "
                            "to DNS zone",
                        ),
                        attributes={
                            "dns.record.name": (
                                record.name
                            ),
                            "dns.record.type": (
                                record.record_type.value
                            ),
                        },
                    )
                )

        for target in (
            record.targets
        ):
            if target.resource is None:
                continue

            if (
                target.resource.resource_id
                == record.resource.resource_id
            ):
                continue

            key = (
                record.resource.resource_id,
                target.resource.resource_id,
                RelationshipType.ROUTES_TO,
            )

            if key in seen:
                continue

            seen.add(
                key
            )

            relationships.append(
                CloudRelationship(
                    source=(
                        record.resource.ref
                    ),
                    target=(
                        target.resource
                    ),
                    relationship=(
                        RelationshipType.ROUTES_TO
                    ),
                    confidence=1.0,
                    evidence=(
                        "DNS record resolves "
                        "to mapped cloud resource",
                    ),
                    attributes={
                        "dns.record.name": (
                            record.name
                        ),
                        "dns.record.type": (
                            record.record_type.value
                        ),
                        "dns.target": (
                            target.value
                        ),
                    },
                )
            )

    return tuple(
        relationships
    )


# ---------------------------------------------------------------------------
# DNS builder
# ---------------------------------------------------------------------------

class DNSInventoryBuilder:
    """Incremental DNS inventory builder."""

    __slots__ = (
        "_zones",
        "_records",
        "_metadata",
    )

    def __init__(
        self,
        *,
        metadata: Mapping[str, Any] | None = None,
    ) -> None:
        self._zones: dict[
            str,
            DNSZone,
        ] = {}

        self._records: dict[
            str,
            DNSRecord,
        ] = {}

        self._metadata = dict(
            metadata
            or {}
        )

    def add_zone(
        self,
        zone: DNSZone,
        *,
        replace: bool = False,
    ) -> DNSInventoryBuilder:
        """Add a DNS zone."""

        resource_id = (
            zone.resource.resource_id
        )

        if (
            resource_id in self._zones
            and not replace
        ):
            raise ValueError(
                "DNS zone already "
                f"registered: {resource_id}"
            )

        self._zones[
            resource_id
        ] = zone

        return self

    def add_record(
        self,
        record: DNSRecord,
        *,
        replace: bool = False,
    ) -> DNSInventoryBuilder:
        """Add a DNS record."""

        resource_id = (
            record.resource.resource_id
        )

        if (
            resource_id in self._records
            and not replace
        ):
            raise ValueError(
                "DNS record already "
                f"registered: {resource_id}"
            )

        self._records[
            resource_id
        ] = record

        return self

    def build(
        self,
    ) -> DNSInventory:
        """Build immutable DNS inventory."""

        return DNSInventory(
            zones=tuple(
                sorted(
                    self._zones.values(),
                    key=lambda zone: (
                        zone.name,
                        zone.resource.resource_id,
                    ),
                )
            ),
            records=tuple(
                sorted(
                    self._records.values(),
                    key=lambda record: (
                        record.zone_id,
                        record.name,
                        record.record_type.value,
                        record.resource.resource_id,
                    ),
                )
            ),
            metadata=self._metadata,
        )


# ---------------------------------------------------------------------------
# Canonical resources
# ---------------------------------------------------------------------------

def make_dns_zone_resource(
    *,
    resource_id: str,
    native_id: str,
    provider: CloudProvider,
    platform: str,
    account_id: str,
    name: str,
    region: str | None = None,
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
    """Create canonical DNS zone resource."""

    return CloudResource(
        resource_id=(
            _require_text(
                "resource_id",
                resource_id,
            )
        ),
        native_id=(
            _require_text(
                "native_id",
                native_id,
            )
        ),
        kind=ResourceKind.DNS_ZONE,
        provider=provider,
        platform=(
            _require_text(
                "platform",
                platform,
            )
        ),
        account_id=(
            _require_text(
                "account_id",
                account_id,
            )
        ),
        name=name,
        region=region,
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


def make_dns_record_resource(
    *,
    resource_id: str,
    native_id: str,
    provider: CloudProvider,
    platform: str,
    account_id: str,
    name: str,
    region: str | None = None,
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
    """Create canonical DNS record resource."""

    return CloudResource(
        resource_id=(
            _require_text(
                "resource_id",
                resource_id,
            )
        ),
        native_id=(
            _require_text(
                "native_id",
                native_id,
            )
        ),
        kind=ResourceKind.DNS_RECORD,
        provider=provider,
        platform=(
            _require_text(
                "platform",
                platform,
            )
        ),
        account_id=(
            _require_text(
                "account_id",
                account_id,
            )
        ),
        name=name,
        region=region,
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
# Dashboard data
# ---------------------------------------------------------------------------

def dns_dashboard_data(
    inventory: DNSInventory,
) -> dict[str, Any]:
    """Return DNS data suitable for API/console rendering."""

    zones = [
        {
            "resource_id": (
                zone.resource.resource_id
            ),
            "name": zone.name,
            "visibility": (
                zone.visibility.value
            ),
            "authoritative": (
                zone.authoritative
            ),
            "dnssec_enabled": (
                zone.dnssec_enabled
            ),
            "name_servers": list(
                zone.name_servers
            ),
            "associated_network_ids": list(
                zone.associated_network_ids
            ),
            "record_count": (
                len(
                    inventory.records_for_zone(
                        zone.resource.resource_id
                    )
                )
            ),
        }
        for zone
        in inventory.zones
    ]

    records = [
        {
            "resource_id": (
                record.resource.resource_id
            ),
            "zone_id": (
                record.zone_id
            ),
            "name": (
                record.name
            ),
            "type": (
                record.record_type.value
            ),
            "ttl_seconds": (
                record.ttl_seconds
            ),
            "routing_policy": (
                record.routing_policy.value
            ),
            "health": (
                record.health.value
            ),
            "targets": [
                {
                    "value": (
                        target.value
                    ),
                    "resource_id": (
                        target.resource.resource_id
                        if target.resource
                        else None
                    ),
                    "port": (
                        target.port
                    ),
                    "priority": (
                        target.priority
                    ),
                    "weight": (
                        target.weight
                    ),
                }
                for target
                in record.targets
            ],
        }
        for record
        in inventory.records
    ]

    return {
        "summary": (
            inventory.summary()
        ),
        "zones": zones,
        "records": records,
    }


# ---------------------------------------------------------------------------
# Public API
# ---------------------------------------------------------------------------

__all__ = [
    "DNSInventory",
    "DNSInventoryBuilder",
    "DNSInventoryIndex",
    "DNSMetricName",
    "DNSMetricPoint",
    "DNSRecord",
    "DNSRecordHealth",
    "DNSRecordType",
    "DNSResourceMapper",
    "DNSResponseCode",
    "DNSRoutingPolicy",
    "DNSTarget",
    "DNSZone",
    "DNSZoneVisibility",
    "dns_dashboard_data",
    "dns_relationships",
    "make_dns_record_resource",
    "make_dns_zone_resource",
]
