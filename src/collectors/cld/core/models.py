"""
Canonical data models for the OSHA cloud collector.

This module contains provider-neutral models shared by cloud discovery,
telemetry, topology, security, normalization, and runtime components.

Provider-specific collectors should translate their native objects into these
models rather than leaking provider SDK objects into the rest of OSHA.

The models are deliberately immutable after construction. A collected
observation represents what OSHA observed at a particular point in time.
"""

from __future__ import annotations

from dataclasses import dataclass, field, fields, is_dataclass
from datetime import datetime, timezone
from enum import StrEnum
from types import MappingProxyType
from typing import Any, Mapping, TypeAlias
from uuid import UUID, uuid4


# ---------------------------------------------------------------------------
# Generic types
# ---------------------------------------------------------------------------

Scalar: TypeAlias = str | int | float | bool | None

AttributeValue: TypeAlias = (
    Scalar
    | list[Scalar]
    | tuple[Scalar, ...]
)

Attributes: TypeAlias = Mapping[str, AttributeValue]


# ---------------------------------------------------------------------------
# Time helpers
# ---------------------------------------------------------------------------

def utc_now() -> datetime:
    """Return the current timezone-aware UTC timestamp."""

    return datetime.now(timezone.utc)


def _as_utc(name: str, value: datetime) -> datetime:
    """
    Validate that a datetime contains timezone information and normalize
    it to UTC.
    """

    if value.tzinfo is None or value.utcoffset() is None:
        raise ValueError(f"{name} must be timezone-aware")

    return value.astimezone(timezone.utc)


# ---------------------------------------------------------------------------
# Validation helpers
# ---------------------------------------------------------------------------

def _require_text(name: str, value: str) -> str:
    """Return normalized text or reject an empty value."""

    value = value.strip()

    if not value:
        raise ValueError(f"{name} must not be empty")

    return value


def _validate_confidence(value: float) -> float:
    """Validate a confidence score."""

    if not 0.0 <= value <= 1.0:
        raise ValueError(
            "confidence must be between 0.0 and 1.0"
        )

    return value


def _freeze_attributes(
    values: Mapping[str, AttributeValue] | None,
) -> Attributes:
    """
    Normalize an attribute mapping and expose it as read-only.

    This prevents records from being silently changed after collection.
    """

    if not values:
        return MappingProxyType({})

    normalized: dict[str, AttributeValue] = {}

    for key, value in values.items():
        normalized[
            _require_text("attribute key", str(key))
        ] = value

    return MappingProxyType(normalized)


# ---------------------------------------------------------------------------
# Serialization helpers
# ---------------------------------------------------------------------------

def _json_value(value: Any) -> Any:
    """Convert supported model values into JSON-compatible structures."""

    if isinstance(value, datetime):
        return value.astimezone(timezone.utc).isoformat()

    if isinstance(value, UUID):
        return str(value)

    if isinstance(value, StrEnum):
        return value.value

    if isinstance(value, Mapping):
        return {
            str(key): _json_value(item)
            for key, item in value.items()
        }

    if isinstance(value, (list, tuple, set, frozenset)):
        return [_json_value(item) for item in value]

    if is_dataclass(value):
        return {
            item.name: _json_value(
                getattr(value, item.name)
            )
            for item in fields(value)
        }

    return value


# ---------------------------------------------------------------------------
# Cloud providers
# ---------------------------------------------------------------------------

class CloudProvider(StrEnum):
    """Cloud provider family."""

    AWS = "aws"
    AZURE = "azure"
    GCP = "gcp"
    IBM = "ibm_cloud"
    OPENSTACK = "openstack"
    ORACLE = "oracle_cloud"
    ALIBABA = "alibaba_cloud"
    DIGITALOCEAN = "digitalocean"

    PRIVATE = "private_cloud"
    GENERIC = "generic"
    UNKNOWN = "unknown"


# ---------------------------------------------------------------------------
# Resource kinds
# ---------------------------------------------------------------------------

class ResourceKind(StrEnum):
    """
    Canonical OSHA cloud resource categories.

    Provider-specific resource names should normalize into these values.
    """

    # Cloud hierarchy
    CLOUD_ACCOUNT = "cloud.account"
    ORGANIZATION = "cloud.organization"
    PROJECT = "cloud.project"
    REGION = "cloud.region"
    AVAILABILITY_ZONE = "cloud.availability_zone"

    # Compute
    COMPUTE_INSTANCE = "compute.instance"
    BARE_METAL = "compute.bare_metal"
    IMAGE = "compute.image"
    AUTOSCALING_GROUP = "compute.autoscaling_group"
    INSTANCE_GROUP = "compute.instance_group"

    # Network
    NETWORK = "network.virtual_network"
    SUBNET = "network.subnet"
    INTERFACE = "network.interface"
    IP_ADDRESS = "network.ip_address"
    PUBLIC_IP = "network.public_ip"
    ROUTER = "network.router"
    GATEWAY = "network.gateway"
    NAT_GATEWAY = "network.nat_gateway"
    LOAD_BALANCER = "network.load_balancer"
    FIREWALL = "network.firewall"
    SECURITY_GROUP = "network.security_group"
    ROUTE_TABLE = "network.route_table"
    DNS_ZONE = "network.dns_zone"
    DNS_RECORD = "network.dns_record"
    VPN = "network.vpn"
    PEERING = "network.peering"

    # Storage
    BLOCK_STORAGE = "storage.block"
    OBJECT_STORAGE = "storage.object"
    FILE_STORAGE = "storage.file"
    STORAGE_POOL = "storage.pool"
    SNAPSHOT = "storage.snapshot"

    # Database
    DATABASE = "database.instance"
    DATABASE_CLUSTER = "database.cluster"
    DATABASE_REPLICA = "database.replica"
    CACHE = "database.cache"

    # Messaging
    MESSAGE_BROKER = "messaging.broker"
    QUEUE = "messaging.queue"
    TOPIC = "messaging.topic"
    STREAM = "messaging.stream"

    # Services
    SERVICE = "service"
    API_GATEWAY = "service.api_gateway"

    # Serverless
    SERVERLESS_FUNCTION = "faas.function"

    # Security
    CERTIFICATE = "security.certificate"
    SECRET_METADATA = "security.secret_metadata"
    IDENTITY = "security.identity"
    ROLE = "security.role"
    POLICY = "security.policy"
    KEY = "security.key"

    # Monitoring
    MONITOR = "observability.monitor"
    ALERT = "observability.alert"

    UNKNOWN = "unknown"


# ---------------------------------------------------------------------------
# Operational and health state
# ---------------------------------------------------------------------------

class OperationalState(StrEnum):
    """Operational lifecycle state of a resource."""

    UNKNOWN = "unknown"

    PENDING = "pending"
    PROVISIONING = "provisioning"
    STARTING = "starting"

    RUNNING = "running"
    ACTIVE = "active"

    STOPPING = "stopping"
    STOPPED = "stopped"

    SUSPENDED = "suspended"

    DEGRADED = "degraded"

    FAILED = "failed"
    ERROR = "error"

    DELETING = "deleting"
    DELETED = "deleted"


class HealthStatus(StrEnum):
    """Normalized health condition."""

    UNKNOWN = "unknown"
    HEALTHY = "healthy"
    DEGRADED = "degraded"
    UNHEALTHY = "unhealthy"
    CRITICAL = "critical"


# ---------------------------------------------------------------------------
# Severity
# ---------------------------------------------------------------------------

class Severity(StrEnum):
    """Normalized event/log/security severity."""

    TRACE = "trace"
    DEBUG = "debug"
    INFO = "info"
    NOTICE = "notice"

    WARNING = "warning"
    ERROR = "error"
    CRITICAL = "critical"
    ALERT = "alert"
    EMERGENCY = "emergency"


# ---------------------------------------------------------------------------
# Metric types
# ---------------------------------------------------------------------------

class MetricType(StrEnum):
    """Metric semantic type."""

    GAUGE = "gauge"
    SUM = "sum"
    COUNTER = "counter"
    UP_DOWN_COUNTER = "up_down_counter"
    HISTOGRAM = "histogram"


# ---------------------------------------------------------------------------
# Relationship types
# ---------------------------------------------------------------------------

class RelationshipType(StrEnum):
    """
    Canonical relationship types used by the OSHA infrastructure graph.
    """

    CONTAINS = "contains"
    BELONGS_TO = "belongs_to"

    RUNS_ON = "runs_on"
    HOSTS = "hosts"

    CONNECTED_TO = "connected_to"
    COMMUNICATES_WITH = "communicates_with"

    DEPENDS_ON = "depends_on"

    ATTACHED_TO = "attached_to"

    ROUTES_TO = "routes_to"
    EXPOSES = "exposes"
    LOAD_BALANCES = "load_balances"

    READS_FROM = "reads_from"
    WRITES_TO = "writes_to"

    REPLICATES_TO = "replicates_to"

    BACKED_BY = "backed_by"

    MEMBER_OF = "member_of"

    MANAGED_BY = "managed_by"
    SECURED_BY = "secured_by"


# ---------------------------------------------------------------------------
# Collection state
# ---------------------------------------------------------------------------

class CollectionState(StrEnum):
    """
    Outcome of a collector operation.

    Unsupported, denied access, and temporary failures remain distinct so
    OSHA doesn't interpret missing observations as healthy infrastructure.
    """

    SUCCESS = "success"
    PARTIAL = "partial"

    FAILED = "failed"
    SKIPPED = "skipped"

    UNSUPPORTED = "unsupported"
    DISABLED = "disabled"
    NOT_CONFIGURED = "not_configured"

    PERMISSION_DENIED = "permission_denied"
    RATE_LIMITED = "rate_limited"
    TEMPORARILY_UNAVAILABLE = "temporarily_unavailable"


# ---------------------------------------------------------------------------
# Base record
# ---------------------------------------------------------------------------

@dataclass(
    frozen=True,
    slots=True,
    kw_only=True,
)
class Record:
    """
    Base class for normalized OSHA observations.

    record_id identifies the observation itself.

    observed_at records when OSHA observed the data.

    attributes allows additional standardized metadata without forcing
    provider-specific details into the core schema.
    """

    schema_version: str = "1.0.0"

    record_id: UUID = field(
        default_factory=uuid4
    )

    observed_at: datetime = field(
        default_factory=utc_now
    )

    attributes: Attributes = field(
        default_factory=lambda: MappingProxyType({})
    )

    def __post_init__(self) -> None:
        object.__setattr__(
            self,
            "schema_version",
            _require_text(
                "schema_version",
                self.schema_version,
            ),
        )

        object.__setattr__(
            self,
            "observed_at",
            _as_utc(
                "observed_at",
                self.observed_at,
            ),
        )

        object.__setattr__(
            self,
            "attributes",
            _freeze_attributes(
                self.attributes
            ),
        )

    def to_dict(self) -> dict[str, Any]:
        """Serialize the model into JSON-compatible data."""

        return _json_value(self)


# ---------------------------------------------------------------------------
# Resource reference
# ---------------------------------------------------------------------------

@dataclass(
    frozen=True,
    slots=True,
    kw_only=True,
)
class ResourceRef:
    """
    Lightweight reference to another resource.

    This is preferred inside telemetry and graph records instead of embedding
    an entire CloudResource repeatedly.
    """

    resource_id: str
    kind: ResourceKind
    provider: CloudProvider

    account_id: str | None = None
    region: str | None = None

    def __post_init__(self) -> None:
        object.__setattr__(
            self,
            "resource_id",
            _require_text(
                "resource_id",
                self.resource_id,
            ),
        )


# ---------------------------------------------------------------------------
# Cloud environment
# ---------------------------------------------------------------------------

@dataclass(
    frozen=True,
    slots=True,
    kw_only=True,
)
class CloudEnvironment(Record):
    """
    Description of a cloud environment detected by OSHA.
    """

    provider: CloudProvider

    platform: str
    account_id: str

    display_name: str | None = None

    organization_id: str | None = None
    project_id: str | None = None

    region: str | None = None
    availability_zone: str | None = None

    endpoint: str | None = None

    confidence: float = 1.0

    evidence: tuple[str, ...] = ()

    def __post_init__(self) -> None:
        Record.__post_init__(self)

        object.__setattr__(
            self,
            "platform",
            _require_text(
                "platform",
                self.platform,
            ),
        )

        object.__setattr__(
            self,
            "account_id",
            _require_text(
                "account_id",
                self.account_id,
            ),
        )

        _validate_confidence(
            self.confidence
        )


# ---------------------------------------------------------------------------
# Cloud resource
# ---------------------------------------------------------------------------

@dataclass(
    frozen=True,
    slots=True,
    kw_only=True,
)
class CloudResource(Record):
    """
    Canonical cloud resource.

    resource_id is OSHA's stable normalized identity.

    native_id is the resource identifier supplied by the cloud provider.

    provider_data retains useful provider-specific metadata without requiring
    downstream OSHA components to depend on a cloud SDK.
    """

    resource_id: str
    native_id: str

    kind: ResourceKind

    provider: CloudProvider

    platform: str
    account_id: str

    name: str | None = None

    region: str | None = None
    availability_zone: str | None = None

    state: OperationalState = (
        OperationalState.UNKNOWN
    )

    health: HealthStatus = (
        HealthStatus.UNKNOWN
    )

    created_at: datetime | None = None
    updated_at: datetime | None = None

    tags: Attributes = field(
        default_factory=lambda: MappingProxyType({})
    )

    labels: Attributes = field(
        default_factory=lambda: MappingProxyType({})
    )

    provider_data: Attributes = field(
        default_factory=lambda: MappingProxyType({})
    )

    def __post_init__(self) -> None:
        Record.__post_init__(self)

        object.__setattr__(
            self,
            "resource_id",
            _require_text(
                "resource_id",
                self.resource_id,
            ),
        )

        object.__setattr__(
            self,
            "native_id",
            _require_text(
                "native_id",
                self.native_id,
            ),
        )

        object.__setattr__(
            self,
            "platform",
            _require_text(
                "platform",
                self.platform,
            ),
        )

        object.__setattr__(
            self,
            "account_id",
            _require_text(
                "account_id",
                self.account_id,
            ),
        )

        object.__setattr__(
            self,
            "tags",
            _freeze_attributes(
                self.tags
            ),
        )

        object.__setattr__(
            self,
            "labels",
            _freeze_attributes(
                self.labels
            ),
        )

        object.__setattr__(
            self,
            "provider_data",
            _freeze_attributes(
                self.provider_data
            ),
        )

        if self.created_at is not None:
            object.__setattr__(
                self,
                "created_at",
                _as_utc(
                    "created_at",
                    self.created_at,
                ),
            )

        if self.updated_at is not None:
            object.__setattr__(
                self,
                "updated_at",
                _as_utc(
                    "updated_at",
                    self.updated_at,
                ),
            )

        if (
            self.created_at is not None
            and self.updated_at is not None
            and self.updated_at < self.created_at
        ):
            raise ValueError(
                "updated_at must not be earlier "
                "than created_at"
            )

    @property
    def ref(self) -> ResourceRef:
        """Return a lightweight reference to this resource."""

        return ResourceRef(
            resource_id=self.resource_id,
            kind=self.kind,
            provider=self.provider,
            account_id=self.account_id,
            region=self.region,
        )


# ---------------------------------------------------------------------------
# Metrics
# ---------------------------------------------------------------------------

@dataclass(
    frozen=True,
    slots=True,
    kw_only=True,
)
class CloudMetric(Record):
    """Normalized metric observation."""

    resource: ResourceRef

    name: str

    value: int | float

    unit: str

    metric_type: MetricType = (
        MetricType.GAUGE
    )

    timestamp: datetime = field(
        default_factory=utc_now
    )

    start_time: datetime | None = None

    monotonic: bool = False

    def __post_init__(self) -> None:
        Record.__post_init__(self)

        object.__setattr__(
            self,
            "name",
            _require_text(
                "name",
                self.name,
            ),
        )

        object.__setattr__(
            self,
            "unit",
            _require_text(
                "unit",
                self.unit,
            ),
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

            if self.start_time > self.timestamp:
                raise ValueError(
                    "start_time must not be later "
                    "than timestamp"
                )


# ---------------------------------------------------------------------------
# Logs
# ---------------------------------------------------------------------------

@dataclass(
    frozen=True,
    slots=True,
    kw_only=True,
)
class CloudLog(Record):
    """Normalized cloud log observation."""

    resource: ResourceRef

    body: str

    severity: Severity = Severity.INFO

    timestamp: datetime = field(
        default_factory=utc_now
    )

    service_name: str | None = None
    event_name: str | None = None

    trace_id: str | None = None
    span_id: str | None = None

    def __post_init__(self) -> None:
        Record.__post_init__(self)

        object.__setattr__(
            self,
            "body",
            _require_text(
                "body",
                self.body,
            ),
        )

        object.__setattr__(
            self,
            "timestamp",
            _as_utc(
                "timestamp",
                self.timestamp,
            ),
        )


# ---------------------------------------------------------------------------
# Traces
# ---------------------------------------------------------------------------

@dataclass(
    frozen=True,
    slots=True,
    kw_only=True,
)
class CloudSpan(Record):
    """Normalized distributed tracing span."""

    resource: ResourceRef

    trace_id: str
    span_id: str

    name: str

    start_time: datetime
    end_time: datetime

    parent_span_id: str | None = None

    service_name: str | None = None

    status: HealthStatus = (
        HealthStatus.UNKNOWN
    )

    def __post_init__(self) -> None:
        Record.__post_init__(self)

        object.__setattr__(
            self,
            "trace_id",
            _require_text(
                "trace_id",
                self.trace_id,
            ),
        )

        object.__setattr__(
            self,
            "span_id",
            _require_text(
                "span_id",
                self.span_id,
            ),
        )

        object.__setattr__(
            self,
            "name",
            _require_text(
                "name",
                self.name,
            ),
        )

        object.__setattr__(
            self,
            "start_time",
            _as_utc(
                "start_time",
                self.start_time,
            ),
        )

        object.__setattr__(
            self,
            "end_time",
            _as_utc(
                "end_time",
                self.end_time,
            ),
        )

        if self.end_time < self.start_time:
            raise ValueError(
                "end_time must not be earlier "
                "than start_time"
            )

    @property
    def duration_ms(self) -> float:
        """Return span duration in milliseconds."""

        return (
            self.end_time
            - self.start_time
        ).total_seconds() * 1000.0


# ---------------------------------------------------------------------------
# Events
# ---------------------------------------------------------------------------

@dataclass(
    frozen=True,
    slots=True,
    kw_only=True,
)
class CloudEvent(Record):
    """Normalized cloud lifecycle or operational event."""

    resource: ResourceRef

    event_type: str
    message: str

    timestamp: datetime = field(
        default_factory=utc_now
    )

    severity: Severity = Severity.INFO

    reason: str | None = None
    actor: str | None = None

    def __post_init__(self) -> None:
        Record.__post_init__(self)

        object.__setattr__(
            self,
            "event_type",
            _require_text(
                "event_type",
                self.event_type,
            ),
        )

        object.__setattr__(
            self,
            "message",
            _require_text(
                "message",
                self.message,
            ),
        )

        object.__setattr__(
            self,
            "timestamp",
            _as_utc(
                "timestamp",
                self.timestamp,
            ),
        )


# ---------------------------------------------------------------------------
# Infrastructure relationships
# ---------------------------------------------------------------------------

@dataclass(
    frozen=True,
    slots=True,
    kw_only=True,
)
class CloudRelationship(Record):
    """
    Directed relationship between two cloud resources.

    These records are intended to become edges in the OSHA infrastructure
    topology graph.
    """

    source: ResourceRef
    target: ResourceRef

    relationship: RelationshipType

    confidence: float = 1.0

    evidence: tuple[str, ...] = ()

    def __post_init__(self) -> None:
        Record.__post_init__(self)

        if (
            self.source.resource_id
            == self.target.resource_id
        ):
            raise ValueError(
                "source and target must be "
                "different resources"
            )

        _validate_confidence(
            self.confidence
        )


# ---------------------------------------------------------------------------
# Security findings
# ---------------------------------------------------------------------------

@dataclass(
    frozen=True,
    slots=True,
    kw_only=True,
)
class SecurityFinding(Record):
    """Normalized security or cloud posture finding."""

    resource: ResourceRef

    finding_type: str
    title: str

    severity: Severity

    status: str

    description: str | None = None
    remediation: str | None = None

    first_seen_at: datetime | None = None
    last_seen_at: datetime | None = None

    def __post_init__(self) -> None:
        Record.__post_init__(self)

        object.__setattr__(
            self,
            "finding_type",
            _require_text(
                "finding_type",
                self.finding_type,
            ),
        )

        object.__setattr__(
            self,
            "title",
            _require_text(
                "title",
                self.title,
            ),
        )

        object.__setattr__(
            self,
            "status",
            _require_text(
                "status",
                self.status,
            ),
        )

        if self.first_seen_at is not None:
            object.__setattr__(
                self,
                "first_seen_at",
                _as_utc(
                    "first_seen_at",
                    self.first_seen_at,
                ),
            )

        if self.last_seen_at is not None:
            object.__setattr__(
                self,
                "last_seen_at",
                _as_utc(
                    "last_seen_at",
                    self.last_seen_at,
                ),
            )

        if (
            self.first_seen_at is not None
            and self.last_seen_at is not None
            and self.last_seen_at
            < self.first_seen_at
        ):
            raise ValueError(
                "last_seen_at must not be earlier "
                "than first_seen_at"
            )


# ---------------------------------------------------------------------------
# Collection execution results
# ---------------------------------------------------------------------------

@dataclass(
    frozen=True,
    slots=True,
    kw_only=True,
)
class CollectionResult(Record):
    """
    Status record describing one collector execution.

    This lets OSHA distinguish successful collection from partial data,
    permissions problems, throttling, unsupported features, and failures.
    """

    collector: str

    provider: CloudProvider

    capability: str

    state: CollectionState

    started_at: datetime
    finished_at: datetime

    records_collected: int = 0

    next_cursor: str | None = None

    error_code: str | None = None
    error_message: str | None = None

    def __post_init__(self) -> None:
        Record.__post_init__(self)

        object.__setattr__(
            self,
            "collector",
            _require_text(
                "collector",
                self.collector,
            ),
        )

        object.__setattr__(
            self,
            "capability",
            _require_text(
                "capability",
                self.capability,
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
            "finished_at",
            _as_utc(
                "finished_at",
                self.finished_at,
            ),
        )

        if self.finished_at < self.started_at:
            raise ValueError(
                "finished_at must not be earlier "
                "than started_at"
            )

        if self.records_collected < 0:
            raise ValueError(
                "records_collected must not "
                "be negative"
            )

    @property
    def duration_ms(self) -> float:
        """Return collector execution time in milliseconds."""

        return (
            self.finished_at
            - self.started_at
        ).total_seconds() * 1000.0


# ---------------------------------------------------------------------------
# Public API
# ---------------------------------------------------------------------------

__all__ = [
    "AttributeValue",
    "Attributes",
    "CloudEnvironment",
    "CloudEvent",
    "CloudLog",
    "CloudMetric",
    "CloudProvider",
    "CloudRelationship",
    "CloudResource",
    "CloudSpan",
    "CollectionResult",
    "CollectionState",
    "HealthStatus",
    "MetricType",
    "OperationalState",
    "Record",
    "RelationshipType",
    "ResourceKind",
    "ResourceRef",
    "SecurityFinding",
    "Severity",
    "utc_now",
]
