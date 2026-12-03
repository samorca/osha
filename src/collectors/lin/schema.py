"""
Canonical Linux collector schema.

This module contains provider-neutral Linux host collection models.

The Linux collector observes a host deeply enough to support:

- inventory
- operational monitoring
- security posture
- topology
- telemetry correlation
- cloud-to-host correlation

The collector should answer:

    What machine is this?
    What is running?
    Who owns it?
    What is listening?
    What is communicating?
    What storage is mounted?
    What services are failing?
    What containers are running?
    What packages are installed?
    What security controls are active?
    What pressure is the host experiencing?
    What happened in the logs?
    How are all these things connected?

Security boundary:

Operational evidence should be preserved, but credentials and secret values
must not be deliberately collected.

In particular:

- do not collect /proc/<pid>/environ values
- do not collect private-key contents
- do not collect password hashes
- do not collect authentication tokens
- do not collect arbitrary files merely because they are readable

Identifiers, executable paths, commands, process metadata, usernames,
service names, socket endpoints, diagnostics, log messages, configuration
posture, and resource metrics are operational evidence and may be retained.
"""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass, field
from datetime import datetime, timezone
from enum import StrEnum
from types import MappingProxyType
from typing import Any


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
    """Normalize required text."""

    result = str(
        value
    ).strip()

    if not result:
        raise ValueError(
            f"{name} must not be empty"
        )

    return result


def _optional_text(
    value: Any,
) -> str | None:
    """Normalize optional text or enum."""

    if value is None:
        return None

    raw = getattr(
        value,
        "value",
        value,
    )

    result = str(
        raw
    ).strip()

    return (
        result
        if result
        else None
    )


def _as_utc(
    name: str,
    value: datetime,
) -> datetime:
    """Validate and normalize timestamp."""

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


def _freeze(
    values: Mapping[str, Any] | None,
) -> Mapping[str, Any]:
    """Return immutable shallow mapping."""

    return MappingProxyType(
        dict(
            values
            or {}
        )
    )


# ---------------------------------------------------------------------------
# Collector domains
# ---------------------------------------------------------------------------

class LinuxDomain(StrEnum):
    """Linux collection domain."""

    SYSTEM = "system"

    USER = "user"

    PROCESS = "process"

    SERVICE = "service"

    SOCKET = "socket"

    NETWORK = "network"

    STORAGE = "storage"

    PACKAGE = "package"

    CONTAINER = "container"

    CGROUP = "cgroup"

    NAMESPACE = "namespace"

    PRESSURE = "pressure"

    KERNEL = "kernel"

    SECURITY = "security"

    CONFIGURATION = "configuration"

    LOG = "log"

    METRIC = "metric"

    RELATIONSHIP = "relationship"


# ---------------------------------------------------------------------------
# Generic state/health
# ---------------------------------------------------------------------------

class LinuxState(StrEnum):
    """Generic observed state."""

    RUNNING = "running"

    ACTIVE = "active"

    INACTIVE = "inactive"

    STOPPED = "stopped"

    SLEEPING = "sleeping"

    WAITING = "waiting"

    LISTENING = "listening"

    ESTABLISHED = "established"

    FAILED = "failed"

    DEGRADED = "degraded"

    UNKNOWN = "unknown"


# ---------------------------------------------------------------------------
# Resource kinds
# ---------------------------------------------------------------------------

class LinuxResourceKind(StrEnum):
    """Canonical Linux resource kinds."""

    HOST = "host"

    CPU = "cpu"

    MEMORY = "memory"

    USER = "user"

    GROUP = "group"

    SESSION = "session"

    PROCESS = "process"

    SERVICE = "service"

    SOCKET = "socket"

    INTERFACE = "network_interface"

    ADDRESS = "network_address"

    ROUTE = "network_route"

    NEIGHBOR = "network_neighbor"

    DNS = "dns_configuration"

    BLOCK_DEVICE = "block_device"

    PARTITION = "partition"

    FILESYSTEM = "filesystem"

    MOUNT = "mount"

    PACKAGE = "package"

    CONTAINER = "container"

    CONTAINER_IMAGE = "container_image"

    CGROUP = "cgroup"

    NAMESPACE = "namespace"

    PRESSURE = "pressure"

    KERNEL_MODULE = "kernel_module"

    SECURITY_CONTROL = "security_control"

    CONFIGURATION = "configuration"


# ---------------------------------------------------------------------------
# Generic Linux resource
# ---------------------------------------------------------------------------

@dataclass(
    frozen=True,
    slots=True,
    kw_only=True,
)
class LinuxResource:
    """One collected Linux resource."""

    resource_id: str

    kind: LinuxResourceKind

    name: str

    state: LinuxState = (
        LinuxState.UNKNOWN
    )

    observed_at: datetime = field(
        default_factory=utc_now
    )

    parent_resource_id: str | None = None

    attributes: Mapping[str, Any] = field(
        default_factory=lambda: MappingProxyType({})
    )

    labels: Mapping[str, str] = field(
        default_factory=lambda: MappingProxyType({})
    )

    def __post_init__(self) -> None:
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
            "name",
            _require_text(
                "name",
                self.name,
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
            "parent_resource_id",
            _optional_text(
                self.parent_resource_id
            ),
        )

        object.__setattr__(
            self,
            "attributes",
            _freeze(
                self.attributes
            ),
        )

        object.__setattr__(
            self,
            "labels",
            MappingProxyType(
                {
                    str(
                        key
                    ): str(
                        value
                    )
                    for key, value
                    in self.labels.items()
                }
            ),
        )


# ---------------------------------------------------------------------------
# Relationship
# ---------------------------------------------------------------------------

class LinuxRelationshipType(StrEnum):
    """Canonical Linux topology semantics."""

    CONTAINS = "contains"

    MEMBER_OF = "member_of"

    RUNS = "runs"

    RUNS_AS = "runs_as"

    MANAGED_BY = "managed_by"

    DEPENDS_ON = "depends_on"

    USES = "uses"

    LISTENS_ON = "listens_on"

    CONNECTS_TO = "connects_to"

    BOUND_TO = "bound_to"

    HAS_ADDRESS = "has_address"

    ROUTES_VIA = "routes_via"

    MOUNTED_ON = "mounted_on"

    BACKED_BY = "backed_by"

    BELONGS_TO = "belongs_to"

    EMITS = "emits"

    SECURED_BY = "secured_by"

    EXECUTES = "executes"


@dataclass(
    frozen=True,
    slots=True,
    kw_only=True,
)
class LinuxRelationship:
    """One relationship between Linux resources."""

    source_resource_id: str

    target_resource_id: str

    relationship: LinuxRelationshipType

    observed_at: datetime = field(
        default_factory=utc_now
    )

    attributes: Mapping[str, Any] = field(
        default_factory=lambda: MappingProxyType({})
    )

    def __post_init__(self) -> None:
        object.__setattr__(
            self,
            "source_resource_id",
            _require_text(
                "source_resource_id",
                self.source_resource_id,
            ),
        )

        object.__setattr__(
            self,
            "target_resource_id",
            _require_text(
                "target_resource_id",
                self.target_resource_id,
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
            _freeze(
                self.attributes
            ),
        )


# ---------------------------------------------------------------------------
# Metrics
# ---------------------------------------------------------------------------

class LinuxMetricType(StrEnum):
    """Metric semantic."""

    GAUGE = "gauge"

    COUNTER = "counter"


@dataclass(
    frozen=True,
    slots=True,
    kw_only=True,
)
class LinuxMetric:
    """One Linux numeric observation."""

    resource_id: str

    name: str

    value: float

    unit: str

    metric_type: LinuxMetricType = (
        LinuxMetricType.GAUGE
    )

    timestamp: datetime = field(
        default_factory=utc_now
    )

    dimensions: Mapping[str, str] = field(
        default_factory=lambda: MappingProxyType({})
    )

    attributes: Mapping[str, Any] = field(
        default_factory=lambda: MappingProxyType({})
    )

    def __post_init__(self) -> None:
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

        numeric = float(
            self.value
        )

        object.__setattr__(
            self,
            "value",
            numeric,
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
                    str(
                        key
                    ): str(
                        value
                    )
                    for key, value
                    in self.dimensions.items()
                }
            ),
        )

        object.__setattr__(
            self,
            "attributes",
            _freeze(
                self.attributes
            ),
        )


# ---------------------------------------------------------------------------
# Logs
# ---------------------------------------------------------------------------

class LinuxLogSeverity(StrEnum):
    """Normalized Linux log severity."""

    EMERGENCY = "emergency"

    ALERT = "alert"

    CRITICAL = "critical"

    ERROR = "error"

    WARNING = "warning"

    NOTICE = "notice"

    INFO = "info"

    DEBUG = "debug"

    UNKNOWN = "unknown"


@dataclass(
    frozen=True,
    slots=True,
    kw_only=True,
)
class LinuxLogRecord:
    """
    One Linux operational log record.

    The message is intentionally retained. Final secret redaction happens at
    the normalization/logging boundary rather than deleting diagnostics here.
    """

    timestamp: datetime

    message: str

    severity: LinuxLogSeverity = (
        LinuxLogSeverity.UNKNOWN
    )

    resource_id: str | None = None

    service: str | None = None

    facility: str | None = None

    identifier: str | None = None

    pid: int | None = None

    uid: int | None = None

    gid: int | None = None

    boot_id: str | None = None

    invocation_id: str | None = None

    cursor: str | None = None

    attributes: Mapping[str, Any] = field(
        default_factory=lambda: MappingProxyType({})
    )

    def __post_init__(self) -> None:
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
            "message",
            str(
                self.message
            ),
        )

        for name in (
            "resource_id",
            "service",
            "facility",
            "identifier",
            "boot_id",
            "invocation_id",
            "cursor",
        ):
            object.__setattr__(
                self,
                name,
                _optional_text(
                    getattr(
                        self,
                        name,
                    )
                ),
            )

        object.__setattr__(
            self,
            "attributes",
            _freeze(
                self.attributes
            ),
        )


# ---------------------------------------------------------------------------
# Security observations
# ---------------------------------------------------------------------------

class LinuxSecuritySeverity(StrEnum):
    """Security posture significance."""

    INFO = "info"

    LOW = "low"

    MEDIUM = "medium"

    HIGH = "high"

    CRITICAL = "critical"


@dataclass(
    frozen=True,
    slots=True,
    kw_only=True,
)
class LinuxSecurityObservation:
    """One Linux security posture observation."""

    observation_id: str

    name: str

    severity: LinuxSecuritySeverity

    description: str

    resource_id: str | None = None

    compliant: bool | None = None

    observed_at: datetime = field(
        default_factory=utc_now
    )

    attributes: Mapping[str, Any] = field(
        default_factory=lambda: MappingProxyType({})
    )

    def __post_init__(self) -> None:
        for name in (
            "observation_id",
            "name",
            "description",
        ):
            object.__setattr__(
                self,
                name,
                _require_text(
                    name,
                    getattr(
                        self,
                        name,
                    ),
                ),
            )

        object.__setattr__(
            self,
            "resource_id",
            _optional_text(
                self.resource_id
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
            _freeze(
                self.attributes
            ),
        )


# ---------------------------------------------------------------------------
# Collector issue
# ---------------------------------------------------------------------------

class LinuxCollectorIssueSeverity(StrEnum):
    """Linux collector issue significance."""

    INFO = "info"

    WARNING = "warning"

    ERROR = "error"


@dataclass(
    frozen=True,
    slots=True,
    kw_only=True,
)
class LinuxCollectorIssue:
    """Non-fatal or fatal Linux collection problem."""

    domain: LinuxDomain

    code: str

    message: str

    severity: LinuxCollectorIssueSeverity = (
        LinuxCollectorIssueSeverity.WARNING
    )

    observed_at: datetime = field(
        default_factory=utc_now
    )

    attributes: Mapping[str, Any] = field(
        default_factory=lambda: MappingProxyType({})
    )

    def __post_init__(self) -> None:
        object.__setattr__(
            self,
            "code",
            _require_text(
                "code",
                self.code,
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
            "observed_at",
            _as_utc(
                "observed_at",
                self.observed_at,
            ),
        )

        object.__setattr__(
            self,
            "attributes",
            _freeze(
                self.attributes
            ),
        )


# ---------------------------------------------------------------------------
# Domain result
# ---------------------------------------------------------------------------

@dataclass(
    frozen=True,
    slots=True,
    kw_only=True,
)
class LinuxCollectionResult:
    """Result returned by a Linux collection domain."""

    domain: LinuxDomain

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

    logs: tuple[
        LinuxLogRecord,
        ...
    ] = ()

    security: tuple[
        LinuxSecurityObservation,
        ...
    ] = ()

    issues: tuple[
        LinuxCollectorIssue,
        ...
    ] = ()

    collected_at: datetime = field(
        default_factory=utc_now
    )

    attributes: Mapping[str, Any] = field(
        default_factory=lambda: MappingProxyType({})
    )

    def __post_init__(self) -> None:
        for name in (
            "resources",
            "relationships",
            "metrics",
            "logs",
            "security",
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
            "collected_at",
            _as_utc(
                "collected_at",
                self.collected_at,
            ),
        )

        object.__setattr__(
            self,
            "attributes",
            _freeze(
                self.attributes
            ),
        )

    @property
    def record_count(
        self,
    ) -> int:
        """Return total domain records."""

        return sum(
            len(
                collection
            )
            for collection
            in (
                self.resources,
                self.relationships,
                self.metrics,
                self.logs,
                self.security,
            )
        )


# ---------------------------------------------------------------------------
# Complete result
# ---------------------------------------------------------------------------

@dataclass(
    frozen=True,
    slots=True,
    kw_only=True,
)
class LinuxHostSnapshot:
    """Complete multi-domain Linux host snapshot."""

    host_id: str

    hostname: str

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

    logs: tuple[
        LinuxLogRecord,
        ...
    ] = ()

    security: tuple[
        LinuxSecurityObservation,
        ...
    ] = ()

    issues: tuple[
        LinuxCollectorIssue,
        ...
    ] = ()

    collected_at: datetime = field(
        default_factory=utc_now
    )

    attributes: Mapping[str, Any] = field(
        default_factory=lambda: MappingProxyType({})
    )

    def __post_init__(self) -> None:
        object.__setattr__(
            self,
            "host_id",
            _require_text(
                "host_id",
                self.host_id,
            ),
        )

        object.__setattr__(
            self,
            "hostname",
            _require_text(
                "hostname",
                self.hostname,
            ),
        )

        for name in (
            "resources",
            "relationships",
            "metrics",
            "logs",
            "security",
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
            "collected_at",
            _as_utc(
                "collected_at",
                self.collected_at,
            ),
        )

        object.__setattr__(
            self,
            "attributes",
            _freeze(
                self.attributes
            ),
        )

    @property
    def record_count(
        self,
    ) -> int:
        """Return total snapshot record count."""

        return sum(
            len(
                collection
            )
            for collection
            in (
                self.resources,
                self.relationships,
                self.metrics,
                self.logs,
                self.security,
            )
        )

    def summary(
        self,
    ) -> dict[str, Any]:
        """Return safe host snapshot summary."""

        return {
            "host_id": self.host_id,
            "hostname": self.hostname,
            "resources": len(
                self.resources
            ),
            "relationships": len(
                self.relationships
            ),
            "metrics": len(
                self.metrics
            ),
            "logs": len(
                self.logs
            ),
            "security_observations": len(
                self.security
            ),
            "issues": len(
                self.issues
            ),
            "records": (
                self.record_count
            ),
            "collected_at": (
                self.collected_at.isoformat()
            ),
        }


# ---------------------------------------------------------------------------
# Public API
# ---------------------------------------------------------------------------

__all__ = [
    "LinuxCollectionResult",
    "LinuxCollectorIssue",
    "LinuxCollectorIssueSeverity",
    "LinuxDomain",
    "LinuxHostSnapshot",
    "LinuxLogRecord",
    "LinuxLogSeverity",
    "LinuxMetric",
    "LinuxMetricType",
    "LinuxRelationship",
    "LinuxRelationshipType",
    "LinuxResource",
    "LinuxResourceKind",
    "LinuxSecurityObservation",
    "LinuxSecuritySeverity",
    "LinuxState",
    "utc_now",
]
