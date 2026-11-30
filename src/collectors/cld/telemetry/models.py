"""
Provider-neutral telemetry models for the OSHA multi-cloud monitor.

The telemetry layer sits above normalization.

Providers answer:

    What did AWS / Azure / Google Cloud / IBM Cloud / OpenStack expose?

Normalization answers:

    What is the canonical representation of that observation?

Telemetry answers:

    What does the collected evidence tell the cloud engineer?

This layer combines:

- resources
- relationships
- metrics
- logs
- traces
- events
- provider health
- collector health

into higher-level operational signals.

Examples:

    database connection usage is near capacity

    application error rate increased after a deployment

    the same trace contains failures across AWS and Google Cloud

    a resource became unhealthy shortly after a configuration change

    twenty-three compute instances have no recent telemetry

    a downstream database is the likely source of elevated API latency

Telemetry must preserve provenance. A metric collected from AWS CloudWatch
must remain distinguishable from a metric derived by OSHA from inventory,
logs, traces, or other observations.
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


def _as_utc(
    name: str,
    value: datetime,
) -> datetime:
    """Normalize a timezone-aware timestamp."""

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


def _require_text(
    name: str,
    value: str,
) -> str:
    """Normalize required text."""

    result = value.strip()

    if not result:
        raise ValueError(
            f"{name} must not be empty"
        )

    return result


def _optional_text(
    value: str | None,
) -> str | None:
    """Normalize optional text."""

    if value is None:
        return None

    result = value.strip()

    return (
        result
        if result
        else None
    )


def _freeze_mapping(
    value: Mapping[str, Any] | None,
) -> Mapping[str, Any]:
    """Return immutable shallow mapping."""

    return MappingProxyType(
        dict(
            value
            or {}
        )
    )


# ---------------------------------------------------------------------------
# Provenance
# ---------------------------------------------------------------------------

class TelemetryProvenance(StrEnum):
    """Origin of a telemetry observation."""

    PROVIDER = "provider"

    DERIVED = "derived"

    COLLECTOR = "collector"

    CORRELATED = "correlated"

    SYNTHETIC = "synthetic"


# ---------------------------------------------------------------------------
# Signal type
# ---------------------------------------------------------------------------

class TelemetrySignalType(StrEnum):
    """Underlying canonical signal."""

    RESOURCE = "resource"

    RELATIONSHIP = "relationship"

    METRIC = "metric"

    LOG = "log"

    TRACE = "trace"

    SPAN = "span"

    EVENT = "event"

    HEALTH = "health"

    COLLECTOR = "collector"


# ---------------------------------------------------------------------------
# Severity
# ---------------------------------------------------------------------------

class TelemetrySeverity(StrEnum):
    """Operational significance."""

    INFO = "info"

    LOW = "low"

    MEDIUM = "medium"

    HIGH = "high"

    CRITICAL = "critical"

    UNKNOWN = "unknown"


# ---------------------------------------------------------------------------
# Confidence
# ---------------------------------------------------------------------------

class TelemetryConfidence(StrEnum):
    """Confidence in an inferred telemetry conclusion."""

    VERY_LOW = "very_low"

    LOW = "low"

    MEDIUM = "medium"

    HIGH = "high"

    VERY_HIGH = "very_high"


# ---------------------------------------------------------------------------
# Signal status
# ---------------------------------------------------------------------------

class TelemetryStatus(StrEnum):
    """Lifecycle/status of an operational signal."""

    OPEN = "open"

    ACTIVE = "active"

    RESOLVED = "resolved"

    SUPPRESSED = "suppressed"

    UNKNOWN = "unknown"


# ---------------------------------------------------------------------------
# Operational category
# ---------------------------------------------------------------------------

class OperationalCategory(StrEnum):
    """High-level operational domain."""

    AVAILABILITY = "availability"

    PERFORMANCE = "performance"

    CAPACITY = "capacity"

    RELIABILITY = "reliability"

    DEPLOYMENT = "deployment"

    CONFIGURATION = "configuration"

    SECURITY = "security"

    IDENTITY = "identity"

    NETWORK = "network"

    STORAGE = "storage"

    DATABASE = "database"

    COMPUTE = "compute"

    APPLICATION = "application"

    DEPENDENCY = "dependency"

    COST = "cost"

    COLLECTOR = "collector"

    UNKNOWN = "unknown"


# ---------------------------------------------------------------------------
# Evidence reference
# ---------------------------------------------------------------------------

@dataclass(
    frozen=True,
    slots=True,
    kw_only=True,
)
class TelemetryEvidence:
    """
    Reference to evidence supporting an operational conclusion.

    Evidence points at already-normalized data. It does not copy an entire
    log, span, event, or provider payload into the signal.
    """

    signal_type: TelemetrySignalType

    identifier: str

    timestamp: datetime | None = None

    resource_id: str | None = None

    provider: str | None = None

    summary: str | None = None

    attributes: Mapping[str, Any] = field(
        default_factory=lambda: MappingProxyType({})
    )

    def __post_init__(self) -> None:
        object.__setattr__(
            self,
            "identifier",
            _require_text(
                "identifier",
                self.identifier,
            ),
        )

        if self.timestamp is not None:
            object.__setattr__(
                self,
                "timestamp",
                _as_utc(
                    "timestamp",
                    self.timestamp,
                ),
            )

        for name in (
            "resource_id",
            "provider",
            "summary",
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
            _freeze_mapping(
                self.attributes
            ),
        )


# ---------------------------------------------------------------------------
# Time window
# ---------------------------------------------------------------------------

@dataclass(
    frozen=True,
    slots=True,
    kw_only=True,
)
class TelemetryWindow:
    """Analysis interval."""

    start: datetime

    end: datetime

    def __post_init__(self) -> None:
        object.__setattr__(
            self,
            "start",
            _as_utc(
                "start",
                self.start,
            ),
        )

        object.__setattr__(
            self,
            "end",
            _as_utc(
                "end",
                self.end,
            ),
        )

        if self.end < self.start:
            raise ValueError(
                "telemetry window end must "
                "not precede start"
            )

    @property
    def duration_seconds(
        self,
    ) -> float:
        """Return window length."""

        return (
            self.end
            - self.start
        ).total_seconds()

    def contains(
        self,
        value: datetime,
    ) -> bool:
        """Return whether timestamp belongs to window."""

        value = _as_utc(
            "value",
            value,
        )

        return (
            self.start
            <= value
            <= self.end
        )


# ---------------------------------------------------------------------------
# Operational signal
# ---------------------------------------------------------------------------

@dataclass(
    frozen=True,
    slots=True,
    kw_only=True,
)
class OperationalSignal:
    """
    Provider-neutral operational conclusion.

    An OperationalSignal is not raw telemetry. It is a conclusion derived
    from one or more pieces of normalized evidence.

    Example:

        title:
            "Database connections near capacity"

        summary:
            "orders-db reached 499 of 500 configured connections."

        evidence:
            metric observation
            database log
            trace latency
    """

    signal_id: str

    category: OperationalCategory

    severity: TelemetrySeverity

    confidence: TelemetryConfidence

    status: TelemetryStatus

    title: str

    summary: str

    first_seen: datetime

    last_seen: datetime

    resource_id: str | None = None

    related_resource_ids: tuple[
        str,
        ...
    ] = ()

    evidence: tuple[
        TelemetryEvidence,
        ...
    ] = ()

    provenance: TelemetryProvenance = (
        TelemetryProvenance.DERIVED
    )

    attributes: Mapping[str, Any] = field(
        default_factory=lambda: MappingProxyType({})
    )

    def __post_init__(self) -> None:
        for name in (
            "signal_id",
            "title",
            "summary",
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
            "first_seen",
            _as_utc(
                "first_seen",
                self.first_seen,
            ),
        )

        object.__setattr__(
            self,
            "last_seen",
            _as_utc(
                "last_seen",
                self.last_seen,
            ),
        )

        if self.last_seen < self.first_seen:
            raise ValueError(
                "last_seen must not precede first_seen"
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
            "related_resource_ids",
            tuple(
                dict.fromkeys(
                    identifier
                    for identifier
                    in self.related_resource_ids
                    if identifier
                )
            ),
        )

        object.__setattr__(
            self,
            "evidence",
            tuple(
                self.evidence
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
# Derived metric source
# ---------------------------------------------------------------------------

class DerivedMetricSource(StrEnum):
    """Canonical evidence used to generate a derived metric."""

    RESOURCE_INVENTORY = "resource_inventory"

    RELATIONSHIP_GRAPH = "relationship_graph"

    METRIC = "metric"

    LOG = "log"

    TRACE = "trace"

    EVENT = "event"

    HEALTH = "health"

    NORMALIZATION = "normalization"

    COLLECTOR = "collector"


@dataclass(
    frozen=True,
    slots=True,
    kw_only=True,
)
class DerivedMetricDefinition:
    """Definition of one platform-derived metric."""

    name: str

    unit: str

    source: DerivedMetricSource

    description: str

    attributes: Mapping[str, Any] = field(
        default_factory=lambda: MappingProxyType({})
    )

    def __post_init__(self) -> None:
        for name in (
            "name",
            "unit",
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
            "attributes",
            _freeze_mapping(
                self.attributes
            ),
        )


# ---------------------------------------------------------------------------
# Correlation
# ---------------------------------------------------------------------------

class CorrelationType(StrEnum):
    """Relationship between multiple pieces of telemetry evidence."""

    TRACE = "trace"

    RESOURCE = "resource"

    DEPENDENCY = "dependency"

    TEMPORAL = "temporal"

    DEPLOYMENT = "deployment"

    CONFIGURATION_CHANGE = "configuration_change"

    FAILURE_CHAIN = "failure_chain"

    SECURITY = "security"

    UNKNOWN = "unknown"


@dataclass(
    frozen=True,
    slots=True,
    kw_only=True,
)
class TelemetryCorrelation:
    """Detected relationship between telemetry observations."""

    correlation_id: str

    correlation_type: CorrelationType

    confidence: TelemetryConfidence

    window: TelemetryWindow

    evidence: tuple[
        TelemetryEvidence,
        ...
    ]

    resource_ids: tuple[
        str,
        ...
    ] = ()

    summary: str | None = None

    attributes: Mapping[str, Any] = field(
        default_factory=lambda: MappingProxyType({})
    )

    def __post_init__(self) -> None:
        object.__setattr__(
            self,
            "correlation_id",
            _require_text(
                "correlation_id",
                self.correlation_id,
            ),
        )

        object.__setattr__(
            self,
            "evidence",
            tuple(
                self.evidence
            ),
        )

        object.__setattr__(
            self,
            "resource_ids",
            tuple(
                dict.fromkeys(
                    identifier
                    for identifier
                    in self.resource_ids
                    if identifier
                )
            ),
        )

        object.__setattr__(
            self,
            "summary",
            _optional_text(
                self.summary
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
# Health state
# ---------------------------------------------------------------------------

class OperationalHealth(StrEnum):
    """Synthesized operational health."""

    HEALTHY = "healthy"

    DEGRADED = "degraded"

    UNHEALTHY = "unhealthy"

    CRITICAL = "critical"

    UNKNOWN = "unknown"


@dataclass(
    frozen=True,
    slots=True,
    kw_only=True,
)
class ResourceHealth:
    """Synthesized health for one cloud resource."""

    resource_id: str

    health: OperationalHealth

    confidence: TelemetryConfidence

    observed_at: datetime

    reasons: tuple[
        str,
        ...
    ] = ()

    evidence: tuple[
        TelemetryEvidence,
        ...
    ] = ()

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
            "observed_at",
            _as_utc(
                "observed_at",
                self.observed_at,
            ),
        )

        object.__setattr__(
            self,
            "reasons",
            tuple(
                dict.fromkeys(
                    reason.strip()
                    for reason
                    in self.reasons
                    if reason.strip()
                )
            ),
        )

        object.__setattr__(
            self,
            "evidence",
            tuple(
                self.evidence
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
# Incident
# ---------------------------------------------------------------------------

class IncidentStatus(StrEnum):
    """Operational incident lifecycle."""

    OPEN = "open"

    INVESTIGATING = "investigating"

    IDENTIFIED = "identified"

    MONITORING = "monitoring"

    RESOLVED = "resolved"

    UNKNOWN = "unknown"


@dataclass(
    frozen=True,
    slots=True,
    kw_only=True,
)
class TelemetryIncident:
    """
    Operational incident synthesized from one or more signals.

    This is intended to support a cloud engineer investigating a problem,
    not merely to act as an alert envelope.
    """

    incident_id: str

    title: str

    summary: str

    severity: TelemetrySeverity

    status: IncidentStatus

    confidence: TelemetryConfidence

    started_at: datetime

    updated_at: datetime

    primary_resource_id: str | None = None

    affected_resource_ids: tuple[
        str,
        ...
    ] = ()

    signals: tuple[
        OperationalSignal,
        ...
    ] = ()

    correlations: tuple[
        TelemetryCorrelation,
        ...
    ] = ()

    evidence: tuple[
        TelemetryEvidence,
        ...
    ] = ()

    probable_cause: str | None = None

    attributes: Mapping[str, Any] = field(
        default_factory=lambda: MappingProxyType({})
    )

    def __post_init__(self) -> None:
        for name in (
            "incident_id",
            "title",
            "summary",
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
            "started_at",
            _as_utc(
                "started_at",
                self.started_at,
            ),
        )

        object.__setattr__(
            self,
            "updated_at",
            _as_utc(
                "updated_at",
                self.updated_at,
            ),
        )

        if self.updated_at < self.started_at:
            raise ValueError(
                "updated_at must not precede started_at"
            )

        object.__setattr__(
            self,
            "primary_resource_id",
            _optional_text(
                self.primary_resource_id
            ),
        )

        object.__setattr__(
            self,
            "affected_resource_ids",
            tuple(
                dict.fromkeys(
                    identifier
                    for identifier
                    in self.affected_resource_ids
                    if identifier
                )
            ),
        )

        object.__setattr__(
            self,
            "signals",
            tuple(
                self.signals
            ),
        )

        object.__setattr__(
            self,
            "correlations",
            tuple(
                self.correlations
            ),
        )

        object.__setattr__(
            self,
            "evidence",
            tuple(
                self.evidence
            ),
        )

        object.__setattr__(
            self,
            "probable_cause",
            _optional_text(
                self.probable_cause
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
# Telemetry snapshot
# ---------------------------------------------------------------------------

@dataclass(
    frozen=True,
    slots=True,
    kw_only=True,
)
class TelemetrySnapshot:
    """Output of one telemetry-analysis pass."""

    window: TelemetryWindow

    signals: tuple[
        OperationalSignal,
        ...
    ] = ()

    correlations: tuple[
        TelemetryCorrelation,
        ...
    ] = ()

    health: tuple[
        ResourceHealth,
        ...
    ] = ()

    incidents: tuple[
        TelemetryIncident,
        ...
    ] = ()

    generated_at: datetime = field(
        default_factory=utc_now
    )

    attributes: Mapping[str, Any] = field(
        default_factory=lambda: MappingProxyType({})
    )

    def __post_init__(self) -> None:
        for name in (
            "signals",
            "correlations",
            "health",
            "incidents",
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
            "generated_at",
            _as_utc(
                "generated_at",
                self.generated_at,
            ),
        )

        object.__setattr__(
            self,
            "attributes",
            _freeze_mapping(
                self.attributes
            ),
        )

    def summary(
        self,
    ) -> dict[str, Any]:
        """Return safe telemetry summary."""

        health_counts: dict[
            str,
            int,
        ] = {}

        for item in self.health:
            health_counts[
                item.health.value
            ] = (
                health_counts.get(
                    item.health.value,
                    0,
                )
                + 1
            )

        severity_counts: dict[
            str,
            int,
        ] = {}

        for signal in self.signals:
            severity_counts[
                signal.severity.value
            ] = (
                severity_counts.get(
                    signal.severity.value,
                    0,
                )
                + 1
            )

        return {
            "window_start": (
                self.window.start.isoformat()
            ),
            "window_end": (
                self.window.end.isoformat()
            ),
            "signal_count": (
                len(
                    self.signals
                )
            ),
            "correlation_count": (
                len(
                    self.correlations
                )
            ),
            "health_count": (
                len(
                    self.health
                )
            ),
            "incident_count": (
                len(
                    self.incidents
                )
            ),
            "signals_by_severity": dict(
                sorted(
                    severity_counts.items()
                )
            ),
            "health": dict(
                sorted(
                    health_counts.items()
                )
            ),
            "generated_at": (
                self.generated_at.isoformat()
            ),
        }


# ---------------------------------------------------------------------------
# Public API
# ---------------------------------------------------------------------------

__all__ = [
    "CorrelationType",
    "DerivedMetricDefinition",
    "DerivedMetricSource",
    "IncidentStatus",
    "OperationalCategory",
    "OperationalHealth",
    "OperationalSignal",
    "ResourceHealth",
    "TelemetryConfidence",
    "TelemetryCorrelation",
    "TelemetryEvidence",
    "TelemetryIncident",
    "TelemetryProvenance",
    "TelemetrySeverity",
    "TelemetrySignalType",
    "TelemetrySnapshot",
    "TelemetryStatus",
    "TelemetryWindow",
    "utc_now",
]
