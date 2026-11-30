"""
Incident synthesis for the OSHA multi-cloud monitor.

This module combines:

- synthesized resource health
- topology-derived fault-origin candidates
- topology blast radius
- telemetry correlations
- referenced logs, spans, traces, events, metrics, and health evidence

into engineer-facing operational incidents.

An incident should answer:

- what is happening?
- when did it start?
- which resources are affected?
- which resource is the probable origin?
- what evidence supports that conclusion?
- how confident is the conclusion?
- does the impact cross cloud providers?
- what changed before the failure?
- is the incident still active?

Important distinction:

    affected resource != probable cause

For example:

    checkout-api          degraded
    checkout-handler      unhealthy
    payment-service       unhealthy
    orders-db             critical

If topology shows:

    checkout-api
        -> checkout-handler
        -> payment-service
        -> orders-db

then orders-db may be ranked as the probable origin while the other resources
are listed as affected.

This module does not claim certainty from temporal correlation alone.
Probable causes remain explicitly probabilistic.

Security boundary:

Incidents retain short evidence summaries and references to canonical
telemetry. They do not duplicate complete log bodies, stack traces, raw event
payloads, trace documents, credentials, provider responses, or customer data.
"""

from __future__ import annotations

import hashlib
from collections import Counter, defaultdict
from collections.abc import (
    Iterable,
    Mapping,
    Sequence,
)
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from types import MappingProxyType
from typing import Any

from .health import (
    HealthResult,
)
from .models import (
    CorrelationType,
    IncidentStatus,
    OperationalCategory,
    OperationalHealth,
    OperationalSignal,
    ResourceHealth,
    TelemetryConfidence,
    TelemetryCorrelation,
    TelemetryEvidence,
    TelemetryIncident,
    TelemetryProvenance,
    TelemetrySeverity,
    TelemetrySignalType,
    TelemetryStatus,
)
from .topology import (
    BlastRadius,
    FaultOriginCandidate,
    TopologyAnalysis,
    TopologyImpact,
    TopologyImpactType,
)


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
    """Normalize timezone-aware datetime."""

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


def _optional_text(
    value: Any,
) -> str | None:
    """Normalize enum or text value."""

    if value is None:
        return None

    raw = getattr(
        value,
        "value",
        value,
    )

    text = str(
        raw
    ).strip()

    return text if text else None


def _freeze_mapping(
    values: Mapping[str, Any] | None,
) -> Mapping[str, Any]:
    """Return immutable shallow mapping."""

    return MappingProxyType(
        dict(
            values
            or {}
        )
    )


def _deduplicate(
    values: Iterable[str],
) -> tuple[str, ...]:
    """Return ordered unique non-empty strings."""

    return tuple(
        dict.fromkeys(
            value
            for value
            in values
            if value
        )
    )


def _confidence_rank(
    value: TelemetryConfidence,
) -> int:
    """Return sortable confidence rank."""

    return {
        TelemetryConfidence.VERY_LOW: 0,
        TelemetryConfidence.LOW: 1,
        TelemetryConfidence.MEDIUM: 2,
        TelemetryConfidence.HIGH: 3,
        TelemetryConfidence.VERY_HIGH: 4,
    }[
        value
    ]


def _severity_rank(
    value: TelemetrySeverity,
) -> int:
    """Return sortable severity rank."""

    return {
        TelemetrySeverity.UNKNOWN: 0,
        TelemetrySeverity.INFO: 1,
        TelemetrySeverity.LOW: 2,
        TelemetrySeverity.MEDIUM: 3,
        TelemetrySeverity.HIGH: 4,
        TelemetrySeverity.CRITICAL: 5,
    }[
        value
    ]


def _health_rank(
    value: OperationalHealth,
) -> int:
    """Return sortable operational-health rank."""

    return {
        OperationalHealth.UNKNOWN: 0,
        OperationalHealth.HEALTHY: 1,
        OperationalHealth.DEGRADED: 2,
        OperationalHealth.UNHEALTHY: 3,
        OperationalHealth.CRITICAL: 4,
    }[
        value
    ]


def _health_severity(
    health: OperationalHealth,
) -> TelemetrySeverity:
    """Map operational health to incident severity."""

    return {
        OperationalHealth.HEALTHY:
            TelemetrySeverity.INFO,
        OperationalHealth.DEGRADED:
            TelemetrySeverity.MEDIUM,
        OperationalHealth.UNHEALTHY:
            TelemetrySeverity.HIGH,
        OperationalHealth.CRITICAL:
            TelemetrySeverity.CRITICAL,
        OperationalHealth.UNKNOWN:
            TelemetrySeverity.UNKNOWN,
    }[
        health
    ]


def _incident_id(
    origin_resource_id: str,
    started_at: datetime,
    affected_resource_ids: Sequence[str],
) -> str:
    """Return deterministic incident identifier."""

    material = (
        origin_resource_id
        + "|"
        + started_at.astimezone(
            timezone.utc
        ).replace(
            second=0,
            microsecond=0,
        ).isoformat()
        + "|"
        + "|".join(
            sorted(
                affected_resource_ids
            )
        )
    )

    return (
        "incident:"
        + hashlib.sha256(
            material.encode(
                "utf-8"
            )
        ).hexdigest()[
            :32
        ]
    )


def _signal_id(
    resource_id: str,
    observed_at: datetime,
) -> str:
    """Return deterministic health signal identifier."""

    material = (
        resource_id
        + "|"
        + observed_at.isoformat()
    )

    return (
        "signal:"
        + hashlib.sha256(
            material.encode(
                "utf-8"
            )
        ).hexdigest()[
            :32
        ]
    )


# ---------------------------------------------------------------------------
# Policy
# ---------------------------------------------------------------------------

@dataclass(
    frozen=True,
    slots=True,
    kw_only=True,
)
class IncidentPolicy:
    """Controls incident synthesis and grouping."""

    minimum_origin_health: frozenset[
        OperationalHealth
    ] = field(
        default_factory=lambda: frozenset(
            {
                OperationalHealth.UNHEALTHY,
                OperationalHealth.CRITICAL,
            }
        )
    )

    minimum_origin_confidence: TelemetryConfidence = (
        TelemetryConfidence.MEDIUM
    )

    include_degraded_affected_resources: bool = True

    include_unknown_affected_resources: bool = False

    grouping_window_seconds: float = 900.0

    resolution_grace_seconds: float = 900.0

    maximum_incidents: int = 1_000

    maximum_affected_resources: int = 1_000

    maximum_signals: int = 100

    maximum_correlations: int = 100

    maximum_evidence: int = 200

    maximum_timeline_entries: int = 100

    critical_affected_resource_count: int = 20

    high_affected_resource_count: int = 5

    cross_provider_severity_bonus: bool = True

    title_prefix: str = "Operational degradation"

    def __post_init__(self) -> None:
        if (
            self.grouping_window_seconds
            < 0
        ):
            raise ValueError(
                "grouping_window_seconds must "
                "not be negative"
            )

        if (
            self.resolution_grace_seconds
            < 0
        ):
            raise ValueError(
                "resolution_grace_seconds must "
                "not be negative"
            )

        for name in (
            "maximum_incidents",
            "maximum_affected_resources",
            "maximum_signals",
            "maximum_correlations",
            "maximum_evidence",
            "maximum_timeline_entries",
            "critical_affected_resource_count",
            "high_affected_resource_count",
        ):
            if getattr(
                self,
                name,
            ) <= 0:
                raise ValueError(
                    f"{name} must be positive"
                )

        if (
            self.high_affected_resource_count
            > self.critical_affected_resource_count
        ):
            raise ValueError(
                "high_affected_resource_count "
                "must not exceed "
                "critical_affected_resource_count"
            )

        object.__setattr__(
            self,
            "title_prefix",
            self.title_prefix.strip()
            or "Operational degradation",
        )


# ---------------------------------------------------------------------------
# Timeline
# ---------------------------------------------------------------------------

@dataclass(
    frozen=True,
    slots=True,
    kw_only=True,
)
class IncidentTimelineEntry:
    """One ordered incident timeline item."""

    timestamp: datetime

    signal_type: TelemetrySignalType

    identifier: str

    summary: str

    resource_id: str | None = None

    provider: str | None = None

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

        for name in (
            "identifier",
            "summary",
        ):
            value = str(
                getattr(
                    self,
                    name,
                )
            ).strip()

            if not value:
                raise ValueError(
                    f"{name} must not be empty"
                )

            object.__setattr__(
                self,
                name,
                value,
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
            "provider",
            _optional_text(
                self.provider
            ),
        )

        object.__setattr__(
            self,
            "attributes",
            _freeze_mapping(
                self.attributes
            ),
        )


@dataclass(
    frozen=True,
    slots=True,
    kw_only=True,
)
class IncidentAnalysis:
    """Engineer-facing incident plus its ordered timeline."""

    incident: TelemetryIncident

    origin: FaultOriginCandidate

    blast_radius: BlastRadius | None = None

    impacts: tuple[
        TopologyImpact,
        ...
    ] = ()

    timeline: tuple[
        IncidentTimelineEntry,
        ...
    ] = ()

    providers: tuple[
        str,
        ...
    ] = ()

    generated_at: datetime = field(
        default_factory=utc_now
    )

    attributes: Mapping[str, Any] = field(
        default_factory=lambda: MappingProxyType({})
    )

    def __post_init__(self) -> None:
        object.__setattr__(
            self,
            "impacts",
            tuple(
                self.impacts
            ),
        )

        object.__setattr__(
            self,
            "timeline",
            tuple(
                sorted(
                    self.timeline,
                    key=lambda item: (
                        item.timestamp,
                        item.identifier,
                    ),
                )
            ),
        )

        object.__setattr__(
            self,
            "providers",
            _deduplicate(
                self.providers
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


# ---------------------------------------------------------------------------
# Indexes
# ---------------------------------------------------------------------------

def _health_index(
    health: HealthResult,
) -> Mapping[str, ResourceHealth]:
    """Index resource health."""

    return MappingProxyType(
        {
            item.resource_id:
                item
            for item
            in health.resources
        }
    )


def _blast_radius_index(
    topology: TopologyAnalysis,
) -> Mapping[str, BlastRadius]:
    """Index blast radii by origin."""

    return MappingProxyType(
        {
            item.origin_resource_id:
                item
            for item
            in topology.blast_radii
        }
    )


def _impacts_by_origin(
    topology: TopologyAnalysis,
) -> Mapping[
    str,
    tuple[
        TopologyImpact,
        ...
    ],
]:
    """Index topology impacts by origin."""

    result: defaultdict[
        str,
        list[
            TopologyImpact
        ],
    ] = defaultdict(
        list
    )

    for impact in topology.impacts:
        result[
            impact.origin_resource_id
        ].append(
            impact
        )

    return MappingProxyType(
        {
            key: tuple(
                sorted(
                    value,
                    key=lambda item: (
                        item.distance,
                        item.resource_id,
                    ),
                )
            )
            for key, value
            in result.items()
        }
    )


def _correlations_by_resource(
    correlations: Sequence[
        TelemetryCorrelation
    ],
) -> Mapping[
    str,
    tuple[
        TelemetryCorrelation,
        ...
    ],
]:
    """Index correlations by participating resource."""

    result: defaultdict[
        str,
        list[
            TelemetryCorrelation
        ],
    ] = defaultdict(
        list
    )

    for correlation in correlations:
        for resource_id in (
            correlation.resource_ids
        ):
            result[
                resource_id
            ].append(
                correlation
            )

    return MappingProxyType(
        {
            key: tuple(
                value
            )
            for key, value
            in result.items()
        }
    )


# ---------------------------------------------------------------------------
# Health signals
# ---------------------------------------------------------------------------

def health_to_signal(
    resource_health: ResourceHealth,
    *,
    related_resource_ids: Sequence[str] = (),
) -> OperationalSignal:
    """Convert synthesized resource health into an operational signal."""

    severity = _health_severity(
        resource_health.health
    )

    title = (
        f"Resource {resource_health.health.value}: "
        f"{resource_health.resource_id}"
    )

    summary = (
        "; ".join(
            resource_health.reasons
        )
        if resource_health.reasons
        else (
            "Resource health was synthesized "
            "from available telemetry."
        )
    )

    return OperationalSignal(
        signal_id=_signal_id(
            resource_health.resource_id,
            resource_health.observed_at,
        ),
        category=(
            OperationalCategory.AVAILABILITY
        ),
        severity=severity,
        confidence=(
            resource_health.confidence
        ),
        status=(
            TelemetryStatus.ACTIVE
            if resource_health.health
            in {
                OperationalHealth.DEGRADED,
                OperationalHealth.UNHEALTHY,
                OperationalHealth.CRITICAL,
            }
            else TelemetryStatus.RESOLVED
            if resource_health.health
            == OperationalHealth.HEALTHY
            else TelemetryStatus.UNKNOWN
        ),
        title=title,
        summary=summary,
        first_seen=(
            resource_health.observed_at
        ),
        last_seen=(
            resource_health.observed_at
        ),
        resource_id=(
            resource_health.resource_id
        ),
        related_resource_ids=tuple(
            related_resource_ids
        ),
        evidence=(
            resource_health.evidence
        ),
        provenance=(
            TelemetryProvenance.DERIVED
        ),
        attributes={
            "health.state": (
                resource_health.health.value
            ),
            **dict(
                resource_health.attributes
            ),
        },
    )


# ---------------------------------------------------------------------------
# Incident time boundaries
# ---------------------------------------------------------------------------

def _evidence_timestamps(
    evidence: Iterable[
        TelemetryEvidence
    ],
) -> tuple[datetime, ...]:
    """Return evidence timestamps."""

    return tuple(
        item.timestamp
        for item
        in evidence
        if item.timestamp is not None
    )


def _incident_time_range(
    origin_health: ResourceHealth,
    correlations: Sequence[
        TelemetryCorrelation
    ],
    evidence: Sequence[
        TelemetryEvidence
    ],
) -> tuple[
    datetime,
    datetime,
]:
    """Calculate incident start and latest observation."""

    timestamps = list(
        _evidence_timestamps(
            evidence
        )
    )

    timestamps.append(
        origin_health.observed_at
    )

    for correlation in correlations:
        timestamps.extend(
            (
                correlation.window.start,
                correlation.window.end,
            )
        )

    return (
        min(
            timestamps
        ),
        max(
            timestamps
        ),
    )


# ---------------------------------------------------------------------------
# Affected resources
# ---------------------------------------------------------------------------

def _select_affected_resources(
    origin: FaultOriginCandidate,
    impacts: Sequence[
        TopologyImpact
    ],
    health_by_resource: Mapping[
        str,
        ResourceHealth
    ],
    *,
    policy: IncidentPolicy,
) -> tuple[str, ...]:
    """Select incident resources while respecting health and limits."""

    selected: list[str] = [
        origin.resource_id,
    ]

    allowed_health = {
        OperationalHealth.UNHEALTHY,
        OperationalHealth.CRITICAL,
    }

    if policy.include_degraded_affected_resources:
        allowed_health.add(
            OperationalHealth.DEGRADED
        )

    if policy.include_unknown_affected_resources:
        allowed_health.add(
            OperationalHealth.UNKNOWN
        )

    for impact in impacts:
        if (
            impact.resource_id
            == origin.resource_id
        ):
            continue

        current_health = (
            health_by_resource.get(
                impact.resource_id
            )
        )

        health_state = (
            current_health.health
            if current_health is not None
            else impact.health
        )

        if health_state not in allowed_health:
            continue

        selected.append(
            impact.resource_id
        )

        if (
            len(
                selected
            )
            >= policy.maximum_affected_resources
        ):
            break

    return _deduplicate(
        selected
    )


# ---------------------------------------------------------------------------
# Severity
# ---------------------------------------------------------------------------

def _incident_severity(
    origin: FaultOriginCandidate,
    affected_resource_ids: Sequence[str],
    health_by_resource: Mapping[
        str,
        ResourceHealth
    ],
    providers: Sequence[str],
    *,
    policy: IncidentPolicy,
) -> TelemetrySeverity:
    """Calculate incident severity from origin and impact."""

    severity = _health_severity(
        origin.health
    )

    affected_count = len(
        affected_resource_ids
    )

    if (
        affected_count
        >= policy.critical_affected_resource_count
    ):
        severity = (
            TelemetrySeverity.CRITICAL
        )

    elif (
        affected_count
        >= policy.high_affected_resource_count
        and _severity_rank(
            severity
        )
        < _severity_rank(
            TelemetrySeverity.HIGH
        )
    ):
        severity = (
            TelemetrySeverity.HIGH
        )

    critical_resources = sum(
        1
        for resource_id
        in affected_resource_ids
        if (
            resource_id
            in health_by_resource
            and health_by_resource[
                resource_id
            ].health
            == OperationalHealth.CRITICAL
        )
    )

    if (
        critical_resources >= 2
        and _severity_rank(
            severity
        )
        < _severity_rank(
            TelemetrySeverity.CRITICAL
        )
    ):
        severity = (
            TelemetrySeverity.CRITICAL
        )

    if (
        policy.cross_provider_severity_bonus
        and len(
            set(
                providers
            )
        )
        > 1
        and _severity_rank(
            severity
        )
        < _severity_rank(
            TelemetrySeverity.HIGH
        )
    ):
        severity = (
            TelemetrySeverity.HIGH
        )

    return severity


# ---------------------------------------------------------------------------
# Confidence
# ---------------------------------------------------------------------------

def _incident_confidence(
    origin: FaultOriginCandidate,
    correlations: Sequence[
        TelemetryCorrelation
    ],
    signals: Sequence[
        OperationalSignal
    ],
) -> TelemetryConfidence:
    """Calculate incident-level confidence."""

    ranks = [
        _confidence_rank(
            origin.confidence
        ),
    ]

    ranks.extend(
        _confidence_rank(
            item.confidence
        )
        for item
        in correlations
    )

    ranks.extend(
        _confidence_rank(
            item.confidence
        )
        for item
        in signals
    )

    independent_types = {
        item.correlation_type
        for item
        in correlations
    }

    evidence_count = (
        len(
            origin.evidence
        )
        + sum(
            len(
                item.evidence
            )
            for item
            in correlations
        )
        + sum(
            len(
                item.evidence
            )
            for item
            in signals
        )
    )

    base = max(
        ranks,
        default=1,
    )

    if (
        evidence_count >= 5
        and len(
            independent_types
        )
        >= 2
    ):
        base = min(
            4,
            base + 1,
        )

    return {
        0: TelemetryConfidence.VERY_LOW,
        1: TelemetryConfidence.LOW,
        2: TelemetryConfidence.MEDIUM,
        3: TelemetryConfidence.HIGH,
        4: TelemetryConfidence.VERY_HIGH,
    }[
        base
    ]


# ---------------------------------------------------------------------------
# Provider extraction
# ---------------------------------------------------------------------------

def _providers_for_resources(
    topology: TopologyAnalysis,
    resource_ids: Sequence[str],
) -> tuple[str, ...]:
    """Return cloud providers represented by affected resources."""

    providers: list[str] = []

    for resource_id in resource_ids:
        resource = topology.graph.resource(
            resource_id
        )

        if resource is None:
            continue

        if (
            resource.provider
            and resource.provider
            != "unknown"
        ):
            providers.append(
                resource.provider
            )

    return tuple(
        sorted(
            set(
                providers
            )
        )
    )


# ---------------------------------------------------------------------------
# Correlation selection
# ---------------------------------------------------------------------------

def _select_correlations(
    origin_resource_id: str,
    affected_resource_ids: Sequence[str],
    correlations_by_resource: Mapping[
        str,
        tuple[
            TelemetryCorrelation,
            ...
        ],
    ],
    *,
    policy: IncidentPolicy,
) -> tuple[
    TelemetryCorrelation,
    ...
]:
    """Select and deduplicate incident correlations."""

    selected: dict[
        str,
        TelemetryCorrelation,
    ] = {}

    resource_ids = (
        origin_resource_id,
        *affected_resource_ids,
    )

    for resource_id in resource_ids:
        for correlation in (
            correlations_by_resource.get(
                resource_id,
                (),
            )
        ):
            selected[
                correlation.correlation_id
            ] = correlation

    ranked = sorted(
        selected.values(),
        key=lambda item: (
            -_confidence_rank(
                item.confidence
            ),
            item.window.start,
            item.correlation_id,
        ),
    )

    return tuple(
        ranked[
            :policy.maximum_correlations
        ]
    )


# ---------------------------------------------------------------------------
# Evidence
# ---------------------------------------------------------------------------

def _collect_evidence(
    origin: FaultOriginCandidate,
    signals: Sequence[
        OperationalSignal
    ],
    correlations: Sequence[
        TelemetryCorrelation
    ],
    *,
    policy: IncidentPolicy,
) -> tuple[
    TelemetryEvidence,
    ...
]:
    """Collect and deduplicate incident evidence."""

    selected: dict[
        tuple[
            TelemetrySignalType,
            str,
        ],
        TelemetryEvidence,
    ] = {}

    for item in origin.evidence:
        selected[
            (
                item.signal_type,
                item.identifier,
            )
        ] = item

    for signal in signals:
        for item in signal.evidence:
            selected[
                (
                    item.signal_type,
                    item.identifier,
                )
            ] = item

    for correlation in correlations:
        for item in correlation.evidence:
            selected[
                (
                    item.signal_type,
                    item.identifier,
                )
            ] = item

    return tuple(
        sorted(
            selected.values(),
            key=lambda item: (
                item.timestamp
                or datetime.min.replace(
                    tzinfo=timezone.utc
                ),
                item.signal_type.value,
                item.identifier,
            ),
        )[
            :policy.maximum_evidence
        ]
    )


# ---------------------------------------------------------------------------
# Timeline
# ---------------------------------------------------------------------------

def _timeline(
    evidence: Sequence[
        TelemetryEvidence
    ],
    *,
    policy: IncidentPolicy,
) -> tuple[
    IncidentTimelineEntry,
    ...
]:
    """Build ordered incident timeline."""

    output: list[
        IncidentTimelineEntry
    ] = []

    for item in evidence:
        if item.timestamp is None:
            continue

        summary = (
            item.summary
            or (
                item.signal_type.value
                + " observation"
            )
        )

        output.append(
            IncidentTimelineEntry(
                timestamp=item.timestamp,
                signal_type=(
                    item.signal_type
                ),
                identifier=(
                    item.identifier
                ),
                summary=summary,
                resource_id=(
                    item.resource_id
                ),
                provider=item.provider,
                attributes=(
                    item.attributes
                ),
            )
        )

    return tuple(
        sorted(
            output,
            key=lambda item: (
                item.timestamp,
                item.identifier,
            ),
        )[
            :policy.maximum_timeline_entries
        ]
    )


# ---------------------------------------------------------------------------
# Presentation
# ---------------------------------------------------------------------------

def _resource_label(
    topology: TopologyAnalysis,
    resource_id: str,
) -> str:
    """Return safe topology resource label."""

    resource = topology.graph.resource(
        resource_id
    )

    if resource is None:
        return resource_id

    if (
        resource.name
        and resource.name
        != resource_id
    ):
        return (
            resource.name
            + " ("
            + resource_id
            + ")"
        )

    return resource_id


def _title(
    topology: TopologyAnalysis,
    origin: FaultOriginCandidate,
    affected_resource_ids: Sequence[str],
    *,
    policy: IncidentPolicy,
) -> str:
    """Build concise incident title."""

    origin_label = _resource_label(
        topology,
        origin.resource_id,
    )

    affected_count = max(
        0,
        len(
            affected_resource_ids
        )
        - 1,
    )

    if affected_count:
        return (
            f"{policy.title_prefix}: "
            f"{origin_label} affecting "
            f"{affected_count} dependent resource"
            + (
                ""
                if affected_count == 1
                else "s"
            )
        )

    return (
        f"{policy.title_prefix}: "
        f"{origin_label}"
    )


def _summary(
    topology: TopologyAnalysis,
    origin: FaultOriginCandidate,
    affected_resource_ids: Sequence[str],
    correlations: Sequence[
        TelemetryCorrelation
    ],
    providers: Sequence[str],
) -> str:
    """Build engineer-facing incident summary."""

    origin_label = _resource_label(
        topology,
        origin.resource_id,
    )

    affected_count = max(
        0,
        len(
            affected_resource_ids
        )
        - 1,
    )

    dependency_correlations = sum(
        1
        for item
        in correlations
        if item.correlation_type
        in {
            CorrelationType.DEPENDENCY,
            CorrelationType.FAILURE_CHAIN,
        }
    )

    change_correlations = sum(
        1
        for item
        in correlations
        if item.correlation_type
        in {
            CorrelationType.CONFIGURATION_CHANGE,
            CorrelationType.DEPLOYMENT,
        }
    )

    statements = [
        (
            f"{origin_label} is ranked as the probable "
            f"fault origin with {origin.confidence.value} confidence."
        ),
    ]

    if affected_count:
        statements.append(
            f"{affected_count} dependent resource"
            + (
                ""
                if affected_count == 1
                else "s"
            )
            + " appear affected."
        )

    if dependency_correlations:
        statements.append(
            f"{dependency_correlations} dependency or failure-chain "
            "correlation"
            + (
                ""
                if dependency_correlations == 1
                else "s"
            )
            + " support the topology assessment."
        )

    if change_correlations:
        statements.append(
            f"{change_correlations} configuration or deployment "
            "change correlation"
            + (
                ""
                if change_correlations == 1
                else "s"
            )
            + " preceded related failures."
        )

    if len(
        providers
    ) > 1:
        statements.append(
            "The incident crosses "
            + ", ".join(
                providers
            )
            + "."
        )

    return " ".join(
        statements
    )


def _probable_cause(
    topology: TopologyAnalysis,
    origin: FaultOriginCandidate,
) -> str:
    """Build probable-cause statement without claiming certainty."""

    label = _resource_label(
        topology,
        origin.resource_id,
    )

    supporting_reasons = (
        " ".join(
            origin.reasons[
                :3
            ]
        )
    )

    return (
        f"{label} is the highest-ranked probable origin. "
        f"{supporting_reasons}"
    ).strip()


# ---------------------------------------------------------------------------
# Status
# ---------------------------------------------------------------------------

def _incident_status(
    origin_health: ResourceHealth,
    affected_health: Sequence[
        ResourceHealth
    ],
    *,
    now: datetime,
    policy: IncidentPolicy,
) -> IncidentStatus:
    """Determine synthesized incident lifecycle status."""

    unhealthy_states = {
        OperationalHealth.DEGRADED,
        OperationalHealth.UNHEALTHY,
        OperationalHealth.CRITICAL,
    }

    if origin_health.health in unhealthy_states:
        return IncidentStatus.IDENTIFIED

    if any(
        item.health in unhealthy_states
        for item
        in affected_health
    ):
        return IncidentStatus.MONITORING

    latest_observation = max(
        (
            origin_health.observed_at,
            *(
                item.observed_at
                for item
                in affected_health
            ),
        )
    )

    if (
        now
        - latest_observation
        >= timedelta(
            seconds=(
                policy.resolution_grace_seconds
            )
        )
    ):
        return IncidentStatus.RESOLVED

    return IncidentStatus.MONITORING


# ---------------------------------------------------------------------------
# One incident
# ---------------------------------------------------------------------------

def synthesize_incident(
    origin: FaultOriginCandidate,
    topology: TopologyAnalysis,
    health: HealthResult,
    correlations: Sequence[
        TelemetryCorrelation
    ],
    *,
    policy: IncidentPolicy,
    now: datetime,
) -> IncidentAnalysis | None:
    """Synthesize one incident from one fault-origin candidate."""

    if (
        origin.health
        not in policy.minimum_origin_health
    ):
        return None

    if (
        _confidence_rank(
            origin.confidence
        )
        < _confidence_rank(
            policy.minimum_origin_confidence
        )
    ):
        return None

    health_by_resource = (
        _health_index(
            health
        )
    )

    origin_health = (
        health_by_resource.get(
            origin.resource_id
        )
    )

    if origin_health is None:
        return None

    impacts = (
        _impacts_by_origin(
            topology
        ).get(
            origin.resource_id,
            (),
        )
    )

    affected_resource_ids = (
        _select_affected_resources(
            origin,
            impacts,
            health_by_resource,
            policy=policy,
        )
    )

    selected_correlations = (
        _select_correlations(
            origin.resource_id,
            affected_resource_ids,
            _correlations_by_resource(
                correlations
            ),
            policy=policy,
        )
    )

    affected_health = tuple(
        health_by_resource[
            resource_id
        ]
        for resource_id
        in affected_resource_ids
        if (
            resource_id
            in health_by_resource
            and resource_id
            != origin.resource_id
        )
    )

    signals = tuple(
        health_to_signal(
            resource_health,
            related_resource_ids=tuple(
                resource_id
                for resource_id
                in affected_resource_ids
                if resource_id
                != resource_health.resource_id
            ),
        )
        for resource_health
        in (
            origin_health,
            *affected_health,
        )
    )[
        :policy.maximum_signals
    ]

    evidence = _collect_evidence(
        origin,
        signals,
        selected_correlations,
        policy=policy,
    )

    started_at, updated_at = (
        _incident_time_range(
            origin_health,
            selected_correlations,
            evidence,
        )
    )

    providers = _providers_for_resources(
        topology,
        affected_resource_ids,
    )

    severity = _incident_severity(
        origin,
        affected_resource_ids,
        health_by_resource,
        providers,
        policy=policy,
    )

    confidence = _incident_confidence(
        origin,
        selected_correlations,
        signals,
    )

    status = _incident_status(
        origin_health,
        affected_health,
        now=now,
        policy=policy,
    )

    blast_radius = (
        _blast_radius_index(
            topology
        ).get(
            origin.resource_id
        )
    )

    incident = TelemetryIncident(
        incident_id=_incident_id(
            origin.resource_id,
            started_at,
            affected_resource_ids,
        ),
        title=_title(
            topology,
            origin,
            affected_resource_ids,
            policy=policy,
        ),
        summary=_summary(
            topology,
            origin,
            affected_resource_ids,
            selected_correlations,
            providers,
        ),
        severity=severity,
        status=status,
        confidence=confidence,
        started_at=started_at,
        updated_at=updated_at,
        primary_resource_id=(
            origin.resource_id
        ),
        affected_resource_ids=(
            affected_resource_ids
        ),
        signals=signals,
        correlations=(
            selected_correlations
        ),
        evidence=evidence,
        probable_cause=(
            _probable_cause(
                topology,
                origin,
            )
        ),
        attributes={
            "incident.origin_score": (
                origin.score
            ),
            "incident.origin_health": (
                origin.health.value
            ),
            "incident.provider_count": (
                len(
                    providers
                )
            ),
            "incident.cross_provider": (
                len(
                    providers
                )
                > 1
            ),
            "incident.affected_count": (
                len(
                    affected_resource_ids
                )
            ),
            "incident.blast_radius_depth": (
                blast_radius.maximum_depth
                if blast_radius
                else 0
            ),
        },
    )

    return IncidentAnalysis(
        incident=incident,
        origin=origin,
        blast_radius=blast_radius,
        impacts=tuple(
            impacts
        ),
        timeline=_timeline(
            evidence,
            policy=policy,
        ),
        providers=providers,
        attributes={
            "selected_correlation_count": (
                len(
                    selected_correlations
                )
            ),
            "signal_count": len(
                signals
            ),
            "evidence_count": len(
                evidence
            ),
        },
    )


# ---------------------------------------------------------------------------
# Grouping and deduplication
# ---------------------------------------------------------------------------

def _incident_overlap(
    left: IncidentAnalysis,
    right: IncidentAnalysis,
    *,
    policy: IncidentPolicy,
) -> bool:
    """Return whether two synthesized incidents should be grouped."""

    left_resources = set(
        left.incident.affected_resource_ids
    )

    right_resources = set(
        right.incident.affected_resource_ids
    )

    if not (
        left_resources
        & right_resources
    ):
        return False

    delta = abs(
        (
            right.incident.started_at
            - left.incident.started_at
        ).total_seconds()
    )

    return (
        delta
        <= policy.grouping_window_seconds
    )


def _merge_incidents(
    primary: IncidentAnalysis,
    secondary: IncidentAnalysis,
    *,
    policy: IncidentPolicy,
) -> IncidentAnalysis:
    """Merge overlapping incidents while preserving the stronger origin."""

    primary_origin_rank = (
        primary.origin.score,
        _confidence_rank(
            primary.origin.confidence
        ),
    )

    secondary_origin_rank = (
        secondary.origin.score,
        _confidence_rank(
            secondary.origin.confidence
        ),
    )

    if (
        secondary_origin_rank
        > primary_origin_rank
    ):
        primary, secondary = (
            secondary,
            primary,
        )

    affected = _deduplicate(
        (
            *primary.incident.affected_resource_ids,
            *secondary.incident.affected_resource_ids,
        )
    )[
        :policy.maximum_affected_resources
    ]

    signals_by_id = {
        item.signal_id:
            item
        for item
        in (
            *primary.incident.signals,
            *secondary.incident.signals,
        )
    }

    correlations_by_id = {
        item.correlation_id:
            item
        for item
        in (
            *primary.incident.correlations,
            *secondary.incident.correlations,
        )
    }

    evidence_by_id = {
        (
            item.signal_type,
            item.identifier,
        ): item
        for item
        in (
            *primary.incident.evidence,
            *secondary.incident.evidence,
        )
    }

    signals = tuple(
        signals_by_id.values()
    )[
        :policy.maximum_signals
    ]

    correlations = tuple(
        correlations_by_id.values()
    )[
        :policy.maximum_correlations
    ]

    evidence = tuple(
        sorted(
            evidence_by_id.values(),
            key=lambda item: (
                item.timestamp
                or datetime.min.replace(
                    tzinfo=timezone.utc
                ),
                item.identifier,
            ),
        )
    )[
        :policy.maximum_evidence
    ]

    severity = max(
        (
            primary.incident.severity,
            secondary.incident.severity,
        ),
        key=_severity_rank,
    )

    confidence = max(
        (
            primary.incident.confidence,
            secondary.incident.confidence,
        ),
        key=_confidence_rank,
    )

    incident = TelemetryIncident(
        incident_id=_incident_id(
            primary.origin.resource_id,
            min(
                primary.incident.started_at,
                secondary.incident.started_at,
            ),
            affected,
        ),
        title=primary.incident.title,
        summary=(
            primary.incident.summary
            + " Related overlapping evidence was "
            "grouped into the same incident."
        ),
        severity=severity,
        status=primary.incident.status,
        confidence=confidence,
        started_at=min(
            primary.incident.started_at,
            secondary.incident.started_at,
        ),
        updated_at=max(
            primary.incident.updated_at,
            secondary.incident.updated_at,
        ),
        primary_resource_id=(
            primary.origin.resource_id
        ),
        affected_resource_ids=affected,
        signals=signals,
        correlations=correlations,
        evidence=evidence,
        probable_cause=(
            primary.incident.probable_cause
        ),
        attributes={
            **dict(
                primary.incident.attributes
            ),
            "incident.merged": True,
            "incident.merged_origin": (
                secondary.origin.resource_id
            ),
        },
    )

    timeline_by_id = {
        (
            item.signal_type,
            item.identifier,
        ): item
        for item
        in (
            *primary.timeline,
            *secondary.timeline,
        )
    }

    return IncidentAnalysis(
        incident=incident,
        origin=primary.origin,
        blast_radius=(
            primary.blast_radius
        ),
        impacts=_deduplicate_impacts(
            (
                *primary.impacts,
                *secondary.impacts,
            )
        ),
        timeline=tuple(
            sorted(
                timeline_by_id.values(),
                key=lambda item: (
                    item.timestamp,
                    item.identifier,
                ),
            )
        )[
            :policy.maximum_timeline_entries
        ],
        providers=tuple(
            sorted(
                set(
                    (
                        *primary.providers,
                        *secondary.providers,
                    )
                )
            )
        ),
        attributes={
            **dict(
                primary.attributes
            ),
            "incident.merged": True,
        },
    )


def _deduplicate_impacts(
    impacts: Iterable[
        TopologyImpact
    ],
) -> tuple[
    TopologyImpact,
    ...
]:
    """Deduplicate topology impacts."""

    selected: dict[
        tuple[
            str,
            str,
        ],
        TopologyImpact,
    ] = {}

    for item in impacts:
        key = (
            item.origin_resource_id,
            item.resource_id,
        )

        existing = selected.get(
            key
        )

        if (
            existing is None
            or item.distance
            < existing.distance
        ):
            selected[
                key
            ] = item

    return tuple(
        sorted(
            selected.values(),
            key=lambda item: (
                item.origin_resource_id,
                item.distance,
                item.resource_id,
            ),
        )
    )


# ---------------------------------------------------------------------------
# Result
# ---------------------------------------------------------------------------

@dataclass(
    frozen=True,
    slots=True,
    kw_only=True,
)
class IncidentResult:
    """Output of one incident-synthesis pass."""

    incidents: tuple[
        IncidentAnalysis,
        ...
    ]

    generated_at: datetime = field(
        default_factory=utc_now
    )

    by_status: Mapping[str, int] = field(
        default_factory=lambda: MappingProxyType({})
    )

    by_severity: Mapping[str, int] = field(
        default_factory=lambda: MappingProxyType({})
    )

    attributes: Mapping[str, Any] = field(
        default_factory=lambda: MappingProxyType({})
    )

    def __post_init__(self) -> None:
        object.__setattr__(
            self,
            "incidents",
            tuple(
                self.incidents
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

        status_counts = (
            dict(
                self.by_status
            )
            if self.by_status
            else dict(
                Counter(
                    item.incident.status.value
                    for item
                    in self.incidents
                )
            )
        )

        severity_counts = (
            dict(
                self.by_severity
            )
            if self.by_severity
            else dict(
                Counter(
                    item.incident.severity.value
                    for item
                    in self.incidents
                )
            )
        )

        object.__setattr__(
            self,
            "by_status",
            MappingProxyType(
                status_counts
            ),
        )

        object.__setattr__(
            self,
            "by_severity",
            MappingProxyType(
                severity_counts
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
        """Return safe incident summary."""

        return {
            "incident_count": len(
                self.incidents
            ),
            "by_status": dict(
                sorted(
                    self.by_status.items()
                )
            ),
            "by_severity": dict(
                sorted(
                    self.by_severity.items()
                )
            ),
            "generated_at": (
                self.generated_at.isoformat()
            ),
        }


# ---------------------------------------------------------------------------
# Pipeline
# ---------------------------------------------------------------------------

def synthesize_incidents(
    topology: TopologyAnalysis,
    health: HealthResult,
    *,
    correlations: Sequence[
        TelemetryCorrelation
    ] = (),
    policy: IncidentPolicy | None = None,
    now: datetime | None = None,
) -> IncidentResult:
    """Synthesize operational incidents."""

    policy = (
        policy
        or IncidentPolicy()
    )

    now = (
        _as_utc(
            "now",
            now,
        )
        if now is not None
        else utc_now()
    )

    candidates: list[
        IncidentAnalysis
    ] = []

    for origin in (
        topology.fault_origins
    ):
        incident = synthesize_incident(
            origin,
            topology,
            health,
            correlations,
            policy=policy,
            now=now,
        )

        if incident is not None:
            candidates.append(
                incident
            )

        if (
            len(
                candidates
            )
            >= policy.maximum_incidents
        ):
            break

    candidates.sort(
        key=lambda item: (
            -_severity_rank(
                item.incident.severity
            ),
            -_confidence_rank(
                item.incident.confidence
            ),
            item.incident.started_at,
            item.incident.incident_id,
        )
    )

    merged: list[
        IncidentAnalysis
    ] = []

    for candidate in candidates:
        merge_index: int | None = None

        for index, existing in enumerate(
            merged
        ):
            if _incident_overlap(
                existing,
                candidate,
                policy=policy,
            ):
                merge_index = index
                break

        if merge_index is None:
            merged.append(
                candidate
            )

        else:
            merged[
                merge_index
            ] = _merge_incidents(
                merged[
                    merge_index
                ],
                candidate,
                policy=policy,
            )

    merged.sort(
        key=lambda item: (
            -_severity_rank(
                item.incident.severity
            ),
            -_confidence_rank(
                item.incident.confidence
            ),
            item.incident.started_at,
        )
    )

    return IncidentResult(
        incidents=tuple(
            merged[
                :policy.maximum_incidents
            ]
        ),
        generated_at=now,
        attributes={
            "fault_origin_count": len(
                topology.fault_origins
            ),
            "candidate_count": len(
                candidates
            ),
            "merged_count": (
                len(
                    candidates
                )
                - len(
                    merged
                )
            ),
            "correlation_count": len(
                correlations
            ),
        },
    )


def incidents_only(
    result: IncidentResult,
) -> tuple[
    TelemetryIncident,
    ...
]:
    """Return canonical incident models only."""

    return tuple(
        item.incident
        for item
        in result.incidents
    )


def incident_by_id(
    result: IncidentResult,
    incident_id: str,
) -> IncidentAnalysis | None:
    """Find one incident by identifier."""

    for item in result.incidents:
        if (
            item.incident.incident_id
            == incident_id
        ):
            return item

    return None


# ---------------------------------------------------------------------------
# Public API
# ---------------------------------------------------------------------------

__all__ = [
    "IncidentAnalysis",
    "IncidentPolicy",
    "IncidentResult",
    "IncidentTimelineEntry",
    "health_to_signal",
    "incident_by_id",
    "incidents_only",
    "synthesize_incident",
    "synthesize_incidents",
    "utc_now",
]
