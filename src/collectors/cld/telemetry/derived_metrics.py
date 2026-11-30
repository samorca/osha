"""
Platform-derived metrics for the OSHA multi-cloud monitor.

This module converts canonical collected evidence into derived
MetricNormalizationInput records.

It does not call AWS CloudWatch, Azure Monitor, Google Cloud Monitoring,
IBM Cloud Monitoring, OpenStack telemetry, or another provider API.

Examples:

    inventory.resources.total
    inventory.resources.by_kind
    inventory.resources.unhealthy
    inventory.relationships.total

    telemetry.logs.total
    telemetry.logs.errors
    telemetry.spans.total
    telemetry.spans.errors
    telemetry.traces.total
    telemetry.events.total
    telemetry.events.failures

    security.resources.public
    security.identity.users_without_mfa

    collector.records.dropped
    collector.references.unresolved
    collector.normalization.warnings

Boundary:

Provider metric:

    AWS/EC2 CPUUtilization

        ->
    compute.cpu.utilization

Derived metric:

    normalized EC2 resource inventory

        ->
    inventory.compute.instances.total

Derived metrics always include:

    metric.source = derived
    derived.from = <canonical evidence source>

They must never be represented as native AWS, Azure, Google Cloud, IBM Cloud,
or OpenStack metrics.

Collection-level metrics require an anchor resource ID. A typical anchor is
a canonical provider account, subscription, project, organization, tenant,
or collection resource.

Per-resource derived metrics use the resource's canonical resource ID.
"""

from __future__ import annotations

import math
from collections import Counter
from collections.abc import (
    Iterable,
    Mapping,
    Sequence,
)
from dataclasses import dataclass, field
from datetime import datetime, timezone
from enum import StrEnum
from types import MappingProxyType
from typing import Any

from ..normalization.metrics import (
    MetricNormalizationInput,
)
from ..normalization.pipeline import (
    NormalizationPipelineResult,
)
from .models import (
    DerivedMetricSource,
    TelemetryProvenance,
    TelemetryWindow,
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


def _optional_text(
    value: Any,
) -> str | None:
    """Normalize optional text."""

    if value is None:
        return None

    text = str(
        value
    ).strip()

    return text if text else None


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


def _enum_value(
    value: Any,
) -> str | None:
    """Return enum value or normalized text."""

    if value is None:
        return None

    enum_value = getattr(
        value,
        "value",
        value,
    )

    return _optional_text(
        enum_value
    )


def _attribute(
    value: Any,
    name: str,
    default: Any = None,
) -> Any:
    """Safely retrieve an attribute."""

    return getattr(
        value,
        name,
        default,
    )


def _resource_id(
    resource: Any,
) -> str | None:
    """Return canonical resource identifier."""

    return _optional_text(
        _attribute(
            resource,
            "resource_id",
        )
    )


def _resource_kind(
    resource: Any,
) -> str:
    """Return normalized resource kind."""

    return (
        _enum_value(
            _attribute(
                resource,
                "kind",
            )
        )
        or "unknown"
    )


def _resource_provider(
    resource: Any,
) -> str | None:
    """Return resource provider."""

    provider = _attribute(
        resource,
        "provider",
    )

    return _enum_value(
        provider
    )


def _resource_attributes(
    resource: Any,
) -> Mapping[str, Any]:
    """Return resource attributes."""

    attributes = _attribute(
        resource,
        "attributes",
        {},
    )

    return (
        attributes
        if isinstance(
            attributes,
            Mapping,
        )
        else {}
    )


def _resource_tags(
    resource: Any,
) -> Mapping[str, Any]:
    """Return resource tags."""

    tags = _attribute(
        resource,
        "tags",
        {},
    )

    return (
        tags
        if isinstance(
            tags,
            Mapping,
        )
        else {}
    )


def _resource_state(
    resource: Any,
) -> str | None:
    """Return normalized resource state."""

    return _enum_value(
        _attribute(
            resource,
            "state",
        )
    )


def _resource_health(
    resource: Any,
) -> str | None:
    """Return normalized resource health."""

    health = _attribute(
        resource,
        "health",
        None,
    )

    if health is None:
        health = _attribute(
            resource,
            "health_status",
            None,
        )

    return _enum_value(
        health
    )


def _log_severity(
    record: Any,
) -> str:
    """Return normalized log severity."""

    for name in (
        "severity_class",
        "severity_text",
        "severity",
    ):
        value = _enum_value(
            _attribute(
                record,
                name,
            )
        )

        if value:
            return value.lower()

    return "unknown"


def _span_status(
    span: Any,
) -> str:
    """Return normalized span status."""

    for name in (
        "status_code",
        "status",
    ):
        value = _enum_value(
            _attribute(
                span,
                name,
            )
        )

        if value:
            return value.lower()

    return "unset"


def _event_outcome(
    event: Any,
) -> str:
    """Return normalized event outcome."""

    value = _enum_value(
        _attribute(
            event,
            "outcome",
        )
    )

    return (
        value.lower()
        if value
        else "unknown"
    )


def _event_category(
    event: Any,
) -> str:
    """Return normalized event category."""

    value = _enum_value(
        _attribute(
            event,
            "category",
        )
    )

    return (
        value.lower()
        if value
        else "unknown"
    )


def _metric_timestamp(
    window: TelemetryWindow | None,
    observed_at: datetime | None,
) -> datetime:
    """Select timestamp for derived metric."""

    if observed_at is not None:
        return _as_utc(
            "observed_at",
            observed_at,
        )

    if window is not None:
        return window.end

    return utc_now()


# ---------------------------------------------------------------------------
# Derived metric family
# ---------------------------------------------------------------------------

class DerivedMetricFamily(StrEnum):
    """Platform-derived metric family."""

    INVENTORY = "inventory"

    RELATIONSHIPS = "relationships"

    LOGS = "logs"

    TRACES = "traces"

    EVENTS = "events"

    SECURITY = "security"

    COLLECTOR = "collector"

    RESOURCE = "resource"


# ---------------------------------------------------------------------------
# Boundary policy
# ---------------------------------------------------------------------------

@dataclass(
    frozen=True,
    slots=True,
    kw_only=True,
)
class DerivedMetricPolicy:
    """Controls which derived metrics are emitted."""

    include_inventory: bool = True

    include_relationships: bool = True

    include_logs: bool = True

    include_traces: bool = True

    include_events: bool = True

    include_security: bool = True

    include_collector: bool = True

    include_per_kind_counts: bool = True

    include_per_provider_counts: bool = True

    include_per_resource_log_counts: bool = True

    include_per_resource_span_counts: bool = True

    include_per_resource_event_counts: bool = True

    include_resource_capacity_attributes: bool = True

    maximum_dimensions: int = 20

    maximum_attribute_count: int = 50

    maximum_kind_series: int = 250

    maximum_provider_series: int = 32

    maximum_resource_series: int = 20_000

    public_attribute_names: tuple[
        str,
        ...
    ] = (
        "public",
        "is_public",
        "publicly_accessible",
        "aws.publicly_accessible",
        "network.public",
        "internet_accessible",
    )

    mfa_attribute_names: tuple[
        str,
        ...
    ] = (
        "mfa_active",
        "aws.mfa_active",
        "identity.mfa_enabled",
        "mfa_enabled",
    )

    capacity_attribute_rules: Mapping[
        str,
        tuple[
            str,
            str,
        ],
    ] = field(
        default_factory=lambda: MappingProxyType(
            {
                "aws.desired_capacity": (
                    "compute.capacity.desired",
                    "{instance}",
                ),
                "aws.min_size": (
                    "compute.capacity.minimum",
                    "{instance}",
                ),
                "aws.max_size": (
                    "compute.capacity.maximum",
                    "{instance}",
                ),
                "aws.allocated_storage_gib": (
                    "storage.allocated",
                    "GiBy",
                ),
                "aws.size_gib": (
                    "storage.size",
                    "GiBy",
                ),
                "aws.backup_retention_period": (
                    "backup.retention",
                    "d",
                ),
                "aws.item_count": (
                    "database.items",
                    "{item}",
                ),
                "aws.table_size_bytes": (
                    "database.storage.size",
                    "By",
                ),
                "aws.approximate_messages": (
                    "queue.messages.approximate",
                    "{message}",
                ),
                "aws.cache_node_count": (
                    "database.cache.nodes",
                    "{node}",
                ),
            }
        )
    )

    def __post_init__(self) -> None:
        for name in (
            "maximum_dimensions",
            "maximum_attribute_count",
            "maximum_kind_series",
            "maximum_provider_series",
            "maximum_resource_series",
        ):
            if getattr(
                self,
                name,
            ) <= 0:
                raise ValueError(
                    f"{name} must be positive"
                )

        object.__setattr__(
            self,
            "public_attribute_names",
            tuple(
                dict.fromkeys(
                    self.public_attribute_names
                )
            ),
        )

        object.__setattr__(
            self,
            "mfa_attribute_names",
            tuple(
                dict.fromkeys(
                    self.mfa_attribute_names
                )
            ),
        )

        object.__setattr__(
            self,
            "capacity_attribute_rules",
            _freeze_mapping(
                self.capacity_attribute_rules
            ),
        )


# ---------------------------------------------------------------------------
# Result
# ---------------------------------------------------------------------------

@dataclass(
    frozen=True,
    slots=True,
    kw_only=True,
)
class DerivedMetricResult:
    """Output of one derived metric pass."""

    metrics: tuple[
        MetricNormalizationInput,
        ...
    ]

    generated_at: datetime

    source_counts: Mapping[str, int] = field(
        default_factory=lambda: MappingProxyType({})
    )

    skipped_count: int = 0

    attributes: Mapping[str, Any] = field(
        default_factory=lambda: MappingProxyType({})
    )

    def __post_init__(self) -> None:
        object.__setattr__(
            self,
            "metrics",
            tuple(
                self.metrics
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
            "source_counts",
            MappingProxyType(
                {
                    str(
                        key
                    ): int(
                        value
                    )
                    for key, value
                    in self.source_counts.items()
                }
            ),
        )

        if self.skipped_count < 0:
            raise ValueError(
                "skipped_count must not be negative"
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
        """Return safe derived metric summary."""

        return {
            "metric_count": len(
                self.metrics
            ),
            "skipped_count": (
                self.skipped_count
            ),
            "source_counts": dict(
                self.source_counts
            ),
            "generated_at": (
                self.generated_at.isoformat()
            ),
        }


# ---------------------------------------------------------------------------
# Emitter
# ---------------------------------------------------------------------------

class _DerivedMetricEmitter:
    """Internal bounded metric-input emitter."""

    __slots__ = (
        "_timestamp",
        "_window",
        "_metrics",
        "_skipped",
        "_counts",
    )

    def __init__(
        self,
        *,
        timestamp: datetime,
        window: TelemetryWindow | None,
    ) -> None:
        self._timestamp = timestamp
        self._window = window

        self._metrics: list[
            MetricNormalizationInput
        ] = []

        self._skipped = 0

        self._counts: Counter[str] = (
            Counter()
        )

    def emit(
        self,
        *,
        resource_id: str | None,
        name: str,
        value: Any,
        unit: str,
        source: DerivedMetricSource,
        family: DerivedMetricFamily,
        dimensions: Mapping[
            str,
            Any
        ] | None = None,
        attributes: Mapping[
            str,
            Any
        ] | None = None,
        metric_type: str = "gauge",
        monotonic: bool | None = None,
    ) -> None:
        """Emit one safe derived metric input."""

        if resource_id is None:
            self._skipped += 1
            return

        try:
            numeric = float(
                value
            )

        except (
            TypeError,
            ValueError,
        ):
            self._skipped += 1
            return

        if not math.isfinite(
            numeric
        ):
            self._skipped += 1
            return

        safe_dimensions = {
            str(
                key
            ): str(
                item
            )
            for key, item
            in (
                dimensions
                or {}
            ).items()
            if item is not None
        }

        safe_attributes = {
            **dict(
                attributes
                or {}
            ),
            "metric.source": (
                TelemetryProvenance.DERIVED.value
            ),
            "derived.from": (
                source.value
            ),
            "derived.family": (
                family.value
            ),
        }

        self._metrics.append(
            MetricNormalizationInput(
                resource_id=resource_id,
                name=name,
                value=numeric,
                unit=unit,
                metric_type=metric_type,
                timestamp=(
                    self._timestamp
                ),
                start_time=(
                    self._window.start
                    if self._window
                    else None
                ),
                monotonic=monotonic,
                dimensions=(
                    safe_dimensions
                ),
                attributes=(
                    safe_attributes
                ),
                provider_metric_name=None,
            )
        )

        self._counts[
            source.value
        ] += 1

    def result(
        self,
    ) -> DerivedMetricResult:
        """Build immutable result."""

        return DerivedMetricResult(
            metrics=tuple(
                self._metrics
            ),
            generated_at=(
                self._timestamp
            ),
            source_counts=dict(
                self._counts
            ),
            skipped_count=(
                self._skipped
            ),
        )


# ---------------------------------------------------------------------------
# Public entry point
# ---------------------------------------------------------------------------

def derive_metrics(
    result: NormalizationPipelineResult,
    *,
    anchor_resource_id: str | None = None,
    window: TelemetryWindow | None = None,
    observed_at: datetime | None = None,
    policy: DerivedMetricPolicy | None = None,
) -> DerivedMetricResult:
    """
    Derive platform metrics from normalized collection data.

    Collection-level metrics require anchor_resource_id. Per-resource series
    are emitted against each canonical resource ID.

    A recommended anchor is a canonical resource representing the provider
    account, Azure subscription, Google Cloud project, IBM Cloud account,
    OpenStack project, or collector scope.
    """

    policy = (
        policy
        or DerivedMetricPolicy()
    )

    timestamp = _metric_timestamp(
        window,
        observed_at,
    )

    emitter = _DerivedMetricEmitter(
        timestamp=timestamp,
        window=window,
    )

    resources = tuple(
        result.resources
    )

    relationships = tuple(
        result.relationships
    )

    logs = tuple(
        result.logs
    )

    spans = tuple(
        result.spans
    )

    traces = tuple(
        result.traces
    )

    events = tuple(
        result.events
    )

    if policy.include_inventory:
        _derive_inventory_metrics(
            emitter,
            resources,
            anchor_resource_id=(
                anchor_resource_id
            ),
            policy=policy,
        )

    if policy.include_relationships:
        _derive_relationship_metrics(
            emitter,
            result,
            relationships,
            anchor_resource_id=(
                anchor_resource_id
            ),
        )

    if policy.include_logs:
        _derive_log_metrics(
            emitter,
            logs,
            anchor_resource_id=(
                anchor_resource_id
            ),
            policy=policy,
        )

    if policy.include_traces:
        _derive_trace_metrics(
            emitter,
            spans,
            traces,
            anchor_resource_id=(
                anchor_resource_id
            ),
            policy=policy,
        )

    if policy.include_events:
        _derive_event_metrics(
            emitter,
            events,
            anchor_resource_id=(
                anchor_resource_id
            ),
            policy=policy,
        )

    if policy.include_security:
        _derive_security_metrics(
            emitter,
            resources,
            anchor_resource_id=(
                anchor_resource_id
            ),
            policy=policy,
        )

    if policy.include_collector:
        _derive_collector_metrics(
            emitter,
            result,
            anchor_resource_id=(
                anchor_resource_id
            ),
        )

    if (
        policy.include_resource_capacity_attributes
    ):
        _derive_resource_attribute_metrics(
            emitter,
            resources,
            policy=policy,
        )

    return emitter.result()


# ---------------------------------------------------------------------------
# Inventory metrics
# ---------------------------------------------------------------------------

def _derive_inventory_metrics(
    emitter: _DerivedMetricEmitter,
    resources: Sequence[Any],
    *,
    anchor_resource_id: str | None,
    policy: DerivedMetricPolicy,
) -> None:
    """Derive resource inventory metrics."""

    emitter.emit(
        resource_id=anchor_resource_id,
        name="inventory.resources.total",
        value=len(
            resources
        ),
        unit="{resource}",
        source=(
            DerivedMetricSource.RESOURCE_INVENTORY
        ),
        family=(
            DerivedMetricFamily.INVENTORY
        ),
    )

    unhealthy_states = {
        "failed",
        "error",
        "unhealthy",
        "critical",
        "degraded",
        "impaired",
        "unavailable",
        "terminated",
    }

    unhealthy = sum(
        1
        for resource
        in resources
        if (
            (
                _resource_health(
                    resource
                )
                or ""
            ).lower()
            in unhealthy_states
            or (
                (
                    _resource_state(
                        resource
                    )
                    or ""
                ).lower()
                in unhealthy_states
            )
        )
    )

    emitter.emit(
        resource_id=anchor_resource_id,
        name=(
            "inventory.resources.unhealthy"
        ),
        value=unhealthy,
        unit="{resource}",
        source=(
            DerivedMetricSource.RESOURCE_INVENTORY
        ),
        family=(
            DerivedMetricFamily.INVENTORY
        ),
    )

    if policy.include_per_kind_counts:
        kinds = Counter(
            _resource_kind(
                resource
            )
            for resource
            in resources
        )

        for kind, count in list(
            sorted(
                kinds.items()
            )
        )[
            :policy.maximum_kind_series
        ]:
            emitter.emit(
                resource_id=(
                    anchor_resource_id
                ),
                name=(
                    "inventory.resources.by_kind"
                ),
                value=count,
                unit="{resource}",
                source=(
                    DerivedMetricSource.RESOURCE_INVENTORY
                ),
                family=(
                    DerivedMetricFamily.INVENTORY
                ),
                dimensions={
                    "resource.kind": kind,
                },
            )

    if policy.include_per_provider_counts:
        providers = Counter(
            _resource_provider(
                resource
            )
            or "unknown"
            for resource
            in resources
        )

        for provider, count in list(
            sorted(
                providers.items()
            )
        )[
            :policy.maximum_provider_series
        ]:
            emitter.emit(
                resource_id=(
                    anchor_resource_id
                ),
                name=(
                    "inventory.resources.by_provider"
                ),
                value=count,
                unit="{resource}",
                source=(
                    DerivedMetricSource.RESOURCE_INVENTORY
                ),
                family=(
                    DerivedMetricFamily.INVENTORY
                ),
                dimensions={
                    "cloud.provider": provider,
                },
            )


# ---------------------------------------------------------------------------
# Relationship metrics
# ---------------------------------------------------------------------------

def _derive_relationship_metrics(
    emitter: _DerivedMetricEmitter,
    result: NormalizationPipelineResult,
    relationships: Sequence[Any],
    *,
    anchor_resource_id: str | None,
) -> None:
    """Derive topology/relationship metrics."""

    emitter.emit(
        resource_id=anchor_resource_id,
        name=(
            "inventory.relationships.total"
        ),
        value=len(
            relationships
        ),
        unit="{relationship}",
        source=(
            DerivedMetricSource.RELATIONSHIP_GRAPH
        ),
        family=(
            DerivedMetricFamily.RELATIONSHIPS
        ),
    )

    emitter.emit(
        resource_id=anchor_resource_id,
        name=(
            "inventory.relationships.unresolved"
        ),
        value=len(
            result.unresolved_relationships
        ),
        unit="{relationship}",
        source=(
            DerivedMetricSource.RELATIONSHIP_GRAPH
        ),
        family=(
            DerivedMetricFamily.RELATIONSHIPS
        ),
    )


# ---------------------------------------------------------------------------
# Log metrics
# ---------------------------------------------------------------------------

def _derive_log_metrics(
    emitter: _DerivedMetricEmitter,
    logs: Sequence[Any],
    *,
    anchor_resource_id: str | None,
    policy: DerivedMetricPolicy,
) -> None:
    """Derive metrics from canonical log records."""

    emitter.emit(
        resource_id=anchor_resource_id,
        name="telemetry.logs.total",
        value=len(
            logs
        ),
        unit="{log}",
        source=(
            DerivedMetricSource.LOG
        ),
        family=(
            DerivedMetricFamily.LOGS
        ),
    )

    error_severities = {
        "error",
        "fatal",
        "critical",
        "emergency",
        "alert",
    }

    warning_severities = {
        "warning",
        "warn",
    }

    errors = sum(
        1
        for record
        in logs
        if _log_severity(
            record
        )
        in error_severities
    )

    warnings = sum(
        1
        for record
        in logs
        if _log_severity(
            record
        )
        in warning_severities
    )

    emitter.emit(
        resource_id=anchor_resource_id,
        name="telemetry.logs.errors",
        value=errors,
        unit="{log}",
        source=(
            DerivedMetricSource.LOG
        ),
        family=(
            DerivedMetricFamily.LOGS
        ),
    )

    emitter.emit(
        resource_id=anchor_resource_id,
        name="telemetry.logs.warnings",
        value=warnings,
        unit="{log}",
        source=(
            DerivedMetricSource.LOG
        ),
        family=(
            DerivedMetricFamily.LOGS
        ),
    )

    if policy.include_per_resource_log_counts:
        resource_counts: Counter[
            str
        ] = Counter()

        resource_errors: Counter[
            str
        ] = Counter()

        for record in logs:
            resource = _attribute(
                record,
                "resource",
                None,
            )

            identifier = (
                _resource_id(
                    resource
                )
                if resource is not None
                else _optional_text(
                    _attribute(
                        record,
                        "resource_id",
                    )
                )
            )

            if identifier is None:
                continue

            resource_counts[
                identifier
            ] += 1

            if (
                _log_severity(
                    record
                )
                in error_severities
            ):
                resource_errors[
                    identifier
                ] += 1

        selected_ids = list(
            resource_counts
        )[
            :policy.maximum_resource_series
        ]

        for identifier in selected_ids:
            emitter.emit(
                resource_id=identifier,
                name=(
                    "telemetry.resource.logs.total"
                ),
                value=(
                    resource_counts[
                        identifier
                    ]
                ),
                unit="{log}",
                source=(
                    DerivedMetricSource.LOG
                ),
                family=(
                    DerivedMetricFamily.LOGS
                ),
            )

            emitter.emit(
                resource_id=identifier,
                name=(
                    "telemetry.resource.logs.errors"
                ),
                value=(
                    resource_errors[
                        identifier
                    ]
                ),
                unit="{log}",
                source=(
                    DerivedMetricSource.LOG
                ),
                family=(
                    DerivedMetricFamily.LOGS
                ),
            )


# ---------------------------------------------------------------------------
# Trace metrics
# ---------------------------------------------------------------------------

def _derive_trace_metrics(
    emitter: _DerivedMetricEmitter,
    spans: Sequence[Any],
    traces: Sequence[Any],
    *,
    anchor_resource_id: str | None,
    policy: DerivedMetricPolicy,
) -> None:
    """Derive trace/span metrics."""

    emitter.emit(
        resource_id=anchor_resource_id,
        name="telemetry.traces.total",
        value=len(
            traces
        ),
        unit="{trace}",
        source=(
            DerivedMetricSource.TRACE
        ),
        family=(
            DerivedMetricFamily.TRACES
        ),
    )

    emitter.emit(
        resource_id=anchor_resource_id,
        name="telemetry.spans.total",
        value=len(
            spans
        ),
        unit="{span}",
        source=(
            DerivedMetricSource.TRACE
        ),
        family=(
            DerivedMetricFamily.TRACES
        ),
    )

    error_statuses = {
        "error",
        "failed",
        "failure",
    }

    errors = sum(
        1
        for span in spans
        if _span_status(
            span
        )
        in error_statuses
    )

    emitter.emit(
        resource_id=anchor_resource_id,
        name="telemetry.spans.errors",
        value=errors,
        unit="{span}",
        source=(
            DerivedMetricSource.TRACE
        ),
        family=(
            DerivedMetricFamily.TRACES
        ),
    )

    if policy.include_per_resource_span_counts:
        resource_spans: Counter[
            str
        ] = Counter()

        resource_errors: Counter[
            str
        ] = Counter()

        for span in spans:
            resource = _attribute(
                span,
                "resource",
                None,
            )

            identifier = (
                _resource_id(
                    resource
                )
                if resource is not None
                else _optional_text(
                    _attribute(
                        span,
                        "resource_id",
                    )
                )
            )

            if identifier is None:
                continue

            resource_spans[
                identifier
            ] += 1

            if (
                _span_status(
                    span
                )
                in error_statuses
            ):
                resource_errors[
                    identifier
                ] += 1

        for identifier in list(
            resource_spans
        )[
            :policy.maximum_resource_series
        ]:
            emitter.emit(
                resource_id=identifier,
                name=(
                    "telemetry.resource.spans.total"
                ),
                value=(
                    resource_spans[
                        identifier
                    ]
                ),
                unit="{span}",
                source=(
                    DerivedMetricSource.TRACE
                ),
                family=(
                    DerivedMetricFamily.TRACES
                ),
            )

            emitter.emit(
                resource_id=identifier,
                name=(
                    "telemetry.resource.spans.errors"
                ),
                value=(
                    resource_errors[
                        identifier
                    ]
                ),
                unit="{span}",
                source=(
                    DerivedMetricSource.TRACE
                ),
                family=(
                    DerivedMetricFamily.TRACES
                ),
            )


# ---------------------------------------------------------------------------
# Event metrics
# ---------------------------------------------------------------------------

def _derive_event_metrics(
    emitter: _DerivedMetricEmitter,
    events: Sequence[Any],
    *,
    anchor_resource_id: str | None,
    policy: DerivedMetricPolicy,
) -> None:
    """Derive event metrics."""

    emitter.emit(
        resource_id=anchor_resource_id,
        name="telemetry.events.total",
        value=len(
            events
        ),
        unit="{event}",
        source=(
            DerivedMetricSource.EVENT
        ),
        family=(
            DerivedMetricFamily.EVENTS
        ),
    )

    failed_outcomes = {
        "failure",
        "failed",
        "denied",
        "partial",
    }

    failures = sum(
        1
        for event in events
        if _event_outcome(
            event
        )
        in failed_outcomes
    )

    emitter.emit(
        resource_id=anchor_resource_id,
        name="telemetry.events.failures",
        value=failures,
        unit="{event}",
        source=(
            DerivedMetricSource.EVENT
        ),
        family=(
            DerivedMetricFamily.EVENTS
        ),
    )

    categories = Counter(
        _event_category(
            event
        )
        for event
        in events
    )

    for category, count in sorted(
        categories.items()
    ):
        emitter.emit(
            resource_id=anchor_resource_id,
            name=(
                "telemetry.events.by_category"
            ),
            value=count,
            unit="{event}",
            source=(
                DerivedMetricSource.EVENT
            ),
            family=(
                DerivedMetricFamily.EVENTS
            ),
            dimensions={
                "event.category": category,
            },
        )

    if policy.include_per_resource_event_counts:
        resource_events: Counter[
            str
        ] = Counter()

        resource_failures: Counter[
            str
        ] = Counter()

        for event in events:
            resource = _attribute(
                event,
                "resource",
                None,
            )

            identifier = (
                _resource_id(
                    resource
                )
                if resource is not None
                else _optional_text(
                    _attribute(
                        event,
                        "resource_id",
                    )
                )
            )

            if identifier is None:
                continue

            resource_events[
                identifier
            ] += 1

            if (
                _event_outcome(
                    event
                )
                in failed_outcomes
            ):
                resource_failures[
                    identifier
                ] += 1

        for identifier in list(
            resource_events
        )[
            :policy.maximum_resource_series
        ]:
            emitter.emit(
                resource_id=identifier,
                name=(
                    "telemetry.resource.events.total"
                ),
                value=(
                    resource_events[
                        identifier
                    ]
                ),
                unit="{event}",
                source=(
                    DerivedMetricSource.EVENT
                ),
                family=(
                    DerivedMetricFamily.EVENTS
                ),
            )

            emitter.emit(
                resource_id=identifier,
                name=(
                    "telemetry.resource.events.failures"
                ),
                value=(
                    resource_failures[
                        identifier
                    ]
                ),
                unit="{event}",
                source=(
                    DerivedMetricSource.EVENT
                ),
                family=(
                    DerivedMetricFamily.EVENTS
                ),
            )


# ---------------------------------------------------------------------------
# Security metrics
# ---------------------------------------------------------------------------

def _derive_security_metrics(
    emitter: _DerivedMetricEmitter,
    resources: Sequence[Any],
    *,
    anchor_resource_id: str | None,
    policy: DerivedMetricPolicy,
) -> None:
    """Derive basic security-posture counts."""

    public_count = 0

    users_without_mfa = 0

    identity_user_count = 0

    for resource in resources:
        attributes = _resource_attributes(
            resource
        )

        kind = _resource_kind(
            resource
        ).lower()

        for name in (
            policy.public_attribute_names
        ):
            value = attributes.get(
                name
            )

            if value is True:
                public_count += 1
                break

            if (
                isinstance(
                    value,
                    str,
                )
                and value.strip().lower()
                in {
                    "true",
                    "yes",
                    "public",
                    "enabled",
                }
            ):
                public_count += 1
                break

        if kind in {
            "identity.user",
            "user",
        }:
            identity_user_count += 1

            mfa_value: Any = None

            for name in (
                policy.mfa_attribute_names
            ):
                if name in attributes:
                    mfa_value = (
                        attributes[
                            name
                        ]
                    )
                    break

            mfa_enabled = (
                mfa_value is True
                or (
                    isinstance(
                        mfa_value,
                        str,
                    )
                    and mfa_value.strip().lower()
                    in {
                        "true",
                        "yes",
                        "enabled",
                        "active",
                    }
                )
            )

            if not mfa_enabled:
                users_without_mfa += 1

    emitter.emit(
        resource_id=anchor_resource_id,
        name=(
            "security.resources.public"
        ),
        value=public_count,
        unit="{resource}",
        source=(
            DerivedMetricSource.RESOURCE_INVENTORY
        ),
        family=(
            DerivedMetricFamily.SECURITY
        ),
    )

    emitter.emit(
        resource_id=anchor_resource_id,
        name=(
            "security.identity.users.total"
        ),
        value=identity_user_count,
        unit="{user}",
        source=(
            DerivedMetricSource.RESOURCE_INVENTORY
        ),
        family=(
            DerivedMetricFamily.SECURITY
        ),
    )

    emitter.emit(
        resource_id=anchor_resource_id,
        name=(
            "security.identity.users_without_mfa"
        ),
        value=users_without_mfa,
        unit="{user}",
        source=(
            DerivedMetricSource.RESOURCE_INVENTORY
        ),
        family=(
            DerivedMetricFamily.SECURITY
        ),
    )


# ---------------------------------------------------------------------------
# Collector metrics
# ---------------------------------------------------------------------------

def _derive_collector_metrics(
    emitter: _DerivedMetricEmitter,
    result: NormalizationPipelineResult,
    *,
    anchor_resource_id: str | None,
) -> None:
    """Derive normalization/collector-quality metrics."""

    emitter.emit(
        resource_id=anchor_resource_id,
        name=(
            "collector.records.dropped"
        ),
        value=(
            result.dropped_count
        ),
        unit="{record}",
        source=(
            DerivedMetricSource.COLLECTOR
        ),
        family=(
            DerivedMetricFamily.COLLECTOR
        ),
    )

    emitter.emit(
        resource_id=anchor_resource_id,
        name=(
            "collector.records.duplicate"
        ),
        value=(
            result.duplicate_count
        ),
        unit="{record}",
        source=(
            DerivedMetricSource.COLLECTOR
        ),
        family=(
            DerivedMetricFamily.COLLECTOR
        ),
    )

    emitter.emit(
        resource_id=anchor_resource_id,
        name=(
            "collector.references.unresolved"
        ),
        value=(
            len(
                result.unresolved_resource_ids
            )
            + len(
                result.unresolved_relationships
            )
        ),
        unit="{reference}",
        source=(
            DerivedMetricSource.NORMALIZATION
        ),
        family=(
            DerivedMetricFamily.COLLECTOR
        ),
    )

    emitter.emit(
        resource_id=anchor_resource_id,
        name=(
            "collector.normalization.warnings"
        ),
        value=len(
            result.warnings
        ),
        unit="{warning}",
        source=(
            DerivedMetricSource.NORMALIZATION
        ),
        family=(
            DerivedMetricFamily.COLLECTOR
        ),
    )

    emitter.emit(
        resource_id=anchor_resource_id,
        name=(
            "collector.normalization.errors"
        ),
        value=(
            result.error_count
        ),
        unit="{error}",
        source=(
            DerivedMetricSource.NORMALIZATION
        ),
        family=(
            DerivedMetricFamily.COLLECTOR
        ),
    )

    emitter.emit(
        resource_id=anchor_resource_id,
        name=(
            "collector.pipeline.duration"
        ),
        value=(
            result.duration_seconds
        ),
        unit="s",
        source=(
            DerivedMetricSource.COLLECTOR
        ),
        family=(
            DerivedMetricFamily.COLLECTOR
        ),
    )


# ---------------------------------------------------------------------------
# Per-resource attribute metrics
# ---------------------------------------------------------------------------

def _derive_resource_attribute_metrics(
    emitter: _DerivedMetricEmitter,
    resources: Sequence[Any],
    *,
    policy: DerivedMetricPolicy,
) -> None:
    """
    Convert explicitly allowlisted numeric resource attributes into metrics.

    This is not arbitrary numeric-field conversion. Only configured rules
    may emit a metric.

    Account IDs, project IDs, ports, identifiers, timestamps, and unrelated
    numeric configuration fields are therefore not converted automatically.
    """

    emitted_resources = 0

    for resource in resources:
        if (
            emitted_resources
            >= policy.maximum_resource_series
        ):
            break

        identifier = _resource_id(
            resource
        )

        if identifier is None:
            continue

        attributes = _resource_attributes(
            resource
        )

        emitted = False

        for (
            source_field,
            definition,
        ) in (
            policy.capacity_attribute_rules.items()
        ):
            if source_field not in attributes:
                continue

            metric_name, unit = definition

            value = attributes[
                source_field
            ]

            if isinstance(
                value,
                bool,
            ):
                continue

            try:
                numeric = float(
                    value
                )

            except (
                TypeError,
                ValueError,
            ):
                continue

            if not math.isfinite(
                numeric
            ):
                continue

            emitter.emit(
                resource_id=identifier,
                name=metric_name,
                value=numeric,
                unit=unit,
                source=(
                    DerivedMetricSource.RESOURCE_INVENTORY
                ),
                family=(
                    DerivedMetricFamily.RESOURCE
                ),
                dimensions={
                    "resource.kind": (
                        _resource_kind(
                            resource
                        )
                    ),
                },
                attributes={
                    "derived.source_field": (
                        source_field
                    ),
                },
            )

            emitted = True

        if emitted:
            emitted_resources += 1


# ---------------------------------------------------------------------------
# Convenience function
# ---------------------------------------------------------------------------

def derive_metric_inputs(
    result: NormalizationPipelineResult,
    *,
    anchor_resource_id: str | None = None,
    window: TelemetryWindow | None = None,
    observed_at: datetime | None = None,
    policy: DerivedMetricPolicy | None = None,
) -> tuple[
    MetricNormalizationInput,
    ...
]:
    """Return only the derived metric normalization inputs."""

    return derive_metrics(
        result,
        anchor_resource_id=(
            anchor_resource_id
        ),
        window=window,
        observed_at=observed_at,
        policy=policy,
    ).metrics


# ---------------------------------------------------------------------------
# Public API
# ---------------------------------------------------------------------------

__all__ = [
    "DerivedMetricFamily",
    "DerivedMetricPolicy",
    "DerivedMetricResult",
    "derive_metric_inputs",
    "derive_metrics",
    "utc_now",
]
