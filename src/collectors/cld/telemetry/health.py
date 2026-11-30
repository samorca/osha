"""
Operational health synthesis for the OSHA multi-cloud monitor.

Health synthesis consumes provider-neutral telemetry aggregates and
correlations.

It does not ask AWS, Azure, Google Cloud, IBM Cloud, or OpenStack whether a
resource is healthy. Provider health observations are evidence alongside
logs, traces, metrics, events, and topology.

Principles:

- one isolated ERROR log should not normally mark a resource unhealthy
- multiple independent failure signals increase confidence
- error rates matter more than absolute error counts
- failed provider events contribute evidence
- latency requires explicit thresholds, not universal assumptions
- topology correlations increase confidence but do not automatically identify
  root cause
- missing telemetry is not automatically healthy
"""

from __future__ import annotations

import hashlib
from collections import Counter, defaultdict
from collections.abc import (
    Mapping,
    Sequence,
)
from dataclasses import dataclass, field
from datetime import datetime, timezone
from types import MappingProxyType
from typing import Any

from .aggregation import (
    AggregationResult,
    AggregationScope,
    MetricRollup,
    TelemetryAggregate,
)
from .models import (
    CorrelationType,
    OperationalHealth,
    ResourceHealth,
    TelemetryConfidence,
    TelemetryCorrelation,
    TelemetryEvidence,
    TelemetrySignalType,
)


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def utc_now() -> datetime:
    """Return timezone-aware current UTC time."""

    return datetime.now(
        timezone.utc
    )


def _freeze_mapping(
    values: Mapping[str, Any] | None,
) -> Mapping[str, Any]:
    """Return immutable mapping."""

    return MappingProxyType(
        dict(
            values
            or {}
        )
    )


def _clamp(
    value: float,
    minimum: float,
    maximum: float,
) -> float:
    """Clamp numeric value."""

    return max(
        minimum,
        min(
            maximum,
            value,
        ),
    )


# ---------------------------------------------------------------------------
# Thresholds
# ---------------------------------------------------------------------------

@dataclass(
    frozen=True,
    slots=True,
    kw_only=True,
)
class MetricHealthThreshold:
    """Thresholds for one canonical metric."""

    metric_name: str

    degraded_above: float | None = None

    unhealthy_above: float | None = None

    critical_above: float | None = None

    degraded_below: float | None = None

    unhealthy_below: float | None = None

    critical_below: float | None = None

    statistic: str = "latest"

    description: str | None = None

    def __post_init__(self) -> None:
        if not self.metric_name.strip():
            raise ValueError(
                "metric_name must not be empty"
            )

        if self.statistic not in {
            "latest",
            "mean",
            "minimum",
            "maximum",
            "p50",
            "p95",
            "p99",
        }:
            raise ValueError(
                "unsupported health statistic: "
                f"{self.statistic}"
            )


@dataclass(
    frozen=True,
    slots=True,
    kw_only=True,
)
class HealthPolicy:
    """Operational health synthesis policy."""

    degraded_span_error_rate: float = 0.05

    unhealthy_span_error_rate: float = 0.15

    critical_span_error_rate: float = 0.30

    minimum_spans_for_error_rate: int = 20

    degraded_trace_error_rate: float = 0.05

    unhealthy_trace_error_rate: float = 0.15

    critical_trace_error_rate: float = 0.30

    minimum_traces_for_error_rate: int = 10

    degraded_log_errors: int = 10

    unhealthy_log_errors: int = 50

    critical_log_errors: int = 200

    failed_event_degraded: int = 1

    failed_event_unhealthy: int = 5

    failed_event_critical: int = 20

    correlation_degraded: int = 2

    correlation_unhealthy: int = 5

    correlation_critical: int = 10

    healthy_score_maximum: float = 0.99

    degraded_score: float = 1.0

    unhealthy_score: float = 3.0

    critical_score: float = 6.0

    metric_thresholds: tuple[
        MetricHealthThreshold,
        ...
    ] = ()

    maximum_reasons: int = 20

    maximum_evidence: int = 50

    def __post_init__(self) -> None:
        rates = (
            self.degraded_span_error_rate,
            self.unhealthy_span_error_rate,
            self.critical_span_error_rate,
            self.degraded_trace_error_rate,
            self.unhealthy_trace_error_rate,
            self.critical_trace_error_rate,
        )

        if any(
            value < 0.0
            or value > 1.0
            for value
            in rates
        ):
            raise ValueError(
                "error-rate thresholds must be "
                "between 0 and 1"
            )

        if not (
            self.degraded_span_error_rate
            <= self.unhealthy_span_error_rate
            <= self.critical_span_error_rate
        ):
            raise ValueError(
                "span error-rate thresholds "
                "must be ordered"
            )

        if not (
            self.degraded_trace_error_rate
            <= self.unhealthy_trace_error_rate
            <= self.critical_trace_error_rate
        ):
            raise ValueError(
                "trace error-rate thresholds "
                "must be ordered"
            )


# ---------------------------------------------------------------------------
# Evidence score
# ---------------------------------------------------------------------------

@dataclass(
    frozen=True,
    slots=True,
    kw_only=True,
)
class HealthEvidenceScore:
    """Internal health evidence evaluation."""

    score: float

    reason: str

    signal_type: TelemetrySignalType

    identifier: str

    severity: OperationalHealth

    attributes: Mapping[str, Any] = field(
        default_factory=lambda: MappingProxyType({})
    )


def _severity_weight(
    health: OperationalHealth,
) -> float:
    """Return health-state evidence weight."""

    return {
        OperationalHealth.HEALTHY: 0.0,
        OperationalHealth.DEGRADED: 1.0,
        OperationalHealth.UNHEALTHY: 2.5,
        OperationalHealth.CRITICAL: 5.0,
        OperationalHealth.UNKNOWN: 0.0,
    }[
        health
    ]


# ---------------------------------------------------------------------------
# Aggregate evaluation
# ---------------------------------------------------------------------------

def _evaluate_span_health(
    aggregate: TelemetryAggregate,
    policy: HealthPolicy,
) -> HealthEvidenceScore | None:
    """Evaluate span error-rate evidence."""

    spans = aggregate.spans

    if (
        spans.total
        < policy.minimum_spans_for_error_rate
    ):
        return None

    rate = spans.error_rate

    if (
        rate
        >= policy.critical_span_error_rate
    ):
        health = OperationalHealth.CRITICAL

    elif (
        rate
        >= policy.unhealthy_span_error_rate
    ):
        health = OperationalHealth.UNHEALTHY

    elif (
        rate
        >= policy.degraded_span_error_rate
    ):
        health = OperationalHealth.DEGRADED

    else:
        return None

    return HealthEvidenceScore(
        score=_severity_weight(
            health
        ),
        reason=(
            f"Span error rate is "
            f"{rate * 100:.1f}% "
            f"({spans.errors}/{spans.total})."
        ),
        signal_type=(
            TelemetrySignalType.SPAN
        ),
        identifier=(
            "aggregate:"
            + aggregate.key.series_id
            + ":span-error-rate"
        ),
        severity=health,
        attributes={
            "span.error_rate": rate,
            "span.errors": spans.errors,
            "span.total": spans.total,
        },
    )


def _evaluate_trace_health(
    aggregate: TelemetryAggregate,
    policy: HealthPolicy,
) -> HealthEvidenceScore | None:
    """Evaluate trace error-rate evidence."""

    traces = aggregate.traces

    if (
        traces.total
        < policy.minimum_traces_for_error_rate
    ):
        return None

    rate = traces.error_rate

    if (
        rate
        >= policy.critical_trace_error_rate
    ):
        health = OperationalHealth.CRITICAL

    elif (
        rate
        >= policy.unhealthy_trace_error_rate
    ):
        health = OperationalHealth.UNHEALTHY

    elif (
        rate
        >= policy.degraded_trace_error_rate
    ):
        health = OperationalHealth.DEGRADED

    else:
        return None

    return HealthEvidenceScore(
        score=_severity_weight(
            health
        ),
        reason=(
            f"Trace error rate is "
            f"{rate * 100:.1f}% "
            f"({traces.errors}/{traces.total})."
        ),
        signal_type=(
            TelemetrySignalType.TRACE
        ),
        identifier=(
            "aggregate:"
            + aggregate.key.series_id
            + ":trace-error-rate"
        ),
        severity=health,
        attributes={
            "trace.error_rate": rate,
            "trace.errors": traces.errors,
            "trace.total": traces.total,
        },
    )


def _evaluate_log_health(
    aggregate: TelemetryAggregate,
    policy: HealthPolicy,
) -> HealthEvidenceScore | None:
    """Evaluate log-error evidence."""

    errors = aggregate.logs.errors

    if errors >= policy.critical_log_errors:
        health = OperationalHealth.CRITICAL

    elif errors >= policy.unhealthy_log_errors:
        health = OperationalHealth.UNHEALTHY

    elif errors >= policy.degraded_log_errors:
        health = OperationalHealth.DEGRADED

    else:
        return None

    return HealthEvidenceScore(
        score=_severity_weight(
            health
        ),
        reason=(
            f"{errors} error-severity log records "
            "occurred in the aggregation window."
        ),
        signal_type=(
            TelemetrySignalType.LOG
        ),
        identifier=(
            "aggregate:"
            + aggregate.key.series_id
            + ":log-errors"
        ),
        severity=health,
        attributes={
            "logs.errors": errors,
            "logs.total": (
                aggregate.logs.total
            ),
        },
    )


def _evaluate_event_health(
    aggregate: TelemetryAggregate,
    policy: HealthPolicy,
) -> HealthEvidenceScore | None:
    """Evaluate failed-event evidence."""

    failures = (
        aggregate.events.failures
    )

    if (
        failures
        >= policy.failed_event_critical
    ):
        health = OperationalHealth.CRITICAL

    elif (
        failures
        >= policy.failed_event_unhealthy
    ):
        health = OperationalHealth.UNHEALTHY

    elif (
        failures
        >= policy.failed_event_degraded
    ):
        health = OperationalHealth.DEGRADED

    else:
        return None

    return HealthEvidenceScore(
        score=_severity_weight(
            health
        ),
        reason=(
            f"{failures} failed or denied event(s) "
            "occurred in the aggregation window."
        ),
        signal_type=(
            TelemetrySignalType.EVENT
        ),
        identifier=(
            "aggregate:"
            + aggregate.key.series_id
            + ":failed-events"
        ),
        severity=health,
        attributes={
            "events.failures": failures,
            "events.total": (
                aggregate.events.total
            ),
        },
    )


def _evaluate_correlation_health(
    aggregate: TelemetryAggregate,
    policy: HealthPolicy,
) -> HealthEvidenceScore | None:
    """Evaluate correlated-failure evidence."""

    total = (
        aggregate.correlations.total
    )

    if (
        total
        >= policy.correlation_critical
    ):
        health = OperationalHealth.CRITICAL

    elif (
        total
        >= policy.correlation_unhealthy
    ):
        health = OperationalHealth.UNHEALTHY

    elif (
        total
        >= policy.correlation_degraded
    ):
        health = OperationalHealth.DEGRADED

    else:
        return None

    return HealthEvidenceScore(
        score=_severity_weight(
            health
        ),
        reason=(
            f"{total} telemetry correlation(s) "
            "involve this resource."
        ),
        signal_type=(
            TelemetrySignalType.HEALTH
        ),
        identifier=(
            "aggregate:"
            + aggregate.key.series_id
            + ":correlations"
        ),
        severity=health,
        attributes={
            "correlations.total": total,
            "correlations.by_type": dict(
                aggregate.correlations.by_type
            ),
        },
    )


# ---------------------------------------------------------------------------
# Metric threshold evaluation
# ---------------------------------------------------------------------------

def _summary_statistic(
    rollup: MetricRollup,
    statistic: str,
) -> float | None:
    """Read configured statistic from a metric rollup."""

    return getattr(
        rollup.summary,
        statistic,
        None,
    )


def _metric_health(
    value: float,
    threshold: MetricHealthThreshold,
) -> OperationalHealth | None:
    """Evaluate one numeric observation against configured thresholds."""

    if (
        threshold.critical_above
        is not None
        and value
        >= threshold.critical_above
    ):
        return OperationalHealth.CRITICAL

    if (
        threshold.critical_below
        is not None
        and value
        <= threshold.critical_below
    ):
        return OperationalHealth.CRITICAL

    if (
        threshold.unhealthy_above
        is not None
        and value
        >= threshold.unhealthy_above
    ):
        return OperationalHealth.UNHEALTHY

    if (
        threshold.unhealthy_below
        is not None
        and value
        <= threshold.unhealthy_below
    ):
        return OperationalHealth.UNHEALTHY

    if (
        threshold.degraded_above
        is not None
        and value
        >= threshold.degraded_above
    ):
        return OperationalHealth.DEGRADED

    if (
        threshold.degraded_below
        is not None
        and value
        <= threshold.degraded_below
    ):
        return OperationalHealth.DEGRADED

    return None


def _evaluate_metrics(
    aggregate: TelemetryAggregate,
    policy: HealthPolicy,
) -> tuple[
    HealthEvidenceScore,
    ...
]:
    """Evaluate explicitly configured metric thresholds."""

    thresholds = {
        item.metric_name:
            item
        for item
        in policy.metric_thresholds
    }

    output: list[
        HealthEvidenceScore
    ] = []

    for rollup in aggregate.metrics:
        threshold = thresholds.get(
            rollup.name
        )

        if threshold is None:
            continue

        value = _summary_statistic(
            rollup,
            threshold.statistic,
        )

        if value is None:
            continue

        health = _metric_health(
            value,
            threshold,
        )

        if health is None:
            continue

        description = (
            threshold.description
            or rollup.name
        )

        output.append(
            HealthEvidenceScore(
                score=_severity_weight(
                    health
                ),
                reason=(
                    f"{description} "
                    f"{threshold.statistic} is "
                    f"{value:g} {rollup.unit}."
                ),
                signal_type=(
                    TelemetrySignalType.METRIC
                ),
                identifier=(
                    "aggregate:"
                    + aggregate.key.series_id
                    + ":metric:"
                    + rollup.name
                ),
                severity=health,
                attributes={
                    "metric.name": (
                        rollup.name
                    ),
                    "metric.unit": (
                        rollup.unit
                    ),
                    "metric.statistic": (
                        threshold.statistic
                    ),
                    "metric.value": value,
                },
            )
        )

    return tuple(
        output
    )


# ---------------------------------------------------------------------------
# Resource evaluation
# ---------------------------------------------------------------------------

def evaluate_resource_aggregate(
    aggregate: TelemetryAggregate,
    *,
    policy: HealthPolicy,
) -> tuple[
    HealthEvidenceScore,
    ...
]:
    """Evaluate one resource-level telemetry aggregate."""

    output: list[
        HealthEvidenceScore
    ] = []

    for evaluator in (
        _evaluate_span_health,
        _evaluate_trace_health,
        _evaluate_log_health,
        _evaluate_event_health,
        _evaluate_correlation_health,
    ):
        evidence = evaluator(
            aggregate,
            policy,
        )

        if evidence is not None:
            output.append(
                evidence
            )

    output.extend(
        _evaluate_metrics(
            aggregate,
            policy,
        )
    )

    return tuple(
        output
    )


# ---------------------------------------------------------------------------
# Health state synthesis
# ---------------------------------------------------------------------------

def _health_from_score(
    score: float,
    policy: HealthPolicy,
) -> OperationalHealth:
    """Map accumulated evidence score to health."""

    if score >= policy.critical_score:
        return OperationalHealth.CRITICAL

    if score >= policy.unhealthy_score:
        return OperationalHealth.UNHEALTHY

    if score >= policy.degraded_score:
        return OperationalHealth.DEGRADED

    return OperationalHealth.HEALTHY


def _confidence(
    evidence: Sequence[
        HealthEvidenceScore
    ],
) -> TelemetryConfidence:
    """Estimate confidence from evidence independence and count."""

    if not evidence:
        return TelemetryConfidence.LOW

    independent_types = {
        item.signal_type
        for item
        in evidence
    }

    count = len(
        evidence
    )

    if (
        len(
            independent_types
        )
        >= 3
        and count >= 3
    ):
        return (
            TelemetryConfidence.VERY_HIGH
        )

    if (
        len(
            independent_types
        )
        >= 2
    ):
        return (
            TelemetryConfidence.HIGH
        )

    if count >= 2:
        return (
            TelemetryConfidence.MEDIUM
        )

    return (
        TelemetryConfidence.LOW
    )


def _telemetry_evidence(
    evidence: HealthEvidenceScore,
    *,
    resource_id: str,
    observed_at: datetime,
) -> TelemetryEvidence:
    """Convert scored health evidence into telemetry evidence reference."""

    return TelemetryEvidence(
        signal_type=(
            evidence.signal_type
        ),
        identifier=(
            evidence.identifier
        ),
        timestamp=observed_at,
        resource_id=resource_id,
        summary=evidence.reason,
        attributes={
            "health.evidence_severity": (
                evidence.severity.value
            ),
            "health.evidence_score": (
                evidence.score
            ),
            **dict(
                evidence.attributes
            ),
        },
    )


# ---------------------------------------------------------------------------
# Correlation evidence
# ---------------------------------------------------------------------------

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
# Public health synthesis
# ---------------------------------------------------------------------------

@dataclass(
    frozen=True,
    slots=True,
    kw_only=True,
)
class HealthResult:
    """Output of one health synthesis pass."""

    resources: tuple[
        ResourceHealth,
        ...
    ]

    generated_at: datetime = field(
        default_factory=utc_now
    )

    by_health: Mapping[
        str,
        int,
    ] = field(
        default_factory=lambda: MappingProxyType({})
    )

    attributes: Mapping[str, Any] = field(
        default_factory=lambda: MappingProxyType({})
    )

    def __post_init__(self) -> None:
        object.__setattr__(
            self,
            "resources",
            tuple(
                self.resources
            ),
        )

        if (
            self.generated_at.tzinfo is None
            or self.generated_at.utcoffset()
            is None
        ):
            raise ValueError(
                "generated_at must be timezone-aware"
            )

        object.__setattr__(
            self,
            "generated_at",
            self.generated_at.astimezone(
                timezone.utc
            ),
        )

        if self.by_health:
            by_health = {
                str(
                    key
                ): int(
                    value
                )
                for key, value
                in self.by_health.items()
            }

        else:
            by_health = dict(
                Counter(
                    item.health.value
                    for item
                    in self.resources
                )
            )

        object.__setattr__(
            self,
            "by_health",
            MappingProxyType(
                by_health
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
        """Return safe health summary."""

        return {
            "resource_count": len(
                self.resources
            ),
            "by_health": dict(
                sorted(
                    self.by_health.items()
                )
            ),
            "generated_at": (
                self.generated_at.isoformat()
            ),
        }


def synthesize_health(
    aggregation: AggregationResult,
    *,
    correlations: Sequence[
        TelemetryCorrelation
    ] = (),
    policy: HealthPolicy | None = None,
) -> HealthResult:
    """Synthesize latest operational health for resources."""

    policy = (
        policy
        or HealthPolicy()
    )

    resource_aggregates: defaultdict[
        str,
        list[
            TelemetryAggregate
        ],
    ] = defaultdict(
        list
    )

    for aggregate in (
        aggregation.aggregates
    ):
        if (
            aggregate.key.scope
            != AggregationScope.RESOURCE
            or aggregate.key.resource_id
            is None
        ):
            continue

        resource_aggregates[
            aggregate.key.resource_id
        ].append(
            aggregate
        )

    correlation_index = (
        _correlations_by_resource(
            correlations
        )
    )

    output: list[
        ResourceHealth
    ] = []

    for (
        resource_id,
        aggregates,
    ) in resource_aggregates.items():
        aggregates.sort(
            key=lambda item: (
                item.window.end
            )
        )

        latest = aggregates[
            -1
        ]

        evidence = list(
            evaluate_resource_aggregate(
                latest,
                policy=policy,
            )
        )

        # Correlations are already represented in aggregate counts where they
        # were available. Here they provide richer supporting evidence and
        # confidence, not another full health penalty.
        related_correlations = (
            correlation_index.get(
                resource_id,
                (),
            )
        )

        score = sum(
            item.score
            for item
            in evidence
        )

        health = _health_from_score(
            score,
            policy,
        )

        # A strong failure-chain correlation can raise otherwise HEALTHY
        # resource state to DEGRADED, but does not by itself make a resource
        # critical. Topology proximity is evidence, not proof of local fault.
        if (
            health
            == OperationalHealth.HEALTHY
            and any(
                correlation.correlation_type
                in {
                    CorrelationType.FAILURE_CHAIN,
                    CorrelationType.DEPENDENCY,
                }
                for correlation
                in related_correlations
            )
        ):
            health = (
                OperationalHealth.DEGRADED
            )

            evidence.append(
                HealthEvidenceScore(
                    score=1.0,
                    reason=(
                        "The resource participates in a "
                        "correlated dependency failure."
                    ),
                    signal_type=(
                        TelemetrySignalType.HEALTH
                    ),
                    identifier=(
                        "correlation-health:"
                        + hashlib.sha256(
                            resource_id.encode(
                                "utf-8"
                            )
                        ).hexdigest()[
                            :16
                        ]
                    ),
                    severity=(
                        OperationalHealth.DEGRADED
                    ),
                    attributes={
                        "correlation.count": len(
                            related_correlations
                        ),
                    },
                )
            )

        observed_at = (
            latest.window.end
        )

        evidence = sorted(
            evidence,
            key=lambda item: (
                -item.score,
                item.reason,
            ),
        )[
            :policy.maximum_evidence
        ]

        reasons = tuple(
            dict.fromkeys(
                item.reason
                for item
                in evidence
            )
        )[
            :policy.maximum_reasons
        ]

        telemetry_evidence = tuple(
            _telemetry_evidence(
                item,
                resource_id=(
                    resource_id
                ),
                observed_at=(
                    observed_at
                ),
            )
            for item
            in evidence
        )

        confidence = _confidence(
            evidence
        )

        output.append(
            ResourceHealth(
                resource_id=resource_id,
                health=health,
                confidence=confidence,
                observed_at=(
                    observed_at
                ),
                reasons=reasons,
                evidence=(
                    telemetry_evidence
                ),
                attributes={
                    "health.score": score,
                    "health.aggregate_window_start": (
                        latest.window.start.isoformat()
                    ),
                    "health.aggregate_window_end": (
                        latest.window.end.isoformat()
                    ),
                    "health.correlation_count": len(
                        related_correlations
                    ),
                    "health.evidence_count": len(
                        evidence
                    ),
                },
            )
        )

    return HealthResult(
        resources=tuple(
            sorted(
                output,
                key=lambda item: (
                    item.resource_id
                ),
            )
        ),
        attributes={
            "resource_aggregate_count": sum(
                len(
                    value
                )
                for value
                in resource_aggregates.values()
            ),
            "correlation_count": len(
                correlations
            ),
        },
    )


def health_by_resource(
    result: HealthResult,
) -> Mapping[
    str,
    ResourceHealth,
]:
    """Return immutable resource-health index."""

    return MappingProxyType(
        {
            item.resource_id:
                item
            for item
            in result.resources
        }
    )


# ---------------------------------------------------------------------------
# Public API
# ---------------------------------------------------------------------------

__all__ = [
    "HealthEvidenceScore",
    "HealthPolicy",
    "HealthResult",
    "MetricHealthThreshold",
    "evaluate_resource_aggregate",
    "health_by_resource",
    "synthesize_health",
    "utc_now",
]
