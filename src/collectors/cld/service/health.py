"""
Managed cloud-service health evaluation for the OSHA cloud collector.

This module combines normalized managed-service inventory and telemetry to
produce provider-neutral health assessments.

It evaluates signals including:

- normalized operational state
- provider-normalized resource health
- telemetry freshness
- request/service latency
- error rate
- HTTP 5xx rate
- timeout growth
- throttling
- concurrency pressure
- unhealthy instance count
- queue depth
- oldest queued-message age
- dead-letter messages
- stream consumer lag
- stream consumer lag time
- CDN cache efficiency
- workflow failures
- availability

Different service classes expose different telemetry. Missing metrics are
therefore represented as UNKNOWN by default rather than being interpreted
as failures.

Examples:

- serverless functions
- API gateways
- application services
- container services
- queues
- topics
- event buses
- streams
- CDN services
- workflow services

Thresholds are OSHA operational policy defaults rather than provider SLA
guarantees.

This module is observational and does not change scaling, retry policies,
queue configuration, concurrency limits, routing, or cloud resources.
"""

from __future__ import annotations

import math
from collections import Counter
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from datetime import datetime, timezone
from enum import StrEnum
from types import MappingProxyType
from typing import Any

from ..core.models import (
    HealthStatus,
    OperationalState,
    ResourceRef,
)
from .inventory import (
    ManagedService,
    ServiceClass,
    ServiceInventory,
)
from .metrics import (
    ServiceMetricBatch,
    ServiceMetricIndex,
    ServiceMetricName,
    ServiceMetricPoint,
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


def _finite(
    name: str,
    value: int | float,
) -> float:
    """Validate finite numeric value."""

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


def _percentage(
    name: str,
    value: int | float,
) -> float:
    """Validate percentage."""

    numeric = _finite(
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
# Health signals
# ---------------------------------------------------------------------------

class ServiceHealthSignal(StrEnum):
    """Individual managed-service health signals."""

    RESOURCE_STATE = (
        "resource_state"
    )

    INVENTORY_HEALTH = (
        "inventory_health"
    )

    TELEMETRY_FRESHNESS = (
        "telemetry_freshness"
    )

    LATENCY = (
        "latency"
    )

    ERROR_RATE = (
        "error_rate"
    )

    HTTP_SERVER_ERRORS = (
        "http_server_errors"
    )

    TIMEOUTS = (
        "timeouts"
    )

    THROTTLING = (
        "throttling"
    )

    RETRIES = (
        "retries"
    )

    CONCURRENCY = (
        "concurrency"
    )

    UNHEALTHY_INSTANCES = (
        "unhealthy_instances"
    )

    QUEUE_DEPTH = (
        "queue_depth"
    )

    MESSAGE_AGE = (
        "message_age"
    )

    DEAD_LETTER_MESSAGES = (
        "dead_letter_messages"
    )

    CONSUMER_LAG = (
        "consumer_lag"
    )

    CONSUMER_LAG_TIME = (
        "consumer_lag_time"
    )

    CDN_CACHE_HIT_RATIO = (
        "cdn_cache_hit_ratio"
    )

    WORKFLOW_FAILURES = (
        "workflow_failures"
    )

    AVAILABILITY = (
        "availability"
    )


# ---------------------------------------------------------------------------
# Evidence source
# ---------------------------------------------------------------------------

class ServiceHealthEvidenceSource(StrEnum):
    """Origin of a service-health decision."""

    INVENTORY = "inventory"

    METRIC = "metric"

    DERIVED = "derived"

    POLICY = "policy"


# ---------------------------------------------------------------------------
# Thresholds
# ---------------------------------------------------------------------------

@dataclass(
    frozen=True,
    slots=True,
    kw_only=True,
)
class HighThreshold:
    """Threshold where higher values are worse."""

    warning: float

    critical: float

    def __post_init__(self) -> None:
        warning = _finite(
            "warning",
            self.warning,
        )

        critical = _finite(
            "critical",
            self.critical,
        )

        if critical <= warning:
            raise ValueError(
                "critical threshold must "
                "exceed warning threshold"
            )


@dataclass(
    frozen=True,
    slots=True,
    kw_only=True,
)
class HighPercentageThreshold:
    """Percentage where higher values are worse."""

    warning: float

    critical: float

    def __post_init__(self) -> None:
        warning = _percentage(
            "warning",
            self.warning,
        )

        critical = _percentage(
            "critical",
            self.critical,
        )

        if critical <= warning:
            raise ValueError(
                "critical threshold must "
                "exceed warning threshold"
            )


@dataclass(
    frozen=True,
    slots=True,
    kw_only=True,
)
class LowPercentageThreshold:
    """Percentage where lower values are worse."""

    warning: float

    critical: float

    def __post_init__(self) -> None:
        warning = _percentage(
            "warning",
            self.warning,
        )

        critical = _percentage(
            "critical",
            self.critical,
        )

        if critical >= warning:
            raise ValueError(
                "critical threshold must "
                "be lower than warning"
            )


# ---------------------------------------------------------------------------
# Policy
# ---------------------------------------------------------------------------

@dataclass(
    frozen=True,
    slots=True,
    kw_only=True,
)
class ServiceHealthPolicy:
    """
    Configurable managed-service health policy.

    These values are operational defaults and should be adjusted according
    to workload type and SLOs.
    """

    latency_ms: HighThreshold = field(
        default_factory=lambda: HighThreshold(
            warning=500.0,
            critical=2000.0,
        )
    )

    error_rate: HighPercentageThreshold = field(
        default_factory=lambda: HighPercentageThreshold(
            warning=1.0,
            critical=5.0,
        )
    )

    http_server_error_rate: HighPercentageThreshold = field(
        default_factory=lambda: HighPercentageThreshold(
            warning=1.0,
            critical=5.0,
        )
    )

    throttle_rate: HighPercentageThreshold = field(
        default_factory=lambda: HighPercentageThreshold(
            warning=1.0,
            critical=10.0,
        )
    )

    retry_rate: HighPercentageThreshold = field(
        default_factory=lambda: HighPercentageThreshold(
            warning=5.0,
            critical=20.0,
        )
    )

    concurrency_utilization: HighPercentageThreshold = field(
        default_factory=lambda: HighPercentageThreshold(
            warning=80.0,
            critical=95.0,
        )
    )

    availability: LowPercentageThreshold = field(
        default_factory=lambda: LowPercentageThreshold(
            warning=99.0,
            critical=95.0,
        )
    )

    cdn_cache_hit_ratio: LowPercentageThreshold = field(
        default_factory=lambda: LowPercentageThreshold(
            warning=80.0,
            critical=50.0,
        )
    )

    queue_depth: HighThreshold = field(
        default_factory=lambda: HighThreshold(
            warning=1000.0,
            critical=10000.0,
        )
    )

    oldest_message_age_seconds: HighThreshold = field(
        default_factory=lambda: HighThreshold(
            warning=60.0,
            critical=300.0,
        )
    )

    consumer_lag: HighThreshold = field(
        default_factory=lambda: HighThreshold(
            warning=1000.0,
            critical=10000.0,
        )
    )

    consumer_lag_seconds: HighThreshold = field(
        default_factory=lambda: HighThreshold(
            warning=60.0,
            critical=300.0,
        )
    )

    unhealthy_instance_warning: float = 1.0

    unhealthy_instance_critical: float = 2.0

    dead_letter_warning: float = 1.0

    dead_letter_critical: float = 100.0

    timeout_warning_delta: float = 1.0

    timeout_critical_delta: float = 50.0

    workflow_failure_warning_delta: float = 1.0

    workflow_failure_critical_delta: float = 20.0

    telemetry_stale_after_seconds: float = 300.0

    missing_metrics_are_unknown: bool = True

    stopped_is_unhealthy: bool = False

    def __post_init__(self) -> None:
        if (
            self.telemetry_stale_after_seconds
            <= 0
        ):
            raise ValueError(
                "telemetry_stale_after_seconds "
                "must be greater than zero"
            )

        pairs = (
            (
                "unhealthy_instance",
                self.unhealthy_instance_warning,
                self.unhealthy_instance_critical,
            ),
            (
                "dead_letter",
                self.dead_letter_warning,
                self.dead_letter_critical,
            ),
            (
                "timeout",
                self.timeout_warning_delta,
                self.timeout_critical_delta,
            ),
            (
                "workflow_failure",
                self.workflow_failure_warning_delta,
                self.workflow_failure_critical_delta,
            ),
        )

        for (
            name,
            warning,
            critical,
        ) in pairs:
            warning = _finite(
                f"{name}_warning",
                warning,
            )

            critical = _finite(
                f"{name}_critical",
                critical,
            )

            if warning < 0:
                raise ValueError(
                    f"{name} warning threshold "
                    "must not be negative"
                )

            if critical < warning:
                raise ValueError(
                    f"{name} critical threshold "
                    "must not be below warning"
                )


# ---------------------------------------------------------------------------
# Evidence
# ---------------------------------------------------------------------------

@dataclass(
    frozen=True,
    slots=True,
    kw_only=True,
)
class ServiceHealthEvidence:
    """Evidence supporting one managed-service health check."""

    source: ServiceHealthEvidenceSource

    description: str

    metric_name: ServiceMetricName | None = None

    value: int | float | str | bool | None = None

    unit: str | None = None

    timestamp: datetime | None = None

    attributes: Mapping[str, Any] = field(
        default_factory=lambda: MappingProxyType({})
    )

    def __post_init__(self) -> None:
        if not self.description.strip():
            raise ValueError(
                "description must not be empty"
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

        object.__setattr__(
            self,
            "attributes",
            _freeze_mapping(
                self.attributes
            ),
        )


# ---------------------------------------------------------------------------
# Health check
# ---------------------------------------------------------------------------

@dataclass(
    frozen=True,
    slots=True,
    kw_only=True,
)
class ServiceHealthCheck:
    """Result of evaluating one service-health signal."""

    signal: ServiceHealthSignal

    status: HealthStatus

    summary: str

    evidence: tuple[
        ServiceHealthEvidence,
        ...
    ] = ()

    def __post_init__(self) -> None:
        if not self.summary.strip():
            raise ValueError(
                "summary must not be empty"
            )

        object.__setattr__(
            self,
            "evidence",
            tuple(
                self.evidence
            ),
        )


# ---------------------------------------------------------------------------
# Service assessment
# ---------------------------------------------------------------------------

@dataclass(
    frozen=True,
    slots=True,
    kw_only=True,
)
class ServiceHealthAssessment:
    """Complete health assessment for one managed service."""

    resource: ResourceRef

    service_class: ServiceClass

    status: HealthStatus

    evaluated_at: datetime

    checks: tuple[
        ServiceHealthCheck,
        ...
    ]

    healthy_checks: int

    degraded_checks: int

    unhealthy_checks: int

    critical_checks: int

    unknown_checks: int

    metadata: Mapping[str, Any] = field(
        default_factory=lambda: MappingProxyType({})
    )

    def __post_init__(self) -> None:
        object.__setattr__(
            self,
            "evaluated_at",
            _as_utc(
                "evaluated_at",
                self.evaluated_at,
            ),
        )

        object.__setattr__(
            self,
            "checks",
            tuple(
                self.checks
            ),
        )

        object.__setattr__(
            self,
            "metadata",
            _freeze_mapping(
                self.metadata
            ),
        )

    def check(
        self,
        signal: ServiceHealthSignal,
    ) -> ServiceHealthCheck | None:
        """Return one signal check."""

        for check in self.checks:
            if check.signal == signal:
                return check

        return None

    def to_dict(
        self,
    ) -> dict[str, Any]:
        """Return dashboard/API-friendly assessment."""

        return {
            "resource_id": (
                self.resource.resource_id
            ),
            "service_class": (
                self.service_class.value
            ),
            "status": (
                self.status.value
            ),
            "evaluated_at": (
                self.evaluated_at.isoformat()
            ),
            "healthy_checks": (
                self.healthy_checks
            ),
            "degraded_checks": (
                self.degraded_checks
            ),
            "unhealthy_checks": (
                self.unhealthy_checks
            ),
            "critical_checks": (
                self.critical_checks
            ),
            "unknown_checks": (
                self.unknown_checks
            ),
            "checks": [
                {
                    "signal": (
                        check.signal.value
                    ),
                    "status": (
                        check.status.value
                    ),
                    "summary": (
                        check.summary
                    ),
                    "evidence": [
                        {
                            "source": (
                                item.source.value
                            ),
                            "description": (
                                item.description
                            ),
                            "metric_name": (
                                item.metric_name.value
                                if item.metric_name
                                else None
                            ),
                            "value": (
                                item.value
                            ),
                            "unit": (
                                item.unit
                            ),
                            "timestamp": (
                                item.timestamp.isoformat()
                                if item.timestamp
                                else None
                            ),
                            "attributes": dict(
                                item.attributes
                            ),
                        }
                        for item
                        in check.evidence
                    ],
                }
                for check
                in self.checks
            ],
            "metadata": dict(
                self.metadata
            ),
        }


# ---------------------------------------------------------------------------
# Fleet health
# ---------------------------------------------------------------------------

@dataclass(
    frozen=True,
    slots=True,
    kw_only=True,
)
class ServiceFleetHealth:
    """Health assessment for managed services."""

    assessments: tuple[
        ServiceHealthAssessment,
        ...
    ]

    evaluated_at: datetime

    metadata: Mapping[str, Any] = field(
        default_factory=lambda: MappingProxyType({})
    )

    def __post_init__(self) -> None:
        object.__setattr__(
            self,
            "assessments",
            tuple(
                self.assessments
            ),
        )

        object.__setattr__(
            self,
            "evaluated_at",
            _as_utc(
                "evaluated_at",
                self.evaluated_at,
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
            self.assessments
        )

    def get(
        self,
        resource_id: str,
    ) -> ServiceHealthAssessment | None:
        """Return health for one service."""

        for assessment in (
            self.assessments
        ):
            if (
                assessment.resource.resource_id
                == resource_id
            ):
                return assessment

        return None

    def summary(
        self,
    ) -> dict[str, Any]:
        """Return managed-service health summary."""

        statuses = Counter(
            item.status.value
            for item
            in self.assessments
        )

        classes = Counter(
            item.service_class.value
            for item
            in self.assessments
        )

        return {
            "service_count": (
                len(
                    self.assessments
                )
            ),
            "healthy": (
                statuses[
                    HealthStatus.HEALTHY.value
                ]
            ),
            "degraded": (
                statuses[
                    HealthStatus.DEGRADED.value
                ]
            ),
            "unhealthy": (
                statuses[
                    HealthStatus.UNHEALTHY.value
                ]
            ),
            "critical": (
                statuses[
                    HealthStatus.CRITICAL.value
                ]
            ),
            "unknown": (
                statuses[
                    HealthStatus.UNKNOWN.value
                ]
            ),
            "by_service_class": dict(
                sorted(
                    classes.items()
                )
            ),
            "evaluated_at": (
                self.evaluated_at.isoformat()
            ),
        }


# ---------------------------------------------------------------------------
# Evaluator
# ---------------------------------------------------------------------------

class ServiceHealthEvaluator:
    """Evaluate normalized managed-service health."""

    __slots__ = (
        "_policy",
    )

    def __init__(
        self,
        *,
        policy: ServiceHealthPolicy | None = None,
    ) -> None:
        self._policy = (
            policy
            or ServiceHealthPolicy()
        )

    @property
    def policy(
        self,
    ) -> ServiceHealthPolicy:
        """Return active health policy."""

        return self._policy

    # ------------------------------------------------------------------
    # Single service
    # ------------------------------------------------------------------

    def evaluate(
        self,
        service: ManagedService,
        metrics: (
            ServiceMetricBatch
            | ServiceMetricIndex
        ),
        *,
        now: datetime | None = None,
    ) -> ServiceHealthAssessment:
        """Evaluate one managed cloud service."""

        evaluated_at = (
            _as_utc(
                "now",
                now,
            )
            if now is not None
            else utc_now()
        )

        index = (
            metrics
            if isinstance(
                metrics,
                ServiceMetricIndex,
            )
            else ServiceMetricIndex(
                metrics
            )
        )

        resource_id = (
            service.resource.resource_id
        )

        checks: list[
            ServiceHealthCheck
        ] = [
            self._state_check(
                service
            ),
            self._inventory_health_check(
                service
            ),
            self._freshness_check(
                index.resource(
                    resource_id
                ),
                evaluated_at,
            ),
        ]

        # Common service signals.
        checks.extend(
            (
                self._high_value_check(
                    index=index,
                    resource_id=resource_id,
                    signal=(
                        ServiceHealthSignal.LATENCY
                    ),
                    metric_name=(
                        ServiceMetricName.LATENCY
                    ),
                    threshold=(
                        self._policy.latency_ms
                    ),
                ),
                self._high_percentage_check(
                    index=index,
                    resource_id=resource_id,
                    signal=(
                        ServiceHealthSignal.ERROR_RATE
                    ),
                    metric_name=(
                        ServiceMetricName.ERROR_RATE
                    ),
                    threshold=(
                        self._policy.error_rate
                    ),
                ),
                self._high_percentage_check(
                    index=index,
                    resource_id=resource_id,
                    signal=(
                        ServiceHealthSignal.HTTP_SERVER_ERRORS
                    ),
                    metric_name=(
                        ServiceMetricName.HTTP_SERVER_ERROR_RATE
                    ),
                    threshold=(
                        self._policy.http_server_error_rate
                    ),
                ),
                self._counter_delta_check(
                    index=index,
                    resource_id=resource_id,
                    signal=(
                        ServiceHealthSignal.TIMEOUTS
                    ),
                    metric_name=(
                        ServiceMetricName.TIMEOUTS
                    ),
                    warning=(
                        self._policy.timeout_warning_delta
                    ),
                    critical=(
                        self._policy.timeout_critical_delta
                    ),
                ),
                self._high_percentage_check(
                    index=index,
                    resource_id=resource_id,
                    signal=(
                        ServiceHealthSignal.THROTTLING
                    ),
                    metric_name=(
                        ServiceMetricName.THROTTLE_RATE
                    ),
                    threshold=(
                        self._policy.throttle_rate
                    ),
                ),
                self._high_percentage_check(
                    index=index,
                    resource_id=resource_id,
                    signal=(
                        ServiceHealthSignal.RETRIES
                    ),
                    metric_name=(
                        ServiceMetricName.RETRY_RATE
                    ),
                    threshold=(
                        self._policy.retry_rate
                    ),
                ),
                self._high_percentage_check(
                    index=index,
                    resource_id=resource_id,
                    signal=(
                        ServiceHealthSignal.CONCURRENCY
                    ),
                    metric_name=(
                        ServiceMetricName.CONCURRENCY_UTILIZATION
                    ),
                    threshold=(
                        self._policy.concurrency_utilization
                    ),
                ),
                self._low_percentage_check(
                    index=index,
                    resource_id=resource_id,
                    signal=(
                        ServiceHealthSignal.AVAILABILITY
                    ),
                    metric_name=(
                        ServiceMetricName.AVAILABILITY
                    ),
                    threshold=(
                        self._policy.availability
                    ),
                ),
            )
        )

        # Capacity-based services.
        if service.service_class in {
            ServiceClass.CONTAINER,
            ServiceClass.APPLICATION,
        }:
            checks.append(
                self._high_gauge_check(
                    index=index,
                    resource_id=resource_id,
                    signal=(
                        ServiceHealthSignal.UNHEALTHY_INSTANCES
                    ),
                    metric_name=(
                        ServiceMetricName.UNHEALTHY_INSTANCE_COUNT
                    ),
                    warning=(
                        self._policy.unhealthy_instance_warning
                    ),
                    critical=(
                        self._policy.unhealthy_instance_critical
                    ),
                )
            )

        # Queues and messaging.
        if service.service_class in {
            ServiceClass.QUEUE,
            ServiceClass.MESSAGING,
            ServiceClass.TOPIC,
            ServiceClass.EVENT_BUS,
        }:
            checks.extend(
                (
                    self._high_value_check(
                        index=index,
                        resource_id=resource_id,
                        signal=(
                            ServiceHealthSignal.QUEUE_DEPTH
                        ),
                        metric_name=(
                            ServiceMetricName.QUEUE_DEPTH
                        ),
                        threshold=(
                            self._policy.queue_depth
                        ),
                    ),
                    self._high_value_check(
                        index=index,
                        resource_id=resource_id,
                        signal=(
                            ServiceHealthSignal.MESSAGE_AGE
                        ),
                        metric_name=(
                            ServiceMetricName.OLDEST_MESSAGE_AGE
                        ),
                        threshold=(
                            self._policy.oldest_message_age_seconds
                        ),
                    ),
                    self._high_gauge_check(
                        index=index,
                        resource_id=resource_id,
                        signal=(
                            ServiceHealthSignal.DEAD_LETTER_MESSAGES
                        ),
                        metric_name=(
                            ServiceMetricName.DEAD_LETTER_MESSAGES
                        ),
                        warning=(
                            self._policy.dead_letter_warning
                        ),
                        critical=(
                            self._policy.dead_letter_critical
                        ),
                    ),
                )
            )

        # Streams.
        if (
            service.service_class
            == ServiceClass.STREAM
        ):
            checks.extend(
                (
                    self._high_value_check(
                        index=index,
                        resource_id=resource_id,
                        signal=(
                            ServiceHealthSignal.CONSUMER_LAG
                        ),
                        metric_name=(
                            ServiceMetricName.CONSUMER_LAG
                        ),
                        threshold=(
                            self._policy.consumer_lag
                        ),
                    ),
                    self._high_value_check(
                        index=index,
                        resource_id=resource_id,
                        signal=(
                            ServiceHealthSignal.CONSUMER_LAG_TIME
                        ),
                        metric_name=(
                            ServiceMetricName.CONSUMER_LAG_TIME
                        ),
                        threshold=(
                            self._policy.consumer_lag_seconds
                        ),
                    ),
                )
            )

        # CDN.
        if (
            service.service_class
            == ServiceClass.CDN
        ):
            checks.append(
                self._low_percentage_check(
                    index=index,
                    resource_id=resource_id,
                    signal=(
                        ServiceHealthSignal.CDN_CACHE_HIT_RATIO
                    ),
                    metric_name=(
                        ServiceMetricName.CDN_CACHE_HIT_RATIO
                    ),
                    threshold=(
                        self._policy.cdn_cache_hit_ratio
                    ),
                )
            )

        # Workflow.
        if (
            service.service_class
            == ServiceClass.WORKFLOW
        ):
            checks.append(
                self._counter_delta_check(
                    index=index,
                    resource_id=resource_id,
                    signal=(
                        ServiceHealthSignal.WORKFLOW_FAILURES
                    ),
                    metric_name=(
                        ServiceMetricName.WORKFLOW_FAILED
                    ),
                    warning=(
                        self._policy.workflow_failure_warning_delta
                    ),
                    critical=(
                        self._policy.workflow_failure_critical_delta
                    ),
                )
            )

        return self._assessment(
            service,
            checks,
            evaluated_at,
            metric_point_count=(
                len(
                    index.resource(
                        resource_id
                    )
                )
            ),
        )

    # ------------------------------------------------------------------
    # Full inventory
    # ------------------------------------------------------------------

    def evaluate_inventory(
        self,
        inventory: ServiceInventory,
        metrics: ServiceMetricBatch,
        *,
        now: datetime | None = None,
    ) -> ServiceFleetHealth:
        """Evaluate all normalized managed services."""

        evaluated_at = (
            _as_utc(
                "now",
                now,
            )
            if now is not None
            else utc_now()
        )

        index = ServiceMetricIndex(
            metrics
        )

        assessments = tuple(
            self.evaluate(
                service,
                index,
                now=evaluated_at,
            )
            for service
            in inventory.services
        )

        return ServiceFleetHealth(
            assessments=assessments,
            evaluated_at=evaluated_at,
            metadata={
                "inventory_service_count": (
                    len(
                        inventory.services
                    )
                ),
                "metric_point_count": (
                    len(
                        metrics.points
                    )
                ),
            },
        )

    # ------------------------------------------------------------------
    # State
    # ------------------------------------------------------------------

    def _state_check(
        self,
        service: ManagedService,
    ) -> ServiceHealthCheck:
        """Evaluate normalized service operational state."""

        state = (
            service.resource.state
        )

        if state in {
            OperationalState.RUNNING,
            OperationalState.ACTIVE,
        }:
            status = (
                HealthStatus.HEALTHY
            )

            summary = (
                "Managed service is active."
            )

        elif state in {
            OperationalState.PENDING,
            OperationalState.PROVISIONING,
            OperationalState.STARTING,
            OperationalState.STOPPING,
        }:
            status = (
                HealthStatus.DEGRADED
            )

            summary = (
                "Managed service is in a "
                "transitional state."
            )

        elif state in {
            OperationalState.ERROR,
            OperationalState.FAILED,
        }:
            status = (
                HealthStatus.CRITICAL
            )

            summary = (
                "Managed service is in a "
                "failed state."
            )

        elif state in {
            OperationalState.STOPPED,
            OperationalState.SUSPENDED,
        }:
            if (
                self._policy.stopped_is_unhealthy
            ):
                status = (
                    HealthStatus.UNHEALTHY
                )

            else:
                status = (
                    HealthStatus.UNKNOWN
                )

            summary = (
                "Managed service is stopped "
                "or suspended."
            )

        else:
            status = (
                HealthStatus.UNKNOWN
            )

            summary = (
                "Managed-service operational "
                "state is unknown."
            )

        return ServiceHealthCheck(
            signal=(
                ServiceHealthSignal.RESOURCE_STATE
            ),
            status=status,
            summary=summary,
            evidence=(
                ServiceHealthEvidence(
                    source=(
                        ServiceHealthEvidenceSource.INVENTORY
                    ),
                    description=(
                        "normalized managed-service "
                        "operational state"
                    ),
                    value=(
                        state.value
                    ),
                ),
            ),
        )

    # ------------------------------------------------------------------
    # Inventory health
    # ------------------------------------------------------------------

    @staticmethod
    def _inventory_health_check(
        service: ManagedService,
    ) -> ServiceHealthCheck:
        """Use provider-normalized service health."""

        status = (
            service.resource.health
        )

        return ServiceHealthCheck(
            signal=(
                ServiceHealthSignal.INVENTORY_HEALTH
            ),
            status=status,
            summary=(
                "Provider-normalized managed-service "
                f"health is {status.value}."
            ),
            evidence=(
                ServiceHealthEvidence(
                    source=(
                        ServiceHealthEvidenceSource.INVENTORY
                    ),
                    description=(
                        "provider-normalized "
                        "service resource health"
                    ),
                    value=(
                        status.value
                    ),
                ),
            ),
        )

    # ------------------------------------------------------------------
    # Freshness
    # ------------------------------------------------------------------

    def _freshness_check(
        self,
        points: Sequence[
            ServiceMetricPoint
        ],
        now: datetime,
    ) -> ServiceHealthCheck:
        """Evaluate telemetry freshness."""

        if not points:
            return ServiceHealthCheck(
                signal=(
                    ServiceHealthSignal.TELEMETRY_FRESHNESS
                ),
                status=(
                    HealthStatus.UNKNOWN
                ),
                summary=(
                    "No managed-service telemetry "
                    "is available."
                ),
            )

        latest = max(
            point.timestamp
            for point
            in points
        )

        age = max(
            0.0,
            (
                now - latest
            ).total_seconds(),
        )

        threshold = (
            self._policy.telemetry_stale_after_seconds
        )

        if age <= threshold:
            status = (
                HealthStatus.HEALTHY
            )

            summary = (
                "Managed-service telemetry "
                "is current."
            )

        elif (
            age
            <= threshold * 2
        ):
            status = (
                HealthStatus.DEGRADED
            )

            summary = (
                "Managed-service telemetry "
                "is stale."
            )

        else:
            status = (
                HealthStatus.UNKNOWN
            )

            summary = (
                "Managed-service telemetry "
                "is too old for reliable "
                "metric-based health."
            )

        return ServiceHealthCheck(
            signal=(
                ServiceHealthSignal.TELEMETRY_FRESHNESS
            ),
            status=status,
            summary=summary,
            evidence=(
                ServiceHealthEvidence(
                    source=(
                        ServiceHealthEvidenceSource.DERIVED
                    ),
                    description=(
                        "age of latest "
                        "managed-service metric"
                    ),
                    value=age,
                    unit="s",
                    timestamp=latest,
                    attributes={
                        "stale_after_seconds": (
                            threshold
                        ),
                    },
                ),
            ),
        )

    # ------------------------------------------------------------------
    # High percentage
    # ------------------------------------------------------------------

    def _high_percentage_check(
        self,
        *,
        index: ServiceMetricIndex,
        resource_id: str,
        signal: ServiceHealthSignal,
        metric_name: ServiceMetricName,
        threshold: HighPercentageThreshold,
    ) -> ServiceHealthCheck:
        """Evaluate percentage where high values are undesirable."""

        point = self._latest_worst(
            index,
            resource_id,
            metric_name,
            highest=True,
        )

        if point is None:
            return self._missing(
                signal,
                metric_name,
            )

        value = float(
            point.value
        )

        if value >= threshold.critical:
            status = (
                HealthStatus.CRITICAL
            )

        elif value >= threshold.warning:
            status = (
                HealthStatus.DEGRADED
            )

        else:
            status = (
                HealthStatus.HEALTHY
            )

        return self._metric_check(
            signal=signal,
            status=status,
            point=point,
            warning=(
                threshold.warning
            ),
            critical=(
                threshold.critical
            ),
        )

    # ------------------------------------------------------------------
    # Low percentage
    # ------------------------------------------------------------------

    def _low_percentage_check(
        self,
        *,
        index: ServiceMetricIndex,
        resource_id: str,
        signal: ServiceHealthSignal,
        metric_name: ServiceMetricName,
        threshold: LowPercentageThreshold,
    ) -> ServiceHealthCheck:
        """Evaluate percentage where low values are undesirable."""

        point = self._latest_worst(
            index,
            resource_id,
            metric_name,
            highest=False,
        )

        if point is None:
            return self._missing(
                signal,
                metric_name,
            )

        value = float(
            point.value
        )

        if value <= threshold.critical:
            status = (
                HealthStatus.CRITICAL
            )

        elif value <= threshold.warning:
            status = (
                HealthStatus.DEGRADED
            )

        else:
            status = (
                HealthStatus.HEALTHY
            )

        return self._metric_check(
            signal=signal,
            status=status,
            point=point,
            warning=(
                threshold.warning
            ),
            critical=(
                threshold.critical
            ),
        )

    # ------------------------------------------------------------------
    # High numeric value
    # ------------------------------------------------------------------

    def _high_value_check(
        self,
        *,
        index: ServiceMetricIndex,
        resource_id: str,
        signal: ServiceHealthSignal,
        metric_name: ServiceMetricName,
        threshold: HighThreshold,
    ) -> ServiceHealthCheck:
        """Evaluate gauge where high values are undesirable."""

        point = self._latest_worst(
            index,
            resource_id,
            metric_name,
            highest=True,
        )

        if point is None:
            return self._missing(
                signal,
                metric_name,
            )

        value = float(
            point.value
        )

        if value >= threshold.critical:
            status = (
                HealthStatus.CRITICAL
            )

        elif value >= threshold.warning:
            status = (
                HealthStatus.DEGRADED
            )

        else:
            status = (
                HealthStatus.HEALTHY
            )

        return self._metric_check(
            signal=signal,
            status=status,
            point=point,
            warning=(
                threshold.warning
            ),
            critical=(
                threshold.critical
            ),
        )

    # ------------------------------------------------------------------
    # High gauge
    # ------------------------------------------------------------------

    def _high_gauge_check(
        self,
        *,
        index: ServiceMetricIndex,
        resource_id: str,
        signal: ServiceHealthSignal,
        metric_name: ServiceMetricName,
        warning: float,
        critical: float,
    ) -> ServiceHealthCheck:
        """Evaluate latest gauge against thresholds."""

        point = self._latest_worst(
            index,
            resource_id,
            metric_name,
            highest=True,
        )

        if point is None:
            return self._missing(
                signal,
                metric_name,
            )

        value = float(
            point.value
        )

        if value >= critical:
            status = (
                HealthStatus.CRITICAL
            )

        elif value >= warning:
            status = (
                HealthStatus.DEGRADED
            )

        else:
            status = (
                HealthStatus.HEALTHY
            )

        return self._metric_check(
            signal=signal,
            status=status,
            point=point,
            warning=warning,
            critical=critical,
        )

    # ------------------------------------------------------------------
    # Counter delta
    # ------------------------------------------------------------------

    def _counter_delta_check(
        self,
        *,
        index: ServiceMetricIndex,
        resource_id: str,
        signal: ServiceHealthSignal,
        metric_name: ServiceMetricName,
        warning: float,
        critical: float,
    ) -> ServiceHealthCheck:
        """
        Evaluate growth of a monotonic counter.

        Dimension series are calculated independently before aggregation.
        """

        points = tuple(
            point
            for point
            in index.resource(
                resource_id
            )
            if point.name
            == metric_name
        )

        groups: dict[
            tuple[
                tuple[str, str],
                ...
            ],
            list[
                ServiceMetricPoint
            ],
        ] = {}

        for point in points:
            key = tuple(
                sorted(
                    point.dimensions.items()
                )
            )

            groups.setdefault(
                key,
                [],
            ).append(
                point
            )

        total_delta = 0.0

        usable = 0

        evidence: list[
            ServiceHealthEvidence
        ] = []

        for dimensions, series in (
            groups.items()
        ):
            ordered = sorted(
                series,
                key=lambda item: (
                    item.timestamp
                ),
            )

            if len(ordered) < 2:
                continue

            usable += 1

            previous = float(
                ordered[-2].value
            )

            current = float(
                ordered[-1].value
            )

            delta = (
                current - previous
            )

            if delta < 0:
                # Counter reset after service restart/provider rollover.
                delta = max(
                    0.0,
                    current,
                )

            total_delta += (
                delta
            )

            evidence.append(
                ServiceHealthEvidence(
                    source=(
                        ServiceHealthEvidenceSource.DERIVED
                    ),
                    description=(
                        "difference between two "
                        "latest counter samples"
                    ),
                    metric_name=(
                        metric_name
                    ),
                    value=delta,
                    unit=(
                        ordered[-1].unit.value
                    ),
                    timestamp=(
                        ordered[-1].timestamp
                    ),
                    attributes=dict(
                        dimensions
                    ),
                )
            )

        if usable == 0:
            return ServiceHealthCheck(
                signal=signal,
                status=(
                    HealthStatus.UNKNOWN
                ),
                summary=(
                    f"Not enough "
                    f"{metric_name.value} samples "
                    "are available to calculate "
                    "counter growth."
                ),
            )

        if total_delta >= critical:
            status = (
                HealthStatus.CRITICAL
            )

        elif total_delta >= warning:
            status = (
                HealthStatus.DEGRADED
            )

        else:
            status = (
                HealthStatus.HEALTHY
            )

        evidence.append(
            ServiceHealthEvidence(
                source=(
                    ServiceHealthEvidenceSource.POLICY
                ),
                description=(
                    "aggregate counter growth "
                    "evaluated against policy"
                ),
                value=(
                    total_delta
                ),
                attributes={
                    "warning_threshold": (
                        warning
                    ),
                    "critical_threshold": (
                        critical
                    ),
                },
            )
        )

        return ServiceHealthCheck(
            signal=signal,
            status=status,
            summary=(
                f"{metric_name.value} growth "
                f"is {self._status_phrase(status)}."
            ),
            evidence=tuple(
                evidence
            ),
        )

    # ------------------------------------------------------------------
    # Latest metric
    # ------------------------------------------------------------------

    @staticmethod
    def _latest_worst(
        index: ServiceMetricIndex,
        resource_id: str,
        metric_name: ServiceMetricName,
        *,
        highest: bool,
    ) -> ServiceMetricPoint | None:
        """Return worst point at the newest timestamp."""

        points = tuple(
            point
            for point
            in index.resource(
                resource_id
            )
            if point.name
            == metric_name
        )

        if not points:
            return None

        latest_timestamp = max(
            point.timestamp
            for point
            in points
        )

        latest = tuple(
            point
            for point
            in points
            if point.timestamp
            == latest_timestamp
        )

        selector = (
            max
            if highest
            else min
        )

        return selector(
            latest,
            key=lambda point: (
                float(
                    point.value
                )
            ),
        )

    # ------------------------------------------------------------------
    # Missing metric
    # ------------------------------------------------------------------

    def _missing(
        self,
        signal: ServiceHealthSignal,
        metric_name: ServiceMetricName,
    ) -> ServiceHealthCheck:
        """Return health result for unavailable telemetry."""

        status = (
            HealthStatus.UNKNOWN
            if (
                self._policy.missing_metrics_are_unknown
            )
            else HealthStatus.HEALTHY
        )

        return ServiceHealthCheck(
            signal=signal,
            status=status,
            summary=(
                f"No {metric_name.value} "
                "telemetry is available."
            ),
        )

    # ------------------------------------------------------------------
    # Metric check
    # ------------------------------------------------------------------

    @staticmethod
    def _metric_check(
        *,
        signal: ServiceHealthSignal,
        status: HealthStatus,
        point: ServiceMetricPoint,
        warning: float,
        critical: float,
    ) -> ServiceHealthCheck:
        """Create metric-backed service health check."""

        return ServiceHealthCheck(
            signal=signal,
            status=status,
            summary=(
                f"{point.name.value} is "
                f"{ServiceHealthEvaluator._status_phrase(status)}."
            ),
            evidence=(
                ServiceHealthEvidence(
                    source=(
                        ServiceHealthEvidenceSource.METRIC
                    ),
                    description=(
                        "latest worst matching "
                        "managed-service metric"
                    ),
                    metric_name=(
                        point.name
                    ),
                    value=(
                        point.value
                    ),
                    unit=(
                        point.unit.value
                    ),
                    timestamp=(
                        point.timestamp
                    ),
                    attributes={
                        **dict(
                            point.dimensions
                        ),
                        "warning_threshold": (
                            warning
                        ),
                        "critical_threshold": (
                            critical
                        ),
                    },
                ),
            ),
        )

    # ------------------------------------------------------------------
    # Complete assessment
    # ------------------------------------------------------------------

    @staticmethod
    def _assessment(
        service: ManagedService,
        checks: Sequence[
            ServiceHealthCheck
        ],
        evaluated_at: datetime,
        *,
        metric_point_count: int,
    ) -> ServiceHealthAssessment:
        """Create complete managed-service health assessment."""

        counts = Counter(
            check.status
            for check
            in checks
        )

        return ServiceHealthAssessment(
            resource=(
                service.resource.ref
            ),
            service_class=(
                service.service_class
            ),
            status=(
                ServiceHealthEvaluator._overall_status(
                    checks
                )
            ),
            evaluated_at=(
                evaluated_at
            ),
            checks=tuple(
                checks
            ),
            healthy_checks=(
                counts[
                    HealthStatus.HEALTHY
                ]
            ),
            degraded_checks=(
                counts[
                    HealthStatus.DEGRADED
                ]
            ),
            unhealthy_checks=(
                counts[
                    HealthStatus.UNHEALTHY
                ]
            ),
            critical_checks=(
                counts[
                    HealthStatus.CRITICAL
                ]
            ),
            unknown_checks=(
                counts[
                    HealthStatus.UNKNOWN
                ]
            ),
            metadata={
                "service_type": (
                    service.service_type
                ),
                "metric_point_count": (
                    metric_point_count
                ),
            },
        )

    # ------------------------------------------------------------------
    # Overall state
    # ------------------------------------------------------------------

    @staticmethod
    def _overall_status(
        checks: Sequence[
            ServiceHealthCheck
        ],
    ) -> HealthStatus:
        """Calculate overall managed-service health."""

        statuses = {
            check.status
            for check
            in checks
        }

        if (
            HealthStatus.CRITICAL
            in statuses
        ):
            return (
                HealthStatus.CRITICAL
            )

        if (
            HealthStatus.UNHEALTHY
            in statuses
        ):
            return (
                HealthStatus.UNHEALTHY
            )

        if (
            HealthStatus.DEGRADED
            in statuses
        ):
            return (
                HealthStatus.DEGRADED
            )

        if (
            HealthStatus.HEALTHY
            in statuses
        ):
            return (
                HealthStatus.HEALTHY
            )

        return (
            HealthStatus.UNKNOWN
        )

    @staticmethod
    def _status_phrase(
        status: HealthStatus,
    ) -> str:
        """Return concise policy result."""

        if (
            status
            == HealthStatus.HEALTHY
        ):
            return "within policy limits"

        if (
            status
            == HealthStatus.DEGRADED
        ):
            return "at warning level"

        if (
            status
            == HealthStatus.CRITICAL
        ):
            return "at critical level"

        if (
            status
            == HealthStatus.UNHEALTHY
        ):
            return "unhealthy"

        return "unknown"


# ---------------------------------------------------------------------------
# Dashboard representation
# ---------------------------------------------------------------------------

def service_health_dashboard_data(
    health: ServiceFleetHealth,
) -> dict[str, Any]:
    """Return managed-service health suitable for OSHA API/console."""

    return {
        "summary": (
            health.summary()
        ),
        "services": [
            assessment.to_dict()
            for assessment
            in health.assessments
        ],
    }


# ---------------------------------------------------------------------------
# Public API
# ---------------------------------------------------------------------------

__all__ = [
    "HighPercentageThreshold",
    "HighThreshold",
    "LowPercentageThreshold",
    "ServiceFleetHealth",
    "ServiceHealthAssessment",
    "ServiceHealthCheck",
    "ServiceHealthEvaluator",
    "ServiceHealthEvidence",
    "ServiceHealthEvidenceSource",
    "ServiceHealthPolicy",
    "ServiceHealthSignal",
    "service_health_dashboard_data",
]
