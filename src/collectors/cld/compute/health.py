"""
Compute health evaluation for the OSHA cloud collector.

This module evaluates normalized compute resources and compute telemetry to
produce provider-neutral health assessments.

It consumes:

- ComputeInstance inventory records
- ComputeMetricBatch telemetry records
- normalized operational state
- latest CPU measurements
- latest memory measurements
- latest disk measurements
- latest filesystem measurements
- latest network error/drop measurements
- availability measurements
- GPU measurements where present

It produces:

- overall compute health
- per-signal health checks
- health reasons
- evidence used for decisions
- configurable thresholds
- dashboard/API-friendly summaries

Important:

Health thresholds in this module are OSHA policy defaults. They are not
provider SLA guarantees. Deployments may override them according to their
own infrastructure, workloads, SLOs, and operational policies.
"""

from __future__ import annotations

import math
from collections import Counter
from collections.abc import Mapping
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from enum import StrEnum
from types import MappingProxyType
from typing import Any

from ..core.models import (
    HealthStatus,
    OperationalState,
    ResourceRef,
)
from .inventory import (
    ComputeInstance,
    ComputeInventory,
)
from .metrics import (
    ComputeMetricBatch,
    ComputeMetricIndex,
    ComputeMetricName,
    ComputeMetricPoint,
)


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def utc_now() -> datetime:
    """Return timezone-aware UTC time."""

    return datetime.now(timezone.utc)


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
    """Return an immutable shallow mapping."""

    if not values:
        return MappingProxyType({})

    return MappingProxyType(
        dict(values)
    )


def _validate_percentage(
    name: str,
    value: float,
) -> float:
    """Validate a percentage."""

    numeric = float(
        value
    )

    if not math.isfinite(
        numeric
    ):
        raise ValueError(
            f"{name} must be finite"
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
# Health signal
# ---------------------------------------------------------------------------

class ComputeHealthSignal(StrEnum):
    """Individual compute health signal."""

    INSTANCE_STATE = "instance_state"

    INVENTORY_HEALTH = "inventory_health"

    TELEMETRY_FRESHNESS = (
        "telemetry_freshness"
    )

    CPU_UTILIZATION = (
        "cpu_utilization"
    )

    CPU_SATURATION = (
        "cpu_saturation"
    )

    MEMORY_UTILIZATION = (
        "memory_utilization"
    )

    MEMORY_PRESSURE = (
        "memory_pressure"
    )

    SWAP_UTILIZATION = (
        "swap_utilization"
    )

    DISK_UTILIZATION = (
        "disk_utilization"
    )

    FILESYSTEM_UTILIZATION = (
        "filesystem_utilization"
    )

    NETWORK_ERRORS = (
        "network_errors"
    )

    NETWORK_DROPS = (
        "network_drops"
    )

    AVAILABILITY = (
        "availability"
    )

    GPU_UTILIZATION = (
        "gpu_utilization"
    )

    GPU_MEMORY_UTILIZATION = (
        "gpu_memory_utilization"
    )


# ---------------------------------------------------------------------------
# Health source
# ---------------------------------------------------------------------------

class HealthEvidenceSource(StrEnum):
    """Origin of a health decision."""

    INVENTORY = "inventory"

    METRIC = "metric"

    DERIVED = "derived"

    POLICY = "policy"


# ---------------------------------------------------------------------------
# Threshold
# ---------------------------------------------------------------------------

@dataclass(
    frozen=True,
    slots=True,
    kw_only=True,
)
class PercentageThreshold:
    """
    Warning/critical threshold for metrics where higher values are worse.
    """

    warning: float

    critical: float

    def __post_init__(self) -> None:
        warning = _validate_percentage(
            "warning",
            self.warning,
        )

        critical = _validate_percentage(
            "critical",
            self.critical,
        )

        if critical <= warning:
            raise ValueError(
                "critical threshold must be "
                "greater than warning threshold"
            )


@dataclass(
    frozen=True,
    slots=True,
    kw_only=True,
)
class LowerPercentageThreshold:
    """
    Warning/critical threshold for metrics where lower values are worse.
    """

    warning: float

    critical: float

    def __post_init__(self) -> None:
        warning = _validate_percentage(
            "warning",
            self.warning,
        )

        critical = _validate_percentage(
            "critical",
            self.critical,
        )

        if critical >= warning:
            raise ValueError(
                "critical threshold must be "
                "less than warning threshold"
            )


# ---------------------------------------------------------------------------
# Health policy
# ---------------------------------------------------------------------------

@dataclass(
    frozen=True,
    slots=True,
    kw_only=True,
)
class ComputeHealthPolicy:
    """
    Configurable OSHA compute health policy.

    These values are operational defaults only and may be overridden by
    deployment configuration.
    """

    cpu_utilization: PercentageThreshold = field(
        default_factory=lambda: PercentageThreshold(
            warning=80.0,
            critical=95.0,
        )
    )

    cpu_saturation: PercentageThreshold = field(
        default_factory=lambda: PercentageThreshold(
            warning=75.0,
            critical=90.0,
        )
    )

    memory_utilization: PercentageThreshold = field(
        default_factory=lambda: PercentageThreshold(
            warning=80.0,
            critical=95.0,
        )
    )

    memory_pressure: PercentageThreshold = field(
        default_factory=lambda: PercentageThreshold(
            warning=70.0,
            critical=90.0,
        )
    )

    swap_utilization: PercentageThreshold = field(
        default_factory=lambda: PercentageThreshold(
            warning=50.0,
            critical=85.0,
        )
    )

    disk_utilization: PercentageThreshold = field(
        default_factory=lambda: PercentageThreshold(
            warning=80.0,
            critical=95.0,
        )
    )

    filesystem_utilization: PercentageThreshold = field(
        default_factory=lambda: PercentageThreshold(
            warning=80.0,
            critical=95.0,
        )
    )

    gpu_utilization: PercentageThreshold = field(
        default_factory=lambda: PercentageThreshold(
            warning=90.0,
            critical=98.0,
        )
    )

    gpu_memory_utilization: PercentageThreshold = field(
        default_factory=lambda: PercentageThreshold(
            warning=85.0,
            critical=95.0,
        )
    )

    availability: LowerPercentageThreshold = field(
        default_factory=lambda: LowerPercentageThreshold(
            warning=99.0,
            critical=95.0,
        )
    )

    telemetry_stale_after_seconds: float = 300.0

    network_error_warning_delta: float = 1.0

    network_error_critical_delta: float = 100.0

    network_drop_warning_delta: float = 1.0

    network_drop_critical_delta: float = 100.0

    stopped_is_unhealthy: bool = False

    missing_metrics_are_unknown: bool = True

    def __post_init__(self) -> None:
        if (
            self.telemetry_stale_after_seconds
            <= 0
        ):
            raise ValueError(
                "telemetry_stale_after_seconds "
                "must be greater than zero"
            )

        for name in (
            "network_error_warning_delta",
            "network_error_critical_delta",
            "network_drop_warning_delta",
            "network_drop_critical_delta",
        ):
            value = float(
                getattr(
                    self,
                    name,
                )
            )

            if not math.isfinite(
                value
            ):
                raise ValueError(
                    f"{name} must be finite"
                )

            if value < 0:
                raise ValueError(
                    f"{name} must not be negative"
                )

        if (
            self.network_error_critical_delta
            < self.network_error_warning_delta
        ):
            raise ValueError(
                "network error critical threshold "
                "must not be lower than warning"
            )

        if (
            self.network_drop_critical_delta
            < self.network_drop_warning_delta
        ):
            raise ValueError(
                "network drop critical threshold "
                "must not be lower than warning"
            )


# ---------------------------------------------------------------------------
# Evidence
# ---------------------------------------------------------------------------

@dataclass(
    frozen=True,
    slots=True,
    kw_only=True,
)
class ComputeHealthEvidence:
    """Evidence supporting one health check."""

    source: HealthEvidenceSource

    description: str

    metric_name: ComputeMetricName | None = None

    value: int | float | str | None = None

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
# Individual health check
# ---------------------------------------------------------------------------

@dataclass(
    frozen=True,
    slots=True,
    kw_only=True,
)
class ComputeHealthCheck:
    """Result of evaluating one compute health signal."""

    signal: ComputeHealthSignal

    status: HealthStatus

    summary: str

    evidence: tuple[
        ComputeHealthEvidence,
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
# Instance assessment
# ---------------------------------------------------------------------------

@dataclass(
    frozen=True,
    slots=True,
    kw_only=True,
)
class ComputeHealthAssessment:
    """Complete health assessment for one compute instance."""

    resource: ResourceRef

    status: HealthStatus

    evaluated_at: datetime

    checks: tuple[
        ComputeHealthCheck,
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
        signal: ComputeHealthSignal,
    ) -> ComputeHealthCheck | None:
        """Return one signal assessment."""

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
# Fleet assessment
# ---------------------------------------------------------------------------

@dataclass(
    frozen=True,
    slots=True,
    kw_only=True,
)
class ComputeFleetHealth:
    """Health assessment for a compute inventory."""

    assessments: tuple[
        ComputeHealthAssessment,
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

    def summary(
        self,
    ) -> dict[str, Any]:
        """Return console/API-friendly fleet health summary."""

        counts = Counter(
            assessment.status.value
            for assessment
            in self.assessments
        )

        return {
            "resource_count": (
                len(
                    self.assessments
                )
            ),
            "healthy": (
                counts[
                    HealthStatus.HEALTHY.value
                ]
            ),
            "degraded": (
                counts[
                    HealthStatus.DEGRADED.value
                ]
            ),
            "unhealthy": (
                counts[
                    HealthStatus.UNHEALTHY.value
                ]
            ),
            "critical": (
                counts[
                    HealthStatus.CRITICAL.value
                ]
            ),
            "unknown": (
                counts[
                    HealthStatus.UNKNOWN.value
                ]
            ),
            "evaluated_at": (
                self.evaluated_at.isoformat()
            ),
        }

    def get(
        self,
        resource_id: str,
    ) -> ComputeHealthAssessment | None:
        """Return health assessment for a resource."""

        for assessment in (
            self.assessments
        ):
            if (
                assessment.resource.resource_id
                == resource_id
            ):
                return assessment

        return None


# ---------------------------------------------------------------------------
# Health evaluator
# ---------------------------------------------------------------------------

class ComputeHealthEvaluator:
    """Evaluate compute resource health from inventory and telemetry."""

    __slots__ = (
        "_policy",
    )

    def __init__(
        self,
        *,
        policy: ComputeHealthPolicy | None = None,
    ) -> None:
        self._policy = (
            policy
            or ComputeHealthPolicy()
        )

    @property
    def policy(
        self,
    ) -> ComputeHealthPolicy:
        """Return current health policy."""

        return self._policy

    # ------------------------------------------------------------------
    # Single instance
    # ------------------------------------------------------------------

    def evaluate(
        self,
        instance: ComputeInstance,
        metrics: (
            ComputeMetricBatch
            | ComputeMetricIndex
        ),
        *,
        now: datetime | None = None,
    ) -> ComputeHealthAssessment:
        """Evaluate one compute instance."""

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
                ComputeMetricIndex,
            )
            else ComputeMetricIndex(
                metrics
            )
        )

        resource = (
            instance.resource
        )

        checks: list[
            ComputeHealthCheck
        ] = []

        checks.append(
            self._evaluate_state(
                instance
            )
        )

        checks.append(
            self._evaluate_inventory_health(
                instance
            )
        )

        resource_metrics = (
            index.resource(
                resource.resource_id
            )
        )

        checks.append(
            self._evaluate_freshness(
                resource_metrics,
                evaluated_at,
            )
        )

        percentage_checks = (
            (
                ComputeHealthSignal.CPU_UTILIZATION,
                ComputeMetricName.CPU_UTILIZATION,
                self._policy.cpu_utilization,
            ),
            (
                ComputeHealthSignal.CPU_SATURATION,
                ComputeMetricName.CPU_SATURATION,
                self._policy.cpu_saturation,
            ),
            (
                ComputeHealthSignal.MEMORY_UTILIZATION,
                ComputeMetricName.MEMORY_UTILIZATION,
                self._policy.memory_utilization,
            ),
            (
                ComputeHealthSignal.MEMORY_PRESSURE,
                ComputeMetricName.MEMORY_PRESSURE,
                self._policy.memory_pressure,
            ),
            (
                ComputeHealthSignal.SWAP_UTILIZATION,
                ComputeMetricName.SWAP_UTILIZATION,
                self._policy.swap_utilization,
            ),
            (
                ComputeHealthSignal.DISK_UTILIZATION,
                ComputeMetricName.DISK_UTILIZATION,
                self._policy.disk_utilization,
            ),
            (
                ComputeHealthSignal.FILESYSTEM_UTILIZATION,
                ComputeMetricName.FILESYSTEM_UTILIZATION,
                self._policy.filesystem_utilization,
            ),
            (
                ComputeHealthSignal.GPU_UTILIZATION,
                ComputeMetricName.GPU_UTILIZATION,
                self._policy.gpu_utilization,
            ),
            (
                ComputeHealthSignal.GPU_MEMORY_UTILIZATION,
                ComputeMetricName.GPU_MEMORY_UTILIZATION,
                self._policy.gpu_memory_utilization,
            ),
        )

        for (
            signal,
            metric_name,
            threshold,
        ) in percentage_checks:
            checks.append(
                self._evaluate_high_percentage(
                    index=index,
                    resource_id=(
                        resource.resource_id
                    ),
                    signal=signal,
                    metric_name=metric_name,
                    threshold=threshold,
                )
            )

        checks.append(
            self._evaluate_availability(
                index=index,
                resource_id=(
                    resource.resource_id
                ),
            )
        )

        checks.append(
            self._evaluate_counter_delta(
                index=index,
                resource_id=(
                    resource.resource_id
                ),
                signal=(
                    ComputeHealthSignal.NETWORK_ERRORS
                ),
                metric_names=(
                    ComputeMetricName.NETWORK_RECEIVE_ERRORS,
                    ComputeMetricName.NETWORK_TRANSMIT_ERRORS,
                ),
                warning=(
                    self._policy.network_error_warning_delta
                ),
                critical=(
                    self._policy.network_error_critical_delta
                ),
            )
        )

        checks.append(
            self._evaluate_counter_delta(
                index=index,
                resource_id=(
                    resource.resource_id
                ),
                signal=(
                    ComputeHealthSignal.NETWORK_DROPS
                ),
                metric_names=(
                    ComputeMetricName.NETWORK_RECEIVE_DROPPED,
                    ComputeMetricName.NETWORK_TRANSMIT_DROPPED,
                ),
                warning=(
                    self._policy.network_drop_warning_delta
                ),
                critical=(
                    self._policy.network_drop_critical_delta
                ),
            )
        )

        overall = (
            self._overall_status(
                checks
            )
        )

        counts = Counter(
            check.status
            for check
            in checks
        )

        return ComputeHealthAssessment(
            resource=resource.ref,
            status=overall,
            evaluated_at=evaluated_at,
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
                "metric_point_count": (
                    len(
                        resource_metrics
                    )
                ),
            },
        )

    # ------------------------------------------------------------------
    # Fleet
    # ------------------------------------------------------------------

    def evaluate_inventory(
        self,
        inventory: ComputeInventory,
        metrics: ComputeMetricBatch,
        *,
        now: datetime | None = None,
    ) -> ComputeFleetHealth:
        """Evaluate every resource in a compute inventory."""

        evaluated_at = (
            _as_utc(
                "now",
                now,
            )
            if now is not None
            else utc_now()
        )

        index = ComputeMetricIndex(
            metrics
        )

        assessments = tuple(
            self.evaluate(
                instance,
                index,
                now=evaluated_at,
            )
            for instance
            in inventory.instances
        )

        return ComputeFleetHealth(
            assessments=assessments,
            evaluated_at=(
                evaluated_at
            ),
            metadata={
                "inventory_size": (
                    len(
                        inventory.instances
                    )
                ),
                "metric_points": (
                    len(
                        metrics.points
                    )
                ),
            },
        )

    # ------------------------------------------------------------------
    # Inventory state
    # ------------------------------------------------------------------

    def _evaluate_state(
        self,
        instance: ComputeInstance,
    ) -> ComputeHealthCheck:
        """Evaluate compute lifecycle state."""

        state = (
            instance.resource.state
        )

        evidence = (
            ComputeHealthEvidence(
                source=(
                    HealthEvidenceSource.INVENTORY
                ),
                description=(
                    "compute operational state"
                ),
                value=state.value,
            ),
        )

        if state in {
            OperationalState.RUNNING,
            OperationalState.ACTIVE,
        }:
            status = (
                HealthStatus.HEALTHY
            )

            summary = (
                "Compute instance is running."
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
                "Compute instance is in a "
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
                "Compute instance is in a "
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

                summary = (
                    "Compute instance is not "
                    "running."
                )

            else:
                status = (
                    HealthStatus.UNKNOWN
                )

                summary = (
                    "Compute instance is stopped "
                    "or suspended; health cannot "
                    "be inferred from state alone."
                )

        elif state in {
            OperationalState.DELETING,
            OperationalState.DELETED,
        }:
            status = (
                HealthStatus.UNKNOWN
            )

            summary = (
                "Compute instance is deleting "
                "or deleted."
            )

        else:
            status = (
                HealthStatus.UNKNOWN
            )

            summary = (
                "Compute operational state "
                "is unknown."
            )

        return ComputeHealthCheck(
            signal=(
                ComputeHealthSignal.INSTANCE_STATE
            ),
            status=status,
            summary=summary,
            evidence=evidence,
        )

    # ------------------------------------------------------------------
    # Inventory health
    # ------------------------------------------------------------------

    @staticmethod
    def _evaluate_inventory_health(
        instance: ComputeInstance,
    ) -> ComputeHealthCheck:
        """Use provider-normalized inventory health."""

        status = (
            instance.resource.health
        )

        return ComputeHealthCheck(
            signal=(
                ComputeHealthSignal.INVENTORY_HEALTH
            ),
            status=status,
            summary=(
                "Provider-normalized inventory "
                f"health is {status.value}."
            ),
            evidence=(
                ComputeHealthEvidence(
                    source=(
                        HealthEvidenceSource.INVENTORY
                    ),
                    description=(
                        "provider-normalized "
                        "resource health"
                    ),
                    value=status.value,
                ),
            ),
        )

    # ------------------------------------------------------------------
    # Freshness
    # ------------------------------------------------------------------

    def _evaluate_freshness(
        self,
        points: tuple[
            ComputeMetricPoint,
            ...
        ],
        now: datetime,
    ) -> ComputeHealthCheck:
        """Evaluate telemetry freshness."""

        if not points:
            return ComputeHealthCheck(
                signal=(
                    ComputeHealthSignal.TELEMETRY_FRESHNESS
                ),
                status=(
                    HealthStatus.UNKNOWN
                ),
                summary=(
                    "No compute telemetry "
                    "is available."
                ),
            )

        latest = max(
            point.timestamp
            for point
            in points
        )

        age = (
            now - latest
        ).total_seconds()

        if age < 0:
            # Small clock differences should not make telemetry unhealthy.
            age = 0.0

        threshold = (
            self._policy.telemetry_stale_after_seconds
        )

        if age <= threshold:
            status = HealthStatus.HEALTHY

            summary = (
                "Compute telemetry is current."
            )

        elif age <= (
            threshold * 2
        ):
            status = (
                HealthStatus.DEGRADED
            )

            summary = (
                "Compute telemetry is stale."
            )

        else:
            status = (
                HealthStatus.UNKNOWN
            )

            summary = (
                "Compute telemetry is too old "
                "for reliable health evaluation."
            )

        return ComputeHealthCheck(
            signal=(
                ComputeHealthSignal.TELEMETRY_FRESHNESS
            ),
            status=status,
            summary=summary,
            evidence=(
                ComputeHealthEvidence(
                    source=(
                        HealthEvidenceSource.DERIVED
                    ),
                    description=(
                        "age of latest compute "
                        "metric"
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
    # Percentage signals
    # ------------------------------------------------------------------

    def _evaluate_high_percentage(
        self,
        *,
        index: ComputeMetricIndex,
        resource_id: str,
        signal: ComputeHealthSignal,
        metric_name: ComputeMetricName,
        threshold: PercentageThreshold,
    ) -> ComputeHealthCheck:
        """Evaluate a metric where high values are undesirable."""

        points = self._points_for_metric(
            index,
            resource_id,
            metric_name,
        )

        if not points:
            return self._missing_metric_check(
                signal,
                metric_name,
            )

        latest_timestamp = max(
            point.timestamp
            for point
            in points
        )

        latest_points = tuple(
            point
            for point
            in points
            if point.timestamp
            == latest_timestamp
        )

        worst = max(
            latest_points,
            key=lambda point: (
                float(
                    point.value
                )
            ),
        )

        value = float(
            worst.value
        )

        if value >= threshold.critical:
            status = (
                HealthStatus.CRITICAL
            )

            summary = (
                f"{metric_name.value} is "
                "at or above the critical "
                "policy threshold."
            )

        elif value >= threshold.warning:
            status = (
                HealthStatus.DEGRADED
            )

            summary = (
                f"{metric_name.value} is "
                "at or above the warning "
                "policy threshold."
            )

        else:
            status = (
                HealthStatus.HEALTHY
            )

            summary = (
                f"{metric_name.value} is "
                "within policy limits."
            )

        return ComputeHealthCheck(
            signal=signal,
            status=status,
            summary=summary,
            evidence=(
                ComputeHealthEvidence(
                    source=(
                        HealthEvidenceSource.METRIC
                    ),
                    description=(
                        "latest worst matching "
                        "metric point"
                    ),
                    metric_name=metric_name,
                    value=value,
                    unit=(
                        worst.unit.value
                    ),
                    timestamp=(
                        worst.timestamp
                    ),
                    attributes={
                        "warning_threshold": (
                            threshold.warning
                        ),
                        "critical_threshold": (
                            threshold.critical
                        ),
                        **dict(
                            worst.dimensions
                        ),
                    },
                ),
            ),
        )

    # ------------------------------------------------------------------
    # Availability
    # ------------------------------------------------------------------

    def _evaluate_availability(
        self,
        *,
        index: ComputeMetricIndex,
        resource_id: str,
    ) -> ComputeHealthCheck:
        """Evaluate compute availability."""

        metric_name = (
            ComputeMetricName.AVAILABILITY
        )

        points = self._points_for_metric(
            index,
            resource_id,
            metric_name,
        )

        if not points:
            return self._missing_metric_check(
                ComputeHealthSignal.AVAILABILITY,
                metric_name,
            )

        latest = max(
            points,
            key=lambda point: (
                point.timestamp
            ),
        )

        value = float(
            latest.value
        )

        threshold = (
            self._policy.availability
        )

        if value <= threshold.critical:
            status = (
                HealthStatus.CRITICAL
            )

            summary = (
                "Compute availability is "
                "at or below the critical "
                "policy threshold."
            )

        elif value <= threshold.warning:
            status = (
                HealthStatus.DEGRADED
            )

            summary = (
                "Compute availability is "
                "at or below the warning "
                "policy threshold."
            )

        else:
            status = (
                HealthStatus.HEALTHY
            )

            summary = (
                "Compute availability is "
                "within policy limits."
            )

        return ComputeHealthCheck(
            signal=(
                ComputeHealthSignal.AVAILABILITY
            ),
            status=status,
            summary=summary,
            evidence=(
                ComputeHealthEvidence(
                    source=(
                        HealthEvidenceSource.METRIC
                    ),
                    description=(
                        "latest availability "
                        "measurement"
                    ),
                    metric_name=metric_name,
                    value=value,
                    unit=(
                        latest.unit.value
                    ),
                    timestamp=(
                        latest.timestamp
                    ),
                    attributes={
                        "warning_threshold": (
                            threshold.warning
                        ),
                        "critical_threshold": (
                            threshold.critical
                        ),
                    },
                ),
            ),
        )

    # ------------------------------------------------------------------
    # Counter delta
    # ------------------------------------------------------------------

    def _evaluate_counter_delta(
        self,
        *,
        index: ComputeMetricIndex,
        resource_id: str,
        signal: ComputeHealthSignal,
        metric_names: tuple[
            ComputeMetricName,
            ...
        ],
        warning: float,
        critical: float,
    ) -> ComputeHealthCheck:
        """
        Evaluate growth of monotonic error/drop counters.

        Each dimension is evaluated independently before deltas are summed so
        device/interface counters are not incorrectly subtracted from one
        another.
        """

        total_delta = 0.0

        evidence: list[
            ComputeHealthEvidence
        ] = []

        found_series = False

        for metric_name in metric_names:
            points = self._points_for_metric(
                index,
                resource_id,
                metric_name,
            )

            groups: dict[
                tuple[
                    tuple[str, str],
                    ...
                ],
                list[
                    ComputeMetricPoint
                ],
            ] = {}

            for point in points:
                dimensions = tuple(
                    sorted(
                        point.dimensions.items()
                    )
                )

                groups.setdefault(
                    dimensions,
                    [],
                ).append(
                    point
                )

            for (
                dimensions,
                series,
            ) in groups.items():
                ordered = sorted(
                    series,
                    key=lambda point: (
                        point.timestamp
                    ),
                )

                if len(ordered) < 2:
                    continue

                found_series = True

                first = float(
                    ordered[-2].value
                )

                latest = float(
                    ordered[-1].value
                )

                # Counter resets can occur after restart. A negative delta is
                # therefore treated as the latest counter value rather than
                # as negative errors.
                delta = (
                    latest - first
                )

                if delta < 0:
                    delta = max(
                        0.0,
                        latest,
                    )

                total_delta += (
                    delta
                )

                evidence.append(
                    ComputeHealthEvidence(
                        source=(
                            HealthEvidenceSource.DERIVED
                        ),
                        description=(
                            "difference between "
                            "the two latest counter "
                            "samples"
                        ),
                        metric_name=(
                            metric_name
                        ),
                        value=delta,
                        unit="{count}",
                        timestamp=(
                            ordered[-1].timestamp
                        ),
                        attributes=dict(
                            dimensions
                        ),
                    )
                )

        if not found_series:
            return ComputeHealthCheck(
                signal=signal,
                status=(
                    HealthStatus.UNKNOWN
                ),
                summary=(
                    "Not enough counter samples "
                    "are available to calculate "
                    "change."
                ),
            )

        if total_delta >= critical:
            status = (
                HealthStatus.CRITICAL
            )

            summary = (
                "Counter growth reached the "
                "critical policy threshold."
            )

        elif total_delta >= warning:
            status = (
                HealthStatus.DEGRADED
            )

            summary = (
                "Counter growth reached the "
                "warning policy threshold."
            )

        else:
            status = (
                HealthStatus.HEALTHY
            )

            summary = (
                "Counter growth is within "
                "policy limits."
            )

        evidence.append(
            ComputeHealthEvidence(
                source=(
                    HealthEvidenceSource.POLICY
                ),
                description=(
                    "aggregate counter delta "
                    "and configured thresholds"
                ),
                value=total_delta,
                unit="{count}",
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

        return ComputeHealthCheck(
            signal=signal,
            status=status,
            summary=summary,
            evidence=tuple(
                evidence
            ),
        )

    # ------------------------------------------------------------------
    # Metric helpers
    # ------------------------------------------------------------------

    @staticmethod
    def _points_for_metric(
        index: ComputeMetricIndex,
        resource_id: str,
        metric_name: ComputeMetricName,
    ) -> tuple[
        ComputeMetricPoint,
        ...
    ]:
        """Return points for one resource and metric."""

        return tuple(
            point
            for point
            in index.resource(
                resource_id
            )
            if point.name
            == metric_name
        )

    def _missing_metric_check(
        self,
        signal: ComputeHealthSignal,
        metric_name: ComputeMetricName,
    ) -> ComputeHealthCheck:
        """Create health result for missing telemetry."""

        if (
            self._policy.missing_metrics_are_unknown
        ):
            status = (
                HealthStatus.UNKNOWN
            )

            summary = (
                f"No {metric_name.value} "
                "telemetry is available."
            )

        else:
            status = (
                HealthStatus.HEALTHY
            )

            summary = (
                f"No {metric_name.value} "
                "telemetry is available; policy "
                "does not treat missing metrics "
                "as unknown."
            )

        return ComputeHealthCheck(
            signal=signal,
            status=status,
            summary=summary,
        )

    # ------------------------------------------------------------------
    # Overall status
    # ------------------------------------------------------------------

    @staticmethod
    def _overall_status(
        checks: list[
            ComputeHealthCheck
        ],
    ) -> HealthStatus:
        """
        Determine overall health from individual signals.

        Highest operational severity wins. UNKNOWN only becomes the overall
        status when no stronger health state exists.
        """

        statuses = {
            check.status
            for check
            in checks
        }

        if HealthStatus.CRITICAL in statuses:
            return HealthStatus.CRITICAL

        if HealthStatus.UNHEALTHY in statuses:
            return HealthStatus.UNHEALTHY

        if HealthStatus.DEGRADED in statuses:
            return HealthStatus.DEGRADED

        if HealthStatus.HEALTHY in statuses:
            return HealthStatus.HEALTHY

        return HealthStatus.UNKNOWN


# ---------------------------------------------------------------------------
# Public API
# ---------------------------------------------------------------------------

__all__ = [
    "ComputeFleetHealth",
    "ComputeHealthAssessment",
    "ComputeHealthCheck",
    "ComputeHealthEvaluator",
    "ComputeHealthEvidence",
    "ComputeHealthPolicy",
    "ComputeHealthSignal",
    "HealthEvidenceSource",
    "LowerPercentageThreshold",
    "PercentageThreshold",
]
