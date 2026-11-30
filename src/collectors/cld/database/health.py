"""
Database health evaluation for the OSHA cloud collector.

This module combines normalized database inventory with normalized database
telemetry to produce provider-neutral health assessments.

It evaluates signals including:

- provider-normalized resource state
- provider-normalized resource health
- telemetry freshness
- CPU utilization
- memory utilization
- connection utilization
- query latency
- operation latency
- storage utilization
- database errors
- connection failures
- timeouts
- deadlocks
- waiting locks
- replication lag
- replication health
- unhealthy replicas
- cache hit ratio
- availability
- backup configuration
- encryption configuration
- high-availability configuration

Health thresholds are OSHA operational policy defaults, not cloud-provider
SLA guarantees.

Deployments should override thresholds where workload-specific SLOs,
database-engine characteristics, or provider semantics require different
values.

This module evaluates existing telemetry and configuration. It does not
execute SQL queries, authenticate to databases, or alter database state.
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
    BackupState,
    DatabaseInstance,
    DatabaseInventory,
    EncryptionState,
    HighAvailabilityMode,
)
from .metrics import (
    DatabaseMetricBatch,
    DatabaseMetricIndex,
    DatabaseMetricName,
    DatabaseMetricPoint,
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
    """Normalize a timezone-aware datetime to UTC."""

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
    value: float,
) -> float:
    """Validate percentage."""

    value = _finite(
        name,
        value,
    )

    if not (
        0.0
        <= value
        <= 100.0
    ):
        raise ValueError(
            f"{name} must be between "
            "0 and 100"
        )

    return value


# ---------------------------------------------------------------------------
# Health signals
# ---------------------------------------------------------------------------

class DatabaseHealthSignal(StrEnum):
    """Individual database health signals."""

    INSTANCE_STATE = (
        "instance_state"
    )

    INVENTORY_HEALTH = (
        "inventory_health"
    )

    TELEMETRY_FRESHNESS = (
        "telemetry_freshness"
    )

    CPU_UTILIZATION = (
        "cpu_utilization"
    )

    MEMORY_UTILIZATION = (
        "memory_utilization"
    )

    CONNECTION_UTILIZATION = (
        "connection_utilization"
    )

    QUERY_LATENCY = (
        "query_latency"
    )

    OPERATION_LATENCY = (
        "operation_latency"
    )

    STORAGE_UTILIZATION = (
        "storage_utilization"
    )

    DATABASE_ERRORS = (
        "database_errors"
    )

    CONNECTION_FAILURES = (
        "connection_failures"
    )

    TIMEOUTS = (
        "timeouts"
    )

    DEADLOCKS = (
        "deadlocks"
    )

    WAITING_LOCKS = (
        "waiting_locks"
    )

    REPLICATION_LAG = (
        "replication_lag"
    )

    REPLICATION_HEALTH = (
        "replication_health"
    )

    UNHEALTHY_REPLICAS = (
        "unhealthy_replicas"
    )

    CACHE_HIT_RATIO = (
        "cache_hit_ratio"
    )

    AVAILABILITY = (
        "availability"
    )

    BACKUP_CONFIGURATION = (
        "backup_configuration"
    )

    ENCRYPTION_CONFIGURATION = (
        "encryption_configuration"
    )

    HIGH_AVAILABILITY = (
        "high_availability"
    )


# ---------------------------------------------------------------------------
# Evidence source
# ---------------------------------------------------------------------------

class DatabaseHealthEvidenceSource(
    StrEnum
):
    """Origin of database health evidence."""

    INVENTORY = "inventory"

    METRIC = "metric"

    DERIVED = "derived"

    POLICY = "policy"


# ---------------------------------------------------------------------------
# Threshold policies
# ---------------------------------------------------------------------------

@dataclass(
    frozen=True,
    slots=True,
    kw_only=True,
)
class HighThreshold:
    """
    Threshold where increasing values indicate worsening health.
    """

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
                "critical must be greater "
                "than warning"
            )


@dataclass(
    frozen=True,
    slots=True,
    kw_only=True,
)
class PercentageHighThreshold:
    """
    Percentage threshold where higher values are worse.
    """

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
                "critical must be greater "
                "than warning"
            )


@dataclass(
    frozen=True,
    slots=True,
    kw_only=True,
)
class PercentageLowThreshold:
    """
    Percentage threshold where lower values are worse.
    """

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
                "critical must be lower "
                "than warning"
            )


# ---------------------------------------------------------------------------
# Health policy
# ---------------------------------------------------------------------------

@dataclass(
    frozen=True,
    slots=True,
    kw_only=True,
)
class DatabaseHealthPolicy:
    """
    Configurable database health policy.

    Defaults are operational starting points rather than provider-specific
    SLAs.
    """

    cpu_utilization: PercentageHighThreshold = field(
        default_factory=lambda: PercentageHighThreshold(
            warning=80.0,
            critical=95.0,
        )
    )

    memory_utilization: PercentageHighThreshold = field(
        default_factory=lambda: PercentageHighThreshold(
            warning=85.0,
            critical=95.0,
        )
    )

    connection_utilization: PercentageHighThreshold = field(
        default_factory=lambda: PercentageHighThreshold(
            warning=80.0,
            critical=95.0,
        )
    )

    storage_utilization: PercentageHighThreshold = field(
        default_factory=lambda: PercentageHighThreshold(
            warning=80.0,
            critical=95.0,
        )
    )

    query_latency_ms: HighThreshold = field(
        default_factory=lambda: HighThreshold(
            warning=250.0,
            critical=1000.0,
        )
    )

    operation_latency_ms: HighThreshold = field(
        default_factory=lambda: HighThreshold(
            warning=250.0,
            critical=1000.0,
        )
    )

    replication_lag_seconds: HighThreshold = field(
        default_factory=lambda: HighThreshold(
            warning=30.0,
            critical=300.0,
        )
    )

    replication_health: PercentageLowThreshold = field(
        default_factory=lambda: PercentageLowThreshold(
            warning=99.0,
            critical=90.0,
        )
    )

    cache_hit_ratio: PercentageLowThreshold = field(
        default_factory=lambda: PercentageLowThreshold(
            warning=90.0,
            critical=75.0,
        )
    )

    availability: PercentageLowThreshold = field(
        default_factory=lambda: PercentageLowThreshold(
            warning=99.0,
            critical=95.0,
        )
    )

    error_warning_delta: float = 1.0

    error_critical_delta: float = 100.0

    connection_failure_warning_delta: float = 1.0

    connection_failure_critical_delta: float = 50.0

    timeout_warning_delta: float = 1.0

    timeout_critical_delta: float = 25.0

    deadlock_warning_delta: float = 1.0

    deadlock_critical_delta: float = 10.0

    waiting_lock_warning: float = 1.0

    waiting_lock_critical: float = 20.0

    unhealthy_replica_warning: float = 1.0

    unhealthy_replica_critical: float = 2.0

    telemetry_stale_after_seconds: float = 300.0

    missing_metrics_are_unknown: bool = True

    stopped_is_unhealthy: bool = False

    require_backups: bool = False

    require_encryption: bool = False

    require_high_availability: bool = False

    def __post_init__(self) -> None:
        if (
            self.telemetry_stale_after_seconds
            <= 0
        ):
            raise ValueError(
                "telemetry_stale_after_seconds "
                "must be greater than zero"
            )

        threshold_pairs = (
            (
                "error",
                self.error_warning_delta,
                self.error_critical_delta,
            ),
            (
                "connection_failure",
                self.connection_failure_warning_delta,
                self.connection_failure_critical_delta,
            ),
            (
                "timeout",
                self.timeout_warning_delta,
                self.timeout_critical_delta,
            ),
            (
                "deadlock",
                self.deadlock_warning_delta,
                self.deadlock_critical_delta,
            ),
            (
                "waiting_lock",
                self.waiting_lock_warning,
                self.waiting_lock_critical,
            ),
            (
                "unhealthy_replica",
                self.unhealthy_replica_warning,
                self.unhealthy_replica_critical,
            ),
        )

        for (
            name,
            warning,
            critical,
        ) in threshold_pairs:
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
                    "must not be lower than warning"
                )


# ---------------------------------------------------------------------------
# Health evidence
# ---------------------------------------------------------------------------

@dataclass(
    frozen=True,
    slots=True,
    kw_only=True,
)
class DatabaseHealthEvidence:
    """Evidence supporting a database health decision."""

    source: DatabaseHealthEvidenceSource

    description: str

    metric_name: DatabaseMetricName | None = None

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
class DatabaseHealthCheck:
    """Result of evaluating one database health signal."""

    signal: DatabaseHealthSignal

    status: HealthStatus

    summary: str

    evidence: tuple[
        DatabaseHealthEvidence,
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
class DatabaseHealthAssessment:
    """Complete database-resource health assessment."""

    resource: ResourceRef

    status: HealthStatus

    evaluated_at: datetime

    checks: tuple[
        DatabaseHealthCheck,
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
        signal: DatabaseHealthSignal,
    ) -> DatabaseHealthCheck | None:
        """Return one signal check."""

        for check in self.checks:
            if check.signal == signal:
                return check

        return None

    def to_dict(
        self,
    ) -> dict[str, Any]:
        """Return API/dashboard-friendly assessment."""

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
# Fleet health
# ---------------------------------------------------------------------------

@dataclass(
    frozen=True,
    slots=True,
    kw_only=True,
)
class DatabaseFleetHealth:
    """Combined database inventory health."""

    assessments: tuple[
        DatabaseHealthAssessment,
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
    ) -> DatabaseHealthAssessment | None:
        """Return assessment for one database resource."""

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
        """Return fleet health summary."""

        counts = Counter(
            assessment.status.value
            for assessment
            in self.assessments
        )

        return {
            "database_count": (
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


# ---------------------------------------------------------------------------
# Evaluator
# ---------------------------------------------------------------------------

class DatabaseHealthEvaluator:
    """Evaluate database health from inventory and telemetry."""

    __slots__ = (
        "_policy",
    )

    def __init__(
        self,
        *,
        policy: DatabaseHealthPolicy | None = None,
    ) -> None:
        self._policy = (
            policy
            or DatabaseHealthPolicy()
        )

    @property
    def policy(
        self,
    ) -> DatabaseHealthPolicy:
        """Return health policy."""

        return self._policy

    # ------------------------------------------------------------------
    # Single database
    # ------------------------------------------------------------------

    def evaluate(
        self,
        instance: DatabaseInstance,
        metrics: (
            DatabaseMetricBatch
            | DatabaseMetricIndex
        ),
        *,
        now: datetime | None = None,
    ) -> DatabaseHealthAssessment:
        """Evaluate one normalized database instance."""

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
                DatabaseMetricIndex,
            )
            else DatabaseMetricIndex(
                metrics
            )
        )

        resource_id = (
            instance.resource.resource_id
        )

        checks: list[
            DatabaseHealthCheck
        ] = [
            self._state_check(
                instance
            ),
            self._inventory_health_check(
                instance
            ),
            self._freshness_check(
                index.resource(
                    resource_id
                ),
                evaluated_at,
            ),
        ]

        checks.extend(
            (
                self._high_percentage_check(
                    index=index,
                    resource_id=resource_id,
                    signal=(
                        DatabaseHealthSignal.CPU_UTILIZATION
                    ),
                    metric_name=(
                        DatabaseMetricName.CPU_UTILIZATION
                    ),
                    threshold=(
                        self._policy.cpu_utilization
                    ),
                ),
                self._high_percentage_check(
                    index=index,
                    resource_id=resource_id,
                    signal=(
                        DatabaseHealthSignal.MEMORY_UTILIZATION
                    ),
                    metric_name=(
                        DatabaseMetricName.MEMORY_UTILIZATION
                    ),
                    threshold=(
                        self._policy.memory_utilization
                    ),
                ),
                self._high_percentage_check(
                    index=index,
                    resource_id=resource_id,
                    signal=(
                        DatabaseHealthSignal.CONNECTION_UTILIZATION
                    ),
                    metric_name=(
                        DatabaseMetricName.CONNECTIONS_UTILIZATION
                    ),
                    threshold=(
                        self._policy.connection_utilization
                    ),
                ),
                self._high_percentage_check(
                    index=index,
                    resource_id=resource_id,
                    signal=(
                        DatabaseHealthSignal.STORAGE_UTILIZATION
                    ),
                    metric_name=(
                        DatabaseMetricName.STORAGE_UTILIZATION
                    ),
                    threshold=(
                        self._policy.storage_utilization
                    ),
                ),
                self._high_value_check(
                    index=index,
                    resource_id=resource_id,
                    signal=(
                        DatabaseHealthSignal.QUERY_LATENCY
                    ),
                    metric_name=(
                        DatabaseMetricName.QUERY_LATENCY
                    ),
                    threshold=(
                        self._policy.query_latency_ms
                    ),
                ),
                self._high_value_check(
                    index=index,
                    resource_id=resource_id,
                    signal=(
                        DatabaseHealthSignal.OPERATION_LATENCY
                    ),
                    metric_name=(
                        DatabaseMetricName.OPERATION_LATENCY
                    ),
                    threshold=(
                        self._policy.operation_latency_ms
                    ),
                ),
                self._high_value_check(
                    index=index,
                    resource_id=resource_id,
                    signal=(
                        DatabaseHealthSignal.REPLICATION_LAG
                    ),
                    metric_name=(
                        DatabaseMetricName.REPLICATION_LAG
                    ),
                    threshold=(
                        self._policy.replication_lag_seconds
                    ),
                ),
                self._low_percentage_check(
                    index=index,
                    resource_id=resource_id,
                    signal=(
                        DatabaseHealthSignal.REPLICATION_HEALTH
                    ),
                    metric_name=(
                        DatabaseMetricName.REPLICATION_HEALTH
                    ),
                    threshold=(
                        self._policy.replication_health
                    ),
                ),
                self._low_percentage_check(
                    index=index,
                    resource_id=resource_id,
                    signal=(
                        DatabaseHealthSignal.CACHE_HIT_RATIO
                    ),
                    metric_name=(
                        DatabaseMetricName.CACHE_HIT_RATIO
                    ),
                    threshold=(
                        self._policy.cache_hit_ratio
                    ),
                ),
                self._low_percentage_check(
                    index=index,
                    resource_id=resource_id,
                    signal=(
                        DatabaseHealthSignal.AVAILABILITY
                    ),
                    metric_name=(
                        DatabaseMetricName.AVAILABILITY
                    ),
                    threshold=(
                        self._policy.availability
                    ),
                ),
            )
        )

        checks.extend(
            (
                self._counter_delta_check(
                    index=index,
                    resource_id=resource_id,
                    signal=(
                        DatabaseHealthSignal.DATABASE_ERRORS
                    ),
                    metric_name=(
                        DatabaseMetricName.ERRORS
                    ),
                    warning=(
                        self._policy.error_warning_delta
                    ),
                    critical=(
                        self._policy.error_critical_delta
                    ),
                ),
                self._counter_delta_check(
                    index=index,
                    resource_id=resource_id,
                    signal=(
                        DatabaseHealthSignal.CONNECTION_FAILURES
                    ),
                    metric_name=(
                        DatabaseMetricName.CONNECTIONS_FAILED
                    ),
                    warning=(
                        self._policy.connection_failure_warning_delta
                    ),
                    critical=(
                        self._policy.connection_failure_critical_delta
                    ),
                ),
                self._counter_delta_check(
                    index=index,
                    resource_id=resource_id,
                    signal=(
                        DatabaseHealthSignal.TIMEOUTS
                    ),
                    metric_name=(
                        DatabaseMetricName.TIMEOUTS
                    ),
                    warning=(
                        self._policy.timeout_warning_delta
                    ),
                    critical=(
                        self._policy.timeout_critical_delta
                    ),
                ),
                self._counter_delta_check(
                    index=index,
                    resource_id=resource_id,
                    signal=(
                        DatabaseHealthSignal.DEADLOCKS
                    ),
                    metric_name=(
                        DatabaseMetricName.DEADLOCKS
                    ),
                    warning=(
                        self._policy.deadlock_warning_delta
                    ),
                    critical=(
                        self._policy.deadlock_critical_delta
                    ),
                ),
                self._high_gauge_check(
                    index=index,
                    resource_id=resource_id,
                    signal=(
                        DatabaseHealthSignal.WAITING_LOCKS
                    ),
                    metric_name=(
                        DatabaseMetricName.LOCKS_WAITING
                    ),
                    warning=(
                        self._policy.waiting_lock_warning
                    ),
                    critical=(
                        self._policy.waiting_lock_critical
                    ),
                ),
                self._high_gauge_check(
                    index=index,
                    resource_id=resource_id,
                    signal=(
                        DatabaseHealthSignal.UNHEALTHY_REPLICAS
                    ),
                    metric_name=(
                        DatabaseMetricName.UNHEALTHY_REPLICA_COUNT
                    ),
                    warning=(
                        self._policy.unhealthy_replica_warning
                    ),
                    critical=(
                        self._policy.unhealthy_replica_critical
                    ),
                ),
            )
        )

        checks.extend(
            (
                self._backup_check(
                    instance
                ),
                self._encryption_check(
                    instance
                ),
                self._ha_check(
                    instance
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

        return DatabaseHealthAssessment(
            resource=(
                instance.resource.ref
            ),
            status=overall,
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
                "engine": (
                    instance.engine.value
                ),
                "role": (
                    instance.role.value
                ),
                "metric_point_count": (
                    len(
                        index.resource(
                            resource_id
                        )
                    )
                ),
            },
        )

    # ------------------------------------------------------------------
    # Inventory
    # ------------------------------------------------------------------

    def evaluate_inventory(
        self,
        inventory: DatabaseInventory,
        metrics: DatabaseMetricBatch,
        *,
        now: datetime | None = None,
    ) -> DatabaseFleetHealth:
        """Evaluate every database instance."""

        evaluated_at = (
            _as_utc(
                "now",
                now,
            )
            if now is not None
            else utc_now()
        )

        index = DatabaseMetricIndex(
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

        return DatabaseFleetHealth(
            assessments=assessments,
            evaluated_at=evaluated_at,
            metadata={
                "instance_count": (
                    len(
                        inventory.instances
                    )
                ),
                "cluster_count": (
                    len(
                        inventory.clusters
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
        instance: DatabaseInstance,
    ) -> DatabaseHealthCheck:
        """Evaluate database operational state."""

        state = (
            instance.resource.state
        )

        if state in {
            OperationalState.RUNNING,
            OperationalState.ACTIVE,
        }:
            status = (
                HealthStatus.HEALTHY
            )

            summary = (
                "Database is operational."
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
                "Database is in a "
                "transitional state."
            )

        elif state in {
            OperationalState.FAILED,
            OperationalState.ERROR,
        }:
            status = (
                HealthStatus.CRITICAL
            )

            summary = (
                "Database is in a failed "
                "operational state."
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
                    "Database is not running."
                )

            else:
                status = (
                    HealthStatus.UNKNOWN
                )

                summary = (
                    "Database is stopped or "
                    "suspended."
                )

        else:
            status = (
                HealthStatus.UNKNOWN
            )

            summary = (
                "Database operational state "
                "does not provide enough "
                "information for health."
            )

        return DatabaseHealthCheck(
            signal=(
                DatabaseHealthSignal.INSTANCE_STATE
            ),
            status=status,
            summary=summary,
            evidence=(
                DatabaseHealthEvidence(
                    source=(
                        DatabaseHealthEvidenceSource.INVENTORY
                    ),
                    description=(
                        "normalized database "
                        "operational state"
                    ),
                    value=state.value,
                ),
            ),
        )

    # ------------------------------------------------------------------
    # Inventory health
    # ------------------------------------------------------------------

    @staticmethod
    def _inventory_health_check(
        instance: DatabaseInstance,
    ) -> DatabaseHealthCheck:
        """Evaluate provider-normalized inventory health."""

        health = (
            instance.resource.health
        )

        return DatabaseHealthCheck(
            signal=(
                DatabaseHealthSignal.INVENTORY_HEALTH
            ),
            status=health,
            summary=(
                "Provider-normalized database "
                f"health is {health.value}."
            ),
            evidence=(
                DatabaseHealthEvidence(
                    source=(
                        DatabaseHealthEvidenceSource.INVENTORY
                    ),
                    description=(
                        "provider-normalized "
                        "database resource health"
                    ),
                    value=(
                        health.value
                    ),
                ),
            ),
        )

    # ------------------------------------------------------------------
    # Telemetry freshness
    # ------------------------------------------------------------------

    def _freshness_check(
        self,
        points: Sequence[
            DatabaseMetricPoint
        ],
        now: datetime,
    ) -> DatabaseHealthCheck:
        """Evaluate age of latest database telemetry."""

        if not points:
            return DatabaseHealthCheck(
                signal=(
                    DatabaseHealthSignal.TELEMETRY_FRESHNESS
                ),
                status=(
                    HealthStatus.UNKNOWN
                ),
                summary=(
                    "No database telemetry "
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
                "Database telemetry is current."
            )

        elif (
            age
            <= threshold * 2
        ):
            status = (
                HealthStatus.DEGRADED
            )

            summary = (
                "Database telemetry is stale."
            )

        else:
            status = (
                HealthStatus.UNKNOWN
            )

            summary = (
                "Database telemetry is too "
                "old for reliable metric-based "
                "health evaluation."
            )

        return DatabaseHealthCheck(
            signal=(
                DatabaseHealthSignal.TELEMETRY_FRESHNESS
            ),
            status=status,
            summary=summary,
            evidence=(
                DatabaseHealthEvidence(
                    source=(
                        DatabaseHealthEvidenceSource.DERIVED
                    ),
                    description=(
                        "age of latest database "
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
    # High percentage
    # ------------------------------------------------------------------

    def _high_percentage_check(
        self,
        *,
        index: DatabaseMetricIndex,
        resource_id: str,
        signal: DatabaseHealthSignal,
        metric_name: DatabaseMetricName,
        threshold: PercentageHighThreshold,
    ) -> DatabaseHealthCheck:
        """Evaluate percentage where higher values are worse."""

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
            summary=(
                f"{metric_name.value} is "
                f"{self._status_phrase(status)}."
            ),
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
        index: DatabaseMetricIndex,
        resource_id: str,
        signal: DatabaseHealthSignal,
        metric_name: DatabaseMetricName,
        threshold: PercentageLowThreshold,
    ) -> DatabaseHealthCheck:
        """Evaluate percentage where lower values are worse."""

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
            summary=(
                f"{metric_name.value} is "
                f"{self._status_phrase(status)}."
            ),
            warning=(
                threshold.warning
            ),
            critical=(
                threshold.critical
            ),
        )

    # ------------------------------------------------------------------
    # High value
    # ------------------------------------------------------------------

    def _high_value_check(
        self,
        *,
        index: DatabaseMetricIndex,
        resource_id: str,
        signal: DatabaseHealthSignal,
        metric_name: DatabaseMetricName,
        threshold: HighThreshold,
    ) -> DatabaseHealthCheck:
        """Evaluate a gauge where increasing values are worse."""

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
            summary=(
                f"{metric_name.value} is "
                f"{self._status_phrase(status)}."
            ),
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
        index: DatabaseMetricIndex,
        resource_id: str,
        signal: DatabaseHealthSignal,
        metric_name: DatabaseMetricName,
        warning: float,
        critical: float,
    ) -> DatabaseHealthCheck:
        """Evaluate latest gauge against high thresholds."""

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
            summary=(
                f"{metric_name.value} is "
                f"{self._status_phrase(status)}."
            ),
            warning=warning,
            critical=critical,
        )

    # ------------------------------------------------------------------
    # Counter delta
    # ------------------------------------------------------------------

    def _counter_delta_check(
        self,
        *,
        index: DatabaseMetricIndex,
        resource_id: str,
        signal: DatabaseHealthSignal,
        metric_name: DatabaseMetricName,
        warning: float,
        critical: float,
    ) -> DatabaseHealthCheck:
        """
        Evaluate growth between the two latest points of each dimension
        series.

        Counter reset is handled by treating the latest value as the delta.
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
                DatabaseMetricPoint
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

        evidence: list[
            DatabaseHealthEvidence
        ] = []

        total_delta = 0.0

        usable_series = 0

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

            usable_series += 1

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
                delta = max(
                    0.0,
                    current,
                )

            total_delta += (
                delta
            )

            evidence.append(
                DatabaseHealthEvidence(
                    source=(
                        DatabaseHealthEvidenceSource.DERIVED
                    ),
                    description=(
                        "difference between two "
                        "latest monotonic counter "
                        "samples"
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

        if usable_series == 0:
            return DatabaseHealthCheck(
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
            DatabaseHealthEvidence(
                source=(
                    DatabaseHealthEvidenceSource.POLICY
                ),
                description=(
                    "aggregate counter delta "
                    "evaluated against policy"
                ),
                value=total_delta,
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

        return DatabaseHealthCheck(
            signal=signal,
            status=status,
            summary=(
                f"{metric_name.value} counter "
                f"growth is "
                f"{self._status_phrase(status)}."
            ),
            evidence=tuple(
                evidence
            ),
        )

    # ------------------------------------------------------------------
    # Backup
    # ------------------------------------------------------------------

    def _backup_check(
        self,
        instance: DatabaseInstance,
    ) -> DatabaseHealthCheck:
        """Evaluate backup configuration."""

        backup = (
            instance.backup
        )

        if backup is None:
            return DatabaseHealthCheck(
                signal=(
                    DatabaseHealthSignal.BACKUP_CONFIGURATION
                ),
                status=(
                    HealthStatus.UNKNOWN
                ),
                summary=(
                    "Database backup configuration "
                    "is unknown."
                ),
            )

        if (
            backup.state
            == BackupState.ENABLED
        ):
            status = (
                HealthStatus.HEALTHY
            )

            summary = (
                "Database backups are enabled."
            )

        elif (
            backup.state
            == BackupState.DISABLED
        ):
            status = (
                HealthStatus.UNHEALTHY
                if self._policy.require_backups
                else HealthStatus.UNKNOWN
            )

            summary = (
                "Database backups are disabled."
            )

        elif (
            backup.state
            == BackupState.PARTIAL
        ):
            status = (
                HealthStatus.DEGRADED
            )

            summary = (
                "Database backup protection "
                "is partial."
            )

        else:
            status = (
                HealthStatus.UNKNOWN
            )

            summary = (
                "Database backup state "
                "is unknown."
            )

        return DatabaseHealthCheck(
            signal=(
                DatabaseHealthSignal.BACKUP_CONFIGURATION
            ),
            status=status,
            summary=summary,
            evidence=(
                DatabaseHealthEvidence(
                    source=(
                        DatabaseHealthEvidenceSource.INVENTORY
                    ),
                    description=(
                        "normalized database "
                        "backup configuration"
                    ),
                    value=(
                        backup.state.value
                    ),
                    attributes={
                        "retention_days": (
                            backup.retention_days
                        ),
                        "point_in_time_recovery": (
                            backup.point_in_time_recovery
                        ),
                    },
                ),
            ),
        )

    # ------------------------------------------------------------------
    # Encryption
    # ------------------------------------------------------------------

    def _encryption_check(
        self,
        instance: DatabaseInstance,
    ) -> DatabaseHealthCheck:
        """Evaluate normalized storage encryption state."""

        storage = (
            instance.storage
        )

        if storage is None:
            return DatabaseHealthCheck(
                signal=(
                    DatabaseHealthSignal.ENCRYPTION_CONFIGURATION
                ),
                status=(
                    HealthStatus.UNKNOWN
                ),
                summary=(
                    "Database storage encryption "
                    "state is unknown."
                ),
            )

        state = (
            storage.encrypted
        )

        if (
            state
            == EncryptionState.ENABLED
        ):
            status = (
                HealthStatus.HEALTHY
            )

            summary = (
                "Database storage encryption "
                "is enabled."
            )

        elif (
            state
            == EncryptionState.DISABLED
        ):
            status = (
                HealthStatus.UNHEALTHY
                if self._policy.require_encryption
                else HealthStatus.UNKNOWN
            )

            summary = (
                "Database storage encryption "
                "is disabled."
            )

        elif (
            state
            == EncryptionState.PARTIAL
        ):
            status = (
                HealthStatus.DEGRADED
            )

            summary = (
                "Database encryption coverage "
                "is partial."
            )

        else:
            status = (
                HealthStatus.UNKNOWN
            )

            summary = (
                "Database encryption state "
                "is unknown."
            )

        return DatabaseHealthCheck(
            signal=(
                DatabaseHealthSignal.ENCRYPTION_CONFIGURATION
            ),
            status=status,
            summary=summary,
            evidence=(
                DatabaseHealthEvidence(
                    source=(
                        DatabaseHealthEvidenceSource.INVENTORY
                    ),
                    description=(
                        "normalized storage "
                        "encryption configuration"
                    ),
                    value=state.value,
                    attributes={
                        "encryption_key_configured": (
                            storage.encryption_key_id
                            is not None
                        ),
                    },
                ),
            ),
        )

    # ------------------------------------------------------------------
    # High availability
    # ------------------------------------------------------------------

    def _ha_check(
        self,
        instance: DatabaseInstance,
    ) -> DatabaseHealthCheck:
        """Evaluate normalized high-availability configuration."""

        ha = (
            instance.high_availability
        )

        if ha is None:
            return DatabaseHealthCheck(
                signal=(
                    DatabaseHealthSignal.HIGH_AVAILABILITY
                ),
                status=(
                    HealthStatus.UNKNOWN
                ),
                summary=(
                    "Database high-availability "
                    "configuration is unknown."
                ),
            )

        enabled = (
            ha.enabled is True
            or ha.mode
            not in {
                HighAvailabilityMode.NONE,
                HighAvailabilityMode.UNKNOWN,
            }
        )

        if enabled:
            status = (
                HealthStatus.HEALTHY
            )

            summary = (
                "Database high availability "
                "is configured."
            )

        elif (
            ha.mode
            == HighAvailabilityMode.NONE
            or ha.enabled is False
        ):
            status = (
                HealthStatus.UNHEALTHY
                if (
                    self._policy.require_high_availability
                )
                else HealthStatus.UNKNOWN
            )

            summary = (
                "Database high availability "
                "is not configured."
            )

        else:
            status = (
                HealthStatus.UNKNOWN
            )

            summary = (
                "Database high-availability "
                "state is unknown."
            )

        return DatabaseHealthCheck(
            signal=(
                DatabaseHealthSignal.HIGH_AVAILABILITY
            ),
            status=status,
            summary=summary,
            evidence=(
                DatabaseHealthEvidence(
                    source=(
                        DatabaseHealthEvidenceSource.INVENTORY
                    ),
                    description=(
                        "normalized high-availability "
                        "configuration"
                    ),
                    value=(
                        ha.mode.value
                    ),
                    attributes={
                        "enabled": (
                            ha.enabled
                        ),
                        "automatic_failover": (
                            ha.automatic_failover
                        ),
                        "zone_count": (
                            len(
                                ha.zones
                            )
                        ),
                        "region_count": (
                            len(
                                ha.regions
                            )
                        ),
                    },
                ),
            ),
        )

    # ------------------------------------------------------------------
    # Metric helpers
    # ------------------------------------------------------------------

    @staticmethod
    def _latest_worst(
        index: DatabaseMetricIndex,
        resource_id: str,
        metric_name: DatabaseMetricName,
        *,
        highest: bool,
    ) -> DatabaseMetricPoint | None:
        """
        Return worst point from the newest timestamp.

        Multiple points at one timestamp may exist because of dimensions.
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

        if not points:
            return None

        latest_timestamp = max(
            point.timestamp
            for point
            in points
        )

        current = tuple(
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
            current,
            key=lambda point: (
                float(
                    point.value
                )
            ),
        )

    def _missing(
        self,
        signal: DatabaseHealthSignal,
        metric_name: DatabaseMetricName,
    ) -> DatabaseHealthCheck:
        """Return health check for missing metric."""

        if (
            self._policy.missing_metrics_are_unknown
        ):
            status = (
                HealthStatus.UNKNOWN
            )

        else:
            status = (
                HealthStatus.HEALTHY
            )

        return DatabaseHealthCheck(
            signal=signal,
            status=status,
            summary=(
                f"No {metric_name.value} "
                "telemetry is available."
            ),
        )

    @staticmethod
    def _metric_check(
        *,
        signal: DatabaseHealthSignal,
        status: HealthStatus,
        point: DatabaseMetricPoint,
        summary: str,
        warning: float,
        critical: float,
    ) -> DatabaseHealthCheck:
        """Create a metric-backed health check."""

        return DatabaseHealthCheck(
            signal=signal,
            status=status,
            summary=summary,
            evidence=(
                DatabaseHealthEvidence(
                    source=(
                        DatabaseHealthEvidenceSource.METRIC
                    ),
                    description=(
                        "latest worst matching "
                        "database metric point"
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

    @staticmethod
    def _status_phrase(
        status: HealthStatus,
    ) -> str:
        """Return short human-readable policy result."""

        if (
            status
            == HealthStatus.HEALTHY
        ):
            return (
                "within policy limits"
            )

        if (
            status
            == HealthStatus.DEGRADED
        ):
            return (
                "at warning level"
            )

        if (
            status
            == HealthStatus.CRITICAL
        ):
            return (
                "at critical level"
            )

        if (
            status
            == HealthStatus.UNHEALTHY
        ):
            return (
                "unhealthy"
            )

        return "unknown"

    # ------------------------------------------------------------------
    # Overall status
    # ------------------------------------------------------------------

    @staticmethod
    def _overall_status(
        checks: Sequence[
            DatabaseHealthCheck
        ],
    ) -> HealthStatus:
        """
        Calculate overall health from individual checks.

        Severity precedence:

            critical
            unhealthy
            degraded
            healthy
            unknown
        """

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


# ---------------------------------------------------------------------------
# Dashboard representation
# ---------------------------------------------------------------------------

def database_health_dashboard_data(
    health: DatabaseFleetHealth,
) -> dict[str, Any]:
    """Return database health suitable for OSHA API/console."""

    return {
        "summary": (
            health.summary()
        ),
        "databases": [
            assessment.to_dict()
            for assessment
            in health.assessments
        ],
    }


# ---------------------------------------------------------------------------
# Public API
# ---------------------------------------------------------------------------

__all__ = [
    "DatabaseFleetHealth",
    "DatabaseHealthAssessment",
    "DatabaseHealthCheck",
    "DatabaseHealthEvaluator",
    "DatabaseHealthEvidence",
    "DatabaseHealthEvidenceSource",
    "DatabaseHealthPolicy",
    "DatabaseHealthSignal",
    "HighThreshold",
    "PercentageHighThreshold",
    "PercentageLowThreshold",
    "database_health_dashboard_data",
]
