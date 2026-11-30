"""
Storage health evaluation for the OSHA cloud collector.

This module combines normalized storage inventory with storage telemetry to
produce provider-neutral health assessments.

It evaluates:

- provider-normalized operational state
- provider-normalized health
- telemetry freshness
- capacity utilization
- read/write/operation latency
- queue depth
- errors and timeouts
- throttling
- burst balance
- replication lag
- replication health
- availability
- encryption configuration
- object-storage public access
- object-storage versioning
- retention configuration
- snapshot state / freshness
- unattached block volumes

Thresholds are OSHA operational policy defaults, not cloud-provider SLA
guarantees. Deployments should override them where workload, provider,
storage tier, or SLO requirements differ.

This module is observational. It does not delete snapshots, resize volumes,
change bucket permissions, alter encryption, modify retention, or perform
other storage mutations.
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
    CloudResource,
    HealthStatus,
    OperationalState,
    ResourceRef,
)
from .inventory import (
    BlockVolume,
    FileStorage,
    ObjectStorage,
    SnapshotState,
    StorageEncryptionState,
    StorageInventory,
    StoragePublicAccess,
    StorageSnapshot,
)
from .metrics import (
    StorageMetricBatch,
    StorageMetricIndex,
    StorageMetricName,
    StorageMetricPoint,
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


# ---------------------------------------------------------------------------
# Health signal
# ---------------------------------------------------------------------------

class StorageHealthSignal(StrEnum):
    """Individual storage health signals."""

    RESOURCE_STATE = (
        "resource_state"
    )

    INVENTORY_HEALTH = (
        "inventory_health"
    )

    TELEMETRY_FRESHNESS = (
        "telemetry_freshness"
    )

    CAPACITY_UTILIZATION = (
        "capacity_utilization"
    )

    READ_LATENCY = (
        "read_latency"
    )

    WRITE_LATENCY = (
        "write_latency"
    )

    OPERATION_LATENCY = (
        "operation_latency"
    )

    QUEUE_DEPTH = (
        "queue_depth"
    )

    ERRORS = (
        "errors"
    )

    TIMEOUTS = (
        "timeouts"
    )

    THROTTLING = (
        "throttling"
    )

    BURST_BALANCE = (
        "burst_balance"
    )

    REPLICATION_LAG = (
        "replication_lag"
    )

    REPLICATION_HEALTH = (
        "replication_health"
    )

    AVAILABILITY = (
        "availability"
    )

    ENCRYPTION = (
        "encryption"
    )

    PUBLIC_ACCESS = (
        "public_access"
    )

    VERSIONING = (
        "versioning"
    )

    RETENTION = (
        "retention"
    )

    SNAPSHOT_STATE = (
        "snapshot_state"
    )

    SNAPSHOT_AGE = (
        "snapshot_age"
    )

    ATTACHMENT = (
        "attachment"
    )


# ---------------------------------------------------------------------------
# Evidence source
# ---------------------------------------------------------------------------

class StorageHealthEvidenceSource(StrEnum):
    """Origin of storage health evidence."""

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
    """Threshold where higher values indicate degradation."""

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
                "critical threshold must be "
                "greater than warning threshold"
            )


@dataclass(
    frozen=True,
    slots=True,
    kw_only=True,
)
class HighPercentageThreshold:
    """Percentage threshold where higher values are worse."""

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
                "critical threshold must be "
                "greater than warning threshold"
            )


@dataclass(
    frozen=True,
    slots=True,
    kw_only=True,
)
class LowPercentageThreshold:
    """Percentage threshold where lower values are worse."""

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
                "critical threshold must be "
                "lower than warning threshold"
            )


# ---------------------------------------------------------------------------
# Health policy
# ---------------------------------------------------------------------------

@dataclass(
    frozen=True,
    slots=True,
    kw_only=True,
)
class StorageHealthPolicy:
    """
    Configurable OSHA storage-health policy.

    Defaults are general operational starting points.
    """

    capacity_utilization: HighPercentageThreshold = field(
        default_factory=lambda: HighPercentageThreshold(
            warning=80.0,
            critical=95.0,
        )
    )

    read_latency_ms: HighThreshold = field(
        default_factory=lambda: HighThreshold(
            warning=20.0,
            critical=100.0,
        )
    )

    write_latency_ms: HighThreshold = field(
        default_factory=lambda: HighThreshold(
            warning=20.0,
            critical=100.0,
        )
    )

    operation_latency_ms: HighThreshold = field(
        default_factory=lambda: HighThreshold(
            warning=100.0,
            critical=500.0,
        )
    )

    queue_depth: HighThreshold = field(
        default_factory=lambda: HighThreshold(
            warning=16.0,
            critical=64.0,
        )
    )

    replication_lag_seconds: HighThreshold = field(
        default_factory=lambda: HighThreshold(
            warning=60.0,
            critical=600.0,
        )
    )

    replication_health: LowPercentageThreshold = field(
        default_factory=lambda: LowPercentageThreshold(
            warning=99.0,
            critical=90.0,
        )
    )

    burst_balance: LowPercentageThreshold = field(
        default_factory=lambda: LowPercentageThreshold(
            warning=20.0,
            critical=5.0,
        )
    )

    availability: LowPercentageThreshold = field(
        default_factory=lambda: LowPercentageThreshold(
            warning=99.0,
            critical=95.0,
        )
    )

    error_warning_delta: float = 1.0

    error_critical_delta: float = 100.0

    timeout_warning_delta: float = 1.0

    timeout_critical_delta: float = 20.0

    throttle_warning_delta: float = 1.0

    throttle_critical_delta: float = 100.0

    telemetry_stale_after_seconds: float = 300.0

    snapshot_warning_age_seconds: float = (
        7.0 * 24.0 * 60.0 * 60.0
    )

    snapshot_critical_age_seconds: float = (
        30.0 * 24.0 * 60.0 * 60.0
    )

    missing_metrics_are_unknown: bool = True

    require_encryption: bool = False

    public_object_storage_is_unhealthy: bool = False

    require_object_versioning: bool = False

    require_object_retention: bool = False

    unattached_volume_is_unhealthy: bool = False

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

        if (
            self.snapshot_warning_age_seconds
            < 0
        ):
            raise ValueError(
                "snapshot_warning_age_seconds "
                "must not be negative"
            )

        if (
            self.snapshot_critical_age_seconds
            <= self.snapshot_warning_age_seconds
        ):
            raise ValueError(
                "snapshot_critical_age_seconds "
                "must exceed warning age"
            )

        pairs = (
            (
                "error",
                self.error_warning_delta,
                self.error_critical_delta,
            ),
            (
                "timeout",
                self.timeout_warning_delta,
                self.timeout_critical_delta,
            ),
            (
                "throttle",
                self.throttle_warning_delta,
                self.throttle_critical_delta,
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
class StorageHealthEvidence:
    """Evidence supporting a storage health decision."""

    source: StorageHealthEvidenceSource

    description: str

    metric_name: StorageMetricName | None = None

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
class StorageHealthCheck:
    """Result of evaluating one storage-health signal."""

    signal: StorageHealthSignal

    status: HealthStatus

    summary: str

    evidence: tuple[
        StorageHealthEvidence,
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
# Resource assessment
# ---------------------------------------------------------------------------

@dataclass(
    frozen=True,
    slots=True,
    kw_only=True,
)
class StorageHealthAssessment:
    """Complete health assessment for one storage resource."""

    resource: ResourceRef

    status: HealthStatus

    evaluated_at: datetime

    checks: tuple[
        StorageHealthCheck,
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
        signal: StorageHealthSignal,
    ) -> StorageHealthCheck | None:
        """Return check for one signal."""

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
            "resource_kind": (
                self.resource.kind.value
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
                                evidence.source.value
                            ),
                            "description": (
                                evidence.description
                            ),
                            "metric_name": (
                                evidence.metric_name.value
                                if evidence.metric_name
                                else None
                            ),
                            "value": (
                                evidence.value
                            ),
                            "unit": (
                                evidence.unit
                            ),
                            "timestamp": (
                                evidence.timestamp.isoformat()
                                if evidence.timestamp
                                else None
                            ),
                            "attributes": dict(
                                evidence.attributes
                            ),
                        }
                        for evidence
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
class StorageFleetHealth:
    """Combined storage-health result."""

    assessments: tuple[
        StorageHealthAssessment,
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
    ) -> StorageHealthAssessment | None:
        """Return assessment for one storage resource."""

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


# ---------------------------------------------------------------------------
# Evaluator
# ---------------------------------------------------------------------------

class StorageHealthEvaluator:
    """Evaluate storage inventory and normalized telemetry."""

    __slots__ = (
        "_policy",
    )

    def __init__(
        self,
        *,
        policy: StorageHealthPolicy | None = None,
    ) -> None:
        self._policy = (
            policy
            or StorageHealthPolicy()
        )

    @property
    def policy(
        self,
    ) -> StorageHealthPolicy:
        """Return active storage health policy."""

        return self._policy

    # ------------------------------------------------------------------
    # Block volume
    # ------------------------------------------------------------------

    def evaluate_block_volume(
        self,
        volume: BlockVolume,
        metrics: (
            StorageMetricBatch
            | StorageMetricIndex
        ),
        *,
        now: datetime | None = None,
    ) -> StorageHealthAssessment:
        """Evaluate one block-storage volume."""

        index, evaluated_at = (
            self._context(
                metrics,
                now,
            )
        )

        checks = self._common_checks(
            volume.resource,
            index,
            evaluated_at,
        )

        checks.append(
            self._encryption_check(
                resource=(
                    volume.resource
                ),
                encryption_state=(
                    volume.encryption.state
                    if volume.encryption
                    else StorageEncryptionState.UNKNOWN
                ),
            )
        )

        if volume.attachments:
            attachment_status = (
                HealthStatus.HEALTHY
            )

            summary = (
                "Block volume is attached."
            )

        elif (
            self._policy.unattached_volume_is_unhealthy
        ):
            attachment_status = (
                HealthStatus.UNHEALTHY
            )

            summary = (
                "Block volume has no attachment."
            )

        else:
            attachment_status = (
                HealthStatus.UNKNOWN
            )

            summary = (
                "Block volume is unattached; "
                "policy does not treat this as "
                "an operational failure."
            )

        checks.append(
            StorageHealthCheck(
                signal=(
                    StorageHealthSignal.ATTACHMENT
                ),
                status=(
                    attachment_status
                ),
                summary=summary,
                evidence=(
                    StorageHealthEvidence(
                        source=(
                            StorageHealthEvidenceSource.INVENTORY
                        ),
                        description=(
                            "normalized block-volume "
                            "attachment configuration"
                        ),
                        value=(
                            len(
                                volume.attachments
                            )
                        ),
                        unit="{attachment}",
                    ),
                ),
            )
        )

        return self._assessment(
            volume.resource.ref,
            checks,
            evaluated_at,
            metadata={
                "storage_type": "block",
                "attachment_count": (
                    len(
                        volume.attachments
                    )
                ),
            },
        )

    # ------------------------------------------------------------------
    # Object storage
    # ------------------------------------------------------------------

    def evaluate_object_storage(
        self,
        storage: ObjectStorage,
        metrics: (
            StorageMetricBatch
            | StorageMetricIndex
        ),
        *,
        now: datetime | None = None,
    ) -> StorageHealthAssessment:
        """Evaluate one object-storage resource."""

        index, evaluated_at = (
            self._context(
                metrics,
                now,
            )
        )

        checks = self._common_checks(
            storage.resource,
            index,
            evaluated_at,
        )

        checks.append(
            self._encryption_check(
                resource=(
                    storage.resource
                ),
                encryption_state=(
                    storage.encryption.state
                    if storage.encryption
                    else StorageEncryptionState.UNKNOWN
                ),
            )
        )

        checks.append(
            self._public_access_check(
                storage
            )
        )

        checks.append(
            self._versioning_check(
                storage
            )
        )

        checks.append(
            self._retention_check(
                storage
            )
        )

        return self._assessment(
            storage.resource.ref,
            checks,
            evaluated_at,
            metadata={
                "storage_type": "object",
                "public_access": (
                    storage.public_access.value
                ),
            },
        )

    # ------------------------------------------------------------------
    # File storage
    # ------------------------------------------------------------------

    def evaluate_file_storage(
        self,
        storage: FileStorage,
        metrics: (
            StorageMetricBatch
            | StorageMetricIndex
        ),
        *,
        now: datetime | None = None,
    ) -> StorageHealthAssessment:
        """Evaluate one file-storage resource."""

        index, evaluated_at = (
            self._context(
                metrics,
                now,
            )
        )

        checks = self._common_checks(
            storage.resource,
            index,
            evaluated_at,
        )

        checks.append(
            self._encryption_check(
                resource=(
                    storage.resource
                ),
                encryption_state=(
                    storage.encryption.state
                    if storage.encryption
                    else StorageEncryptionState.UNKNOWN
                ),
            )
        )

        return self._assessment(
            storage.resource.ref,
            checks,
            evaluated_at,
            metadata={
                "storage_type": "file",
                "protocol": (
                    storage.protocol
                ),
            },
        )

    # ------------------------------------------------------------------
    # Snapshot
    # ------------------------------------------------------------------

    def evaluate_snapshot(
        self,
        snapshot: StorageSnapshot,
        metrics: (
            StorageMetricBatch
            | StorageMetricIndex
        ),
        *,
        now: datetime | None = None,
    ) -> StorageHealthAssessment:
        """Evaluate snapshot state and age."""

        index, evaluated_at = (
            self._context(
                metrics,
                now,
            )
        )

        checks: list[
            StorageHealthCheck
        ] = [
            self._state_check(
                snapshot.resource
            ),
            self._inventory_health_check(
                snapshot.resource
            ),
        ]

        if (
            index.resource(
                snapshot.resource.resource_id
            )
        ):
            checks.append(
                self._freshness_check(
                    index.resource(
                        snapshot.resource.resource_id
                    ),
                    evaluated_at,
                )
            )

        checks.append(
            self._snapshot_state_check(
                snapshot
            )
        )

        checks.append(
            self._snapshot_age_check(
                snapshot,
                index,
                evaluated_at,
            )
        )

        checks.append(
            self._encryption_check(
                resource=(
                    snapshot.resource
                ),
                encryption_state=(
                    snapshot.encrypted
                ),
            )
        )

        return self._assessment(
            snapshot.resource.ref,
            checks,
            evaluated_at,
            metadata={
                "storage_type": "snapshot",
                "source_resource_id": (
                    snapshot.source_resource_id
                ),
            },
        )

    # ------------------------------------------------------------------
    # Full inventory
    # ------------------------------------------------------------------

    def evaluate_inventory(
        self,
        inventory: StorageInventory,
        metrics: StorageMetricBatch,
        *,
        now: datetime | None = None,
    ) -> StorageFleetHealth:
        """Evaluate all resources in a storage inventory."""

        evaluated_at = (
            _as_utc(
                "now",
                now,
            )
            if now is not None
            else utc_now()
        )

        index = StorageMetricIndex(
            metrics
        )

        assessments: list[
            StorageHealthAssessment
        ] = []

        for volume in (
            inventory.block_volumes
        ):
            assessments.append(
                self.evaluate_block_volume(
                    volume,
                    index,
                    now=evaluated_at,
                )
            )

        for storage in (
            inventory.object_stores
        ):
            assessments.append(
                self.evaluate_object_storage(
                    storage,
                    index,
                    now=evaluated_at,
                )
            )

        for storage in (
            inventory.file_stores
        ):
            assessments.append(
                self.evaluate_file_storage(
                    storage,
                    index,
                    now=evaluated_at,
                )
            )

        for snapshot in (
            inventory.snapshots
        ):
            assessments.append(
                self.evaluate_snapshot(
                    snapshot,
                    index,
                    now=evaluated_at,
                )
            )

        return StorageFleetHealth(
            assessments=tuple(
                assessments
            ),
            evaluated_at=(
                evaluated_at
            ),
            metadata={
                "inventory_resource_count": (
                    len(
                        inventory.resources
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
    # Shared checks
    # ------------------------------------------------------------------

    def _common_checks(
        self,
        resource: CloudResource,
        index: StorageMetricIndex,
        evaluated_at: datetime,
    ) -> list[
        StorageHealthCheck
    ]:
        """Build common storage health checks."""

        resource_id = (
            resource.resource_id
        )

        checks = [
            self._state_check(
                resource
            ),
            self._inventory_health_check(
                resource
            ),
            self._freshness_check(
                index.resource(
                    resource_id
                ),
                evaluated_at,
            ),
            self._high_percentage_check(
                index=index,
                resource_id=resource_id,
                signal=(
                    StorageHealthSignal.CAPACITY_UTILIZATION
                ),
                metric_name=(
                    StorageMetricName.CAPACITY_UTILIZATION
                ),
                threshold=(
                    self._policy.capacity_utilization
                ),
            ),
            self._high_value_check(
                index=index,
                resource_id=resource_id,
                signal=(
                    StorageHealthSignal.READ_LATENCY
                ),
                metric_name=(
                    StorageMetricName.READ_LATENCY
                ),
                threshold=(
                    self._policy.read_latency_ms
                ),
            ),
            self._high_value_check(
                index=index,
                resource_id=resource_id,
                signal=(
                    StorageHealthSignal.WRITE_LATENCY
                ),
                metric_name=(
                    StorageMetricName.WRITE_LATENCY
                ),
                threshold=(
                    self._policy.write_latency_ms
                ),
            ),
            self._high_value_check(
                index=index,
                resource_id=resource_id,
                signal=(
                    StorageHealthSignal.OPERATION_LATENCY
                ),
                metric_name=(
                    StorageMetricName.OPERATION_LATENCY
                ),
                threshold=(
                    self._policy.operation_latency_ms
                ),
            ),
            self._high_value_check(
                index=index,
                resource_id=resource_id,
                signal=(
                    StorageHealthSignal.QUEUE_DEPTH
                ),
                metric_name=(
                    StorageMetricName.QUEUE_DEPTH
                ),
                threshold=(
                    self._policy.queue_depth
                ),
            ),
            self._counter_delta_check(
                index=index,
                resource_id=resource_id,
                signal=(
                    StorageHealthSignal.ERRORS
                ),
                metric_names=(
                    StorageMetricName.ERRORS,
                    StorageMetricName.READ_ERRORS,
                    StorageMetricName.WRITE_ERRORS,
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
                    StorageHealthSignal.TIMEOUTS
                ),
                metric_names=(
                    StorageMetricName.TIMEOUTS,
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
                    StorageHealthSignal.THROTTLING
                ),
                metric_names=(
                    StorageMetricName.THROTTLED_OPERATIONS,
                ),
                warning=(
                    self._policy.throttle_warning_delta
                ),
                critical=(
                    self._policy.throttle_critical_delta
                ),
            ),
            self._low_percentage_check(
                index=index,
                resource_id=resource_id,
                signal=(
                    StorageHealthSignal.BURST_BALANCE
                ),
                metric_name=(
                    StorageMetricName.BURST_BALANCE
                ),
                threshold=(
                    self._policy.burst_balance
                ),
            ),
            self._high_value_check(
                index=index,
                resource_id=resource_id,
                signal=(
                    StorageHealthSignal.REPLICATION_LAG
                ),
                metric_name=(
                    StorageMetricName.REPLICATION_LAG
                ),
                threshold=(
                    self._policy.replication_lag_seconds
                ),
            ),
            self._low_percentage_check(
                index=index,
                resource_id=resource_id,
                signal=(
                    StorageHealthSignal.REPLICATION_HEALTH
                ),
                metric_name=(
                    StorageMetricName.REPLICATION_HEALTH
                ),
                threshold=(
                    self._policy.replication_health
                ),
            ),
            self._low_percentage_check(
                index=index,
                resource_id=resource_id,
                signal=(
                    StorageHealthSignal.AVAILABILITY
                ),
                metric_name=(
                    StorageMetricName.AVAILABILITY
                ),
                threshold=(
                    self._policy.availability
                ),
            ),
        ]

        return checks

    # ------------------------------------------------------------------
    # Operational state
    # ------------------------------------------------------------------

    def _state_check(
        self,
        resource: CloudResource,
    ) -> StorageHealthCheck:
        """Evaluate normalized resource lifecycle state."""

        state = (
            resource.state
        )

        if state in {
            OperationalState.RUNNING,
            OperationalState.ACTIVE,
        }:
            status = (
                HealthStatus.HEALTHY
            )

            summary = (
                "Storage resource is active."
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
                "Storage resource is in a "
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
                "Storage resource is in a "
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
                "Storage resource is stopped "
                "or suspended."
            )

        else:
            status = (
                HealthStatus.UNKNOWN
            )

            summary = (
                "Storage operational state is "
                "not sufficient to determine "
                "health."
            )

        return StorageHealthCheck(
            signal=(
                StorageHealthSignal.RESOURCE_STATE
            ),
            status=status,
            summary=summary,
            evidence=(
                StorageHealthEvidence(
                    source=(
                        StorageHealthEvidenceSource.INVENTORY
                    ),
                    description=(
                        "normalized storage "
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
        resource: CloudResource,
    ) -> StorageHealthCheck:
        """Evaluate provider-normalized resource health."""

        status = (
            resource.health
        )

        return StorageHealthCheck(
            signal=(
                StorageHealthSignal.INVENTORY_HEALTH
            ),
            status=status,
            summary=(
                "Provider-normalized storage "
                f"health is {status.value}."
            ),
            evidence=(
                StorageHealthEvidence(
                    source=(
                        StorageHealthEvidenceSource.INVENTORY
                    ),
                    description=(
                        "provider-normalized "
                        "storage health"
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
            StorageMetricPoint
        ],
        now: datetime,
    ) -> StorageHealthCheck:
        """Evaluate storage telemetry freshness."""

        if not points:
            return StorageHealthCheck(
                signal=(
                    StorageHealthSignal.TELEMETRY_FRESHNESS
                ),
                status=(
                    HealthStatus.UNKNOWN
                ),
                summary=(
                    "No storage telemetry "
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
                "Storage telemetry is current."
            )

        elif (
            age
            <= threshold * 2
        ):
            status = (
                HealthStatus.DEGRADED
            )

            summary = (
                "Storage telemetry is stale."
            )

        else:
            status = (
                HealthStatus.UNKNOWN
            )

            summary = (
                "Storage telemetry is too old "
                "for reliable metric-based "
                "health evaluation."
            )

        return StorageHealthCheck(
            signal=(
                StorageHealthSignal.TELEMETRY_FRESHNESS
            ),
            status=status,
            summary=summary,
            evidence=(
                StorageHealthEvidence(
                    source=(
                        StorageHealthEvidenceSource.DERIVED
                    ),
                    description=(
                        "age of latest storage "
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
        index: StorageMetricIndex,
        resource_id: str,
        signal: StorageHealthSignal,
        metric_name: StorageMetricName,
        threshold: HighPercentageThreshold,
    ) -> StorageHealthCheck:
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
    # High numeric value
    # ------------------------------------------------------------------

    def _high_value_check(
        self,
        *,
        index: StorageMetricIndex,
        resource_id: str,
        signal: StorageHealthSignal,
        metric_name: StorageMetricName,
        threshold: HighThreshold,
    ) -> StorageHealthCheck:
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
    # Low percentage
    # ------------------------------------------------------------------

    def _low_percentage_check(
        self,
        *,
        index: StorageMetricIndex,
        resource_id: str,
        signal: StorageHealthSignal,
        metric_name: StorageMetricName,
        threshold: LowPercentageThreshold,
    ) -> StorageHealthCheck:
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
    # Counter delta
    # ------------------------------------------------------------------

    def _counter_delta_check(
        self,
        *,
        index: StorageMetricIndex,
        resource_id: str,
        signal: StorageHealthSignal,
        metric_names: tuple[
            StorageMetricName,
            ...
        ],
        warning: float,
        critical: float,
    ) -> StorageHealthCheck:
        """
        Evaluate growth of error/timeout/throttle counters.

        Dimension series are evaluated independently before aggregation.
        """

        total_delta = 0.0

        evidence: list[
            StorageHealthEvidence
        ] = []

        usable_series = 0

        for metric_name in (
            metric_names
        ):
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
                    StorageMetricPoint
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

            for dimensions, series in (
                groups.items()
            ):
                ordered = sorted(
                    series,
                    key=lambda point: (
                        point.timestamp
                    ),
                )

                if len(ordered) < 2:
                    continue

                usable_series += 1

                previous = float(
                    ordered[-2].value
                )

                latest = float(
                    ordered[-1].value
                )

                delta = (
                    latest - previous
                )

                if delta < 0:
                    # Counter reset after resource/provider restart.
                    delta = max(
                        0.0,
                        latest,
                    )

                total_delta += (
                    delta
                )

                evidence.append(
                    StorageHealthEvidence(
                        source=(
                            StorageHealthEvidenceSource.DERIVED
                        ),
                        description=(
                            "difference between "
                            "two latest storage "
                            "counter samples"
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
            return StorageHealthCheck(
                signal=signal,
                status=(
                    HealthStatus.UNKNOWN
                ),
                summary=(
                    "Not enough counter samples "
                    "are available to calculate "
                    "storage counter growth."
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
            StorageHealthEvidence(
                source=(
                    StorageHealthEvidenceSource.POLICY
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

        return StorageHealthCheck(
            signal=signal,
            status=status,
            summary=(
                "Storage counter growth is "
                f"{self._status_phrase(status)}."
            ),
            evidence=tuple(
                evidence
            ),
        )

    # ------------------------------------------------------------------
    # Encryption
    # ------------------------------------------------------------------

    def _encryption_check(
        self,
        *,
        resource: CloudResource,
        encryption_state: StorageEncryptionState,
    ) -> StorageHealthCheck:
        """Evaluate storage encryption configuration."""

        if (
            encryption_state
            == StorageEncryptionState.ENABLED
        ):
            status = (
                HealthStatus.HEALTHY
            )

            summary = (
                "Storage encryption is enabled."
            )

        elif (
            encryption_state
            == StorageEncryptionState.PARTIAL
        ):
            status = (
                HealthStatus.DEGRADED
            )

            summary = (
                "Storage encryption coverage "
                "is partial."
            )

        elif (
            encryption_state
            == StorageEncryptionState.DISABLED
        ):
            status = (
                HealthStatus.UNHEALTHY
                if self._policy.require_encryption
                else HealthStatus.UNKNOWN
            )

            summary = (
                "Storage encryption is disabled."
            )

        else:
            status = (
                HealthStatus.UNKNOWN
            )

            summary = (
                "Storage encryption state "
                "is unknown."
            )

        return StorageHealthCheck(
            signal=(
                StorageHealthSignal.ENCRYPTION
            ),
            status=status,
            summary=summary,
            evidence=(
                StorageHealthEvidence(
                    source=(
                        StorageHealthEvidenceSource.INVENTORY
                    ),
                    description=(
                        "normalized storage "
                        "encryption configuration"
                    ),
                    value=(
                        encryption_state.value
                    ),
                ),
            ),
        )

    # ------------------------------------------------------------------
    # Object access
    # ------------------------------------------------------------------

    def _public_access_check(
        self,
        storage: ObjectStorage,
    ) -> StorageHealthCheck:
        """Evaluate normalized object-storage public exposure."""

        access = (
            storage.public_access
        )

        if access in {
            StoragePublicAccess.BLOCKED,
            StoragePublicAccess.DISABLED,
        }:
            status = (
                HealthStatus.HEALTHY
            )

            summary = (
                "Public object-storage access "
                "is blocked or disabled."
            )

        elif (
            access
            == StoragePublicAccess.RESTRICTED
        ):
            status = (
                HealthStatus.HEALTHY
            )

            summary = (
                "Object-storage public access "
                "is restricted."
            )

        elif (
            access
            == StoragePublicAccess.ENABLED
        ):
            status = (
                HealthStatus.UNHEALTHY
                if (
                    self._policy.public_object_storage_is_unhealthy
                )
                else HealthStatus.UNKNOWN
            )

            summary = (
                "Object storage has normalized "
                "public access enabled."
            )

        else:
            status = (
                HealthStatus.UNKNOWN
            )

            summary = (
                "Object-storage public access "
                "configuration is unknown."
            )

        return StorageHealthCheck(
            signal=(
                StorageHealthSignal.PUBLIC_ACCESS
            ),
            status=status,
            summary=summary,
            evidence=(
                StorageHealthEvidence(
                    source=(
                        StorageHealthEvidenceSource.INVENTORY
                    ),
                    description=(
                        "normalized object-storage "
                        "public access configuration"
                    ),
                    value=(
                        access.value
                    ),
                ),
            ),
        )

    # ------------------------------------------------------------------
    # Versioning
    # ------------------------------------------------------------------

    def _versioning_check(
        self,
        storage: ObjectStorage,
    ) -> StorageHealthCheck:
        """Evaluate object versioning configuration."""

        value = (
            storage.versioning_enabled
        )

        if value is True:
            status = (
                HealthStatus.HEALTHY
            )

            summary = (
                "Object versioning is enabled."
            )

        elif value is False:
            status = (
                HealthStatus.UNHEALTHY
                if (
                    self._policy.require_object_versioning
                )
                else HealthStatus.UNKNOWN
            )

            summary = (
                "Object versioning is disabled."
            )

        else:
            status = (
                HealthStatus.UNKNOWN
            )

            summary = (
                "Object versioning state "
                "is unknown."
            )

        return StorageHealthCheck(
            signal=(
                StorageHealthSignal.VERSIONING
            ),
            status=status,
            summary=summary,
            evidence=(
                StorageHealthEvidence(
                    source=(
                        StorageHealthEvidenceSource.INVENTORY
                    ),
                    description=(
                        "normalized object-storage "
                        "versioning configuration"
                    ),
                    value=value,
                ),
            ),
        )

    # ------------------------------------------------------------------
    # Retention
    # ------------------------------------------------------------------

    def _retention_check(
        self,
        storage: ObjectStorage,
    ) -> StorageHealthCheck:
        """Evaluate object retention configuration."""

        retention = (
            storage.retention
        )

        if retention is None:
            return StorageHealthCheck(
                signal=(
                    StorageHealthSignal.RETENTION
                ),
                status=(
                    HealthStatus.UNKNOWN
                ),
                summary=(
                    "Object retention configuration "
                    "is unknown."
                ),
            )

        if retention.enabled:
            status = (
                HealthStatus.HEALTHY
            )

            summary = (
                "Object retention is enabled."
            )

        else:
            status = (
                HealthStatus.UNHEALTHY
                if (
                    self._policy.require_object_retention
                )
                else HealthStatus.UNKNOWN
            )

            summary = (
                "Object retention is disabled."
            )

        return StorageHealthCheck(
            signal=(
                StorageHealthSignal.RETENTION
            ),
            status=status,
            summary=summary,
            evidence=(
                StorageHealthEvidence(
                    source=(
                        StorageHealthEvidenceSource.INVENTORY
                    ),
                    description=(
                        "normalized object-retention "
                        "configuration"
                    ),
                    value=(
                        retention.enabled
                    ),
                    attributes={
                        "retention_days": (
                            retention.retention_days
                        ),
                        "immutable": (
                            retention.immutable
                        ),
                        "legal_hold": (
                            retention.legal_hold
                        ),
                    },
                ),
            ),
        )

    # ------------------------------------------------------------------
    # Snapshot state
    # ------------------------------------------------------------------

    @staticmethod
    def _snapshot_state_check(
        snapshot: StorageSnapshot,
    ) -> StorageHealthCheck:
        """Evaluate normalized snapshot lifecycle state."""

        state = snapshot.state

        if (
            state
            == SnapshotState.AVAILABLE
        ):
            status = (
                HealthStatus.HEALTHY
            )

            summary = (
                "Storage snapshot is available."
            )

        elif state in {
            SnapshotState.CREATING,
            SnapshotState.RESTORING,
            SnapshotState.DELETING,
        }:
            status = (
                HealthStatus.DEGRADED
            )

            summary = (
                "Storage snapshot is in a "
                "transitional state."
            )

        elif (
            state
            == SnapshotState.ERROR
        ):
            status = (
                HealthStatus.CRITICAL
            )

            summary = (
                "Storage snapshot is in "
                "an error state."
            )

        else:
            status = (
                HealthStatus.UNKNOWN
            )

            summary = (
                "Storage snapshot state "
                "is unknown."
            )

        return StorageHealthCheck(
            signal=(
                StorageHealthSignal.SNAPSHOT_STATE
            ),
            status=status,
            summary=summary,
            evidence=(
                StorageHealthEvidence(
                    source=(
                        StorageHealthEvidenceSource.INVENTORY
                    ),
                    description=(
                        "normalized snapshot state"
                    ),
                    value=(
                        state.value
                    ),
                ),
            ),
        )

    # ------------------------------------------------------------------
    # Snapshot age
    # ------------------------------------------------------------------

    def _snapshot_age_check(
        self,
        snapshot: StorageSnapshot,
        index: StorageMetricIndex,
        now: datetime,
    ) -> StorageHealthCheck:
        """Evaluate snapshot age from metric or creation time."""

        point = (
            index.latest(
                resource_id=(
                    snapshot.resource.resource_id
                ),
                name=(
                    StorageMetricName.SNAPSHOT_AGE
                ),
            )
        )

        if point is not None:
            age = float(
                point.value
            )

            timestamp = (
                point.timestamp
            )

            source = (
                StorageHealthEvidenceSource.METRIC
            )

        elif (
            snapshot.created_at
            is not None
        ):
            age = max(
                0.0,
                (
                    now
                    - snapshot.created_at
                ).total_seconds(),
            )

            timestamp = (
                snapshot.created_at
            )

            source = (
                StorageHealthEvidenceSource.DERIVED
            )

        else:
            return StorageHealthCheck(
                signal=(
                    StorageHealthSignal.SNAPSHOT_AGE
                ),
                status=(
                    HealthStatus.UNKNOWN
                ),
                summary=(
                    "Snapshot age cannot "
                    "be determined."
                ),
            )

        if (
            age
            >= self._policy.snapshot_critical_age_seconds
        ):
            status = (
                HealthStatus.CRITICAL
            )

        elif (
            age
            >= self._policy.snapshot_warning_age_seconds
        ):
            status = (
                HealthStatus.DEGRADED
            )

        else:
            status = (
                HealthStatus.HEALTHY
            )

        return StorageHealthCheck(
            signal=(
                StorageHealthSignal.SNAPSHOT_AGE
            ),
            status=status,
            summary=(
                "Snapshot age is "
                f"{self._status_phrase(status)}."
            ),
            evidence=(
                StorageHealthEvidence(
                    source=source,
                    description=(
                        "storage snapshot age"
                    ),
                    metric_name=(
                        StorageMetricName.SNAPSHOT_AGE
                        if point is not None
                        else None
                    ),
                    value=age,
                    unit="s",
                    timestamp=timestamp,
                    attributes={
                        "warning_threshold_seconds": (
                            self._policy.snapshot_warning_age_seconds
                        ),
                        "critical_threshold_seconds": (
                            self._policy.snapshot_critical_age_seconds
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
        index: StorageMetricIndex,
        resource_id: str,
        metric_name: StorageMetricName,
        *,
        highest: bool,
    ) -> StorageMetricPoint | None:
        """Return worst value from newest metric timestamp."""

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

    def _missing(
        self,
        signal: StorageHealthSignal,
        metric_name: StorageMetricName,
    ) -> StorageHealthCheck:
        """Return health state for absent metric."""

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

        return StorageHealthCheck(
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
        signal: StorageHealthSignal,
        status: HealthStatus,
        point: StorageMetricPoint,
        warning: float,
        critical: float,
    ) -> StorageHealthCheck:
        """Create metric-backed storage health check."""

        return StorageHealthCheck(
            signal=signal,
            status=status,
            summary=(
                f"{point.name.value} is "
                f"{StorageHealthEvaluator._status_phrase(status)}."
            ),
            evidence=(
                StorageHealthEvidence(
                    source=(
                        StorageHealthEvidenceSource.METRIC
                    ),
                    description=(
                        "latest worst matching "
                        "storage metric point"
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
    # Common context
    # ------------------------------------------------------------------

    @staticmethod
    def _context(
        metrics: (
            StorageMetricBatch
            | StorageMetricIndex
        ),
        now: datetime | None,
    ) -> tuple[
        StorageMetricIndex,
        datetime,
    ]:
        """Normalize health evaluation inputs."""

        index = (
            metrics
            if isinstance(
                metrics,
                StorageMetricIndex,
            )
            else StorageMetricIndex(
                metrics
            )
        )

        evaluated_at = (
            _as_utc(
                "now",
                now,
            )
            if now is not None
            else utc_now()
        )

        return (
            index,
            evaluated_at,
        )

    # ------------------------------------------------------------------
    # Assessment assembly
    # ------------------------------------------------------------------

    @staticmethod
    def _assessment(
        resource: ResourceRef,
        checks: Sequence[
            StorageHealthCheck
        ],
        evaluated_at: datetime,
        *,
        metadata: Mapping[str, Any] | None = None,
    ) -> StorageHealthAssessment:
        """Assemble complete resource assessment."""

        counts = Counter(
            check.status
            for check
            in checks
        )

        return StorageHealthAssessment(
            resource=resource,
            status=(
                StorageHealthEvaluator._overall_status(
                    checks
                )
            ),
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
            metadata=metadata or {},
        )

    # ------------------------------------------------------------------
    # Status
    # ------------------------------------------------------------------

    @staticmethod
    def _overall_status(
        checks: Sequence[
            StorageHealthCheck
        ],
    ) -> HealthStatus:
        """Determine overall storage health."""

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
        """Return concise policy result description."""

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

def storage_health_dashboard_data(
    health: StorageFleetHealth,
) -> dict[str, Any]:
    """Return storage health suitable for OSHA API/console."""

    return {
        "summary": (
            health.summary()
        ),
        "resources": [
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
    "StorageFleetHealth",
    "StorageHealthAssessment",
    "StorageHealthCheck",
    "StorageHealthEvaluator",
    "StorageHealthEvidence",
    "StorageHealthEvidenceSource",
    "StorageHealthPolicy",
    "StorageHealthSignal",
    "storage_health_dashboard_data",
]
