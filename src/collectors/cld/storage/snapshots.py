"""
Storage snapshot intelligence for the OSHA cloud collector.

This module analyzes normalized storage snapshots.

It provides:

- snapshot freshness
- snapshot coverage
- latest snapshot lookup
- snapshot age evaluation
- snapshot encryption evaluation
- snapshot expiration detection
- incremental/copy lineage
- source-to-snapshot coverage
- snapshot topology relationships

This module is observational. It does not create, restore, copy, or delete
snapshots.
"""

from __future__ import annotations

from collections import Counter, defaultdict
from collections.abc import Mapping
from dataclasses import dataclass, field
from datetime import datetime, timezone
from enum import StrEnum
from types import MappingProxyType
from typing import Any

from ..core.models import (
    CloudRelationship,
    HealthStatus,
    RelationshipType,
    ResourceRef,
)
from .inventory import (
    SnapshotState,
    StorageEncryptionState,
    StorageInventory,
    StorageSnapshot,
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
# Snapshot freshness
# ---------------------------------------------------------------------------

class SnapshotFreshness(StrEnum):
    """Age-based snapshot freshness."""

    CURRENT = "current"

    STALE = "stale"

    EXPIRED = "expired"

    UNKNOWN = "unknown"


# ---------------------------------------------------------------------------
# Protection state
# ---------------------------------------------------------------------------

class SnapshotProtectionState(StrEnum):
    """Snapshot protection coverage for a source resource."""

    PROTECTED = "protected"

    DEGRADED = "degraded"

    UNPROTECTED = "unprotected"

    UNKNOWN = "unknown"


# ---------------------------------------------------------------------------
# Snapshot policy
# ---------------------------------------------------------------------------

@dataclass(
    frozen=True,
    slots=True,
    kw_only=True,
)
class SnapshotPolicy:
    """Policy for interpreting snapshot protection."""

    warning_age_seconds: float = (
        7 * 24 * 60 * 60
    )

    critical_age_seconds: float = (
        30 * 24 * 60 * 60
    )

    minimum_snapshots: int = 1

    require_available: bool = True

    require_encrypted: bool = False

    def __post_init__(self) -> None:
        if self.warning_age_seconds < 0:
            raise ValueError(
                "warning_age_seconds must "
                "not be negative"
            )

        if (
            self.critical_age_seconds
            <= self.warning_age_seconds
        ):
            raise ValueError(
                "critical_age_seconds must "
                "exceed warning_age_seconds"
            )

        if self.minimum_snapshots < 0:
            raise ValueError(
                "minimum_snapshots must "
                "not be negative"
            )


# ---------------------------------------------------------------------------
# Snapshot assessment
# ---------------------------------------------------------------------------

@dataclass(
    frozen=True,
    slots=True,
    kw_only=True,
)
class SnapshotAssessment:
    """Health/freshness assessment for one snapshot."""

    snapshot: StorageSnapshot

    freshness: SnapshotFreshness

    health: HealthStatus

    age_seconds: float | None

    reasons: tuple[str, ...] = ()

    evaluated_at: datetime = field(
        default_factory=utc_now
    )

    def __post_init__(self) -> None:
        object.__setattr__(
            self,
            "reasons",
            tuple(
                self.reasons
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


# ---------------------------------------------------------------------------
# Snapshot coverage
# ---------------------------------------------------------------------------

@dataclass(
    frozen=True,
    slots=True,
    kw_only=True,
)
class SnapshotCoverage:
    """Snapshot coverage for one source storage resource."""

    source_resource_id: str

    state: SnapshotProtectionState

    snapshot_count: int

    available_snapshot_count: int

    latest_snapshot_at: datetime | None

    latest_snapshot_age_seconds: float | None

    reasons: tuple[str, ...] = ()

    def __post_init__(self) -> None:
        if self.snapshot_count < 0:
            raise ValueError(
                "snapshot_count must not "
                "be negative"
            )

        if self.available_snapshot_count < 0:
            raise ValueError(
                "available_snapshot_count must "
                "not be negative"
            )

        object.__setattr__(
            self,
            "reasons",
            tuple(
                self.reasons
            ),
        )

        if self.latest_snapshot_at is not None:
            object.__setattr__(
                self,
                "latest_snapshot_at",
                _as_utc(
                    "latest_snapshot_at",
                    self.latest_snapshot_at,
                ),
            )


# ---------------------------------------------------------------------------
# Snapshot report
# ---------------------------------------------------------------------------

@dataclass(
    frozen=True,
    slots=True,
    kw_only=True,
)
class SnapshotReport:
    """Complete snapshot analysis report."""

    assessments: tuple[
        SnapshotAssessment,
        ...
    ]

    coverage: tuple[
        SnapshotCoverage,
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
            "coverage",
            tuple(
                self.coverage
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

    def summary(
        self,
    ) -> dict[str, Any]:
        """Return dashboard/API-friendly summary."""

        freshness = Counter(
            item.freshness.value
            for item
            in self.assessments
        )

        protection = Counter(
            item.state.value
            for item
            in self.coverage
        )

        health = Counter(
            item.health.value
            for item
            in self.assessments
        )

        return {
            "snapshot_count": (
                len(
                    self.assessments
                )
            ),
            "source_resource_count": (
                len(
                    self.coverage
                )
            ),
            "protected_resource_count": sum(
                1
                for item
                in self.coverage
                if (
                    item.state
                    == SnapshotProtectionState.PROTECTED
                )
            ),
            "by_freshness": dict(
                sorted(
                    freshness.items()
                )
            ),
            "by_protection": dict(
                sorted(
                    protection.items()
                )
            ),
            "by_health": dict(
                sorted(
                    health.items()
                )
            ),
            "evaluated_at": (
                self.evaluated_at.isoformat()
            ),
        }


# ---------------------------------------------------------------------------
# Analyzer
# ---------------------------------------------------------------------------

class SnapshotAnalyzer:
    """
    Analyze snapshot age, state, coverage, lineage, and copy relationships.
    """

    __slots__ = (
        "_inventory",
        "_policy",
        "_by_source",
        "_by_id",
    )

    def __init__(
        self,
        inventory: StorageInventory,
        *,
        policy: SnapshotPolicy | None = None,
    ) -> None:
        self._inventory = (
            inventory
        )

        self._policy = (
            policy
            or SnapshotPolicy()
        )

        self._by_source: dict[
            str,
            list[
                StorageSnapshot
            ],
        ] = defaultdict(
            list
        )

        self._by_id: dict[
            str,
            StorageSnapshot,
        ] = {}

        for snapshot in (
            inventory.snapshots
        ):
            self._by_source[
                snapshot.source_resource_id
            ].append(
                snapshot
            )

            self._by_id[
                snapshot.resource.resource_id
            ] = snapshot

            self._by_id[
                snapshot.resource.native_id
            ] = snapshot

    @property
    def policy(
        self,
    ) -> SnapshotPolicy:
        """Return active snapshot policy."""

        return self._policy

    # ------------------------------------------------------------------
    # Lookup
    # ------------------------------------------------------------------

    def snapshots_for(
        self,
        source_resource_id: str,
    ) -> tuple[
        StorageSnapshot,
        ...
    ]:
        """Return snapshots for one source resource, newest first."""

        minimum = (
            datetime.min.replace(
                tzinfo=timezone.utc
            )
        )

        return tuple(
            sorted(
                self._by_source.get(
                    source_resource_id,
                    (),
                ),
                key=lambda snapshot: (
                    snapshot.created_at
                    or minimum
                ),
                reverse=True,
            )
        )

    def latest(
        self,
        source_resource_id: str,
    ) -> StorageSnapshot | None:
        """Return latest snapshot for a source storage resource."""

        snapshots = (
            self.snapshots_for(
                source_resource_id
            )
        )

        if not snapshots:
            return None

        return snapshots[0]

    # ------------------------------------------------------------------
    # Per-snapshot assessment
    # ------------------------------------------------------------------

    def assess_snapshot(
        self,
        snapshot: StorageSnapshot,
        *,
        now: datetime | None = None,
    ) -> SnapshotAssessment:
        """Evaluate one storage snapshot."""

        evaluated_at = (
            _as_utc(
                "now",
                now,
            )
            if now is not None
            else utc_now()
        )

        reasons: list[str] = []

        if snapshot.created_at is None:
            age = None

            freshness = (
                SnapshotFreshness.UNKNOWN
            )

            health = (
                HealthStatus.UNKNOWN
            )

            reasons.append(
                "snapshot creation time is unknown"
            )

        else:
            age = max(
                0.0,
                (
                    evaluated_at
                    - snapshot.created_at
                ).total_seconds(),
            )

            if (
                age
                >= self._policy.critical_age_seconds
            ):
                freshness = (
                    SnapshotFreshness.EXPIRED
                )

                health = (
                    HealthStatus.CRITICAL
                )

                reasons.append(
                    "snapshot age exceeds "
                    "critical policy threshold"
                )

            elif (
                age
                >= self._policy.warning_age_seconds
            ):
                freshness = (
                    SnapshotFreshness.STALE
                )

                health = (
                    HealthStatus.DEGRADED
                )

                reasons.append(
                    "snapshot age exceeds "
                    "warning policy threshold"
                )

            else:
                freshness = (
                    SnapshotFreshness.CURRENT
                )

                health = (
                    HealthStatus.HEALTHY
                )

                reasons.append(
                    "snapshot age is within policy"
                )

        if (
            snapshot.state
            == SnapshotState.ERROR
        ):
            health = (
                HealthStatus.CRITICAL
            )

            reasons.append(
                "snapshot is in error state"
            )

        elif (
            self._policy.require_available
            and snapshot.state
            != SnapshotState.AVAILABLE
        ):
            if (
                health
                != HealthStatus.CRITICAL
            ):
                health = (
                    HealthStatus.DEGRADED
                )

            reasons.append(
                "snapshot is not currently available"
            )

        if (
            self._policy.require_encrypted
            and snapshot.encrypted
            == StorageEncryptionState.DISABLED
        ):
            if (
                health
                != HealthStatus.CRITICAL
            ):
                health = (
                    HealthStatus.UNHEALTHY
                )

            reasons.append(
                "snapshot encryption is required "
                "by policy"
            )

        if (
            snapshot.expires_at is not None
            and snapshot.expires_at
            <= evaluated_at
        ):
            health = (
                HealthStatus.CRITICAL
            )

            freshness = (
                SnapshotFreshness.EXPIRED
            )

            reasons.append(
                "snapshot retention expiry "
                "has passed"
            )

        return SnapshotAssessment(
            snapshot=snapshot,
            freshness=freshness,
            health=health,
            age_seconds=age,
            reasons=tuple(
                reasons
            ),
            evaluated_at=(
                evaluated_at
            ),
        )

    # ------------------------------------------------------------------
    # Source coverage
    # ------------------------------------------------------------------

    def assess_source(
        self,
        source_resource_id: str,
        *,
        now: datetime | None = None,
    ) -> SnapshotCoverage:
        """Evaluate snapshot coverage for a source storage resource."""

        evaluated_at = (
            _as_utc(
                "now",
                now,
            )
            if now is not None
            else utc_now()
        )

        snapshots = (
            self.snapshots_for(
                source_resource_id
            )
        )

        available = tuple(
            snapshot
            for snapshot
            in snapshots
            if (
                snapshot.state
                == SnapshotState.AVAILABLE
            )
        )

        latest = (
            available[0]
            if available
            else (
                snapshots[0]
                if snapshots
                else None
            )
        )

        latest_at = (
            latest.created_at
            if latest is not None
            else None
        )

        age = (
            None
            if latest_at is None
            else max(
                0.0,
                (
                    evaluated_at
                    - latest_at
                ).total_seconds(),
            )
        )

        reasons: list[str] = []

        if (
            len(
                snapshots
            )
            < self._policy.minimum_snapshots
        ):
            state = (
                SnapshotProtectionState.UNPROTECTED
            )

            reasons.append(
                "snapshot count is below "
                "configured minimum"
            )

        elif (
            self._policy.require_available
            and not available
        ):
            state = (
                SnapshotProtectionState.UNPROTECTED
            )

            reasons.append(
                "no available snapshot exists"
            )

        elif age is None:
            state = (
                SnapshotProtectionState.UNKNOWN
            )

            reasons.append(
                "latest snapshot age is unknown"
            )

        elif (
            age
            >= self._policy.critical_age_seconds
        ):
            state = (
                SnapshotProtectionState.UNPROTECTED
            )

            reasons.append(
                "latest snapshot exceeds "
                "critical age threshold"
            )

        elif (
            age
            >= self._policy.warning_age_seconds
        ):
            state = (
                SnapshotProtectionState.DEGRADED
            )

            reasons.append(
                "latest snapshot exceeds "
                "warning age threshold"
            )

        else:
            state = (
                SnapshotProtectionState.PROTECTED
            )

            reasons.append(
                "snapshot coverage is "
                "within policy"
            )

        return SnapshotCoverage(
            source_resource_id=(
                source_resource_id
            ),
            state=state,
            snapshot_count=(
                len(
                    snapshots
                )
            ),
            available_snapshot_count=(
                len(
                    available
                )
            ),
            latest_snapshot_at=(
                latest_at
            ),
            latest_snapshot_age_seconds=(
                age
            ),
            reasons=tuple(
                reasons
            ),
        )

    # ------------------------------------------------------------------
    # Parent / lineage
    # ------------------------------------------------------------------

    def parent(
        self,
        snapshot: StorageSnapshot,
    ) -> StorageSnapshot | None:
        """
        Return source snapshot for copied/incremental chains when known.
        """

        if (
            snapshot.source_snapshot_id
            is None
        ):
            return None

        return self._by_id.get(
            snapshot.source_snapshot_id
        )

    def lineage(
        self,
        snapshot_id: str,
        *,
        max_depth: int = 100,
    ) -> tuple[
        StorageSnapshot,
        ...
    ]:
        """Return snapshot ancestry from child toward oldest parent."""

        if max_depth <= 0:
            raise ValueError(
                "max_depth must be greater "
                "than zero"
            )

        current = (
            self._by_id.get(
                snapshot_id
            )
        )

        if current is None:
            raise KeyError(
                snapshot_id
            )

        result = [
            current
        ]

        visited = {
            current.resource.resource_id
        }

        for _ in range(
            max_depth - 1
        ):
            parent = self.parent(
                current
            )

            if parent is None:
                break

            if (
                parent.resource.resource_id
                in visited
            ):
                break

            result.append(
                parent
            )

            visited.add(
                parent.resource.resource_id
            )

            current = parent

        return tuple(
            result
        )

    # ------------------------------------------------------------------
    # Relationships
    # ------------------------------------------------------------------

    def relationships(
        self,
    ) -> tuple[
        CloudRelationship,
        ...
    ]:
        """
        Return snapshot-to-source and snapshot-copy topology relationships.
        """

        resources = {
            resource.resource_id: resource
            for resource
            in self._inventory.resources
        }

        resources.update(
            {
                resource.native_id: resource
                for resource
                in self._inventory.resources
            }
        )

        relationships: list[
            CloudRelationship
        ] = []

        seen: set[
            tuple[
                str,
                str,
                RelationshipType,
            ]
        ] = set()

        def add(
            source: ResourceRef,
            target: ResourceRef,
            relationship: RelationshipType,
            evidence: str,
        ) -> None:
            if (
                source.resource_id
                == target.resource_id
            ):
                return

            key = (
                source.resource_id,
                target.resource_id,
                relationship,
            )

            if key in seen:
                return

            seen.add(
                key
            )

            relationships.append(
                CloudRelationship(
                    source=source,
                    target=target,
                    relationship=(
                        relationship
                    ),
                    confidence=1.0,
                    evidence=(
                        evidence,
                    ),
                )
            )

        for snapshot in (
            self._inventory.snapshots
        ):
            source = resources.get(
                snapshot.source_resource_id
            )

            if source is not None:
                add(
                    snapshot.resource.ref,
                    source.ref,
                    RelationshipType.BACKED_BY,
                    (
                        "snapshot references "
                        "source storage resource"
                    ),
                )

            parent = self.parent(
                snapshot
            )

            if parent is not None:
                add(
                    parent.resource.ref,
                    snapshot.resource.ref,
                    RelationshipType.REPLICATES_TO,
                    (
                        "snapshot was copied or "
                        "derived from another snapshot"
                    ),
                )

        return tuple(
            relationships
        )

    # ------------------------------------------------------------------
    # Complete report
    # ------------------------------------------------------------------

    def report(
        self,
        *,
        now: datetime | None = None,
    ) -> SnapshotReport:
        """Build complete snapshot intelligence report."""

        evaluated_at = (
            _as_utc(
                "now",
                now,
            )
            if now is not None
            else utc_now()
        )

        assessments = tuple(
            self.assess_snapshot(
                snapshot,
                now=evaluated_at,
            )
            for snapshot
            in self._inventory.snapshots
        )

        source_ids = {
            snapshot.source_resource_id
            for snapshot
            in self._inventory.snapshots
        }

        # Include block volumes with no snapshot so missing protection is
        # visible rather than silently disappearing from the report.
        source_ids.update(
            volume.resource.resource_id
            for volume
            in self._inventory.block_volumes
        )

        coverage = tuple(
            sorted(
                (
                    self.assess_source(
                        source_id,
                        now=evaluated_at,
                    )
                    for source_id
                    in source_ids
                ),
                key=lambda item: (
                    item.source_resource_id
                ),
            )
        )

        return SnapshotReport(
            assessments=assessments,
            coverage=coverage,
            evaluated_at=(
                evaluated_at
            ),
            metadata={
                "minimum_snapshots": (
                    self._policy.minimum_snapshots
                ),
                "warning_age_seconds": (
                    self._policy.warning_age_seconds
                ),
                "critical_age_seconds": (
                    self._policy.critical_age_seconds
                ),
            },
        )

    # ------------------------------------------------------------------
    # Dashboard
    # ------------------------------------------------------------------

    def dashboard_data(
        self,
        *,
        now: datetime | None = None,
    ) -> dict[str, Any]:
        """Return snapshot data suitable for OSHA's console."""

        report = self.report(
            now=now
        )

        return {
            "summary": (
                report.summary()
            ),
            "snapshots": [
                {
                    "resource_id": (
                        item.snapshot.resource.resource_id
                    ),
                    "source_resource_id": (
                        item.snapshot.source_resource_id
                    ),
                    "state": (
                        item.snapshot.state.value
                    ),
                    "freshness": (
                        item.freshness.value
                    ),
                    "health": (
                        item.health.value
                    ),
                    "age_seconds": (
                        item.age_seconds
                    ),
                    "size_bytes": (
                        item.snapshot.size_bytes
                    ),
                    "incremental": (
                        item.snapshot.incremental
                    ),
                    "encrypted": (
                        item.snapshot.encrypted.value
                    ),
                    "cross_region_copy": (
                        item.snapshot.cross_region_copy
                    ),
                    "created_at": (
                        item.snapshot.created_at.isoformat()
                        if (
                            item.snapshot.created_at
                        )
                        else None
                    ),
                    "expires_at": (
                        item.snapshot.expires_at.isoformat()
                        if (
                            item.snapshot.expires_at
                        )
                        else None
                    ),
                    "reasons": list(
                        item.reasons
                    ),
                }
                for item
                in report.assessments
            ],
            "coverage": [
                {
                    "source_resource_id": (
                        item.source_resource_id
                    ),
                    "state": (
                        item.state.value
                    ),
                    "snapshot_count": (
                        item.snapshot_count
                    ),
                    "available_snapshot_count": (
                        item.available_snapshot_count
                    ),
                    "latest_snapshot_at": (
                        item.latest_snapshot_at.isoformat()
                        if (
                            item.latest_snapshot_at
                        )
                        else None
                    ),
                    "latest_snapshot_age_seconds": (
                        item.latest_snapshot_age_seconds
                    ),
                    "reasons": list(
                        item.reasons
                    ),
                }
                for item
                in report.coverage
            ],
        }


# ---------------------------------------------------------------------------
# Public API
# ---------------------------------------------------------------------------

__all__ = [
    "SnapshotAnalyzer",
    "SnapshotAssessment",
    "SnapshotCoverage",
    "SnapshotFreshness",
    "SnapshotPolicy",
    "SnapshotProtectionState",
    "SnapshotReport",
]
