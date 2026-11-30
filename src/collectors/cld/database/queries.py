"""
Database query-performance models for the OSHA cloud collector.

This module models normalized database query and operation telemetry without
storing raw SQL or database payloads.

It supports:

- stable query fingerprints / statement digests
- operation classification
- execution counts
- success / failure counts
- latency statistics
- rows / documents processed
- bytes processed
- lock-wait time
- CPU time
- execution-time contribution
- calls per second
- percentile observations
- top-query identification
- query regression comparison
- slow-query classification
- failure-rate analysis

Security and privacy requirements:

Raw SQL text must not be stored.

The following are appropriate identifiers:

- provider statement digest
- PostgreSQL query ID
- normalized query hash
- SQL Server query hash
- MySQL performance-schema digest
- database operation name
- MongoDB command/operation class
- Elasticsearch/OpenSearch operation class

Credentials, bind values, literal query parameters, returned rows, document
contents, and secret connection information must not be stored here.
"""

from __future__ import annotations

import math
from collections import Counter, defaultdict
from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass, field
from datetime import datetime, timezone
from enum import StrEnum
from types import MappingProxyType
from typing import Any

from ..core.models import (
    ResourceKind,
    ResourceRef,
)
from .discovery import (
    DatabaseEngine,
)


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
    """Validate and normalize required text."""

    value = value.strip()

    if not value:
        raise ValueError(
            f"{name} must not be empty"
        )

    return value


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
    """Validate a finite numeric value."""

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
# Operation type
# ---------------------------------------------------------------------------

class DatabaseOperation(StrEnum):
    """Provider-neutral database operation classification."""

    SELECT = "select"

    INSERT = "insert"

    UPDATE = "update"

    DELETE = "delete"

    UPSERT = "upsert"

    MERGE = "merge"

    EXECUTE = "execute"

    CALL = "call"

    BATCH = "batch"

    TRANSACTION = "transaction"

    COMMIT = "commit"

    ROLLBACK = "rollback"

    GET = "get"

    PUT = "put"

    SCAN = "scan"

    QUERY = "query"

    AGGREGATE = "aggregate"

    SEARCH = "search"

    INDEX = "index"

    BULK = "bulk"

    CREATE = "create"

    ALTER = "alter"

    DROP = "drop"

    TRUNCATE = "truncate"

    ADMIN = "admin"

    OTHER = "other"

    UNKNOWN = "unknown"


# ---------------------------------------------------------------------------
# Query class
# ---------------------------------------------------------------------------

class QueryClass(StrEnum):
    """High-level workload class."""

    READ = "read"

    WRITE = "write"

    TRANSACTION = "transaction"

    DDL = "ddl"

    ADMIN = "admin"

    SEARCH = "search"

    MIXED = "mixed"

    UNKNOWN = "unknown"


# ---------------------------------------------------------------------------
# Query status
# ---------------------------------------------------------------------------

class QueryStatus(StrEnum):
    """Observed query outcome."""

    SUCCESS = "success"

    FAILURE = "failure"

    TIMEOUT = "timeout"

    CANCELLED = "cancelled"

    DEADLOCK = "deadlock"

    UNKNOWN = "unknown"


# ---------------------------------------------------------------------------
# Performance classification
# ---------------------------------------------------------------------------

class QueryPerformanceState(StrEnum):
    """Policy-based query performance state."""

    NORMAL = "normal"

    SLOW = "slow"

    VERY_SLOW = "very_slow"

    FAILING = "failing"

    CRITICAL = "critical"

    UNKNOWN = "unknown"


# ---------------------------------------------------------------------------
# Fingerprint
# ---------------------------------------------------------------------------

@dataclass(
    frozen=True,
    slots=True,
    kw_only=True,
)
class QueryFingerprint:
    """
    Safe query identity.

    fingerprint must be a stable digest/hash/provider query ID rather than
    the raw database statement.
    """

    fingerprint: str

    engine: DatabaseEngine

    operation: DatabaseOperation = (
        DatabaseOperation.UNKNOWN
    )

    query_class: QueryClass = (
        QueryClass.UNKNOWN
    )

    namespace: str | None = None

    database_name: str | None = None

    relation_names: tuple[
        str,
        ...
    ] = ()

    provider_query_id: str | None = None

    attributes: Mapping[str, Any] = field(
        default_factory=lambda: MappingProxyType({})
    )

    def __post_init__(self) -> None:
        object.__setattr__(
            self,
            "fingerprint",
            _require_text(
                "fingerprint",
                self.fingerprint,
            ),
        )

        object.__setattr__(
            self,
            "relation_names",
            tuple(
                dict.fromkeys(
                    self.relation_names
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
# Latency statistics
# ---------------------------------------------------------------------------

@dataclass(
    frozen=True,
    slots=True,
    kw_only=True,
)
class QueryLatency:
    """Aggregate query latency statistics in milliseconds."""

    minimum_ms: float | None = None

    maximum_ms: float | None = None

    average_ms: float | None = None

    p50_ms: float | None = None

    p90_ms: float | None = None

    p95_ms: float | None = None

    p99_ms: float | None = None

    total_ms: float | None = None

    def __post_init__(self) -> None:
        for name in (
            "minimum_ms",
            "maximum_ms",
            "average_ms",
            "p50_ms",
            "p90_ms",
            "p95_ms",
            "p99_ms",
            "total_ms",
        ):
            value = getattr(
                self,
                name,
            )

            if value is None:
                continue

            numeric = _finite(
                name,
                value,
            )

            if numeric < 0:
                raise ValueError(
                    f"{name} must not "
                    "be negative"
                )

        if (
            self.minimum_ms is not None
            and self.maximum_ms is not None
            and self.maximum_ms
            < self.minimum_ms
        ):
            raise ValueError(
                "maximum_ms must not be "
                "lower than minimum_ms"
            )


# ---------------------------------------------------------------------------
# Query statistics
# ---------------------------------------------------------------------------

@dataclass(
    frozen=True,
    slots=True,
    kw_only=True,
)
class QueryStatistics:
    """Aggregate statistics for a query fingerprint."""

    executions: int

    successful: int = 0

    failed: int = 0

    timed_out: int = 0

    cancelled: int = 0

    deadlocked: int = 0

    rows_read: int = 0

    rows_written: int = 0

    documents_read: int = 0

    documents_written: int = 0

    bytes_read: int = 0

    bytes_written: int = 0

    cpu_time_ms: float | None = None

    lock_wait_time_ms: float | None = None

    wait_time_ms: float | None = None

    latency: QueryLatency = field(
        default_factory=QueryLatency
    )

    def __post_init__(self) -> None:
        for name in (
            "executions",
            "successful",
            "failed",
            "timed_out",
            "cancelled",
            "deadlocked",
            "rows_read",
            "rows_written",
            "documents_read",
            "documents_written",
            "bytes_read",
            "bytes_written",
        ):
            value = getattr(
                self,
                name,
            )

            if value < 0:
                raise ValueError(
                    f"{name} must not "
                    "be negative"
                )

        for name in (
            "cpu_time_ms",
            "lock_wait_time_ms",
            "wait_time_ms",
        ):
            value = getattr(
                self,
                name,
            )

            if value is not None:
                numeric = _finite(
                    name,
                    value,
                )

                if numeric < 0:
                    raise ValueError(
                        f"{name} must not "
                        "be negative"
                    )

        outcome_total = (
            self.successful
            + self.failed
            + self.timed_out
            + self.cancelled
            + self.deadlocked
        )

        if (
            outcome_total
            > self.executions
        ):
            raise ValueError(
                "query outcome counts must not "
                "exceed total executions"
            )

    @property
    def failure_count(
        self,
    ) -> int:
        """Return non-successful executions represented by failure types."""

        return (
            self.failed
            + self.timed_out
            + self.deadlocked
        )

    @property
    def failure_rate(
        self,
    ) -> float:
        """Return failure percentage."""

        if self.executions == 0:
            return 0.0

        return (
            self.failure_count
            / self.executions
            * 100.0
        )


# ---------------------------------------------------------------------------
# Query observation
# ---------------------------------------------------------------------------

@dataclass(
    frozen=True,
    slots=True,
    kw_only=True,
)
class DatabaseQueryObservation:
    """
    Query fingerprint statistics over a bounded observation window.
    """

    resource: ResourceRef

    query: QueryFingerprint

    window_start: datetime

    window_end: datetime

    statistics: QueryStatistics

    observed_at: datetime = field(
        default_factory=utc_now
    )

    attributes: Mapping[str, Any] = field(
        default_factory=lambda: MappingProxyType({})
    )

    def __post_init__(self) -> None:
        if self.resource.kind not in {
            ResourceKind.DATABASE,
            ResourceKind.DATABASE_CLUSTER,
            ResourceKind.DATABASE_REPLICA,
            ResourceKind.CACHE,
        }:
            raise ValueError(
                "query observation must reference "
                "a database/cache resource"
            )

        object.__setattr__(
            self,
            "window_start",
            _as_utc(
                "window_start",
                self.window_start,
            ),
        )

        object.__setattr__(
            self,
            "window_end",
            _as_utc(
                "window_end",
                self.window_end,
            ),
        )

        if (
            self.window_end
            < self.window_start
        ):
            raise ValueError(
                "window_end must not be earlier "
                "than window_start"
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
            _freeze_mapping(
                self.attributes
            ),
        )

    @property
    def window_seconds(
        self,
    ) -> float:
        """Return observation window length."""

        return (
            self.window_end
            - self.window_start
        ).total_seconds()

    @property
    def executions_per_second(
        self,
    ) -> float | None:
        """Return average execution rate."""

        seconds = (
            self.window_seconds
        )

        if seconds <= 0:
            return None

        return (
            self.statistics.executions
            / seconds
        )

    @property
    def execution_time_ms(
        self,
    ) -> float | None:
        """Return total execution time when available."""

        return (
            self.statistics.latency.total_ms
        )


# ---------------------------------------------------------------------------
# Query batch
# ---------------------------------------------------------------------------

@dataclass(
    frozen=True,
    slots=True,
    kw_only=True,
)
class DatabaseQueryBatch:
    """Immutable database query-observation collection."""

    observations: tuple[
        DatabaseQueryObservation,
        ...
    ] = ()

    collected_at: datetime = field(
        default_factory=utc_now
    )

    metadata: Mapping[str, Any] = field(
        default_factory=lambda: MappingProxyType({})
    )

    def __post_init__(self) -> None:
        object.__setattr__(
            self,
            "observations",
            tuple(
                self.observations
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
            "metadata",
            _freeze_mapping(
                self.metadata
            ),
        )

    def __len__(
        self,
    ) -> int:
        return len(
            self.observations
        )

    def for_resource(
        self,
        resource_id: str,
    ) -> tuple[
        DatabaseQueryObservation,
        ...
    ]:
        """Return query observations for one database."""

        return tuple(
            observation
            for observation
            in self.observations
            if (
                observation.resource.resource_id
                == resource_id
            )
        )

    def for_fingerprint(
        self,
        fingerprint: str,
    ) -> tuple[
        DatabaseQueryObservation,
        ...
    ]:
        """Return observations matching one safe fingerprint."""

        return tuple(
            observation
            for observation
            in self.observations
            if (
                observation.query.fingerprint
                == fingerprint
            )
        )

    def summary(
        self,
    ) -> dict[str, Any]:
        """Return aggregate query telemetry summary."""

        resources = {
            item.resource.resource_id
            for item
            in self.observations
        }

        fingerprints = {
            item.query.fingerprint
            for item
            in self.observations
        }

        operations = Counter(
            item.query.operation.value
            for item
            in self.observations
        )

        classes = Counter(
            item.query.query_class.value
            for item
            in self.observations
        )

        total_executions = sum(
            item.statistics.executions
            for item
            in self.observations
        )

        total_failures = sum(
            item.statistics.failure_count
            for item
            in self.observations
        )

        return {
            "observation_count": (
                len(
                    self.observations
                )
            ),
            "database_count": (
                len(
                    resources
                )
            ),
            "fingerprint_count": (
                len(
                    fingerprints
                )
            ),
            "execution_count": (
                total_executions
            ),
            "failure_count": (
                total_failures
            ),
            "failure_rate": (
                (
                    total_failures
                    / total_executions
                    * 100.0
                )
                if total_executions
                else 0.0
            ),
            "by_operation": dict(
                sorted(
                    operations.items()
                )
            ),
            "by_class": dict(
                sorted(
                    classes.items()
                )
            ),
            "collected_at": (
                self.collected_at.isoformat()
            ),
        }


# ---------------------------------------------------------------------------
# Batch builder
# ---------------------------------------------------------------------------

class DatabaseQueryBuilder:
    """Incremental query-observation builder."""

    __slots__ = (
        "_observations",
        "_metadata",
    )

    def __init__(
        self,
        *,
        metadata: Mapping[str, Any] | None = None,
    ) -> None:
        self._observations: list[
            DatabaseQueryObservation
        ] = []

        self._metadata = dict(
            metadata
            or {}
        )

    def add(
        self,
        observation: DatabaseQueryObservation,
    ) -> DatabaseQueryBuilder:
        """Add a normalized query observation."""

        self._observations.append(
            observation
        )

        return self

    def extend(
        self,
        observations: Iterable[
            DatabaseQueryObservation
        ],
    ) -> DatabaseQueryBuilder:
        """Add several observations."""

        self._observations.extend(
            observations
        )

        return self

    def build(
        self,
    ) -> DatabaseQueryBatch:
        """Build immutable query batch."""

        return DatabaseQueryBatch(
            observations=tuple(
                sorted(
                    self._observations,
                    key=lambda item: (
                        item.window_start,
                        item.resource.resource_id,
                        item.query.fingerprint,
                    ),
                )
            ),
            metadata=self._metadata,
        )


# ---------------------------------------------------------------------------
# Query performance policy
# ---------------------------------------------------------------------------

@dataclass(
    frozen=True,
    slots=True,
    kw_only=True,
)
class QueryPerformancePolicy:
    """
    Policy used for query-performance classification.

    Defaults are general operational starting points rather than database
    engine guarantees.
    """

    slow_average_ms: float = 250.0

    very_slow_average_ms: float = 1000.0

    slow_p95_ms: float = 500.0

    very_slow_p95_ms: float = 2000.0

    warning_failure_rate: float = 1.0

    critical_failure_rate: float = 10.0

    minimum_executions_for_failure_rate: int = 10

    def __post_init__(self) -> None:
        for name in (
            "slow_average_ms",
            "very_slow_average_ms",
            "slow_p95_ms",
            "very_slow_p95_ms",
        ):
            value = _finite(
                name,
                getattr(
                    self,
                    name,
                ),
            )

            if value < 0:
                raise ValueError(
                    f"{name} must not "
                    "be negative"
                )

        if (
            self.very_slow_average_ms
            <= self.slow_average_ms
        ):
            raise ValueError(
                "very_slow_average_ms must "
                "exceed slow_average_ms"
            )

        if (
            self.very_slow_p95_ms
            <= self.slow_p95_ms
        ):
            raise ValueError(
                "very_slow_p95_ms must "
                "exceed slow_p95_ms"
            )

        for name in (
            "warning_failure_rate",
            "critical_failure_rate",
        ):
            value = _finite(
                name,
                getattr(
                    self,
                    name,
                ),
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

        if (
            self.critical_failure_rate
            <= self.warning_failure_rate
        ):
            raise ValueError(
                "critical_failure_rate must "
                "exceed warning_failure_rate"
            )

        if (
            self.minimum_executions_for_failure_rate
            <= 0
        ):
            raise ValueError(
                "minimum_executions_for_failure_rate "
                "must be greater than zero"
            )


# ---------------------------------------------------------------------------
# Query assessment
# ---------------------------------------------------------------------------

@dataclass(
    frozen=True,
    slots=True,
    kw_only=True,
)
class QueryPerformanceAssessment:
    """Performance assessment for one query fingerprint observation."""

    resource: ResourceRef

    query: QueryFingerprint

    state: QueryPerformanceState

    average_latency_ms: float | None

    p95_latency_ms: float | None

    failure_rate: float

    executions: int

    execution_time_ms: float | None

    reasons: tuple[str, ...]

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
# Analyzer
# ---------------------------------------------------------------------------

class DatabaseQueryAnalyzer:
    """Analyze normalized database query fingerprints."""

    __slots__ = (
        "_batch",
        "_policy",
    )

    def __init__(
        self,
        batch: DatabaseQueryBatch,
        *,
        policy: QueryPerformancePolicy | None = None,
    ) -> None:
        self._batch = batch

        self._policy = (
            policy
            or QueryPerformancePolicy()
        )

    @property
    def batch(
        self,
    ) -> DatabaseQueryBatch:
        """Return source query batch."""

        return self._batch

    @property
    def policy(
        self,
    ) -> QueryPerformancePolicy:
        """Return active query policy."""

        return self._policy

    # ------------------------------------------------------------------
    # Individual assessment
    # ------------------------------------------------------------------

    def assess(
        self,
        observation: DatabaseQueryObservation,
    ) -> QueryPerformanceAssessment:
        """Assess one query fingerprint observation."""

        stats = (
            observation.statistics
        )

        latency = (
            stats.latency
        )

        reasons: list[
            str
        ] = []

        state = (
            QueryPerformanceState.NORMAL
        )

        average = (
            latency.average_ms
        )

        p95 = (
            latency.p95_ms
        )

        if (
            average is not None
            and average
            >= self._policy.very_slow_average_ms
        ):
            state = (
                QueryPerformanceState.VERY_SLOW
            )

            reasons.append(
                "average latency exceeds "
                "very-slow policy threshold"
            )

        elif (
            average is not None
            and average
            >= self._policy.slow_average_ms
        ):
            state = (
                QueryPerformanceState.SLOW
            )

            reasons.append(
                "average latency exceeds "
                "slow-query policy threshold"
            )

        if (
            p95 is not None
            and p95
            >= self._policy.very_slow_p95_ms
        ):
            state = (
                QueryPerformanceState.VERY_SLOW
            )

            reasons.append(
                "p95 latency exceeds "
                "very-slow policy threshold"
            )

        elif (
            p95 is not None
            and p95
            >= self._policy.slow_p95_ms
            and state
            == QueryPerformanceState.NORMAL
        ):
            state = (
                QueryPerformanceState.SLOW
            )

            reasons.append(
                "p95 latency exceeds "
                "slow-query policy threshold"
            )

        failure_rate = (
            stats.failure_rate
        )

        if (
            stats.executions
            >= self._policy.minimum_executions_for_failure_rate
        ):
            if (
                failure_rate
                >= self._policy.critical_failure_rate
            ):
                state = (
                    QueryPerformanceState.CRITICAL
                )

                reasons.append(
                    "query failure rate exceeds "
                    "critical policy threshold"
                )

            elif (
                failure_rate
                >= self._policy.warning_failure_rate
                and state
                != QueryPerformanceState.CRITICAL
            ):
                if state in {
                    QueryPerformanceState.NORMAL,
                    QueryPerformanceState.SLOW,
                }:
                    state = (
                        QueryPerformanceState.FAILING
                    )

                reasons.append(
                    "query failure rate exceeds "
                    "warning policy threshold"
                )

        if not reasons:
            reasons.append(
                "query fingerprint is within "
                "configured performance policy"
            )

        return QueryPerformanceAssessment(
            resource=(
                observation.resource
            ),
            query=(
                observation.query
            ),
            state=state,
            average_latency_ms=(
                average
            ),
            p95_latency_ms=(
                p95
            ),
            failure_rate=(
                failure_rate
            ),
            executions=(
                stats.executions
            ),
            execution_time_ms=(
                observation.execution_time_ms
            ),
            reasons=tuple(
                reasons
            ),
        )

    # ------------------------------------------------------------------
    # All assessments
    # ------------------------------------------------------------------

    def assessments(
        self,
    ) -> tuple[
        QueryPerformanceAssessment,
        ...
    ]:
        """Assess every query observation."""

        return tuple(
            self.assess(
                observation
            )
            for observation
            in self._batch.observations
        )

    # ------------------------------------------------------------------
    # Top queries
    # ------------------------------------------------------------------

    def top_by_total_time(
        self,
        *,
        resource_id: str | None = None,
        limit: int = 20,
    ) -> tuple[
        DatabaseQueryObservation,
        ...
    ]:
        """
        Return query fingerprints contributing the most total execution time.
        """

        if limit <= 0:
            raise ValueError(
                "limit must be greater than zero"
            )

        observations = (
            self._selected(
                resource_id
            )
        )

        return tuple(
            sorted(
                observations,
                key=lambda item: (
                    -(
                        item.execution_time_ms
                        or 0.0
                    ),
                    -item.statistics.executions,
                    item.query.fingerprint,
                ),
            )[:limit]
        )

    def top_by_average_latency(
        self,
        *,
        resource_id: str | None = None,
        limit: int = 20,
    ) -> tuple[
        DatabaseQueryObservation,
        ...
    ]:
        """Return slowest query fingerprints by average latency."""

        if limit <= 0:
            raise ValueError(
                "limit must be greater than zero"
            )

        observations = [
            item
            for item
            in self._selected(
                resource_id
            )
            if (
                item.statistics.latency.average_ms
                is not None
            )
        ]

        return tuple(
            sorted(
                observations,
                key=lambda item: (
                    -(
                        item.statistics.latency.average_ms
                        or 0.0
                    ),
                    -item.statistics.executions,
                    item.query.fingerprint,
                ),
            )[:limit]
        )

    def top_by_executions(
        self,
        *,
        resource_id: str | None = None,
        limit: int = 20,
    ) -> tuple[
        DatabaseQueryObservation,
        ...
    ]:
        """Return most frequently executed fingerprints."""

        if limit <= 0:
            raise ValueError(
                "limit must be greater than zero"
            )

        return tuple(
            sorted(
                self._selected(
                    resource_id
                ),
                key=lambda item: (
                    -item.statistics.executions,
                    item.query.fingerprint,
                ),
            )[:limit]
        )

    def top_by_failures(
        self,
        *,
        resource_id: str | None = None,
        limit: int = 20,
    ) -> tuple[
        DatabaseQueryObservation,
        ...
    ]:
        """Return query fingerprints with most failures."""

        if limit <= 0:
            raise ValueError(
                "limit must be greater than zero"
            )

        return tuple(
            sorted(
                self._selected(
                    resource_id
                ),
                key=lambda item: (
                    -item.statistics.failure_count,
                    -item.statistics.failure_rate,
                    item.query.fingerprint,
                ),
            )[:limit]
        )

    # ------------------------------------------------------------------
    # Regression comparison
    # ------------------------------------------------------------------

    def compare(
        self,
        baseline: DatabaseQueryObservation,
        current: DatabaseQueryObservation,
    ) -> dict[str, Any]:
        """
        Compare two observation windows for the same query fingerprint.

        Returned percentage changes are descriptive telemetry, not anomaly
        classifications.
        """

        if (
            baseline.resource.resource_id
            != current.resource.resource_id
        ):
            raise ValueError(
                "query comparison requires the "
                "same database resource"
            )

        if (
            baseline.query.fingerprint
            != current.query.fingerprint
        ):
            raise ValueError(
                "query comparison requires the "
                "same query fingerprint"
            )

        def percent_change(
            old: float | None,
            new: float | None,
        ) -> float | None:
            if (
                old is None
                or new is None
            ):
                return None

            if old == 0:
                return (
                    0.0
                    if new == 0
                    else None
                )

            return (
                (
                    new - old
                )
                / old
                * 100.0
            )

        baseline_latency = (
            baseline.statistics.latency
        )

        current_latency = (
            current.statistics.latency
        )

        return {
            "resource_id": (
                current.resource.resource_id
            ),
            "fingerprint": (
                current.query.fingerprint
            ),
            "baseline_window": {
                "start": (
                    baseline.window_start.isoformat()
                ),
                "end": (
                    baseline.window_end.isoformat()
                ),
            },
            "current_window": {
                "start": (
                    current.window_start.isoformat()
                ),
                "end": (
                    current.window_end.isoformat()
                ),
            },
            "average_latency_change_percent": (
                percent_change(
                    baseline_latency.average_ms,
                    current_latency.average_ms,
                )
            ),
            "p95_latency_change_percent": (
                percent_change(
                    baseline_latency.p95_ms,
                    current_latency.p95_ms,
                )
            ),
            "execution_count_change_percent": (
                percent_change(
                    float(
                        baseline.statistics.executions
                    ),
                    float(
                        current.statistics.executions
                    ),
                )
            ),
            "failure_rate_change_percentage_points": (
                current.statistics.failure_rate
                - baseline.statistics.failure_rate
            ),
            "total_time_change_percent": (
                percent_change(
                    baseline.execution_time_ms,
                    current.execution_time_ms,
                )
            ),
        }

    # ------------------------------------------------------------------
    # Resource summary
    # ------------------------------------------------------------------

    def resource_summary(
        self,
        resource_id: str,
    ) -> dict[str, Any]:
        """Return query-performance summary for one database."""

        observations = (
            self._batch.for_resource(
                resource_id
            )
        )

        if not observations:
            return {
                "resource_id": (
                    resource_id
                ),
                "fingerprint_count": 0,
                "executions": 0,
                "failures": 0,
                "failure_rate": 0.0,
                "total_execution_time_ms": 0.0,
            }

        executions = sum(
            item.statistics.executions
            for item
            in observations
        )

        failures = sum(
            item.statistics.failure_count
            for item
            in observations
        )

        total_time = sum(
            item.execution_time_ms
            or 0.0
            for item
            in observations
        )

        assessments = tuple(
            self.assess(
                item
            )
            for item
            in observations
        )

        states = Counter(
            assessment.state.value
            for assessment
            in assessments
        )

        return {
            "resource_id": (
                resource_id
            ),
            "fingerprint_count": (
                len(
                    {
                        item.query.fingerprint
                        for item
                        in observations
                    }
                )
            ),
            "executions": (
                executions
            ),
            "failures": (
                failures
            ),
            "failure_rate": (
                (
                    failures
                    / executions
                    * 100.0
                )
                if executions
                else 0.0
            ),
            "total_execution_time_ms": (
                total_time
            ),
            "by_performance_state": dict(
                sorted(
                    states.items()
                )
            ),
        }

    # ------------------------------------------------------------------
    # Selection
    # ------------------------------------------------------------------

    def _selected(
        self,
        resource_id: str | None,
    ) -> tuple[
        DatabaseQueryObservation,
        ...
    ]:
        """Return all or resource-filtered query observations."""

        if resource_id is None:
            return (
                self._batch.observations
            )

        return (
            self._batch.for_resource(
                resource_id
            )
        )

    # ------------------------------------------------------------------
    # Dashboard
    # ------------------------------------------------------------------

    def dashboard_data(
        self,
        *,
        resource_id: str | None = None,
        top_limit: int = 20,
    ) -> dict[str, Any]:
        """Return query intelligence suitable for OSHA's console."""

        selected = (
            self._selected(
                resource_id
            )
        )

        def serialize(
            item: DatabaseQueryObservation,
        ) -> dict[str, Any]:
            assessment = (
                self.assess(
                    item
                )
            )

            return {
                "resource_id": (
                    item.resource.resource_id
                ),
                "fingerprint": (
                    item.query.fingerprint
                ),
                "engine": (
                    item.query.engine.value
                ),
                "operation": (
                    item.query.operation.value
                ),
                "query_class": (
                    item.query.query_class.value
                ),
                "database_name": (
                    item.query.database_name
                ),
                "namespace": (
                    item.query.namespace
                ),
                "relations": list(
                    item.query.relation_names
                ),
                "executions": (
                    item.statistics.executions
                ),
                "executions_per_second": (
                    item.executions_per_second
                ),
                "failure_rate": (
                    item.statistics.failure_rate
                ),
                "average_latency_ms": (
                    item.statistics.latency.average_ms
                ),
                "p95_latency_ms": (
                    item.statistics.latency.p95_ms
                ),
                "p99_latency_ms": (
                    item.statistics.latency.p99_ms
                ),
                "total_execution_time_ms": (
                    item.execution_time_ms
                ),
                "lock_wait_time_ms": (
                    item.statistics.lock_wait_time_ms
                ),
                "state": (
                    assessment.state.value
                ),
                "reasons": list(
                    assessment.reasons
                ),
                "window_start": (
                    item.window_start.isoformat()
                ),
                "window_end": (
                    item.window_end.isoformat()
                ),
            }

        return {
            "summary": (
                self._batch.summary()
                if resource_id is None
                else self.resource_summary(
                    resource_id
                )
            ),
            "top_by_total_time": [
                serialize(
                    item
                )
                for item
                in self.top_by_total_time(
                    resource_id=resource_id,
                    limit=top_limit,
                )
            ],
            "top_by_average_latency": [
                serialize(
                    item
                )
                for item
                in self.top_by_average_latency(
                    resource_id=resource_id,
                    limit=top_limit,
                )
            ],
            "top_by_executions": [
                serialize(
                    item
                )
                for item
                in self.top_by_executions(
                    resource_id=resource_id,
                    limit=top_limit,
                )
            ],
            "top_by_failures": [
                serialize(
                    item
                )
                for item
                in self.top_by_failures(
                    resource_id=resource_id,
                    limit=top_limit,
                )
            ],
            "observation_count": (
                len(
                    selected
                )
            ),
        }


# ---------------------------------------------------------------------------
# Public API
# ---------------------------------------------------------------------------

__all__ = [
    "DatabaseOperation",
    "DatabaseQueryAnalyzer",
    "DatabaseQueryBatch",
    "DatabaseQueryBuilder",
    "DatabaseQueryObservation",
    "QueryClass",
    "QueryFingerprint",
    "QueryLatency",
    "QueryPerformanceAssessment",
    "QueryPerformancePolicy",
    "QueryPerformanceState",
    "QueryStatistics",
    "QueryStatus",
]
