"""
Database lock and contention modeling for the OSHA cloud collector.

This module normalizes database lock observations across database engines.

It supports:

- granted locks
- waiting locks
- lock modes
- blocked sessions
- blocking sessions
- wait duration
- lock targets
- transactions
- deadlock observations
- blocker/waiter relationships
- wait-chain reconstruction
- contention summaries
- configurable long-wait detection
- database-level contention assessment

Potential sources include authorized database monitoring APIs, provider
observability services, OpenTelemetry instrumentation, and approved database
monitoring agents.

Important security/privacy rule:

Raw SQL query text must not be stored in these models.

Collectors may instead use safe identifiers such as:

- query fingerprint
- statement digest
- operation name
- normalized query hash
- transaction identifier
- session identifier

Credentials, passwords, authentication tokens, and connection secrets must
never be included.
"""

from __future__ import annotations

from collections import Counter, defaultdict, deque
from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass, field
from datetime import datetime, timezone
from enum import StrEnum
from types import MappingProxyType
from typing import Any

from ..core.models import (
    HealthStatus,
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


def _freeze_mapping(
    values: Mapping[str, Any] | None,
) -> Mapping[str, Any]:
    """Return an immutable shallow mapping."""

    if not values:
        return MappingProxyType({})

    return MappingProxyType(
        dict(values)
    )


# ---------------------------------------------------------------------------
# Lock status
# ---------------------------------------------------------------------------

class DatabaseLockStatus(StrEnum):
    """Current lock state."""

    GRANTED = "granted"

    WAITING = "waiting"

    CONVERTING = "converting"

    RELEASED = "released"

    UNKNOWN = "unknown"


# ---------------------------------------------------------------------------
# Lock mode
# ---------------------------------------------------------------------------

class DatabaseLockMode(StrEnum):
    """
    Provider-neutral lock mode.

    Database engines use different native names. Provider adapters should map
    them into the closest semantic category while retaining the native mode
    in attributes when useful.
    """

    ACCESS_SHARE = "access_share"

    ROW_SHARE = "row_share"

    ROW_EXCLUSIVE = "row_exclusive"

    SHARE = "share"

    SHARE_ROW_EXCLUSIVE = (
        "share_row_exclusive"
    )

    EXCLUSIVE = "exclusive"

    ACCESS_EXCLUSIVE = (
        "access_exclusive"
    )

    READ = "read"

    WRITE = "write"

    INTENT_SHARED = (
        "intent_shared"
    )

    INTENT_EXCLUSIVE = (
        "intent_exclusive"
    )

    SHARED_INTENT_EXCLUSIVE = (
        "shared_intent_exclusive"
    )

    UPDATE = "update"

    SCHEMA = "schema"

    METADATA = "metadata"

    ADVISORY = "advisory"

    OTHER = "other"

    UNKNOWN = "unknown"


# ---------------------------------------------------------------------------
# Lock target type
# ---------------------------------------------------------------------------

class DatabaseLockTargetType(StrEnum):
    """Type of object protected by a lock."""

    DATABASE = "database"

    SCHEMA = "schema"

    TABLE = "table"

    COLLECTION = "collection"

    INDEX = "index"

    ROW = "row"

    KEY = "key"

    PAGE = "page"

    TRANSACTION = "transaction"

    RANGE = "range"

    METADATA = "metadata"

    ADVISORY = "advisory"

    OTHER = "other"

    UNKNOWN = "unknown"


# ---------------------------------------------------------------------------
# Wait state
# ---------------------------------------------------------------------------

class DatabaseWaitState(StrEnum):
    """Database wait classification."""

    LOCK = "lock"

    IO = "io"

    CPU = "cpu"

    NETWORK = "network"

    TRANSACTION = "transaction"

    BUFFER = "buffer"

    LATCH = "latch"

    OTHER = "other"

    UNKNOWN = "unknown"


# ---------------------------------------------------------------------------
# Contention state
# ---------------------------------------------------------------------------

class DatabaseContentionState(StrEnum):
    """Overall database lock/contention assessment."""

    NONE = "none"

    LOW = "low"

    DEGRADED = "degraded"

    HIGH = "high"

    CRITICAL = "critical"

    UNKNOWN = "unknown"


# ---------------------------------------------------------------------------
# Lock target
# ---------------------------------------------------------------------------

@dataclass(
    frozen=True,
    slots=True,
    kw_only=True,
)
class DatabaseLockTarget:
    """Object protected by a database lock."""

    target_type: DatabaseLockTargetType

    identifier: str

    database_name: str | None = None

    namespace: str | None = None

    relation: str | None = None

    partition: str | None = None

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

        object.__setattr__(
            self,
            "attributes",
            _freeze_mapping(
                self.attributes
            ),
        )


# ---------------------------------------------------------------------------
# Session reference
# ---------------------------------------------------------------------------

@dataclass(
    frozen=True,
    slots=True,
    kw_only=True,
)
class DatabaseSessionRef:
    """
    Safe database-session metadata.

    query_fingerprint may contain a stable hash/digest, but never raw SQL.
    """

    session_id: str

    transaction_id: str | None = None

    user_name: str | None = None

    application_name: str | None = None

    client_address: str | None = None

    operation: str | None = None

    query_fingerprint: str | None = None

    started_at: datetime | None = None

    attributes: Mapping[str, Any] = field(
        default_factory=lambda: MappingProxyType({})
    )

    def __post_init__(self) -> None:
        object.__setattr__(
            self,
            "session_id",
            _require_text(
                "session_id",
                self.session_id,
            ),
        )

        if self.started_at is not None:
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
            "attributes",
            _freeze_mapping(
                self.attributes
            ),
        )


# ---------------------------------------------------------------------------
# Lock observation
# ---------------------------------------------------------------------------

@dataclass(
    frozen=True,
    slots=True,
    kw_only=True,
)
class DatabaseLock:
    """One normalized database lock observation."""

    lock_id: str

    resource: ResourceRef

    engine: DatabaseEngine

    session: DatabaseSessionRef

    target: DatabaseLockTarget

    mode: DatabaseLockMode

    status: DatabaseLockStatus

    observed_at: datetime = field(
        default_factory=utc_now
    )

    acquired_at: datetime | None = None

    wait_started_at: datetime | None = None

    wait_state: DatabaseWaitState = (
        DatabaseWaitState.UNKNOWN
    )

    blocking_session_ids: tuple[
        str,
        ...
    ] = ()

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
                "database lock must reference "
                "a database/cache resource"
            )

        object.__setattr__(
            self,
            "lock_id",
            _require_text(
                "lock_id",
                self.lock_id,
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

        if self.acquired_at is not None:
            object.__setattr__(
                self,
                "acquired_at",
                _as_utc(
                    "acquired_at",
                    self.acquired_at,
                ),
            )

        if self.wait_started_at is not None:
            object.__setattr__(
                self,
                "wait_started_at",
                _as_utc(
                    "wait_started_at",
                    self.wait_started_at,
                ),
            )

            if (
                self.wait_started_at
                > self.observed_at
            ):
                raise ValueError(
                    "wait_started_at must not "
                    "be later than observed_at"
                )

        object.__setattr__(
            self,
            "blocking_session_ids",
            tuple(
                dict.fromkeys(
                    self.blocking_session_ids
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

    @property
    def waiting(
        self,
    ) -> bool:
        """Return whether lock is waiting."""

        return self.status in {
            DatabaseLockStatus.WAITING,
            DatabaseLockStatus.CONVERTING,
        }

    @property
    def wait_seconds(
        self,
    ) -> float | None:
        """Return observed lock wait duration."""

        if self.wait_started_at is None:
            return None

        return max(
            0.0,
            (
                self.observed_at
                - self.wait_started_at
            ).total_seconds(),
        )


# ---------------------------------------------------------------------------
# Blocking relationship
# ---------------------------------------------------------------------------

@dataclass(
    frozen=True,
    slots=True,
    kw_only=True,
)
class DatabaseBlockingEdge:
    """Session-to-session blocking relationship."""

    resource: ResourceRef

    blocker_session_id: str

    waiter_session_id: str

    lock_id: str

    target: DatabaseLockTarget

    wait_seconds: float | None = None

    observed_at: datetime = field(
        default_factory=utc_now
    )

    def __post_init__(self) -> None:
        object.__setattr__(
            self,
            "blocker_session_id",
            _require_text(
                "blocker_session_id",
                self.blocker_session_id,
            ),
        )

        object.__setattr__(
            self,
            "waiter_session_id",
            _require_text(
                "waiter_session_id",
                self.waiter_session_id,
            ),
        )

        if (
            self.blocker_session_id
            == self.waiter_session_id
        ):
            raise ValueError(
                "session cannot block itself"
            )

        object.__setattr__(
            self,
            "lock_id",
            _require_text(
                "lock_id",
                self.lock_id,
            ),
        )

        if (
            self.wait_seconds is not None
            and self.wait_seconds < 0
        ):
            raise ValueError(
                "wait_seconds must not be negative"
            )

        object.__setattr__(
            self,
            "observed_at",
            _as_utc(
                "observed_at",
                self.observed_at,
            ),
        )


# ---------------------------------------------------------------------------
# Deadlock
# ---------------------------------------------------------------------------

@dataclass(
    frozen=True,
    slots=True,
    kw_only=True,
)
class DatabaseDeadlock:
    """Normalized detected deadlock."""

    deadlock_id: str

    resource: ResourceRef

    session_ids: tuple[
        str,
        ...
    ]

    lock_ids: tuple[
        str,
        ...
    ] = ()

    detected_at: datetime = field(
        default_factory=utc_now
    )

    victim_session_id: str | None = None

    attributes: Mapping[str, Any] = field(
        default_factory=lambda: MappingProxyType({})
    )

    def __post_init__(self) -> None:
        object.__setattr__(
            self,
            "deadlock_id",
            _require_text(
                "deadlock_id",
                self.deadlock_id,
            ),
        )

        object.__setattr__(
            self,
            "session_ids",
            tuple(
                dict.fromkeys(
                    self.session_ids
                )
            ),
        )

        if len(
            self.session_ids
        ) < 2:
            raise ValueError(
                "deadlock must involve at least "
                "two sessions"
            )

        object.__setattr__(
            self,
            "lock_ids",
            tuple(
                dict.fromkeys(
                    self.lock_ids
                )
            ),
        )

        if (
            self.victim_session_id
            is not None
            and self.victim_session_id
            not in self.session_ids
        ):
            raise ValueError(
                "victim_session_id must belong "
                "to deadlock session_ids"
            )

        object.__setattr__(
            self,
            "detected_at",
            _as_utc(
                "detected_at",
                self.detected_at,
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
# Lock batch
# ---------------------------------------------------------------------------

@dataclass(
    frozen=True,
    slots=True,
    kw_only=True,
)
class DatabaseLockBatch:
    """Immutable database lock observation batch."""

    locks: tuple[
        DatabaseLock,
        ...
    ] = ()

    deadlocks: tuple[
        DatabaseDeadlock,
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
            "locks",
            tuple(
                self.locks
            ),
        )

        object.__setattr__(
            self,
            "deadlocks",
            tuple(
                self.deadlocks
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

        lock_ids: set[
            str
        ] = set()

        for lock in self.locks:
            if lock.lock_id in lock_ids:
                raise ValueError(
                    "duplicate database lock ID: "
                    f"{lock.lock_id}"
                )

            lock_ids.add(
                lock.lock_id
            )

    def __len__(
        self,
    ) -> int:
        return len(
            self.locks
        )

    @property
    def waiting(
        self,
    ) -> tuple[
        DatabaseLock,
        ...
    ]:
        """Return waiting locks."""

        return tuple(
            lock
            for lock
            in self.locks
            if lock.waiting
        )

    @property
    def granted(
        self,
    ) -> tuple[
        DatabaseLock,
        ...
    ]:
        """Return granted locks."""

        return tuple(
            lock
            for lock
            in self.locks
            if (
                lock.status
                == DatabaseLockStatus.GRANTED
            )
        )

    def for_resource(
        self,
        resource_id: str,
    ) -> tuple[
        DatabaseLock,
        ...
    ]:
        """Return locks for one database resource."""

        return tuple(
            lock
            for lock
            in self.locks
            if (
                lock.resource.resource_id
                == resource_id
            )
        )

    def summary(
        self,
    ) -> dict[str, Any]:
        """Return database-lock summary."""

        statuses = Counter(
            lock.status.value
            for lock
            in self.locks
        )

        modes = Counter(
            lock.mode.value
            for lock
            in self.locks
        )

        targets = Counter(
            lock.target.target_type.value
            for lock
            in self.locks
        )

        databases = {
            lock.resource.resource_id
            for lock
            in self.locks
        }

        return {
            "lock_count": (
                len(
                    self.locks
                )
            ),
            "waiting_lock_count": (
                len(
                    self.waiting
                )
            ),
            "granted_lock_count": (
                len(
                    self.granted
                )
            ),
            "deadlock_count": (
                len(
                    self.deadlocks
                )
            ),
            "database_count": (
                len(
                    databases
                )
            ),
            "by_status": dict(
                sorted(
                    statuses.items()
                )
            ),
            "by_mode": dict(
                sorted(
                    modes.items()
                )
            ),
            "by_target": dict(
                sorted(
                    targets.items()
                )
            ),
            "collected_at": (
                self.collected_at.isoformat()
            ),
        }


# ---------------------------------------------------------------------------
# Builder
# ---------------------------------------------------------------------------

class DatabaseLockBuilder:
    """Incremental database lock observation builder."""

    __slots__ = (
        "_locks",
        "_deadlocks",
        "_metadata",
    )

    def __init__(
        self,
        *,
        metadata: Mapping[str, Any] | None = None,
    ) -> None:
        self._locks: dict[
            str,
            DatabaseLock,
        ] = {}

        self._deadlocks: dict[
            str,
            DatabaseDeadlock,
        ] = {}

        self._metadata = dict(
            metadata
            or {}
        )

    def add_lock(
        self,
        lock: DatabaseLock,
        *,
        replace: bool = False,
    ) -> DatabaseLockBuilder:
        """Add a lock observation."""

        if (
            lock.lock_id
            in self._locks
            and not replace
        ):
            raise ValueError(
                "database lock already "
                f"registered: {lock.lock_id}"
            )

        self._locks[
            lock.lock_id
        ] = lock

        return self

    def add_deadlock(
        self,
        deadlock: DatabaseDeadlock,
        *,
        replace: bool = False,
    ) -> DatabaseLockBuilder:
        """Add a deadlock observation."""

        if (
            deadlock.deadlock_id
            in self._deadlocks
            and not replace
        ):
            raise ValueError(
                "database deadlock already "
                f"registered: {deadlock.deadlock_id}"
            )

        self._deadlocks[
            deadlock.deadlock_id
        ] = deadlock

        return self

    def extend_locks(
        self,
        locks: Iterable[
            DatabaseLock
        ],
        *,
        replace: bool = False,
    ) -> DatabaseLockBuilder:
        """Add multiple locks."""

        for lock in locks:
            self.add_lock(
                lock,
                replace=replace,
            )

        return self

    def build(
        self,
    ) -> DatabaseLockBatch:
        """Build immutable lock batch."""

        return DatabaseLockBatch(
            locks=tuple(
                sorted(
                    self._locks.values(),
                    key=lambda lock: (
                        lock.resource.resource_id,
                        lock.session.session_id,
                        lock.lock_id,
                    ),
                )
            ),
            deadlocks=tuple(
                sorted(
                    self._deadlocks.values(),
                    key=lambda deadlock: (
                        deadlock.detected_at,
                        deadlock.deadlock_id,
                    ),
                )
            ),
            metadata=self._metadata,
        )


# ---------------------------------------------------------------------------
# Contention policy
# ---------------------------------------------------------------------------

@dataclass(
    frozen=True,
    slots=True,
    kw_only=True,
)
class DatabaseContentionPolicy:
    """Policy for interpreting observed lock contention."""

    warning_wait_seconds: float = 5.0

    critical_wait_seconds: float = 30.0

    warning_waiter_count: int = 5

    critical_waiter_count: int = 20

    deadlock_is_critical: bool = True

    def __post_init__(self) -> None:
        if self.warning_wait_seconds < 0:
            raise ValueError(
                "warning_wait_seconds must "
                "not be negative"
            )

        if (
            self.critical_wait_seconds
            <= self.warning_wait_seconds
        ):
            raise ValueError(
                "critical_wait_seconds must be "
                "greater than warning_wait_seconds"
            )

        if self.warning_waiter_count < 0:
            raise ValueError(
                "warning_waiter_count must "
                "not be negative"
            )

        if (
            self.critical_waiter_count
            <= self.warning_waiter_count
        ):
            raise ValueError(
                "critical_waiter_count must be "
                "greater than warning_waiter_count"
            )


# ---------------------------------------------------------------------------
# Database contention assessment
# ---------------------------------------------------------------------------

@dataclass(
    frozen=True,
    slots=True,
    kw_only=True,
)
class DatabaseContentionAssessment:
    """Contention assessment for one database resource."""

    resource: ResourceRef

    state: DatabaseContentionState

    health: HealthStatus

    waiting_locks: int

    blockers: int

    maximum_wait_seconds: float

    deadlocks: int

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

class DatabaseLockAnalyzer:
    """Analyze normalized database lock contention."""

    __slots__ = (
        "_batch",
        "_policy",
        "_locks_by_session",
        "_blocking_edges",
    )

    def __init__(
        self,
        batch: DatabaseLockBatch,
        *,
        policy: DatabaseContentionPolicy | None = None,
    ) -> None:
        self._batch = batch

        self._policy = (
            policy
            or DatabaseContentionPolicy()
        )

        self._locks_by_session: dict[
            tuple[
                str,
                str,
            ],
            list[
                DatabaseLock
            ],
        ] = defaultdict(
            list
        )

        for lock in batch.locks:
            self._locks_by_session[
                (
                    lock.resource.resource_id,
                    lock.session.session_id,
                )
            ].append(
                lock
            )

        self._blocking_edges = (
            self._build_blocking_edges()
        )

    @property
    def batch(
        self,
    ) -> DatabaseLockBatch:
        """Return source lock batch."""

        return self._batch

    @property
    def blocking_edges(
        self,
    ) -> tuple[
        DatabaseBlockingEdge,
        ...
    ]:
        """Return blocker -> waiter relationships."""

        return self._blocking_edges

    # ------------------------------------------------------------------
    # Build blocker graph
    # ------------------------------------------------------------------

    def _build_blocking_edges(
        self,
    ) -> tuple[
        DatabaseBlockingEdge,
        ...
    ]:
        """Build normalized blocker/waiter edges."""

        result: list[
            DatabaseBlockingEdge
        ] = []

        seen: set[
            tuple[
                str,
                str,
                str,
                str,
            ]
        ] = set()

        for lock in self._batch.locks:
            if not lock.waiting:
                continue

            for blocker_id in (
                lock.blocking_session_ids
            ):
                key = (
                    lock.resource.resource_id,
                    blocker_id,
                    lock.session.session_id,
                    lock.lock_id,
                )

                if key in seen:
                    continue

                seen.add(
                    key
                )

                result.append(
                    DatabaseBlockingEdge(
                        resource=lock.resource,
                        blocker_session_id=(
                            blocker_id
                        ),
                        waiter_session_id=(
                            lock.session.session_id
                        ),
                        lock_id=(
                            lock.lock_id
                        ),
                        target=(
                            lock.target
                        ),
                        wait_seconds=(
                            lock.wait_seconds
                        ),
                        observed_at=(
                            lock.observed_at
                        ),
                    )
                )

        return tuple(
            result
        )

    # ------------------------------------------------------------------
    # Direct blockers/waiters
    # ------------------------------------------------------------------

    def blockers(
        self,
        *,
        resource_id: str,
        waiter_session_id: str,
    ) -> tuple[
        str,
        ...
    ]:
        """Return direct blocker session IDs."""

        return tuple(
            dict.fromkeys(
                edge.blocker_session_id
                for edge
                in self._blocking_edges
                if (
                    edge.resource.resource_id
                    == resource_id
                    and edge.waiter_session_id
                    == waiter_session_id
                )
            )
        )

    def waiters(
        self,
        *,
        resource_id: str,
        blocker_session_id: str,
    ) -> tuple[
        str,
        ...
    ]:
        """Return direct waiting session IDs."""

        return tuple(
            dict.fromkeys(
                edge.waiter_session_id
                for edge
                in self._blocking_edges
                if (
                    edge.resource.resource_id
                    == resource_id
                    and edge.blocker_session_id
                    == blocker_session_id
                )
            )
        )

    # ------------------------------------------------------------------
    # Blocking roots
    # ------------------------------------------------------------------

    def root_blockers(
        self,
        resource_id: str,
    ) -> tuple[
        str,
        ...
    ]:
        """
        Return sessions blocking others without themselves being blocked.
        """

        blockers: set[
            str
        ] = set()

        waiters: set[
            str
        ] = set()

        for edge in self._blocking_edges:
            if (
                edge.resource.resource_id
                != resource_id
            ):
                continue

            blockers.add(
                edge.blocker_session_id
            )

            waiters.add(
                edge.waiter_session_id
            )

        return tuple(
            sorted(
                blockers
                - waiters
            )
        )

    # ------------------------------------------------------------------
    # Wait chain
    # ------------------------------------------------------------------

    def wait_chain(
        self,
        *,
        resource_id: str,
        session_id: str,
        max_depth: int = 50,
    ) -> tuple[
        str,
        ...
    ]:
        """
        Return blocker chain starting from a waiting session.

        Example:

            session-C -> session-B -> session-A

        means C waits on B, and B waits on A.
        """

        if max_depth <= 0:
            raise ValueError(
                "max_depth must be greater "
                "than zero"
            )

        chain: list[
            str
        ] = [
            session_id
        ]

        visited = {
            session_id
        }

        current = (
            session_id
        )

        for _ in range(
            max_depth
        ):
            blockers = (
                self.blockers(
                    resource_id=resource_id,
                    waiter_session_id=current,
                )
            )

            if not blockers:
                break

            blocker = blockers[0]

            if blocker in visited:
                chain.append(
                    blocker
                )

                break

            visited.add(
                blocker
            )

            chain.append(
                blocker
            )

            current = blocker

        return tuple(
            chain
        )

    # ------------------------------------------------------------------
    # Long waits
    # ------------------------------------------------------------------

    def long_waits(
        self,
        *,
        minimum_seconds: float | None = None,
        resource_id: str | None = None,
    ) -> tuple[
        DatabaseLock,
        ...
    ]:
        """Return waiting locks exceeding a threshold."""

        threshold = (
            minimum_seconds
            if minimum_seconds is not None
            else (
                self._policy.warning_wait_seconds
            )
        )

        if threshold < 0:
            raise ValueError(
                "minimum_seconds must not "
                "be negative"
            )

        return tuple(
            sorted(
                (
                    lock
                    for lock
                    in self._batch.waiting
                    if (
                        (
                            resource_id is None
                            or lock.resource.resource_id
                            == resource_id
                        )
                        and (
                            lock.wait_seconds
                            is not None
                        )
                        and (
                            lock.wait_seconds
                            >= threshold
                        )
                    )
                ),
                key=lambda lock: (
                    -(
                        lock.wait_seconds
                        or 0.0
                    ),
                    lock.resource.resource_id,
                    lock.session.session_id,
                ),
            )
        )

    # ------------------------------------------------------------------
    # Most blocking sessions
    # ------------------------------------------------------------------

    def most_blocking_sessions(
        self,
        *,
        resource_id: str | None = None,
        limit: int = 20,
    ) -> tuple[
        tuple[
            str,
            int,
        ],
        ...
    ]:
        """Return sessions ordered by direct waiter count."""

        if limit <= 0:
            raise ValueError(
                "limit must be greater "
                "than zero"
            )

        counts: Counter[
            str
        ] = Counter()

        for edge in (
            self._blocking_edges
        ):
            if (
                resource_id is not None
                and edge.resource.resource_id
                != resource_id
            ):
                continue

            counts[
                edge.blocker_session_id
            ] += 1

        return tuple(
            counts.most_common(
                limit
            )
        )

    # ------------------------------------------------------------------
    # Resource assessment
    # ------------------------------------------------------------------

    def assess(
        self,
        resource: ResourceRef,
    ) -> DatabaseContentionAssessment:
        """Assess contention for one database resource."""

        waiting = tuple(
            lock
            for lock
            in self._batch.waiting
            if (
                lock.resource.resource_id
                == resource.resource_id
            )
        )

        blockers = {
            edge.blocker_session_id
            for edge
            in self._blocking_edges
            if (
                edge.resource.resource_id
                == resource.resource_id
            )
        }

        deadlocks = tuple(
            deadlock
            for deadlock
            in self._batch.deadlocks
            if (
                deadlock.resource.resource_id
                == resource.resource_id
            )
        )

        maximum_wait = max(
            (
                lock.wait_seconds
                or 0.0
                for lock
                in waiting
            ),
            default=0.0,
        )

        reasons: list[
            str
        ] = []

        state = (
            DatabaseContentionState.NONE
        )

        health = (
            HealthStatus.HEALTHY
        )

        if deadlocks:
            reasons.append(
                f"{len(deadlocks)} deadlock "
                "observation(s) detected"
            )

            if (
                self._policy.deadlock_is_critical
            ):
                state = (
                    DatabaseContentionState.CRITICAL
                )

                health = (
                    HealthStatus.CRITICAL
                )

        if (
            maximum_wait
            >= self._policy.critical_wait_seconds
            or len(
                waiting
            )
            >= self._policy.critical_waiter_count
        ):
            reasons.append(
                "lock waits reached critical "
                "policy thresholds"
            )

            if (
                state
                != DatabaseContentionState.CRITICAL
            ):
                state = (
                    DatabaseContentionState.HIGH
                )

                health = (
                    HealthStatus.CRITICAL
                )

        elif (
            maximum_wait
            >= self._policy.warning_wait_seconds
            or len(
                waiting
            )
            >= self._policy.warning_waiter_count
        ):
            reasons.append(
                "lock waits reached warning "
                "policy thresholds"
            )

            if state in {
                DatabaseContentionState.NONE,
                DatabaseContentionState.LOW,
            }:
                state = (
                    DatabaseContentionState.DEGRADED
                )

                health = (
                    HealthStatus.DEGRADED
                )

        elif waiting:
            reasons.append(
                "database currently has "
                "waiting locks"
            )

            state = (
                DatabaseContentionState.LOW
            )

            health = (
                HealthStatus.HEALTHY
            )

        if (
            not waiting
            and not deadlocks
        ):
            reasons.append(
                "no current lock contention "
                "was observed"
            )

        return DatabaseContentionAssessment(
            resource=resource,
            state=state,
            health=health,
            waiting_locks=(
                len(
                    waiting
                )
            ),
            blockers=(
                len(
                    blockers
                )
            ),
            maximum_wait_seconds=(
                maximum_wait
            ),
            deadlocks=(
                len(
                    deadlocks
                )
            ),
            reasons=tuple(
                reasons
            ),
        )

    # ------------------------------------------------------------------
    # Deadlock inference
    # ------------------------------------------------------------------

    def inferred_cycles(
        self,
        *,
        resource_id: str,
    ) -> tuple[
        tuple[
            str,
            ...
        ],
        ...
    ]:
        """
        Detect cycles in blocker/waiter relationships.

        A cycle is contention evidence and may correspond to a deadlock, but
        the database engine remains the authoritative source for an actual
        deadlock event.
        """

        outgoing: dict[
            str,
            set[
                str
            ],
        ] = defaultdict(
            set
        )

        nodes: set[
            str
        ] = set()

        # waiter -> blocker gives dependency direction.
        for edge in (
            self._blocking_edges
        ):
            if (
                edge.resource.resource_id
                != resource_id
            ):
                continue

            outgoing[
                edge.waiter_session_id
            ].add(
                edge.blocker_session_id
            )

            nodes.add(
                edge.waiter_session_id
            )

            nodes.add(
                edge.blocker_session_id
            )

        visited: set[
            str
        ] = set()

        active: set[
            str
        ] = set()

        stack: list[
            str
        ] = []

        cycles: list[
            tuple[
                str,
                ...
            ]
        ] = []

        seen: set[
            tuple[
                str,
                ...
            ]
        ] = set()

        def normalize(
            cycle: tuple[
                str,
                ...
            ],
        ) -> tuple[
            str,
            ...
        ]:
            body = list(
                cycle[:-1]
            )

            if not body:
                return cycle

            rotations = [
                tuple(
                    body[index:]
                    + body[:index]
                )
                for index
                in range(
                    len(body)
                )
            ]

            return min(
                rotations
            )

        def visit(
            session_id: str,
        ) -> None:
            visited.add(
                session_id
            )

            active.add(
                session_id
            )

            stack.append(
                session_id
            )

            for target in (
                outgoing.get(
                    session_id,
                    ()
                )
            ):
                if target not in visited:
                    visit(
                        target
                    )

                elif target in active:
                    index = stack.index(
                        target
                    )

                    cycle = tuple(
                        stack[index:]
                        + [target]
                    )

                    key = normalize(
                        cycle
                    )

                    if key not in seen:
                        seen.add(
                            key
                        )

                        cycles.append(
                            cycle
                        )

            stack.pop()

            active.remove(
                session_id
            )

        for node in nodes:
            if node not in visited:
                visit(
                    node
                )

        return tuple(
            cycles
        )

    # ------------------------------------------------------------------
    # Dashboard
    # ------------------------------------------------------------------

    def dashboard_data(
        self,
        *,
        top_blockers: int = 20,
    ) -> dict[str, Any]:
        """Return lock/contention information suitable for OSHA's console."""

        resources: dict[
            str,
            ResourceRef,
        ] = {}

        for lock in (
            self._batch.locks
        ):
            resources[
                lock.resource.resource_id
            ] = lock.resource

        assessments = [
            self.assess(
                resource
            )
            for resource
            in resources.values()
        ]

        return {
            "summary": (
                self._batch.summary()
            ),
            "databases": [
                {
                    "resource_id": (
                        assessment.resource.resource_id
                    ),
                    "state": (
                        assessment.state.value
                    ),
                    "health": (
                        assessment.health.value
                    ),
                    "waiting_locks": (
                        assessment.waiting_locks
                    ),
                    "blockers": (
                        assessment.blockers
                    ),
                    "maximum_wait_seconds": (
                        assessment.maximum_wait_seconds
                    ),
                    "deadlocks": (
                        assessment.deadlocks
                    ),
                    "reasons": list(
                        assessment.reasons
                    ),
                }
                for assessment
                in assessments
            ],
            "top_blockers": [
                {
                    "session_id": (
                        session_id
                    ),
                    "waiter_count": (
                        waiter_count
                    ),
                }
                for (
                    session_id,
                    waiter_count,
                )
                in self.most_blocking_sessions(
                    limit=top_blockers
                )
            ],
            "long_waits": [
                {
                    "resource_id": (
                        lock.resource.resource_id
                    ),
                    "lock_id": (
                        lock.lock_id
                    ),
                    "session_id": (
                        lock.session.session_id
                    ),
                    "mode": (
                        lock.mode.value
                    ),
                    "target_type": (
                        lock.target.target_type.value
                    ),
                    "target": (
                        lock.target.identifier
                    ),
                    "wait_seconds": (
                        lock.wait_seconds
                    ),
                    "blocking_session_ids": list(
                        lock.blocking_session_ids
                    ),
                }
                for lock
                in self.long_waits()
            ],
        }


# ---------------------------------------------------------------------------
# Public API
# ---------------------------------------------------------------------------

__all__ = [
    "DatabaseBlockingEdge",
    "DatabaseContentionAssessment",
    "DatabaseContentionPolicy",
    "DatabaseContentionState",
    "DatabaseDeadlock",
    "DatabaseLock",
    "DatabaseLockAnalyzer",
    "DatabaseLockBatch",
    "DatabaseLockBuilder",
    "DatabaseLockMode",
    "DatabaseLockStatus",
    "DatabaseLockTarget",
    "DatabaseLockTargetType",
    "DatabaseSessionRef",
    "DatabaseWaitState",
]
