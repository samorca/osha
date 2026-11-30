"""
Runtime models for OSHA multi-cloud collection.

The runtime layer coordinates provider discovery, collection, normalization,
and telemetry analysis.

It does not own provider-specific behavior.

Responsibilities:

- identify collection targets
- create collection jobs
- track job lifecycle
- bound concurrency
- enforce deadlines
- retain partial success
- record stage timing
- expose safe runtime status
- combine provider, normalization, and telemetry results

Architecture:

    provider registry
            |
            v
       discovery
            |
            v
    RuntimeCollectionPlan
            |
            v
       executor
            |
            v
    provider collection
            |
            v
      normalization
            |
            v
       telemetry
            |
            v
       RuntimeResult
"""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass, field
from datetime import datetime, timezone
from enum import StrEnum
from types import MappingProxyType
from typing import Any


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


def _require_text(
    name: str,
    value: str,
) -> str:
    """Normalize required text."""

    result = value.strip()

    if not result:
        raise ValueError(
            f"{name} must not be empty"
        )

    return result


def _optional_text(
    value: Any,
) -> str | None:
    """Normalize optional text."""

    if value is None:
        return None

    result = str(
        getattr(
            value,
            "value",
            value,
        )
    ).strip()

    return (
        result
        if result
        else None
    )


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


# ---------------------------------------------------------------------------
# Runtime state
# ---------------------------------------------------------------------------

class RuntimeState(StrEnum):
    """Runtime lifecycle."""

    CREATED = "created"

    DISCOVERING = "discovering"

    PLANNING = "planning"

    COLLECTING = "collecting"

    NORMALIZING = "normalizing"

    ANALYZING = "analyzing"

    COMPLETED = "completed"

    PARTIAL = "partial"

    FAILED = "failed"

    CANCELLED = "cancelled"


class RuntimeJobState(StrEnum):
    """Collection-job lifecycle."""

    PENDING = "pending"

    RUNNING = "running"

    SUCCEEDED = "succeeded"

    PARTIAL = "partial"

    FAILED = "failed"

    SKIPPED = "skipped"

    TIMED_OUT = "timed_out"

    CANCELLED = "cancelled"


class RuntimeStage(StrEnum):
    """Top-level runtime stages."""

    PROVIDER_OPEN = "provider_open"

    DISCOVERY = "discovery"

    PLANNING = "planning"

    COLLECTION = "collection"

    NORMALIZATION = "normalization"

    TELEMETRY = "telemetry"

    PROVIDER_CLOSE = "provider_close"


class RuntimeIssueSeverity(StrEnum):
    """Runtime issue severity."""

    INFO = "info"

    WARNING = "warning"

    ERROR = "error"

    CRITICAL = "critical"


# ---------------------------------------------------------------------------
# Issue
# ---------------------------------------------------------------------------

@dataclass(
    frozen=True,
    slots=True,
    kw_only=True,
)
class RuntimeIssue:
    """Safe runtime failure/warning description."""

    code: str

    message: str

    severity: RuntimeIssueSeverity

    stage: RuntimeStage

    provider: str | None = None

    platform: str | None = None

    account_id: str | None = None

    region: str | None = None

    job_id: str | None = None

    retryable: bool | None = None

    occurred_at: datetime = field(
        default_factory=utc_now
    )

    attributes: Mapping[str, Any] = field(
        default_factory=lambda: MappingProxyType({})
    )

    def __post_init__(self) -> None:
        object.__setattr__(
            self,
            "code",
            _require_text(
                "code",
                self.code,
            ),
        )

        object.__setattr__(
            self,
            "message",
            _require_text(
                "message",
                self.message,
            ),
        )

        for name in (
            "provider",
            "platform",
            "account_id",
            "region",
            "job_id",
        ):
            object.__setattr__(
                self,
                name,
                _optional_text(
                    getattr(
                        self,
                        name,
                    )
                ),
            )

        object.__setattr__(
            self,
            "occurred_at",
            _as_utc(
                "occurred_at",
                self.occurred_at,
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
# Runtime target
# ---------------------------------------------------------------------------

@dataclass(
    frozen=True,
    slots=True,
    kw_only=True,
)
class RuntimeTarget:
    """One provider/account/region runtime target."""

    provider: str

    platform: str

    account_id: str

    region: str | None = None

    partition: str | None = None

    organisation_id: str | None = None

    attributes: Mapping[str, Any] = field(
        default_factory=lambda: MappingProxyType({})
    )

    def __post_init__(self) -> None:
        for name in (
            "provider",
            "platform",
            "account_id",
        ):
            object.__setattr__(
                self,
                name,
                _require_text(
                    name,
                    getattr(
                        self,
                        name,
                    ),
                ),
            )

        for name in (
            "region",
            "partition",
            "organisation_id",
        ):
            object.__setattr__(
                self,
                name,
                _optional_text(
                    getattr(
                        self,
                        name,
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
    def identity(
        self,
    ) -> str:
        """Return stable target identity."""

        return ":".join(
            (
                self.provider,
                self.platform,
                self.account_id,
                self.region
                or "global",
            )
        )


# ---------------------------------------------------------------------------
# Collection job
# ---------------------------------------------------------------------------

@dataclass(
    frozen=True,
    slots=True,
    kw_only=True,
)
class RuntimeCollectionJob:
    """One bounded provider collection unit."""

    job_id: str

    target: RuntimeTarget

    phases: tuple[
        str,
        ...
    ]

    domains: tuple[
        str,
        ...
    ] = ()

    services: tuple[
        str,
        ...
    ] = ()

    priority: int = 100

    timeout_seconds: float | None = None

    attributes: Mapping[str, Any] = field(
        default_factory=lambda: MappingProxyType({})
    )

    def __post_init__(self) -> None:
        object.__setattr__(
            self,
            "job_id",
            _require_text(
                "job_id",
                self.job_id,
            ),
        )

        object.__setattr__(
            self,
            "phases",
            tuple(
                dict.fromkeys(
                    _require_text(
                        "phase",
                        value,
                    )
                    for value
                    in self.phases
                )
            ),
        )

        object.__setattr__(
            self,
            "domains",
            tuple(
                dict.fromkeys(
                    value.strip()
                    for value
                    in self.domains
                    if value.strip()
                )
            ),
        )

        object.__setattr__(
            self,
            "services",
            tuple(
                dict.fromkeys(
                    value.strip()
                    for value
                    in self.services
                    if value.strip()
                )
            ),
        )

        if not self.phases:
            raise ValueError(
                "collection job requires at least one phase"
            )

        if (
            self.timeout_seconds is not None
            and self.timeout_seconds <= 0
        ):
            raise ValueError(
                "timeout_seconds must be positive"
            )

        object.__setattr__(
            self,
            "attributes",
            _freeze_mapping(
                self.attributes
            ),
        )


# ---------------------------------------------------------------------------
# Plan
# ---------------------------------------------------------------------------

@dataclass(
    frozen=True,
    slots=True,
    kw_only=True,
)
class RuntimeCollectionPlan:
    """Immutable runtime collection plan."""

    run_id: str

    targets: tuple[
        RuntimeTarget,
        ...
    ]

    jobs: tuple[
        RuntimeCollectionJob,
        ...
    ]

    created_at: datetime = field(
        default_factory=utc_now
    )

    attributes: Mapping[str, Any] = field(
        default_factory=lambda: MappingProxyType({})
    )

    def __post_init__(self) -> None:
        object.__setattr__(
            self,
            "run_id",
            _require_text(
                "run_id",
                self.run_id,
            ),
        )

        object.__setattr__(
            self,
            "targets",
            tuple(
                self.targets
            ),
        )

        object.__setattr__(
            self,
            "jobs",
            tuple(
                sorted(
                    self.jobs,
                    key=lambda item: (
                        item.priority,
                        item.job_id,
                    ),
                )
            ),
        )

        object.__setattr__(
            self,
            "created_at",
            _as_utc(
                "created_at",
                self.created_at,
            ),
        )

        object.__setattr__(
            self,
            "attributes",
            _freeze_mapping(
                self.attributes
            ),
        )

        job_ids = [
            item.job_id
            for item
            in self.jobs
        ]

        if (
            len(
                job_ids
            )
            != len(
                set(
                    job_ids
                )
            )
        ):
            raise ValueError(
                "runtime plan contains duplicate job IDs"
            )


# ---------------------------------------------------------------------------
# Stage timing
# ---------------------------------------------------------------------------

@dataclass(
    frozen=True,
    slots=True,
    kw_only=True,
)
class RuntimeStageRecord:
    """Runtime stage timing."""

    stage: RuntimeStage

    started_at: datetime

    completed_at: datetime

    completed_count: int = 0

    failed_count: int = 0

    attributes: Mapping[str, Any] = field(
        default_factory=lambda: MappingProxyType({})
    )

    def __post_init__(self) -> None:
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
            "completed_at",
            _as_utc(
                "completed_at",
                self.completed_at,
            ),
        )

        if (
            self.completed_at
            < self.started_at
        ):
            raise ValueError(
                "completed_at must not precede started_at"
            )

        if (
            self.completed_count < 0
            or self.failed_count < 0
        ):
            raise ValueError(
                "stage counts must not be negative"
            )

        object.__setattr__(
            self,
            "attributes",
            _freeze_mapping(
                self.attributes
            ),
        )

    @property
    def duration_seconds(
        self,
    ) -> float:
        """Return stage duration."""

        return (
            self.completed_at
            - self.started_at
        ).total_seconds()


# ---------------------------------------------------------------------------
# Job result
# ---------------------------------------------------------------------------

@dataclass(
    frozen=True,
    slots=True,
    kw_only=True,
)
class RuntimeJobResult:
    """Result of one provider collection job."""

    job: RuntimeCollectionJob

    state: RuntimeJobState

    started_at: datetime

    completed_at: datetime

    resource_inputs: tuple[
        Any,
        ...
    ] = ()

    relationship_inputs: tuple[
        Any,
        ...
    ] = ()

    metric_inputs: tuple[
        Any,
        ...
    ] = ()

    log_inputs: tuple[
        Any,
        ...
    ] = ()

    span_inputs: tuple[
        Any,
        ...
    ] = ()

    event_inputs: tuple[
        Any,
        ...
    ] = ()

    issues: tuple[
        RuntimeIssue,
        ...
    ] = ()

    attributes: Mapping[str, Any] = field(
        default_factory=lambda: MappingProxyType({})
    )

    def __post_init__(self) -> None:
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
            "completed_at",
            _as_utc(
                "completed_at",
                self.completed_at,
            ),
        )

        if (
            self.completed_at
            < self.started_at
        ):
            raise ValueError(
                "completed_at must not precede started_at"
            )

        for name in (
            "resource_inputs",
            "relationship_inputs",
            "metric_inputs",
            "log_inputs",
            "span_inputs",
            "event_inputs",
            "issues",
        ):
            object.__setattr__(
                self,
                name,
                tuple(
                    getattr(
                        self,
                        name,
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
    def duration_seconds(
        self,
    ) -> float:
        """Return collection-job duration."""

        return (
            self.completed_at
            - self.started_at
        ).total_seconds()

    @property
    def record_count(
        self,
    ) -> int:
        """Return total provider input records."""

        return sum(
            len(
                value
            )
            for value
            in (
                self.resource_inputs,
                self.relationship_inputs,
                self.metric_inputs,
                self.log_inputs,
                self.span_inputs,
                self.event_inputs,
            )
        )


# ---------------------------------------------------------------------------
# Runtime result
# ---------------------------------------------------------------------------

@dataclass(
    frozen=True,
    slots=True,
    kw_only=True,
)
class RuntimeResult:
    """Complete result of one multi-cloud runtime pass."""

    run_id: str

    state: RuntimeState

    plan: RuntimeCollectionPlan

    jobs: tuple[
        RuntimeJobResult,
        ...
    ]

    normalization: Any | None = None

    telemetry: Any | None = None

    issues: tuple[
        RuntimeIssue,
        ...
    ] = ()

    stages: tuple[
        RuntimeStageRecord,
        ...
    ] = ()

    started_at: datetime = field(
        default_factory=utc_now
    )

    completed_at: datetime = field(
        default_factory=utc_now
    )

    attributes: Mapping[str, Any] = field(
        default_factory=lambda: MappingProxyType({})
    )

    def __post_init__(self) -> None:
        object.__setattr__(
            self,
            "run_id",
            _require_text(
                "run_id",
                self.run_id,
            ),
        )

        for name in (
            "jobs",
            "issues",
            "stages",
        ):
            object.__setattr__(
                self,
                name,
                tuple(
                    getattr(
                        self,
                        name,
                    )
                ),
            )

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
            "completed_at",
            _as_utc(
                "completed_at",
                self.completed_at,
            ),
        )

        if (
            self.completed_at
            < self.started_at
        ):
            raise ValueError(
                "completed_at must not precede started_at"
            )

        object.__setattr__(
            self,
            "attributes",
            _freeze_mapping(
                self.attributes
            ),
        )

    @property
    def duration_seconds(
        self,
    ) -> float:
        """Return complete runtime duration."""

        return (
            self.completed_at
            - self.started_at
        ).total_seconds()

    @property
    def succeeded_jobs(
        self,
    ) -> int:
        """Return successful job count."""

        return sum(
            1
            for result
            in self.jobs
            if result.state
            == RuntimeJobState.SUCCEEDED
        )

    @property
    def failed_jobs(
        self,
    ) -> int:
        """Return failed/timed-out job count."""

        return sum(
            1
            for result
            in self.jobs
            if result.state
            in {
                RuntimeJobState.FAILED,
                RuntimeJobState.TIMED_OUT,
            }
        )

    @property
    def collected_record_count(
        self,
    ) -> int:
        """Return total provider records collected."""

        return sum(
            item.record_count
            for item
            in self.jobs
        )

    def summary(
        self,
    ) -> dict[str, Any]:
        """Return safe runtime summary."""

        job_states: dict[
            str,
            int,
        ] = {}

        for result in self.jobs:
            name = (
                result.state.value
            )

            job_states[
                name
            ] = (
                job_states.get(
                    name,
                    0,
                )
                + 1
            )

        return {
            "run_id": self.run_id,
            "state": (
                self.state.value
            ),
            "target_count": len(
                self.plan.targets
            ),
            "job_count": len(
                self.jobs
            ),
            "jobs_by_state": dict(
                sorted(
                    job_states.items()
                )
            ),
            "record_count": (
                self.collected_record_count
            ),
            "issue_count": len(
                self.issues
            ),
            "duration_seconds": (
                self.duration_seconds
            ),
            "started_at": (
                self.started_at.isoformat()
            ),
            "completed_at": (
                self.completed_at.isoformat()
            ),
        }


# ---------------------------------------------------------------------------
# Public API
# ---------------------------------------------------------------------------

__all__ = [
    "RuntimeCollectionJob",
    "RuntimeCollectionPlan",
    "RuntimeIssue",
    "RuntimeIssueSeverity",
    "RuntimeJobResult",
    "RuntimeJobState",
    "RuntimeResult",
    "RuntimeStage",
    "RuntimeStageRecord",
    "RuntimeState",
    "RuntimeTarget",
    "utc_now",
]
