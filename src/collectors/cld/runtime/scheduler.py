"""
Collection scheduler for the OSHA multi-cloud runtime.

The scheduler converts discovered RuntimeTarget objects into an immutable
RuntimeCollectionPlan.

It is provider-neutral.

Responsibilities:

- validate targets
- normalize requested collection phases
- apply provider/account/region filtering
- split targets into bounded jobs
- assign deterministic job IDs
- assign priorities
- apply per-job timeout policy
- prevent duplicate jobs
- enforce maximum target/job cardinality

It does not:

- call provider APIs
- execute collection jobs
- retry failed jobs
- normalize provider records
- run telemetry analysis

Those responsibilities belong to executor.py and pipeline.py.

Scheduling philosophy:

A multi-cloud monitoring run must retain partial success. Jobs therefore
represent independently executable collection units such as:

    AWS / account A / us-east-1
    AWS / account A / eu-west-1
    Google Cloud / project B / us-central1
    IBM Cloud / account C / eu-de

Failure of one job must not invalidate unrelated jobs.
"""

from __future__ import annotations

import hashlib
from collections import Counter
from collections.abc import (
    Iterable,
    Mapping,
    Sequence,
)
from dataclasses import dataclass, field
from enum import StrEnum
from types import MappingProxyType
from typing import Any

from .errors import (
    RuntimePlanningError,
)
from .models import (
    RuntimeCollectionJob,
    RuntimeCollectionPlan,
    RuntimeTarget,
)


# ---------------------------------------------------------------------------
# Phases
# ---------------------------------------------------------------------------

class RuntimeCollectionPhase(StrEnum):
    """
    Provider-neutral scheduling phases.

    These values intentionally match the logical collection phases used by
    provider adapters.
    """

    RESOURCES = "resources"

    RELATIONSHIPS = "relationships"

    METRICS = "metrics"

    LOGS = "logs"

    TRACES = "traces"

    EVENTS = "events"


DEFAULT_PHASES = (
    RuntimeCollectionPhase.RESOURCES,
    RuntimeCollectionPhase.RELATIONSHIPS,
    RuntimeCollectionPhase.METRICS,
    RuntimeCollectionPhase.LOGS,
    RuntimeCollectionPhase.TRACES,
    RuntimeCollectionPhase.EVENTS,
)


# ---------------------------------------------------------------------------
# Scheduling strategy
# ---------------------------------------------------------------------------

class RuntimeSchedulingStrategy(StrEnum):
    """How target collection phases are partitioned into jobs."""

    TARGET = "target"

    PHASE = "phase"

    TELEMETRY_SPLIT = "telemetry_split"


class RuntimeTargetOrder(StrEnum):
    """Deterministic target ordering."""

    PROVIDER_ACCOUNT_REGION = (
        "provider_account_region"
    )

    INPUT = "input"


# ---------------------------------------------------------------------------
# Filter
# ---------------------------------------------------------------------------

@dataclass(
    frozen=True,
    slots=True,
    kw_only=True,
)
class RuntimeTargetFilter:
    """Optional target-selection policy."""

    providers: frozenset[str] = field(
        default_factory=frozenset
    )

    platforms: frozenset[str] = field(
        default_factory=frozenset
    )

    account_ids: frozenset[str] = field(
        default_factory=frozenset
    )

    regions: frozenset[str] = field(
        default_factory=frozenset
    )

    exclude_providers: frozenset[str] = field(
        default_factory=frozenset
    )

    exclude_account_ids: frozenset[str] = field(
        default_factory=frozenset
    )

    exclude_regions: frozenset[str] = field(
        default_factory=frozenset
    )

    def __post_init__(self) -> None:
        for name in (
            "providers",
            "platforms",
            "account_ids",
            "regions",
            "exclude_providers",
            "exclude_account_ids",
            "exclude_regions",
        ):
            values = getattr(
                self,
                name,
            )

            object.__setattr__(
                self,
                name,
                frozenset(
                    str(
                        value
                    ).strip().lower()
                    for value
                    in values
                    if str(
                        value
                    ).strip()
                ),
            )

    def matches(
        self,
        target: RuntimeTarget,
    ) -> bool:
        """Return whether target passes include/exclude rules."""

        provider = (
            target.provider.lower()
        )

        platform = (
            target.platform.lower()
        )

        account_id = (
            target.account_id.lower()
        )

        region = (
            target.region.lower()
            if target.region
            else "global"
        )

        if (
            self.providers
            and provider
            not in self.providers
        ):
            return False

        if (
            self.platforms
            and platform
            not in self.platforms
        ):
            return False

        if (
            self.account_ids
            and account_id
            not in self.account_ids
        ):
            return False

        if (
            self.regions
            and region
            not in self.regions
        ):
            return False

        if provider in self.exclude_providers:
            return False

        if account_id in self.exclude_account_ids:
            return False

        if region in self.exclude_regions:
            return False

        return True


# ---------------------------------------------------------------------------
# Priority
# ---------------------------------------------------------------------------

@dataclass(
    frozen=True,
    slots=True,
    kw_only=True,
)
class RuntimePriorityPolicy:
    """
    Job priority policy.

    Lower integer means earlier execution.
    """

    base_priority: int = 100

    provider_offsets: Mapping[
        str,
        int,
    ] = field(
        default_factory=lambda: MappingProxyType({})
    )

    phase_offsets: Mapping[
        str,
        int,
    ] = field(
        default_factory=lambda: MappingProxyType(
            {
                "resources": 0,
                "relationships": 10,
                "metrics": 20,
                "logs": 30,
                "traces": 30,
                "events": 30,
            }
        )
    )

    def __post_init__(self) -> None:
        object.__setattr__(
            self,
            "provider_offsets",
            MappingProxyType(
                {
                    str(
                        key
                    ).strip().lower():
                        int(
                            value
                        )
                    for key, value
                    in self.provider_offsets.items()
                    if str(
                        key
                    ).strip()
                }
            ),
        )

        object.__setattr__(
            self,
            "phase_offsets",
            MappingProxyType(
                {
                    str(
                        key
                    ).strip().lower():
                        int(
                            value
                        )
                    for key, value
                    in self.phase_offsets.items()
                    if str(
                        key
                    ).strip()
                }
            ),
        )

    def priority(
        self,
        target: RuntimeTarget,
        phases: Sequence[str],
    ) -> int:
        """Calculate deterministic job priority."""

        provider_offset = (
            self.provider_offsets.get(
                target.provider.lower(),
                0,
            )
        )

        phase_offset = min(
            (
                self.phase_offsets.get(
                    phase.lower(),
                    100,
                )
                for phase in phases
            ),
            default=0,
        )

        return (
            self.base_priority
            + provider_offset
            + phase_offset
        )


# ---------------------------------------------------------------------------
# Timeout
# ---------------------------------------------------------------------------

@dataclass(
    frozen=True,
    slots=True,
    kw_only=True,
)
class RuntimeTimeoutPolicy:
    """Per-job timeout policy."""

    default_timeout_seconds: float = 900.0

    phase_timeout_seconds: Mapping[
        str,
        float,
    ] = field(
        default_factory=lambda: MappingProxyType(
            {
                "resources": 600.0,
                "relationships": 600.0,
                "metrics": 900.0,
                "logs": 900.0,
                "traces": 900.0,
                "events": 900.0,
            }
        )
    )

    provider_timeout_multiplier: Mapping[
        str,
        float,
    ] = field(
        default_factory=lambda: MappingProxyType({})
    )

    maximum_timeout_seconds: float = 3_600.0

    def __post_init__(self) -> None:
        if self.default_timeout_seconds <= 0:
            raise ValueError(
                "default_timeout_seconds "
                "must be positive"
            )

        if self.maximum_timeout_seconds <= 0:
            raise ValueError(
                "maximum_timeout_seconds "
                "must be positive"
            )

        object.__setattr__(
            self,
            "phase_timeout_seconds",
            MappingProxyType(
                {
                    str(
                        key
                    ).strip().lower():
                        float(
                            value
                        )
                    for key, value
                    in self.phase_timeout_seconds.items()
                    if (
                        str(
                            key
                        ).strip()
                        and float(
                            value
                        )
                        > 0
                    )
                }
            ),
        )

        object.__setattr__(
            self,
            "provider_timeout_multiplier",
            MappingProxyType(
                {
                    str(
                        key
                    ).strip().lower():
                        float(
                            value
                        )
                    for key, value
                    in self.provider_timeout_multiplier.items()
                    if (
                        str(
                            key
                        ).strip()
                        and float(
                            value
                        )
                        > 0
                    )
                }
            ),
        )

    def timeout(
        self,
        target: RuntimeTarget,
        phases: Sequence[str],
    ) -> float:
        """Calculate timeout for one job."""

        phase_timeout = max(
            (
                self.phase_timeout_seconds.get(
                    phase.lower(),
                    self.default_timeout_seconds,
                )
                for phase in phases
            ),
            default=(
                self.default_timeout_seconds
            ),
        )

        multiplier = (
            self.provider_timeout_multiplier.get(
                target.provider.lower(),
                1.0,
            )
        )

        return min(
            self.maximum_timeout_seconds,
            phase_timeout
            * multiplier,
        )


# ---------------------------------------------------------------------------
# Scheduler configuration
# ---------------------------------------------------------------------------

@dataclass(
    frozen=True,
    slots=True,
    kw_only=True,
)
class RuntimeSchedulerConfig:
    """Collection-plan construction configuration."""

    strategy: RuntimeSchedulingStrategy = (
        RuntimeSchedulingStrategy.TELEMETRY_SPLIT
    )

    target_order: RuntimeTargetOrder = (
        RuntimeTargetOrder.PROVIDER_ACCOUNT_REGION
    )

    phases: tuple[
        RuntimeCollectionPhase,
        ...
    ] = DEFAULT_PHASES

    domains: tuple[
        str,
        ...
    ] = ()

    services: tuple[
        str,
        ...
    ] = ()

    target_filter: RuntimeTargetFilter = field(
        default_factory=RuntimeTargetFilter
    )

    priority_policy: RuntimePriorityPolicy = field(
        default_factory=RuntimePriorityPolicy
    )

    timeout_policy: RuntimeTimeoutPolicy = field(
        default_factory=RuntimeTimeoutPolicy
    )

    maximum_targets: int = 10_000

    maximum_jobs: int = 50_000

    deduplicate_targets: bool = True

    attributes: Mapping[str, Any] = field(
        default_factory=lambda: MappingProxyType({})
    )

    def __post_init__(self) -> None:
        object.__setattr__(
            self,
            "phases",
            tuple(
                dict.fromkeys(
                    self.phases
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
                "scheduler requires at least one phase"
            )

        if self.maximum_targets <= 0:
            raise ValueError(
                "maximum_targets must be positive"
            )

        if self.maximum_jobs <= 0:
            raise ValueError(
                "maximum_jobs must be positive"
            )

        object.__setattr__(
            self,
            "attributes",
            MappingProxyType(
                dict(
                    self.attributes
                )
            ),
        )


# ---------------------------------------------------------------------------
# Target normalization
# ---------------------------------------------------------------------------

def _target_key(
    target: RuntimeTarget,
) -> tuple[
    str,
    str,
    str,
    str,
    str,
]:
    """Return deterministic target deduplication key."""

    return (
        target.provider.lower(),
        target.platform.lower(),
        target.account_id.lower(),
        (
            target.region.lower()
            if target.region
            else "global"
        ),
        (
            target.partition.lower()
            if target.partition
            else ""
        ),
    )


def normalize_targets(
    targets: Iterable[
        RuntimeTarget
    ],
    *,
    config: RuntimeSchedulerConfig,
) -> tuple[
    RuntimeTarget,
    ...
]:
    """Filter, deduplicate, bound, and order runtime targets."""

    selected: list[
        RuntimeTarget
    ] = []

    seen: set[
        tuple[
            str,
            str,
            str,
            str,
            str,
        ]
    ] = set()

    for target in targets:
        if not isinstance(
            target,
            RuntimeTarget,
        ):
            raise RuntimePlanningError(
                "scheduler received non-RuntimeTarget "
                f"value: {type(target).__name__}"
            )

        if not config.target_filter.matches(
            target
        ):
            continue

        key = _target_key(
            target
        )

        if (
            config.deduplicate_targets
            and key
            in seen
        ):
            continue

        seen.add(
            key
        )

        selected.append(
            target
        )

        if (
            len(
                selected
            )
            > config.maximum_targets
        ):
            raise RuntimePlanningError(
                "runtime target count exceeds "
                f"maximum_targets={config.maximum_targets}"
            )

    if (
        config.target_order
        == RuntimeTargetOrder.PROVIDER_ACCOUNT_REGION
    ):
        selected.sort(
            key=lambda item: (
                item.provider.lower(),
                item.platform.lower(),
                item.account_id.lower(),
                (
                    item.region.lower()
                    if item.region
                    else ""
                ),
                (
                    item.partition.lower()
                    if item.partition
                    else ""
                ),
            )
        )

    return tuple(
        selected
    )


# ---------------------------------------------------------------------------
# Phase grouping
# ---------------------------------------------------------------------------

_TELEMETRY_PHASES = frozenset(
    {
        RuntimeCollectionPhase.METRICS,
        RuntimeCollectionPhase.LOGS,
        RuntimeCollectionPhase.TRACES,
        RuntimeCollectionPhase.EVENTS,
    }
)

_INVENTORY_PHASES = frozenset(
    {
        RuntimeCollectionPhase.RESOURCES,
        RuntimeCollectionPhase.RELATIONSHIPS,
    }
)


def phase_groups(
    phases: Sequence[
        RuntimeCollectionPhase
    ],
    *,
    strategy: RuntimeSchedulingStrategy,
) -> tuple[
    tuple[
        RuntimeCollectionPhase,
        ...
    ],
    ...
]:
    """Partition requested phases into executable job groups."""

    normalized = tuple(
        dict.fromkeys(
            phases
        )
    )

    if (
        strategy
        == RuntimeSchedulingStrategy.TARGET
    ):
        return (
            normalized,
        )

    if (
        strategy
        == RuntimeSchedulingStrategy.PHASE
    ):
        return tuple(
            (
                phase,
            )
            for phase
            in normalized
        )

    inventory = tuple(
        phase
        for phase
        in normalized
        if phase
        in _INVENTORY_PHASES
    )

    telemetry = tuple(
        phase
        for phase
        in normalized
        if phase
        in _TELEMETRY_PHASES
    )

    unknown = tuple(
        phase
        for phase
        in normalized
        if (
            phase
            not in _INVENTORY_PHASES
            and phase
            not in _TELEMETRY_PHASES
        )
    )

    groups: list[
        tuple[
            RuntimeCollectionPhase,
            ...
        ]
    ] = []

    if inventory:
        groups.append(
            inventory
        )

    # Keep high-volume telemetry signals independently timeout-able.
    for phase in telemetry:
        groups.append(
            (
                phase,
            )
        )

    for phase in unknown:
        groups.append(
            (
                phase,
            )
        )

    return tuple(
        groups
    )


# ---------------------------------------------------------------------------
# Job ID
# ---------------------------------------------------------------------------

def build_job_id(
    run_id: str,
    target: RuntimeTarget,
    phases: Sequence[str],
    *,
    domains: Sequence[str] = (),
    services: Sequence[str] = (),
) -> str:
    """Build deterministic opaque job ID."""

    material = "|".join(
        (
            run_id,
            target.provider.lower(),
            target.platform.lower(),
            target.account_id.lower(),
            (
                target.region.lower()
                if target.region
                else "global"
            ),
            (
                target.partition.lower()
                if target.partition
                else ""
            ),
            ",".join(
                sorted(
                    phase.lower()
                    for phase
                    in phases
                )
            ),
            ",".join(
                sorted(
                    domain.lower()
                    for domain
                    in domains
                )
            ),
            ",".join(
                sorted(
                    service.lower()
                    for service
                    in services
                )
            ),
        )
    )

    digest = hashlib.sha256(
        material.encode(
            "utf-8"
        )
    ).hexdigest()[
        :20
    ]

    provider = "".join(
        character
        if character.isalnum()
        else "-"
        for character
        in target.provider.lower()
    ).strip(
        "-"
    )

    region = "".join(
        character
        if character.isalnum()
        else "-"
        for character
        in (
            target.region
            or "global"
        ).lower()
    ).strip(
        "-"
    )

    return (
        f"{provider or 'provider'}-"
        f"{region or 'global'}-"
        f"{digest}"
    )


# ---------------------------------------------------------------------------
# Job construction
# ---------------------------------------------------------------------------

def schedule_target(
    run_id: str,
    target: RuntimeTarget,
    *,
    config: RuntimeSchedulerConfig,
) -> tuple[
    RuntimeCollectionJob,
    ...
]:
    """Create collection jobs for one target."""

    groups = phase_groups(
        config.phases,
        strategy=(
            config.strategy
        ),
    )

    jobs: list[
        RuntimeCollectionJob
    ] = []

    for group in groups:
        phase_names = tuple(
            phase.value
            for phase
            in group
        )

        job_id = build_job_id(
            run_id,
            target,
            phase_names,
            domains=config.domains,
            services=config.services,
        )

        jobs.append(
            RuntimeCollectionJob(
                job_id=job_id,
                target=target,
                phases=phase_names,
                domains=config.domains,
                services=config.services,
                priority=(
                    config.priority_policy.priority(
                        target,
                        phase_names,
                    )
                ),
                timeout_seconds=(
                    config.timeout_policy.timeout(
                        target,
                        phase_names,
                    )
                ),
                attributes={
                    "scheduler.strategy": (
                        config.strategy.value
                    ),
                    "scheduler.phase_count": len(
                        phase_names
                    ),
                },
            )
        )

    return tuple(
        jobs
    )


# ---------------------------------------------------------------------------
# Plan construction
# ---------------------------------------------------------------------------

def build_collection_plan(
    run_id: str,
    targets: Iterable[
        RuntimeTarget
    ],
    *,
    config: RuntimeSchedulerConfig | None = None,
) -> RuntimeCollectionPlan:
    """Build a deterministic collection plan."""

    if not run_id.strip():
        raise RuntimePlanningError(
            "run_id must not be empty"
        )

    config = (
        config
        or RuntimeSchedulerConfig()
    )

    normalized_targets = normalize_targets(
        targets,
        config=config,
    )

    jobs: list[
        RuntimeCollectionJob
    ] = []

    seen_job_ids: set[
        str
    ] = set()

    for target in normalized_targets:
        for job in schedule_target(
            run_id,
            target,
            config=config,
        ):
            if job.job_id in seen_job_ids:
                raise RuntimePlanningError(
                    "scheduler generated duplicate job ID "
                    f"{job.job_id!r}"
                )

            seen_job_ids.add(
                job.job_id
            )

            jobs.append(
                job
            )

            if (
                len(
                    jobs
                )
                > config.maximum_jobs
            ):
                raise RuntimePlanningError(
                    "runtime job count exceeds "
                    f"maximum_jobs={config.maximum_jobs}"
                )

    return RuntimeCollectionPlan(
        run_id=run_id,
        targets=normalized_targets,
        jobs=tuple(
            sorted(
                jobs,
                key=lambda item: (
                    item.priority,
                    item.target.provider.lower(),
                    item.target.account_id.lower(),
                    (
                        item.target.region.lower()
                        if item.target.region
                        else ""
                    ),
                    item.job_id,
                ),
            )
        ),
        attributes={
            "scheduler.strategy": (
                config.strategy.value
            ),
            "scheduler.target_count": len(
                normalized_targets
            ),
            "scheduler.job_count": len(
                jobs
            ),
            "scheduler.phase_count": len(
                config.phases
            ),
            **dict(
                config.attributes
            ),
        },
    )


# ---------------------------------------------------------------------------
# Scheduler result inspection
# ---------------------------------------------------------------------------

@dataclass(
    frozen=True,
    slots=True,
    kw_only=True,
)
class RuntimePlanSummary:
    """Safe collection-plan summary."""

    target_count: int

    job_count: int

    jobs_by_provider: Mapping[
        str,
        int,
    ]

    jobs_by_phase: Mapping[
        str,
        int,
    ]

    jobs_by_region: Mapping[
        str,
        int,
    ]

    minimum_priority: int | None

    maximum_priority: int | None

    def __post_init__(self) -> None:
        for name in (
            "target_count",
            "job_count",
        ):
            if getattr(
                self,
                name,
            ) < 0:
                raise ValueError(
                    f"{name} must not be negative"
                )

        for name in (
            "jobs_by_provider",
            "jobs_by_phase",
            "jobs_by_region",
        ):
            object.__setattr__(
                self,
                name,
                MappingProxyType(
                    {
                        str(
                            key
                        ): int(
                            value
                        )
                        for key, value
                        in getattr(
                            self,
                            name,
                        ).items()
                    }
                ),
            )


def summarize_plan(
    plan: RuntimeCollectionPlan,
) -> RuntimePlanSummary:
    """Return collection-plan cardinality summary."""

    providers: Counter[
        str
    ] = Counter()

    phases: Counter[
        str
    ] = Counter()

    regions: Counter[
        str
    ] = Counter()

    priorities: list[
        int
    ] = []

    for job in plan.jobs:
        providers[
            job.target.provider
        ] += 1

        regions[
            job.target.region
            or "global"
        ] += 1

        priorities.append(
            job.priority
        )

        for phase in job.phases:
            phases[
                phase
            ] += 1

    return RuntimePlanSummary(
        target_count=len(
            plan.targets
        ),
        job_count=len(
            plan.jobs
        ),
        jobs_by_provider=dict(
            sorted(
                providers.items()
            )
        ),
        jobs_by_phase=dict(
            sorted(
                phases.items()
            )
        ),
        jobs_by_region=dict(
            sorted(
                regions.items()
            )
        ),
        minimum_priority=(
            min(
                priorities
            )
            if priorities
            else None
        ),
        maximum_priority=(
            max(
                priorities
            )
            if priorities
            else None
        ),
    )


# ---------------------------------------------------------------------------
# Scheduler object
# ---------------------------------------------------------------------------

class RuntimeScheduler:
    """Reusable collection-plan scheduler."""

    __slots__ = (
        "_config",
    )

    def __init__(
        self,
        *,
        config: RuntimeSchedulerConfig | None = None,
    ) -> None:
        self._config = (
            config
            or RuntimeSchedulerConfig()
        )

    @property
    def config(
        self,
    ) -> RuntimeSchedulerConfig:
        """Return scheduler configuration."""

        return self._config

    def build(
        self,
        run_id: str,
        targets: Iterable[
            RuntimeTarget
        ],
    ) -> RuntimeCollectionPlan:
        """Build runtime collection plan."""

        return build_collection_plan(
            run_id,
            targets,
            config=self._config,
        )


# ---------------------------------------------------------------------------
# Public API
# ---------------------------------------------------------------------------

__all__ = [
    "DEFAULT_PHASES",
    "RuntimeCollectionPhase",
    "RuntimePlanSummary",
    "RuntimePriorityPolicy",
    "RuntimeScheduler",
    "RuntimeSchedulerConfig",
    "RuntimeSchedulingStrategy",
    "RuntimeTargetFilter",
    "RuntimeTargetOrder",
    "RuntimeTimeoutPolicy",
    "build_collection_plan",
    "build_job_id",
    "normalize_targets",
    "phase_groups",
    "schedule_target",
    "summarize_plan",
]
