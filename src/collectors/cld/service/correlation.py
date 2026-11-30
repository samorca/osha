"""
Cross-domain service-health correlation for the OSHA cloud collector.

This module combines:

- service dependency topology
- managed-service health
- database health
- storage health
- other normalized resource-health observations

to identify plausible degradation paths across dependent cloud resources.

Example:

    API Gateway
        5xx elevated
            |
            v
    Serverless Function
        errors elevated
            |
            v
    PostgreSQL
        query latency elevated
        lock waits elevated

The dependency graph describes structural relationships.

Health observations describe what is currently degraded.

Correlation combines both to answer questions such as:

- Which unhealthy dependencies sit upstream of this service?
- Which healthy/degraded services may be impacted by a failing resource?
- Which degradation paths contain multiple unhealthy resources?
- Which resource is the deepest degraded dependency in a path?
- Which dependencies are shared by multiple degraded services?
- Which incidents may represent a common dependency problem?

IMPORTANT:

Correlation is not proof of causality.

This module therefore uses language and models such as:

- correlated
- probable dependency path
- potential upstream contributor
- shared degraded dependency
- impact candidate

It intentionally does not claim that one resource caused another resource
to fail unless an authoritative upstream signal explicitly provides that
causal relationship.

This module is observational and makes no cloud-resource changes.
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
    ResourceRef,
)
from .dependencies import (
    DependencyPath,
    ServiceDependency,
    ServiceDependencyAnalyzer,
    ServiceDependencyGraph,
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


def _require_text(
    name: str,
    value: str,
) -> str:
    """Validate required text."""

    value = value.strip()

    if not value:
        raise ValueError(
            f"{name} must not be empty"
        )

    return value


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
# Severity helpers
# ---------------------------------------------------------------------------

HEALTH_SEVERITY: Mapping[
    HealthStatus,
    int,
] = MappingProxyType(
    {
        HealthStatus.UNKNOWN: 0,
        HealthStatus.HEALTHY: 1,
        HealthStatus.DEGRADED: 2,
        HealthStatus.UNHEALTHY: 3,
        HealthStatus.CRITICAL: 4,
    }
)


def health_severity(
    status: HealthStatus,
) -> int:
    """Return numeric severity for normalized health."""

    return HEALTH_SEVERITY.get(
        status,
        0,
    )


def is_degraded(
    status: HealthStatus,
) -> bool:
    """Return whether a status represents operational degradation."""

    return status in {
        HealthStatus.DEGRADED,
        HealthStatus.UNHEALTHY,
        HealthStatus.CRITICAL,
    }


# ---------------------------------------------------------------------------
# Correlation type
# ---------------------------------------------------------------------------

class CorrelationType(StrEnum):
    """High-level correlation classification."""

    DEPENDENCY_PATH = (
        "dependency_path"
    )

    UPSTREAM_DEGRADATION = (
        "upstream_degradation"
    )

    DOWNSTREAM_IMPACT = (
        "downstream_impact"
    )

    SHARED_DEPENDENCY = (
        "shared_dependency"
    )

    MULTI_RESOURCE_DEGRADATION = (
        "multi_resource_degradation"
    )

    POSSIBLE_ROOT = (
        "possible_root"
    )

    UNKNOWN = "unknown"


# ---------------------------------------------------------------------------
# Correlation confidence
# ---------------------------------------------------------------------------

class CorrelationConfidence(StrEnum):
    """Human-readable correlation confidence band."""

    LOW = "low"

    MEDIUM = "medium"

    HIGH = "high"

    VERY_HIGH = "very_high"

    UNKNOWN = "unknown"


# ---------------------------------------------------------------------------
# Observation source
# ---------------------------------------------------------------------------

class HealthObservationSource(StrEnum):
    """Origin of a normalized health observation."""

    SERVICE = "service"

    DATABASE = "database"

    STORAGE = "storage"

    NETWORK = "network"

    COMPUTE = "compute"

    IDENTITY = "identity"

    PROVIDER = "provider"

    EXTERNAL = "external"

    UNKNOWN = "unknown"


# ---------------------------------------------------------------------------
# Resource health observation
# ---------------------------------------------------------------------------

@dataclass(
    frozen=True,
    slots=True,
    kw_only=True,
)
class ResourceHealthObservation:
    """Provider-neutral health observation for one cloud resource."""

    resource: ResourceRef

    status: HealthStatus

    source: HealthObservationSource = (
        HealthObservationSource.UNKNOWN
    )

    summary: str | None = None

    observed_at: datetime = field(
        default_factory=utc_now
    )

    signals: tuple[
        str,
        ...
    ] = ()

    attributes: Mapping[str, Any] = field(
        default_factory=lambda: MappingProxyType({})
    )

    def __post_init__(self) -> None:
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
            "signals",
            tuple(
                _require_text(
                    "signal",
                    signal,
                )
                for signal
                in self.signals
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
    def degraded(
        self,
    ) -> bool:
        """Return whether observation represents degradation."""

        return is_degraded(
            self.status
        )


# ---------------------------------------------------------------------------
# Correlated path node
# ---------------------------------------------------------------------------

@dataclass(
    frozen=True,
    slots=True,
    kw_only=True,
)
class CorrelatedNode:
    """One resource on a correlated dependency path."""

    resource: ResourceRef

    health: HealthStatus

    source: HealthObservationSource

    summary: str | None = None

    signals: tuple[
        str,
        ...
    ] = ()

    distance: int = 0

    def __post_init__(self) -> None:
        if self.distance < 0:
            raise ValueError(
                "distance must not be negative"
            )

        object.__setattr__(
            self,
            "signals",
            tuple(
                self.signals
            ),
        )


# ---------------------------------------------------------------------------
# Correlated path
# ---------------------------------------------------------------------------

@dataclass(
    frozen=True,
    slots=True,
    kw_only=True,
)
class CorrelatedPath:
    """Dependency path enriched with health observations."""

    correlation_type: CorrelationType

    resources: tuple[
        CorrelatedNode,
        ...
    ]

    dependencies: tuple[
        ServiceDependency,
        ...
    ]

    confidence: float

    confidence_band: CorrelationConfidence

    degraded_resource_count: int

    summary: str

    attributes: Mapping[str, Any] = field(
        default_factory=lambda: MappingProxyType({})
    )

    def __post_init__(self) -> None:
        if not (
            0.0
            <= self.confidence
            <= 1.0
        ):
            raise ValueError(
                "confidence must be between "
                "0 and 1"
            )

        if (
            self.degraded_resource_count
            < 0
        ):
            raise ValueError(
                "degraded_resource_count must "
                "not be negative"
            )

        object.__setattr__(
            self,
            "resources",
            tuple(
                self.resources
            ),
        )

        object.__setattr__(
            self,
            "dependencies",
            tuple(
                self.dependencies
            ),
        )

        object.__setattr__(
            self,
            "summary",
            _require_text(
                "summary",
                self.summary,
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
    def depth(
        self,
    ) -> int:
        """Return number of dependency edges."""

        return len(
            self.dependencies
        )


# ---------------------------------------------------------------------------
# Shared dependency correlation
# ---------------------------------------------------------------------------

@dataclass(
    frozen=True,
    slots=True,
    kw_only=True,
)
class SharedDependencyCorrelation:
    """Dependency shared by multiple degraded downstream resources."""

    dependency: ResourceRef

    dependency_health: HealthStatus

    dependents: tuple[
        ResourceRef,
        ...
    ]

    degraded_dependents: tuple[
        ResourceRef,
        ...
    ]

    confidence: float

    confidence_band: CorrelationConfidence

    paths: tuple[
        CorrelatedPath,
        ...
    ] = ()

    def __post_init__(self) -> None:
        object.__setattr__(
            self,
            "dependents",
            tuple(
                self.dependents
            ),
        )

        object.__setattr__(
            self,
            "degraded_dependents",
            tuple(
                self.degraded_dependents
            ),
        )

        object.__setattr__(
            self,
            "paths",
            tuple(
                self.paths
            ),
        )

        if not (
            0.0
            <= self.confidence
            <= 1.0
        ):
            raise ValueError(
                "confidence must be between "
                "0 and 1"
            )


# ---------------------------------------------------------------------------
# Root candidate
# ---------------------------------------------------------------------------

@dataclass(
    frozen=True,
    slots=True,
    kw_only=True,
)
class RootCauseCandidate:
    """
    Potential upstream contributor.

    This is intentionally named candidate rather than root cause because
    graph/health correlation alone cannot prove causality.
    """

    resource: ResourceRef

    health: HealthStatus

    score: float

    confidence: CorrelationConfidence

    affected_resources: tuple[
        ResourceRef,
        ...
    ]

    path_count: int

    reasons: tuple[
        str,
        ...
    ]

    def __post_init__(self) -> None:
        if (
            self.score < 0
        ):
            raise ValueError(
                "score must not be negative"
            )

        if (
            self.path_count < 0
        ):
            raise ValueError(
                "path_count must not be negative"
            )

        object.__setattr__(
            self,
            "affected_resources",
            tuple(
                self.affected_resources
            ),
        )

        object.__setattr__(
            self,
            "reasons",
            tuple(
                self.reasons
            ),
        )


# ---------------------------------------------------------------------------
# Policy
# ---------------------------------------------------------------------------

@dataclass(
    frozen=True,
    slots=True,
    kw_only=True,
)
class CorrelationPolicy:
    """Configuration for dependency/health correlation."""

    maximum_dependency_depth: int = 10

    maximum_paths_per_resource: int = 5

    maximum_observation_age_seconds: float = (
        15 * 60.0
    )

    minimum_path_confidence: float = 0.50

    minimum_degraded_nodes: int = 2

    shared_dependency_minimum_dependents: int = 2

    dependency_depth_decay: float = 0.85

    healthy_node_penalty: float = 0.15

    unknown_node_penalty: float = 0.05

    require_degraded_dependency_for_root: bool = True

    def __post_init__(self) -> None:
        if (
            self.maximum_dependency_depth
            <= 0
        ):
            raise ValueError(
                "maximum_dependency_depth must "
                "be greater than zero"
            )

        if (
            self.maximum_paths_per_resource
            <= 0
        ):
            raise ValueError(
                "maximum_paths_per_resource must "
                "be greater than zero"
            )

        if (
            self.maximum_observation_age_seconds
            <= 0
        ):
            raise ValueError(
                "maximum_observation_age_seconds "
                "must be greater than zero"
            )

        if not (
            0.0
            <= self.minimum_path_confidence
            <= 1.0
        ):
            raise ValueError(
                "minimum_path_confidence must "
                "be between 0 and 1"
            )

        if self.minimum_degraded_nodes <= 0:
            raise ValueError(
                "minimum_degraded_nodes must "
                "be greater than zero"
            )

        if (
            self.shared_dependency_minimum_dependents
            < 2
        ):
            raise ValueError(
                "shared_dependency_minimum_dependents "
                "must be at least two"
            )

        if not (
            0.0
            < self.dependency_depth_decay
            <= 1.0
        ):
            raise ValueError(
                "dependency_depth_decay must "
                "be between 0 and 1"
            )

        for name in (
            "healthy_node_penalty",
            "unknown_node_penalty",
        ):
            value = getattr(
                self,
                name,
            )

            if not (
                0.0
                <= value
                <= 1.0
            ):
                raise ValueError(
                    f"{name} must be between "
                    "0 and 1"
                )


# ---------------------------------------------------------------------------
# Correlation report
# ---------------------------------------------------------------------------

@dataclass(
    frozen=True,
    slots=True,
    kw_only=True,
)
class ServiceCorrelationReport:
    """Complete cross-domain correlation report."""

    observations: tuple[
        ResourceHealthObservation,
        ...
    ]

    paths: tuple[
        CorrelatedPath,
        ...
    ]

    shared_dependencies: tuple[
        SharedDependencyCorrelation,
        ...
    ]

    root_candidates: tuple[
        RootCauseCandidate,
        ...
    ]

    evaluated_at: datetime

    metadata: Mapping[str, Any] = field(
        default_factory=lambda: MappingProxyType({})
    )

    def __post_init__(self) -> None:
        for name in (
            "observations",
            "paths",
            "shared_dependencies",
            "root_candidates",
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
        """Return API/dashboard-friendly correlation summary."""

        observations = Counter(
            item.status.value
            for item
            in self.observations
        )

        path_types = Counter(
            path.correlation_type.value
            for path
            in self.paths
        )

        confidence = Counter(
            path.confidence_band.value
            for path
            in self.paths
        )

        return {
            "observation_count": (
                len(
                    self.observations
                )
            ),
            "degraded_resource_count": sum(
                1
                for observation
                in self.observations
                if observation.degraded
            ),
            "correlated_path_count": (
                len(
                    self.paths
                )
            ),
            "shared_dependency_count": (
                len(
                    self.shared_dependencies
                )
            ),
            "root_candidate_count": (
                len(
                    self.root_candidates
                )
            ),
            "by_health": dict(
                sorted(
                    observations.items()
                )
            ),
            "by_correlation_type": dict(
                sorted(
                    path_types.items()
                )
            ),
            "by_confidence": dict(
                sorted(
                    confidence.items()
                )
            ),
            "evaluated_at": (
                self.evaluated_at.isoformat()
            ),
        }


# ---------------------------------------------------------------------------
# Observation builder
# ---------------------------------------------------------------------------

class HealthObservationBuilder:
    """Build cross-domain health observations."""

    __slots__ = (
        "_observations",
    )

    def __init__(
        self,
    ) -> None:
        self._observations: dict[
            str,
            ResourceHealthObservation,
        ] = {}

    def add(
        self,
        observation: ResourceHealthObservation,
        *,
        replace: bool = True,
    ) -> HealthObservationBuilder:
        """Add a normalized health observation."""

        resource_id = (
            observation.resource.resource_id
        )

        existing = (
            self._observations.get(
                resource_id
            )
        )

        if (
            existing is not None
            and not replace
        ):
            return self

        # Prefer more severe observation when timestamps are equal or when
        # callers aggregate several domain-specific health views.
        if (
            existing is not None
            and (
                health_severity(
                    existing.status
                )
                > health_severity(
                    observation.status
                )
            )
            and existing.observed_at
            >= observation.observed_at
        ):
            return self

        self._observations[
            resource_id
        ] = observation

        return self

    def service_health(
        self,
        health: Any,
    ) -> HealthObservationBuilder:
        """Import ServiceFleetHealth-like assessments."""

        for assessment in (
            health.assessments
        ):
            signals = tuple(
                check.signal.value
                for check
                in assessment.checks
                if is_degraded(
                    check.status
                )
            )

            self.add(
                ResourceHealthObservation(
                    resource=(
                        assessment.resource
                    ),
                    status=(
                        assessment.status
                    ),
                    source=(
                        HealthObservationSource.SERVICE
                    ),
                    summary=(
                        "normalized managed-service "
                        "health assessment"
                    ),
                    observed_at=(
                        assessment.evaluated_at
                    ),
                    signals=signals,
                )
            )

        return self

    def database_health(
        self,
        health: Any,
    ) -> HealthObservationBuilder:
        """Import DatabaseFleetHealth-like assessments."""

        for assessment in (
            health.assessments
        ):
            signals = tuple(
                check.signal.value
                for check
                in assessment.checks
                if is_degraded(
                    check.status
                )
            )

            self.add(
                ResourceHealthObservation(
                    resource=(
                        assessment.resource
                    ),
                    status=(
                        assessment.status
                    ),
                    source=(
                        HealthObservationSource.DATABASE
                    ),
                    summary=(
                        "normalized database "
                        "health assessment"
                    ),
                    observed_at=(
                        assessment.evaluated_at
                    ),
                    signals=signals,
                )
            )

        return self

    def storage_health(
        self,
        health: Any,
    ) -> HealthObservationBuilder:
        """Import StorageFleetHealth-like assessments."""

        for assessment in (
            health.assessments
        ):
            signals = tuple(
                check.signal.value
                for check
                in assessment.checks
                if is_degraded(
                    check.status
                )
            )

            self.add(
                ResourceHealthObservation(
                    resource=(
                        assessment.resource
                    ),
                    status=(
                        assessment.status
                    ),
                    source=(
                        HealthObservationSource.STORAGE
                    ),
                    summary=(
                        "normalized storage "
                        "health assessment"
                    ),
                    observed_at=(
                        assessment.evaluated_at
                    ),
                    signals=signals,
                )
            )

        return self

    def extend(
        self,
        observations: Iterable[
            ResourceHealthObservation
        ],
    ) -> HealthObservationBuilder:
        """Add several observations."""

        for observation in observations:
            self.add(
                observation
            )

        return self

    def build(
        self,
    ) -> tuple[
        ResourceHealthObservation,
        ...
    ]:
        """Return immutable observations."""

        return tuple(
            sorted(
                self._observations.values(),
                key=lambda item: (
                    item.resource.kind.value,
                    item.resource.resource_id,
                ),
            )
        )


# ---------------------------------------------------------------------------
# Correlator
# ---------------------------------------------------------------------------

class ServiceCorrelator:
    """Correlate health degradation across dependency topology."""

    __slots__ = (
        "_graph",
        "_dependencies",
        "_observations",
        "_policy",
    )

    def __init__(
        self,
        graph: ServiceDependencyGraph,
        observations: Iterable[
            ResourceHealthObservation
        ],
        *,
        policy: CorrelationPolicy | None = None,
    ) -> None:
        self._graph = graph

        self._dependencies = (
            ServiceDependencyAnalyzer(
                graph
            )
        )

        self._observations = {
            observation.resource.resource_id: (
                observation
            )
            for observation
            in observations
        }

        self._policy = (
            policy
            or CorrelationPolicy()
        )

    @property
    def policy(
        self,
    ) -> CorrelationPolicy:
        """Return active correlation policy."""

        return self._policy

    # ------------------------------------------------------------------
    # Observation lookup
    # ------------------------------------------------------------------

    def observation(
        self,
        resource_id: str,
    ) -> ResourceHealthObservation | None:
        """Return health observation for resource."""

        return self._observations.get(
            resource_id
        )

    def degraded_resources(
        self,
    ) -> tuple[
        ResourceHealthObservation,
        ...
    ]:
        """Return currently degraded observed resources."""

        return tuple(
            observation
            for observation
            in self._observations.values()
            if observation.degraded
        )

    # ------------------------------------------------------------------
    # Freshness
    # ------------------------------------------------------------------

    def _observation_current(
        self,
        observation: ResourceHealthObservation,
        now: datetime,
    ) -> bool:
        """Return whether observation is recent enough for correlation."""

        age = (
            now
            - observation.observed_at
        ).total_seconds()

        return (
            age
            <= self._policy.maximum_observation_age_seconds
        )

    # ------------------------------------------------------------------
    # Path correlation
    # ------------------------------------------------------------------

    def correlate_resource(
        self,
        resource_id: str,
        *,
        now: datetime | None = None,
    ) -> tuple[
        CorrelatedPath,
        ...
    ]:
        """
        Find degraded upstream dependency paths for a resource.

        The resource itself should normally be degraded for the path to be
        particularly meaningful, but the method does not require it.
        """

        evaluated_at = (
            _as_utc(
                "now",
                now,
            )
            if now is not None
            else utc_now()
        )

        starting = (
            self._observations.get(
                resource_id
            )
        )

        if starting is None:
            return ()

        upstream = (
            self._dependencies.transitive_dependencies(
                resource_id,
                max_depth=(
                    self._policy.maximum_dependency_depth
                ),
            )
        )

        paths: list[
            CorrelatedPath
        ] = []

        for dependency in upstream:
            observation = (
                self._observations.get(
                    dependency.resource_id
                )
            )

            if (
                observation is None
                or not observation.degraded
                or not self._observation_current(
                    observation,
                    evaluated_at,
                )
            ):
                continue

            path = (
                self._dependencies.shortest_path(
                    resource_id,
                    dependency.resource_id,
                    max_depth=(
                        self._policy.maximum_dependency_depth
                    ),
                )
            )

            if path is None:
                continue

            correlated = (
                self._correlate_path(
                    path,
                    evaluated_at,
                )
            )

            if (
                correlated.confidence
                >= self._policy.minimum_path_confidence
                and (
                    correlated.degraded_resource_count
                    >= self._policy.minimum_degraded_nodes
                )
            ):
                paths.append(
                    correlated
                )

        return tuple(
            sorted(
                paths,
                key=lambda item: (
                    -item.confidence,
                    -item.degraded_resource_count,
                    item.depth,
                ),
            )[
                :self._policy.maximum_paths_per_resource
            ]
        )

    def _correlate_path(
        self,
        path: DependencyPath,
        now: datetime,
    ) -> CorrelatedPath:
        """Enrich one structural dependency path with health."""

        nodes: list[
            CorrelatedNode
        ] = []

        degraded_count = 0

        health_factor = 1.0

        for distance, resource in enumerate(
            path.resources
        ):
            observation = (
                self._observations.get(
                    resource.resource_id
                )
            )

            if (
                observation is not None
                and self._observation_current(
                    observation,
                    now,
                )
            ):
                health = (
                    observation.status
                )

                source = (
                    observation.source
                )

                summary = (
                    observation.summary
                )

                signals = (
                    observation.signals
                )

            else:
                health = (
                    HealthStatus.UNKNOWN
                )

                source = (
                    HealthObservationSource.UNKNOWN
                )

                summary = None

                signals = ()

            if is_degraded(
                health
            ):
                degraded_count += 1

            elif (
                health
                == HealthStatus.HEALTHY
            ):
                health_factor *= (
                    1.0
                    - self._policy.healthy_node_penalty
                )

            else:
                health_factor *= (
                    1.0
                    - self._policy.unknown_node_penalty
                )

            nodes.append(
                CorrelatedNode(
                    resource=resource,
                    health=health,
                    source=source,
                    summary=summary,
                    signals=signals,
                    distance=distance,
                )
            )

        dependency_confidence = (
            path.confidence
        )

        depth_factor = (
            self._policy.dependency_depth_decay
            ** max(
                0,
                path.depth - 1,
            )
        )

        degraded_ratio = (
            degraded_count
            / len(
                nodes
            )
        )

        confidence = (
            dependency_confidence
            * depth_factor
            * health_factor
            * (
                0.50
                + (
                    degraded_ratio
                    * 0.50
                )
            )
        )

        confidence = max(
            0.0,
            min(
                1.0,
                confidence,
            ),
        )

        return CorrelatedPath(
            correlation_type=(
                CorrelationType.UPSTREAM_DEGRADATION
            ),
            resources=tuple(
                nodes
            ),
            dependencies=(
                path.dependencies
            ),
            confidence=confidence,
            confidence_band=(
                self._confidence_band(
                    confidence
                )
            ),
            degraded_resource_count=(
                degraded_count
            ),
            summary=(
                "Degraded resource has one or more "
                "degraded upstream dependencies "
                "along a known dependency path."
            ),
        )

    # ------------------------------------------------------------------
    # Shared dependencies
    # ------------------------------------------------------------------

    def shared_degraded_dependencies(
        self,
        *,
        now: datetime | None = None,
    ) -> tuple[
        SharedDependencyCorrelation,
        ...
    ]:
        """
        Find degraded dependencies shared by multiple degraded resources.
        """

        evaluated_at = (
            _as_utc(
                "now",
                now,
            )
            if now is not None
            else utc_now()
        )

        degraded = tuple(
            observation
            for observation
            in self._observations.values()
            if (
                observation.degraded
                and self._observation_current(
                    observation,
                    evaluated_at,
                )
            )
        )

        dependency_consumers: dict[
            str,
            set[str],
        ] = defaultdict(
            set
        )

        for observation in degraded:
            upstream = (
                self._dependencies.transitive_dependencies(
                    observation.resource.resource_id,
                    max_depth=(
                        self._policy.maximum_dependency_depth
                    ),
                )
            )

            for dependency in upstream:
                dependency_consumers[
                    dependency.resource_id
                ].add(
                    observation.resource.resource_id
                )

        results: list[
            SharedDependencyCorrelation
        ] = []

        for dependency_id, consumers in (
            dependency_consumers.items()
        ):
            if (
                len(
                    consumers
                )
                < self._policy.shared_dependency_minimum_dependents
            ):
                continue

            dependency_observation = (
                self._observations.get(
                    dependency_id
                )
            )

            if (
                dependency_observation is None
                or not dependency_observation.degraded
                or not self._observation_current(
                    dependency_observation,
                    evaluated_at,
                )
            ):
                continue

            paths: list[
                CorrelatedPath
            ] = []

            dependent_refs: list[
                ResourceRef
            ] = []

            for consumer_id in (
                consumers
            ):
                consumer_observation = (
                    self._observations.get(
                        consumer_id
                    )
                )

                if consumer_observation is None:
                    continue

                dependent_refs.append(
                    consumer_observation.resource
                )

                path = (
                    self._dependencies.shortest_path(
                        consumer_id,
                        dependency_id,
                        max_depth=(
                            self._policy.maximum_dependency_depth
                        ),
                    )
                )

                if path is not None:
                    paths.append(
                        self._correlate_path(
                            path,
                            evaluated_at,
                        )
                    )

            if paths:
                confidence = sum(
                    path.confidence
                    for path
                    in paths
                ) / len(
                    paths
                )

            else:
                confidence = 0.0

            # Shared affected dependents strengthen the observation.
            shared_bonus = min(
                0.20,
                (
                    len(
                        dependent_refs
                    )
                    - 1
                )
                * 0.05,
            )

            confidence = min(
                1.0,
                confidence
                + shared_bonus,
            )

            results.append(
                SharedDependencyCorrelation(
                    dependency=(
                        dependency_observation.resource
                    ),
                    dependency_health=(
                        dependency_observation.status
                    ),
                    dependents=tuple(
                        dependent_refs
                    ),
                    degraded_dependents=tuple(
                        dependent_refs
                    ),
                    confidence=confidence,
                    confidence_band=(
                        self._confidence_band(
                            confidence
                        )
                    ),
                    paths=tuple(
                        paths
                    ),
                )
            )

        return tuple(
            sorted(
                results,
                key=lambda item: (
                    -item.confidence,
                    -len(
                        item.degraded_dependents
                    ),
                    item.dependency.resource_id,
                ),
            )
        )

    # ------------------------------------------------------------------
    # Root candidates
    # ------------------------------------------------------------------

    def root_candidates(
        self,
        *,
        now: datetime | None = None,
        limit: int = 20,
    ) -> tuple[
        RootCauseCandidate,
        ...
    ]:
        """
        Rank possible upstream contributors.

        The result is explicitly a candidate ranking, not a causal finding.
        """

        if limit <= 0:
            raise ValueError(
                "limit must be greater than zero"
            )

        evaluated_at = (
            _as_utc(
                "now",
                now,
            )
            if now is not None
            else utc_now()
        )

        degraded = tuple(
            observation
            for observation
            in self._observations.values()
            if (
                observation.degraded
                and self._observation_current(
                    observation,
                    evaluated_at,
                )
            )
        )

        candidates: list[
            RootCauseCandidate
        ] = []

        for observation in degraded:
            if (
                self._policy.require_degraded_dependency_for_root
                and not observation.degraded
            ):
                continue

            downstream = (
                self._dependencies.transitive_dependents(
                    observation.resource.resource_id,
                    max_depth=(
                        self._policy.maximum_dependency_depth
                    ),
                )
            )

            affected: list[
                ResourceRef
            ] = []

            path_count = 0

            distance_score = 0.0

            for dependent in downstream:
                dependent_observation = (
                    self._observations.get(
                        dependent.resource_id
                    )
                )

                if (
                    dependent_observation is None
                    or not dependent_observation.degraded
                    or not self._observation_current(
                        dependent_observation,
                        evaluated_at,
                    )
                ):
                    continue

                path = (
                    self._dependencies.shortest_path(
                        dependent.resource_id,
                        observation.resource.resource_id,
                        max_depth=(
                            self._policy.maximum_dependency_depth
                        ),
                    )
                )

                if path is None:
                    continue

                affected.append(
                    dependent
                )

                path_count += 1

                distance_score += (
                    1.0
                    / max(
                        1,
                        path.depth,
                    )
                )

            if not affected:
                continue

            severity_score = (
                health_severity(
                    observation.status
                )
                / 4.0
            )

            breadth_score = min(
                1.0,
                len(
                    affected
                ) / 5.0,
            )

            path_score = min(
                1.0,
                distance_score / 3.0,
            )

            score = (
                severity_score
                * 0.40
                + breadth_score
                * 0.35
                + path_score
                * 0.25
            )

            reasons = (
                (
                    "resource is currently "
                    f"{observation.status.value}"
                ),
                (
                    f"{len(affected)} degraded "
                    "downstream resource(s) depend "
                    "on this resource"
                ),
                (
                    f"{path_count} correlated "
                    "dependency path(s) were found"
                ),
            )

            candidates.append(
                RootCauseCandidate(
                    resource=(
                        observation.resource
                    ),
                    health=(
                        observation.status
                    ),
                    score=score,
                    confidence=(
                        self._confidence_band(
                            score
                        )
                    ),
                    affected_resources=tuple(
                        sorted(
                            {
                                resource.resource_id:
                                    resource
                                for resource
                                in affected
                            }.values(),
                            key=lambda resource: (
                                resource.kind.value,
                                resource.resource_id,
                            ),
                        )
                    ),
                    path_count=(
                        path_count
                    ),
                    reasons=reasons,
                )
            )

        return tuple(
            sorted(
                candidates,
                key=lambda item: (
                    -item.score,
                    -len(
                        item.affected_resources
                    ),
                    item.resource.resource_id,
                ),
            )[:limit]
        )

    # ------------------------------------------------------------------
    # Correlate everything
    # ------------------------------------------------------------------

    def report(
        self,
        *,
        now: datetime | None = None,
    ) -> ServiceCorrelationReport:
        """Build complete dependency-health correlation report."""

        evaluated_at = (
            _as_utc(
                "now",
                now,
            )
            if now is not None
            else utc_now()
        )

        paths: list[
            CorrelatedPath
        ] = []

        seen_paths: set[
            tuple[
                str,
                ...
            ]
        ] = set()

        for observation in (
            self.degraded_resources()
        ):
            for path in (
                self.correlate_resource(
                    observation.resource.resource_id,
                    now=evaluated_at,
                )
            ):
                key = tuple(
                    node.resource.resource_id
                    for node
                    in path.resources
                )

                if key in seen_paths:
                    continue

                seen_paths.add(
                    key
                )

                paths.append(
                    path
                )

        shared = (
            self.shared_degraded_dependencies(
                now=evaluated_at
            )
        )

        roots = (
            self.root_candidates(
                now=evaluated_at
            )
        )

        return ServiceCorrelationReport(
            observations=tuple(
                sorted(
                    self._observations.values(),
                    key=lambda item: (
                        -health_severity(
                            item.status
                        ),
                        item.resource.kind.value,
                        item.resource.resource_id,
                    ),
                )
            ),
            paths=tuple(
                sorted(
                    paths,
                    key=lambda item: (
                        -item.confidence,
                        -item.degraded_resource_count,
                        item.depth,
                    ),
                )
            ),
            shared_dependencies=(
                shared
            ),
            root_candidates=(
                roots
            ),
            evaluated_at=(
                evaluated_at
            ),
            metadata={
                "dependency_resource_count": (
                    len(
                        self._graph.resources
                    )
                ),
                "dependency_edge_count": (
                    len(
                        self._graph.dependencies
                    )
                ),
            },
        )

    # ------------------------------------------------------------------
    # Confidence band
    # ------------------------------------------------------------------

    @staticmethod
    def _confidence_band(
        confidence: float,
    ) -> CorrelationConfidence:
        """Translate numeric score into a display category."""

        if confidence >= 0.90:
            return (
                CorrelationConfidence.VERY_HIGH
            )

        if confidence >= 0.75:
            return (
                CorrelationConfidence.HIGH
            )

        if confidence >= 0.50:
            return (
                CorrelationConfidence.MEDIUM
            )

        if confidence > 0:
            return (
                CorrelationConfidence.LOW
            )

        return (
            CorrelationConfidence.UNKNOWN
        )


# ---------------------------------------------------------------------------
# Dashboard representation
# ---------------------------------------------------------------------------

def service_correlation_dashboard_data(
    report: ServiceCorrelationReport,
) -> dict[str, Any]:
    """Return correlation intelligence suitable for OSHA's API/console."""

    return {
        "summary": (
            report.summary()
        ),
        "root_candidates": [
            {
                "resource_id": (
                    candidate.resource.resource_id
                ),
                "kind": (
                    candidate.resource.kind.value
                ),
                "health": (
                    candidate.health.value
                ),
                "score": (
                    candidate.score
                ),
                "confidence": (
                    candidate.confidence.value
                ),
                "affected_resource_count": (
                    len(
                        candidate.affected_resources
                    )
                ),
                "affected_resources": [
                    resource.resource_id
                    for resource
                    in candidate.affected_resources
                ],
                "path_count": (
                    candidate.path_count
                ),
                "reasons": list(
                    candidate.reasons
                ),
            }
            for candidate
            in report.root_candidates
        ],
        "shared_dependencies": [
            {
                "resource_id": (
                    item.dependency.resource_id
                ),
                "kind": (
                    item.dependency.kind.value
                ),
                "health": (
                    item.dependency_health.value
                ),
                "confidence": (
                    item.confidence
                ),
                "confidence_band": (
                    item.confidence_band.value
                ),
                "degraded_dependent_count": (
                    len(
                        item.degraded_dependents
                    )
                ),
                "degraded_dependents": [
                    resource.resource_id
                    for resource
                    in item.degraded_dependents
                ],
            }
            for item
            in report.shared_dependencies
        ],
        "paths": [
            {
                "type": (
                    path.correlation_type.value
                ),
                "confidence": (
                    path.confidence
                ),
                "confidence_band": (
                    path.confidence_band.value
                ),
                "depth": (
                    path.depth
                ),
                "degraded_resource_count": (
                    path.degraded_resource_count
                ),
                "summary": (
                    path.summary
                ),
                "resources": [
                    {
                        "resource_id": (
                            node.resource.resource_id
                        ),
                        "kind": (
                            node.resource.kind.value
                        ),
                        "health": (
                            node.health.value
                        ),
                        "source": (
                            node.source.value
                        ),
                        "signals": list(
                            node.signals
                        ),
                        "distance": (
                            node.distance
                        ),
                    }
                    for node
                    in path.resources
                ],
                "dependencies": [
                    {
                        "source": (
                            dependency.source.resource_id
                        ),
                        "target": (
                            dependency.target.resource_id
                        ),
                        "kind": (
                            dependency.kind.value
                        ),
                        "confidence": (
                            dependency.confidence
                        ),
                    }
                    for dependency
                    in path.dependencies
                ],
            }
            for path
            in report.paths
        ],
    }


# ---------------------------------------------------------------------------
# Public API
# ---------------------------------------------------------------------------

__all__ = [
    "CorrelationConfidence",
    "CorrelationPolicy",
    "CorrelationType",
    "CorrelatedNode",
    "CorrelatedPath",
    "DependencyImpactLevel",
    "HealthObservationBuilder",
    "HealthObservationSource",
    "ImpactedResource",
    "ResourceHealthObservation",
    "RootCauseCandidate",
    "ServiceCorrelationReport",
    "ServiceCorrelator",
    "SharedDependencyCorrelation",
    "health_severity",
    "is_degraded",
    "service_correlation_dashboard_data",
]
