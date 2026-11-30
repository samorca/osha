"""
Topology-aware telemetry analysis for the OSHA multi-cloud monitor.

This module combines canonical resource relationships with synthesized
resource health.

It answers questions such as:

- Which resources depend on an unhealthy database?
- What is the likely operational blast radius?
- Which unhealthy resource is closest to the origin of a failure chain?
- Which resources are locally unhealthy versus only affected downstream?
- Does a failure cross AWS, Azure, Google Cloud, IBM Cloud, or OpenStack?
- What path connects an affected service to a probable fault origin?

Direction matters.

For a relationship:

    API routes_to Lambda

the API is considered upstream and the Lambda function downstream.

For:

    Lambda depends_on Database

the Lambda function is upstream and the database is downstream.

Failures commonly propagate in the opposite direction:

    database failure
        ->
    dependent Lambda degradation
        ->
    API degradation

The graph therefore stores:

- dependency edges: upstream -> downstream
- reverse edges: downstream -> upstream dependents

Security boundary:

Topology analysis uses canonical resource IDs, health states, relationship
types, and selected safe attributes. It does not copy logs, trace payloads,
provider responses, secrets, or customer data.
"""

from __future__ import annotations

import hashlib
from collections import Counter, defaultdict, deque
from collections.abc import (
    Iterable,
    Mapping,
    Sequence,
)
from dataclasses import dataclass, field
from datetime import datetime, timezone
from enum import StrEnum
from types import MappingProxyType
from typing import Any

from ..normalization.pipeline import (
    NormalizationPipelineResult,
)
from .health import (
    HealthResult,
)
from .models import (
    OperationalHealth,
    ResourceHealth,
    TelemetryConfidence,
    TelemetryCorrelation,
    TelemetryEvidence,
    TelemetrySignalType,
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
    """Normalize timezone-aware datetime."""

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


def _optional_text(
    value: Any,
) -> str | None:
    """Normalize enum or text value."""

    if value is None:
        return None

    raw = getattr(
        value,
        "value",
        value,
    )

    text = str(
        raw
    ).strip()

    return text if text else None


def _get(
    value: Any,
    name: str,
    default: Any = None,
) -> Any:
    """Read an object attribute or mapping item."""

    if isinstance(
        value,
        Mapping,
    ):
        return value.get(
            name,
            default,
        )

    return getattr(
        value,
        name,
        default,
    )


def _first(
    value: Any,
    names: Iterable[str],
) -> Any:
    """Return first non-None field."""

    for name in names:
        item = _get(
            value,
            name,
        )

        if item is not None:
            return item

    return None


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


def _resource_id(
    value: Any,
) -> str | None:
    """Resolve canonical resource ID."""

    return _optional_text(
        _first(
            value,
            (
                "resource_id",
                "canonical_resource_id",
                "native_id",
                "identifier",
            ),
        )
    )


def _resource_name(
    value: Any,
) -> str | None:
    """Resolve resource display name."""

    return _optional_text(
        _first(
            value,
            (
                "name",
                "display_name",
                "resource_id",
            ),
        )
    )


def _resource_provider(
    value: Any,
) -> str:
    """Resolve resource provider."""

    return (
        _optional_text(
            _get(
                value,
                "provider",
            )
        )
        or "unknown"
    ).lower()


def _resource_kind(
    value: Any,
) -> str:
    """Resolve canonical resource kind."""

    return (
        _optional_text(
            _get(
                value,
                "kind",
            )
        )
        or "unknown"
    ).lower()


def _relationship_endpoint(
    relationship: Any,
    *,
    source: bool,
) -> str | None:
    """Resolve one canonical relationship endpoint."""

    names = (
        (
            "source_resource_id",
            "source_id",
        )
        if source
        else (
            "target_resource_id",
            "target_id",
        )
    )

    direct = _optional_text(
        _first(
            relationship,
            names,
        )
    )

    if direct is not None:
        return direct

    endpoint = _get(
        relationship,
        (
            "source"
            if source
            else "target"
        ),
    )

    return _resource_id(
        endpoint
    )


def _relationship_semantic(
    relationship: Any,
) -> str:
    """Resolve canonical relationship semantic."""

    return (
        _optional_text(
            _first(
                relationship,
                (
                    "relationship_type",
                    "semantic",
                    "relationship",
                    "type",
                ),
            )
        )
        or "unknown"
    ).lower()


def _relationship_attributes(
    relationship: Any,
) -> Mapping[str, Any]:
    """Return relationship attributes."""

    value = _get(
        relationship,
        "attributes",
        {},
    )

    return (
        value
        if isinstance(
            value,
            Mapping,
        )
        else {}
    )


# ---------------------------------------------------------------------------
# Edge direction
# ---------------------------------------------------------------------------

class TopologyDirection(StrEnum):
    """Dependency interpretation of a canonical relationship."""

    FORWARD = "forward"

    REVERSE = "reverse"

    BIDIRECTIONAL = "bidirectional"

    IGNORE = "ignore"


DEFAULT_RELATIONSHIP_DIRECTIONS: Mapping[
    str,
    TopologyDirection,
] = MappingProxyType(
    {
        # source depends on, invokes, or sends work to target.
        "depends_on":
            TopologyDirection.FORWARD,
        "routes_to":
            TopologyDirection.FORWARD,
        "publishes_to":
            TopologyDirection.FORWARD,
        "consumes_from":
            TopologyDirection.FORWARD,
        "triggers":
            TopologyDirection.FORWARD,
        "backed_by":
            TopologyDirection.FORWARD,
        "secured_by":
            TopologyDirection.FORWARD,
        "governed_by":
            TopologyDirection.FORWARD,
        "assigned_to":
            TopologyDirection.FORWARD,
        "attached_to":
            TopologyDirection.FORWARD,
        "connected_to":
            TopologyDirection.BIDIRECTIONAL,

        # source is structurally contained by target. For dependency analysis,
        # the contained resource usually relies on its parent/group.
        "member_of":
            TopologyDirection.FORWARD,
        "belongs_to":
            TopologyDirection.FORWARD,

        # source contains target, so invert to target -> source.
        "contains":
            TopologyDirection.REVERSE,
        "exposes":
            TopologyDirection.REVERSE,

        # Trust does not necessarily mean runtime dependency.
        "trusts":
            TopologyDirection.IGNORE,
    }
)


# ---------------------------------------------------------------------------
# Topology models
# ---------------------------------------------------------------------------

@dataclass(
    frozen=True,
    slots=True,
    kw_only=True,
)
class TopologyResource:
    """Safe canonical topology node information."""

    resource_id: str

    name: str | None = None

    provider: str = "unknown"

    kind: str = "unknown"

    attributes: Mapping[str, Any] = field(
        default_factory=lambda: MappingProxyType({})
    )

    def __post_init__(self) -> None:
        resource_id = self.resource_id.strip()

        if not resource_id:
            raise ValueError(
                "resource_id must not be empty"
            )

        object.__setattr__(
            self,
            "resource_id",
            resource_id,
        )

        object.__setattr__(
            self,
            "provider",
            self.provider.strip().lower()
            or "unknown",
        )

        object.__setattr__(
            self,
            "kind",
            self.kind.strip().lower()
            or "unknown",
        )

        object.__setattr__(
            self,
            "attributes",
            _freeze_mapping(
                self.attributes
            ),
        )


@dataclass(
    frozen=True,
    slots=True,
    kw_only=True,
)
class TopologyEdge:
    """
    Directed dependency edge.

    upstream_resource_id depends on downstream_resource_id.
    """

    upstream_resource_id: str

    downstream_resource_id: str

    semantic: str

    original_source_id: str

    original_target_id: str

    confidence: TelemetryConfidence = (
        TelemetryConfidence.HIGH
    )

    attributes: Mapping[str, Any] = field(
        default_factory=lambda: MappingProxyType({})
    )

    def __post_init__(self) -> None:
        for name in (
            "upstream_resource_id",
            "downstream_resource_id",
            "semantic",
            "original_source_id",
            "original_target_id",
        ):
            value = str(
                getattr(
                    self,
                    name,
                )
            ).strip()

            if not value:
                raise ValueError(
                    f"{name} must not be empty"
                )

            object.__setattr__(
                self,
                name,
                value,
            )

        object.__setattr__(
            self,
            "attributes",
            _freeze_mapping(
                self.attributes
            ),
        )


@dataclass(
    frozen=True,
    slots=True,
    kw_only=True,
)
class TopologyPath:
    """One directed path through the dependency graph."""

    resource_ids: tuple[
        str,
        ...
    ]

    semantics: tuple[
        str,
        ...
    ]

    def __post_init__(self) -> None:
        object.__setattr__(
            self,
            "resource_ids",
            tuple(
                self.resource_ids
            ),
        )

        object.__setattr__(
            self,
            "semantics",
            tuple(
                self.semantics
            ),
        )

        if len(
            self.resource_ids
        ) < 1:
            raise ValueError(
                "resource_ids must not be empty"
            )

        if len(
            self.semantics
        ) != max(
            0,
            len(
                self.resource_ids
            )
            - 1,
        ):
            raise ValueError(
                "semantics must describe each path edge"
            )

    @property
    def depth(
        self,
    ) -> int:
        """Return path edge count."""

        return max(
            0,
            len(
                self.resource_ids
            )
            - 1,
        )


class TopologyImpactType(StrEnum):
    """How a resource participates in a failure."""

    ORIGIN = "origin"

    DIRECTLY_AFFECTED = "directly_affected"

    TRANSITIVELY_AFFECTED = (
        "transitively_affected"
    )

    COINCIDENT = "coincident"

    UNKNOWN = "unknown"


@dataclass(
    frozen=True,
    slots=True,
    kw_only=True,
)
class TopologyImpact:
    """Topology-derived resource impact."""

    resource_id: str

    impact_type: TopologyImpactType

    health: OperationalHealth

    confidence: TelemetryConfidence

    distance: int

    path: TopologyPath

    origin_resource_id: str

    reason: str

    attributes: Mapping[str, Any] = field(
        default_factory=lambda: MappingProxyType({})
    )

    def __post_init__(self) -> None:
        if self.distance < 0:
            raise ValueError(
                "distance must not be negative"
            )

        object.__setattr__(
            self,
            "attributes",
            _freeze_mapping(
                self.attributes
            ),
        )


@dataclass(
    frozen=True,
    slots=True,
    kw_only=True,
)
class FaultOriginCandidate:
    """Possible failure origin ranked from graph and health evidence."""

    resource_id: str

    score: float

    health: OperationalHealth

    confidence: TelemetryConfidence

    affected_dependents: int

    unhealthy_dependencies: int

    provider_count: int

    reasons: tuple[
        str,
        ...
    ] = ()

    evidence: tuple[
        TelemetryEvidence,
        ...
    ] = ()

    attributes: Mapping[str, Any] = field(
        default_factory=lambda: MappingProxyType({})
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
            "evidence",
            tuple(
                self.evidence
            ),
        )

        object.__setattr__(
            self,
            "attributes",
            _freeze_mapping(
                self.attributes
            ),
        )


@dataclass(
    frozen=True,
    slots=True,
    kw_only=True,
)
class BlastRadius:
    """Resources potentially affected by one fault origin."""

    origin_resource_id: str

    directly_affected: tuple[
        str,
        ...
    ] = ()

    transitively_affected: tuple[
        str,
        ...
    ] = ()

    providers: tuple[
        str,
        ...
    ] = ()

    maximum_depth: int = 0

    paths: tuple[
        TopologyPath,
        ...
    ] = ()

    def __post_init__(self) -> None:
        object.__setattr__(
            self,
            "directly_affected",
            tuple(
                dict.fromkeys(
                    self.directly_affected
                )
            ),
        )

        object.__setattr__(
            self,
            "transitively_affected",
            tuple(
                dict.fromkeys(
                    self.transitively_affected
                )
            ),
        )

        object.__setattr__(
            self,
            "providers",
            tuple(
                dict.fromkeys(
                    self.providers
                )
            ),
        )

        object.__setattr__(
            self,
            "paths",
            tuple(
                self.paths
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
class TopologyPolicy:
    """Controls topology analysis."""

    maximum_depth: int = 5

    maximum_paths: int = 10_000

    maximum_origins: int = 100

    minimum_origin_health: frozenset[
        OperationalHealth
    ] = field(
        default_factory=lambda: frozenset(
            {
                OperationalHealth.UNHEALTHY,
                OperationalHealth.CRITICAL,
            }
        )
    )

    relationship_directions: Mapping[
        str,
        TopologyDirection,
    ] = field(
        default_factory=lambda: DEFAULT_RELATIONSHIP_DIRECTIONS
    )

    include_unknown_resources: bool = True

    correlation_origin_bonus: float = 1.5

    direct_dependent_weight: float = 1.0

    transitive_dependent_weight: float = 0.35

    unhealthy_dependency_penalty: float = 1.25

    cross_provider_bonus: float = 0.5

    def __post_init__(self) -> None:
        for name in (
            "maximum_depth",
            "maximum_paths",
            "maximum_origins",
        ):
            if getattr(
                self,
                name,
            ) <= 0:
                raise ValueError(
                    f"{name} must be positive"
                )

        object.__setattr__(
            self,
            "relationship_directions",
            MappingProxyType(
                {
                    str(
                        key
                    ).lower():
                        value
                    for key, value
                    in self.relationship_directions.items()
                }
            ),
        )


# ---------------------------------------------------------------------------
# Graph
# ---------------------------------------------------------------------------

class TopologyGraph:
    """Directed canonical dependency graph."""

    __slots__ = (
        "_resources",
        "_edges",
        "_downstream",
        "_upstream",
    )

    def __init__(
        self,
        *,
        resources: Mapping[
            str,
            TopologyResource
        ],
        edges: Sequence[
            TopologyEdge
        ],
    ) -> None:
        self._resources = MappingProxyType(
            dict(
                resources
            )
        )

        self._edges = tuple(
            edges
        )

        downstream: defaultdict[
            str,
            list[
                TopologyEdge
            ],
        ] = defaultdict(
            list
        )

        upstream: defaultdict[
            str,
            list[
                TopologyEdge
            ],
        ] = defaultdict(
            list
        )

        for edge in self._edges:
            downstream[
                edge.upstream_resource_id
            ].append(
                edge
            )

            upstream[
                edge.downstream_resource_id
            ].append(
                edge
            )

        self._downstream = MappingProxyType(
            {
                key: tuple(
                    value
                )
                for key, value
                in downstream.items()
            }
        )

        self._upstream = MappingProxyType(
            {
                key: tuple(
                    value
                )
                for key, value
                in upstream.items()
            }
        )

    @property
    def resources(
        self,
    ) -> Mapping[
        str,
        TopologyResource
    ]:
        """Return topology resources."""

        return self._resources

    @property
    def edges(
        self,
    ) -> tuple[
        TopologyEdge,
        ...
    ]:
        """Return graph edges."""

        return self._edges

    def dependencies(
        self,
        resource_id: str,
    ) -> tuple[
        TopologyEdge,
        ...
    ]:
        """Return resources on which resource_id depends."""

        return self._downstream.get(
            resource_id,
            (),
        )

    def dependents(
        self,
        resource_id: str,
    ) -> tuple[
        TopologyEdge,
        ...
    ]:
        """Return resources that depend on resource_id."""

        return self._upstream.get(
            resource_id,
            (),
        )

    def resource(
        self,
        resource_id: str,
    ) -> TopologyResource | None:
        """Return topology resource."""

        return self._resources.get(
            resource_id
        )


# ---------------------------------------------------------------------------
# Graph construction
# ---------------------------------------------------------------------------

def _edge(
    source_id: str,
    target_id: str,
    semantic: str,
    direction: TopologyDirection,
    *,
    attributes: Mapping[str, Any],
) -> tuple[
    TopologyEdge,
    ...
]:
    """Convert canonical relationship into dependency edge(s)."""

    if direction == TopologyDirection.IGNORE:
        return ()

    if direction == TopologyDirection.FORWARD:
        return (
            TopologyEdge(
                upstream_resource_id=source_id,
                downstream_resource_id=target_id,
                semantic=semantic,
                original_source_id=source_id,
                original_target_id=target_id,
                attributes=attributes,
            ),
        )

    if direction == TopologyDirection.REVERSE:
        return (
            TopologyEdge(
                upstream_resource_id=target_id,
                downstream_resource_id=source_id,
                semantic=semantic,
                original_source_id=source_id,
                original_target_id=target_id,
                attributes=attributes,
            ),
        )

    return (
        TopologyEdge(
            upstream_resource_id=source_id,
            downstream_resource_id=target_id,
            semantic=semantic,
            original_source_id=source_id,
            original_target_id=target_id,
            confidence=(
                TelemetryConfidence.MEDIUM
            ),
            attributes=attributes,
        ),
        TopologyEdge(
            upstream_resource_id=target_id,
            downstream_resource_id=source_id,
            semantic=semantic,
            original_source_id=source_id,
            original_target_id=target_id,
            confidence=(
                TelemetryConfidence.MEDIUM
            ),
            attributes=attributes,
        ),
    )


def build_topology(
    result: NormalizationPipelineResult,
    *,
    policy: TopologyPolicy | None = None,
) -> TopologyGraph:
    """Build dependency graph from normalized resources and relationships."""

    policy = (
        policy
        or TopologyPolicy()
    )

    resources: dict[
        str,
        TopologyResource,
    ] = {}

    for resource in result.resources:
        resource_id = _resource_id(
            resource
        )

        if resource_id is None:
            continue

        resources[
            resource_id
        ] = TopologyResource(
            resource_id=resource_id,
            name=_resource_name(
                resource
            ),
            provider=_resource_provider(
                resource
            ),
            kind=_resource_kind(
                resource
            ),
            attributes={
                "state": _optional_text(
                    _get(
                        resource,
                        "state",
                    )
                ),
                "region": _optional_text(
                    _get(
                        resource,
                        "region",
                    )
                ),
            },
        )

    edges: list[
        TopologyEdge
    ] = []

    seen: set[
        tuple[
            str,
            str,
            str,
        ]
    ] = set()

    for relationship in result.relationships:
        source_id = _relationship_endpoint(
            relationship,
            source=True,
        )

        target_id = _relationship_endpoint(
            relationship,
            source=False,
        )

        if (
            source_id is None
            or target_id is None
            or source_id == target_id
        ):
            continue

        semantic = _relationship_semantic(
            relationship
        )

        direction = (
            policy.relationship_directions.get(
                semantic,
                TopologyDirection.IGNORE,
            )
        )

        generated = _edge(
            source_id,
            target_id,
            semantic,
            direction,
            attributes=(
                _relationship_attributes(
                    relationship
                )
            ),
        )

        for edge in generated:
            key = (
                edge.upstream_resource_id,
                edge.downstream_resource_id,
                edge.semantic,
            )

            if key in seen:
                continue

            seen.add(
                key
            )

            if policy.include_unknown_resources:
                for resource_id in (
                    edge.upstream_resource_id,
                    edge.downstream_resource_id,
                ):
                    if resource_id not in resources:
                        resources[
                            resource_id
                        ] = TopologyResource(
                            resource_id=resource_id,
                        )

            elif (
                edge.upstream_resource_id
                not in resources
                or edge.downstream_resource_id
                not in resources
            ):
                continue

            edges.append(
                edge
            )

    return TopologyGraph(
        resources=resources,
        edges=edges,
    )


# ---------------------------------------------------------------------------
# Path traversal
# ---------------------------------------------------------------------------

def dependency_path(
    graph: TopologyGraph,
    source_resource_id: str,
    target_resource_id: str,
    *,
    maximum_depth: int = 5,
) -> TopologyPath | None:
    """Return shortest dependency path from source to downstream target."""

    if (
        source_resource_id
        == target_resource_id
    ):
        return TopologyPath(
            resource_ids=(
                source_resource_id,
            ),
            semantics=(),
        )

    queue: deque[
        tuple[
            str,
            tuple[
                str,
                ...
            ],
            tuple[
                str,
                ...
            ],
        ]
    ] = deque(
        [
            (
                source_resource_id,
                (
                    source_resource_id,
                ),
                (),
            )
        ]
    )

    seen = {
        source_resource_id
    }

    while queue:
        current, resources, semantics = (
            queue.popleft()
        )

        depth = len(
            semantics
        )

        if depth >= maximum_depth:
            continue

        for edge in graph.dependencies(
            current
        ):
            next_id = (
                edge.downstream_resource_id
            )

            if next_id in seen:
                continue

            next_resources = (
                *resources,
                next_id,
            )

            next_semantics = (
                *semantics,
                edge.semantic,
            )

            if next_id == target_resource_id:
                return TopologyPath(
                    resource_ids=(
                        next_resources
                    ),
                    semantics=(
                        next_semantics
                    ),
                )

            seen.add(
                next_id
            )

            queue.append(
                (
                    next_id,
                    next_resources,
                    next_semantics,
                )
            )

    return None


def dependent_paths(
    graph: TopologyGraph,
    origin_resource_id: str,
    *,
    maximum_depth: int,
    maximum_paths: int,
) -> tuple[
    TopologyPath,
    ...
]:
    """
    Return shortest paths from a downstream origin to upstream dependents.

    Traversal follows the graph's reverse/dependent edges.
    """

    paths: list[
        TopologyPath
    ] = []

    queue: deque[
        tuple[
            str,
            tuple[
                str,
                ...
            ],
            tuple[
                str,
                ...
            ],
        ]
    ] = deque(
        [
            (
                origin_resource_id,
                (
                    origin_resource_id,
                ),
                (),
            )
        ]
    )

    seen = {
        origin_resource_id
    }

    while queue:
        current, resources, semantics = (
            queue.popleft()
        )

        depth = len(
            semantics
        )

        if depth >= maximum_depth:
            continue

        for edge in graph.dependents(
            current
        ):
            dependent_id = (
                edge.upstream_resource_id
            )

            if dependent_id in seen:
                continue

            seen.add(
                dependent_id
            )

            next_resources = (
                *resources,
                dependent_id,
            )

            next_semantics = (
                *semantics,
                edge.semantic,
            )

            path = TopologyPath(
                resource_ids=(
                    next_resources
                ),
                semantics=(
                    next_semantics
                ),
            )

            paths.append(
                path
            )

            if len(
                paths
            ) >= maximum_paths:
                return tuple(
                    paths
                )

            queue.append(
                (
                    dependent_id,
                    next_resources,
                    next_semantics,
                )
            )

    return tuple(
        paths
    )


# ---------------------------------------------------------------------------
# Blast radius
# ---------------------------------------------------------------------------

def calculate_blast_radius(
    graph: TopologyGraph,
    origin_resource_id: str,
    *,
    policy: TopologyPolicy | None = None,
) -> BlastRadius:
    """Calculate upstream impact radius for one downstream fault origin."""

    policy = (
        policy
        or TopologyPolicy()
    )

    paths = dependent_paths(
        graph,
        origin_resource_id,
        maximum_depth=(
            policy.maximum_depth
        ),
        maximum_paths=(
            policy.maximum_paths
        ),
    )

    direct = tuple(
        path.resource_ids[
            -1
        ]
        for path in paths
        if path.depth == 1
    )

    transitive = tuple(
        path.resource_ids[
            -1
        ]
        for path in paths
        if path.depth > 1
    )

    all_resources = {
        origin_resource_id,
        *direct,
        *transitive,
    }

    providers = tuple(
        sorted(
            {
                resource.provider
                for resource_id
                in all_resources
                if (
                    resource := graph.resource(
                        resource_id
                    )
                )
                is not None
            }
        )
    )

    return BlastRadius(
        origin_resource_id=(
            origin_resource_id
        ),
        directly_affected=direct,
        transitively_affected=transitive,
        providers=providers,
        maximum_depth=max(
            (
                path.depth
                for path in paths
            ),
            default=0,
        ),
        paths=paths,
    )


# ---------------------------------------------------------------------------
# Origin scoring
# ---------------------------------------------------------------------------

def _health_weight(
    health: OperationalHealth,
) -> float:
    """Return candidate weight for local health."""

    return {
        OperationalHealth.HEALTHY: 0.0,
        OperationalHealth.DEGRADED: 0.5,
        OperationalHealth.UNHEALTHY: 2.0,
        OperationalHealth.CRITICAL: 4.0,
        OperationalHealth.UNKNOWN: 0.0,
    }[
        health
    ]


def _confidence_from_score(
    score: float,
    *,
    evidence_count: int,
) -> TelemetryConfidence:
    """Map origin score to confidence."""

    if (
        score >= 8.0
        and evidence_count >= 3
    ):
        return (
            TelemetryConfidence.VERY_HIGH
        )

    if (
        score >= 5.0
        and evidence_count >= 2
    ):
        return (
            TelemetryConfidence.HIGH
        )

    if score >= 2.5:
        return (
            TelemetryConfidence.MEDIUM
        )

    return (
        TelemetryConfidence.LOW
    )


def rank_fault_origins(
    graph: TopologyGraph,
    health: HealthResult,
    *,
    correlations: Sequence[
        TelemetryCorrelation
    ] = (),
    policy: TopologyPolicy | None = None,
) -> tuple[
    FaultOriginCandidate,
    ...
]:
    """
    Rank possible downstream fault origins.

    A stronger origin candidate is:

    - locally unhealthy or critical
    - depended on by unhealthy/degraded upstream resources
    - not itself merely downstream of several unhealthy dependencies
    - involved in dependency/failure-chain correlations
    - capable of explaining impact across multiple providers

    This is probabilistic operational ranking, not proof of causation.
    """

    policy = (
        policy
        or TopologyPolicy()
    )

    health_by_resource = {
        item.resource_id:
            item
        for item
        in health.resources
    }

    correlations_by_resource: defaultdict[
        str,
        list[
            TelemetryCorrelation
        ],
    ] = defaultdict(
        list
    )

    for correlation in correlations:
        for resource_id in (
            correlation.resource_ids
        ):
            correlations_by_resource[
                resource_id
            ].append(
                correlation
            )

    output: list[
        FaultOriginCandidate
    ] = []

    for resource_health in health.resources:
        if (
            resource_health.health
            not in policy.minimum_origin_health
        ):
            continue

        resource_id = (
            resource_health.resource_id
        )

        blast_radius = calculate_blast_radius(
            graph,
            resource_id,
            policy=policy,
        )

        unhealthy_dependents = 0

        degraded_dependents = 0

        for dependent_id in (
            *blast_radius.directly_affected,
            *blast_radius.transitively_affected,
        ):
            dependent_health = (
                health_by_resource.get(
                    dependent_id
                )
            )

            if dependent_health is None:
                continue

            if dependent_health.health in {
                OperationalHealth.UNHEALTHY,
                OperationalHealth.CRITICAL,
            }:
                unhealthy_dependents += 1

            elif (
                dependent_health.health
                == OperationalHealth.DEGRADED
            ):
                degraded_dependents += 1

        unhealthy_dependencies = 0

        for edge in graph.dependencies(
            resource_id
        ):
            dependency_health = (
                health_by_resource.get(
                    edge.downstream_resource_id
                )
            )

            if (
                dependency_health is not None
                and dependency_health.health
                in {
                    OperationalHealth.UNHEALTHY,
                    OperationalHealth.CRITICAL,
                }
            ):
                unhealthy_dependencies += 1

        direct_count = len(
            blast_radius.directly_affected
        )

        transitive_count = len(
            blast_radius.transitively_affected
        )

        related_correlations = (
            correlations_by_resource.get(
                resource_id,
                ()
            )
        )

        dependency_correlations = sum(
            1
            for correlation
            in related_correlations
            if correlation.correlation_type
            in {
                CorrelationType.DEPENDENCY,
                CorrelationType.FAILURE_CHAIN,
            }
        )

        provider_count = len(
            blast_radius.providers
        )

        score = (
            _health_weight(
                resource_health.health
            )
            + direct_count
            * policy.direct_dependent_weight
            + transitive_count
            * policy.transitive_dependent_weight
            + unhealthy_dependents
            * 0.75
            + degraded_dependents
            * 0.25
            + dependency_correlations
            * policy.correlation_origin_bonus
            + max(
                0,
                provider_count
                - 1,
            )
            * policy.cross_provider_bonus
            - unhealthy_dependencies
            * policy.unhealthy_dependency_penalty
        )

        score = max(
            0.0,
            score,
        )

        reasons: list[str] = [
            (
                f"Resource health is "
                f"{resource_health.health.value}."
            ),
        ]

        if direct_count:
            reasons.append(
                f"{direct_count} direct dependent(s) "
                "may be affected."
            )

        if transitive_count:
            reasons.append(
                f"{transitive_count} transitive dependent(s) "
                "may be affected."
            )

        if dependency_correlations:
            reasons.append(
                f"{dependency_correlations} dependency or "
                "failure-chain correlation(s) involve the resource."
            )

        if unhealthy_dependencies:
            reasons.append(
                f"{unhealthy_dependencies} downstream "
                "dependency/dependencies are also unhealthy, "
                "which lowers root-origin confidence."
            )

        if provider_count > 1:
            reasons.append(
                f"The blast radius crosses {provider_count} "
                "cloud providers."
            )

        evidence = tuple(
            resource_health.evidence[
                :20
            ]
        )

        confidence = _confidence_from_score(
            score,
            evidence_count=(
                len(
                    evidence
                )
                + dependency_correlations
            ),
        )

        output.append(
            FaultOriginCandidate(
                resource_id=resource_id,
                score=score,
                health=(
                    resource_health.health
                ),
                confidence=confidence,
                affected_dependents=(
                    direct_count
                    + transitive_count
                ),
                unhealthy_dependencies=(
                    unhealthy_dependencies
                ),
                provider_count=(
                    provider_count
                ),
                reasons=tuple(
                    reasons
                ),
                evidence=evidence,
                attributes={
                    "blast_radius.direct": (
                        direct_count
                    ),
                    "blast_radius.transitive": (
                        transitive_count
                    ),
                    "blast_radius.maximum_depth": (
                        blast_radius.maximum_depth
                    ),
                    "correlation.count": (
                        dependency_correlations
                    ),
                },
            )
        )

    return tuple(
        sorted(
            output,
            key=lambda item: (
                -item.score,
                item.resource_id,
            ),
        )[
            :policy.maximum_origins
        ]
    )


# ---------------------------------------------------------------------------
# Impact classification
# ---------------------------------------------------------------------------

def classify_impacts(
    graph: TopologyGraph,
    health: HealthResult,
    origin: FaultOriginCandidate,
    *,
    policy: TopologyPolicy | None = None,
) -> tuple[
    TopologyImpact,
    ...
]:
    """Classify resources affected by one probable origin."""

    policy = (
        policy
        or TopologyPolicy()
    )

    health_by_resource = {
        item.resource_id:
            item
        for item
        in health.resources
    }

    origin_health = health_by_resource.get(
        origin.resource_id
    )

    impacts: list[
        TopologyImpact
    ] = []

    origin_path = TopologyPath(
        resource_ids=(
            origin.resource_id,
        ),
        semantics=(),
    )

    impacts.append(
        TopologyImpact(
            resource_id=(
                origin.resource_id
            ),
            impact_type=(
                TopologyImpactType.ORIGIN
            ),
            health=(
                origin_health.health
                if origin_health
                else origin.health
            ),
            confidence=(
                origin.confidence
            ),
            distance=0,
            path=origin_path,
            origin_resource_id=(
                origin.resource_id
            ),
            reason=(
                "Resource is a ranked probable "
                "fault-origin candidate."
            ),
        )
    )

    blast_radius = calculate_blast_radius(
        graph,
        origin.resource_id,
        policy=policy,
    )

    for path in blast_radius.paths:
        affected_id = (
            path.resource_ids[
                -1
            ]
        )

        affected_health = (
            health_by_resource.get(
                affected_id
            )
        )

        if affected_health is None:
            health_state = (
                OperationalHealth.UNKNOWN
            )

        else:
            health_state = (
                affected_health.health
            )

        if path.depth == 1:
            impact_type = (
                TopologyImpactType.DIRECTLY_AFFECTED
            )

            confidence = (
                TelemetryConfidence.HIGH
                if health_state
                in {
                    OperationalHealth.DEGRADED,
                    OperationalHealth.UNHEALTHY,
                    OperationalHealth.CRITICAL,
                }
                else TelemetryConfidence.MEDIUM
            )

        else:
            impact_type = (
                TopologyImpactType.TRANSITIVELY_AFFECTED
            )

            confidence = (
                TelemetryConfidence.MEDIUM
                if health_state
                in {
                    OperationalHealth.DEGRADED,
                    OperationalHealth.UNHEALTHY,
                    OperationalHealth.CRITICAL,
                }
                else TelemetryConfidence.LOW
            )

        impacts.append(
            TopologyImpact(
                resource_id=affected_id,
                impact_type=impact_type,
                health=health_state,
                confidence=confidence,
                distance=path.depth,
                path=path,
                origin_resource_id=(
                    origin.resource_id
                ),
                reason=(
                    f"Resource is {path.depth} dependency "
                    "edge(s) upstream of the probable origin."
                ),
                attributes={
                    "topology.path_semantics": (
                        path.semantics
                    ),
                },
            )
        )

    return tuple(
        sorted(
            impacts,
            key=lambda item: (
                item.distance,
                item.resource_id,
            ),
        )
    )


# ---------------------------------------------------------------------------
# Analysis output
# ---------------------------------------------------------------------------

@dataclass(
    frozen=True,
    slots=True,
    kw_only=True,
)
class TopologyAnalysis:
    """Output of one topology analysis pass."""

    graph: TopologyGraph

    fault_origins: tuple[
        FaultOriginCandidate,
        ...
    ] = ()

    impacts: tuple[
        TopologyImpact,
        ...
    ] = ()

    blast_radii: tuple[
        BlastRadius,
        ...
    ] = ()

    generated_at: datetime = field(
        default_factory=utc_now
    )

    attributes: Mapping[str, Any] = field(
        default_factory=lambda: MappingProxyType({})
    )

    def __post_init__(self) -> None:
        object.__setattr__(
            self,
            "fault_origins",
            tuple(
                self.fault_origins
            ),
        )

        object.__setattr__(
            self,
            "impacts",
            tuple(
                self.impacts
            ),
        )

        object.__setattr__(
            self,
            "blast_radii",
            tuple(
                self.blast_radii
            ),
        )

        object.__setattr__(
            self,
            "generated_at",
            _as_utc(
                "generated_at",
                self.generated_at,
            ),
        )

        object.__setattr__(
            self,
            "attributes",
            _freeze_mapping(
                self.attributes
            ),
        )

    def summary(
        self,
    ) -> dict[str, Any]:
        """Return safe topology-analysis summary."""

        providers = Counter(
            resource.provider
            for resource
            in self.graph.resources.values()
        )

        impact_types = Counter(
            item.impact_type.value
            for item
            in self.impacts
        )

        return {
            "resource_count": len(
                self.graph.resources
            ),
            "edge_count": len(
                self.graph.edges
            ),
            "fault_origin_count": len(
                self.fault_origins
            ),
            "impact_count": len(
                self.impacts
            ),
            "providers": dict(
                sorted(
                    providers.items()
                )
            ),
            "impacts": dict(
                sorted(
                    impact_types.items()
                )
            ),
            "generated_at": (
                self.generated_at.isoformat()
            ),
        }


# ---------------------------------------------------------------------------
# Pipeline
# ---------------------------------------------------------------------------

def analyze_topology(
    result: NormalizationPipelineResult,
    health: HealthResult,
    *,
    correlations: Sequence[
        TelemetryCorrelation
    ] = (),
    policy: TopologyPolicy | None = None,
) -> TopologyAnalysis:
    """Build topology and analyze fault origins and impact."""

    policy = (
        policy
        or TopologyPolicy()
    )

    graph = build_topology(
        result,
        policy=policy,
    )

    origins = rank_fault_origins(
        graph,
        health,
        correlations=correlations,
        policy=policy,
    )

    impacts: list[
        TopologyImpact
    ] = []

    blast_radii: list[
        BlastRadius
    ] = []

    for origin in origins:
        radius = calculate_blast_radius(
            graph,
            origin.resource_id,
            policy=policy,
        )

        blast_radii.append(
            radius
        )

        impacts.extend(
            classify_impacts(
                graph,
                health,
                origin,
                policy=policy,
            )
        )

    # The same resource may appear in several candidate-origin analyses.
    # Preserve the impact with the strongest confidence, then shortest path.
    confidence_rank = {
        TelemetryConfidence.VERY_LOW: 0,
        TelemetryConfidence.LOW: 1,
        TelemetryConfidence.MEDIUM: 2,
        TelemetryConfidence.HIGH: 3,
        TelemetryConfidence.VERY_HIGH: 4,
    }

    selected_impacts: dict[
        tuple[
            str,
            str,
        ],
        TopologyImpact,
    ] = {}

    for impact in impacts:
        key = (
            impact.origin_resource_id,
            impact.resource_id,
        )

        existing = selected_impacts.get(
            key
        )

        if existing is None:
            selected_impacts[
                key
            ] = impact

            continue

        if (
            confidence_rank[
                impact.confidence
            ]
            > confidence_rank[
                existing.confidence
            ]
            or (
                impact.confidence
                == existing.confidence
                and impact.distance
                < existing.distance
            )
        ):
            selected_impacts[
                key
            ] = impact

    return TopologyAnalysis(
        graph=graph,
        fault_origins=origins,
        impacts=tuple(
            sorted(
                selected_impacts.values(),
                key=lambda item: (
                    item.origin_resource_id,
                    item.distance,
                    item.resource_id,
                ),
            )
        ),
        blast_radii=tuple(
            blast_radii
        ),
        attributes={
            "relationship_count": len(
                result.relationships
            ),
            "health_resource_count": len(
                health.resources
            ),
            "correlation_count": len(
                correlations
            ),
        },
    )


# ---------------------------------------------------------------------------
# Query helpers
# ---------------------------------------------------------------------------

def impacts_for_origin(
    analysis: TopologyAnalysis,
    origin_resource_id: str,
) -> tuple[
    TopologyImpact,
    ...
]:
    """Return impacts associated with a fault origin."""

    return tuple(
        item
        for item
        in analysis.impacts
        if item.origin_resource_id
        == origin_resource_id
    )


def origins_for_resource(
    analysis: TopologyAnalysis,
    resource_id: str,
) -> tuple[
    FaultOriginCandidate,
    ...
]:
    """Return probable origins whose blast radius includes resource."""

    origin_ids = {
        impact.origin_resource_id
        for impact
        in analysis.impacts
        if impact.resource_id
        == resource_id
    }

    return tuple(
        origin
        for origin
        in analysis.fault_origins
        if origin.resource_id
        in origin_ids
    )


def downstream_dependencies(
    graph: TopologyGraph,
    resource_id: str,
    *,
    maximum_depth: int = 5,
) -> tuple[
    TopologyPath,
    ...
]:
    """Return paths from a resource to its downstream dependencies."""

    paths: list[
        TopologyPath
    ] = []

    queue: deque[
        tuple[
            str,
            tuple[str, ...],
            tuple[str, ...],
        ]
    ] = deque(
        [
            (
                resource_id,
                (
                    resource_id,
                ),
                (),
            )
        ]
    )

    best_depth: dict[
        str,
        int,
    ] = {
        resource_id: 0,
    }

    while queue:
        current, resources, semantics = (
            queue.popleft()
        )

        depth = len(
            semantics
        )

        if depth >= maximum_depth:
            continue

        for edge in graph.dependencies(
            current
        ):
            target = (
                edge.downstream_resource_id
            )

            next_depth = (
                depth + 1
            )

            if (
                target
                in best_depth
                and best_depth[
                    target
                ]
                <= next_depth
            ):
                continue

            best_depth[
                target
            ] = next_depth

            next_resources = (
                *resources,
                target,
            )

            next_semantics = (
                *semantics,
                edge.semantic,
            )

            paths.append(
                TopologyPath(
                    resource_ids=(
                        next_resources
                    ),
                    semantics=(
                        next_semantics
                    ),
                )
            )

            queue.append(
                (
                    target,
                    next_resources,
                    next_semantics,
                )
            )

    return tuple(
        paths
    )


# ---------------------------------------------------------------------------
# Public API
# ---------------------------------------------------------------------------

__all__ = [
    "DEFAULT_RELATIONSHIP_DIRECTIONS",
    "BlastRadius",
    "FaultOriginCandidate",
    "TopologyAnalysis",
    "TopologyDirection",
    "TopologyEdge",
    "TopologyGraph",
    "TopologyImpact",
    "TopologyImpactType",
    "TopologyPath",
    "TopologyPolicy",
    "TopologyResource",
    "analyze_topology",
    "build_topology",
    "calculate_blast_radius",
    "classify_impacts",
    "dependency_path",
    "dependent_paths",
    "downstream_dependencies",
    "impacts_for_origin",
    "origins_for_resource",
    "rank_fault_origins",
    "utc_now",
]
