"""
Relationship intelligence for the OSHA cloud collector.

This module operates on normalized cloud topology after discovery.

Responsibilities:

- define relationship semantics
- validate allowed relationship structures
- classify dependency and containment relationships
- query direct and transitive relationships
- calculate dependency paths
- calculate upstream dependencies
- calculate downstream/blast-radius candidates
- find shortest paths between resources
- discover common dependencies
- group relationships by type
- identify highly connected resources
- produce relationship statistics
- expose visualization-friendly relationship information

Provider-specific relationship discovery belongs under providers/*.

Raw relationship collection and graph assembly belong in topology.py.

This module focuses on understanding and querying relationships already
present in the normalized topology graph.
"""

from __future__ import annotations

from collections import Counter, defaultdict, deque
from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass, field
from enum import StrEnum
from types import MappingProxyType
from typing import Any

from ..core.models import (
    CloudRelationship,
    CloudResource,
    HealthStatus,
    RelationshipType,
    ResourceKind,
)
from .topology import (
    TopologyGraph,
    TopologySnapshot,
    TraversalDirection,
)


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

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
# Relationship categories
# ---------------------------------------------------------------------------

class RelationshipCategory(StrEnum):
    """Higher-level meaning assigned to relationship types."""

    OWNERSHIP = "ownership"

    PLACEMENT = "placement"

    NETWORK = "network"

    DEPENDENCY = "dependency"

    STORAGE = "storage"

    DATA = "data"

    SECURITY = "security"

    MEMBERSHIP = "membership"

    MANAGEMENT = "management"

    TRAFFIC = "traffic"

    UNKNOWN = "unknown"


# ---------------------------------------------------------------------------
# Relationship strength
# ---------------------------------------------------------------------------

class RelationshipStrength(StrEnum):
    """
    Operational strength of a relationship.

    HARD:
        The source is expected to depend strongly on the target.

    SOFT:
        The relationship matters operationally but does not necessarily make
        the source unavailable if the target disappears.

    INFORMATIONAL:
        The relationship primarily provides topology/context.
    """

    HARD = "hard"

    SOFT = "soft"

    INFORMATIONAL = "informational"


# ---------------------------------------------------------------------------
# Impact level
# ---------------------------------------------------------------------------

class ImpactLevel(StrEnum):
    """Approximate relationship-based impact level."""

    NONE = "none"

    LOW = "low"

    MEDIUM = "medium"

    HIGH = "high"

    CRITICAL = "critical"


# ---------------------------------------------------------------------------
# Relationship semantics
# ---------------------------------------------------------------------------

@dataclass(
    frozen=True,
    slots=True,
    kw_only=True,
)
class RelationshipSemantics:
    """
    Semantic definition for one normalized relationship type.
    """

    relationship: RelationshipType

    category: RelationshipCategory

    strength: RelationshipStrength

    dependency_direction: TraversalDirection | None = None

    transitive: bool = False

    symmetric: bool = False

    description: str = ""

    metadata: Mapping[str, Any] = field(
        default_factory=lambda: MappingProxyType({})
    )

    def __post_init__(self) -> None:
        if self.description:
            object.__setattr__(
                self,
                "description",
                _require_text(
                    "description",
                    self.description,
                ),
            )

        object.__setattr__(
            self,
            "metadata",
            _freeze_mapping(
                self.metadata
            ),
        )


# ---------------------------------------------------------------------------
# Default semantic registry
# ---------------------------------------------------------------------------

DEFAULT_RELATIONSHIP_SEMANTICS: Mapping[
    RelationshipType,
    RelationshipSemantics,
] = MappingProxyType(
    {
        RelationshipType.CONTAINS: (
            RelationshipSemantics(
                relationship=(
                    RelationshipType.CONTAINS
                ),
                category=(
                    RelationshipCategory.OWNERSHIP
                ),
                strength=(
                    RelationshipStrength.INFORMATIONAL
                ),
                transitive=True,
                description=(
                    "Source logically contains target."
                ),
            )
        ),

        RelationshipType.BELONGS_TO: (
            RelationshipSemantics(
                relationship=(
                    RelationshipType.BELONGS_TO
                ),
                category=(
                    RelationshipCategory.PLACEMENT
                ),
                strength=(
                    RelationshipStrength.INFORMATIONAL
                ),
                transitive=True,
                description=(
                    "Source belongs to target scope."
                ),
            )
        ),

        RelationshipType.RUNS_ON: (
            RelationshipSemantics(
                relationship=(
                    RelationshipType.RUNS_ON
                ),
                category=(
                    RelationshipCategory.PLACEMENT
                ),
                strength=(
                    RelationshipStrength.HARD
                ),
                dependency_direction=(
                    TraversalDirection.OUTGOING
                ),
                description=(
                    "Source executes on target."
                ),
            )
        ),

        RelationshipType.HOSTS: (
            RelationshipSemantics(
                relationship=(
                    RelationshipType.HOSTS
                ),
                category=(
                    RelationshipCategory.PLACEMENT
                ),
                strength=(
                    RelationshipStrength.INFORMATIONAL
                ),
                dependency_direction=(
                    TraversalDirection.INCOMING
                ),
                description=(
                    "Source hosts target."
                ),
            )
        ),

        RelationshipType.CONNECTED_TO: (
            RelationshipSemantics(
                relationship=(
                    RelationshipType.CONNECTED_TO
                ),
                category=(
                    RelationshipCategory.NETWORK
                ),
                strength=(
                    RelationshipStrength.SOFT
                ),
                symmetric=True,
                description=(
                    "Resources have network or "
                    "logical connectivity."
                ),
            )
        ),

        RelationshipType.COMMUNICATES_WITH: (
            RelationshipSemantics(
                relationship=(
                    RelationshipType.COMMUNICATES_WITH
                ),
                category=(
                    RelationshipCategory.TRAFFIC
                ),
                strength=(
                    RelationshipStrength.SOFT
                ),
                symmetric=True,
                description=(
                    "Resources exchange traffic."
                ),
            )
        ),

        RelationshipType.DEPENDS_ON: (
            RelationshipSemantics(
                relationship=(
                    RelationshipType.DEPENDS_ON
                ),
                category=(
                    RelationshipCategory.DEPENDENCY
                ),
                strength=(
                    RelationshipStrength.HARD
                ),
                dependency_direction=(
                    TraversalDirection.OUTGOING
                ),
                transitive=True,
                description=(
                    "Source depends on target."
                ),
            )
        ),

        RelationshipType.ATTACHED_TO: (
            RelationshipSemantics(
                relationship=(
                    RelationshipType.ATTACHED_TO
                ),
                category=(
                    RelationshipCategory.STORAGE
                ),
                strength=(
                    RelationshipStrength.HARD
                ),
                dependency_direction=(
                    TraversalDirection.OUTGOING
                ),
                description=(
                    "Source is attached to target."
                ),
            )
        ),

        RelationshipType.ROUTES_TO: (
            RelationshipSemantics(
                relationship=(
                    RelationshipType.ROUTES_TO
                ),
                category=(
                    RelationshipCategory.NETWORK
                ),
                strength=(
                    RelationshipStrength.SOFT
                ),
                dependency_direction=(
                    TraversalDirection.OUTGOING
                ),
                description=(
                    "Source routes traffic to target."
                ),
            )
        ),

        RelationshipType.EXPOSES: (
            RelationshipSemantics(
                relationship=(
                    RelationshipType.EXPOSES
                ),
                category=(
                    RelationshipCategory.NETWORK
                ),
                strength=(
                    RelationshipStrength.SOFT
                ),
                description=(
                    "Source exposes target."
                ),
            )
        ),

        RelationshipType.LOAD_BALANCES: (
            RelationshipSemantics(
                relationship=(
                    RelationshipType.LOAD_BALANCES
                ),
                category=(
                    RelationshipCategory.TRAFFIC
                ),
                strength=(
                    RelationshipStrength.SOFT
                ),
                description=(
                    "Source distributes traffic "
                    "to target."
                ),
            )
        ),

        RelationshipType.READS_FROM: (
            RelationshipSemantics(
                relationship=(
                    RelationshipType.READS_FROM
                ),
                category=(
                    RelationshipCategory.DATA
                ),
                strength=(
                    RelationshipStrength.HARD
                ),
                dependency_direction=(
                    TraversalDirection.OUTGOING
                ),
                description=(
                    "Source reads data from target."
                ),
            )
        ),

        RelationshipType.WRITES_TO: (
            RelationshipSemantics(
                relationship=(
                    RelationshipType.WRITES_TO
                ),
                category=(
                    RelationshipCategory.DATA
                ),
                strength=(
                    RelationshipStrength.HARD
                ),
                dependency_direction=(
                    TraversalDirection.OUTGOING
                ),
                description=(
                    "Source writes data to target."
                ),
            )
        ),

        RelationshipType.REPLICATES_TO: (
            RelationshipSemantics(
                relationship=(
                    RelationshipType.REPLICATES_TO
                ),
                category=(
                    RelationshipCategory.DATA
                ),
                strength=(
                    RelationshipStrength.SOFT
                ),
                description=(
                    "Source replicates data "
                    "to target."
                ),
            )
        ),

        RelationshipType.BACKED_BY: (
            RelationshipSemantics(
                relationship=(
                    RelationshipType.BACKED_BY
                ),
                category=(
                    RelationshipCategory.STORAGE
                ),
                strength=(
                    RelationshipStrength.HARD
                ),
                dependency_direction=(
                    TraversalDirection.OUTGOING
                ),
                description=(
                    "Source is backed by target."
                ),
            )
        ),

        RelationshipType.MEMBER_OF: (
            RelationshipSemantics(
                relationship=(
                    RelationshipType.MEMBER_OF
                ),
                category=(
                    RelationshipCategory.MEMBERSHIP
                ),
                strength=(
                    RelationshipStrength.INFORMATIONAL
                ),
                transitive=True,
                description=(
                    "Source is a member of target."
                ),
            )
        ),

        RelationshipType.MANAGED_BY: (
            RelationshipSemantics(
                relationship=(
                    RelationshipType.MANAGED_BY
                ),
                category=(
                    RelationshipCategory.MANAGEMENT
                ),
                strength=(
                    RelationshipStrength.SOFT
                ),
                dependency_direction=(
                    TraversalDirection.OUTGOING
                ),
                description=(
                    "Source is managed by target."
                ),
            )
        ),

        RelationshipType.SECURED_BY: (
            RelationshipSemantics(
                relationship=(
                    RelationshipType.SECURED_BY
                ),
                category=(
                    RelationshipCategory.SECURITY
                ),
                strength=(
                    RelationshipStrength.HARD
                ),
                dependency_direction=(
                    TraversalDirection.OUTGOING
                ),
                description=(
                    "Source security depends "
                    "on target."
                ),
            )
        ),
    }
)


# ---------------------------------------------------------------------------
# Path
# ---------------------------------------------------------------------------

@dataclass(
    frozen=True,
    slots=True,
    kw_only=True,
)
class RelationshipPath:
    """
    Ordered resource/relationship path through topology.
    """

    resources: tuple[
        CloudResource,
        ...
    ]

    relationships: tuple[
        CloudRelationship,
        ...
    ]

    def __post_init__(self) -> None:
        object.__setattr__(
            self,
            "resources",
            tuple(self.resources),
        )

        object.__setattr__(
            self,
            "relationships",
            tuple(
                self.relationships
            ),
        )

        if self.resources:
            expected_edges = (
                len(self.resources) - 1
            )

            if (
                len(self.relationships)
                != expected_edges
            ):
                raise ValueError(
                    "relationship count must be "
                    "resource count minus one"
                )

    @property
    def depth(
        self,
    ) -> int:
        """Return number of graph edges."""

        return len(
            self.relationships
        )

    @property
    def start(
        self,
    ) -> CloudResource | None:
        """Return path start."""

        if not self.resources:
            return None

        return self.resources[0]

    @property
    def end(
        self,
    ) -> CloudResource | None:
        """Return path end."""

        if not self.resources:
            return None

        return self.resources[-1]

    def to_dict(
        self,
    ) -> dict[str, Any]:
        """Return JSON-friendly path."""

        return {
            "depth": self.depth,
            "resources": [
                {
                    "id": resource.resource_id,
                    "name": (
                        resource.name
                        or resource.native_id
                    ),
                    "kind": (
                        resource.kind.value
                    ),
                    "health": (
                        resource.health.value
                    ),
                }
                for resource
                in self.resources
            ],
            "relationships": [
                {
                    "type": (
                        relationship.relationship.value
                    ),
                    "source": (
                        relationship.source.resource_id
                    ),
                    "target": (
                        relationship.target.resource_id
                    ),
                    "confidence": (
                        relationship.confidence
                    ),
                }
                for relationship
                in self.relationships
            ],
        }


# ---------------------------------------------------------------------------
# Resource relationship summary
# ---------------------------------------------------------------------------

@dataclass(
    frozen=True,
    slots=True,
    kw_only=True,
)
class ResourceRelationshipSummary:
    """Relationship summary for one resource."""

    resource: CloudResource

    incoming_count: int

    outgoing_count: int

    dependencies: tuple[
        CloudResource,
        ...
    ]

    dependents: tuple[
        CloudResource,
        ...
    ]

    relationship_types: Mapping[
        str,
        int,
    ] = field(
        default_factory=lambda: MappingProxyType({})
    )

    def __post_init__(self) -> None:
        object.__setattr__(
            self,
            "dependencies",
            tuple(
                self.dependencies
            ),
        )

        object.__setattr__(
            self,
            "dependents",
            tuple(
                self.dependents
            ),
        )

        object.__setattr__(
            self,
            "relationship_types",
            MappingProxyType(
                dict(
                    self.relationship_types
                )
            ),
        )


# ---------------------------------------------------------------------------
# Impact report
# ---------------------------------------------------------------------------

@dataclass(
    frozen=True,
    slots=True,
    kw_only=True,
)
class ImpactReport:
    """
    Relationship-based impact estimate for one resource.

    This is topology evidence, not a guarantee that every listed resource
    will fail when the source fails.
    """

    resource: CloudResource

    impacted: tuple[
        CloudResource,
        ...
    ]

    max_depth: int

    impact_level: ImpactLevel

    unhealthy_impacted: int

    critical_impacted: int

    paths: tuple[
        RelationshipPath,
        ...
    ] = ()

    def __post_init__(self) -> None:
        object.__setattr__(
            self,
            "impacted",
            tuple(self.impacted),
        )

        object.__setattr__(
            self,
            "paths",
            tuple(self.paths),
        )

    @property
    def impacted_count(
        self,
    ) -> int:
        return len(
            self.impacted
        )

    def to_dict(
        self,
    ) -> dict[str, Any]:
        """Return JSON-friendly impact report."""

        return {
            "resource_id": (
                self.resource.resource_id
            ),
            "resource_name": (
                self.resource.name
                or self.resource.native_id
            ),
            "resource_kind": (
                self.resource.kind.value
            ),
            "impact_level": (
                self.impact_level.value
            ),
            "impacted_count": (
                self.impacted_count
            ),
            "unhealthy_impacted": (
                self.unhealthy_impacted
            ),
            "critical_impacted": (
                self.critical_impacted
            ),
            "max_depth": (
                self.max_depth
            ),
            "impacted": [
                {
                    "id": resource.resource_id,
                    "name": (
                        resource.name
                        or resource.native_id
                    ),
                    "kind": (
                        resource.kind.value
                    ),
                    "health": (
                        resource.health.value
                    ),
                }
                for resource
                in self.impacted
            ],
        }


# ---------------------------------------------------------------------------
# Relationship intelligence
# ---------------------------------------------------------------------------

class RelationshipAnalyzer:
    """
    Query and reasoning helper built on TopologyGraph.
    """

    __slots__ = (
        "_graph",
        "_semantics",
    )

    def __init__(
        self,
        topology: (
            TopologySnapshot
            | TopologyGraph
        ),
        *,
        semantics: Mapping[
            RelationshipType,
            RelationshipSemantics,
        ] | None = None,
    ) -> None:
        self._graph = (
            topology
            if isinstance(
                topology,
                TopologyGraph,
            )
            else TopologyGraph(
                topology
            )
        )

        self._semantics = (
            MappingProxyType(
                dict(
                    semantics
                    or DEFAULT_RELATIONSHIP_SEMANTICS
                )
            )
        )

    @property
    def graph(
        self,
    ) -> TopologyGraph:
        """Return underlying topology graph."""

        return self._graph

    # ------------------------------------------------------------------
    # Semantics
    # ------------------------------------------------------------------

    def semantics(
        self,
        relationship: RelationshipType,
    ) -> RelationshipSemantics:
        """Return relationship semantics."""

        semantic = (
            self._semantics.get(
                relationship
            )
        )

        if semantic is not None:
            return semantic

        return RelationshipSemantics(
            relationship=relationship,
            category=(
                RelationshipCategory.UNKNOWN
            ),
            strength=(
                RelationshipStrength.INFORMATIONAL
            ),
        )

    def relationship_types_for_category(
        self,
        category: RelationshipCategory,
    ) -> tuple[
        RelationshipType,
        ...
    ]:
        """Return types belonging to a category."""

        return tuple(
            relationship
            for relationship, semantic
            in self._semantics.items()
            if semantic.category
            == category
        )

    # ------------------------------------------------------------------
    # Direct relationships
    # ------------------------------------------------------------------

    def direct_relationships(
        self,
        resource_id: str,
    ) -> tuple[
        CloudRelationship,
        ...
    ]:
        """Return all direct relationships for a resource."""

        self._graph.require_resource(
            resource_id
        )

        combined = (
            *self._graph.outgoing(
                resource_id
            ),
            *self._graph.incoming(
                resource_id
            ),
        )

        seen: set[
            tuple[
                str,
                str,
                RelationshipType,
            ]
        ] = set()

        result: list[
            CloudRelationship
        ] = []

        for relationship in combined:
            key = (
                relationship.source.resource_id,
                relationship.target.resource_id,
                relationship.relationship,
            )

            if key in seen:
                continue

            seen.add(
                key
            )

            result.append(
                relationship
            )

        return tuple(
            result
        )

    # ------------------------------------------------------------------
    # Dependencies
    # ------------------------------------------------------------------

    def direct_dependencies(
        self,
        resource_id: str,
        *,
        hard_only: bool = False,
    ) -> tuple[
        CloudResource,
        ...
    ]:
        """
        Return resources directly required by a resource.
        """

        self._graph.require_resource(
            resource_id
        )

        dependencies: dict[
            str,
            CloudResource,
        ] = {}

        for relationship in self._graph.outgoing(
            resource_id
        ):
            semantic = self.semantics(
                relationship.relationship
            )

            if (
                semantic.dependency_direction
                != TraversalDirection.OUTGOING
            ):
                continue

            if (
                hard_only
                and semantic.strength
                != RelationshipStrength.HARD
            ):
                continue

            target = (
                self._graph.resource(
                    relationship.target.resource_id
                )
            )

            if target is not None:
                dependencies[
                    target.resource_id
                ] = target

        for relationship in self._graph.incoming(
            resource_id
        ):
            semantic = self.semantics(
                relationship.relationship
            )

            if (
                semantic.dependency_direction
                != TraversalDirection.INCOMING
            ):
                continue

            if (
                hard_only
                and semantic.strength
                != RelationshipStrength.HARD
            ):
                continue

            source = (
                self._graph.resource(
                    relationship.source.resource_id
                )
            )

            if source is not None:
                dependencies[
                    source.resource_id
                ] = source

        return tuple(
            dependencies.values()
        )

    def direct_dependents(
        self,
        resource_id: str,
        *,
        hard_only: bool = False,
    ) -> tuple[
        CloudResource,
        ...
    ]:
        """
        Return resources directly dependent on the target resource.
        """

        self._graph.require_resource(
            resource_id
        )

        dependents: dict[
            str,
            CloudResource,
        ] = {}

        for relationship in self._graph.incoming(
            resource_id
        ):
            semantic = self.semantics(
                relationship.relationship
            )

            if (
                semantic.dependency_direction
                != TraversalDirection.OUTGOING
            ):
                continue

            if (
                hard_only
                and semantic.strength
                != RelationshipStrength.HARD
            ):
                continue

            source = (
                self._graph.resource(
                    relationship.source.resource_id
                )
            )

            if source is not None:
                dependents[
                    source.resource_id
                ] = source

        for relationship in self._graph.outgoing(
            resource_id
        ):
            semantic = self.semantics(
                relationship.relationship
            )

            if (
                semantic.dependency_direction
                != TraversalDirection.INCOMING
            ):
                continue

            if (
                hard_only
                and semantic.strength
                != RelationshipStrength.HARD
            ):
                continue

            target = (
                self._graph.resource(
                    relationship.target.resource_id
                )
            )

            if target is not None:
                dependents[
                    target.resource_id
                ] = target

        return tuple(
            dependents.values()
        )

    # ------------------------------------------------------------------
    # Transitive dependency traversal
    # ------------------------------------------------------------------

    def dependencies(
        self,
        resource_id: str,
        *,
        max_depth: int = 10,
        hard_only: bool = False,
    ) -> tuple[
        CloudResource,
        ...
    ]:
        """Return transitive dependency neighborhood."""

        return self._walk_dependencies(
            resource_id,
            reverse=False,
            max_depth=max_depth,
            hard_only=hard_only,
        )

    def dependents(
        self,
        resource_id: str,
        *,
        max_depth: int = 10,
        hard_only: bool = False,
    ) -> tuple[
        CloudResource,
        ...
    ]:
        """Return transitive dependent neighborhood."""

        return self._walk_dependencies(
            resource_id,
            reverse=True,
            max_depth=max_depth,
            hard_only=hard_only,
        )

    def _walk_dependencies(
        self,
        resource_id: str,
        *,
        reverse: bool,
        max_depth: int,
        hard_only: bool,
    ) -> tuple[
        CloudResource,
        ...
    ]:
        """Breadth-first dependency traversal."""

        if max_depth < 0:
            raise ValueError(
                "max_depth must not be negative"
            )

        self._graph.require_resource(
            resource_id
        )

        visited = {
            resource_id
        }

        queue: deque[
            tuple[str, int]
        ] = deque(
            (
                (
                    resource_id,
                    0,
                ),
            )
        )

        result: list[
            CloudResource
        ] = []

        while queue:
            current_id, depth = (
                queue.popleft()
            )

            if depth >= max_depth:
                continue

            neighbors = (
                self.direct_dependents(
                    current_id,
                    hard_only=hard_only,
                )
                if reverse
                else self.direct_dependencies(
                    current_id,
                    hard_only=hard_only,
                )
            )

            for resource in neighbors:
                if (
                    resource.resource_id
                    in visited
                ):
                    continue

                visited.add(
                    resource.resource_id
                )

                result.append(
                    resource
                )

                queue.append(
                    (
                        resource.resource_id,
                        depth + 1,
                    )
                )

        return tuple(
            result
        )

    # ------------------------------------------------------------------
    # Shortest path
    # ------------------------------------------------------------------

    def shortest_path(
        self,
        source_resource_id: str,
        target_resource_id: str,
        *,
        direction: TraversalDirection = (
            TraversalDirection.BOTH
        ),
        relationship_types: Sequence[
            RelationshipType
        ] | None = None,
        max_depth: int = 20,
    ) -> RelationshipPath | None:
        """
        Find an unweighted shortest path between two inventory resources.
        """

        source = (
            self._graph.require_resource(
                source_resource_id
            )
        )

        target = (
            self._graph.require_resource(
                target_resource_id
            )
        )

        if (
            source.resource_id
            == target.resource_id
        ):
            return RelationshipPath(
                resources=(source,),
                relationships=(),
            )

        allowed = (
            set(relationship_types)
            if relationship_types is not None
            else None
        )

        queue: deque[
            tuple[
                str,
                tuple[CloudResource, ...],
                tuple[CloudRelationship, ...],
                int,
            ]
        ] = deque(
            (
                (
                    source.resource_id,
                    (source,),
                    (),
                    0,
                ),
            )
        )

        visited = {
            source.resource_id
        }

        while queue:
            (
                current_id,
                resource_path,
                edge_path,
                depth,
            ) = queue.popleft()

            if depth >= max_depth:
                continue

            edges: list[
                tuple[
                    CloudRelationship,
                    str,
                ]
            ] = []

            if direction in {
                TraversalDirection.OUTGOING,
                TraversalDirection.BOTH,
            }:
                for relationship in (
                    self._graph.outgoing(
                        current_id
                    )
                ):
                    if (
                        allowed is not None
                        and relationship.relationship
                        not in allowed
                    ):
                        continue

                    edges.append(
                        (
                            relationship,
                            relationship.target.resource_id,
                        )
                    )

            if direction in {
                TraversalDirection.INCOMING,
                TraversalDirection.BOTH,
            }:
                for relationship in (
                    self._graph.incoming(
                        current_id
                    )
                ):
                    if (
                        allowed is not None
                        and relationship.relationship
                        not in allowed
                    ):
                        continue

                    edges.append(
                        (
                            relationship,
                            relationship.source.resource_id,
                        )
                    )

            for (
                relationship,
                next_id,
            ) in edges:
                if next_id in visited:
                    continue

                resource = (
                    self._graph.resource(
                        next_id
                    )
                )

                if resource is None:
                    continue

                next_resources = (
                    *resource_path,
                    resource,
                )

                next_edges = (
                    *edge_path,
                    relationship,
                )

                if next_id == target.resource_id:
                    return RelationshipPath(
                        resources=(
                            next_resources
                        ),
                        relationships=(
                            next_edges
                        ),
                    )

                visited.add(
                    next_id
                )

                queue.append(
                    (
                        next_id,
                        next_resources,
                        next_edges,
                        depth + 1,
                    )
                )

        return None

    # ------------------------------------------------------------------
    # Common dependencies
    # ------------------------------------------------------------------

    def common_dependencies(
        self,
        resource_ids: Iterable[str],
        *,
        max_depth: int = 10,
        hard_only: bool = False,
    ) -> tuple[
        CloudResource,
        ...
    ]:
        """
        Find transitive dependencies shared by all supplied resources.
        """

        resource_ids = tuple(
            resource_ids
        )

        if not resource_ids:
            return ()

        dependency_sets: list[
            set[str]
        ] = []

        for resource_id in resource_ids:
            dependencies = (
                self.dependencies(
                    resource_id,
                    max_depth=max_depth,
                    hard_only=hard_only,
                )
            )

            dependency_sets.append(
                {
                    resource.resource_id
                    for resource
                    in dependencies
                }
            )

        shared = set.intersection(
            *dependency_sets
        )

        return tuple(
            resource
            for resource_id in sorted(
                shared
            )
            if (
                resource := self._graph.resource(
                    resource_id
                )
            )
            is not None
        )

    # ------------------------------------------------------------------
    # Resource summary
    # ------------------------------------------------------------------

    def summarize_resource(
        self,
        resource_id: str,
    ) -> ResourceRelationshipSummary:
        """Return relationship summary for one resource."""

        resource = (
            self._graph.require_resource(
                resource_id
            )
        )

        incoming = (
            self._graph.incoming(
                resource_id
            )
        )

        outgoing = (
            self._graph.outgoing(
                resource_id
            )
        )

        counts = Counter(
            relationship.relationship.value
            for relationship
            in (
                *incoming,
                *outgoing,
            )
        )

        return ResourceRelationshipSummary(
            resource=resource,
            incoming_count=(
                len(incoming)
            ),
            outgoing_count=(
                len(outgoing)
            ),
            dependencies=(
                self.direct_dependencies(
                    resource_id
                )
            ),
            dependents=(
                self.direct_dependents(
                    resource_id
                )
            ),
            relationship_types=dict(
                counts
            ),
        )

    # ------------------------------------------------------------------
    # Blast radius
    # ------------------------------------------------------------------

    def impact(
        self,
        resource_id: str,
        *,
        max_depth: int = 5,
        hard_only: bool = False,
        include_paths: bool = False,
    ) -> ImpactReport:
        """
        Estimate relationship-based impact if a resource becomes unavailable.

        This is a topology-derived candidate blast radius. It does not claim
        that every dependent resource will necessarily fail.
        """

        resource = (
            self._graph.require_resource(
                resource_id
            )
        )

        impacted = (
            self.dependents(
                resource_id,
                max_depth=max_depth,
                hard_only=hard_only,
            )
        )

        unhealthy = sum(
            1
            for item in impacted
            if item.health
            in {
                HealthStatus.DEGRADED,
                HealthStatus.UNHEALTHY,
                HealthStatus.CRITICAL,
            }
        )

        critical = sum(
            1
            for item in impacted
            if item.health
            == HealthStatus.CRITICAL
        )

        impact_level = (
            self._impact_level(
                impacted
            )
        )

        paths: list[
            RelationshipPath
        ] = []

        if include_paths:
            for affected in impacted:
                path = (
                    self.shortest_path(
                        affected.resource_id,
                        resource_id,
                        direction=(
                            TraversalDirection.BOTH
                        ),
                        max_depth=max_depth,
                    )
                )

                if path is not None:
                    paths.append(
                        path
                    )

        return ImpactReport(
            resource=resource,
            impacted=impacted,
            max_depth=max_depth,
            impact_level=impact_level,
            unhealthy_impacted=unhealthy,
            critical_impacted=critical,
            paths=tuple(paths),
        )

    @staticmethod
    def _impact_level(
        impacted: Sequence[
            CloudResource
        ],
    ) -> ImpactLevel:
        """
        Return a coarse topology-derived impact level.

        This is deliberately based on relative topology characteristics,
        not a fabricated provider/SLA threshold.
        """

        if not impacted:
            return ImpactLevel.NONE

        has_critical = any(
            resource.health
            == HealthStatus.CRITICAL
            for resource
            in impacted
        )

        if has_critical:
            return ImpactLevel.CRITICAL

        has_unhealthy = any(
            resource.health
            == HealthStatus.UNHEALTHY
            for resource
            in impacted
        )

        if has_unhealthy:
            return ImpactLevel.HIGH

        has_degraded = any(
            resource.health
            == HealthStatus.DEGRADED
            for resource
            in impacted
        )

        if has_degraded:
            return ImpactLevel.MEDIUM

        return ImpactLevel.LOW

    # ------------------------------------------------------------------
    # Highly connected resources
    # ------------------------------------------------------------------

    def most_connected(
        self,
        *,
        limit: int = 20,
        kinds: Sequence[
            ResourceKind
        ] | None = None,
    ) -> tuple[
        tuple[
            CloudResource,
            int,
        ],
        ...
    ]:
        """
        Return resources ordered by direct graph degree.
        """

        if limit <= 0:
            raise ValueError(
                "limit must be greater than zero"
            )

        allowed = (
            set(kinds)
            if kinds is not None
            else None
        )

        scored: list[
            tuple[
                CloudResource,
                int,
            ]
        ] = []

        for resource in (
            self._graph.snapshot.inventory.resources
        ):
            if (
                allowed is not None
                and resource.kind
                not in allowed
            ):
                continue

            degree = (
                len(
                    self._graph.incoming(
                        resource.resource_id
                    )
                )
                + len(
                    self._graph.outgoing(
                        resource.resource_id
                    )
                )
            )

            scored.append(
                (
                    resource,
                    degree,
                )
            )

        scored.sort(
            key=lambda item: (
                -item[1],
                item[0].resource_id,
            )
        )

        return tuple(
            scored[:limit]
        )

    # ------------------------------------------------------------------
    # Global statistics
    # ------------------------------------------------------------------

    def statistics(
        self,
    ) -> dict[str, Any]:
        """Return relationship statistics."""

        snapshot = (
            self._graph.snapshot
        )

        by_type = Counter(
            relationship.relationship.value
            for relationship
            in snapshot.relationships
        )

        by_category: Counter[
            str
        ] = Counter()

        by_strength: Counter[
            str
        ] = Counter()

        for relationship in (
            snapshot.relationships
        ):
            semantic = self.semantics(
                relationship.relationship
            )

            by_category[
                semantic.category.value
            ] += 1

            by_strength[
                semantic.strength.value
            ] += 1

        return {
            "resources": (
                len(
                    snapshot.inventory.resources
                )
            ),
            "relationships": (
                len(
                    snapshot.relationships
                )
            ),
            "external_resources": (
                len(
                    snapshot.external_resources
                )
            ),
            "conflicts": (
                len(
                    snapshot.conflicts
                )
            ),
            "isolated_resources": (
                len(
                    self._graph.isolated_resources()
                )
            ),
            "root_resources": (
                len(
                    self._graph.root_resources()
                )
            ),
            "leaf_resources": (
                len(
                    self._graph.leaf_resources()
                )
            ),
            "cycles": (
                len(
                    self._graph.detect_cycles()
                )
            ),
            "by_type": dict(
                sorted(
                    by_type.items()
                )
            ),
            "by_category": dict(
                sorted(
                    by_category.items()
                )
            ),
            "by_strength": dict(
                sorted(
                    by_strength.items()
                )
            ),
        }

    # ------------------------------------------------------------------
    # Dashboard relationship data
    # ------------------------------------------------------------------

    def to_dashboard_data(
        self,
    ) -> dict[str, Any]:
        """
        Return graph information useful for the OSHA console.
        """

        connected = (
            self.most_connected(
                limit=20
            )
        )

        return {
            "graph": (
                self._graph.to_graph_data()
            ),
            "statistics": (
                self.statistics()
            ),
            "most_connected": [
                {
                    "resource_id": (
                        resource.resource_id
                    ),
                    "name": (
                        resource.name
                        or resource.native_id
                    ),
                    "kind": (
                        resource.kind.value
                    ),
                    "health": (
                        resource.health.value
                    ),
                    "degree": degree,
                }
                for (
                    resource,
                    degree,
                )
                in connected
            ],
        }


# ---------------------------------------------------------------------------
# Relationship registry
# ---------------------------------------------------------------------------

class RelationshipSemanticsRegistry:
    """
    Extensible semantic registry.

    Provider integrations or future OSHA modules can register additional
    semantics without changing RelationshipAnalyzer.
    """

    __slots__ = (
        "_items",
    )

    def __init__(
        self,
        semantics: Mapping[
            RelationshipType,
            RelationshipSemantics,
        ] | None = None,
    ) -> None:
        self._items: dict[
            RelationshipType,
            RelationshipSemantics,
        ] = dict(
            semantics
            or DEFAULT_RELATIONSHIP_SEMANTICS
        )

    def register(
        self,
        semantics: RelationshipSemantics,
        *,
        replace: bool = False,
    ) -> None:
        """Register relationship semantics."""

        if (
            semantics.relationship
            in self._items
            and not replace
        ):
            raise ValueError(
                "relationship semantics already "
                "registered: "
                f"{semantics.relationship.value}"
            )

        self._items[
            semantics.relationship
        ] = semantics

    def get(
        self,
        relationship: RelationshipType,
    ) -> RelationshipSemantics | None:
        """Return registered semantics."""

        return self._items.get(
            relationship
        )

    def require(
        self,
        relationship: RelationshipType,
    ) -> RelationshipSemantics:
        """Return semantics or raise KeyError."""

        semantics = self.get(
            relationship
        )

        if semantics is None:
            raise KeyError(
                relationship.value
            )

        return semantics

    def as_mapping(
        self,
    ) -> Mapping[
        RelationshipType,
        RelationshipSemantics,
    ]:
        """Return immutable registry mapping."""

        return MappingProxyType(
            dict(
                self._items
            )
        )


# ---------------------------------------------------------------------------
# Public API
# ---------------------------------------------------------------------------

__all__ = [
    "DEFAULT_RELATIONSHIP_SEMANTICS",
    "ImpactLevel",
    "ImpactReport",
    "RelationshipAnalyzer",
    "RelationshipCategory",
    "RelationshipPath",
    "RelationshipSemantics",
    "RelationshipSemanticsRegistry",
    "RelationshipStrength",
    "ResourceRelationshipSummary",
]
