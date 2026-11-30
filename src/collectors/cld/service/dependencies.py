"""
Cross-domain service dependency analysis for the OSHA cloud collector.

This module builds a provider-neutral dependency graph across managed
services and other cloud resources, including:

- compute resources
- databases
- storage resources
- network resources
- serverless functions
- API gateways
- queues and topics
- event buses
- streams
- workflows
- external normalized resources

It supports:

- direct dependencies
- direct dependents
- upstream traversal
- downstream traversal
- transitive dependencies
- transitive dependents
- shortest dependency paths
- all bounded dependency paths
- cycle detection
- unresolved-reference reporting
- impact-radius analysis
- canonical CloudRelationship output

Graph direction follows dependency semantics:

    dependent -> dependency

For example:

    API Gateway -> Lambda -> PostgreSQL

means the API gateway depends on the Lambda function, and the function
depends on PostgreSQL.

Impact propagation moves in the reverse direction:

    PostgreSQL failure -> Lambda impact -> API Gateway impact

This module is observational. It does not modify resources, routing,
configuration, service state, or dependencies.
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
    CloudRelationship,
    CloudResource,
    RelationshipType,
    ResourceRef,
)
from .inventory import (
    ManagedService,
    ServiceInventory,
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
# Dependency kinds
# ---------------------------------------------------------------------------

class ServiceDependencyKind(StrEnum):
    """Semantic type of a service dependency."""

    DEPENDS_ON = "depends_on"

    ROUTES_TO = "routes_to"

    READS_FROM = "reads_from"

    WRITES_TO = "writes_to"

    PUBLISHES_TO = "publishes_to"

    CONSUMES_FROM = "consumes_from"

    TRIGGERS = "triggers"

    AUTHORIZES_WITH = "authorizes_with"

    SECURED_BY = "secured_by"

    CONNECTED_TO = "connected_to"

    BACKED_BY = "backed_by"

    CALLS = "calls"

    OTHER = "other"

    UNKNOWN = "unknown"


# ---------------------------------------------------------------------------
# Dependency source
# ---------------------------------------------------------------------------

class DependencyEvidenceSource(StrEnum):
    """Origin of a dependency edge."""

    SERVICE_INVENTORY = (
        "service_inventory"
    )

    SPECIALIZED_MODEL = (
        "specialized_model"
    )

    PROVIDER_METADATA = (
        "provider_metadata"
    )

    OBSERVED_TELEMETRY = (
        "observed_telemetry"
    )

    EXPLICIT = "explicit"

    INFERRED = "inferred"


# ---------------------------------------------------------------------------
# Resolution state
# ---------------------------------------------------------------------------

class DependencyResolutionState(StrEnum):
    """Whether a dependency target was resolved."""

    RESOLVED = "resolved"

    UNRESOLVED = "unresolved"

    EXTERNAL = "external"


# ---------------------------------------------------------------------------
# Impact level
# ---------------------------------------------------------------------------

class DependencyImpactLevel(StrEnum):
    """Approximate dependency impact level."""

    DIRECT = "direct"

    HIGH = "high"

    MEDIUM = "medium"

    LOW = "low"

    UNKNOWN = "unknown"


# ---------------------------------------------------------------------------
# Dependency edge
# ---------------------------------------------------------------------------

@dataclass(
    frozen=True,
    slots=True,
    kw_only=True,
)
class ServiceDependency:
    """
    Directed dependency edge.

    source is the dependent resource.
    target is the resource it depends on.
    """

    source: ResourceRef

    target: ResourceRef

    kind: ServiceDependencyKind = (
        ServiceDependencyKind.DEPENDS_ON
    )

    evidence_source: DependencyEvidenceSource = (
        DependencyEvidenceSource.EXPLICIT
    )

    confidence: float = 1.0

    required: bool | None = None

    observed_at: datetime = field(
        default_factory=utc_now
    )

    evidence: tuple[str, ...] = ()

    attributes: Mapping[str, Any] = field(
        default_factory=lambda: MappingProxyType({})
    )

    def __post_init__(self) -> None:
        if (
            self.source.resource_id
            == self.target.resource_id
        ):
            raise ValueError(
                "dependency source and target "
                "must be different resources"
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
            "evidence",
            tuple(
                _require_text(
                    "evidence",
                    item,
                )
                for item
                in self.evidence
            ),
        )

        object.__setattr__(
            self,
            "attributes",
            _freeze_mapping(
                self.attributes
            ),
        )

    def to_relationship(
        self,
    ) -> CloudRelationship:
        """Convert dependency into canonical cloud relationship."""

        relationship = (
            RelationshipType.DEPENDS_ON
        )

        # Use specialized relationship types when they exist in the core
        # model. Fallback to DEPENDS_ON preserves compatibility.
        relationship_names = {
            ServiceDependencyKind.ROUTES_TO:
                "ROUTES_TO",
            ServiceDependencyKind.PUBLISHES_TO:
                "PUBLISHES_TO",
            ServiceDependencyKind.CONSUMES_FROM:
                "CONSUMES_FROM",
            ServiceDependencyKind.TRIGGERS:
                "TRIGGERS",
            ServiceDependencyKind.SECURED_BY:
                "SECURED_BY",
            ServiceDependencyKind.CONNECTED_TO:
                "CONNECTED_TO",
            ServiceDependencyKind.BACKED_BY:
                "BACKED_BY",
        }

        relationship_name = (
            relationship_names.get(
                self.kind
            )
        )

        if (
            relationship_name is not None
            and hasattr(
                RelationshipType,
                relationship_name,
            )
        ):
            relationship = getattr(
                RelationshipType,
                relationship_name,
            )

        return CloudRelationship(
            source=self.source,
            target=self.target,
            relationship=relationship,
            confidence=self.confidence,
            evidence=(
                self.evidence
                or (
                    "normalized service "
                    "dependency",
                )
            ),
            attributes={
                **dict(
                    self.attributes
                ),
                "service.dependency.kind": (
                    self.kind.value
                ),
                "service.dependency.required": (
                    self.required
                ),
                "service.dependency.evidence_source": (
                    self.evidence_source.value
                ),
            },
        )


# ---------------------------------------------------------------------------
# Unresolved dependency
# ---------------------------------------------------------------------------

@dataclass(
    frozen=True,
    slots=True,
    kw_only=True,
)
class UnresolvedDependency:
    """Dependency reference that could not be resolved."""

    source: ResourceRef

    target_identifier: str

    kind: ServiceDependencyKind

    evidence_source: DependencyEvidenceSource

    reason: str

    attributes: Mapping[str, Any] = field(
        default_factory=lambda: MappingProxyType({})
    )

    def __post_init__(self) -> None:
        object.__setattr__(
            self,
            "target_identifier",
            _require_text(
                "target_identifier",
                self.target_identifier,
            ),
        )

        object.__setattr__(
            self,
            "reason",
            _require_text(
                "reason",
                self.reason,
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
# Dependency path
# ---------------------------------------------------------------------------

@dataclass(
    frozen=True,
    slots=True,
    kw_only=True,
)
class DependencyPath:
    """Ordered resource and edge sequence through the dependency graph."""

    resources: tuple[
        ResourceRef,
        ...
    ]

    dependencies: tuple[
        ServiceDependency,
        ...
    ]

    def __post_init__(self) -> None:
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

        if not self.resources:
            raise ValueError(
                "dependency path must contain "
                "at least one resource"
            )

        if (
            len(
                self.dependencies
            )
            != len(
                self.resources
            ) - 1
        ):
            raise ValueError(
                "dependency path edge count must "
                "be one less than resource count"
            )

    @property
    def depth(
        self,
    ) -> int:
        """Return number of dependency edges."""

        return len(
            self.dependencies
        )

    @property
    def confidence(
        self,
    ) -> float:
        """Return minimum confidence across the path."""

        if not self.dependencies:
            return 1.0

        return min(
            dependency.confidence
            for dependency
            in self.dependencies
        )


# ---------------------------------------------------------------------------
# Impacted resource
# ---------------------------------------------------------------------------

@dataclass(
    frozen=True,
    slots=True,
    kw_only=True,
)
class ImpactedResource:
    """Resource potentially affected by another dependency's failure."""

    resource: ResourceRef

    distance: int

    impact: DependencyImpactLevel

    paths: tuple[
        DependencyPath,
        ...
    ] = ()

    attributes: Mapping[str, Any] = field(
        default_factory=lambda: MappingProxyType({})
    )

    def __post_init__(self) -> None:
        if self.distance <= 0:
            raise ValueError(
                "distance must be greater "
                "than zero"
            )

        object.__setattr__(
            self,
            "paths",
            tuple(
                self.paths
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
# Impact report
# ---------------------------------------------------------------------------

@dataclass(
    frozen=True,
    slots=True,
    kw_only=True,
)
class DependencyImpactReport:
    """Potential impact radius for a failed/degraded resource."""

    source: ResourceRef

    impacted: tuple[
        ImpactedResource,
        ...
    ]

    evaluated_at: datetime = field(
        default_factory=utc_now
    )

    max_depth: int = 0

    def __post_init__(self) -> None:
        object.__setattr__(
            self,
            "impacted",
            tuple(
                self.impacted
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

    def summary(
        self,
    ) -> dict[str, Any]:
        """Return impact-radius summary."""

        levels = Counter(
            item.impact.value
            for item
            in self.impacted
        )

        kinds = Counter(
            item.resource.kind.value
            for item
            in self.impacted
        )

        return {
            "source_resource_id": (
                self.source.resource_id
            ),
            "impacted_resource_count": (
                len(
                    self.impacted
                )
            ),
            "maximum_distance": max(
                (
                    item.distance
                    for item
                    in self.impacted
                ),
                default=0,
            ),
            "by_impact": dict(
                sorted(
                    levels.items()
                )
            ),
            "by_resource_kind": dict(
                sorted(
                    kinds.items()
                )
            ),
            "evaluated_at": (
                self.evaluated_at.isoformat()
            ),
        }


# ---------------------------------------------------------------------------
# Dependency graph
# ---------------------------------------------------------------------------

@dataclass(
    frozen=True,
    slots=True,
    kw_only=True,
)
class ServiceDependencyGraph:
    """Immutable cross-domain dependency graph."""

    resources: tuple[
        ResourceRef,
        ...
    ]

    dependencies: tuple[
        ServiceDependency,
        ...
    ]

    unresolved: tuple[
        UnresolvedDependency,
        ...
    ] = ()

    built_at: datetime = field(
        default_factory=utc_now
    )

    metadata: Mapping[str, Any] = field(
        default_factory=lambda: MappingProxyType({})
    )

    def __post_init__(self) -> None:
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
            "unresolved",
            tuple(
                self.unresolved
            ),
        )

        object.__setattr__(
            self,
            "built_at",
            _as_utc(
                "built_at",
                self.built_at,
            ),
        )

        object.__setattr__(
            self,
            "metadata",
            _freeze_mapping(
                self.metadata
            ),
        )

    @property
    def relationships(
        self,
    ) -> tuple[
        CloudRelationship,
        ...
    ]:
        """Return canonical relationships."""

        return tuple(
            dependency.to_relationship()
            for dependency
            in self.dependencies
        )

    def summary(
        self,
    ) -> dict[str, Any]:
        """Return graph summary."""

        kinds = Counter(
            dependency.kind.value
            for dependency
            in self.dependencies
        )

        evidence = Counter(
            dependency.evidence_source.value
            for dependency
            in self.dependencies
        )

        return {
            "resource_count": (
                len(
                    self.resources
                )
            ),
            "dependency_count": (
                len(
                    self.dependencies
                )
            ),
            "unresolved_dependency_count": (
                len(
                    self.unresolved
                )
            ),
            "by_dependency_kind": dict(
                sorted(
                    kinds.items()
                )
            ),
            "by_evidence_source": dict(
                sorted(
                    evidence.items()
                )
            ),
            "built_at": (
                self.built_at.isoformat()
            ),
        }


# ---------------------------------------------------------------------------
# Graph builder
# ---------------------------------------------------------------------------

class ServiceDependencyBuilder:
    """Build cross-domain dependency graph."""

    __slots__ = (
        "_resources",
        "_native",
        "_dependencies",
        "_unresolved",
        "_metadata",
    )

    def __init__(
        self,
        *,
        resources: Iterable[
            CloudResource
        ] = (),
        metadata: Mapping[str, Any] | None = None,
    ) -> None:
        self._resources: dict[
            str,
            CloudResource,
        ] = {}

        self._native: dict[
            str,
            CloudResource,
        ] = {}

        self._dependencies: dict[
            tuple[
                str,
                str,
                ServiceDependencyKind,
            ],
            ServiceDependency,
        ] = {}

        self._unresolved: list[
            UnresolvedDependency
        ] = []

        self._metadata = dict(
            metadata
            or {}
        )

        self.add_resources(
            resources
        )

    # ------------------------------------------------------------------
    # Resources
    # ------------------------------------------------------------------

    def add_resource(
        self,
        resource: CloudResource,
    ) -> ServiceDependencyBuilder:
        """Register a graph resource."""

        self._resources[
            resource.resource_id
        ] = resource

        self._native[
            resource.native_id
        ] = resource

        return self

    def add_resources(
        self,
        resources: Iterable[
            CloudResource
        ],
    ) -> ServiceDependencyBuilder:
        """Register several graph resources."""

        for resource in resources:
            self.add_resource(
                resource
            )

        return self

    def add_service_inventory(
        self,
        inventory: ServiceInventory,
    ) -> ServiceDependencyBuilder:
        """Register services and their declared dependency references."""

        self.add_resources(
            inventory.resources
        )

        for service in (
            inventory.services
        ):
            self._add_service_dependencies(
                service
            )

        return self

    # ------------------------------------------------------------------
    # Explicit dependency
    # ------------------------------------------------------------------

    def add_dependency(
        self,
        dependency: ServiceDependency,
        *,
        replace: bool = False,
    ) -> ServiceDependencyBuilder:
        """Add one already-resolved dependency."""

        key = (
            dependency.source.resource_id,
            dependency.target.resource_id,
            dependency.kind,
        )

        if (
            key in self._dependencies
            and not replace
        ):
            existing = (
                self._dependencies[
                    key
                ]
            )

            # Preserve the strongest duplicate observation.
            if (
                dependency.confidence
                > existing.confidence
            ):
                self._dependencies[
                    key
                ] = dependency

            return self

        self._dependencies[
            key
        ] = dependency

        return self

    def reference(
        self,
        *,
        source: ResourceRef,
        target_identifier: str,
        kind: ServiceDependencyKind = (
            ServiceDependencyKind.DEPENDS_ON
        ),
        evidence_source: DependencyEvidenceSource = (
            DependencyEvidenceSource.EXPLICIT
        ),
        confidence: float = 1.0,
        required: bool | None = None,
        evidence: Sequence[str] = (),
        attributes: Mapping[
            str,
            Any
        ] | None = None,
    ) -> ServiceDependencyBuilder:
        """Resolve a dependency target and add the edge."""

        target_identifier = (
            _require_text(
                "target_identifier",
                target_identifier,
            )
        )

        target = self._resolve(
            target_identifier
        )

        if target is None:
            self._unresolved.append(
                UnresolvedDependency(
                    source=source,
                    target_identifier=(
                        target_identifier
                    ),
                    kind=kind,
                    evidence_source=(
                        evidence_source
                    ),
                    reason=(
                        "dependency target was not "
                        "present in registered resources"
                    ),
                    attributes=(
                        attributes
                        or {}
                    ),
                )
            )

            return self

        self.add_dependency(
            ServiceDependency(
                source=source,
                target=target.ref,
                kind=kind,
                evidence_source=(
                    evidence_source
                ),
                confidence=confidence,
                required=required,
                evidence=tuple(
                    evidence
                ),
                attributes=(
                    attributes
                    or {}
                ),
            )
        )

        return self

    # ------------------------------------------------------------------
    # Service inventory references
    # ------------------------------------------------------------------

    def _add_service_dependencies(
        self,
        service: ManagedService,
    ) -> None:
        """Translate ManagedService references into dependency edges."""

        source = (
            service.resource.ref
        )

        for target in (
            service.dependency_resource_ids
        ):
            self.reference(
                source=source,
                target_identifier=target,
                kind=(
                    ServiceDependencyKind.DEPENDS_ON
                ),
                evidence_source=(
                    DependencyEvidenceSource.SERVICE_INVENTORY
                ),
                evidence=(
                    "managed service declares "
                    "dependency resource",
                ),
            )

        for target in (
            service.target_resource_ids
        ):
            self.reference(
                source=source,
                target_identifier=target,
                kind=(
                    ServiceDependencyKind.ROUTES_TO
                ),
                evidence_source=(
                    DependencyEvidenceSource.SERVICE_INVENTORY
                ),
                evidence=(
                    "managed service declares "
                    "target resource",
                ),
            )

        for target in (
            service.network_resource_ids
        ):
            self.reference(
                source=source,
                target_identifier=target,
                kind=(
                    ServiceDependencyKind.CONNECTED_TO
                ),
                evidence_source=(
                    DependencyEvidenceSource.SERVICE_INVENTORY
                ),
                evidence=(
                    "managed service references "
                    "network resource",
                ),
            )

        for target in (
            service.security_resource_ids
        ):
            self.reference(
                source=source,
                target_identifier=target,
                kind=(
                    ServiceDependencyKind.SECURED_BY
                ),
                evidence_source=(
                    DependencyEvidenceSource.SERVICE_INVENTORY
                ),
                evidence=(
                    "managed service references "
                    "security resource",
                ),
            )

        messaging = (
            service.messaging
        )

        if (
            messaging is not None
            and messaging.dead_letter_resource_id
            is not None
        ):
            self.reference(
                source=source,
                target_identifier=(
                    messaging.dead_letter_resource_id
                ),
                kind=(
                    ServiceDependencyKind.ROUTES_TO
                ),
                evidence_source=(
                    DependencyEvidenceSource.SERVICE_INVENTORY
                ),
                evidence=(
                    "messaging service references "
                    "dead-letter destination",
                ),
                attributes={
                    "service.route.type": (
                        "dead_letter"
                    ),
                },
            )

    # ------------------------------------------------------------------
    # Resolve resource
    # ------------------------------------------------------------------

    def _resolve(
        self,
        identifier: str,
    ) -> CloudResource | None:
        """Resolve canonical or provider-native resource ID."""

        return (
            self._resources.get(
                identifier
            )
            or self._native.get(
                identifier
            )
        )

    # ------------------------------------------------------------------
    # Existing relationships
    # ------------------------------------------------------------------

    def add_relationships(
        self,
        relationships: Iterable[
            CloudRelationship
        ],
        *,
        evidence_source: DependencyEvidenceSource = (
            DependencyEvidenceSource.SPECIALIZED_MODEL
        ),
    ) -> ServiceDependencyBuilder:
        """Import canonical relationships into the dependency graph."""

        for relationship in (
            relationships
        ):
            kind = (
                self._kind_from_relationship(
                    relationship.relationship
                )
            )

            self.add_dependency(
                ServiceDependency(
                    source=(
                        relationship.source
                    ),
                    target=(
                        relationship.target
                    ),
                    kind=kind,
                    evidence_source=(
                        evidence_source
                    ),
                    confidence=(
                        relationship.confidence
                    ),
                    evidence=(
                        relationship.evidence
                    ),
                    attributes=(
                        relationship.attributes
                    ),
                )
            )

        return self

    @staticmethod
    def _kind_from_relationship(
        relationship: RelationshipType,
    ) -> ServiceDependencyKind:
        """Map shared relationship type to dependency semantics."""

        mapping = {
            "depends_on":
                ServiceDependencyKind.DEPENDS_ON,
            "routes_to":
                ServiceDependencyKind.ROUTES_TO,
            "publishes_to":
                ServiceDependencyKind.PUBLISHES_TO,
            "consumes_from":
                ServiceDependencyKind.CONSUMES_FROM,
            "triggers":
                ServiceDependencyKind.TRIGGERS,
            "secured_by":
                ServiceDependencyKind.SECURED_BY,
            "connected_to":
                ServiceDependencyKind.CONNECTED_TO,
            "backed_by":
                ServiceDependencyKind.BACKED_BY,
        }

        return mapping.get(
            relationship.value,
            ServiceDependencyKind.DEPENDS_ON,
        )

    # ------------------------------------------------------------------
    # Build
    # ------------------------------------------------------------------

    def build(
        self,
    ) -> ServiceDependencyGraph:
        """Build immutable dependency graph."""

        references: dict[
            str,
            ResourceRef,
        ] = {
            resource.resource_id: (
                resource.ref
            )
            for resource
            in self._resources.values()
        }

        # Specialized edges may contain references not registered as full
        # CloudResource objects. Preserve those graph nodes.
        for dependency in (
            self._dependencies.values()
        ):
            references[
                dependency.source.resource_id
            ] = (
                dependency.source
            )

            references[
                dependency.target.resource_id
            ] = (
                dependency.target
            )

        return ServiceDependencyGraph(
            resources=tuple(
                sorted(
                    references.values(),
                    key=lambda resource: (
                        resource.kind.value,
                        resource.resource_id,
                    ),
                )
            ),
            dependencies=tuple(
                sorted(
                    self._dependencies.values(),
                    key=lambda dependency: (
                        dependency.source.resource_id,
                        dependency.target.resource_id,
                        dependency.kind.value,
                    ),
                )
            ),
            unresolved=tuple(
                self._unresolved
            ),
            metadata=self._metadata,
        )


# ---------------------------------------------------------------------------
# Analyzer
# ---------------------------------------------------------------------------

class ServiceDependencyAnalyzer:
    """Query and analyze a cross-domain dependency graph."""

    __slots__ = (
        "_graph",
        "_resources",
        "_outgoing",
        "_incoming",
    )

    def __init__(
        self,
        graph: ServiceDependencyGraph,
    ) -> None:
        self._graph = graph

        self._resources = {
            resource.resource_id: resource
            for resource
            in graph.resources
        }

        self._outgoing: dict[
            str,
            list[
                ServiceDependency
            ],
        ] = defaultdict(
            list
        )

        self._incoming: dict[
            str,
            list[
                ServiceDependency
            ],
        ] = defaultdict(
            list
        )

        for dependency in (
            graph.dependencies
        ):
            self._outgoing[
                dependency.source.resource_id
            ].append(
                dependency
            )

            self._incoming[
                dependency.target.resource_id
            ].append(
                dependency
            )

    @property
    def graph(
        self,
    ) -> ServiceDependencyGraph:
        """Return source dependency graph."""

        return self._graph

    # ------------------------------------------------------------------
    # Direct graph queries
    # ------------------------------------------------------------------

    def direct_dependencies(
        self,
        resource_id: str,
        *,
        kinds: set[
            ServiceDependencyKind
        ] | None = None,
    ) -> tuple[
        ResourceRef,
        ...
    ]:
        """Return resources directly required by a resource."""

        return self._targets(
            self._outgoing.get(
                resource_id,
                (),
            ),
            kinds=kinds,
        )

    def direct_dependents(
        self,
        resource_id: str,
        *,
        kinds: set[
            ServiceDependencyKind
        ] | None = None,
    ) -> tuple[
        ResourceRef,
        ...
    ]:
        """Return resources that directly depend on a resource."""

        dependencies = (
            dependency
            for dependency
            in self._incoming.get(
                resource_id,
                (),
            )
            if (
                kinds is None
                or dependency.kind
                in kinds
            )
        )

        return self._unique_refs(
            dependency.source
            for dependency
            in dependencies
        )

    @staticmethod
    def _targets(
        dependencies: Iterable[
            ServiceDependency
        ],
        *,
        kinds: set[
            ServiceDependencyKind
        ] | None = None,
    ) -> tuple[
        ResourceRef,
        ...
    ]:
        return ServiceDependencyAnalyzer._unique_refs(
            dependency.target
            for dependency
            in dependencies
            if (
                kinds is None
                or dependency.kind
                in kinds
            )
        )

    @staticmethod
    def _unique_refs(
        resources: Iterable[
            ResourceRef
        ],
    ) -> tuple[
        ResourceRef,
        ...
    ]:
        selected: dict[
            str,
            ResourceRef,
        ] = {}

        for resource in resources:
            selected.setdefault(
                resource.resource_id,
                resource,
            )

        return tuple(
            selected.values()
        )

    # ------------------------------------------------------------------
    # Transitive traversal
    # ------------------------------------------------------------------

    def transitive_dependencies(
        self,
        resource_id: str,
        *,
        max_depth: int = 20,
        kinds: set[
            ServiceDependencyKind
        ] | None = None,
    ) -> tuple[
        ResourceRef,
        ...
    ]:
        """Return all bounded upstream dependencies."""

        return self._traverse(
            resource_id,
            outgoing=True,
            max_depth=max_depth,
            kinds=kinds,
        )

    def transitive_dependents(
        self,
        resource_id: str,
        *,
        max_depth: int = 20,
        kinds: set[
            ServiceDependencyKind
        ] | None = None,
    ) -> tuple[
        ResourceRef,
        ...
    ]:
        """Return all bounded downstream dependents."""

        return self._traverse(
            resource_id,
            outgoing=False,
            max_depth=max_depth,
            kinds=kinds,
        )

    # Aliases with topology-friendly terminology.
    upstream = transitive_dependencies

    downstream = transitive_dependents

    def _traverse(
        self,
        resource_id: str,
        *,
        outgoing: bool,
        max_depth: int,
        kinds: set[
            ServiceDependencyKind
        ] | None,
    ) -> tuple[
        ResourceRef,
        ...
    ]:
        if max_depth < 0:
            raise ValueError(
                "max_depth must not "
                "be negative"
            )

        adjacency = (
            self._outgoing
            if outgoing
            else self._incoming
        )

        visited = {
            resource_id
        }

        queue: deque[
            tuple[
                str,
                int,
            ]
        ] = deque(
            (
                (
                    resource_id,
                    0,
                ),
            )
        )

        result: list[
            ResourceRef
        ] = []

        while queue:
            current, depth = (
                queue.popleft()
            )

            if depth >= max_depth:
                continue

            for dependency in (
                adjacency.get(
                    current,
                    (),
                )
            ):
                if (
                    kinds is not None
                    and dependency.kind
                    not in kinds
                ):
                    continue

                resource = (
                    dependency.target
                    if outgoing
                    else dependency.source
                )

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
        reverse: bool = False,
        max_depth: int = 50,
    ) -> DependencyPath | None:
        """Find shortest directed dependency path."""

        if max_depth < 0:
            raise ValueError(
                "max_depth must not "
                "be negative"
            )

        source_ref = (
            self._resources.get(
                source_resource_id
            )
        )

        if source_ref is None:
            raise KeyError(
                source_resource_id
            )

        if (
            source_resource_id
            == target_resource_id
        ):
            return DependencyPath(
                resources=(
                    source_ref,
                ),
                dependencies=(),
            )

        adjacency = (
            self._incoming
            if reverse
            else self._outgoing
        )

        queue: deque[
            tuple[
                str,
                tuple[
                    ResourceRef,
                    ...
                ],
                tuple[
                    ServiceDependency,
                    ...
                ],
            ]
        ] = deque(
            (
                (
                    source_resource_id,
                    (
                        source_ref,
                    ),
                    (),
                ),
            )
        )

        visited = {
            source_resource_id
        }

        while queue:
            (
                current,
                resources,
                dependencies,
            ) = queue.popleft()

            if (
                len(
                    dependencies
                )
                >= max_depth
            ):
                continue

            for dependency in (
                adjacency.get(
                    current,
                    (),
                )
            ):
                next_resource = (
                    dependency.source
                    if reverse
                    else dependency.target
                )

                next_id = (
                    next_resource.resource_id
                )

                next_resources = (
                    *resources,
                    next_resource,
                )

                next_dependencies = (
                    *dependencies,
                    dependency,
                )

                if (
                    next_id
                    == target_resource_id
                ):
                    return DependencyPath(
                        resources=(
                            next_resources
                        ),
                        dependencies=(
                            next_dependencies
                        ),
                    )

                if next_id in visited:
                    continue

                visited.add(
                    next_id
                )

                queue.append(
                    (
                        next_id,
                        next_resources,
                        next_dependencies,
                    )
                )

        return None

    # ------------------------------------------------------------------
    # Cycle detection
    # ------------------------------------------------------------------

    def detect_cycles(
        self,
    ) -> tuple[
        tuple[
            str,
            ...
        ],
        ...
    ]:
        """Detect unique directed dependency cycles."""

        visited: set[str] = set()

        active: set[str] = set()

        stack: list[str] = []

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
                    len(
                        body
                    )
                )
            ]

            return min(
                rotations
            )

        def visit(
            resource_id: str,
        ) -> None:
            visited.add(
                resource_id
            )

            active.add(
                resource_id
            )

            stack.append(
                resource_id
            )

            for dependency in (
                self._outgoing.get(
                    resource_id,
                    (),
                )
            ):
                target = (
                    dependency.target.resource_id
                )

                if target not in visited:
                    visit(
                        target
                    )

                elif target in active:
                    index = (
                        stack.index(
                            target
                        )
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
                resource_id
            )

        for resource_id in (
            self._resources
        ):
            if resource_id not in visited:
                visit(
                    resource_id
                )

        return tuple(
            cycles
        )

    # ------------------------------------------------------------------
    # Impact radius
    # ------------------------------------------------------------------

    def impact_radius(
        self,
        resource_id: str,
        *,
        max_depth: int = 10,
        maximum_paths_per_resource: int = 3,
    ) -> DependencyImpactReport:
        """
        Return resources potentially impacted by failure of a dependency.

        Traversal follows incoming edges because dependents point toward
        their dependencies.
        """

        if max_depth <= 0:
            raise ValueError(
                "max_depth must be greater "
                "than zero"
            )

        source = (
            self._resources.get(
                resource_id
            )
        )

        if source is None:
            raise KeyError(
                resource_id
            )

        distances: dict[
            str,
            int,
        ] = {
            resource_id: 0
        }

        queue: deque[str] = deque(
            (
                resource_id,
            )
        )

        while queue:
            current = (
                queue.popleft()
            )

            distance = (
                distances[
                    current
                ]
            )

            if distance >= max_depth:
                continue

            for dependency in (
                self._incoming.get(
                    current,
                    (),
                )
            ):
                dependent_id = (
                    dependency.source.resource_id
                )

                next_distance = (
                    distance + 1
                )

                existing = (
                    distances.get(
                        dependent_id
                    )
                )

                if (
                    existing is None
                    or next_distance
                    < existing
                ):
                    distances[
                        dependent_id
                    ] = next_distance

                    queue.append(
                        dependent_id
                    )

        impacted: list[
            ImpactedResource
        ] = []

        for impacted_id, distance in (
            distances.items()
        ):
            if impacted_id == resource_id:
                continue

            impacted_ref = (
                self._resources[
                    impacted_id
                ]
            )

            path = self.shortest_path(
                resource_id,
                impacted_id,
                reverse=True,
                max_depth=max_depth,
            )

            paths = (
                (path,)
                if path is not None
                else ()
            )

            if (
                maximum_paths_per_resource
                <= 0
            ):
                paths = ()

            impacted.append(
                ImpactedResource(
                    resource=impacted_ref,
                    distance=distance,
                    impact=(
                        self._impact_level(
                            distance
                        )
                    ),
                    paths=paths[
                        :maximum_paths_per_resource
                    ],
                )
            )

        return DependencyImpactReport(
            source=source,
            impacted=tuple(
                sorted(
                    impacted,
                    key=lambda item: (
                        item.distance,
                        item.resource.kind.value,
                        item.resource.resource_id,
                    ),
                )
            ),
            max_depth=max_depth,
        )

    @staticmethod
    def _impact_level(
        distance: int,
    ) -> DependencyImpactLevel:
        """Convert graph distance to approximate impact level."""

        if distance == 1:
            return (
                DependencyImpactLevel.DIRECT
            )

        if distance == 2:
            return (
                DependencyImpactLevel.HIGH
            )

        if distance <= 4:
            return (
                DependencyImpactLevel.MEDIUM
            )

        return (
            DependencyImpactLevel.LOW
        )

    # ------------------------------------------------------------------
    # Critical dependencies
    # ------------------------------------------------------------------

    def most_depended_on(
        self,
        *,
        limit: int = 20,
        transitive: bool = False,
    ) -> tuple[
        tuple[
            ResourceRef,
            int,
        ],
        ...
    ]:
        """Return resources with the most dependents."""

        if limit <= 0:
            raise ValueError(
                "limit must be greater "
                "than zero"
            )

        counts: Counter[str] = Counter()

        if transitive:
            for resource_id in (
                self._resources
            ):
                for dependent in (
                    self.transitive_dependents(
                        resource_id
                    )
                ):
                    counts[
                        resource_id
                    ] += 1

        else:
            for resource_id, edges in (
                self._incoming.items()
            ):
                counts[
                    resource_id
                ] = len(
                    {
                        edge.source.resource_id
                        for edge
                        in edges
                    }
                )

        return tuple(
            (
                self._resources[
                    resource_id
                ],
                count,
            )
            for resource_id, count
            in counts.most_common(
                limit
            )
        )

    # ------------------------------------------------------------------
    # Dashboard
    # ------------------------------------------------------------------

    def dashboard_data(
        self,
    ) -> dict[str, Any]:
        """Return dependency graph data suitable for OSHA's console."""

        return {
            "summary": {
                **self._graph.summary(),
                "cycle_count": (
                    len(
                        self.detect_cycles()
                    )
                ),
            },
            "resources": [
                {
                    "resource_id": (
                        resource.resource_id
                    ),
                    "kind": (
                        resource.kind.value
                    ),
                    "provider": (
                        resource.provider.value
                    ),
                    "dependency_count": (
                        len(
                            self._outgoing.get(
                                resource.resource_id,
                                (),
                            )
                        )
                    ),
                    "dependent_count": (
                        len(
                            self._incoming.get(
                                resource.resource_id,
                                (),
                            )
                        )
                    ),
                }
                for resource
                in self._graph.resources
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
                    "required": (
                        dependency.required
                    ),
                    "evidence_source": (
                        dependency.evidence_source.value
                    ),
                    "evidence": list(
                        dependency.evidence
                    ),
                }
                for dependency
                in self._graph.dependencies
            ],
            "unresolved": [
                {
                    "source": (
                        item.source.resource_id
                    ),
                    "target_identifier": (
                        item.target_identifier
                    ),
                    "kind": (
                        item.kind.value
                    ),
                    "reason": (
                        item.reason
                    ),
                }
                for item
                in self._graph.unresolved
            ],
            "cycles": [
                list(
                    cycle
                )
                for cycle
                in self.detect_cycles()
            ],
            "most_depended_on": [
                {
                    "resource_id": (
                        resource.resource_id
                    ),
                    "kind": (
                        resource.kind.value
                    ),
                    "direct_dependent_count": (
                        count
                    ),
                }
                for resource, count
                in self.most_depended_on()
            ],
        }


# ---------------------------------------------------------------------------
# Convenience builder
# ---------------------------------------------------------------------------

def build_service_dependency_graph(
    inventory: ServiceInventory,
    *,
    additional_resources: Iterable[
        CloudResource
    ] = (),
    relationships: Iterable[
        CloudRelationship
    ] = (),
    metadata: Mapping[str, Any] | None = None,
) -> ServiceDependencyGraph:
    """Build a dependency graph from service and cross-domain inventory."""

    builder = ServiceDependencyBuilder(
        resources=(
            *inventory.resources,
            *tuple(
                additional_resources
            ),
        ),
        metadata=metadata,
    )

    builder.add_service_inventory(
        inventory
    )

    builder.add_relationships(
        relationships
    )

    return builder.build()


# ---------------------------------------------------------------------------
# Public API
# ---------------------------------------------------------------------------

__all__ = [
    "DependencyEvidenceSource",
    "DependencyImpactLevel",
    "DependencyImpactReport",
    "DependencyPath",
    "DependencyResolutionState",
    "ImpactedResource",
    "ServiceDependency",
    "ServiceDependencyAnalyzer",
    "ServiceDependencyBuilder",
    "ServiceDependencyGraph",
    "ServiceDependencyKind",
    "UnresolvedDependency",
    "build_service_dependency_graph",
]
