"""
Cloud topology discovery and graph construction for OSHA.

This module converts normalized cloud inventory and relationship observations
into a provider-neutral infrastructure graph.

Responsibilities:

- collect relationships from registered topology collectors
- merge discovered and inferred relationships
- validate relationship endpoints
- deduplicate resource relationships
- preserve relationship evidence and confidence
- identify isolated and root resources
- provide upstream and downstream traversal
- detect dependency cycles
- calculate resource impact/blast radius
- generate dashboard-ready graph data
- preserve partial-collection diagnostics

Provider-specific topology discovery belongs under providers/*.

This module works only with normalized CloudResource and CloudRelationship
records.
"""

from __future__ import annotations

import asyncio
import logging
import time
from collections import defaultdict, deque
from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass, field
from datetime import datetime, timezone
from enum import StrEnum
from types import MappingProxyType
from typing import Any

from ..core.errors import (
    CloudCollectionError,
    CloudErrorContext,
    CloudNormalizationError,
    normalize_exception,
)
from ..core.interfaces import (
    CancellationToken,
    CollectionContext,
    TopologyCollector,
)
from ..core.models import (
    CloudEnvironment,
    CloudRelationship,
    CloudResource,
    HealthStatus,
    RelationshipType,
    ResourceKind,
    ResourceRef,
)
from .inventory import (
    InventoryIndex,
    InventorySnapshot,
)


logger = logging.getLogger(__name__)


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def utc_now() -> datetime:
    """Return timezone-aware UTC time."""

    return datetime.now(timezone.utc)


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
    """Return an immutable shallow mapping."""

    if not values:
        return MappingProxyType({})

    return MappingProxyType(
        dict(values)
    )


# ---------------------------------------------------------------------------
# Source lifecycle
# ---------------------------------------------------------------------------

class TopologySourceState(StrEnum):
    """Outcome of one topology source."""

    SUCCESS = "success"

    PARTIAL = "partial"

    FAILED = "failed"

    CANCELLED = "cancelled"


# ---------------------------------------------------------------------------
# Missing resource behavior
# ---------------------------------------------------------------------------

class MissingEndpointStrategy(StrEnum):
    """
    Behavior when a relationship references a resource not present in the
    current inventory.
    """

    REJECT = "reject"

    SKIP = "skip"

    ALLOW_EXTERNAL = "allow_external"


# ---------------------------------------------------------------------------
# Duplicate handling
# ---------------------------------------------------------------------------

class RelationshipDuplicateStrategy(StrEnum):
    """How duplicate relationships are resolved."""

    KEEP_FIRST = "keep_first"

    KEEP_HIGHEST_CONFIDENCE = (
        "keep_highest_confidence"
    )

    KEEP_LATEST = "keep_latest"

    MERGE_EVIDENCE = "merge_evidence"

    ERROR = "error"


# ---------------------------------------------------------------------------
# Traversal direction
# ---------------------------------------------------------------------------

class TraversalDirection(StrEnum):
    """Direction used for graph traversal."""

    OUTGOING = "outgoing"

    INCOMING = "incoming"

    BOTH = "both"


# ---------------------------------------------------------------------------
# Topology configuration
# ---------------------------------------------------------------------------

@dataclass(
    frozen=True,
    slots=True,
    kw_only=True,
)
class TopologyConfig:
    """Configuration for topology collection and graph construction."""

    source_timeout_seconds: float = 120.0

    max_parallel_sources: int = 8

    allow_partial_results: bool = True

    missing_endpoint_strategy: MissingEndpointStrategy = (
        MissingEndpointStrategy.SKIP
    )

    duplicate_strategy: RelationshipDuplicateStrategy = (
        RelationshipDuplicateStrategy.MERGE_EVIDENCE
    )

    minimum_confidence: float = 0.0

    infer_cloud_hierarchy: bool = True

    infer_region_membership: bool = True

    infer_zone_membership: bool = True

    def __post_init__(self) -> None:
        if self.source_timeout_seconds <= 0:
            raise ValueError(
                "source_timeout_seconds must be "
                "greater than zero"
            )

        if self.max_parallel_sources <= 0:
            raise ValueError(
                "max_parallel_sources must be "
                "greater than zero"
            )

        if not (
            0.0
            <= self.minimum_confidence
            <= 1.0
        ):
            raise ValueError(
                "minimum_confidence must be "
                "between 0.0 and 1.0"
            )


# ---------------------------------------------------------------------------
# Registered source
# ---------------------------------------------------------------------------

@dataclass(
    frozen=True,
    slots=True,
    kw_only=True,
)
class TopologySource:
    """Registered topology relationship source."""

    name: str

    collector: TopologyCollector

    priority: int = 100

    enabled: bool = True

    metadata: Mapping[str, Any] = field(
        default_factory=lambda: MappingProxyType({})
    )

    def __post_init__(self) -> None:
        object.__setattr__(
            self,
            "name",
            _require_text(
                "name",
                self.name,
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
# Source diagnostics
# ---------------------------------------------------------------------------

@dataclass(
    frozen=True,
    slots=True,
    kw_only=True,
)
class TopologySourceDiagnostic:
    """Diagnostic information for one topology source."""

    source: str

    state: TopologySourceState

    duration_seconds: float

    relationships_collected: int = 0

    pages_collected: int = 0

    relationships_skipped: int = 0

    error_type: str | None = None

    error_message: str | None = None

    def __post_init__(self) -> None:
        object.__setattr__(
            self,
            "source",
            _require_text(
                "source",
                self.source,
            ),
        )

        if self.duration_seconds < 0:
            raise ValueError(
                "duration_seconds must not "
                "be negative"
            )

        if self.relationships_collected < 0:
            raise ValueError(
                "relationships_collected must not "
                "be negative"
            )

        if self.pages_collected < 0:
            raise ValueError(
                "pages_collected must not "
                "be negative"
            )

        if self.relationships_skipped < 0:
            raise ValueError(
                "relationships_skipped must not "
                "be negative"
            )


# ---------------------------------------------------------------------------
# Relationship conflict
# ---------------------------------------------------------------------------

@dataclass(
    frozen=True,
    slots=True,
    kw_only=True,
)
class TopologyConflict:
    """Description of duplicate relationship resolution."""

    source_resource_id: str

    target_resource_id: str

    relationship: RelationshipType

    existing_source: str

    incoming_source: str

    selected_source: str

    reason: str


# ---------------------------------------------------------------------------
# External resource
# ---------------------------------------------------------------------------

@dataclass(
    frozen=True,
    slots=True,
    kw_only=True,
)
class ExternalResource:
    """
    Resource referenced by topology but absent from the current inventory.

    External references are useful when a cloud resource communicates with a
    SaaS endpoint, another account, another cloud, or infrastructure outside
    the current collection scope.
    """

    reference: ResourceRef

    first_seen_at: datetime = field(
        default_factory=utc_now
    )


# ---------------------------------------------------------------------------
# Internal relationship observation
# ---------------------------------------------------------------------------

@dataclass(
    frozen=True,
    slots=True,
)
class _ObservedRelationship:
    relationship: CloudRelationship

    source_name: str

    priority: int


# ---------------------------------------------------------------------------
# Topology snapshot
# ---------------------------------------------------------------------------

@dataclass(
    frozen=True,
    slots=True,
    kw_only=True,
)
class TopologySnapshot:
    """Immutable topology discovery result."""

    environment: CloudEnvironment

    inventory: InventorySnapshot

    relationships: tuple[
        CloudRelationship,
        ...
    ]

    collected_at: datetime

    duration_seconds: float

    diagnostics: tuple[
        TopologySourceDiagnostic,
        ...
    ] = ()

    conflicts: tuple[
        TopologyConflict,
        ...
    ] = ()

    external_resources: tuple[
        ExternalResource,
        ...
    ] = ()

    partial: bool = False

    metadata: Mapping[str, Any] = field(
        default_factory=lambda: MappingProxyType({})
    )

    def __post_init__(self) -> None:
        object.__setattr__(
            self,
            "relationships",
            tuple(self.relationships),
        )

        object.__setattr__(
            self,
            "diagnostics",
            tuple(self.diagnostics),
        )

        object.__setattr__(
            self,
            "conflicts",
            tuple(self.conflicts),
        )

        object.__setattr__(
            self,
            "external_resources",
            tuple(
                self.external_resources
            ),
        )

        object.__setattr__(
            self,
            "metadata",
            _freeze_mapping(
                self.metadata
            ),
        )

        if self.duration_seconds < 0:
            raise ValueError(
                "duration_seconds must not "
                "be negative"
            )

    def __len__(self) -> int:
        return len(
            self.relationships
        )

    def summary(
        self,
    ) -> dict[str, Any]:
        """Return JSON-friendly topology summary."""

        relationship_counts: dict[
            str,
            int,
        ] = defaultdict(
            int
        )

        for relationship in self.relationships:
            relationship_counts[
                relationship.relationship.value
            ] += 1

        graph = TopologyGraph(
            self
        )

        return {
            "provider": (
                self.environment.provider.value
            ),
            "account_id": (
                self.environment.account_id
            ),
            "resource_count": (
                len(
                    self.inventory.resources
                )
            ),
            "relationship_count": (
                len(self.relationships)
            ),
            "external_resource_count": (
                len(
                    self.external_resources
                )
            ),
            "isolated_resource_count": (
                len(
                    graph.isolated_resources()
                )
            ),
            "root_resource_count": (
                len(
                    graph.root_resources()
                )
            ),
            "cycle_count": (
                len(
                    graph.detect_cycles()
                )
            ),
            "partial": self.partial,
            "by_relationship": dict(
                sorted(
                    relationship_counts.items()
                )
            ),
            "collected_at": (
                self.collected_at.isoformat()
            ),
            "duration_seconds": (
                self.duration_seconds
            ),
        }


# ---------------------------------------------------------------------------
# Topology graph
# ---------------------------------------------------------------------------

class TopologyGraph:
    """
    Indexed directed graph built from a TopologySnapshot.

    The graph supports topology rendering, dependency analysis, incident
    impact analysis, and resource navigation.
    """

    __slots__ = (
        "_snapshot",
        "_inventory",
        "_resources",
        "_outgoing",
        "_incoming",
        "_relationships",
    )

    def __init__(
        self,
        snapshot: TopologySnapshot,
    ) -> None:
        self._snapshot = snapshot

        self._inventory = (
            InventoryIndex(
                snapshot.inventory
            )
        )

        self._resources: dict[
            str,
            CloudResource,
        ] = {
            resource.resource_id: resource
            for resource
            in snapshot.inventory.resources
        }

        self._outgoing: dict[
            str,
            list[CloudRelationship],
        ] = defaultdict(
            list
        )

        self._incoming: dict[
            str,
            list[CloudRelationship],
        ] = defaultdict(
            list
        )

        self._relationships: dict[
            tuple[str, str, RelationshipType],
            CloudRelationship,
        ] = {}

        for relationship in snapshot.relationships:
            key = (
                relationship.source.resource_id,
                relationship.target.resource_id,
                relationship.relationship,
            )

            self._relationships[
                key
            ] = relationship

            self._outgoing[
                relationship.source.resource_id
            ].append(
                relationship
            )

            self._incoming[
                relationship.target.resource_id
            ].append(
                relationship
            )

    @property
    def snapshot(
        self,
    ) -> TopologySnapshot:
        """Return source topology snapshot."""

        return self._snapshot

    # ------------------------------------------------------------------
    # Resource lookup
    # ------------------------------------------------------------------

    def resource(
        self,
        resource_id: str,
    ) -> CloudResource | None:
        """Return a resource by canonical ID."""

        return self._resources.get(
            resource_id
        )

    def require_resource(
        self,
        resource_id: str,
    ) -> CloudResource:
        """Return a resource or raise KeyError."""

        resource = self.resource(
            resource_id
        )

        if resource is None:
            raise KeyError(
                resource_id
            )

        return resource

    # ------------------------------------------------------------------
    # Relationships
    # ------------------------------------------------------------------

    def relationship(
        self,
        source_resource_id: str,
        target_resource_id: str,
        relationship: RelationshipType,
    ) -> CloudRelationship | None:
        """Return one exact graph edge."""

        return self._relationships.get(
            (
                source_resource_id,
                target_resource_id,
                relationship,
            )
        )

    def outgoing(
        self,
        resource_id: str,
        *,
        relationship_types: Sequence[
            RelationshipType
        ] | None = None,
    ) -> tuple[
        CloudRelationship,
        ...
    ]:
        """Return outgoing relationships."""

        relationships = (
            self._outgoing.get(
                resource_id,
                (),
            )
        )

        if relationship_types is None:
            return tuple(
                relationships
            )

        allowed = set(
            relationship_types
        )

        return tuple(
            relationship
            for relationship
            in relationships
            if relationship.relationship
            in allowed
        )

    def incoming(
        self,
        resource_id: str,
        *,
        relationship_types: Sequence[
            RelationshipType
        ] | None = None,
    ) -> tuple[
        CloudRelationship,
        ...
    ]:
        """Return incoming relationships."""

        relationships = (
            self._incoming.get(
                resource_id,
                (),
            )
        )

        if relationship_types is None:
            return tuple(
                relationships
            )

        allowed = set(
            relationship_types
        )

        return tuple(
            relationship
            for relationship
            in relationships
            if relationship.relationship
            in allowed
        )

    # ------------------------------------------------------------------
    # Neighbor lookup
    # ------------------------------------------------------------------

    def neighbors(
        self,
        resource_id: str,
        *,
        direction: TraversalDirection = (
            TraversalDirection.BOTH
        ),
        relationship_types: Sequence[
            RelationshipType
        ] | None = None,
    ) -> tuple[
        CloudResource,
        ...
    ]:
        """Return neighboring inventory resources."""

        neighbor_ids: set[
            str
        ] = set()

        if direction in {
            TraversalDirection.OUTGOING,
            TraversalDirection.BOTH,
        }:
            for relationship in self.outgoing(
                resource_id,
                relationship_types=(
                    relationship_types
                ),
            ):
                neighbor_ids.add(
                    relationship.target.resource_id
                )

        if direction in {
            TraversalDirection.INCOMING,
            TraversalDirection.BOTH,
        }:
            for relationship in self.incoming(
                resource_id,
                relationship_types=(
                    relationship_types
                ),
            ):
                neighbor_ids.add(
                    relationship.source.resource_id
                )

        return tuple(
            resource
            for neighbor_id in sorted(
                neighbor_ids
            )
            if (
                resource := self.resource(
                    neighbor_id
                )
            )
            is not None
        )

    # ------------------------------------------------------------------
    # Traversal
    # ------------------------------------------------------------------

    def traverse(
        self,
        start_resource_id: str,
        *,
        direction: TraversalDirection = (
            TraversalDirection.OUTGOING
        ),
        relationship_types: Sequence[
            RelationshipType
        ] | None = None,
        max_depth: int = 10,
        include_start: bool = False,
    ) -> tuple[
        CloudResource,
        ...
    ]:
        """
        Breadth-first traversal from one resource.
        """

        if max_depth < 0:
            raise ValueError(
                "max_depth must not be negative"
            )

        self.require_resource(
            start_resource_id
        )

        visited: set[
            str
        ] = {
            start_resource_id
        }

        queue: deque[
            tuple[str, int]
        ] = deque(
            (
                (
                    start_resource_id,
                    0,
                ),
            )
        )

        result: list[
            CloudResource
        ] = []

        if include_start:
            result.append(
                self.require_resource(
                    start_resource_id
                )
            )

        while queue:
            current_id, depth = (
                queue.popleft()
            )

            if depth >= max_depth:
                continue

            for neighbor in self.neighbors(
                current_id,
                direction=direction,
                relationship_types=(
                    relationship_types
                ),
            ):
                if (
                    neighbor.resource_id
                    in visited
                ):
                    continue

                visited.add(
                    neighbor.resource_id
                )

                result.append(
                    neighbor
                )

                queue.append(
                    (
                        neighbor.resource_id,
                        depth + 1,
                    )
                )

        return tuple(
            result
        )

    def dependencies(
        self,
        resource_id: str,
        *,
        max_depth: int = 10,
    ) -> tuple[
        CloudResource,
        ...
    ]:
        """
        Return resources that this resource depends on.
        """

        return self.traverse(
            resource_id,
            direction=(
                TraversalDirection.OUTGOING
            ),
            relationship_types=(
                RelationshipType.DEPENDS_ON,
                RelationshipType.READS_FROM,
                RelationshipType.WRITES_TO,
                RelationshipType.RUNS_ON,
                RelationshipType.ATTACHED_TO,
                RelationshipType.BACKED_BY,
                RelationshipType.SECURED_BY,
                RelationshipType.ROUTES_TO,
                RelationshipType.COMMUNICATES_WITH,
            ),
            max_depth=max_depth,
        )

    def dependents(
        self,
        resource_id: str,
        *,
        max_depth: int = 10,
    ) -> tuple[
        CloudResource,
        ...
    ]:
        """
        Return resources potentially affected by this resource.

        This can be used as an initial blast-radius approximation.
        """

        return self.traverse(
            resource_id,
            direction=(
                TraversalDirection.INCOMING
            ),
            relationship_types=(
                RelationshipType.DEPENDS_ON,
                RelationshipType.READS_FROM,
                RelationshipType.WRITES_TO,
                RelationshipType.RUNS_ON,
                RelationshipType.ATTACHED_TO,
                RelationshipType.BACKED_BY,
                RelationshipType.SECURED_BY,
                RelationshipType.ROUTES_TO,
                RelationshipType.COMMUNICATES_WITH,
            ),
            max_depth=max_depth,
        )

    # ------------------------------------------------------------------
    # Graph structure
    # ------------------------------------------------------------------

    def isolated_resources(
        self,
    ) -> tuple[
        CloudResource,
        ...
    ]:
        """Return resources with no incoming or outgoing edges."""

        return tuple(
            resource
            for resource
            in self._resources.values()
            if (
                not self._incoming.get(
                    resource.resource_id
                )
                and not self._outgoing.get(
                    resource.resource_id
                )
            )
        )

    def root_resources(
        self,
    ) -> tuple[
        CloudResource,
        ...
    ]:
        """
        Return resources that have outgoing edges but no incoming edges.
        """

        return tuple(
            resource
            for resource
            in self._resources.values()
            if (
                self._outgoing.get(
                    resource.resource_id
                )
                and not self._incoming.get(
                    resource.resource_id
                )
            )
        )

    def leaf_resources(
        self,
    ) -> tuple[
        CloudResource,
        ...
    ]:
        """
        Return resources with incoming edges but no outgoing edges.
        """

        return tuple(
            resource
            for resource
            in self._resources.values()
            if (
                self._incoming.get(
                    resource.resource_id
                )
                and not self._outgoing.get(
                    resource.resource_id
                )
            )
        )

    # ------------------------------------------------------------------
    # Cycle detection
    # ------------------------------------------------------------------

    def detect_cycles(
        self,
    ) -> tuple[
        tuple[str, ...],
        ...
    ]:
        """
        Detect directed graph cycles.

        Returned cycles contain canonical resource IDs.
        """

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
            tuple[str, ...]
        ] = []

        seen_cycles: set[
            tuple[str, ...]
        ] = set()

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

            for relationship in self.outgoing(
                resource_id
            ):
                target_id = (
                    relationship.target.resource_id
                )

                if target_id not in self._resources:
                    continue

                if target_id not in visited:
                    visit(
                        target_id
                    )

                elif target_id in active:
                    start = stack.index(
                        target_id
                    )

                    cycle = tuple(
                        stack[start:]
                        + [target_id]
                    )

                    normalized = (
                        self._normalize_cycle(
                            cycle
                        )
                    )

                    if normalized not in seen_cycles:
                        seen_cycles.add(
                            normalized
                        )

                        cycles.append(
                            cycle
                        )

            stack.pop()

            active.remove(
                resource_id
            )

        for resource_id in self._resources:
            if resource_id not in visited:
                visit(
                    resource_id
                )

        return tuple(
            cycles
        )

    @staticmethod
    def _normalize_cycle(
        cycle: tuple[str, ...],
    ) -> tuple[str, ...]:
        """Create a stable key for cycle deduplication."""

        if len(cycle) <= 1:
            return cycle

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
            for index in range(
                len(body)
            )
        ]

        return min(
            rotations
        )

    # ------------------------------------------------------------------
    # Dashboard graph
    # ------------------------------------------------------------------

    def to_graph_data(
        self,
    ) -> dict[str, Any]:
        """
        Return dashboard-ready nodes and edges.

        The frontend should still control layout and presentation.
        """

        nodes = [
            {
                "id": resource.resource_id,
                "native_id": (
                    resource.native_id
                ),
                "name": (
                    resource.name
                    or resource.native_id
                ),
                "kind": (
                    resource.kind.value
                ),
                "provider": (
                    resource.provider.value
                ),
                "platform": (
                    resource.platform
                ),
                "account_id": (
                    resource.account_id
                ),
                "region": (
                    resource.region
                ),
                "availability_zone": (
                    resource.availability_zone
                ),
                "state": (
                    resource.state.value
                ),
                "health": (
                    resource.health.value
                ),
                "tags": dict(
                    resource.tags
                ),
                "labels": dict(
                    resource.labels
                ),
            }
            for resource
            in self._snapshot.inventory.resources
        ]

        edges = [
            {
                "id": (
                    f"{relationship.source.resource_id}"
                    f"::{relationship.relationship.value}"
                    f"::{relationship.target.resource_id}"
                ),
                "source": (
                    relationship.source.resource_id
                ),
                "target": (
                    relationship.target.resource_id
                ),
                "relationship": (
                    relationship.relationship.value
                ),
                "confidence": (
                    relationship.confidence
                ),
                "evidence": list(
                    relationship.evidence
                ),
                "attributes": dict(
                    relationship.attributes
                ),
            }
            for relationship
            in self._snapshot.relationships
        ]

        external_nodes = [
            {
                "id": (
                    external.reference.resource_id
                ),
                "name": (
                    external.reference.resource_id
                ),
                "kind": (
                    external.reference.kind.value
                ),
                "provider": (
                    external.reference.provider.value
                ),
                "account_id": (
                    external.reference.account_id
                ),
                "region": (
                    external.reference.region
                ),
                "external": True,
            }
            for external
            in self._snapshot.external_resources
        ]

        return {
            "nodes": (
                nodes
                + external_nodes
            ),
            "edges": edges,
            "summary": (
                self._snapshot.summary()
            ),
        }


# ---------------------------------------------------------------------------
# Topology discovery engine
# ---------------------------------------------------------------------------

class TopologyDiscovery:
    """Provider-neutral topology collection and graph assembly engine."""

    __slots__ = (
        "_config",
        "_sources",
        "_semaphore",
    )

    def __init__(
        self,
        *,
        config: TopologyConfig | None = None,
        sources: Iterable[
            TopologySource
        ] | None = None,
    ) -> None:
        self._config = (
            config
            or TopologyConfig()
        )

        self._sources: dict[
            str,
            TopologySource,
        ] = {}

        self._semaphore = (
            asyncio.Semaphore(
                self._config.max_parallel_sources
            )
        )

        for source in sources or ():
            self.register(
                source
            )

    @property
    def config(
        self,
    ) -> TopologyConfig:
        """Return topology configuration."""

        return self._config

    @property
    def sources(
        self,
    ) -> tuple[
        TopologySource,
        ...
    ]:
        """Return registered sources in priority order."""

        return tuple(
            sorted(
                self._sources.values(),
                key=lambda source: (
                    -source.priority,
                    source.name,
                ),
            )
        )

    # ------------------------------------------------------------------
    # Registration
    # ------------------------------------------------------------------

    def register(
        self,
        source: TopologySource,
    ) -> None:
        """Register a topology source."""

        if source.name in self._sources:
            raise ValueError(
                "topology source already "
                f"registered: {source.name}"
            )

        self._sources[
            source.name
        ] = source

    def unregister(
        self,
        name: str,
    ) -> TopologySource | None:
        """Remove a topology source."""

        return self._sources.pop(
            name,
            None,
        )

    # ------------------------------------------------------------------
    # Discovery
    # ------------------------------------------------------------------

    async def discover(
        self,
        inventory: InventorySnapshot,
        *,
        run_id: str,
        cancellation: CancellationToken | None = None,
        page_size: int = 500,
        timeout_seconds: float = 30.0,
        metadata: Mapping[str, Any] | None = None,
    ) -> TopologySnapshot:
        """
        Collect, validate, infer, and merge topology relationships.
        """

        started = (
            time.monotonic()
        )

        collected_at = (
            utc_now()
        )

        cancellation = (
            cancellation
            or CancellationToken()
        )

        cancellation.raise_if_cancelled()

        environment = (
            inventory.environment
        )

        context = CollectionContext(
            run_id=run_id,
            provider=(
                environment.provider
            ),
            account_id=(
                environment.account_id
            ),
            region=(
                environment.region
            ),
            availability_zone=(
                environment.availability_zone
            ),
            page_size=page_size,
            timeout_seconds=(
                timeout_seconds
            ),
            metadata=metadata or {},
        )

        resources = tuple(
            resource.ref
            for resource
            in inventory.resources
        )

        enabled_sources = tuple(
            source
            for source in self.sources
            if source.enabled
        )

        tasks = [
            asyncio.create_task(
                self._collect_source(
                    source,
                    inventory,
                    context,
                    cancellation,
                    resources,
                ),
                name=(
                    "osha-cld-topology:"
                    f"{source.name}"
                ),
            )
            for source
            in enabled_sources
        ]

        if tasks:
            try:
                results = await asyncio.gather(
                    *tasks
                )

            except asyncio.CancelledError:
                for task in tasks:
                    task.cancel()

                await asyncio.gather(
                    *tasks,
                    return_exceptions=True,
                )

                raise

        else:
            results = []

        cancellation.raise_if_cancelled()

        observations: list[
            _ObservedRelationship
        ] = []

        diagnostics: list[
            TopologySourceDiagnostic
        ] = []

        failed_sources = 0

        for (
            source,
            relationships,
            diagnostic,
        ) in results:
            diagnostics.append(
                diagnostic
            )

            if diagnostic.state in {
                TopologySourceState.FAILED,
                TopologySourceState.CANCELLED,
            }:
                failed_sources += 1

            observations.extend(
                _ObservedRelationship(
                    relationship=relationship,
                    source_name=source.name,
                    priority=source.priority,
                )
                for relationship
                in relationships
            )

        inferred = self._infer_relationships(
            inventory
        )

        observations.extend(
            _ObservedRelationship(
                relationship=relationship,
                source_name="osha-inference",
                priority=10,
            )
            for relationship
            in inferred
        )

        if (
            failed_sources
            and not self._config.allow_partial_results
        ):
            raise CloudCollectionError(
                "cloud topology collection failed "
                f"for {failed_sources} source(s)",
                context=CloudErrorContext(
                    provider=(
                        environment.provider
                    ),
                    account_id=(
                        environment.account_id
                    ),
                    region=(
                        environment.region
                    ),
                    operation=(
                        "discover_topology"
                    ),
                    collector=(
                        "cloud-topology-discovery"
                    ),
                ),
            )

        (
            relationships,
            conflicts,
            external_resources,
        ) = self._deduplicate(
            observations,
            inventory,
        )

        duration = (
            time.monotonic()
            - started
        )

        return TopologySnapshot(
            environment=environment,
            inventory=inventory,
            relationships=tuple(
                sorted(
                    relationships,
                    key=lambda relationship: (
                        relationship.source.resource_id,
                        relationship.relationship.value,
                        relationship.target.resource_id,
                    ),
                )
            ),
            collected_at=collected_at,
            duration_seconds=duration,
            diagnostics=tuple(
                diagnostics
            ),
            conflicts=tuple(
                conflicts
            ),
            external_resources=tuple(
                external_resources
            ),
            partial=(
                inventory.partial
                or failed_sources > 0
            ),
            metadata={
                "source_count": (
                    len(enabled_sources)
                ),
                "failed_source_count": (
                    failed_sources
                ),
                "inferred_relationship_count": (
                    len(inferred)
                ),
                "relationship_count": (
                    len(relationships)
                ),
            },
        )

    # ------------------------------------------------------------------
    # Individual source
    # ------------------------------------------------------------------

    async def _collect_source(
        self,
        source: TopologySource,
        inventory: InventorySnapshot,
        context: CollectionContext,
        cancellation: CancellationToken,
        resources: Sequence[ResourceRef],
    ) -> tuple[
        TopologySource,
        tuple[CloudRelationship, ...],
        TopologySourceDiagnostic,
    ]:
        """Collect all paginated relationships from one source."""

        started = (
            time.monotonic()
        )

        relationships: list[
            CloudRelationship
        ] = []

        pages = 0

        skipped = 0

        cursor = None

        try:
            async with self._semaphore:
                while True:
                    cancellation.raise_if_cancelled()

                    async with asyncio.timeout(
                        self._config.source_timeout_seconds
                    ):
                        page = (
                            await source.collector.collect_relationships(
                                context,
                                cancellation,
                                resources=resources,
                                cursor=cursor,
                            )
                        )

                    pages += 1

                    for relationship in page.items:
                        cancellation.raise_if_cancelled()

                        if (
                            relationship.confidence
                            < self._config.minimum_confidence
                        ):
                            skipped += 1
                            continue

                        self._validate_relationship(
                            relationship,
                            inventory,
                        )

                        relationships.append(
                            relationship
                        )

                    if (
                        page.complete
                        or page.next_cursor is None
                    ):
                        break

                    if (
                        cursor is not None
                        and page.next_cursor.value
                        == cursor.value
                    ):
                        raise CloudCollectionError(
                            "topology source returned "
                            "the same pagination cursor "
                            "repeatedly",
                            context=CloudErrorContext(
                                provider=(
                                    inventory.environment.provider
                                ),
                                account_id=(
                                    inventory.environment.account_id
                                ),
                                region=(
                                    inventory.environment.region
                                ),
                                operation=(
                                    "collect_relationships"
                                ),
                                collector=source.name,
                            ),
                        )

                    cursor = (
                        page.next_cursor
                    )

            duration = (
                time.monotonic()
                - started
            )

            diagnostic = (
                TopologySourceDiagnostic(
                    source=source.name,
                    state=(
                        TopologySourceState.SUCCESS
                    ),
                    duration_seconds=duration,
                    relationships_collected=(
                        len(relationships)
                    ),
                    pages_collected=pages,
                    relationships_skipped=skipped,
                )
            )

            return (
                source,
                tuple(relationships),
                diagnostic,
            )

        except asyncio.CancelledError:
            raise

        except Exception as exc:
            duration = (
                time.monotonic()
                - started
            )

            normalized = (
                normalize_exception(
                    exc,
                    context=CloudErrorContext(
                        provider=(
                            inventory.environment.provider
                        ),
                        account_id=(
                            inventory.environment.account_id
                        ),
                        region=(
                            inventory.environment.region
                        ),
                        operation=(
                            "collect_relationships"
                        ),
                        collector=source.name,
                    ),
                )
            )

            logger.warning(
                "cloud topology source failed: "
                "%s: %s",
                source.name,
                normalized,
                exc_info=True,
            )

            diagnostic = (
                TopologySourceDiagnostic(
                    source=source.name,
                    state=(
                        TopologySourceState.FAILED
                    ),
                    duration_seconds=duration,
                    relationships_collected=(
                        len(relationships)
                    ),
                    pages_collected=pages,
                    relationships_skipped=skipped,
                    error_type=(
                        type(normalized).__name__
                    ),
                    error_message=(
                        str(normalized)
                    ),
                )
            )

            return (
                source,
                tuple(relationships),
                diagnostic,
            )

    # ------------------------------------------------------------------
    # Validation
    # ------------------------------------------------------------------

    @staticmethod
    def _validate_relationship(
        relationship: CloudRelationship,
        inventory: InventorySnapshot,
    ) -> None:
        """Validate relationship provider consistency."""

        environment = (
            inventory.environment
        )

        for reference in (
            relationship.source,
            relationship.target,
        ):
            if (
                reference.provider
                != environment.provider
                and reference.provider.value
                != "unknown"
            ):
                logger.debug(
                    "topology relationship references "
                    "a different provider: %s",
                    reference.resource_id,
                )

    # ------------------------------------------------------------------
    # Inference
    # ------------------------------------------------------------------

    def _infer_relationships(
        self,
        inventory: InventorySnapshot,
    ) -> tuple[
        CloudRelationship,
        ...
    ]:
        """
        Infer conservative relationships from normalized inventory fields.

        Provider-specific relationships should still come from topology
        collectors. This method only infers relationships supported directly
        by canonical identities and placement fields.
        """

        inferred: list[
            CloudRelationship
        ] = []

        resources = (
            inventory.resources
        )

        accounts = {
            resource.account_id: resource
            for resource in resources
            if resource.kind
            == ResourceKind.CLOUD_ACCOUNT
        }

        regions = {
            (
                resource.account_id,
                resource.region
                or resource.native_id,
            ): resource
            for resource in resources
            if resource.kind
            == ResourceKind.REGION
        }

        zones = {
            (
                resource.account_id,
                resource.region,
                resource.availability_zone
                or resource.native_id,
            ): resource
            for resource in resources
            if resource.kind
            == ResourceKind.AVAILABILITY_ZONE
        }

        for resource in resources:
            if (
                self._config.infer_zone_membership
                and resource.kind
                != ResourceKind.AVAILABILITY_ZONE
                and resource.availability_zone
            ):
                zone = zones.get(
                    (
                        resource.account_id,
                        resource.region,
                        resource.availability_zone,
                    )
                )

                if zone is not None:
                    inferred.append(
                        self._inferred_relationship(
                            resource.ref,
                            zone.ref,
                            RelationshipType.BELONGS_TO,
                            (
                                "resource availability zone "
                                "matches discovered zone"
                            ),
                        )
                    )

                    continue

            if (
                self._config.infer_region_membership
                and resource.kind
                not in {
                    ResourceKind.REGION,
                    ResourceKind.AVAILABILITY_ZONE,
                }
                and resource.region
            ):
                region = regions.get(
                    (
                        resource.account_id,
                        resource.region,
                    )
                )

                if region is not None:
                    inferred.append(
                        self._inferred_relationship(
                            resource.ref,
                            region.ref,
                            RelationshipType.BELONGS_TO,
                            (
                                "resource region matches "
                                "discovered region"
                            ),
                        )
                    )

                    continue

            if (
                self._config.infer_cloud_hierarchy
                and resource.kind
                != ResourceKind.CLOUD_ACCOUNT
            ):
                account = accounts.get(
                    resource.account_id
                )

                if account is not None:
                    inferred.append(
                        self._inferred_relationship(
                            resource.ref,
                            account.ref,
                            RelationshipType.BELONGS_TO,
                            (
                                "resource account matches "
                                "discovered cloud account"
                            ),
                        )
                    )

        return tuple(
            inferred
        )

    @staticmethod
    def _inferred_relationship(
        source: ResourceRef,
        target: ResourceRef,
        relationship: RelationshipType,
        evidence: str,
    ) -> CloudRelationship:
        """Create a conservative inferred relationship."""

        return CloudRelationship(
            source=source,
            target=target,
            relationship=relationship,
            confidence=0.75,
            evidence=(evidence,),
            attributes={
                "osha.relationship.inferred": True,
            },
        )

    # ------------------------------------------------------------------
    # Deduplication
    # ------------------------------------------------------------------

    def _deduplicate(
        self,
        observations: Sequence[
            _ObservedRelationship
        ],
        inventory: InventorySnapshot,
    ) -> tuple[
        list[CloudRelationship],
        list[TopologyConflict],
        list[ExternalResource],
    ]:
        """Validate endpoints and deduplicate graph edges."""

        known_ids = {
            resource.resource_id
            for resource
            in inventory.resources
        }

        selected: dict[
            tuple[
                str,
                str,
                RelationshipType,
            ],
            _ObservedRelationship,
        ] = {}

        conflicts: list[
            TopologyConflict
        ] = []

        external: dict[
            str,
            ExternalResource,
        ] = {}

        for observation in observations:
            relationship = (
                observation.relationship
            )

            missing = [
                reference
                for reference in (
                    relationship.source,
                    relationship.target,
                )
                if reference.resource_id
                not in known_ids
            ]

            if missing:
                strategy = (
                    self._config.missing_endpoint_strategy
                )

                if (
                    strategy
                    == MissingEndpointStrategy.REJECT
                ):
                    raise CloudNormalizationError(
                        "topology relationship "
                        "references a resource absent "
                        "from the inventory",
                        context=CloudErrorContext(
                            provider=(
                                inventory.environment.provider
                            ),
                            account_id=(
                                inventory.environment.account_id
                            ),
                            region=(
                                inventory.environment.region
                            ),
                            operation=(
                                "validate_topology_endpoint"
                            ),
                            resource_id=(
                                missing[0].resource_id
                            ),
                        ),
                    )

                if (
                    strategy
                    == MissingEndpointStrategy.SKIP
                ):
                    continue

                for reference in missing:
                    external.setdefault(
                        reference.resource_id,
                        ExternalResource(
                            reference=reference
                        ),
                    )

            if (
                relationship.confidence
                < self._config.minimum_confidence
            ):
                continue

            key = (
                relationship.source.resource_id,
                relationship.target.resource_id,
                relationship.relationship,
            )

            existing = (
                selected.get(
                    key
                )
            )

            if existing is None:
                selected[
                    key
                ] = observation

                continue

            winner, merged, reason = (
                self._choose_duplicate(
                    existing,
                    observation,
                )
            )

            selected[
                key
            ] = _ObservedRelationship(
                relationship=merged,
                source_name=winner.source_name,
                priority=winner.priority,
            )

            conflicts.append(
                TopologyConflict(
                    source_resource_id=(
                        relationship.source.resource_id
                    ),
                    target_resource_id=(
                        relationship.target.resource_id
                    ),
                    relationship=(
                        relationship.relationship
                    ),
                    existing_source=(
                        existing.source_name
                    ),
                    incoming_source=(
                        observation.source_name
                    ),
                    selected_source=(
                        winner.source_name
                    ),
                    reason=reason,
                )
            )

        return (
            [
                item.relationship
                for item in selected.values()
            ],
            conflicts,
            list(
                external.values()
            ),
        )

    def _choose_duplicate(
        self,
        existing: _ObservedRelationship,
        incoming: _ObservedRelationship,
    ) -> tuple[
        _ObservedRelationship,
        CloudRelationship,
        str,
    ]:
        """Resolve duplicate relationship observations."""

        strategy = (
            self._config.duplicate_strategy
        )

        if (
            strategy
            == RelationshipDuplicateStrategy.ERROR
        ):
            raise CloudNormalizationError(
                "duplicate cloud topology relationship",
                context=CloudErrorContext(
                    provider=(
                        incoming.relationship.source.provider
                    ),
                    resource_id=(
                        incoming.relationship.source.resource_id
                    ),
                    operation=(
                        "deduplicate_relationship"
                    ),
                ),
            )

        if (
            strategy
            == RelationshipDuplicateStrategy.KEEP_FIRST
        ):
            return (
                existing,
                existing.relationship,
                "keep_first strategy",
            )

        if (
            strategy
            == RelationshipDuplicateStrategy.KEEP_HIGHEST_CONFIDENCE
        ):
            if (
                incoming.relationship.confidence
                > existing.relationship.confidence
            ):
                return (
                    incoming,
                    incoming.relationship,
                    (
                        "incoming relationship has "
                        "higher confidence"
                    ),
                )

            return (
                existing,
                existing.relationship,
                (
                    "existing relationship has "
                    "equal or higher confidence"
                ),
            )

        if (
            strategy
            == RelationshipDuplicateStrategy.KEEP_LATEST
        ):
            if (
                incoming.relationship.observed_at
                > existing.relationship.observed_at
            ):
                return (
                    incoming,
                    incoming.relationship,
                    (
                        "incoming relationship is newer"
                    ),
                )

            return (
                existing,
                existing.relationship,
                (
                    "existing relationship is newer "
                    "or has equal timestamp"
                ),
            )

        winner = (
            incoming
            if (
                incoming.relationship.confidence
                > existing.relationship.confidence
                or (
                    incoming.relationship.confidence
                    == existing.relationship.confidence
                    and incoming.priority
                    > existing.priority
                )
            )
            else existing
        )

        evidence = tuple(
            dict.fromkeys(
                (
                    *existing.relationship.evidence,
                    *incoming.relationship.evidence,
                )
            )
        )

        attributes = {
            **dict(
                existing.relationship.attributes
            ),
            **dict(
                incoming.relationship.attributes
            ),
        }

        merged_relationship = (
            CloudRelationship(
                source=(
                    winner.relationship.source
                ),
                target=(
                    winner.relationship.target
                ),
                relationship=(
                    winner.relationship.relationship
                ),
                confidence=max(
                    existing.relationship.confidence,
                    incoming.relationship.confidence,
                ),
                evidence=evidence,
                observed_at=max(
                    existing.relationship.observed_at,
                    incoming.relationship.observed_at,
                ),
                attributes=attributes,
            )
        )

        return (
            winner,
            merged_relationship,
            "relationship evidence merged",
        )


# ---------------------------------------------------------------------------
# Public API
# ---------------------------------------------------------------------------

__all__ = [
    "ExternalResource",
    "MissingEndpointStrategy",
    "RelationshipDuplicateStrategy",
    "TopologyConfig",
    "TopologyConflict",
    "TopologyDiscovery",
    "TopologyGraph",
    "TopologySnapshot",
    "TopologySource",
    "TopologySourceDiagnostic",
    "TopologySourceState",
    "TraversalDirection",
]
