"""
Storage replication modeling and analysis for the OSHA cloud collector.

This module provides provider-neutral storage replication intelligence for:

- block-storage replication
- object-storage replication
- file-storage replication
- same-zone and cross-zone replication
- cross-region replication
- geo-redundant storage
- multi-region storage
- synchronous replication
- asynchronous replication
- replication destinations
- replication lag
- pending replication bytes
- replication health
- replication topology
- replication coverage
- canonical CloudRelationship generation

It consumes normalized objects from:

    storage/inventory.py
    storage/metrics.py

Provider-specific replication APIs must be normalized before reaching this
module.

This module is observational. It does not enable replication, disable
replication, initiate synchronization, promote a replica, copy data, or
modify storage resources.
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
    HealthStatus,
    RelationshipType,
    ResourceRef,
)
from .inventory import (
    BlockVolume,
    FileStorage,
    ObjectStorage,
    StorageInventory,
    StorageReplication,
    StorageReplicationMode,
)
from .metrics import (
    StorageMetricBatch,
    StorageMetricIndex,
    StorageMetricName,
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
# Replication state
# ---------------------------------------------------------------------------

class StorageReplicationState(StrEnum):
    """Current normalized storage replication state."""

    HEALTHY = "healthy"

    SYNCING = "syncing"

    LAGGING = "lagging"

    DEGRADED = "degraded"

    FAILED = "failed"

    PAUSED = "paused"

    DISABLED = "disabled"

    UNKNOWN = "unknown"


# ---------------------------------------------------------------------------
# Replication scope
# ---------------------------------------------------------------------------

class StorageReplicationScope(StrEnum):
    """Placement scope between source and destination."""

    SAME_ZONE = "same_zone"

    CROSS_ZONE = "cross_zone"

    SAME_REGION = "same_region"

    CROSS_REGION = "cross_region"

    CROSS_ACCOUNT = "cross_account"

    MULTI_REGION = "multi_region"

    UNKNOWN = "unknown"


# ---------------------------------------------------------------------------
# Protection state
# ---------------------------------------------------------------------------

class StorageProtectionState(StrEnum):
    """Replication-derived storage protection state."""

    PROTECTED = "protected"

    DEGRADED = "degraded"

    UNPROTECTED = "unprotected"

    UNKNOWN = "unknown"


# ---------------------------------------------------------------------------
# Replication policy
# ---------------------------------------------------------------------------

@dataclass(
    frozen=True,
    slots=True,
    kw_only=True,
)
class StorageReplicationPolicy:
    """
    Operational policy used to interpret storage replication.

    Defaults are general OSHA policy starting points rather than provider
    guarantees.
    """

    warning_lag_seconds: float = 60.0

    critical_lag_seconds: float = 600.0

    warning_pending_bytes: int = (
        1024 ** 3
    )

    critical_pending_bytes: int = (
        10 * 1024 ** 3
    )

    acceptable_health_percent: float = 99.0

    critical_health_percent: float = 90.0

    require_replication: bool = False

    minimum_destinations: int = 1

    require_cross_zone: bool = False

    require_cross_region: bool = False

    def __post_init__(self) -> None:
        if self.warning_lag_seconds < 0:
            raise ValueError(
                "warning_lag_seconds must "
                "not be negative"
            )

        if (
            self.critical_lag_seconds
            <= self.warning_lag_seconds
        ):
            raise ValueError(
                "critical_lag_seconds must "
                "exceed warning_lag_seconds"
            )

        if self.warning_pending_bytes < 0:
            raise ValueError(
                "warning_pending_bytes must "
                "not be negative"
            )

        if (
            self.critical_pending_bytes
            <= self.warning_pending_bytes
        ):
            raise ValueError(
                "critical_pending_bytes must "
                "exceed warning_pending_bytes"
            )

        if not (
            0.0
            <= self.acceptable_health_percent
            <= 100.0
        ):
            raise ValueError(
                "acceptable_health_percent "
                "must be between 0 and 100"
            )

        if not (
            0.0
            <= self.critical_health_percent
            <= 100.0
        ):
            raise ValueError(
                "critical_health_percent "
                "must be between 0 and 100"
            )

        if (
            self.critical_health_percent
            >= self.acceptable_health_percent
        ):
            raise ValueError(
                "critical_health_percent must "
                "be lower than "
                "acceptable_health_percent"
            )

        if self.minimum_destinations < 0:
            raise ValueError(
                "minimum_destinations must "
                "not be negative"
            )


# ---------------------------------------------------------------------------
# Replication link
# ---------------------------------------------------------------------------

@dataclass(
    frozen=True,
    slots=True,
    kw_only=True,
)
class StorageReplicationLink:
    """One normalized source -> destination storage replication link."""

    source: ResourceRef

    destination: ResourceRef

    mode: StorageReplicationMode

    scope: StorageReplicationScope

    state: StorageReplicationState = (
        StorageReplicationState.UNKNOWN
    )

    synchronous: bool | None = None

    lag_seconds: float | None = None

    pending_bytes: int | None = None

    health_percent: float | None = None

    observed_at: datetime = field(
        default_factory=utc_now
    )

    attributes: Mapping[str, Any] = field(
        default_factory=lambda: MappingProxyType({})
    )

    def __post_init__(self) -> None:
        if (
            self.source.resource_id
            == self.destination.resource_id
        ):
            raise ValueError(
                "replication source and "
                "destination must differ"
            )

        if (
            self.lag_seconds is not None
            and self.lag_seconds < 0
        ):
            raise ValueError(
                "lag_seconds must not "
                "be negative"
            )

        if (
            self.pending_bytes is not None
            and self.pending_bytes < 0
        ):
            raise ValueError(
                "pending_bytes must not "
                "be negative"
            )

        if (
            self.health_percent is not None
            and not (
                0.0
                <= self.health_percent
                <= 100.0
            )
        ):
            raise ValueError(
                "health_percent must be "
                "between 0 and 100"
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

    def to_relationship(
        self,
    ) -> CloudRelationship:
        """Convert to canonical topology relationship."""

        return CloudRelationship(
            source=self.source,
            target=self.destination,
            relationship=(
                RelationshipType.REPLICATES_TO
            ),
            confidence=1.0,
            evidence=(
                "normalized storage "
                "replication configuration",
            ),
            attributes={
                **dict(
                    self.attributes
                ),
                "storage.replication.mode": (
                    self.mode.value
                ),
                "storage.replication.scope": (
                    self.scope.value
                ),
                "storage.replication.state": (
                    self.state.value
                ),
                "storage.replication.synchronous": (
                    self.synchronous
                ),
                "storage.replication.lag_seconds": (
                    self.lag_seconds
                ),
                "storage.replication.pending_bytes": (
                    self.pending_bytes
                ),
                "storage.replication.health_percent": (
                    self.health_percent
                ),
            },
        )


# ---------------------------------------------------------------------------
# Resource protection
# ---------------------------------------------------------------------------

@dataclass(
    frozen=True,
    slots=True,
    kw_only=True,
)
class StorageReplicationAssessment:
    """Replication assessment for one source storage resource."""

    resource: ResourceRef

    state: StorageProtectionState

    health: HealthStatus

    destination_count: int

    healthy_destination_count: int

    cross_zone: bool

    cross_region: bool

    maximum_lag_seconds: float | None

    pending_bytes: int | None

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
# Replication topology
# ---------------------------------------------------------------------------

@dataclass(
    frozen=True,
    slots=True,
    kw_only=True,
)
class StorageReplicationTopology:
    """Immutable normalized storage replication topology."""

    links: tuple[
        StorageReplicationLink,
        ...
    ]

    built_at: datetime = field(
        default_factory=utc_now
    )

    metadata: Mapping[str, Any] = field(
        default_factory=lambda: MappingProxyType({})
    )

    def __post_init__(self) -> None:
        object.__setattr__(
            self,
            "links",
            tuple(
                self.links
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
        """Return canonical topology relationships."""

        return tuple(
            link.to_relationship()
            for link
            in self.links
        )

    def summary(
        self,
    ) -> dict[str, Any]:
        """Return replication topology summary."""

        states = Counter(
            link.state.value
            for link
            in self.links
        )

        modes = Counter(
            link.mode.value
            for link
            in self.links
        )

        scopes = Counter(
            link.scope.value
            for link
            in self.links
        )

        sources = {
            link.source.resource_id
            for link
            in self.links
        }

        destinations = {
            link.destination.resource_id
            for link
            in self.links
        }

        lag_values = [
            link.lag_seconds
            for link
            in self.links
            if (
                link.lag_seconds
                is not None
            )
        ]

        pending_values = [
            link.pending_bytes
            for link
            in self.links
            if (
                link.pending_bytes
                is not None
            )
        ]

        return {
            "link_count": (
                len(
                    self.links
                )
            ),
            "source_count": (
                len(
                    sources
                )
            ),
            "destination_count": (
                len(
                    destinations
                )
            ),
            "cross_zone_links": sum(
                1
                for link
                in self.links
                if link.scope
                == StorageReplicationScope.CROSS_ZONE
            ),
            "cross_region_links": sum(
                1
                for link
                in self.links
                if link.scope
                in {
                    StorageReplicationScope.CROSS_REGION,
                    StorageReplicationScope.MULTI_REGION,
                }
            ),
            "maximum_lag_seconds": (
                max(
                    lag_values
                )
                if lag_values
                else None
            ),
            "maximum_pending_bytes": (
                max(
                    pending_values
                )
                if pending_values
                else None
            ),
            "by_state": dict(
                sorted(
                    states.items()
                )
            ),
            "by_mode": dict(
                sorted(
                    modes.items()
                )
            ),
            "by_scope": dict(
                sorted(
                    scopes.items()
                )
            ),
            "built_at": (
                self.built_at.isoformat()
            ),
        }


# ---------------------------------------------------------------------------
# Topology builder
# ---------------------------------------------------------------------------

class StorageReplicationTopologyBuilder:
    """Build replication topology from storage inventory and telemetry."""

    __slots__ = (
        "_inventory",
        "_metrics",
        "_policy",
        "_resources",
        "_native",
    )

    def __init__(
        self,
        inventory: StorageInventory,
        metrics: StorageMetricBatch | None = None,
        *,
        policy: StorageReplicationPolicy | None = None,
    ) -> None:
        self._inventory = (
            inventory
        )

        self._metrics = (
            StorageMetricIndex(
                metrics
            )
            if metrics is not None
            else None
        )

        self._policy = (
            policy
            or StorageReplicationPolicy()
        )

        self._resources = {
            resource.resource_id: resource
            for resource
            in inventory.resources
        }

        self._native = {
            resource.native_id: resource
            for resource
            in inventory.resources
        }

    @property
    def policy(
        self,
    ) -> StorageReplicationPolicy:
        """Return replication policy."""

        return self._policy

    # ------------------------------------------------------------------
    # Build
    # ------------------------------------------------------------------

    def build(
        self,
    ) -> StorageReplicationTopology:
        """Build normalized storage replication topology."""

        links: list[
            StorageReplicationLink
        ] = []

        seen: set[
            tuple[
                str,
                str,
            ]
        ] = set()

        for (
            resource,
            replication,
        ) in self._replication_sources():
            for destination_id in (
                replication.destination_resource_ids
            ):
                destination = (
                    self._resolve(
                        destination_id
                    )
                )

                if destination is None:
                    continue

                if (
                    resource.resource_id
                    == destination.resource_id
                ):
                    continue

                key = (
                    resource.resource_id,
                    destination.resource_id,
                )

                if key in seen:
                    continue

                seen.add(
                    key
                )

                links.append(
                    self._build_link(
                        resource,
                        destination,
                        replication,
                    )
                )

        return StorageReplicationTopology(
            links=tuple(
                sorted(
                    links,
                    key=lambda link: (
                        link.source.resource_id,
                        link.destination.resource_id,
                    ),
                )
            ),
            metadata={
                "storage_resource_count": (
                    len(
                        self._inventory.resources
                    )
                ),
                "metric_aware": (
                    self._metrics
                    is not None
                ),
            },
        )

    # ------------------------------------------------------------------
    # Sources
    # ------------------------------------------------------------------

    def _replication_sources(
        self,
    ) -> tuple[
        tuple[
            CloudResource,
            StorageReplication,
        ],
        ...
    ]:
        """Return storage resources with replication configuration."""

        result: list[
            tuple[
                CloudResource,
                StorageReplication,
            ]
        ] = []

        for volume in (
            self._inventory.block_volumes
        ):
            if (
                volume.replication
                is not None
            ):
                result.append(
                    (
                        volume.resource,
                        volume.replication,
                    )
                )

        for storage in (
            self._inventory.object_stores
        ):
            if (
                storage.replication
                is not None
            ):
                result.append(
                    (
                        storage.resource,
                        storage.replication,
                    )
                )

        for storage in (
            self._inventory.file_stores
        ):
            if (
                storage.replication
                is not None
            ):
                result.append(
                    (
                        storage.resource,
                        storage.replication,
                    )
                )

        return tuple(
            result
        )

    # ------------------------------------------------------------------
    # Resolution
    # ------------------------------------------------------------------

    def _resolve(
        self,
        identifier: str,
    ) -> CloudResource | None:
        """Resolve canonical or native resource identifier."""

        return (
            self._resources.get(
                identifier
            )
            or self._native.get(
                identifier
            )
        )

    # ------------------------------------------------------------------
    # Link
    # ------------------------------------------------------------------

    def _build_link(
        self,
        source: CloudResource,
        destination: CloudResource,
        replication: StorageReplication,
    ) -> StorageReplicationLink:
        """Build one replication link."""

        lag = self._latest_metric(
            source.resource_id,
            StorageMetricName.REPLICATION_LAG,
        )

        pending_value = (
            self._latest_metric(
                source.resource_id,
                StorageMetricName.REPLICATION_PENDING_BYTES,
            )
        )

        health_percent = (
            self._latest_metric(
                source.resource_id,
                StorageMetricName.REPLICATION_HEALTH,
            )
        )

        pending = (
            int(
                pending_value
            )
            if pending_value
            is not None
            else None
        )

        scope = self._scope(
            source,
            destination,
            replication,
        )

        state = self._state(
            replication,
            destination,
            lag_seconds=lag,
            pending_bytes=pending,
            health_percent=(
                health_percent
            ),
        )

        return StorageReplicationLink(
            source=source.ref,
            destination=(
                destination.ref
            ),
            mode=(
                replication.mode
            ),
            scope=scope,
            state=state,
            synchronous=(
                replication.synchronous
            ),
            lag_seconds=lag,
            pending_bytes=pending,
            health_percent=(
                health_percent
            ),
            attributes={
                "storage.replication.enabled": (
                    replication.enabled
                ),
            },
        )

    # ------------------------------------------------------------------
    # Metrics
    # ------------------------------------------------------------------

    def _latest_metric(
        self,
        resource_id: str,
        name: StorageMetricName,
    ) -> float | None:
        """Return latest normalized replication metric."""

        if self._metrics is None:
            return None

        point = (
            self._metrics.latest(
                resource_id=resource_id,
                name=name,
            )
        )

        if point is None:
            return None

        return float(
            point.value
        )

    # ------------------------------------------------------------------
    # State
    # ------------------------------------------------------------------

    def _state(
        self,
        replication: StorageReplication,
        destination: CloudResource,
        *,
        lag_seconds: float | None,
        pending_bytes: int | None,
        health_percent: float | None,
    ) -> StorageReplicationState:
        """Evaluate normalized replication state."""

        if (
            replication.enabled is False
        ):
            return (
                StorageReplicationState.DISABLED
            )

        if (
            destination.health
            == HealthStatus.CRITICAL
        ):
            return (
                StorageReplicationState.FAILED
            )

        if (
            destination.health
            == HealthStatus.UNHEALTHY
        ):
            return (
                StorageReplicationState.DEGRADED
            )

        if (
            health_percent is not None
            and health_percent
            <= self._policy.critical_health_percent
        ):
            return (
                StorageReplicationState.FAILED
            )

        if (
            lag_seconds is not None
            and lag_seconds
            >= self._policy.critical_lag_seconds
        ):
            return (
                StorageReplicationState.LAGGING
            )

        if (
            pending_bytes is not None
            and pending_bytes
            >= self._policy.critical_pending_bytes
        ):
            return (
                StorageReplicationState.LAGGING
            )

        if (
            (
                health_percent is not None
                and health_percent
                < self._policy.acceptable_health_percent
            )
            or (
                lag_seconds is not None
                and lag_seconds
                >= self._policy.warning_lag_seconds
            )
            or (
                pending_bytes is not None
                and pending_bytes
                >= self._policy.warning_pending_bytes
            )
        ):
            return (
                StorageReplicationState.DEGRADED
            )

        if (
            destination.health
            == HealthStatus.HEALTHY
        ):
            return (
                StorageReplicationState.HEALTHY
            )

        if replication.enabled is True:
            return (
                StorageReplicationState.HEALTHY
            )

        return (
            StorageReplicationState.UNKNOWN
        )

    # ------------------------------------------------------------------
    # Scope
    # ------------------------------------------------------------------

    @staticmethod
    def _scope(
        source: CloudResource,
        destination: CloudResource,
        replication: StorageReplication,
    ) -> StorageReplicationScope:
        """Determine replication placement scope."""

        if (
            source.account_id
            != destination.account_id
        ):
            return (
                StorageReplicationScope.CROSS_ACCOUNT
            )

        if (
            replication.mode
            == StorageReplicationMode.MULTI_REGION
        ):
            return (
                StorageReplicationScope.MULTI_REGION
            )

        if (
            source.region is not None
            and destination.region is not None
            and source.region
            != destination.region
        ):
            return (
                StorageReplicationScope.CROSS_REGION
            )

        source_zone = (
            source.availability_zone
        )

        destination_zone = (
            destination.availability_zone
        )

        if (
            source_zone is not None
            and destination_zone is not None
        ):
            if (
                source_zone
                == destination_zone
            ):
                return (
                    StorageReplicationScope.SAME_ZONE
                )

            return (
                StorageReplicationScope.CROSS_ZONE
            )

        if (
            source.region is not None
            and source.region
            == destination.region
        ):
            return (
                StorageReplicationScope.SAME_REGION
            )

        return (
            StorageReplicationScope.UNKNOWN
        )


# ---------------------------------------------------------------------------
# Analyzer
# ---------------------------------------------------------------------------

class StorageReplicationAnalyzer:
    """Analyze storage replication connectivity and protection."""

    __slots__ = (
        "_topology",
        "_inventory",
        "_policy",
        "_outgoing",
        "_incoming",
    )

    def __init__(
        self,
        topology: StorageReplicationTopology,
        inventory: StorageInventory,
        *,
        policy: StorageReplicationPolicy | None = None,
    ) -> None:
        self._topology = (
            topology
        )

        self._inventory = (
            inventory
        )

        self._policy = (
            policy
            or StorageReplicationPolicy()
        )

        self._outgoing: dict[
            str,
            list[
                StorageReplicationLink
            ],
        ] = defaultdict(
            list
        )

        self._incoming: dict[
            str,
            list[
                StorageReplicationLink
            ],
        ] = defaultdict(
            list
        )

        for link in (
            topology.links
        ):
            self._outgoing[
                link.source.resource_id
            ].append(
                link
            )

            self._incoming[
                link.destination.resource_id
            ].append(
                link
            )

    @property
    def topology(
        self,
    ) -> StorageReplicationTopology:
        """Return analyzed topology."""

        return self._topology

    # ------------------------------------------------------------------
    # Destinations / sources
    # ------------------------------------------------------------------

    def destinations(
        self,
        resource_id: str,
    ) -> tuple[
        ResourceRef,
        ...
    ]:
        """Return direct replication destinations."""

        return tuple(
            link.destination
            for link
            in self._outgoing.get(
                resource_id,
                (),
            )
        )

    def sources(
        self,
        resource_id: str,
    ) -> tuple[
        ResourceRef,
        ...
    ]:
        """Return direct replication sources."""

        return tuple(
            link.source
            for link
            in self._incoming.get(
                resource_id,
                (),
            )
        )

    # ------------------------------------------------------------------
    # Descendants
    # ------------------------------------------------------------------

    def descendants(
        self,
        resource_id: str,
        *,
        max_depth: int = 10,
    ) -> tuple[
        ResourceRef,
        ...
    ]:
        """Return transitive replication descendants."""

        if max_depth < 0:
            raise ValueError(
                "max_depth must not be negative"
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

            for link in (
                self._outgoing.get(
                    current,
                    (),
                )
            ):
                destination = (
                    link.destination
                )

                if (
                    destination.resource_id
                    in visited
                ):
                    continue

                visited.add(
                    destination.resource_id
                )

                result.append(
                    destination
                )

                queue.append(
                    (
                        destination.resource_id,
                        depth + 1,
                    )
                )

        return tuple(
            result
        )

    # ------------------------------------------------------------------
    # Assessment
    # ------------------------------------------------------------------

    def assess(
        self,
        resource: ResourceRef,
    ) -> StorageReplicationAssessment:
        """Assess replication protection for one storage resource."""

        links = tuple(
            self._outgoing.get(
                resource.resource_id,
                (),
            )
        )

        reasons: list[
            str
        ] = []

        if not links:
            if (
                self._policy.require_replication
            ):
                return StorageReplicationAssessment(
                    resource=resource,
                    state=(
                        StorageProtectionState.UNPROTECTED
                    ),
                    health=(
                        HealthStatus.UNHEALTHY
                    ),
                    destination_count=0,
                    healthy_destination_count=0,
                    cross_zone=False,
                    cross_region=False,
                    maximum_lag_seconds=None,
                    pending_bytes=None,
                    reasons=(
                        "replication is required "
                        "but no destination exists",
                    ),
                )

            return StorageReplicationAssessment(
                resource=resource,
                state=(
                    StorageProtectionState.UNKNOWN
                ),
                health=(
                    HealthStatus.UNKNOWN
                ),
                destination_count=0,
                healthy_destination_count=0,
                cross_zone=False,
                cross_region=False,
                maximum_lag_seconds=None,
                pending_bytes=None,
                reasons=(
                    "no normalized replication "
                    "destination is configured",
                ),
            )

        healthy_states = {
            StorageReplicationState.HEALTHY,
        }

        healthy = sum(
            1
            for link
            in links
            if link.state
            in healthy_states
        )

        cross_zone = any(
            link.scope
            in {
                StorageReplicationScope.CROSS_ZONE,
                StorageReplicationScope.CROSS_REGION,
                StorageReplicationScope.MULTI_REGION,
            }
            for link
            in links
        )

        cross_region = any(
            link.scope
            in {
                StorageReplicationScope.CROSS_REGION,
                StorageReplicationScope.MULTI_REGION,
            }
            for link
            in links
        )

        lag_values = [
            link.lag_seconds
            for link
            in links
            if link.lag_seconds
            is not None
        ]

        pending_values = [
            link.pending_bytes
            for link
            in links
            if link.pending_bytes
            is not None
        ]

        maximum_lag = (
            max(
                lag_values
            )
            if lag_values
            else None
        )

        pending = (
            max(
                pending_values
            )
            if pending_values
            else None
        )

        state = (
            StorageProtectionState.PROTECTED
        )

        health = (
            HealthStatus.HEALTHY
        )

        if (
            len(
                links
            )
            < self._policy.minimum_destinations
        ):
            state = (
                StorageProtectionState.UNPROTECTED
            )

            health = (
                HealthStatus.UNHEALTHY
            )

            reasons.append(
                "replication destination count "
                "is below configured minimum"
            )

        if (
            self._policy.require_cross_zone
            and not cross_zone
        ):
            state = (
                StorageProtectionState.DEGRADED
            )

            if (
                health
                == HealthStatus.HEALTHY
            ):
                health = (
                    HealthStatus.DEGRADED
                )

            reasons.append(
                "cross-zone replication is "
                "required by policy"
            )

        if (
            self._policy.require_cross_region
            and not cross_region
        ):
            state = (
                StorageProtectionState.DEGRADED
            )

            if (
                health
                == HealthStatus.HEALTHY
            ):
                health = (
                    HealthStatus.DEGRADED
                )

            reasons.append(
                "cross-region replication is "
                "required by policy"
            )

        if any(
            link.state
            == StorageReplicationState.FAILED
            for link
            in links
        ):
            state = (
                StorageProtectionState.UNPROTECTED
            )

            health = (
                HealthStatus.CRITICAL
            )

            reasons.append(
                "at least one replication "
                "destination is failed"
            )

        elif any(
            link.state
            in {
                StorageReplicationState.LAGGING,
                StorageReplicationState.DEGRADED,
                StorageReplicationState.SYNCING,
            }
            for link
            in links
        ):
            if (
                state
                == StorageProtectionState.PROTECTED
            ):
                state = (
                    StorageProtectionState.DEGRADED
                )

            if (
                health
                == HealthStatus.HEALTHY
            ):
                health = (
                    HealthStatus.DEGRADED
                )

            reasons.append(
                "at least one replication "
                "destination is degraded"
            )

        if not reasons:
            reasons.append(
                "storage replication is within "
                "configured policy"
            )

        return StorageReplicationAssessment(
            resource=resource,
            state=state,
            health=health,
            destination_count=(
                len(
                    links
                )
            ),
            healthy_destination_count=(
                healthy
            ),
            cross_zone=cross_zone,
            cross_region=cross_region,
            maximum_lag_seconds=(
                maximum_lag
            ),
            pending_bytes=pending,
            reasons=tuple(
                reasons
            ),
        )

    # ------------------------------------------------------------------
    # Cycles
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
        """
        Detect storage-replication cycles.

        Bidirectional/multi-primary configurations can make cycles
        intentional, so cycles are reported rather than automatically
        classified as failures.
        """

        nodes: set[
            str
        ] = set()

        for link in (
            self._topology.links
        ):
            nodes.add(
                link.source.resource_id
            )

            nodes.add(
                link.destination.resource_id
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

        result: list[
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

            for link in (
                self._outgoing.get(
                    resource_id,
                    (),
                )
            ):
                target = (
                    link.destination.resource_id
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

                        result.append(
                            cycle
                        )

            stack.pop()

            active.remove(
                resource_id
            )

        for node in nodes:
            if node not in visited:
                visit(
                    node
                )

        return tuple(
            result
        )

    # ------------------------------------------------------------------
    # Summary
    # ------------------------------------------------------------------

    def summary(
        self,
    ) -> dict[str, Any]:
        """Return replication-analysis summary."""

        resource_map = {
            resource.resource_id: resource.ref
            for resource
            in self._inventory.resources
        }

        assessed = [
            self.assess(
                resource
            )
            for resource_id, resource
            in resource_map.items()
            if (
                resource_id
                in self._outgoing
                or (
                    self._policy.require_replication
                    and resource.kind.value
                    != "storage.snapshot"
                )
            )
        ]

        protection = Counter(
            item.state.value
            for item
            in assessed
        )

        health = Counter(
            item.health.value
            for item
            in assessed
        )

        return {
            **self._topology.summary(),
            "assessed_resource_count": (
                len(
                    assessed
                )
            ),
            "replication_cycles": (
                len(
                    self.detect_cycles()
                )
            ),
            "by_protection_state": dict(
                sorted(
                    protection.items()
                )
            ),
            "by_health": dict(
                sorted(
                    health.items()
                )
            ),
        }


# ---------------------------------------------------------------------------
# Dashboard representation
# ---------------------------------------------------------------------------

def storage_replication_dashboard_data(
    topology: StorageReplicationTopology,
    inventory: StorageInventory,
    *,
    policy: StorageReplicationPolicy | None = None,
) -> dict[str, Any]:
    """Return storage replication data suitable for OSHA's console."""

    analyzer = (
        StorageReplicationAnalyzer(
            topology,
            inventory,
            policy=policy,
        )
    )

    source_refs = {
        link.source.resource_id: (
            link.source
        )
        for link
        in topology.links
    }

    assessments = [
        analyzer.assess(
            resource
        )
        for resource
        in source_refs.values()
    ]

    return {
        "summary": (
            analyzer.summary()
        ),
        "links": [
            {
                "source": (
                    link.source.resource_id
                ),
                "destination": (
                    link.destination.resource_id
                ),
                "mode": (
                    link.mode.value
                ),
                "scope": (
                    link.scope.value
                ),
                "state": (
                    link.state.value
                ),
                "synchronous": (
                    link.synchronous
                ),
                "lag_seconds": (
                    link.lag_seconds
                ),
                "pending_bytes": (
                    link.pending_bytes
                ),
                "health_percent": (
                    link.health_percent
                ),
            }
            for link
            in topology.links
        ],
        "resources": [
            {
                "resource_id": (
                    item.resource.resource_id
                ),
                "protection_state": (
                    item.state.value
                ),
                "health": (
                    item.health.value
                ),
                "destination_count": (
                    item.destination_count
                ),
                "healthy_destination_count": (
                    item.healthy_destination_count
                ),
                "cross_zone": (
                    item.cross_zone
                ),
                "cross_region": (
                    item.cross_region
                ),
                "maximum_lag_seconds": (
                    item.maximum_lag_seconds
                ),
                "pending_bytes": (
                    item.pending_bytes
                ),
                "reasons": list(
                    item.reasons
                ),
            }
            for item
            in assessments
        ],
        "cycles": [
            list(
                cycle
            )
            for cycle
            in analyzer.detect_cycles()
        ],
    }


# ---------------------------------------------------------------------------
# Public API
# ---------------------------------------------------------------------------

__all__ = [
    "StorageProtectionState",
    "StorageReplicationAnalyzer",
    "StorageReplicationAssessment",
    "StorageReplicationLink",
    "StorageReplicationPolicy",
    "StorageReplicationScope",
    "StorageReplicationState",
    "StorageReplicationTopology",
    "StorageReplicationTopologyBuilder",
    "storage_replication_dashboard_data",
]
