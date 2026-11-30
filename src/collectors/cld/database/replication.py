"""
Database replication modeling and analysis for the OSHA cloud collector.

This module models provider-neutral database replication relationships.

It covers:

- primary -> replica relationships
- writer -> reader relationships
- synchronous replication
- asynchronous replication
- semi-synchronous replication
- multi-primary arrangements
- cross-zone replication
- cross-region replication
- cross-account replication
- replication lag
- replication health
- replica availability
- replication topology
- replication groups
- replica promotion readiness
- normalized CloudRelationship generation

The module consumes normalized database inventory and database telemetry.

Provider-specific replication APIs must be normalized before reaching this
module.

This module observes replication state. It does not promote replicas, change
replication configuration, initiate failover, or execute database commands.
"""

from __future__ import annotations

from collections import Counter, defaultdict, deque
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from datetime import datetime, timezone
from enum import StrEnum
from types import MappingProxyType
from typing import Any

from ..core.models import (
    CloudRelationship,
    HealthStatus,
    RelationshipType,
    ResourceRef,
)
from .inventory import (
    DatabaseInstance,
    DatabaseInventory,
    DatabaseInventoryIndex,
    DatabaseRole,
    ReplicationMode,
)
from .metrics import (
    DatabaseMetricBatch,
    DatabaseMetricIndex,
    DatabaseMetricName,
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
    """Return an immutable shallow mapping."""

    if not values:
        return MappingProxyType({})

    return MappingProxyType(
        dict(values)
    )


# ---------------------------------------------------------------------------
# Replication state
# ---------------------------------------------------------------------------

class ReplicationState(StrEnum):
    """Normalized current replication state."""

    HEALTHY = "healthy"

    LAGGING = "lagging"

    DEGRADED = "degraded"

    BROKEN = "broken"

    PAUSED = "paused"

    INITIALIZING = "initializing"

    UNKNOWN = "unknown"


# ---------------------------------------------------------------------------
# Replica readiness
# ---------------------------------------------------------------------------

class ReplicaReadiness(StrEnum):
    """Approximate readiness for failover/promotion."""

    READY = "ready"

    DEGRADED = "degraded"

    NOT_READY = "not_ready"

    UNKNOWN = "unknown"


# ---------------------------------------------------------------------------
# Replication scope
# ---------------------------------------------------------------------------

class ReplicationScope(StrEnum):
    """Placement scope between source and replica."""

    SAME_ZONE = "same_zone"

    CROSS_ZONE = "cross_zone"

    CROSS_REGION = "cross_region"

    CROSS_ACCOUNT = "cross_account"

    UNKNOWN = "unknown"


# ---------------------------------------------------------------------------
# Replication policy
# ---------------------------------------------------------------------------

@dataclass(
    frozen=True,
    slots=True,
    kw_only=True,
)
class ReplicationPolicy:
    """
    Policy used for replication health interpretation.

    These are operational defaults rather than provider guarantees.
    """

    warning_lag_seconds: float = 30.0

    critical_lag_seconds: float = 300.0

    acceptable_health_percent: float = 99.0

    critical_health_percent: float = 90.0

    require_healthy_replica_for_readiness: bool = True

    require_running_replica_for_readiness: bool = True

    def __post_init__(self) -> None:
        if self.warning_lag_seconds < 0:
            raise ValueError(
                "warning_lag_seconds must not "
                "be negative"
            )

        if (
            self.critical_lag_seconds
            <= self.warning_lag_seconds
        ):
            raise ValueError(
                "critical_lag_seconds must be "
                "greater than warning_lag_seconds"
            )

        if not (
            0.0
            <= self.acceptable_health_percent
            <= 100.0
        ):
            raise ValueError(
                "acceptable_health_percent must "
                "be between 0 and 100"
            )

        if not (
            0.0
            <= self.critical_health_percent
            <= 100.0
        ):
            raise ValueError(
                "critical_health_percent must "
                "be between 0 and 100"
            )

        if (
            self.critical_health_percent
            >= self.acceptable_health_percent
        ):
            raise ValueError(
                "critical_health_percent must be "
                "lower than acceptable_health_percent"
            )


# ---------------------------------------------------------------------------
# Replication link
# ---------------------------------------------------------------------------

@dataclass(
    frozen=True,
    slots=True,
    kw_only=True,
)
class ReplicationLink:
    """One directed database replication relationship."""

    source: ResourceRef

    replica: ResourceRef

    mode: ReplicationMode

    scope: ReplicationScope

    state: ReplicationState = (
        ReplicationState.UNKNOWN
    )

    lag_seconds: float | None = None

    lag_bytes: int | None = None

    health_percent: float | None = None

    replication_group_id: str | None = None

    shard_id: str | None = None

    cross_region: bool = False

    cross_account: bool = False

    observed_at: datetime = field(
        default_factory=utc_now
    )

    attributes: Mapping[str, Any] = field(
        default_factory=lambda: MappingProxyType({})
    )

    def __post_init__(self) -> None:
        if (
            self.source.resource_id
            == self.replica.resource_id
        ):
            raise ValueError(
                "replication source and replica "
                "must be different resources"
            )

        if (
            self.lag_seconds is not None
            and self.lag_seconds < 0
        ):
            raise ValueError(
                "lag_seconds must not be negative"
            )

        if (
            self.lag_bytes is not None
            and self.lag_bytes < 0
        ):
            raise ValueError(
                "lag_bytes must not be negative"
            )

        if self.health_percent is not None:
            if not (
                0.0
                <= self.health_percent
                <= 100.0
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
        """Convert replication link into canonical OSHA topology edge."""

        attributes = {
            **dict(
                self.attributes
            ),
            "database.replication.mode": (
                self.mode.value
            ),
            "database.replication.scope": (
                self.scope.value
            ),
            "database.replication.state": (
                self.state.value
            ),
            "database.replication.lag_seconds": (
                self.lag_seconds
            ),
            "database.replication.lag_bytes": (
                self.lag_bytes
            ),
            "database.replication.health_percent": (
                self.health_percent
            ),
            "database.replication.group_id": (
                self.replication_group_id
            ),
            "database.replication.shard_id": (
                self.shard_id
            ),
            "database.replication.cross_region": (
                self.cross_region
            ),
            "database.replication.cross_account": (
                self.cross_account
            ),
        }

        return CloudRelationship(
            source=self.source,
            target=self.replica,
            relationship=(
                RelationshipType.REPLICATES_TO
            ),
            confidence=1.0,
            evidence=(
                "normalized database replication "
                "configuration",
            ),
            observed_at=(
                self.observed_at
            ),
            attributes=attributes,
        )


# ---------------------------------------------------------------------------
# Replica assessment
# ---------------------------------------------------------------------------

@dataclass(
    frozen=True,
    slots=True,
    kw_only=True,
)
class ReplicaAssessment:
    """Health and promotion-readiness assessment for one replica."""

    source: ResourceRef

    replica: ResourceRef

    state: ReplicationState

    readiness: ReplicaReadiness

    lag_seconds: float | None

    lag_bytes: int | None

    health_percent: float | None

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
# Replication group
# ---------------------------------------------------------------------------

@dataclass(
    frozen=True,
    slots=True,
    kw_only=True,
)
class ReplicationGroup:
    """Logical replication group."""

    group_id: str

    sources: tuple[
        ResourceRef,
        ...
    ]

    replicas: tuple[
        ResourceRef,
        ...
    ]

    links: tuple[
        ReplicationLink,
        ...
    ]

    mode: ReplicationMode = (
        ReplicationMode.UNKNOWN
    )

    shard_id: str | None = None

    attributes: Mapping[str, Any] = field(
        default_factory=lambda: MappingProxyType({})
    )

    def __post_init__(self) -> None:
        object.__setattr__(
            self,
            "group_id",
            _require_text(
                "group_id",
                self.group_id,
            ),
        )

        object.__setattr__(
            self,
            "sources",
            tuple(
                self.sources
            ),
        )

        object.__setattr__(
            self,
            "replicas",
            tuple(
                self.replicas
            ),
        )

        object.__setattr__(
            self,
            "links",
            tuple(
                self.links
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
# Replication topology
# ---------------------------------------------------------------------------

@dataclass(
    frozen=True,
    slots=True,
    kw_only=True,
)
class ReplicationTopology:
    """Immutable database replication topology."""

    links: tuple[
        ReplicationLink,
        ...
    ]

    groups: tuple[
        ReplicationGroup,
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
            "links",
            tuple(
                self.links
            ),
        )

        object.__setattr__(
            self,
            "groups",
            tuple(
                self.groups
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
        """Return normalized topology relationships."""

        return tuple(
            link.to_relationship()
            for link
            in self.links
        )

    def summary(
        self,
    ) -> dict[str, Any]:
        """Return replication topology summary."""

        state_counts = Counter(
            link.state.value
            for link
            in self.links
        )

        scope_counts = Counter(
            link.scope.value
            for link
            in self.links
        )

        mode_counts = Counter(
            link.mode.value
            for link
            in self.links
        )

        lag_values = [
            link.lag_seconds
            for link
            in self.links
            if link.lag_seconds
            is not None
        ]

        return {
            "link_count": (
                len(
                    self.links
                )
            ),
            "group_count": (
                len(
                    self.groups
                )
            ),
            "cross_region_links": sum(
                1
                for link
                in self.links
                if link.cross_region
            ),
            "cross_account_links": sum(
                1
                for link
                in self.links
                if link.cross_account
            ),
            "maximum_lag_seconds": (
                max(
                    lag_values
                )
                if lag_values
                else None
            ),
            "by_state": dict(
                sorted(
                    state_counts.items()
                )
            ),
            "by_scope": dict(
                sorted(
                    scope_counts.items()
                )
            ),
            "by_mode": dict(
                sorted(
                    mode_counts.items()
                )
            ),
            "built_at": (
                self.built_at.isoformat()
            ),
        }


# ---------------------------------------------------------------------------
# Replication builder
# ---------------------------------------------------------------------------

class ReplicationTopologyBuilder:
    """
    Build replication topology from DatabaseInventory and telemetry.
    """

    __slots__ = (
        "_inventory",
        "_inventory_index",
        "_metrics",
        "_policy",
    )

    def __init__(
        self,
        inventory: DatabaseInventory,
        metrics: DatabaseMetricBatch | None = None,
        *,
        policy: ReplicationPolicy | None = None,
    ) -> None:
        self._inventory = (
            inventory
        )

        self._inventory_index = (
            DatabaseInventoryIndex(
                inventory
            )
        )

        self._metrics = (
            DatabaseMetricIndex(
                metrics
            )
            if metrics is not None
            else None
        )

        self._policy = (
            policy
            or ReplicationPolicy()
        )

    @property
    def policy(
        self,
    ) -> ReplicationPolicy:
        """Return replication policy."""

        return self._policy

    # ------------------------------------------------------------------
    # Build
    # ------------------------------------------------------------------

    def build(
        self,
    ) -> ReplicationTopology:
        """Build normalized database replication topology."""

        links: list[
            ReplicationLink
        ] = []

        seen: set[
            tuple[
                str,
                str,
            ]
        ] = set()

        for replica in (
            self._inventory.instances
        ):
            replication = (
                replica.replication
            )

            if (
                replication is None
                or replication.source_resource_id
                is None
            ):
                continue

            source = self._resolve_instance(
                replication.source_resource_id
            )

            if source is None:
                continue

            key = (
                source.resource.resource_id,
                replica.resource.resource_id,
            )

            if key in seen:
                continue

            seen.add(
                key
            )

            links.append(
                self._build_link(
                    source,
                    replica,
                )
            )

        # Some providers expose replicas from the source rather than placing
        # source_resource_id on each replica. Support both representations.
        for source in (
            self._inventory.instances
        ):
            replication = (
                source.replication
            )

            if replication is None:
                continue

            for replica_id in (
                replication.replica_resource_ids
            ):
                replica = (
                    self._resolve_instance(
                        replica_id
                    )
                )

                if replica is None:
                    continue

                if (
                    replica.resource.resource_id
                    == source.resource.resource_id
                ):
                    continue

                key = (
                    source.resource.resource_id,
                    replica.resource.resource_id,
                )

                if key in seen:
                    continue

                seen.add(
                    key
                )

                links.append(
                    self._build_link(
                        source,
                        replica,
                        source_configuration=(
                            replication
                        ),
                    )
                )

        groups = (
            self._build_groups(
                links
            )
        )

        return ReplicationTopology(
            links=tuple(
                sorted(
                    links,
                    key=lambda link: (
                        link.source.resource_id,
                        link.replica.resource_id,
                    ),
                )
            ),
            groups=groups,
            metadata={
                "instance_count": (
                    len(
                        self._inventory.instances
                    )
                ),
                "metric_aware": (
                    self._metrics
                    is not None
                ),
            },
        )

    # ------------------------------------------------------------------
    # Link construction
    # ------------------------------------------------------------------

    def _build_link(
        self,
        source: DatabaseInstance,
        replica: DatabaseInstance,
        *,
        source_configuration=None,
    ) -> ReplicationLink:
        """Create one normalized replication link."""

        configuration = (
            replica.replication
            or source_configuration
        )

        mode = (
            configuration.mode
            if configuration is not None
            else ReplicationMode.UNKNOWN
        )

        cross_region = (
            configuration.cross_region
            if configuration is not None
            else (
                source.resource.region
                != replica.resource.region
                and (
                    source.resource.region
                    is not None
                    and replica.resource.region
                    is not None
                )
            )
        )

        cross_account = (
            configuration.cross_account
            if configuration is not None
            else (
                source.resource.account_id
                != replica.resource.account_id
            )
        )

        scope = self._scope(
            source,
            replica,
            cross_region=(
                cross_region
            ),
            cross_account=(
                cross_account
            ),
        )

        lag_seconds = (
            self._latest_metric(
                replica,
                DatabaseMetricName.REPLICATION_LAG,
            )
        )

        lag_bytes_value = (
            self._latest_metric(
                replica,
                DatabaseMetricName.REPLICATION_LAG_BYTES,
            )
        )

        health_percent = (
            self._latest_metric(
                replica,
                DatabaseMetricName.REPLICATION_HEALTH,
            )
        )

        lag_bytes = (
            int(
                lag_bytes_value
            )
            if lag_bytes_value
            is not None
            else None
        )

        state = (
            self._state(
                replica,
                lag_seconds=(
                    lag_seconds
                ),
                health_percent=(
                    health_percent
                ),
            )
        )

        return ReplicationLink(
            source=(
                source.resource.ref
            ),
            replica=(
                replica.resource.ref
            ),
            mode=mode,
            scope=scope,
            state=state,
            lag_seconds=(
                lag_seconds
            ),
            lag_bytes=(
                lag_bytes
            ),
            health_percent=(
                health_percent
            ),
            replication_group_id=(
                configuration.replication_group_id
                if configuration
                else None
            ),
            shard_id=(
                configuration.shard_id
                if configuration
                else None
            ),
            cross_region=(
                cross_region
            ),
            cross_account=(
                cross_account
            ),
        )

    # ------------------------------------------------------------------
    # Resolve inventory
    # ------------------------------------------------------------------

    def _resolve_instance(
        self,
        identifier: str,
    ) -> DatabaseInstance | None:
        """Resolve canonical or provider-native database instance ID."""

        direct = (
            self._inventory_index.instance(
                identifier
            )
        )

        if direct is not None:
            return direct

        for instance in (
            self._inventory.instances
        ):
            if (
                instance.resource.native_id
                == identifier
            ):
                return instance

        return None

    # ------------------------------------------------------------------
    # Metrics
    # ------------------------------------------------------------------

    def _latest_metric(
        self,
        instance: DatabaseInstance,
        metric_name: DatabaseMetricName,
    ) -> float | None:
        """Return latest normalized replication metric."""

        if self._metrics is None:
            return None

        point = (
            self._metrics.latest(
                resource_id=(
                    instance.resource.resource_id
                ),
                name=metric_name,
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
        replica: DatabaseInstance,
        *,
        lag_seconds: float | None,
        health_percent: float | None,
    ) -> ReplicationState:
        """Evaluate normalized replication state."""

        if (
            replica.resource.health
            == HealthStatus.CRITICAL
        ):
            return (
                ReplicationState.BROKEN
            )

        if (
            replica.resource.health
            == HealthStatus.UNHEALTHY
        ):
            return (
                ReplicationState.DEGRADED
            )

        if (
            health_percent is not None
            and (
                health_percent
                <= self._policy.critical_health_percent
            )
        ):
            return (
                ReplicationState.BROKEN
            )

        if (
            lag_seconds is not None
            and lag_seconds
            >= self._policy.critical_lag_seconds
        ):
            return (
                ReplicationState.LAGGING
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
        ):
            return (
                ReplicationState.DEGRADED
            )

        if (
            replica.resource.health
            == HealthStatus.HEALTHY
        ):
            return (
                ReplicationState.HEALTHY
            )

        if (
            lag_seconds is not None
            and (
                lag_seconds
                < self._policy.warning_lag_seconds
            )
        ):
            return (
                ReplicationState.HEALTHY
            )

        return (
            ReplicationState.UNKNOWN
        )

    # ------------------------------------------------------------------
    # Scope
    # ------------------------------------------------------------------

    @staticmethod
    def _scope(
        source: DatabaseInstance,
        replica: DatabaseInstance,
        *,
        cross_region: bool,
        cross_account: bool,
    ) -> ReplicationScope:
        """Determine replication placement scope."""

        if cross_account:
            return (
                ReplicationScope.CROSS_ACCOUNT
            )

        if cross_region:
            return (
                ReplicationScope.CROSS_REGION
            )

        source_zone = (
            source.resource.availability_zone
        )

        replica_zone = (
            replica.resource.availability_zone
        )

        if (
            source_zone is not None
            and replica_zone is not None
        ):
            if (
                source_zone
                == replica_zone
            ):
                return (
                    ReplicationScope.SAME_ZONE
                )

            return (
                ReplicationScope.CROSS_ZONE
            )

        return (
            ReplicationScope.UNKNOWN
        )

    # ------------------------------------------------------------------
    # Groups
    # ------------------------------------------------------------------

    def _build_groups(
        self,
        links: Sequence[
            ReplicationLink
        ],
    ) -> tuple[
        ReplicationGroup,
        ...
    ]:
        """Group related replication links."""

        groups: dict[
            str,
            list[
                ReplicationLink
            ],
        ] = defaultdict(
            list
        )

        for link in links:
            group_id = (
                link.replication_group_id
                or link.source.resource_id
            )

            groups[
                group_id
            ].append(
                link
            )

        result: list[
            ReplicationGroup
        ] = []

        for group_id, group_links in (
            groups.items()
        ):
            source_map = {
                link.source.resource_id: (
                    link.source
                )
                for link
                in group_links
            }

            replica_map = {
                link.replica.resource_id: (
                    link.replica
                )
                for link
                in group_links
            }

            modes = {
                link.mode
                for link
                in group_links
            }

            mode = (
                next(
                    iter(
                        modes
                    )
                )
                if len(
                    modes
                )
                == 1
                else ReplicationMode.UNKNOWN
            )

            shard_ids = {
                link.shard_id
                for link
                in group_links
                if link.shard_id
                is not None
            }

            shard_id = (
                next(
                    iter(
                        shard_ids
                    )
                )
                if len(
                    shard_ids
                )
                == 1
                else None
            )

            result.append(
                ReplicationGroup(
                    group_id=group_id,
                    sources=tuple(
                        source_map.values()
                    ),
                    replicas=tuple(
                        replica_map.values()
                    ),
                    links=tuple(
                        group_links
                    ),
                    mode=mode,
                    shard_id=shard_id,
                )
            )

        return tuple(
            sorted(
                result,
                key=lambda group: (
                    group.group_id
                ),
            )
        )


# ---------------------------------------------------------------------------
# Analyzer
# ---------------------------------------------------------------------------

class ReplicationAnalyzer:
    """Analyze normalized database replication topology."""

    __slots__ = (
        "_topology",
        "_inventory",
        "_policy",
        "_outgoing",
        "_incoming",
    )

    def __init__(
        self,
        topology: ReplicationTopology,
        inventory: DatabaseInventory,
        *,
        policy: ReplicationPolicy | None = None,
    ) -> None:
        self._topology = (
            topology
        )

        self._inventory = (
            DatabaseInventoryIndex(
                inventory
            )
        )

        self._policy = (
            policy
            or ReplicationPolicy()
        )

        self._outgoing: dict[
            str,
            list[
                ReplicationLink
            ],
        ] = defaultdict(
            list
        )

        self._incoming: dict[
            str,
            list[
                ReplicationLink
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
                link.replica.resource_id
            ].append(
                link
            )

    @property
    def topology(
        self,
    ) -> ReplicationTopology:
        """Return replication topology."""

        return self._topology

    # ------------------------------------------------------------------
    # Direct lookup
    # ------------------------------------------------------------------

    def replicas(
        self,
        source_resource_id: str,
    ) -> tuple[
        DatabaseInstance,
        ...
    ]:
        """Return direct replicas of a database."""

        result: list[
            DatabaseInstance
        ] = []

        for link in (
            self._outgoing.get(
                source_resource_id,
                (),
            )
        ):
            instance = (
                self._inventory.instance(
                    link.replica.resource_id
                )
            )

            if instance is not None:
                result.append(
                    instance
                )

        return tuple(
            result
        )

    def sources(
        self,
        replica_resource_id: str,
    ) -> tuple[
        DatabaseInstance,
        ...
    ]:
        """Return direct replication sources."""

        result: list[
            DatabaseInstance
        ] = []

        for link in (
            self._incoming.get(
                replica_resource_id,
                (),
            )
        ):
            instance = (
                self._inventory.instance(
                    link.source.resource_id
                )
            )

            if instance is not None:
                result.append(
                    instance
                )

        return tuple(
            result
        )

    # ------------------------------------------------------------------
    # Replica assessment
    # ------------------------------------------------------------------

    def assess_replica(
        self,
        replica_resource_id: str,
    ) -> tuple[
        ReplicaAssessment,
        ...
    ]:
        """Assess replica against each source link."""

        links = (
            self._incoming.get(
                replica_resource_id,
                ()
            )
        )

        replica = (
            self._inventory.instance(
                replica_resource_id
            )
        )

        if replica is None:
            raise KeyError(
                replica_resource_id
            )

        assessments: list[
            ReplicaAssessment
        ] = []

        for link in links:
            reasons: list[
                str
            ] = []

            readiness = (
                ReplicaReadiness.READY
            )

            if link.state in {
                ReplicationState.BROKEN,
                ReplicationState.PAUSED,
            }:
                readiness = (
                    ReplicaReadiness.NOT_READY
                )

                reasons.append(
                    "replication link is not healthy"
                )

            elif link.state in {
                ReplicationState.LAGGING,
                ReplicationState.DEGRADED,
                ReplicationState.INITIALIZING,
            }:
                readiness = (
                    ReplicaReadiness.DEGRADED
                )

                reasons.append(
                    "replication link is degraded"
                )

            elif (
                link.state
                == ReplicationState.UNKNOWN
            ):
                readiness = (
                    ReplicaReadiness.UNKNOWN
                )

                reasons.append(
                    "replication state is unknown"
                )

            if (
                self._policy.require_healthy_replica_for_readiness
                and replica.resource.health
                not in {
                    HealthStatus.HEALTHY,
                }
            ):
                if (
                    replica.resource.health
                    in {
                        HealthStatus.CRITICAL,
                        HealthStatus.UNHEALTHY,
                    }
                ):
                    readiness = (
                        ReplicaReadiness.NOT_READY
                    )

                elif (
                    readiness
                    == ReplicaReadiness.READY
                ):
                    readiness = (
                        ReplicaReadiness.DEGRADED
                    )

                reasons.append(
                    "replica resource health is "
                    f"{replica.resource.health.value}"
                )

            if (
                self._policy.require_running_replica_for_readiness
                and replica.resource.state.value
                not in {
                    "running",
                    "active",
                }
            ):
                readiness = (
                    ReplicaReadiness.NOT_READY
                )

                reasons.append(
                    "replica is not in a running "
                    "operational state"
                )

            if (
                link.lag_seconds is not None
                and link.lag_seconds
                >= self._policy.critical_lag_seconds
            ):
                readiness = (
                    ReplicaReadiness.NOT_READY
                )

                reasons.append(
                    "replication lag exceeds "
                    "critical policy threshold"
                )

            elif (
                link.lag_seconds is not None
                and link.lag_seconds
                >= self._policy.warning_lag_seconds
                and readiness
                == ReplicaReadiness.READY
            ):
                readiness = (
                    ReplicaReadiness.DEGRADED
                )

                reasons.append(
                    "replication lag exceeds "
                    "warning policy threshold"
                )

            assessments.append(
                ReplicaAssessment(
                    source=(
                        link.source
                    ),
                    replica=(
                        link.replica
                    ),
                    state=(
                        link.state
                    ),
                    readiness=(
                        readiness
                    ),
                    lag_seconds=(
                        link.lag_seconds
                    ),
                    lag_bytes=(
                        link.lag_bytes
                    ),
                    health_percent=(
                        link.health_percent
                    ),
                    reasons=tuple(
                        reasons
                    ),
                )
            )

        return tuple(
            assessments
        )

    # ------------------------------------------------------------------
    # Replication descendants
    # ------------------------------------------------------------------

    def descendants(
        self,
        source_resource_id: str,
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
            source_resource_id
        }

        queue: deque[
            tuple[
                str,
                int,
            ]
        ] = deque(
            (
                (
                    source_resource_id,
                    0,
                ),
            )
        )

        result: list[
            ResourceRef
        ] = []

        while queue:
            (
                current,
                depth,
            ) = queue.popleft()

            if depth >= max_depth:
                continue

            for link in (
                self._outgoing.get(
                    current,
                    ()
                )
            ):
                resource_id = (
                    link.replica.resource_id
                )

                if resource_id in visited:
                    continue

                visited.add(
                    resource_id
                )

                result.append(
                    link.replica
                )

                queue.append(
                    (
                        resource_id,
                        depth + 1,
                    )
                )

        return tuple(
            result
        )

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
        """
        Detect replication cycles.

        Multi-primary database systems may intentionally contain cycles.
        Therefore cycles are observations rather than automatic errors.
        """

        nodes = {
            link.source.resource_id
            for link
            in self._topology.links
        }

        nodes.update(
            link.replica.resource_id
            for link
            in self._topology.links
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
                    ()
                )
            ):
                target = (
                    link.replica.resource_id
                )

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

                    key = (
                        self._normalize_cycle(
                            cycle
                        )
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

        for node in nodes:
            if node not in visited:
                visit(
                    node
                )

        return tuple(
            cycles
        )

    @staticmethod
    def _normalize_cycle(
        cycle: tuple[
            str,
            ...
        ],
    ) -> tuple[
        str,
        ...
    ]:
        """Normalize cycle for deduplication."""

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
            for index
            in range(
                len(body)
            )
        ]

        return min(
            rotations
        )

    # ------------------------------------------------------------------
    # Overall summary
    # ------------------------------------------------------------------

    def summary(
        self,
    ) -> dict[str, Any]:
        """Return replication-analysis summary."""

        readiness = Counter()

        assessed_replicas: set[
            str
        ] = set()

        for link in (
            self._topology.links
        ):
            replica_id = (
                link.replica.resource_id
            )

            if replica_id in assessed_replicas:
                continue

            assessed_replicas.add(
                replica_id
            )

            for assessment in (
                self.assess_replica(
                    replica_id
                )
            ):
                readiness[
                    assessment.readiness.value
                ] += 1

        return {
            **self._topology.summary(),
            "replication_cycles": (
                len(
                    self.detect_cycles()
                )
            ),
            "by_readiness": dict(
                sorted(
                    readiness.items()
                )
            ),
        }


# ---------------------------------------------------------------------------
# Dashboard representation
# ---------------------------------------------------------------------------

def database_replication_dashboard_data(
    topology: ReplicationTopology,
    inventory: DatabaseInventory,
    *,
    policy: ReplicationPolicy | None = None,
) -> dict[str, Any]:
    """Return database replication data suitable for OSHA's console."""

    analyzer = ReplicationAnalyzer(
        topology,
        inventory,
        policy=policy,
    )

    links = [
        {
            "source": (
                link.source.resource_id
            ),
            "replica": (
                link.replica.resource_id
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
            "lag_seconds": (
                link.lag_seconds
            ),
            "lag_bytes": (
                link.lag_bytes
            ),
            "health_percent": (
                link.health_percent
            ),
            "replication_group_id": (
                link.replication_group_id
            ),
            "shard_id": (
                link.shard_id
            ),
            "cross_region": (
                link.cross_region
            ),
            "cross_account": (
                link.cross_account
            ),
        }
        for link
        in topology.links
    ]

    groups = [
        {
            "group_id": (
                group.group_id
            ),
            "mode": (
                group.mode.value
            ),
            "shard_id": (
                group.shard_id
            ),
            "sources": [
                item.resource_id
                for item
                in group.sources
            ],
            "replicas": [
                item.resource_id
                for item
                in group.replicas
            ],
            "link_count": (
                len(
                    group.links
                )
            ),
        }
        for group
        in topology.groups
    ]

    return {
        "summary": (
            analyzer.summary()
        ),
        "links": links,
        "groups": groups,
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
    "ReplicaAssessment",
    "ReplicaReadiness",
    "ReplicationAnalyzer",
    "ReplicationGroup",
    "ReplicationLink",
    "ReplicationPolicy",
    "ReplicationScope",
    "ReplicationState",
    "ReplicationTopology",
    "ReplicationTopologyBuilder",
    "database_replication_dashboard_data",
]
