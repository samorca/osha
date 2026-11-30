"""
Database inventory models for the OSHA cloud collector.

This module converts database discovery into detailed, provider-neutral
database inventory.

It models:

- database instances
- database clusters
- database replicas
- caches
- engine/version information
- endpoints
- compute sizing
- storage configuration
- encryption state
- backup configuration
- high availability configuration
- maintenance configuration
- replication roles
- database namespaces
- ownership/placement metadata

Provider adapters should translate native services such as:

- AWS RDS / Aurora / DynamoDB / ElastiCache
- Azure SQL / Cosmos DB / Database for PostgreSQL/MySQL
- Google Cloud SQL / Spanner / Bigtable / Firestore
- IBM Cloud Databases / Db2 / Cloudant
- OpenStack-hosted databases
- self-managed database resources visible through authorized inventory

into these normalized structures.

Credentials, passwords, authentication tokens, private keys, and secret
connection strings must never be stored in these models.
"""

from __future__ import annotations

from collections import Counter, defaultdict
from collections.abc import Iterable, Mapping
from dataclasses import dataclass, field
from datetime import datetime, timezone
from enum import StrEnum
from types import MappingProxyType
from typing import Any

from ..core.errors import (
    CloudErrorContext,
    CloudNormalizationError,
)
from ..core.models import (
    Attributes,
    CloudProvider,
    CloudResource,
    HealthStatus,
    OperationalState,
    ResourceKind,
    ResourceRef,
)
from .discovery import (
    DatabaseDeploymentModel,
    DatabaseDiscoveryResult,
    DatabaseEndpoint,
    DatabaseEngine,
    DatabaseFamily,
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
    """Validate required text."""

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
    """Return immutable shallow mapping."""

    if not values:
        return MappingProxyType({})

    return MappingProxyType(
        dict(values)
    )


# ---------------------------------------------------------------------------
# Database role
# ---------------------------------------------------------------------------

class DatabaseRole(StrEnum):
    """Database node/instance role."""

    PRIMARY = "primary"

    WRITER = "writer"

    REPLICA = "replica"

    READER = "reader"

    STANDBY = "standby"

    ARBITER = "arbiter"

    ROUTER = "router"

    SHARD = "shard"

    COORDINATOR = "coordinator"

    CACHE = "cache"

    UNKNOWN = "unknown"


# ---------------------------------------------------------------------------
# Replication mode
# ---------------------------------------------------------------------------

class ReplicationMode(StrEnum):
    """Database replication behavior."""

    NONE = "none"

    SYNCHRONOUS = "synchronous"

    ASYNCHRONOUS = "asynchronous"

    SEMI_SYNCHRONOUS = "semi_synchronous"

    MULTI_PRIMARY = "multi_primary"

    PROVIDER_MANAGED = "provider_managed"

    UNKNOWN = "unknown"


# ---------------------------------------------------------------------------
# Storage type
# ---------------------------------------------------------------------------

class DatabaseStorageType(StrEnum):
    """Database storage implementation."""

    LOCAL = "local"

    BLOCK = "block"

    OBJECT = "object"

    FILE = "file"

    DISTRIBUTED = "distributed"

    PROVIDER_MANAGED = "provider_managed"

    MEMORY = "memory"

    UNKNOWN = "unknown"


# ---------------------------------------------------------------------------
# Backup state
# ---------------------------------------------------------------------------

class BackupState(StrEnum):
    """Database backup configuration state."""

    ENABLED = "enabled"

    DISABLED = "disabled"

    PARTIAL = "partial"

    UNKNOWN = "unknown"


# ---------------------------------------------------------------------------
# Encryption state
# ---------------------------------------------------------------------------

class EncryptionState(StrEnum):
    """Database encryption configuration."""

    ENABLED = "enabled"

    DISABLED = "disabled"

    PARTIAL = "partial"

    UNKNOWN = "unknown"


# ---------------------------------------------------------------------------
# High availability mode
# ---------------------------------------------------------------------------

class HighAvailabilityMode(StrEnum):
    """Database high-availability arrangement."""

    NONE = "none"

    STANDBY = "standby"

    MULTI_ZONE = "multi_zone"

    MULTI_REGION = "multi_region"

    CLUSTER = "cluster"

    PROVIDER_MANAGED = "provider_managed"

    UNKNOWN = "unknown"


# ---------------------------------------------------------------------------
# Compute size
# ---------------------------------------------------------------------------

@dataclass(
    frozen=True,
    slots=True,
    kw_only=True,
)
class DatabaseCompute:
    """Compute resources allocated to a database."""

    instance_class: str | None = None

    vcpus: float | None = None

    memory_bytes: int | None = None

    architecture: str | None = None

    serverless: bool = False

    minimum_capacity: float | None = None

    maximum_capacity: float | None = None

    attributes: Mapping[str, Any] = field(
        default_factory=lambda: MappingProxyType({})
    )

    def __post_init__(self) -> None:
        if (
            self.vcpus is not None
            and self.vcpus <= 0
        ):
            raise ValueError(
                "vcpus must be greater "
                "than zero"
            )

        if (
            self.memory_bytes is not None
            and self.memory_bytes <= 0
        ):
            raise ValueError(
                "memory_bytes must be "
                "greater than zero"
            )

        if (
            self.minimum_capacity is not None
            and self.minimum_capacity < 0
        ):
            raise ValueError(
                "minimum_capacity must not "
                "be negative"
            )

        if (
            self.maximum_capacity is not None
            and self.maximum_capacity < 0
        ):
            raise ValueError(
                "maximum_capacity must not "
                "be negative"
            )

        if (
            self.minimum_capacity is not None
            and self.maximum_capacity is not None
            and self.maximum_capacity
            < self.minimum_capacity
        ):
            raise ValueError(
                "maximum_capacity must not be "
                "lower than minimum_capacity"
            )

        object.__setattr__(
            self,
            "attributes",
            _freeze_mapping(
                self.attributes
            ),
        )


# ---------------------------------------------------------------------------
# Storage
# ---------------------------------------------------------------------------

@dataclass(
    frozen=True,
    slots=True,
    kw_only=True,
)
class DatabaseStorage:
    """Database storage configuration."""

    storage_type: DatabaseStorageType = (
        DatabaseStorageType.UNKNOWN
    )

    allocated_bytes: int | None = None

    maximum_bytes: int | None = None

    iops: int | None = None

    throughput_bytes_per_second: int | None = None

    autoscaling: bool | None = None

    encrypted: EncryptionState = (
        EncryptionState.UNKNOWN
    )

    encryption_key_id: str | None = None

    storage_resource_ids: tuple[
        str,
        ...
    ] = ()

    attributes: Mapping[str, Any] = field(
        default_factory=lambda: MappingProxyType({})
    )

    def __post_init__(self) -> None:
        for name in (
            "allocated_bytes",
            "maximum_bytes",
            "iops",
            "throughput_bytes_per_second",
        ):
            value = getattr(
                self,
                name,
            )

            if (
                value is not None
                and value < 0
            ):
                raise ValueError(
                    f"{name} must not "
                    "be negative"
                )

        if (
            self.allocated_bytes is not None
            and self.maximum_bytes is not None
            and self.maximum_bytes
            < self.allocated_bytes
        ):
            raise ValueError(
                "maximum_bytes must not be "
                "lower than allocated_bytes"
            )

        object.__setattr__(
            self,
            "storage_resource_ids",
            tuple(
                self.storage_resource_ids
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
# Backup configuration
# ---------------------------------------------------------------------------

@dataclass(
    frozen=True,
    slots=True,
    kw_only=True,
)
class DatabaseBackup:
    """Database backup configuration metadata."""

    state: BackupState = (
        BackupState.UNKNOWN
    )

    automated: bool | None = None

    retention_days: int | None = None

    point_in_time_recovery: bool | None = None

    latest_backup_at: datetime | None = None

    earliest_restore_at: datetime | None = None

    backup_window: str | None = None

    snapshot_count: int | None = None

    attributes: Mapping[str, Any] = field(
        default_factory=lambda: MappingProxyType({})
    )

    def __post_init__(self) -> None:
        if (
            self.retention_days is not None
            and self.retention_days < 0
        ):
            raise ValueError(
                "retention_days must not "
                "be negative"
            )

        if (
            self.snapshot_count is not None
            and self.snapshot_count < 0
        ):
            raise ValueError(
                "snapshot_count must not "
                "be negative"
            )

        if self.latest_backup_at is not None:
            object.__setattr__(
                self,
                "latest_backup_at",
                _as_utc(
                    "latest_backup_at",
                    self.latest_backup_at,
                ),
            )

        if self.earliest_restore_at is not None:
            object.__setattr__(
                self,
                "earliest_restore_at",
                _as_utc(
                    "earliest_restore_at",
                    self.earliest_restore_at,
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
# High availability
# ---------------------------------------------------------------------------

@dataclass(
    frozen=True,
    slots=True,
    kw_only=True,
)
class DatabaseHighAvailability:
    """Database HA and failover configuration."""

    mode: HighAvailabilityMode = (
        HighAvailabilityMode.UNKNOWN
    )

    enabled: bool | None = None

    automatic_failover: bool | None = None

    zones: tuple[str, ...] = ()

    regions: tuple[str, ...] = ()

    standby_count: int | None = None

    quorum_size: int | None = None

    attributes: Mapping[str, Any] = field(
        default_factory=lambda: MappingProxyType({})
    )

    def __post_init__(self) -> None:
        object.__setattr__(
            self,
            "zones",
            tuple(
                self.zones
            ),
        )

        object.__setattr__(
            self,
            "regions",
            tuple(
                self.regions
            ),
        )

        if (
            self.standby_count is not None
            and self.standby_count < 0
        ):
            raise ValueError(
                "standby_count must not "
                "be negative"
            )

        if (
            self.quorum_size is not None
            and self.quorum_size <= 0
        ):
            raise ValueError(
                "quorum_size must be greater "
                "than zero"
            )

        object.__setattr__(
            self,
            "attributes",
            _freeze_mapping(
                self.attributes
            ),
        )


# ---------------------------------------------------------------------------
# Maintenance
# ---------------------------------------------------------------------------

@dataclass(
    frozen=True,
    slots=True,
    kw_only=True,
)
class DatabaseMaintenance:
    """Database maintenance configuration."""

    maintenance_window: str | None = None

    automatic_minor_upgrade: bool | None = None

    pending_maintenance: bool | None = None

    pending_restart: bool | None = None

    engine_lifecycle_status: str | None = None

    attributes: Mapping[str, Any] = field(
        default_factory=lambda: MappingProxyType({})
    )

    def __post_init__(self) -> None:
        object.__setattr__(
            self,
            "attributes",
            _freeze_mapping(
                self.attributes
            ),
        )


# ---------------------------------------------------------------------------
# Replication
# ---------------------------------------------------------------------------

@dataclass(
    frozen=True,
    slots=True,
    kw_only=True,
)
class DatabaseReplication:
    """Database replication configuration."""

    mode: ReplicationMode = (
        ReplicationMode.UNKNOWN
    )

    role: DatabaseRole = (
        DatabaseRole.UNKNOWN
    )

    source_resource_id: str | None = None

    replica_resource_ids: tuple[
        str,
        ...
    ] = ()

    shard_id: str | None = None

    replication_group_id: str | None = None

    cross_region: bool = False

    cross_account: bool = False

    attributes: Mapping[str, Any] = field(
        default_factory=lambda: MappingProxyType({})
    )

    def __post_init__(self) -> None:
        object.__setattr__(
            self,
            "replica_resource_ids",
            tuple(
                self.replica_resource_ids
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
# Namespace
# ---------------------------------------------------------------------------

@dataclass(
    frozen=True,
    slots=True,
    kw_only=True,
)
class DatabaseNamespace:
    """
    Logical database namespace.

    Depending on technology this may represent:

    - SQL database
    - schema
    - MongoDB database
    - Elasticsearch/OpenSearch index group
    - Cassandra keyspace
    """

    name: str

    namespace_type: str

    owner: str | None = None

    collection_count: int | None = None

    size_bytes: int | None = None

    attributes: Mapping[str, Any] = field(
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
            "namespace_type",
            _require_text(
                "namespace_type",
                self.namespace_type,
            ),
        )

        if (
            self.collection_count is not None
            and self.collection_count < 0
        ):
            raise ValueError(
                "collection_count must not "
                "be negative"
            )

        if (
            self.size_bytes is not None
            and self.size_bytes < 0
        ):
            raise ValueError(
                "size_bytes must not "
                "be negative"
            )

        object.__setattr__(
            self,
            "attributes",
            _freeze_mapping(
                self.attributes
            ),
        )


# ---------------------------------------------------------------------------
# Database instance
# ---------------------------------------------------------------------------

@dataclass(
    frozen=True,
    slots=True,
    kw_only=True,
)
class DatabaseInstance:
    """Detailed provider-neutral database resource."""

    resource: CloudResource

    engine: DatabaseEngine

    family: DatabaseFamily

    deployment: DatabaseDeploymentModel

    role: DatabaseRole = (
        DatabaseRole.UNKNOWN
    )

    version: str | None = None

    edition: str | None = None

    cluster_id: str | None = None

    endpoints: tuple[
        DatabaseEndpoint,
        ...
    ] = ()

    compute: DatabaseCompute | None = None

    storage: DatabaseStorage | None = None

    backup: DatabaseBackup | None = None

    high_availability: DatabaseHighAvailability | None = None

    maintenance: DatabaseMaintenance | None = None

    replication: DatabaseReplication | None = None

    namespaces: tuple[
        DatabaseNamespace,
        ...
    ] = ()

    parameter_group: str | None = None

    network_resource_ids: tuple[
        str,
        ...
    ] = ()

    security_resource_ids: tuple[
        str,
        ...
    ] = ()

    publicly_accessible: bool | None = None

    deletion_protection: bool | None = None

    created_at: datetime | None = None

    metadata: Mapping[str, Any] = field(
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
                "DatabaseInstance resource kind "
                "must be a database or cache kind"
            )

        object.__setattr__(
            self,
            "endpoints",
            tuple(
                self.endpoints
            ),
        )

        object.__setattr__(
            self,
            "namespaces",
            tuple(
                self.namespaces
            ),
        )

        object.__setattr__(
            self,
            "network_resource_ids",
            tuple(
                self.network_resource_ids
            ),
        )

        object.__setattr__(
            self,
            "security_resource_ids",
            tuple(
                self.security_resource_ids
            ),
        )

        if self.created_at is not None:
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
            "metadata",
            _freeze_mapping(
                self.metadata
            ),
        )

    @property
    def ref(
        self,
    ) -> ResourceRef:
        """Return canonical resource reference."""

        return self.resource.ref

    @property
    def encrypted(
        self,
    ) -> bool | None:
        """Return storage encryption state when known."""

        if self.storage is None:
            return None

        if (
            self.storage.encrypted
            == EncryptionState.ENABLED
        ):
            return True

        if (
            self.storage.encrypted
            == EncryptionState.DISABLED
        ):
            return False

        return None

    @property
    def backups_enabled(
        self,
    ) -> bool | None:
        """Return backup state when known."""

        if self.backup is None:
            return None

        if (
            self.backup.state
            == BackupState.ENABLED
        ):
            return True

        if (
            self.backup.state
            == BackupState.DISABLED
        ):
            return False

        return None

    def summary(
        self,
    ) -> dict[str, Any]:
        """Return dashboard/API-friendly database summary."""

        return {
            "resource_id": (
                self.resource.resource_id
            ),
            "native_id": (
                self.resource.native_id
            ),
            "name": (
                self.resource.name
            ),
            "provider": (
                self.resource.provider.value
            ),
            "platform": (
                self.resource.platform
            ),
            "account_id": (
                self.resource.account_id
            ),
            "region": (
                self.resource.region
            ),
            "availability_zone": (
                self.resource.availability_zone
            ),
            "state": (
                self.resource.state.value
            ),
            "health": (
                self.resource.health.value
            ),
            "engine": (
                self.engine.value
            ),
            "family": (
                self.family.value
            ),
            "deployment": (
                self.deployment.value
            ),
            "role": (
                self.role.value
            ),
            "version": (
                self.version
            ),
            "edition": (
                self.edition
            ),
            "cluster_id": (
                self.cluster_id
            ),
            "endpoint_count": (
                len(
                    self.endpoints
                )
            ),
            "vcpus": (
                self.compute.vcpus
                if self.compute
                else None
            ),
            "memory_bytes": (
                self.compute.memory_bytes
                if self.compute
                else None
            ),
            "storage_bytes": (
                self.storage.allocated_bytes
                if self.storage
                else None
            ),
            "encrypted": (
                self.encrypted
            ),
            "backups_enabled": (
                self.backups_enabled
            ),
            "ha_mode": (
                self.high_availability.mode.value
                if self.high_availability
                else None
            ),
            "publicly_accessible": (
                self.publicly_accessible
            ),
            "deletion_protection": (
                self.deletion_protection
            ),
            "namespace_count": (
                len(
                    self.namespaces
                )
            ),
        }


# ---------------------------------------------------------------------------
# Database cluster
# ---------------------------------------------------------------------------

@dataclass(
    frozen=True,
    slots=True,
    kw_only=True,
)
class DatabaseCluster:
    """Logical database cluster grouping."""

    resource: CloudResource

    engine: DatabaseEngine

    family: DatabaseFamily

    member_resource_ids: tuple[
        str,
        ...
    ]

    writer_resource_ids: tuple[
        str,
        ...
    ] = ()

    reader_resource_ids: tuple[
        str,
        ...
    ] = ()

    endpoints: tuple[
        DatabaseEndpoint,
        ...
    ] = ()

    high_availability: DatabaseHighAvailability | None = None

    replication: DatabaseReplication | None = None

    storage: DatabaseStorage | None = None

    backup: DatabaseBackup | None = None

    metadata: Mapping[str, Any] = field(
        default_factory=lambda: MappingProxyType({})
    )

    def __post_init__(self) -> None:
        if (
            self.resource.kind
            != ResourceKind.DATABASE_CLUSTER
        ):
            raise ValueError(
                "DatabaseCluster requires "
                "database.cluster resource"
            )

        object.__setattr__(
            self,
            "member_resource_ids",
            tuple(
                self.member_resource_ids
            ),
        )

        if not self.member_resource_ids:
            raise ValueError(
                "database cluster must contain "
                "at least one member"
            )

        object.__setattr__(
            self,
            "writer_resource_ids",
            tuple(
                self.writer_resource_ids
            ),
        )

        object.__setattr__(
            self,
            "reader_resource_ids",
            tuple(
                self.reader_resource_ids
            ),
        )

        object.__setattr__(
            self,
            "endpoints",
            tuple(
                self.endpoints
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
# Database inventory
# ---------------------------------------------------------------------------

@dataclass(
    frozen=True,
    slots=True,
    kw_only=True,
)
class DatabaseInventory:
    """Immutable detailed database inventory."""

    instances: tuple[
        DatabaseInstance,
        ...
    ]

    clusters: tuple[
        DatabaseCluster,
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
            "instances",
            tuple(
                self.instances
            ),
        )

        object.__setattr__(
            self,
            "clusters",
            tuple(
                self.clusters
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

        self._validate_uniqueness()

    def _validate_uniqueness(
        self,
    ) -> None:
        """Ensure canonical database resource IDs are unique."""

        seen: set[str] = set()

        for resource in self.resources:
            if (
                resource.resource_id
                in seen
            ):
                raise ValueError(
                    "duplicate database resource: "
                    f"{resource.resource_id}"
                )

            seen.add(
                resource.resource_id
            )

    @property
    def resources(
        self,
    ) -> tuple[
        CloudResource,
        ...
    ]:
        """Return all canonical database resources."""

        return (
            *(
                instance.resource
                for instance
                in self.instances
            ),
            *(
                cluster.resource
                for cluster
                in self.clusters
            ),
        )

    def get(
        self,
        resource_id: str,
    ) -> DatabaseInstance | None:
        """Return database instance by canonical resource ID."""

        for instance in (
            self.instances
        ):
            if (
                instance.resource.resource_id
                == resource_id
            ):
                return instance

        return None

    def cluster(
        self,
        resource_id: str,
    ) -> DatabaseCluster | None:
        """Return cluster by canonical resource ID."""

        for cluster in (
            self.clusters
        ):
            if (
                cluster.resource.resource_id
                == resource_id
            ):
                return cluster

        return None

    def by_engine(
        self,
        engine: DatabaseEngine,
    ) -> tuple[
        DatabaseInstance,
        ...
    ]:
        """Return database instances matching engine."""

        return tuple(
            instance
            for instance
            in self.instances
            if instance.engine
            == engine
        )

    def by_role(
        self,
        role: DatabaseRole,
    ) -> tuple[
        DatabaseInstance,
        ...
    ]:
        """Return instances matching database role."""

        return tuple(
            instance
            for instance
            in self.instances
            if instance.role
            == role
        )

    def summary(
        self,
    ) -> dict[str, Any]:
        """Return dashboard/API-friendly inventory summary."""

        engines = Counter(
            instance.engine.value
            for instance
            in self.instances
        )

        families = Counter(
            instance.family.value
            for instance
            in self.instances
        )

        deployments = Counter(
            instance.deployment.value
            for instance
            in self.instances
        )

        roles = Counter(
            instance.role.value
            for instance
            in self.instances
        )

        health = Counter(
            instance.resource.health.value
            for instance
            in self.instances
        )

        states = Counter(
            instance.resource.state.value
            for instance
            in self.instances
        )

        encrypted = sum(
            1
            for instance
            in self.instances
            if instance.encrypted is True
        )

        unencrypted = sum(
            1
            for instance
            in self.instances
            if instance.encrypted is False
        )

        backups_enabled = sum(
            1
            for instance
            in self.instances
            if instance.backups_enabled
            is True
        )

        publicly_accessible = sum(
            1
            for instance
            in self.instances
            if instance.publicly_accessible
            is True
        )

        total_storage = sum(
            (
                instance.storage.allocated_bytes
                if (
                    instance.storage
                    and instance.storage.allocated_bytes
                    is not None
                )
                else 0
            )
            for instance
            in self.instances
        )

        return {
            "instance_count": (
                len(
                    self.instances
                )
            ),
            "cluster_count": (
                len(
                    self.clusters
                )
            ),
            "encrypted_count": (
                encrypted
            ),
            "unencrypted_count": (
                unencrypted
            ),
            "backup_enabled_count": (
                backups_enabled
            ),
            "publicly_accessible_count": (
                publicly_accessible
            ),
            "total_allocated_storage_bytes": (
                total_storage
            ),
            "by_engine": dict(
                sorted(
                    engines.items()
                )
            ),
            "by_family": dict(
                sorted(
                    families.items()
                )
            ),
            "by_deployment": dict(
                sorted(
                    deployments.items()
                )
            ),
            "by_role": dict(
                sorted(
                    roles.items()
                )
            ),
            "by_state": dict(
                sorted(
                    states.items()
                )
            ),
            "by_health": dict(
                sorted(
                    health.items()
                )
            ),
            "collected_at": (
                self.collected_at.isoformat()
            ),
        }


# ---------------------------------------------------------------------------
# Database inventory index
# ---------------------------------------------------------------------------

class DatabaseInventoryIndex:
    """Fast lookup structure for detailed database inventory."""

    __slots__ = (
        "_inventory",
        "_instances",
        "_clusters",
        "_by_cluster",
        "_by_engine",
        "_by_role",
    )

    def __init__(
        self,
        inventory: DatabaseInventory,
    ) -> None:
        self._inventory = (
            inventory
        )

        self._instances = {
            instance.resource.resource_id: instance
            for instance
            in inventory.instances
        }

        self._clusters = {
            cluster.resource.resource_id: cluster
            for cluster
            in inventory.clusters
        }

        self._by_cluster: dict[
            str,
            list[
                DatabaseInstance
            ],
        ] = defaultdict(
            list
        )

        self._by_engine: dict[
            DatabaseEngine,
            list[
                DatabaseInstance
            ],
        ] = defaultdict(
            list
        )

        self._by_role: dict[
            DatabaseRole,
            list[
                DatabaseInstance
            ],
        ] = defaultdict(
            list
        )

        for instance in (
            inventory.instances
        ):
            if instance.cluster_id:
                self._by_cluster[
                    instance.cluster_id
                ].append(
                    instance
                )

            self._by_engine[
                instance.engine
            ].append(
                instance
            )

            self._by_role[
                instance.role
            ].append(
                instance
            )

    @property
    def inventory(
        self,
    ) -> DatabaseInventory:
        return self._inventory

    def instance(
        self,
        resource_id: str,
    ) -> DatabaseInstance | None:
        """Return database instance."""

        return self._instances.get(
            resource_id
        )

    def cluster(
        self,
        resource_id: str,
    ) -> DatabaseCluster | None:
        """Return database cluster."""

        return self._clusters.get(
            resource_id
        )

    def cluster_members(
        self,
        cluster_id: str,
    ) -> tuple[
        DatabaseInstance,
        ...
    ]:
        """Return instances belonging to cluster."""

        return tuple(
            self._by_cluster.get(
                cluster_id,
                (),
            )
        )

    def engine(
        self,
        engine: DatabaseEngine,
    ) -> tuple[
        DatabaseInstance,
        ...
    ]:
        """Return instances by engine."""

        return tuple(
            self._by_engine.get(
                engine,
                (),
            )
        )

    def role(
        self,
        role: DatabaseRole,
    ) -> tuple[
        DatabaseInstance,
        ...
    ]:
        """Return instances by role."""

        return tuple(
            self._by_role.get(
                role,
                (),
            )
        )


# ---------------------------------------------------------------------------
# Inventory builder
# ---------------------------------------------------------------------------

class DatabaseInventoryBuilder:
    """Incremental database inventory builder."""

    __slots__ = (
        "_instances",
        "_clusters",
        "_metadata",
    )

    def __init__(
        self,
        *,
        metadata: Mapping[str, Any] | None = None,
    ) -> None:
        self._instances: dict[
            str,
            DatabaseInstance,
        ] = {}

        self._clusters: dict[
            str,
            DatabaseCluster,
        ] = {}

        self._metadata = dict(
            metadata
            or {}
        )

    def add_instance(
        self,
        instance: DatabaseInstance,
        *,
        replace: bool = False,
    ) -> DatabaseInventoryBuilder:
        """Add normalized database instance."""

        resource_id = (
            instance.resource.resource_id
        )

        if (
            resource_id
            in self._instances
            and not replace
        ):
            raise ValueError(
                "database instance already "
                f"registered: {resource_id}"
            )

        self._instances[
            resource_id
        ] = instance

        return self

    def add_cluster(
        self,
        cluster: DatabaseCluster,
        *,
        replace: bool = False,
    ) -> DatabaseInventoryBuilder:
        """Add database cluster."""

        resource_id = (
            cluster.resource.resource_id
        )

        if (
            resource_id
            in self._clusters
            and not replace
        ):
            raise ValueError(
                "database cluster already "
                f"registered: {resource_id}"
            )

        self._clusters[
            resource_id
        ] = cluster

        return self

    def extend_instances(
        self,
        instances: Iterable[
            DatabaseInstance
        ],
        *,
        replace: bool = False,
    ) -> DatabaseInventoryBuilder:
        """Add multiple database instances."""

        for instance in instances:
            self.add_instance(
                instance,
                replace=replace,
            )

        return self

    def build(
        self,
    ) -> DatabaseInventory:
        """Build immutable database inventory."""

        return DatabaseInventory(
            instances=tuple(
                sorted(
                    self._instances.values(),
                    key=lambda instance: (
                        instance.resource.region
                        or "",
                        instance.engine.value,
                        instance.resource.name
                        or "",
                        instance.resource.resource_id,
                    ),
                )
            ),
            clusters=tuple(
                sorted(
                    self._clusters.values(),
                    key=lambda cluster: (
                        cluster.resource.region
                        or "",
                        cluster.engine.value,
                        cluster.resource.name
                        or "",
                        cluster.resource.resource_id,
                    ),
                )
            ),
            metadata=self._metadata,
        )


# ---------------------------------------------------------------------------
# Discovery conversion
# ---------------------------------------------------------------------------

def instance_from_discovery(
    resource: CloudResource,
    discovery: DatabaseDiscoveryResult,
    *,
    role: DatabaseRole = (
        DatabaseRole.UNKNOWN
    ),
    compute: DatabaseCompute | None = None,
    storage: DatabaseStorage | None = None,
    backup: DatabaseBackup | None = None,
    high_availability: DatabaseHighAvailability | None = None,
    maintenance: DatabaseMaintenance | None = None,
    replication: DatabaseReplication | None = None,
    namespaces: Iterable[
        DatabaseNamespace
    ] = (),
    network_resource_ids: Iterable[
        str
    ] = (),
    security_resource_ids: Iterable[
        str
    ] = (),
    publicly_accessible: bool | None = None,
    deletion_protection: bool | None = None,
    metadata: Mapping[str, Any] | None = None,
) -> DatabaseInstance:
    """
    Convert passive database discovery into detailed inventory.

    Provider adapters can enrich the returned object with authorized
    configuration information.
    """

    if (
        resource.resource_id
        != discovery.resource.resource_id
    ):
        raise CloudNormalizationError(
            "database discovery resource "
            "does not match inventory resource",
            context=CloudErrorContext(
                provider=(
                    resource.provider
                ),
                account_id=(
                    resource.account_id
                ),
                region=(
                    resource.region
                ),
                resource_id=(
                    resource.resource_id
                ),
                operation=(
                    "instance_from_discovery"
                ),
            ),
        )

    return DatabaseInstance(
        resource=resource,
        engine=discovery.engine,
        family=discovery.family,
        deployment=(
            discovery.deployment
        ),
        role=role,
        version=discovery.version,
        edition=discovery.edition,
        cluster_id=(
            discovery.cluster_id
        ),
        endpoints=(
            discovery.endpoints
        ),
        compute=compute,
        storage=storage,
        backup=backup,
        high_availability=(
            high_availability
        ),
        maintenance=maintenance,
        replication=replication,
        namespaces=tuple(
            namespaces
        ),
        network_resource_ids=tuple(
            network_resource_ids
        ),
        security_resource_ids=tuple(
            security_resource_ids
        ),
        publicly_accessible=(
            publicly_accessible
        ),
        deletion_protection=(
            deletion_protection
        ),
        created_at=(
            resource.created_at
        ),
        metadata={
            **dict(
                discovery.attributes
            ),
            **dict(
                metadata
                or {}
            ),
            "database.discovery.confidence": (
                discovery.confidence
            ),
        },
    )


# ---------------------------------------------------------------------------
# Canonical database resource
# ---------------------------------------------------------------------------

def make_database_resource(
    *,
    resource_id: str,
    native_id: str,
    provider: CloudProvider,
    platform: str,
    account_id: str,
    name: str | None = None,
    region: str | None = None,
    availability_zone: str | None = None,
    cluster: bool = False,
    replica: bool = False,
    cache: bool = False,
    state: OperationalState = (
        OperationalState.UNKNOWN
    ),
    health: HealthStatus = (
        HealthStatus.UNKNOWN
    ),
    created_at: datetime | None = None,
    updated_at: datetime | None = None,
    tags: Attributes | None = None,
    labels: Attributes | None = None,
    attributes: Attributes | None = None,
    provider_data: Attributes | None = None,
) -> CloudResource:
    """Create canonical database CloudResource."""

    selected = (
        int(cluster)
        + int(replica)
        + int(cache)
    )

    if selected > 1:
        raise ValueError(
            "cluster, replica, and cache "
            "are mutually exclusive"
        )

    if cluster:
        kind = (
            ResourceKind.DATABASE_CLUSTER
        )

    elif replica:
        kind = (
            ResourceKind.DATABASE_REPLICA
        )

    elif cache:
        kind = (
            ResourceKind.CACHE
        )

    else:
        kind = (
            ResourceKind.DATABASE
        )

    return CloudResource(
        resource_id=(
            _require_text(
                "resource_id",
                resource_id,
            )
        ),
        native_id=(
            _require_text(
                "native_id",
                native_id,
            )
        ),
        kind=kind,
        provider=provider,
        platform=(
            _require_text(
                "platform",
                platform,
            )
        ),
        account_id=(
            _require_text(
                "account_id",
                account_id,
            )
        ),
        name=name,
        region=region,
        availability_zone=(
            availability_zone
        ),
        state=state,
        health=health,
        created_at=created_at,
        updated_at=updated_at,
        tags=tags or {},
        labels=labels or {},
        attributes=attributes or {},
        provider_data=(
            provider_data
            or {}
        ),
    )


# ---------------------------------------------------------------------------
# Database relationships
# ---------------------------------------------------------------------------

def database_relationships(
    inventory: DatabaseInventory,
):
    """
    Build conservative database relationships.

    Relationships include:

        instance -> cluster
        replica -> source
        database -> storage
        database -> network
        database -> security resource

    Imported lazily to keep inventory models independent from topology code.
    """

    from ..core.models import (
        CloudRelationship,
        RelationshipType,
    )

    relationships: list[
        CloudRelationship
    ] = []

    resources = {
        resource.resource_id: resource
        for resource
        in inventory.resources
    }

    native_resources = {
        resource.native_id: resource
        for resource
        in inventory.resources
    }

    def resolve(
        identifier: str | None,
    ) -> CloudResource | None:
        if identifier is None:
            return None

        return (
            resources.get(
                identifier
            )
            or native_resources.get(
                identifier
            )
        )

    seen: set[
        tuple[
            str,
            str,
            RelationshipType,
        ]
    ] = set()

    def add(
        source: ResourceRef,
        target: ResourceRef,
        relationship_type: RelationshipType,
        evidence: str,
        *,
        attributes: Mapping[
            str,
            Any
        ] | None = None,
    ) -> None:
        if (
            source.resource_id
            == target.resource_id
        ):
            return

        key = (
            source.resource_id,
            target.resource_id,
            relationship_type,
        )

        if key in seen:
            return

        seen.add(
            key
        )

        relationships.append(
            CloudRelationship(
                source=source,
                target=target,
                relationship=(
                    relationship_type
                ),
                confidence=1.0,
                evidence=(
                    evidence,
                ),
                attributes=(
                    attributes
                    or {}
                ),
            )
        )

    for instance in (
        inventory.instances
    ):
        if instance.cluster_id:
            cluster = resolve(
                instance.cluster_id
            )

            if cluster is not None:
                add(
                    instance.resource.ref,
                    cluster.ref,
                    RelationshipType.MEMBER_OF,
                    (
                        "database instance belongs "
                        "to database cluster"
                    ),
                )

        if (
            instance.replication is not None
            and (
                instance.replication.source_resource_id
                is not None
            )
        ):
            source = resolve(
                instance.replication.source_resource_id
            )

            if source is not None:
                add(
                    source.ref,
                    instance.resource.ref,
                    RelationshipType.REPLICATES_TO,
                    (
                        "database replication source "
                        "references replica"
                    ),
                    attributes={
                        "database.replication.mode": (
                            instance.replication.mode.value
                        ),
                    },
                )

        if instance.storage is not None:
            for storage_id in (
                instance.storage.storage_resource_ids
            ):
                storage_resource = resolve(
                    storage_id
                )

                if storage_resource is not None:
                    add(
                        instance.resource.ref,
                        storage_resource.ref,
                        RelationshipType.BACKED_BY,
                        (
                            "database references "
                            "storage resource"
                        ),
                    )

        for network_id in (
            instance.network_resource_ids
        ):
            network_resource = resolve(
                network_id
            )

            if network_resource is not None:
                add(
                    instance.resource.ref,
                    network_resource.ref,
                    RelationshipType.CONNECTED_TO,
                    (
                        "database references "
                        "network resource"
                    ),
                )

        for security_id in (
            instance.security_resource_ids
        ):
            security_resource = resolve(
                security_id
            )

            if security_resource is not None:
                add(
                    instance.resource.ref,
                    security_resource.ref,
                    RelationshipType.SECURED_BY,
                    (
                        "database references "
                        "security resource"
                    ),
                )

    return tuple(
        relationships
    )


# ---------------------------------------------------------------------------
# Validation
# ---------------------------------------------------------------------------

def validate_database_inventory(
    inventory: DatabaseInventory,
) -> None:
    """Perform cross-resource database validation."""

    instance_ids = {
        instance.resource.resource_id
        for instance
        in inventory.instances
    }

    instance_ids.update(
        instance.resource.native_id
        for instance
        in inventory.instances
    )

    cluster_ids = {
        cluster.resource.resource_id
        for cluster
        in inventory.clusters
    }

    cluster_ids.update(
        cluster.resource.native_id
        for cluster
        in inventory.clusters
    )

    for instance in (
        inventory.instances
    ):
        context = CloudErrorContext(
            provider=(
                instance.resource.provider
            ),
            account_id=(
                instance.resource.account_id
            ),
            region=(
                instance.resource.region
            ),
            resource_id=(
                instance.resource.resource_id
            ),
            operation=(
                "validate_database_inventory"
            ),
        )

        if (
            instance.cluster_id is not None
            and instance.cluster_id
            not in cluster_ids
        ):
            raise CloudNormalizationError(
                "database instance references "
                "unknown cluster",
                context=context,
            )

        if (
            instance.replication is not None
            and (
                instance.replication.source_resource_id
                is not None
            )
            and (
                instance.replication.source_resource_id
                not in instance_ids
            )
        ):
            raise CloudNormalizationError(
                "database replica references "
                "unknown replication source",
                context=context,
            )

    for cluster in (
        inventory.clusters
    ):
        for member_id in (
            cluster.member_resource_ids
        ):
            if member_id not in instance_ids:
                raise CloudNormalizationError(
                    "database cluster references "
                    "unknown member",
                    context=CloudErrorContext(
                        provider=(
                            cluster.resource.provider
                        ),
                        account_id=(
                            cluster.resource.account_id
                        ),
                        region=(
                            cluster.resource.region
                        ),
                        resource_id=(
                            cluster.resource.resource_id
                        ),
                        operation=(
                            "validate_database_inventory"
                        ),
                        metadata={
                            "member_resource_id": (
                                member_id
                            ),
                        },
                    ),
                )


# ---------------------------------------------------------------------------
# Dashboard representation
# ---------------------------------------------------------------------------

def database_dashboard_data(
    inventory: DatabaseInventory,
) -> dict[str, Any]:
    """Return database inventory suitable for API/console rendering."""

    return {
        "summary": (
            inventory.summary()
        ),
        "instances": [
            instance.summary()
            for instance
            in inventory.instances
        ],
        "clusters": [
            {
                "resource_id": (
                    cluster.resource.resource_id
                ),
                "name": (
                    cluster.resource.name
                ),
                "engine": (
                    cluster.engine.value
                ),
                "family": (
                    cluster.family.value
                ),
                "state": (
                    cluster.resource.state.value
                ),
                "health": (
                    cluster.resource.health.value
                ),
                "member_count": (
                    len(
                        cluster.member_resource_ids
                    )
                ),
                "writer_count": (
                    len(
                        cluster.writer_resource_ids
                    )
                ),
                "reader_count": (
                    len(
                        cluster.reader_resource_ids
                    )
                ),
                "endpoint_count": (
                    len(
                        cluster.endpoints
                    )
                ),
                "ha_mode": (
                    cluster.high_availability.mode.value
                    if cluster.high_availability
                    else None
                ),
            }
            for cluster
            in inventory.clusters
        ],
    }


# ---------------------------------------------------------------------------
# Public API
# ---------------------------------------------------------------------------

__all__ = [
    "BackupState",
    "DatabaseBackup",
    "DatabaseCluster",
    "DatabaseCompute",
    "DatabaseHighAvailability",
    "DatabaseInstance",
    "DatabaseInventory",
    "DatabaseInventoryBuilder",
    "DatabaseInventoryIndex",
    "DatabaseMaintenance",
    "DatabaseNamespace",
    "DatabaseReplication",
    "DatabaseRole",
    "DatabaseStorage",
    "DatabaseStorageType",
    "EncryptionState",
    "HighAvailabilityMode",
    "ReplicationMode",
    "database_dashboard_data",
    "database_relationships",
    "instance_from_discovery",
    "make_database_resource",
    "validate_database_inventory",
]
