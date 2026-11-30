"""
Storage inventory models for the OSHA cloud collector.

This module provides provider-neutral storage inventory for:

- block volumes
- object-storage buckets / containers
- file shares
- snapshots
- backup-like snapshots
- storage attachments
- capacity
- performance provisioning
- encryption
- replication
- versioning
- lifecycle management
- retention
- public-access configuration
- placement

Provider adapters normalize native storage services into these models.

Examples include:

- AWS EBS / S3 / EFS
- Azure Managed Disks / Blob Storage / Azure Files
- Google Persistent Disk / Cloud Storage / Filestore
- IBM Cloud Object Storage / Block Storage / File Storage
- OpenStack Cinder / Swift / Manila

Credentials, access keys, SAS tokens, pre-signed URLs, secret keys, encryption
key material, object contents, and file contents must never be stored here.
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
    CloudRelationship,
    CloudResource,
    HealthStatus,
    OperationalState,
    RelationshipType,
    ResourceKind,
    ResourceRef,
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
    """Validate and normalize required text."""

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
# Storage class
# ---------------------------------------------------------------------------

class StorageClass(StrEnum):
    """High-level storage technology class."""

    BLOCK = "block"

    OBJECT = "object"

    FILE = "file"

    ARCHIVE = "archive"

    EPHEMERAL = "ephemeral"

    MEMORY = "memory"

    UNKNOWN = "unknown"


# ---------------------------------------------------------------------------
# Storage tier
# ---------------------------------------------------------------------------

class StorageTier(StrEnum):
    """Normalized storage performance/access tier."""

    ULTRA = "ultra"

    PREMIUM = "premium"

    STANDARD = "standard"

    HOT = "hot"

    COOL = "cool"

    COLD = "cold"

    ARCHIVE = "archive"

    INFREQUENT_ACCESS = (
        "infrequent_access"
    )

    PROVIDER_DEFAULT = (
        "provider_default"
    )

    UNKNOWN = "unknown"


# ---------------------------------------------------------------------------
# Encryption state
# ---------------------------------------------------------------------------

class StorageEncryptionState(StrEnum):
    """Storage encryption configuration."""

    ENABLED = "enabled"

    DISABLED = "disabled"

    PARTIAL = "partial"

    UNKNOWN = "unknown"


# ---------------------------------------------------------------------------
# Replication mode
# ---------------------------------------------------------------------------

class StorageReplicationMode(StrEnum):
    """Normalized storage replication scheme."""

    NONE = "none"

    LOCAL = "local"

    ZONAL = "zonal"

    CROSS_ZONE = "cross_zone"

    REGIONAL = "regional"

    CROSS_REGION = "cross_region"

    GEO_REDUNDANT = "geo_redundant"

    MULTI_REGION = "multi_region"

    PROVIDER_MANAGED = (
        "provider_managed"
    )

    UNKNOWN = "unknown"


# ---------------------------------------------------------------------------
# Access type
# ---------------------------------------------------------------------------

class StorageAccessType(StrEnum):
    """Storage access mode."""

    READ_WRITE_ONCE = (
        "read_write_once"
    )

    READ_ONLY_MANY = (
        "read_only_many"
    )

    READ_WRITE_MANY = (
        "read_write_many"
    )

    READ_WRITE = "read_write"

    READ_ONLY = "read_only"

    OBJECT_API = "object_api"

    UNKNOWN = "unknown"


# ---------------------------------------------------------------------------
# Snapshot state
# ---------------------------------------------------------------------------

class SnapshotState(StrEnum):
    """Normalized snapshot state."""

    CREATING = "creating"

    AVAILABLE = "available"

    RESTORING = "restoring"

    DELETING = "deleting"

    ERROR = "error"

    UNKNOWN = "unknown"


# ---------------------------------------------------------------------------
# Public access
# ---------------------------------------------------------------------------

class StoragePublicAccess(StrEnum):
    """Normalized storage public-access configuration."""

    BLOCKED = "blocked"

    DISABLED = "disabled"

    RESTRICTED = "restricted"

    ENABLED = "enabled"

    UNKNOWN = "unknown"


# ---------------------------------------------------------------------------
# Storage performance
# ---------------------------------------------------------------------------

@dataclass(
    frozen=True,
    slots=True,
    kw_only=True,
)
class StoragePerformance:
    """Provisioned storage performance characteristics."""

    provisioned_iops: int | None = None

    provisioned_throughput_bytes_per_second: int | None = None

    burst_iops: int | None = None

    burst_throughput_bytes_per_second: int | None = None

    attributes: Mapping[str, Any] = field(
        default_factory=lambda: MappingProxyType({})
    )

    def __post_init__(self) -> None:
        for name in (
            "provisioned_iops",
            "provisioned_throughput_bytes_per_second",
            "burst_iops",
            "burst_throughput_bytes_per_second",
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

        object.__setattr__(
            self,
            "attributes",
            _freeze_mapping(
                self.attributes
            ),
        )


# ---------------------------------------------------------------------------
# Encryption
# ---------------------------------------------------------------------------

@dataclass(
    frozen=True,
    slots=True,
    kw_only=True,
)
class StorageEncryption:
    """Storage encryption metadata."""

    state: StorageEncryptionState = (
        StorageEncryptionState.UNKNOWN
    )

    provider_managed_key: bool | None = None

    customer_managed_key: bool | None = None

    key_id: str | None = None

    algorithm: str | None = None

    attributes: Mapping[str, Any] = field(
        default_factory=lambda: MappingProxyType({})
    )

    def __post_init__(self) -> None:
        # key_id is an identifier only. Secret key material must never be
        # stored in this model.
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
class StorageReplication:
    """Storage replication configuration."""

    mode: StorageReplicationMode = (
        StorageReplicationMode.UNKNOWN
    )

    enabled: bool | None = None

    destination_resource_ids: tuple[
        str,
        ...
    ] = ()

    destination_regions: tuple[
        str,
        ...
    ] = ()

    destination_zones: tuple[
        str,
        ...
    ] = ()

    synchronous: bool | None = None

    attributes: Mapping[str, Any] = field(
        default_factory=lambda: MappingProxyType({})
    )

    def __post_init__(self) -> None:
        object.__setattr__(
            self,
            "destination_resource_ids",
            tuple(
                self.destination_resource_ids
            ),
        )

        object.__setattr__(
            self,
            "destination_regions",
            tuple(
                self.destination_regions
            ),
        )

        object.__setattr__(
            self,
            "destination_zones",
            tuple(
                self.destination_zones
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
# Lifecycle
# ---------------------------------------------------------------------------

@dataclass(
    frozen=True,
    slots=True,
    kw_only=True,
)
class StorageLifecycleRule:
    """Normalized storage lifecycle rule."""

    rule_id: str

    enabled: bool = True

    prefix: str | None = None

    transition_after_days: int | None = None

    transition_tier: StorageTier | None = None

    expire_after_days: int | None = None

    noncurrent_expire_after_days: int | None = None

    abort_incomplete_upload_after_days: int | None = None

    attributes: Mapping[str, Any] = field(
        default_factory=lambda: MappingProxyType({})
    )

    def __post_init__(self) -> None:
        object.__setattr__(
            self,
            "rule_id",
            _require_text(
                "rule_id",
                self.rule_id,
            ),
        )

        for name in (
            "transition_after_days",
            "expire_after_days",
            "noncurrent_expire_after_days",
            "abort_incomplete_upload_after_days",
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

        object.__setattr__(
            self,
            "attributes",
            _freeze_mapping(
                self.attributes
            ),
        )


# ---------------------------------------------------------------------------
# Retention
# ---------------------------------------------------------------------------

@dataclass(
    frozen=True,
    slots=True,
    kw_only=True,
)
class StorageRetention:
    """Storage retention/object-lock configuration."""

    enabled: bool = False

    retention_days: int | None = None

    immutable: bool | None = None

    legal_hold: bool | None = None

    mode: str | None = None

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

        object.__setattr__(
            self,
            "attributes",
            _freeze_mapping(
                self.attributes
            ),
        )


# ---------------------------------------------------------------------------
# Attachment
# ---------------------------------------------------------------------------

@dataclass(
    frozen=True,
    slots=True,
    kw_only=True,
)
class StorageAttachment:
    """Storage attachment to another cloud resource."""

    resource_id: str

    device: str | None = None

    mount_path: str | None = None

    access: StorageAccessType = (
        StorageAccessType.UNKNOWN
    )

    boot: bool = False

    attached_at: datetime | None = None

    attributes: Mapping[str, Any] = field(
        default_factory=lambda: MappingProxyType({})
    )

    def __post_init__(self) -> None:
        object.__setattr__(
            self,
            "resource_id",
            _require_text(
                "resource_id",
                self.resource_id,
            ),
        )

        if self.attached_at is not None:
            object.__setattr__(
                self,
                "attached_at",
                _as_utc(
                    "attached_at",
                    self.attached_at,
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
# Block volume
# ---------------------------------------------------------------------------

@dataclass(
    frozen=True,
    slots=True,
    kw_only=True,
)
class BlockVolume:
    """Normalized block-storage volume."""

    resource: CloudResource

    size_bytes: int

    tier: StorageTier = (
        StorageTier.UNKNOWN
    )

    volume_type: str | None = None

    performance: StoragePerformance | None = None

    encryption: StorageEncryption | None = None

    replication: StorageReplication | None = None

    attachments: tuple[
        StorageAttachment,
        ...
    ] = ()

    snapshot_resource_ids: tuple[
        str,
        ...
    ] = ()

    multi_attach: bool | None = None

    thin_provisioned: bool | None = None

    metadata: Mapping[str, Any] = field(
        default_factory=lambda: MappingProxyType({})
    )

    def __post_init__(self) -> None:
        if (
            self.resource.kind
            != ResourceKind.BLOCK_STORAGE
        ):
            raise ValueError(
                "BlockVolume requires "
                "storage.block resource"
            )

        if self.size_bytes < 0:
            raise ValueError(
                "size_bytes must not "
                "be negative"
            )

        object.__setattr__(
            self,
            "attachments",
            tuple(
                self.attachments
            ),
        )

        object.__setattr__(
            self,
            "snapshot_resource_ids",
            tuple(
                self.snapshot_resource_ids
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
    def attached(
        self,
    ) -> bool:
        """Return whether volume has any attachments."""

        return bool(
            self.attachments
        )


# ---------------------------------------------------------------------------
# Object storage
# ---------------------------------------------------------------------------

@dataclass(
    frozen=True,
    slots=True,
    kw_only=True,
)
class ObjectStorage:
    """Normalized object-storage bucket/container."""

    resource: CloudResource

    tier: StorageTier = (
        StorageTier.UNKNOWN
    )

    object_count: int | None = None

    size_bytes: int | None = None

    versioning_enabled: bool | None = None

    public_access: StoragePublicAccess = (
        StoragePublicAccess.UNKNOWN
    )

    encryption: StorageEncryption | None = None

    replication: StorageReplication | None = None

    retention: StorageRetention | None = None

    lifecycle_rules: tuple[
        StorageLifecycleRule,
        ...
    ] = ()

    website_enabled: bool | None = None

    logging_enabled: bool | None = None

    metadata: Mapping[str, Any] = field(
        default_factory=lambda: MappingProxyType({})
    )

    def __post_init__(self) -> None:
        if (
            self.resource.kind
            != ResourceKind.OBJECT_STORAGE
        ):
            raise ValueError(
                "ObjectStorage requires "
                "storage.object resource"
            )

        for name in (
            "object_count",
            "size_bytes",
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

        object.__setattr__(
            self,
            "lifecycle_rules",
            tuple(
                self.lifecycle_rules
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
# File storage
# ---------------------------------------------------------------------------

@dataclass(
    frozen=True,
    slots=True,
    kw_only=True,
)
class FileStorage:
    """Normalized managed file share/filesystem."""

    resource: CloudResource

    capacity_bytes: int | None = None

    used_bytes: int | None = None

    protocol: str | None = None

    mount_target_ids: tuple[
        str,
        ...
    ] = ()

    network_resource_ids: tuple[
        str,
        ...
    ] = ()

    access: StorageAccessType = (
        StorageAccessType.READ_WRITE_MANY
    )

    tier: StorageTier = (
        StorageTier.UNKNOWN
    )

    performance: StoragePerformance | None = None

    encryption: StorageEncryption | None = None

    replication: StorageReplication | None = None

    metadata: Mapping[str, Any] = field(
        default_factory=lambda: MappingProxyType({})
    )

    def __post_init__(self) -> None:
        if (
            self.resource.kind
            != ResourceKind.FILE_STORAGE
        ):
            raise ValueError(
                "FileStorage requires "
                "storage.file resource"
            )

        for name in (
            "capacity_bytes",
            "used_bytes",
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
            self.capacity_bytes is not None
            and self.used_bytes is not None
            and self.used_bytes
            > self.capacity_bytes
        ):
            # Some providers report transient usage beyond nominal quota,
            # so preserve it rather than rejecting valid observations.
            pass

        object.__setattr__(
            self,
            "mount_target_ids",
            tuple(
                self.mount_target_ids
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
            "metadata",
            _freeze_mapping(
                self.metadata
            ),
        )


# ---------------------------------------------------------------------------
# Snapshot
# ---------------------------------------------------------------------------

@dataclass(
    frozen=True,
    slots=True,
    kw_only=True,
)
class StorageSnapshot:
    """Normalized storage snapshot."""

    resource: CloudResource

    source_resource_id: str

    state: SnapshotState = (
        SnapshotState.UNKNOWN
    )

    size_bytes: int | None = None

    incremental: bool | None = None

    encrypted: StorageEncryptionState = (
        StorageEncryptionState.UNKNOWN
    )

    created_at: datetime | None = None

    expires_at: datetime | None = None

    cross_region_copy: bool = False

    source_snapshot_id: str | None = None

    metadata: Mapping[str, Any] = field(
        default_factory=lambda: MappingProxyType({})
    )

    def __post_init__(self) -> None:
        if (
            self.resource.kind
            != ResourceKind.STORAGE_SNAPSHOT
        ):
            raise ValueError(
                "StorageSnapshot requires "
                "storage.snapshot resource"
            )

        object.__setattr__(
            self,
            "source_resource_id",
            _require_text(
                "source_resource_id",
                self.source_resource_id,
            ),
        )

        if (
            self.size_bytes is not None
            and self.size_bytes < 0
        ):
            raise ValueError(
                "size_bytes must not "
                "be negative"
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

        if self.expires_at is not None:
            object.__setattr__(
                self,
                "expires_at",
                _as_utc(
                    "expires_at",
                    self.expires_at,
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
# Inventory
# ---------------------------------------------------------------------------

@dataclass(
    frozen=True,
    slots=True,
    kw_only=True,
)
class StorageInventory:
    """Immutable detailed storage inventory."""

    block_volumes: tuple[
        BlockVolume,
        ...
    ] = ()

    object_stores: tuple[
        ObjectStorage,
        ...
    ] = ()

    file_stores: tuple[
        FileStorage,
        ...
    ] = ()

    snapshots: tuple[
        StorageSnapshot,
        ...
    ] = ()

    collected_at: datetime = field(
        default_factory=utc_now
    )

    metadata: Mapping[str, Any] = field(
        default_factory=lambda: MappingProxyType({})
    )

    def __post_init__(self) -> None:
        for name in (
            "block_volumes",
            "object_stores",
            "file_stores",
            "snapshots",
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

    @property
    def resources(
        self,
    ) -> tuple[
        CloudResource,
        ...
    ]:
        """Return all storage resources."""

        return (
            *(
                item.resource
                for item
                in self.block_volumes
            ),
            *(
                item.resource
                for item
                in self.object_stores
            ),
            *(
                item.resource
                for item
                in self.file_stores
            ),
            *(
                item.resource
                for item
                in self.snapshots
            ),
        )

    def _validate_uniqueness(
        self,
    ) -> None:
        """Validate canonical resource uniqueness."""

        seen: set[str] = set()

        for resource in self.resources:
            if (
                resource.resource_id
                in seen
            ):
                raise ValueError(
                    "duplicate storage resource: "
                    f"{resource.resource_id}"
                )

            seen.add(
                resource.resource_id
            )

    def summary(
        self,
    ) -> dict[str, Any]:
        """Return API/dashboard-friendly storage summary."""

        total_block = sum(
            volume.size_bytes
            for volume
            in self.block_volumes
        )

        total_object = sum(
            item.size_bytes or 0
            for item
            in self.object_stores
        )

        total_file = sum(
            item.capacity_bytes or 0
            for item
            in self.file_stores
        )

        encrypted = sum(
            1
            for item
            in (
                *self.block_volumes,
                *self.object_stores,
                *self.file_stores,
            )
            if (
                item.encryption is not None
                and item.encryption.state
                == StorageEncryptionState.ENABLED
            )
        )

        public_object_stores = sum(
            1
            for item
            in self.object_stores
            if item.public_access
            == StoragePublicAccess.ENABLED
        )

        versioned = sum(
            1
            for item
            in self.object_stores
            if item.versioning_enabled
            is True
        )

        attached_volumes = sum(
            1
            for volume
            in self.block_volumes
            if volume.attached
        )

        by_health = Counter(
            resource.health.value
            for resource
            in self.resources
        )

        by_state = Counter(
            resource.state.value
            for resource
            in self.resources
        )

        return {
            "resource_count": (
                len(
                    self.resources
                )
            ),
            "block_volume_count": (
                len(
                    self.block_volumes
                )
            ),
            "object_store_count": (
                len(
                    self.object_stores
                )
            ),
            "file_store_count": (
                len(
                    self.file_stores
                )
            ),
            "snapshot_count": (
                len(
                    self.snapshots
                )
            ),
            "attached_block_volumes": (
                attached_volumes
            ),
            "total_block_capacity_bytes": (
                total_block
            ),
            "total_object_bytes": (
                total_object
            ),
            "total_file_capacity_bytes": (
                total_file
            ),
            "encrypted_resource_count": (
                encrypted
            ),
            "public_object_store_count": (
                public_object_stores
            ),
            "versioned_object_store_count": (
                versioned
            ),
            "by_health": dict(
                sorted(
                    by_health.items()
                )
            ),
            "by_state": dict(
                sorted(
                    by_state.items()
                )
            ),
            "collected_at": (
                self.collected_at.isoformat()
            ),
        }


# ---------------------------------------------------------------------------
# Index
# ---------------------------------------------------------------------------

class StorageInventoryIndex:
    """Fast storage inventory index."""

    __slots__ = (
        "_inventory",
        "_resources",
        "_block",
        "_object",
        "_file",
        "_snapshots",
        "_attachments",
        "_snapshots_by_source",
    )

    def __init__(
        self,
        inventory: StorageInventory,
    ) -> None:
        self._inventory = (
            inventory
        )

        self._resources = {
            resource.resource_id: resource
            for resource
            in inventory.resources
        }

        self._block = {
            item.resource.resource_id: item
            for item
            in inventory.block_volumes
        }

        self._object = {
            item.resource.resource_id: item
            for item
            in inventory.object_stores
        }

        self._file = {
            item.resource.resource_id: item
            for item
            in inventory.file_stores
        }

        self._snapshots = {
            item.resource.resource_id: item
            for item
            in inventory.snapshots
        }

        self._attachments: dict[
            str,
            list[
                BlockVolume
            ],
        ] = defaultdict(
            list
        )

        self._snapshots_by_source: dict[
            str,
            list[
                StorageSnapshot
            ],
        ] = defaultdict(
            list
        )

        for volume in (
            inventory.block_volumes
        ):
            for attachment in (
                volume.attachments
            ):
                self._attachments[
                    attachment.resource_id
                ].append(
                    volume
                )

        for snapshot in (
            inventory.snapshots
        ):
            self._snapshots_by_source[
                snapshot.source_resource_id
            ].append(
                snapshot
            )

    @property
    def inventory(
        self,
    ) -> StorageInventory:
        return self._inventory

    def resource(
        self,
        resource_id: str,
    ) -> CloudResource | None:
        """Return canonical storage resource."""

        return self._resources.get(
            resource_id
        )

    def block_volume(
        self,
        resource_id: str,
    ) -> BlockVolume | None:
        """Return block volume."""

        return self._block.get(
            resource_id
        )

    def object_storage(
        self,
        resource_id: str,
    ) -> ObjectStorage | None:
        """Return object store."""

        return self._object.get(
            resource_id
        )

    def file_storage(
        self,
        resource_id: str,
    ) -> FileStorage | None:
        """Return file storage."""

        return self._file.get(
            resource_id
        )

    def snapshot(
        self,
        resource_id: str,
    ) -> StorageSnapshot | None:
        """Return storage snapshot."""

        return self._snapshots.get(
            resource_id
        )

    def volumes_for_resource(
        self,
        resource_id: str,
    ) -> tuple[
        BlockVolume,
        ...
    ]:
        """Return volumes attached to another cloud resource."""

        return tuple(
            self._attachments.get(
                resource_id,
                (),
            )
        )

    def snapshots_for_resource(
        self,
        resource_id: str,
    ) -> tuple[
        StorageSnapshot,
        ...
    ]:
        """Return snapshots created from a storage resource."""

        return tuple(
            self._snapshots_by_source.get(
                resource_id,
                (),
            )
        )


# ---------------------------------------------------------------------------
# Builder
# ---------------------------------------------------------------------------

class StorageInventoryBuilder:
    """Incremental storage inventory builder."""

    __slots__ = (
        "_block",
        "_object",
        "_file",
        "_snapshots",
        "_metadata",
    )

    def __init__(
        self,
        *,
        metadata: Mapping[str, Any] | None = None,
    ) -> None:
        self._block: dict[
            str,
            BlockVolume,
        ] = {}

        self._object: dict[
            str,
            ObjectStorage,
        ] = {}

        self._file: dict[
            str,
            FileStorage,
        ] = {}

        self._snapshots: dict[
            str,
            StorageSnapshot,
        ] = {}

        self._metadata = dict(
            metadata
            or {}
        )

    @staticmethod
    def _add(
        collection: dict[
            str,
            Any,
        ],
        item: Any,
        *,
        replace: bool,
    ) -> None:
        resource_id = (
            item.resource.resource_id
        )

        if (
            resource_id in collection
            and not replace
        ):
            raise ValueError(
                "storage resource already "
                f"registered: {resource_id}"
            )

        collection[
            resource_id
        ] = item

    def add_block_volume(
        self,
        volume: BlockVolume,
        *,
        replace: bool = False,
    ) -> StorageInventoryBuilder:
        """Add block volume."""

        self._add(
            self._block,
            volume,
            replace=replace,
        )

        return self

    def add_object_storage(
        self,
        storage: ObjectStorage,
        *,
        replace: bool = False,
    ) -> StorageInventoryBuilder:
        """Add object storage."""

        self._add(
            self._object,
            storage,
            replace=replace,
        )

        return self

    def add_file_storage(
        self,
        storage: FileStorage,
        *,
        replace: bool = False,
    ) -> StorageInventoryBuilder:
        """Add file storage."""

        self._add(
            self._file,
            storage,
            replace=replace,
        )

        return self

    def add_snapshot(
        self,
        snapshot: StorageSnapshot,
        *,
        replace: bool = False,
    ) -> StorageInventoryBuilder:
        """Add storage snapshot."""

        self._add(
            self._snapshots,
            snapshot,
            replace=replace,
        )

        return self

    def build(
        self,
    ) -> StorageInventory:
        """Build immutable storage inventory."""

        def sort_key(
            item: Any,
        ) -> tuple[
            str,
            str,
            str,
        ]:
            return (
                item.resource.region
                or "",
                item.resource.name
                or "",
                item.resource.resource_id,
            )

        return StorageInventory(
            block_volumes=tuple(
                sorted(
                    self._block.values(),
                    key=sort_key,
                )
            ),
            object_stores=tuple(
                sorted(
                    self._object.values(),
                    key=sort_key,
                )
            ),
            file_stores=tuple(
                sorted(
                    self._file.values(),
                    key=sort_key,
                )
            ),
            snapshots=tuple(
                sorted(
                    self._snapshots.values(),
                    key=sort_key,
                )
            ),
            metadata=self._metadata,
        )


# ---------------------------------------------------------------------------
# Storage relationships
# ---------------------------------------------------------------------------

def storage_relationships(
    inventory: StorageInventory,
    *,
    additional_resources: Iterable[
        CloudResource
    ] = (),
) -> tuple[
    CloudRelationship,
    ...
]:
    """
    Build conservative storage topology relationships.

    Relationships include:

        compute/database -> volume      ATTACHED_TO
        snapshot -> source              BACKED_BY
        source -> replica               REPLICATES_TO
        file storage -> network         ATTACHED_TO

    additional_resources allows relationships to resolve resources owned by
    other domains, such as compute and database inventory.
    """

    resources = {
        resource.resource_id: resource
        for resource
        in (
            *inventory.resources,
            *tuple(
                additional_resources
            ),
        )
    }

    native = {
        resource.native_id: resource
        for resource
        in resources.values()
    }

    def resolve(
        identifier: str,
    ) -> CloudResource | None:
        return (
            resources.get(
                identifier
            )
            or native.get(
                identifier
            )
        )

    relationships: list[
        CloudRelationship
    ] = []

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
        relationship: RelationshipType,
        evidence: str,
        *,
        attributes: Mapping[str, Any] | None = None,
    ) -> None:
        if (
            source.resource_id
            == target.resource_id
        ):
            return

        key = (
            source.resource_id,
            target.resource_id,
            relationship,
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
                relationship=relationship,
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

    for volume in (
        inventory.block_volumes
    ):
        for attachment in (
            volume.attachments
        ):
            attached_resource = (
                resolve(
                    attachment.resource_id
                )
            )

            if attached_resource is None:
                continue

            add(
                attached_resource.ref,
                volume.resource.ref,
                RelationshipType.ATTACHED_TO,
                (
                    "cloud resource references "
                    "attached block-storage volume"
                ),
                attributes={
                    "storage.device": (
                        attachment.device
                    ),
                    "storage.mount_path": (
                        attachment.mount_path
                    ),
                    "storage.access": (
                        attachment.access.value
                    ),
                    "storage.boot": (
                        attachment.boot
                    ),
                },
            )

        if volume.replication:
            for destination_id in (
                volume.replication.destination_resource_ids
            ):
                destination = (
                    resolve(
                        destination_id
                    )
                )

                if destination is None:
                    continue

                add(
                    volume.resource.ref,
                    destination.ref,
                    RelationshipType.REPLICATES_TO,
                    (
                        "block storage replication "
                        "references destination"
                    ),
                    attributes={
                        "storage.replication.mode": (
                            volume.replication.mode.value
                        ),
                    },
                )

    for storage in (
        inventory.object_stores
    ):
        if storage.replication:
            for destination_id in (
                storage.replication.destination_resource_ids
            ):
                destination = (
                    resolve(
                        destination_id
                    )
                )

                if destination is None:
                    continue

                add(
                    storage.resource.ref,
                    destination.ref,
                    RelationshipType.REPLICATES_TO,
                    (
                        "object storage replication "
                        "references destination"
                    ),
                    attributes={
                        "storage.replication.mode": (
                            storage.replication.mode.value
                        ),
                    },
                )

    for storage in (
        inventory.file_stores
    ):
        for network_id in (
            storage.network_resource_ids
        ):
            network = resolve(
                network_id
            )

            if network is not None:
                add(
                    storage.resource.ref,
                    network.ref,
                    RelationshipType.ATTACHED_TO,
                    (
                        "file storage references "
                        "network resource"
                    ),
                )

        if storage.replication:
            for destination_id in (
                storage.replication.destination_resource_ids
            ):
                destination = (
                    resolve(
                        destination_id
                    )
                )

                if destination is None:
                    continue

                add(
                    storage.resource.ref,
                    destination.ref,
                    RelationshipType.REPLICATES_TO,
                    (
                        "file storage replication "
                        "references destination"
                    ),
                )

    for snapshot in (
        inventory.snapshots
    ):
        source = resolve(
            snapshot.source_resource_id
        )

        if source is not None:
            add(
                snapshot.resource.ref,
                source.ref,
                RelationshipType.BACKED_BY,
                (
                    "storage snapshot references "
                    "source resource"
                ),
            )

    return tuple(
        relationships
    )


# ---------------------------------------------------------------------------
# Canonical storage resource
# ---------------------------------------------------------------------------

def make_storage_resource(
    *,
    resource_id: str,
    native_id: str,
    storage_class: StorageClass,
    provider: CloudProvider,
    platform: str,
    account_id: str,
    name: str | None = None,
    region: str | None = None,
    availability_zone: str | None = None,
    snapshot: bool = False,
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
    """Create a canonical storage CloudResource."""

    if snapshot:
        kind = (
            ResourceKind.STORAGE_SNAPSHOT
        )

    elif (
        storage_class
        == StorageClass.BLOCK
    ):
        kind = (
            ResourceKind.BLOCK_STORAGE
        )

    elif (
        storage_class
        == StorageClass.OBJECT
    ):
        kind = (
            ResourceKind.OBJECT_STORAGE
        )

    elif (
        storage_class
        == StorageClass.FILE
    ):
        kind = (
            ResourceKind.FILE_STORAGE
        )

    else:
        raise ValueError(
            "storage_class cannot be converted "
            "to a canonical storage resource "
            "kind"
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
# Validation
# ---------------------------------------------------------------------------

def validate_storage_inventory(
    inventory: StorageInventory,
) -> None:
    """Perform cross-resource storage validation."""

    resources = {
        resource.resource_id
        for resource
        in inventory.resources
    }

    resources.update(
        resource.native_id
        for resource
        in inventory.resources
    )

    for snapshot in (
        inventory.snapshots
    ):
        if (
            snapshot.source_resource_id
            not in resources
        ):
            raise CloudNormalizationError(
                "storage snapshot references "
                "unknown source storage resource",
                context=CloudErrorContext(
                    provider=(
                        snapshot.resource.provider
                    ),
                    account_id=(
                        snapshot.resource.account_id
                    ),
                    region=(
                        snapshot.resource.region
                    ),
                    resource_id=(
                        snapshot.resource.resource_id
                    ),
                    operation=(
                        "validate_storage_inventory"
                    ),
                    metadata={
                        "source_resource_id": (
                            snapshot.source_resource_id
                        ),
                    },
                ),
            )

    for volume in (
        inventory.block_volumes
    ):
        if (
            volume.replication
            is None
        ):
            continue

        for destination in (
            volume.replication.destination_resource_ids
        ):
            if (
                destination
                not in resources
            ):
                raise CloudNormalizationError(
                    "block storage references "
                    "unknown replication destination",
                    context=CloudErrorContext(
                        provider=(
                            volume.resource.provider
                        ),
                        account_id=(
                            volume.resource.account_id
                        ),
                        region=(
                            volume.resource.region
                        ),
                        resource_id=(
                            volume.resource.resource_id
                        ),
                        operation=(
                            "validate_storage_inventory"
                        ),
                        metadata={
                            "destination_resource_id": (
                                destination
                            ),
                        },
                    ),
                )


# ---------------------------------------------------------------------------
# Dashboard representation
# ---------------------------------------------------------------------------

def storage_dashboard_data(
    inventory: StorageInventory,
) -> dict[str, Any]:
    """Return storage inventory suitable for OSHA's API/console."""

    return {
        "summary": (
            inventory.summary()
        ),
        "block_volumes": [
            {
                "resource_id": (
                    volume.resource.resource_id
                ),
                "name": (
                    volume.resource.name
                ),
                "size_bytes": (
                    volume.size_bytes
                ),
                "tier": (
                    volume.tier.value
                ),
                "volume_type": (
                    volume.volume_type
                ),
                "state": (
                    volume.resource.state.value
                ),
                "health": (
                    volume.resource.health.value
                ),
                "encrypted": (
                    volume.encryption.state.value
                    if volume.encryption
                    else None
                ),
                "attachment_count": (
                    len(
                        volume.attachments
                    )
                ),
                "snapshot_count": (
                    len(
                        volume.snapshot_resource_ids
                    )
                ),
                "provisioned_iops": (
                    volume.performance.provisioned_iops
                    if volume.performance
                    else None
                ),
            }
            for volume
            in inventory.block_volumes
        ],
        "object_stores": [
            {
                "resource_id": (
                    storage.resource.resource_id
                ),
                "name": (
                    storage.resource.name
                ),
                "tier": (
                    storage.tier.value
                ),
                "object_count": (
                    storage.object_count
                ),
                "size_bytes": (
                    storage.size_bytes
                ),
                "versioning_enabled": (
                    storage.versioning_enabled
                ),
                "public_access": (
                    storage.public_access.value
                ),
                "encryption": (
                    storage.encryption.state.value
                    if storage.encryption
                    else None
                ),
                "replication": (
                    storage.replication.mode.value
                    if storage.replication
                    else None
                ),
                "retention_enabled": (
                    storage.retention.enabled
                    if storage.retention
                    else None
                ),
            }
            for storage
            in inventory.object_stores
        ],
        "file_stores": [
            {
                "resource_id": (
                    storage.resource.resource_id
                ),
                "name": (
                    storage.resource.name
                ),
                "capacity_bytes": (
                    storage.capacity_bytes
                ),
                "used_bytes": (
                    storage.used_bytes
                ),
                "protocol": (
                    storage.protocol
                ),
                "tier": (
                    storage.tier.value
                ),
                "access": (
                    storage.access.value
                ),
                "network_count": (
                    len(
                        storage.network_resource_ids
                    )
                ),
            }
            for storage
            in inventory.file_stores
        ],
        "snapshots": [
            {
                "resource_id": (
                    snapshot.resource.resource_id
                ),
                "name": (
                    snapshot.resource.name
                ),
                "source_resource_id": (
                    snapshot.source_resource_id
                ),
                "state": (
                    snapshot.state.value
                ),
                "size_bytes": (
                    snapshot.size_bytes
                ),
                "incremental": (
                    snapshot.incremental
                ),
                "encrypted": (
                    snapshot.encrypted.value
                ),
                "created_at": (
                    snapshot.created_at.isoformat()
                    if snapshot.created_at
                    else None
                ),
            }
            for snapshot
            in inventory.snapshots
        ],
    }


# ---------------------------------------------------------------------------
# Public API
# ---------------------------------------------------------------------------

__all__ = [
    "BlockVolume",
    "FileStorage",
    "ObjectStorage",
    "SnapshotState",
    "StorageAccessType",
    "StorageAttachment",
    "StorageClass",
    "StorageEncryption",
    "StorageEncryptionState",
    "StorageInventory",
    "StorageInventoryBuilder",
    "StorageInventoryIndex",
    "StorageLifecycleRule",
    "StoragePerformance",
    "StoragePublicAccess",
    "StorageReplication",
    "StorageReplicationMode",
    "StorageRetention",
    "StorageSnapshot",
    "StorageTier",
    "make_storage_resource",
    "storage_dashboard_data",
    "storage_relationships",
    "validate_storage_inventory",
]
