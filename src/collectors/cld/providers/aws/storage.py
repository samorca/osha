"""
AWS storage inventory collection for the OSHA cloud collector.

Coverage:

- EBS volumes
- EBS snapshots owned by the current account
- EFS file systems
- EFS mount targets
- S3 buckets
- S3 bucket location
- S3 versioning
- S3 encryption
- S3 public-access block
- S3 lifecycle configuration
- S3 replication configuration
- S3 object-lock configuration
- S3 policy-status metadata
- storage topology relationships

The collector produces normalization inputs only. Canonical resource and
relationship construction occurs in normalization/.

Security boundary:

This module must not retain:

- S3 object contents
- EFS file contents
- EBS block contents
- KMS key material
- credentials or session tokens
- raw bucket policies
- raw access-control grants
- customer payloads

Bucket policy text is intentionally not collected. Only safe policy-status
metadata such as IsPublic is retained.
"""

from __future__ import annotations

import asyncio
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from types import MappingProxyType
from typing import Any

from ...normalization.context import (
    NormalizationDomain,
)
from ...normalization.relationships import (
    RelationshipEndpoint,
    RelationshipNormalizationInput,
    RelationshipSemantic,
)
from ...normalization.resources import (
    ResourceNormalizationInput,
)
from ..base import (
    ProviderCollectionPhase,
    ProviderCollectionRequest,
)
from ..errors import (
    CloudProviderError,
    ProviderErrorCategory,
)
from .provider import (
    AWSCollectorRegistration,
    AWSProviderAdapter,
)


# ---------------------------------------------------------------------------
# Resource kinds
# ---------------------------------------------------------------------------

AWS_EBS_VOLUME_KIND = "storage.volume"

AWS_EBS_SNAPSHOT_KIND = "storage.snapshot"

AWS_EFS_FILE_SYSTEM_KIND = (
    "storage.file_system"
)

AWS_EFS_MOUNT_TARGET_KIND = (
    "storage.mount_target"
)

AWS_S3_BUCKET_KIND = "storage.bucket"

AWS_SUBNET_KIND = "network.subnet"

AWS_NETWORK_INTERFACE_KIND = (
    "network.interface"
)

AWS_SECURITY_GROUP_KIND = (
    "network.firewall"
)

AWS_COMPUTE_INSTANCE_KIND = (
    "compute.instance"
)

AWS_KMS_KEY_KIND = "security.key"

AWS_IDENTITY_ROLE_KIND = (
    "identity.role"
)


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def _optional_text(
    value: Any,
) -> str | None:
    """Normalize optional AWS text."""

    if value is None:
        return None

    text = str(
        value
    ).strip()

    return text if text else None


def _freeze_mapping(
    values: Mapping[str, Any] | None,
) -> Mapping[str, Any]:
    """Return immutable shallow mapping."""

    if not values:
        return MappingProxyType({})

    return MappingProxyType(
        dict(
            values
        )
    )


def _records(
    value: Any,
) -> tuple[
    Mapping[str, Any],
    ...
]:
    """Return mapping records from an AWS sequence."""

    if not isinstance(
        value,
        (
            list,
            tuple,
        ),
    ):
        return ()

    return tuple(
        item
        for item
        in value
        if isinstance(
            item,
            Mapping,
        )
    )


def _safe_tags(
    value: Any,
) -> tuple[
    dict[str, str],
    ...
]:
    """Normalize AWS tag records."""

    result: list[
        dict[str, str]
    ] = []

    for item in _records(
        value
    ):
        key = _optional_text(
            item.get(
                "Key"
            )
        )

        if key is None:
            continue

        result.append(
            {
                "Key": key,
                "Value": (
                    _optional_text(
                        item.get(
                            "Value"
                        )
                    )
                    or ""
                ),
            }
        )

    return tuple(
        result
    )


def _name_from_tags(
    tags: Any,
    *,
    fallback: str,
) -> str:
    """Resolve Name tag with native-ID fallback."""

    for item in _records(
        tags
    ):
        if item.get(
            "Key"
        ) == "Name":
            value = _optional_text(
                item.get(
                    "Value"
                )
            )

            if value is not None:
                return value

    return fallback


def _relationship(
    source: str,
    target: str,
    semantic: RelationshipSemantic,
    evidence: str,
    *,
    relationship_name: str,
    attributes: Mapping[
        str,
        Any
    ] | None = None,
) -> RelationshipNormalizationInput:
    """Construct one storage relationship."""

    return RelationshipNormalizationInput(
        source=RelationshipEndpoint(
            identifier=source,
        ),
        target=RelationshipEndpoint(
            identifier=target,
        ),
        relationship=semantic,
        evidence=(
            evidence,
        ),
        attributes={
            "aws.relationship": (
                relationship_name
            ),
            **dict(
                attributes
                or {}
            ),
        },
    )


def _bucket_arn(
    bucket_name: str,
) -> str:
    """Build S3 bucket ARN."""

    return (
        "arn:aws:s3:::"
        + bucket_name
    )


def _kms_identifier(
    value: Any,
) -> str | None:
    """Return KMS key ARN/ID without exposing key material."""

    return _optional_text(
        value
    )


# ---------------------------------------------------------------------------
# Pagination
# ---------------------------------------------------------------------------

async def _paginate(
    adapter: AWSProviderAdapter,
    request: ProviderCollectionRequest,
    *,
    service: str,
    operation: str,
    result_key: str,
    token_parameter: str = "NextToken",
    token_result: str = "NextToken",
    parameters: Mapping[str, Any] | None = None,
) -> tuple[
    Mapping[str, Any],
    ...
]:
    """Page through a token-based AWS API."""

    records: list[
        Mapping[str, Any]
    ] = []

    token: str | None = None

    while True:
        kwargs = dict(
            parameters
            or {}
        )

        if token is not None:
            kwargs[
                token_parameter
            ] = token

        response = await adapter.invoke(
            service,
            operation,
            region=(
                request.scope.region
            ),
            phase=(
                ProviderCollectionPhase.RESOURCES
            ),
            account_id=(
                request.scope.account_id
            ),
            **kwargs,
        )

        records.extend(
            _records(
                response.get(
                    result_key
                )
            )
        )

        token = _optional_text(
            response.get(
                token_result
            )
        )

        if token is None:
            break

    return tuple(
        records
    )


# ---------------------------------------------------------------------------
# Inventory
# ---------------------------------------------------------------------------

@dataclass(
    frozen=True,
    slots=True,
    kw_only=True,
)
class AWSStorageInventory:
    """AWS storage normalization inputs."""

    resources: tuple[
        ResourceNormalizationInput,
        ...
    ] = ()

    relationships: tuple[
        RelationshipNormalizationInput,
        ...
    ] = ()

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
            "relationships",
            tuple(
                self.relationships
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
# EBS
# ---------------------------------------------------------------------------

async def collect_ebs(
    adapter: AWSProviderAdapter,
    request: ProviderCollectionRequest,
) -> AWSStorageInventory:
    """Collect EBS volumes, snapshots, and relationships."""

    volumes_task = _paginate(
        adapter,
        request,
        service="ec2",
        operation="describe_volumes",
        result_key="Volumes",
    )

    snapshots_task = _paginate(
        adapter,
        request,
        service="ec2",
        operation="describe_snapshots",
        result_key="Snapshots",
        parameters={
            "OwnerIds": [
                "self",
            ],
        },
    )

    volumes, snapshots = (
        await asyncio.gather(
            volumes_task,
            snapshots_task,
        )
    )

    resources: list[
        ResourceNormalizationInput
    ] = []

    relationships: list[
        RelationshipNormalizationInput
    ] = []

    for item in volumes:
        volume_id = _optional_text(
            item.get(
                "VolumeId"
            )
        )

        if volume_id is None:
            continue

        tags = _safe_tags(
            item.get(
                "Tags"
            )
        )

        resources.append(
            ResourceNormalizationInput(
                kind=AWS_EBS_VOLUME_KIND,
                native_id=volume_id,
                name=_name_from_tags(
                    tags,
                    fallback=volume_id,
                ),
                region=(
                    request.scope.region
                ),
                availability_zone=(
                    item.get(
                        "AvailabilityZone"
                    )
                ),
                state=(
                    item.get(
                        "State"
                    )
                ),
                created_at=(
                    item.get(
                        "CreateTime"
                    )
                ),
                tags=tags,
                attributes={
                    "aws.volume_type": (
                        item.get(
                            "VolumeType"
                        )
                    ),
                    "aws.size_gib": (
                        item.get(
                            "Size"
                        )
                    ),
                    "aws.iops": (
                        item.get(
                            "Iops"
                        )
                    ),
                    "aws.throughput_mib_per_second": (
                        item.get(
                            "Throughput"
                        )
                    ),
                    "aws.encrypted": (
                        item.get(
                            "Encrypted"
                        )
                    ),
                    "aws.kms_key_id": (
                        item.get(
                            "KmsKeyId"
                        )
                    ),
                    "aws.snapshot_id": (
                        item.get(
                            "SnapshotId"
                        )
                    ),
                    "aws.multi_attach_enabled": (
                        item.get(
                            "MultiAttachEnabled"
                        )
                    ),
                    "aws.fast_restored": (
                        item.get(
                            "FastRestored"
                        )
                    ),
                    "aws.operator_managed": (
                        item.get(
                            "Operator",
                            {},
                        ).get(
                            "Managed"
                        )
                        if isinstance(
                            item.get(
                                "Operator"
                            ),
                            Mapping,
                        )
                        else None
                    ),
                },
                source_resource_type=(
                    "AWS::EC2::Volume"
                ),
            )
        )

        snapshot_id = _optional_text(
            item.get(
                "SnapshotId"
            )
        )

        if snapshot_id is not None:
            relationships.append(
                _relationship(
                    volume_id,
                    snapshot_id,
                    RelationshipSemantic.BACKED_BY,
                    "EBS source snapshot",
                    relationship_name=(
                        "volume_snapshot"
                    ),
                )
            )

        kms_key_id = _kms_identifier(
            item.get(
                "KmsKeyId"
            )
        )

        if kms_key_id is not None:
            relationships.append(
                _relationship(
                    volume_id,
                    kms_key_id,
                    RelationshipSemantic.SECURED_BY,
                    "EBS volume KMS key",
                    relationship_name=(
                        "volume_kms_key"
                    ),
                )
            )

        for attachment in _records(
            item.get(
                "Attachments"
            )
        ):
            instance_id = _optional_text(
                attachment.get(
                    "InstanceId"
                )
            )

            if instance_id is None:
                continue

            relationships.append(
                _relationship(
                    volume_id,
                    instance_id,
                    RelationshipSemantic.ATTACHED_TO,
                    "EBS volume attachment",
                    relationship_name=(
                        "volume_instance"
                    ),
                    attributes={
                        "aws.device": (
                            attachment.get(
                                "Device"
                            )
                        ),
                        "aws.attachment_state": (
                            attachment.get(
                                "State"
                            )
                        ),
                        "aws.attach_time": (
                            attachment.get(
                                "AttachTime"
                            )
                        ),
                        "aws.delete_on_termination": (
                            attachment.get(
                                "DeleteOnTermination"
                            )
                        ),
                    },
                )
            )

    for item in snapshots:
        snapshot_id = _optional_text(
            item.get(
                "SnapshotId"
            )
        )

        if snapshot_id is None:
            continue

        tags = _safe_tags(
            item.get(
                "Tags"
            )
        )

        resources.append(
            ResourceNormalizationInput(
                kind=AWS_EBS_SNAPSHOT_KIND,
                native_id=snapshot_id,
                name=_name_from_tags(
                    tags,
                    fallback=snapshot_id,
                ),
                region=(
                    request.scope.region
                ),
                state=(
                    item.get(
                        "State"
                    )
                ),
                created_at=(
                    item.get(
                        "StartTime"
                    )
                ),
                tags=tags,
                attributes={
                    "aws.volume_id": (
                        item.get(
                            "VolumeId"
                        )
                    ),
                    "aws.volume_size_gib": (
                        item.get(
                            "VolumeSize"
                        )
                    ),
                    "aws.progress": (
                        item.get(
                            "Progress"
                        )
                    ),
                    "aws.owner_id": (
                        item.get(
                            "OwnerId"
                        )
                    ),
                    "aws.encrypted": (
                        item.get(
                            "Encrypted"
                        )
                    ),
                    "aws.kms_key_id": (
                        item.get(
                            "KmsKeyId"
                        )
                    ),
                    "aws.data_encryption_key_id": (
                        item.get(
                            "DataEncryptionKeyId"
                        )
                    ),
                    "aws.storage_tier": (
                        item.get(
                            "StorageTier"
                        )
                    ),
                    "aws.full_snapshot_size_bytes": (
                        item.get(
                            "FullSnapshotSizeInBytes"
                        )
                    ),
                },
                source_resource_type=(
                    "AWS::EC2::Snapshot"
                ),
            )
        )

        volume_id = _optional_text(
            item.get(
                "VolumeId"
            )
        )

        if (
            volume_id is not None
            and volume_id
            != "vol-ffffffff"
        ):
            relationships.append(
                _relationship(
                    snapshot_id,
                    volume_id,
                    RelationshipSemantic.BACKED_BY,
                    "EBS snapshot source volume",
                    relationship_name=(
                        "snapshot_volume"
                    ),
                )
            )

        kms_key_id = _kms_identifier(
            item.get(
                "KmsKeyId"
            )
        )

        if kms_key_id is not None:
            relationships.append(
                _relationship(
                    snapshot_id,
                    kms_key_id,
                    RelationshipSemantic.SECURED_BY,
                    "EBS snapshot KMS key",
                    relationship_name=(
                        "snapshot_kms_key"
                    ),
                )
            )

    return AWSStorageInventory(
        resources=tuple(
            resources
        ),
        relationships=tuple(
            relationships
        ),
        metadata={
            "ebs_volume_count": len(
                volumes
            ),
            "ebs_snapshot_count": len(
                snapshots
            ),
        },
    )


# ---------------------------------------------------------------------------
# EFS
# ---------------------------------------------------------------------------

async def collect_efs(
    adapter: AWSProviderAdapter,
    request: ProviderCollectionRequest,
) -> AWSStorageInventory:
    """Collect EFS file systems and mount targets."""

    file_systems = await _paginate(
        adapter,
        request,
        service="efs",
        operation="describe_file_systems",
        result_key="FileSystems",
        token_parameter="Marker",
        token_result="NextMarker",
    )

    resources: list[
        ResourceNormalizationInput
    ] = []

    relationships: list[
        RelationshipNormalizationInput
    ] = []

    for item in file_systems:
        file_system_id = _optional_text(
            item.get(
                "FileSystemId"
            )
        )

        if file_system_id is None:
            continue

        tags = _safe_tags(
            item.get(
                "Tags"
            )
        )

        size_record = item.get(
            "SizeInBytes"
        )

        if not isinstance(
            size_record,
            Mapping,
        ):
            size_record = {}

        resources.append(
            ResourceNormalizationInput(
                kind=AWS_EFS_FILE_SYSTEM_KIND,
                native_id=file_system_id,
                name=(
                    _optional_text(
                        item.get(
                            "Name"
                        )
                    )
                    or _name_from_tags(
                        tags,
                        fallback=file_system_id,
                    )
                ),
                region=(
                    request.scope.region
                ),
                state=(
                    item.get(
                        "LifeCycleState"
                    )
                ),
                created_at=(
                    item.get(
                        "CreationTime"
                    )
                ),
                tags=tags,
                attributes={
                    "aws.file_system_arn": (
                        item.get(
                            "FileSystemArn"
                        )
                    ),
                    "aws.owner_id": (
                        item.get(
                            "OwnerId"
                        )
                    ),
                    "aws.creation_token": (
                        item.get(
                            "CreationToken"
                        )
                    ),
                    "aws.number_of_mount_targets": (
                        item.get(
                            "NumberOfMountTargets"
                        )
                    ),
                    "aws.size_value_bytes": (
                        size_record.get(
                            "Value"
                        )
                    ),
                    "aws.size_standard_bytes": (
                        size_record.get(
                            "ValueInStandard"
                        )
                    ),
                    "aws.size_ia_bytes": (
                        size_record.get(
                            "ValueInIA"
                        )
                    ),
                    "aws.size_archive_bytes": (
                        size_record.get(
                            "ValueInArchive"
                        )
                    ),
                    "aws.performance_mode": (
                        item.get(
                            "PerformanceMode"
                        )
                    ),
                    "aws.throughput_mode": (
                        item.get(
                            "ThroughputMode"
                        )
                    ),
                    "aws.provisioned_throughput_mibps": (
                        item.get(
                            "ProvisionedThroughputInMibps"
                        )
                    ),
                    "aws.encrypted": (
                        item.get(
                            "Encrypted"
                        )
                    ),
                    "aws.kms_key_id": (
                        item.get(
                            "KmsKeyId"
                        )
                    ),
                    "aws.availability_zone_name": (
                        item.get(
                            "AvailabilityZoneName"
                        )
                    ),
                    "aws.availability_zone_id": (
                        item.get(
                            "AvailabilityZoneId"
                        )
                    ),
                },
                source_resource_type=(
                    "AWS::EFS::FileSystem"
                ),
            )
        )

        kms_key_id = _kms_identifier(
            item.get(
                "KmsKeyId"
            )
        )

        if kms_key_id is not None:
            relationships.append(
                _relationship(
                    file_system_id,
                    kms_key_id,
                    RelationshipSemantic.SECURED_BY,
                    "EFS KMS key",
                    relationship_name=(
                        "efs_kms_key"
                    ),
                )
            )

        mount_targets = await _paginate(
            adapter,
            request,
            service="efs",
            operation="describe_mount_targets",
            result_key="MountTargets",
            token_parameter="Marker",
            token_result="NextMarker",
            parameters={
                "FileSystemId": (
                    file_system_id
                ),
            },
        )

        for target in mount_targets:
            mount_target_id = _optional_text(
                target.get(
                    "MountTargetId"
                )
            )

            if mount_target_id is None:
                continue

            resources.append(
                ResourceNormalizationInput(
                    kind=(
                        AWS_EFS_MOUNT_TARGET_KIND
                    ),
                    native_id=mount_target_id,
                    name=mount_target_id,
                    region=(
                        request.scope.region
                    ),
                    availability_zone=(
                        target.get(
                            "AvailabilityZoneName"
                        )
                    ),
                    state=(
                        target.get(
                            "LifeCycleState"
                        )
                    ),
                    attributes={
                        "aws.file_system_id": (
                            file_system_id
                        ),
                        "aws.subnet_id": (
                            target.get(
                                "SubnetId"
                            )
                        ),
                        "aws.network_interface_id": (
                            target.get(
                                "NetworkInterfaceId"
                            )
                        ),
                        "aws.ip_address": (
                            target.get(
                                "IpAddress"
                            )
                        ),
                        "aws.ipv6_address": (
                            target.get(
                                "Ipv6Address"
                            )
                        ),
                        "aws.owner_id": (
                            target.get(
                                "OwnerId"
                            )
                        ),
                        "aws.vpc_id": (
                            target.get(
                                "VpcId"
                            )
                        ),
                        "aws.availability_zone_id": (
                            target.get(
                                "AvailabilityZoneId"
                            )
                        ),
                    },
                    source_resource_type=(
                        "AWS::EFS::MountTarget"
                    ),
                )
            )

            relationships.append(
                _relationship(
                    file_system_id,
                    mount_target_id,
                    RelationshipSemantic.ATTACHED_TO,
                    "EFS mount target",
                    relationship_name=(
                        "efs_mount_target"
                    ),
                )
            )

            for (
                target_id,
                semantic,
                relation_name,
            ) in (
                (
                    _optional_text(
                        target.get(
                            "SubnetId"
                        )
                    ),
                    RelationshipSemantic.CONNECTED_TO,
                    "efs_mount_target_subnet",
                ),
                (
                    _optional_text(
                        target.get(
                            "NetworkInterfaceId"
                        )
                    ),
                    RelationshipSemantic.ATTACHED_TO,
                    "efs_mount_target_interface",
                ),
                (
                    _optional_text(
                        target.get(
                            "VpcId"
                        )
                    ),
                    RelationshipSemantic.BELONGS_TO,
                    "efs_mount_target_vpc",
                ),
            ):
                if target_id is not None:
                    relationships.append(
                        _relationship(
                            mount_target_id,
                            target_id,
                            semantic,
                            "EFS mount-target network association",
                            relationship_name=(
                                relation_name
                            ),
                        )
                    )

            security_groups = await _describe_mount_target_security_groups(
                adapter,
                request,
                mount_target_id,
            )

            for security_group_id in (
                security_groups
            ):
                relationships.append(
                    _relationship(
                        mount_target_id,
                        security_group_id,
                        RelationshipSemantic.SECURED_BY,
                        "EFS mount-target security group",
                        relationship_name=(
                            "efs_mount_target_security_group"
                        ),
                    )
                )

    return AWSStorageInventory(
        resources=tuple(
            resources
        ),
        relationships=tuple(
            relationships
        ),
        metadata={
            "efs_file_system_count": len(
                file_systems
            ),
            "efs_mount_target_count": sum(
                1
                for resource
                in resources
                if resource.kind
                == AWS_EFS_MOUNT_TARGET_KIND
            ),
        },
    )


async def _describe_mount_target_security_groups(
    adapter: AWSProviderAdapter,
    request: ProviderCollectionRequest,
    mount_target_id: str,
) -> tuple[str, ...]:
    """Return EFS mount-target security-group IDs."""

    response = await adapter.invoke(
        "efs",
        "describe_mount_target_security_groups",
        region=(
            request.scope.region
        ),
        phase=(
            ProviderCollectionPhase.RELATIONSHIPS
        ),
        account_id=(
            request.scope.account_id
        ),
        MountTargetId=(
            mount_target_id
        ),
    )

    value = response.get(
        "SecurityGroups",
        (),
    )

    if not isinstance(
        value,
        (
            list,
            tuple,
        ),
    ):
        return ()

    return tuple(
        group_id
        for item in value
        if (
            group_id := _optional_text(
                item
            )
        )
    )


# ---------------------------------------------------------------------------
# S3
# ---------------------------------------------------------------------------

@dataclass(
    frozen=True,
    slots=True,
    kw_only=True,
)
class S3BucketConfiguration:
    """Safe S3 bucket configuration metadata."""

    region: str

    versioning_status: str | None = None

    mfa_delete: str | None = None

    encryption_rules: tuple[
        Mapping[str, Any],
        ...
    ] = ()

    public_access_block: Mapping[str, Any] = field(
        default_factory=lambda: MappingProxyType({})
    )

    policy_public: bool | None = None

    lifecycle_rule_count: int = 0

    replication_role: str | None = None

    replication_rules: tuple[
        Mapping[str, Any],
        ...
    ] = ()

    object_lock_enabled: bool | None = None

    object_lock_default_mode: str | None = None

    object_lock_default_days: int | None = None

    object_lock_default_years: int | None = None

    def __post_init__(self) -> None:
        object.__setattr__(
            self,
            "region",
            self.region.strip(),
        )

        object.__setattr__(
            self,
            "encryption_rules",
            tuple(
                self.encryption_rules
            ),
        )

        object.__setattr__(
            self,
            "replication_rules",
            tuple(
                self.replication_rules
            ),
        )

        object.__setattr__(
            self,
            "public_access_block",
            _freeze_mapping(
                self.public_access_block
            ),
        )

        if self.lifecycle_rule_count < 0:
            raise ValueError(
                "lifecycle_rule_count must "
                "not be negative"
            )


async def collect_s3(
    adapter: AWSProviderAdapter,
    request: ProviderCollectionRequest,
) -> AWSStorageInventory:
    """Collect S3 buckets and safe bucket configuration metadata."""

    response = await adapter.invoke(
        "s3",
        "list_buckets",
        region=(
            request.scope.region
        ),
        phase=(
            ProviderCollectionPhase.RESOURCES
        ),
        account_id=(
            request.scope.account_id
        ),
    )

    buckets = _records(
        response.get(
            "Buckets"
        )
    )

    semaphore = asyncio.Semaphore(
        adapter.config.max_concurrency
    )

    async def collect_bucket(
        item: Mapping[str, Any],
    ) -> tuple[
        ResourceNormalizationInput | None,
        tuple[
            RelationshipNormalizationInput,
            ...
        ],
    ]:
        bucket_name = _optional_text(
            item.get(
                "Name"
            )
        )

        if bucket_name is None:
            return (
                None,
                (),
            )

        async with semaphore:
            bucket_region = (
                await _get_bucket_region(
                    adapter,
                    request,
                    bucket_name,
                )
            )

            # Regional collection scopes should emit a bucket only in the
            # matching region. Global scopes may emit every bucket.
            scope_region = request.scope.region

            if (
                scope_region
                not in {
                    None,
                    "aws-global",
                }
                and bucket_region
                != scope_region
            ):
                return (
                    None,
                    (),
                )

            tags_task = _safe_bucket_call(
                adapter,
                request,
                bucket_name,
                "get_bucket_tagging",
            )

            versioning_task = _safe_bucket_call(
                adapter,
                request,
                bucket_name,
                "get_bucket_versioning",
            )

            encryption_task = _safe_bucket_call(
                adapter,
                request,
                bucket_name,
                "get_bucket_encryption",
            )

            public_access_task = _safe_bucket_call(
                adapter,
                request,
                bucket_name,
                "get_public_access_block",
            )

            policy_status_task = _safe_bucket_call(
                adapter,
                request,
                bucket_name,
                "get_bucket_policy_status",
            )

            lifecycle_task = _safe_bucket_call(
                adapter,
                request,
                bucket_name,
                "get_bucket_lifecycle_configuration",
            )

            replication_task = _safe_bucket_call(
                adapter,
                request,
                bucket_name,
                "get_bucket_replication",
            )

            object_lock_task = _safe_bucket_call(
                adapter,
                request,
                bucket_name,
                "get_object_lock_configuration",
            )

            (
                tags_response,
                versioning_response,
                encryption_response,
                public_access_response,
                policy_status_response,
                lifecycle_response,
                replication_response,
                object_lock_response,
            ) = await asyncio.gather(
                tags_task,
                versioning_task,
                encryption_task,
                public_access_task,
                policy_status_task,
                lifecycle_task,
                replication_task,
                object_lock_task,
            )

        tags = _safe_tags(
            tags_response.get(
                "TagSet"
            )
        )

        configuration = _parse_bucket_configuration(
            bucket_region,
            versioning_response,
            encryption_response,
            public_access_response,
            policy_status_response,
            lifecycle_response,
            replication_response,
            object_lock_response,
        )

        bucket_id = _bucket_arn(
            bucket_name
        )

        resource = ResourceNormalizationInput(
            kind=AWS_S3_BUCKET_KIND,
            native_id=bucket_id,
            name=bucket_name,
            region=bucket_region,
            state="available",
            created_at=(
                item.get(
                    "CreationDate"
                )
            ),
            tags=tags,
            attributes={
                "aws.bucket_name": (
                    bucket_name
                ),
                "aws.bucket_region": (
                    bucket_region
                ),
                "aws.versioning_status": (
                    configuration.versioning_status
                ),
                "aws.mfa_delete": (
                    configuration.mfa_delete
                ),
                "aws.encryption_rules": (
                    configuration.encryption_rules
                ),
                "aws.public_access_block": dict(
                    configuration.public_access_block
                ),
                "aws.policy_public": (
                    configuration.policy_public
                ),
                "aws.lifecycle_rule_count": (
                    configuration.lifecycle_rule_count
                ),
                "aws.replication_configured": bool(
                    configuration.replication_rules
                ),
                "aws.replication_rule_count": len(
                    configuration.replication_rules
                ),
                "aws.object_lock_enabled": (
                    configuration.object_lock_enabled
                ),
                "aws.object_lock_default_mode": (
                    configuration.object_lock_default_mode
                ),
                "aws.object_lock_default_days": (
                    configuration.object_lock_default_days
                ),
                "aws.object_lock_default_years": (
                    configuration.object_lock_default_years
                ),
            },
            source_resource_type=(
                "AWS::S3::Bucket"
            ),
        )

        relationships: list[
            RelationshipNormalizationInput
        ] = []

        for rule in (
            configuration.encryption_rules
        ):
            kms_key_id = _optional_text(
                rule.get(
                    "kms_key_id"
                )
            )

            if kms_key_id is not None:
                relationships.append(
                    _relationship(
                        bucket_id,
                        kms_key_id,
                        RelationshipSemantic.SECURED_BY,
                        "S3 bucket KMS key",
                        relationship_name=(
                            "s3_bucket_kms_key"
                        ),
                    )
                )

        if (
            configuration.replication_role
            is not None
        ):
            relationships.append(
                _relationship(
                    bucket_id,
                    configuration.replication_role,
                    RelationshipSemantic.ASSIGNED_TO,
                    "S3 replication IAM role",
                    relationship_name=(
                        "s3_replication_role"
                    ),
                )
            )

        for rule in (
            configuration.replication_rules
        ):
            destination = _optional_text(
                rule.get(
                    "destination_bucket"
                )
            )

            if destination is not None:
                relationships.append(
                    _relationship(
                        bucket_id,
                        destination,
                        RelationshipSemantic.REPLICATES_TO,
                        "S3 replication destination",
                        relationship_name=(
                            "s3_bucket_replication"
                        ),
                        attributes={
                            "aws.rule_id": (
                                rule.get(
                                    "id"
                                )
                            ),
                            "aws.status": (
                                rule.get(
                                    "status"
                                )
                            ),
                            "aws.storage_class": (
                                rule.get(
                                    "storage_class"
                                )
                            ),
                        },
                    )
                )

        return (
            resource,
            tuple(
                relationships
            ),
        )

    collected = await asyncio.gather(
        *(
            collect_bucket(
                item
            )
            for item in buckets
        )
    )

    resources = tuple(
        resource
        for resource, _
        in collected
        if resource is not None
    )

    relationships = tuple(
        relationship
        for _, group
        in collected
        for relationship
        in group
    )

    return AWSStorageInventory(
        resources=resources,
        relationships=relationships,
        metadata={
            "s3_bucket_count": len(
                resources
            ),
            "s3_listed_bucket_count": len(
                buckets
            ),
        },
    )


async def _get_bucket_region(
    adapter: AWSProviderAdapter,
    request: ProviderCollectionRequest,
    bucket_name: str,
) -> str:
    """Resolve S3 bucket region."""

    response = await adapter.invoke(
        "s3",
        "get_bucket_location",
        region=(
            request.scope.region
        ),
        phase=(
            ProviderCollectionPhase.RESOURCES
        ),
        account_id=(
            request.scope.account_id
        ),
        Bucket=bucket_name,
    )

    location = _optional_text(
        response.get(
            "LocationConstraint"
        )
    )

    if location is None:
        return "us-east-1"

    if location == "EU":
        return "eu-west-1"

    return location


async def _safe_bucket_call(
    adapter: AWSProviderAdapter,
    request: ProviderCollectionRequest,
    bucket_name: str,
    operation: str,
) -> Mapping[str, Any]:
    """Call optional S3 configuration API and tolerate absent config."""

    try:
        response = await adapter.invoke(
            "s3",
            operation,
            region=(
                request.scope.region
            ),
            phase=(
                ProviderCollectionPhase.RESOURCES
            ),
            account_id=(
                request.scope.account_id
            ),
            Bucket=bucket_name,
        )

        return (
            response
            if isinstance(
                response,
                Mapping,
            )
            else {}
        )

    except CloudProviderError as exc:
        # S3 returns several not-found classifications for optional bucket
        # configuration. Permission errors are also treated as missing
        # visibility so the bucket inventory itself remains usable.
        if exc.info.category in {
            ProviderErrorCategory.NOT_FOUND,
            ProviderErrorCategory.AUTHORISATION,
            ProviderErrorCategory.UNSUPPORTED,
        }:
            return {}

        raise


def _parse_bucket_configuration(
    region: str,
    versioning: Mapping[str, Any],
    encryption: Mapping[str, Any],
    public_access: Mapping[str, Any],
    policy_status: Mapping[str, Any],
    lifecycle: Mapping[str, Any],
    replication: Mapping[str, Any],
    object_lock: Mapping[str, Any],
) -> S3BucketConfiguration:
    """Parse safe S3 configuration metadata."""

    encryption_configuration = (
        encryption.get(
            "ServerSideEncryptionConfiguration"
        )
    )

    if not isinstance(
        encryption_configuration,
        Mapping,
    ):
        encryption_configuration = {}

    encryption_rules: list[
        Mapping[str, Any]
    ] = []

    for rule in _records(
        encryption_configuration.get(
            "Rules"
        )
    ):
        apply = rule.get(
            "ApplyServerSideEncryptionByDefault"
        )

        if not isinstance(
            apply,
            Mapping,
        ):
            apply = {}

        encryption_rules.append(
            {
                "algorithm": (
                    apply.get(
                        "SSEAlgorithm"
                    )
                ),
                "kms_key_id": (
                    apply.get(
                        "KMSMasterKeyID"
                    )
                ),
                "bucket_key_enabled": (
                    rule.get(
                        "BucketKeyEnabled"
                    )
                ),
            }
        )

    public_access_configuration = (
        public_access.get(
            "PublicAccessBlockConfiguration"
        )
    )

    if not isinstance(
        public_access_configuration,
        Mapping,
    ):
        public_access_configuration = {}

    policy_status_record = (
        policy_status.get(
            "PolicyStatus"
        )
    )

    policy_public = (
        policy_status_record.get(
            "IsPublic"
        )
        if isinstance(
            policy_status_record,
            Mapping,
        )
        else None
    )

    lifecycle_rules = _records(
        lifecycle.get(
            "Rules"
        )
    )

    replication_configuration = (
        replication.get(
            "ReplicationConfiguration"
        )
    )

    if not isinstance(
        replication_configuration,
        Mapping,
    ):
        replication_configuration = {}

    replication_rules: list[
        Mapping[str, Any]
    ] = []

    for rule in _records(
        replication_configuration.get(
            "Rules"
        )
    ):
        destination = rule.get(
            "Destination"
        )

        if not isinstance(
            destination,
            Mapping,
        ):
            destination = {}

        replication_rules.append(
            {
                "id": (
                    rule.get(
                        "ID"
                    )
                ),
                "priority": (
                    rule.get(
                        "Priority"
                    )
                ),
                "status": (
                    rule.get(
                        "Status"
                    )
                ),
                "destination_bucket": (
                    destination.get(
                        "Bucket"
                    )
                ),
                "destination_account": (
                    destination.get(
                        "Account"
                    )
                ),
                "storage_class": (
                    destination.get(
                        "StorageClass"
                    )
                ),
                "replica_kms_key_id": (
                    destination.get(
                        "EncryptionConfiguration",
                        {},
                    ).get(
                        "ReplicaKmsKeyID"
                    )
                    if isinstance(
                        destination.get(
                            "EncryptionConfiguration"
                        ),
                        Mapping,
                    )
                    else None
                ),
            }
        )

    object_lock_configuration = (
        object_lock.get(
            "ObjectLockConfiguration"
        )
    )

    if not isinstance(
        object_lock_configuration,
        Mapping,
    ):
        object_lock_configuration = {}

    rule = object_lock_configuration.get(
        "Rule"
    )

    if not isinstance(
        rule,
        Mapping,
    ):
        rule = {}

    retention = rule.get(
        "DefaultRetention"
    )

    if not isinstance(
        retention,
        Mapping,
    ):
        retention = {}

    return S3BucketConfiguration(
        region=region,
        versioning_status=_optional_text(
            versioning.get(
                "Status"
            )
        ),
        mfa_delete=_optional_text(
            versioning.get(
                "MFADelete"
            )
        ),
        encryption_rules=tuple(
            encryption_rules
        ),
        public_access_block={
            key: public_access_configuration.get(
                key
            )
            for key in (
                "BlockPublicAcls",
                "IgnorePublicAcls",
                "BlockPublicPolicy",
                "RestrictPublicBuckets",
            )
            if key
            in public_access_configuration
        },
        policy_public=policy_public,
        lifecycle_rule_count=len(
            lifecycle_rules
        ),
        replication_role=_optional_text(
            replication_configuration.get(
                "Role"
            )
        ),
        replication_rules=tuple(
            replication_rules
        ),
        object_lock_enabled=(
            object_lock_configuration.get(
                "ObjectLockEnabled"
            )
            == "Enabled"
            if object_lock_configuration
            else None
        ),
        object_lock_default_mode=_optional_text(
            retention.get(
                "Mode"
            )
        ),
        object_lock_default_days=(
            retention.get(
                "Days"
            )
        ),
        object_lock_default_years=(
            retention.get(
                "Years"
            )
        ),
    )


# ---------------------------------------------------------------------------
# Combined collection
# ---------------------------------------------------------------------------

async def collect_aws_storage_inventory(
    adapter: AWSProviderAdapter,
    request: ProviderCollectionRequest,
) -> AWSStorageInventory:
    """Collect AWS storage inventory."""

    cached = adapter.collection_cache_get(
        account_id=(
            request.scope.account_id
        ),
        region=(
            request.scope.region
        ),
        key="aws.storage.inventory",
    )

    if isinstance(
        cached,
        AWSStorageInventory,
    ):
        return cached

    parts = await asyncio.gather(
        collect_ebs(
            adapter,
            request,
        ),
        collect_efs(
            adapter,
            request,
        ),
        collect_s3(
            adapter,
            request,
        ),
    )

    inventory = AWSStorageInventory(
        resources=tuple(
            resource
            for part in parts
            for resource
            in part.resources
        ),
        relationships=tuple(
            relationship
            for part in parts
            for relationship
            in part.relationships
        ),
        metadata={
            key: value
            for part in parts
            for key, value
            in part.metadata.items()
        },
    )

    adapter.collection_cache_set(
        account_id=(
            request.scope.account_id
        ),
        region=(
            request.scope.region
        ),
        key="aws.storage.inventory",
        value=inventory,
    )

    return inventory


# ---------------------------------------------------------------------------
# Plugin functions
# ---------------------------------------------------------------------------

async def collect_aws_storage_resources(
    adapter: AWSProviderAdapter,
    request: ProviderCollectionRequest,
) -> Sequence[
    ResourceNormalizationInput
]:
    """Return AWS storage resource inputs."""

    return (
        await collect_aws_storage_inventory(
            adapter,
            request,
        )
    ).resources


async def collect_aws_storage_relationships(
    adapter: AWSProviderAdapter,
    request: ProviderCollectionRequest,
) -> Sequence[
    RelationshipNormalizationInput
]:
    """Return AWS storage relationship inputs."""

    return (
        await collect_aws_storage_inventory(
            adapter,
            request,
        )
    ).relationships


# ---------------------------------------------------------------------------
# Registration
# ---------------------------------------------------------------------------

def register_aws_storage_collectors(
    adapter: AWSProviderAdapter,
) -> None:
    """Register AWS storage collectors."""

    adapter.register_collector(
        AWSCollectorRegistration(
            service="storage",
            phase=(
                ProviderCollectionPhase.RESOURCES
            ),
            domains=frozenset(
                {
                    NormalizationDomain.STORAGE,
                }
            ),
            collector=(
                collect_aws_storage_resources
            ),
        )
    )

    adapter.register_collector(
        AWSCollectorRegistration(
            service="storage",
            phase=(
                ProviderCollectionPhase.RELATIONSHIPS
            ),
            domains=frozenset(
                {
                    NormalizationDomain.STORAGE,
                }
            ),
            collector=(
                collect_aws_storage_relationships
            ),
        )
    )


# ---------------------------------------------------------------------------
# Public API
# ---------------------------------------------------------------------------

__all__ = [
    "AWS_COMPUTE_INSTANCE_KIND",
    "AWS_EBS_SNAPSHOT_KIND",
    "AWS_EBS_VOLUME_KIND",
    "AWS_EFS_FILE_SYSTEM_KIND",
    "AWS_EFS_MOUNT_TARGET_KIND",
    "AWS_IDENTITY_ROLE_KIND",
    "AWS_KMS_KEY_KIND",
    "AWS_NETWORK_INTERFACE_KIND",
    "AWS_S3_BUCKET_KIND",
    "AWS_SECURITY_GROUP_KIND",
    "AWS_SUBNET_KIND",
    "AWSStorageInventory",
    "S3BucketConfiguration",
    "collect_aws_storage_inventory",
    "collect_aws_storage_relationships",
    "collect_aws_storage_resources",
    "collect_ebs",
    "collect_efs",
    "collect_s3",
    "register_aws_storage_collectors",
]
