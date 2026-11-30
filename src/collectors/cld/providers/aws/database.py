"""
AWS database inventory collection for the OSHA cloud collector.

Coverage:

- Amazon RDS DB instances
- Amazon Aurora and RDS DB clusters
- RDS read-replica relationships
- Aurora/RDS cluster membership
- RDS subnet, VPC security-group, KMS, parameter-group, and option-group
  relationships
- Amazon DynamoDB tables
- DynamoDB replicas, streams, KMS encryption, and global secondary indexes
- Amazon ElastiCache replication groups
- ElastiCache cache clusters
- ElastiCache subnet and security-group relationships

This module returns provider-neutral normalization inputs. Canonical resource
and relationship construction remains the responsibility of normalization/.

Security boundary:

The collector must not retain:

- database passwords
- authentication tokens
- Secrets Manager secret values
- database connection strings containing credentials
- table items
- query text
- cache values
- customer payloads
- KMS key material

Endpoints, ports, resource identifiers, engine metadata, encryption state,
backup settings, and safe topology metadata may be retained.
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

AWS_RDS_INSTANCE_KIND = "database.instance"

AWS_RDS_CLUSTER_KIND = "database.cluster"

AWS_RDS_PARAMETER_GROUP_KIND = (
    "database.parameter_group"
)

AWS_RDS_OPTION_GROUP_KIND = (
    "database.option_group"
)

AWS_RDS_SUBNET_GROUP_KIND = (
    "database.subnet_group"
)

AWS_DYNAMODB_TABLE_KIND = (
    "database.table"
)

AWS_DYNAMODB_INDEX_KIND = (
    "database.index"
)

AWS_ELASTICACHE_REPLICATION_GROUP_KIND = (
    "database.cache_cluster"
)

AWS_ELASTICACHE_CLUSTER_KIND = (
    "database.cache_node"
)

AWS_ELASTICACHE_SUBNET_GROUP_KIND = (
    "database.subnet_group"
)

AWS_SECURITY_GROUP_KIND = (
    "network.firewall"
)

AWS_SUBNET_KIND = "network.subnet"

AWS_KMS_KEY_KIND = "security.key"

AWS_IDENTITY_ROLE_KIND = "identity.role"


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
    """Construct one normalized AWS database relationship."""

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


def _endpoint_attributes(
    value: Any,
) -> Mapping[str, Any]:
    """Return safe endpoint metadata."""

    if not isinstance(
        value,
        Mapping,
    ):
        return MappingProxyType({})

    return MappingProxyType(
        {
            "address": (
                value.get(
                    "Address"
                )
            ),
            "port": (
                value.get(
                    "Port"
                )
            ),
            "hosted_zone_id": (
                value.get(
                    "HostedZoneId"
                )
            ),
        }
    )


def _name_from_tags(
    tags: Any,
    *,
    fallback: str,
) -> str:
    """Resolve Name tag if present."""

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
    token_parameter: str = "Marker",
    token_result: str = "Marker",
    parameters: Mapping[str, Any] | None = None,
) -> tuple[
    Mapping[str, Any],
    ...
]:
    """Page through an AWS database service API."""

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
class AWSDatabaseInventory:
    """AWS database normalization inputs."""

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
# RDS instances
# ---------------------------------------------------------------------------

async def collect_rds_instances(
    adapter: AWSProviderAdapter,
    request: ProviderCollectionRequest,
) -> AWSDatabaseInventory:
    """Collect RDS DB instances and relationships."""

    records = await _paginate(
        adapter,
        request,
        service="rds",
        operation="describe_db_instances",
        result_key="DBInstances",
    )

    resources: list[
        ResourceNormalizationInput
    ] = []

    relationships: list[
        RelationshipNormalizationInput
    ] = []

    subnet_groups: dict[
        str,
        ResourceNormalizationInput,
    ] = {}

    parameter_groups: dict[
        str,
        ResourceNormalizationInput,
    ] = {}

    option_groups: dict[
        str,
        ResourceNormalizationInput,
    ] = {}

    for item in records:
        identifier = _optional_text(
            item.get(
                "DBInstanceIdentifier"
            )
        )

        arn = _optional_text(
            item.get(
                "DBInstanceArn"
            )
        )

        if identifier is None:
            continue

        native_id = arn or identifier

        tags = await _safe_rds_tags(
            adapter,
            request,
            arn,
        )

        endpoint = _endpoint_attributes(
            item.get(
                "Endpoint"
            )
        )

        resources.append(
            ResourceNormalizationInput(
                kind=AWS_RDS_INSTANCE_KIND,
                native_id=native_id,
                name=_name_from_tags(
                    tags,
                    fallback=identifier,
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
                        "DBInstanceStatus"
                    )
                ),
                created_at=(
                    item.get(
                        "InstanceCreateTime"
                    )
                ),
                tags=tags,
                attributes={
                    "aws.db_instance_identifier": (
                        identifier
                    ),
                    "aws.db_instance_arn": arn,
                    "aws.engine": (
                        item.get(
                            "Engine"
                        )
                    ),
                    "aws.engine_version": (
                        item.get(
                            "EngineVersion"
                        )
                    ),
                    "aws.db_instance_class": (
                        item.get(
                            "DBInstanceClass"
                        )
                    ),
                    "aws.endpoint": (
                        dict(
                            endpoint
                        )
                    ),
                    "aws.allocated_storage_gib": (
                        item.get(
                            "AllocatedStorage"
                        )
                    ),
                    "aws.max_allocated_storage_gib": (
                        item.get(
                            "MaxAllocatedStorage"
                        )
                    ),
                    "aws.storage_type": (
                        item.get(
                            "StorageType"
                        )
                    ),
                    "aws.storage_throughput": (
                        item.get(
                            "StorageThroughput"
                        )
                    ),
                    "aws.iops": (
                        item.get(
                            "Iops"
                        )
                    ),
                    "aws.storage_encrypted": (
                        item.get(
                            "StorageEncrypted"
                        )
                    ),
                    "aws.kms_key_id": (
                        item.get(
                            "KmsKeyId"
                        )
                    ),
                    "aws.multi_az": (
                        item.get(
                            "MultiAZ"
                        )
                    ),
                    "aws.publicly_accessible": (
                        item.get(
                            "PubliclyAccessible"
                        )
                    ),
                    "aws.auto_minor_version_upgrade": (
                        item.get(
                            "AutoMinorVersionUpgrade"
                        )
                    ),
                    "aws.deletion_protection": (
                        item.get(
                            "DeletionProtection"
                        )
                    ),
                    "aws.backup_retention_period": (
                        item.get(
                            "BackupRetentionPeriod"
                        )
                    ),
                    "aws.preferred_backup_window": (
                        item.get(
                            "PreferredBackupWindow"
                        )
                    ),
                    "aws.preferred_maintenance_window": (
                        item.get(
                            "PreferredMaintenanceWindow"
                        )
                    ),
                    "aws.latest_restorable_time": (
                        item.get(
                            "LatestRestorableTime"
                        )
                    ),
                    "aws.copy_tags_to_snapshot": (
                        item.get(
                            "CopyTagsToSnapshot"
                        )
                    ),
                    "aws.performance_insights_enabled": (
                        item.get(
                            "PerformanceInsightsEnabled"
                        )
                    ),
                    "aws.performance_insights_kms_key_id": (
                        item.get(
                            "PerformanceInsightsKMSKeyId"
                        )
                    ),
                    "aws.performance_insights_retention": (
                        item.get(
                            "PerformanceInsightsRetentionPeriod"
                        )
                    ),
                    "aws.enhanced_monitoring_interval": (
                        item.get(
                            "MonitoringInterval"
                        )
                    ),
                    "aws.monitoring_role_arn": (
                        item.get(
                            "MonitoringRoleArn"
                        )
                    ),
                    "aws.iam_database_authentication": (
                        item.get(
                            "IAMDatabaseAuthenticationEnabled"
                        )
                    ),
                    "aws.activity_stream_status": (
                        item.get(
                            "ActivityStreamStatus"
                        )
                    ),
                    "aws.customer_owned_ip_enabled": (
                        item.get(
                            "CustomerOwnedIpEnabled"
                        )
                    ),
                    "aws.network_type": (
                        item.get(
                            "NetworkType"
                        )
                    ),
                    "aws.ca_certificate_identifier": (
                        item.get(
                            "CACertificateIdentifier"
                        )
                    ),
                    "aws.cluster_identifier": (
                        item.get(
                            "DBClusterIdentifier"
                        )
                    ),
                    "aws.replica_source_identifier": (
                        item.get(
                            "ReadReplicaSourceDBInstanceIdentifier"
                        )
                    ),
                    "aws.read_replica_identifiers": tuple(
                        item.get(
                            "ReadReplicaDBInstanceIdentifiers",
                            (),
                        )
                    ),
                },
                source_resource_type=(
                    "AWS::RDS::DBInstance"
                ),
            )
        )

        relationships.extend(
            _rds_instance_relationships(
                native_id,
                item,
            )
        )

        _collect_rds_support_resources(
            item,
            request,
            subnet_groups,
            parameter_groups,
            option_groups,
        )

    resources.extend(
        subnet_groups.values()
    )

    resources.extend(
        parameter_groups.values()
    )

    resources.extend(
        option_groups.values()
    )

    relationships.extend(
        _rds_support_relationships(
            records,
            subnet_groups,
            parameter_groups,
            option_groups,
        )
    )

    return AWSDatabaseInventory(
        resources=tuple(
            resources
        ),
        relationships=tuple(
            relationships
        ),
        metadata={
            "rds_instance_count": len(
                records
            ),
            "rds_subnet_group_count": len(
                subnet_groups
            ),
            "rds_parameter_group_count": len(
                parameter_groups
            ),
            "rds_option_group_count": len(
                option_groups
            ),
        },
    )


async def _safe_rds_tags(
    adapter: AWSProviderAdapter,
    request: ProviderCollectionRequest,
    arn: str | None,
) -> tuple[
    dict[str, str],
    ...
]:
    """Collect RDS tags when ARN is available."""

    if arn is None:
        return ()

    try:
        response = await adapter.invoke(
            "rds",
            "list_tags_for_resource",
            region=(
                request.scope.region
            ),
            phase=(
                ProviderCollectionPhase.RESOURCES
            ),
            account_id=(
                request.scope.account_id
            ),
            ResourceName=arn,
        )

    except CloudProviderError as exc:
        if exc.info.category in {
            ProviderErrorCategory.AUTHORISATION,
            ProviderErrorCategory.NOT_FOUND,
        }:
            return ()

        raise

    return _safe_tags(
        response.get(
            "TagList"
        )
    )


def _rds_instance_relationships(
    instance_id: str,
    item: Mapping[str, Any],
) -> tuple[
    RelationshipNormalizationInput,
    ...
]:
    """Build direct RDS DB instance relationships."""

    result: list[
        RelationshipNormalizationInput
    ] = []

    cluster_id = _optional_text(
        item.get(
            "DBClusterIdentifier"
        )
    )

    if cluster_id is not None:
        result.append(
            _relationship(
                instance_id,
                cluster_id,
                RelationshipSemantic.MEMBER_OF,
                "RDS cluster membership",
                relationship_name=(
                    "rds_instance_cluster"
                ),
            )
        )

    replica_source = _optional_text(
        item.get(
            "ReadReplicaSourceDBInstanceIdentifier"
        )
    )

    if replica_source is not None:
        result.append(
            _relationship(
                replica_source,
                instance_id,
                RelationshipSemantic.REPLICATES_TO,
                "RDS read-replica source",
                relationship_name=(
                    "rds_read_replica"
                ),
            )
        )

    kms_key = _optional_text(
        item.get(
            "KmsKeyId"
        )
    )

    if kms_key is not None:
        result.append(
            _relationship(
                instance_id,
                kms_key,
                RelationshipSemantic.SECURED_BY,
                "RDS storage KMS key",
                relationship_name=(
                    "rds_storage_kms_key"
                ),
            )
        )

    performance_key = _optional_text(
        item.get(
            "PerformanceInsightsKMSKeyId"
        )
    )

    if performance_key is not None:
        result.append(
            _relationship(
                instance_id,
                performance_key,
                RelationshipSemantic.SECURED_BY,
                "RDS Performance Insights KMS key",
                relationship_name=(
                    "rds_performance_insights_kms_key"
                ),
            )
        )

    monitoring_role = _optional_text(
        item.get(
            "MonitoringRoleArn"
        )
    )

    if monitoring_role is not None:
        result.append(
            _relationship(
                instance_id,
                monitoring_role,
                RelationshipSemantic.ASSIGNED_TO,
                "RDS enhanced-monitoring role",
                relationship_name=(
                    "rds_monitoring_role"
                ),
            )
        )

    for group in _records(
        item.get(
            "VpcSecurityGroups"
        )
    ):
        group_id = _optional_text(
            group.get(
                "VpcSecurityGroupId"
            )
        )

        if group_id is not None:
            result.append(
                _relationship(
                    instance_id,
                    group_id,
                    RelationshipSemantic.SECURED_BY,
                    "RDS VPC security group",
                    relationship_name=(
                        "rds_security_group"
                    ),
                    attributes={
                        "aws.status": (
                            group.get(
                                "Status"
                            )
                        ),
                    },
                )
            )

    return tuple(
        result
    )


def _collect_rds_support_resources(
    item: Mapping[str, Any],
    request: ProviderCollectionRequest,
    subnet_groups: dict[
        str,
        ResourceNormalizationInput,
    ],
    parameter_groups: dict[
        str,
        ResourceNormalizationInput,
    ],
    option_groups: dict[
        str,
        ResourceNormalizationInput,
    ],
) -> None:
    """Collect subnet, parameter, and option group resources."""

    subnet = item.get(
        "DBSubnetGroup"
    )

    if isinstance(
        subnet,
        Mapping,
    ):
        name = _optional_text(
            subnet.get(
                "DBSubnetGroupName"
            )
        )

        if name is not None:
            subnet_groups[
                name
            ] = ResourceNormalizationInput(
                kind=AWS_RDS_SUBNET_GROUP_KIND,
                native_id=name,
                name=name,
                region=(
                    request.scope.region
                ),
                state=(
                    subnet.get(
                        "SubnetGroupStatus"
                    )
                    or "active"
                ),
                attributes={
                    "aws.description": (
                        subnet.get(
                            "DBSubnetGroupDescription"
                        )
                    ),
                    "aws.vpc_id": (
                        subnet.get(
                            "VpcId"
                        )
                    ),
                    "aws.supported_network_types": tuple(
                        subnet.get(
                            "SupportedNetworkTypes",
                            (),
                        )
                    ),
                },
                source_resource_type=(
                    "AWS::RDS::DBSubnetGroup"
                ),
            )

    for group in _records(
        item.get(
            "DBParameterGroups"
        )
    ):
        name = _optional_text(
            group.get(
                "DBParameterGroupName"
            )
        )

        if name is not None:
            parameter_groups[
                name
            ] = ResourceNormalizationInput(
                kind=(
                    AWS_RDS_PARAMETER_GROUP_KIND
                ),
                native_id=name,
                name=name,
                region=(
                    request.scope.region
                ),
                state=(
                    group.get(
                        "ParameterApplyStatus"
                    )
                    or "active"
                ),
                attributes={
                    "aws.apply_status": (
                        group.get(
                            "ParameterApplyStatus"
                        )
                    ),
                },
                source_resource_type=(
                    "AWS::RDS::DBParameterGroup"
                ),
            )

    for group in _records(
        item.get(
            "OptionGroupMemberships"
        )
    ):
        name = _optional_text(
            group.get(
                "OptionGroupName"
            )
        )

        if name is not None:
            option_groups[
                name
            ] = ResourceNormalizationInput(
                kind=AWS_RDS_OPTION_GROUP_KIND,
                native_id=name,
                name=name,
                region=(
                    request.scope.region
                ),
                state=(
                    group.get(
                        "Status"
                    )
                    or "active"
                ),
                attributes={
                    "aws.status": (
                        group.get(
                            "Status"
                        )
                    ),
                },
                source_resource_type=(
                    "AWS::RDS::OptionGroup"
                ),
            )


def _rds_support_relationships(
    records: Sequence[
        Mapping[str, Any]
    ],
    subnet_groups: Mapping[
        str,
        ResourceNormalizationInput,
    ],
    parameter_groups: Mapping[
        str,
        ResourceNormalizationInput,
    ],
    option_groups: Mapping[
        str,
        ResourceNormalizationInput,
    ],
) -> tuple[
    RelationshipNormalizationInput,
    ...
]:
    """Build RDS support-resource relationships."""

    result: list[
        RelationshipNormalizationInput
    ] = []

    for item in records:
        identifier = (
            _optional_text(
                item.get(
                    "DBInstanceArn"
                )
            )
            or _optional_text(
                item.get(
                    "DBInstanceIdentifier"
                )
            )
        )

        if identifier is None:
            continue

        subnet = item.get(
            "DBSubnetGroup"
        )

        if isinstance(
            subnet,
            Mapping,
        ):
            subnet_group_name = _optional_text(
                subnet.get(
                    "DBSubnetGroupName"
                )
            )

            if (
                subnet_group_name is not None
                and subnet_group_name
                in subnet_groups
            ):
                result.append(
                    _relationship(
                        identifier,
                        subnet_group_name,
                        RelationshipSemantic.CONNECTED_TO,
                        "RDS DB subnet group",
                        relationship_name=(
                            "rds_subnet_group"
                        ),
                    )
                )

            for subnet_record in _records(
                subnet.get(
                    "Subnets"
                )
            ):
                subnet_identifier = (
                    _optional_text(
                        subnet_record.get(
                            "SubnetIdentifier"
                        )
                    )
                )

                if subnet_identifier is not None:
                    result.append(
                        _relationship(
                            subnet_group_name
                            or identifier,
                            subnet_identifier,
                            RelationshipSemantic.CONTAINS,
                            "RDS subnet-group membership",
                            relationship_name=(
                                "rds_subnet_group_subnet"
                            ),
                            attributes={
                                "aws.subnet_status": (
                                    subnet_record.get(
                                        "SubnetStatus"
                                    )
                                ),
                            },
                        )
                    )

        for group in _records(
            item.get(
                "DBParameterGroups"
            )
        ):
            name = _optional_text(
                group.get(
                    "DBParameterGroupName"
                )
            )

            if (
                name is not None
                and name
                in parameter_groups
            ):
                result.append(
                    _relationship(
                        identifier,
                        name,
                        RelationshipSemantic.GOVERNED_BY,
                        "RDS DB parameter group",
                        relationship_name=(
                            "rds_parameter_group"
                        ),
                    )
                )

        for group in _records(
            item.get(
                "OptionGroupMemberships"
            )
        ):
            name = _optional_text(
                group.get(
                    "OptionGroupName"
                )
            )

            if (
                name is not None
                and name
                in option_groups
            ):
                result.append(
                    _relationship(
                        identifier,
                        name,
                        RelationshipSemantic.GOVERNED_BY,
                        "RDS option group",
                        relationship_name=(
                            "rds_option_group"
                        ),
                    )
                )

    return tuple(
        result
    )


# ---------------------------------------------------------------------------
# RDS clusters
# ---------------------------------------------------------------------------

async def collect_rds_clusters(
    adapter: AWSProviderAdapter,
    request: ProviderCollectionRequest,
) -> AWSDatabaseInventory:
    """Collect Aurora/RDS DB clusters and relationships."""

    records = await _paginate(
        adapter,
        request,
        service="rds",
        operation="describe_db_clusters",
        result_key="DBClusters",
    )

    resources: list[
        ResourceNormalizationInput
    ] = []

    relationships: list[
        RelationshipNormalizationInput
    ] = []

    for item in records:
        identifier = _optional_text(
            item.get(
                "DBClusterIdentifier"
            )
        )

        arn = _optional_text(
            item.get(
                "DBClusterArn"
            )
        )

        if identifier is None:
            continue

        native_id = arn or identifier

        tags = await _safe_rds_tags(
            adapter,
            request,
            arn,
        )

        resources.append(
            ResourceNormalizationInput(
                kind=AWS_RDS_CLUSTER_KIND,
                native_id=native_id,
                name=_name_from_tags(
                    tags,
                    fallback=identifier,
                ),
                region=(
                    request.scope.region
                ),
                state=(
                    item.get(
                        "Status"
                    )
                ),
                created_at=(
                    item.get(
                        "ClusterCreateTime"
                    )
                ),
                tags=tags,
                attributes={
                    "aws.db_cluster_identifier": (
                        identifier
                    ),
                    "aws.db_cluster_arn": arn,
                    "aws.engine": (
                        item.get(
                            "Engine"
                        )
                    ),
                    "aws.engine_mode": (
                        item.get(
                            "EngineMode"
                        )
                    ),
                    "aws.engine_version": (
                        item.get(
                            "EngineVersion"
                        )
                    ),
                    "aws.endpoint": (
                        item.get(
                            "Endpoint"
                        )
                    ),
                    "aws.reader_endpoint": (
                        item.get(
                            "ReaderEndpoint"
                        )
                    ),
                    "aws.port": (
                        item.get(
                            "Port"
                        )
                    ),
                    "aws.multi_az": (
                        item.get(
                            "MultiAZ"
                        )
                    ),
                    "aws.availability_zones": tuple(
                        item.get(
                            "AvailabilityZones",
                            (),
                        )
                    ),
                    "aws.storage_encrypted": (
                        item.get(
                            "StorageEncrypted"
                        )
                    ),
                    "aws.kms_key_id": (
                        item.get(
                            "KmsKeyId"
                        )
                    ),
                    "aws.deletion_protection": (
                        item.get(
                            "DeletionProtection"
                        )
                    ),
                    "aws.backup_retention_period": (
                        item.get(
                            "BackupRetentionPeriod"
                        )
                    ),
                    "aws.preferred_backup_window": (
                        item.get(
                            "PreferredBackupWindow"
                        )
                    ),
                    "aws.preferred_maintenance_window": (
                        item.get(
                            "PreferredMaintenanceWindow"
                        )
                    ),
                    "aws.copy_tags_to_snapshot": (
                        item.get(
                            "CopyTagsToSnapshot"
                        )
                    ),
                    "aws.iam_database_authentication": (
                        item.get(
                            "IAMDatabaseAuthenticationEnabled"
                        )
                    ),
                    "aws.activity_stream_status": (
                        item.get(
                            "ActivityStreamStatus"
                        )
                    ),
                    "aws.capacity": (
                        item.get(
                            "Capacity"
                        )
                    ),
                    "aws.serverless_v2_scaling": (
                        item.get(
                            "ServerlessV2ScalingConfiguration"
                        )
                    ),
                    "aws.global_write_forwarding": (
                        item.get(
                            "GlobalWriteForwardingStatus"
                        )
                    ),
                    "aws.limitless_status": (
                        item.get(
                            "LimitlessDatabase",
                            {},
                        ).get(
                            "Status"
                        )
                        if isinstance(
                            item.get(
                                "LimitlessDatabase"
                            ),
                            Mapping,
                        )
                        else None
                    ),
                },
                source_resource_type=(
                    "AWS::RDS::DBCluster"
                ),
            )
        )

        kms_key = _optional_text(
            item.get(
                "KmsKeyId"
            )
        )

        if kms_key is not None:
            relationships.append(
                _relationship(
                    native_id,
                    kms_key,
                    RelationshipSemantic.SECURED_BY,
                    "RDS cluster KMS key",
                    relationship_name=(
                        "rds_cluster_kms_key"
                    ),
                )
            )

        for member in _records(
            item.get(
                "DBClusterMembers"
            )
        ):
            member_id = _optional_text(
                member.get(
                    "DBInstanceIdentifier"
                )
            )

            if member_id is None:
                continue

            relationships.append(
                _relationship(
                    member_id,
                    native_id,
                    RelationshipSemantic.MEMBER_OF,
                    "RDS DB cluster member",
                    relationship_name=(
                        "rds_cluster_member"
                    ),
                    attributes={
                        "aws.cluster_writer": (
                            member.get(
                                "IsClusterWriter"
                            )
                        ),
                        "aws.promotion_tier": (
                            member.get(
                                "PromotionTier"
                            )
                        ),
                    },
                )
            )

        for group in _records(
            item.get(
                "VpcSecurityGroups"
            )
        ):
            group_id = _optional_text(
                group.get(
                    "VpcSecurityGroupId"
                )
            )

            if group_id is not None:
                relationships.append(
                    _relationship(
                        native_id,
                        group_id,
                        RelationshipSemantic.SECURED_BY,
                        "RDS cluster security group",
                        relationship_name=(
                            "rds_cluster_security_group"
                        ),
                    )
                )

    return AWSDatabaseInventory(
        resources=tuple(
            resources
        ),
        relationships=tuple(
            relationships
        ),
        metadata={
            "rds_cluster_count": len(
                resources
            ),
        },
    )


# ---------------------------------------------------------------------------
# DynamoDB
# ---------------------------------------------------------------------------

async def collect_dynamodb(
    adapter: AWSProviderAdapter,
    request: ProviderCollectionRequest,
) -> AWSDatabaseInventory:
    """Collect DynamoDB tables, indexes, replicas, and encryption."""

    table_names = await _list_dynamodb_tables(
        adapter,
        request,
    )

    semaphore = asyncio.Semaphore(
        adapter.config.max_concurrency
    )

    async def collect_table(
        table_name: str,
    ) -> tuple[
        list[
            ResourceNormalizationInput
        ],
        list[
            RelationshipNormalizationInput
        ],
    ]:
        async with semaphore:
            response = await adapter.invoke(
                "dynamodb",
                "describe_table",
                region=(
                    request.scope.region
                ),
                phase=(
                    ProviderCollectionPhase.RESOURCES
                ),
                account_id=(
                    request.scope.account_id
                ),
                TableName=table_name,
            )

            table = response.get(
                "Table"
            )

            if not isinstance(
                table,
                Mapping,
            ):
                return (
                    [],
                    [],
                )

            arn = (
                _optional_text(
                    table.get(
                        "TableArn"
                    )
                )
                or table_name
            )

            tags = await _safe_dynamodb_tags(
                adapter,
                request,
                arn,
            )

            resources: list[
                ResourceNormalizationInput
            ] = []

            relationships: list[
                RelationshipNormalizationInput
            ] = []

            billing = table.get(
                "BillingModeSummary"
            )

            if not isinstance(
                billing,
                Mapping,
            ):
                billing = {}

            throughput = table.get(
                "ProvisionedThroughput"
            )

            if not isinstance(
                throughput,
                Mapping,
            ):
                throughput = {}

            stream = table.get(
                "StreamSpecification"
            )

            if not isinstance(
                stream,
                Mapping,
            ):
                stream = {}

            sse = table.get(
                "SSEDescription"
            )

            if not isinstance(
                sse,
                Mapping,
            ):
                sse = {}

            resources.append(
                ResourceNormalizationInput(
                    kind=AWS_DYNAMODB_TABLE_KIND,
                    native_id=arn,
                    name=_name_from_tags(
                        tags,
                        fallback=table_name,
                    ),
                    region=(
                        request.scope.region
                    ),
                    state=(
                        table.get(
                            "TableStatus"
                        )
                    ),
                    created_at=(
                        table.get(
                            "CreationDateTime"
                        )
                    ),
                    tags=tags,
                    attributes={
                        "aws.table_name": (
                            table_name
                        ),
                        "aws.table_id": (
                            table.get(
                                "TableId"
                            )
                        ),
                        "aws.billing_mode": (
                            billing.get(
                                "BillingMode"
                            )
                        ),
                        "aws.read_capacity_units": (
                            throughput.get(
                                "ReadCapacityUnits"
                            )
                        ),
                        "aws.write_capacity_units": (
                            throughput.get(
                                "WriteCapacityUnits"
                            )
                        ),
                        "aws.item_count": (
                            table.get(
                                "ItemCount"
                            )
                        ),
                        "aws.table_size_bytes": (
                            table.get(
                                "TableSizeBytes"
                            )
                        ),
                        "aws.deletion_protection": (
                            table.get(
                                "DeletionProtectionEnabled"
                            )
                        ),
                        "aws.stream_enabled": (
                            stream.get(
                                "StreamEnabled"
                            )
                        ),
                        "aws.stream_view_type": (
                            stream.get(
                                "StreamViewType"
                            )
                        ),
                        "aws.latest_stream_arn": (
                            table.get(
                                "LatestStreamArn"
                            )
                        ),
                        "aws.sse_status": (
                            sse.get(
                                "Status"
                            )
                        ),
                        "aws.sse_type": (
                            sse.get(
                                "SSEType"
                            )
                        ),
                        "aws.kms_key_arn": (
                            sse.get(
                                "KMSMasterKeyArn"
                            )
                        ),
                        "aws.table_class": (
                            table.get(
                                "TableClassSummary",
                                {},
                            ).get(
                                "TableClass"
                            )
                            if isinstance(
                                table.get(
                                    "TableClassSummary"
                                ),
                                Mapping,
                            )
                            else None
                        ),
                        "aws.global_secondary_index_count": len(
                            _records(
                                table.get(
                                    "GlobalSecondaryIndexes"
                                )
                            )
                        ),
                        "aws.local_secondary_index_count": len(
                            _records(
                                table.get(
                                    "LocalSecondaryIndexes"
                                )
                            )
                        ),
                        "aws.replica_count": len(
                            _records(
                                table.get(
                                    "Replicas"
                                )
                            )
                        ),
                    },
                    source_resource_type=(
                        "AWS::DynamoDB::Table"
                    ),
                )
            )

            kms_key = _optional_text(
                sse.get(
                    "KMSMasterKeyArn"
                )
            )

            if kms_key is not None:
                relationships.append(
                    _relationship(
                        arn,
                        kms_key,
                        RelationshipSemantic.SECURED_BY,
                        "DynamoDB table KMS key",
                        relationship_name=(
                            "dynamodb_kms_key"
                        ),
                    )
                )

            for index in (
                *list(
                    _records(
                        table.get(
                            "GlobalSecondaryIndexes"
                        )
                    )
                ),
                *list(
                    _records(
                        table.get(
                            "LocalSecondaryIndexes"
                        )
                    )
                ),
            ):
                index_name = _optional_text(
                    index.get(
                        "IndexName"
                    )
                )

                if index_name is None:
                    continue

                index_arn = (
                    arn
                    + "/index/"
                    + index_name
                )

                resources.append(
                    ResourceNormalizationInput(
                        kind=(
                            AWS_DYNAMODB_INDEX_KIND
                        ),
                        native_id=index_arn,
                        name=index_name,
                        region=(
                            request.scope.region
                        ),
                        state=(
                            index.get(
                                "IndexStatus"
                            )
                            or "active"
                        ),
                        attributes={
                            "aws.table_arn": arn,
                            "aws.index_name": (
                                index_name
                            ),
                            "aws.index_arn": (
                                index.get(
                                    "IndexArn"
                                )
                            ),
                            "aws.item_count": (
                                index.get(
                                    "ItemCount"
                                )
                            ),
                            "aws.index_size_bytes": (
                                index.get(
                                    "IndexSizeBytes"
                                )
                            ),
                            "aws.backfilling": (
                                index.get(
                                    "Backfilling"
                                )
                            ),
                        },
                        source_resource_type=(
                            "AWS::DynamoDB::Table::Index"
                        ),
                    )
                )

                relationships.append(
                    _relationship(
                        index_arn,
                        arn,
                        RelationshipSemantic.BELONGS_TO,
                        "DynamoDB table index",
                        relationship_name=(
                            "dynamodb_index_table"
                        ),
                    )
                )

            for replica in _records(
                table.get(
                    "Replicas"
                )
            ):
                replica_region = _optional_text(
                    replica.get(
                        "RegionName"
                    )
                )

                if replica_region is None:
                    continue

                replica_id = (
                    arn
                    + "/replica/"
                    + replica_region
                )

                relationships.append(
                    _relationship(
                        arn,
                        replica_id,
                        RelationshipSemantic.REPLICATES_TO,
                        "DynamoDB global-table replica",
                        relationship_name=(
                            "dynamodb_replica"
                        ),
                        attributes={
                            "aws.replica_region": (
                                replica_region
                            ),
                            "aws.replica_status": (
                                replica.get(
                                    "ReplicaStatus"
                                )
                            ),
                            "aws.replica_kms_key": (
                                replica.get(
                                    "KMSMasterKeyId"
                                )
                            ),
                        },
                    )
                )

            return (
                resources,
                relationships,
            )

    collected = await asyncio.gather(
        *(
            collect_table(
                name
            )
            for name in table_names
        )
    )

    return AWSDatabaseInventory(
        resources=tuple(
            resource
            for resources, _
            in collected
            for resource
            in resources
        ),
        relationships=tuple(
            relationship
            for _, relationships
            in collected
            for relationship
            in relationships
        ),
        metadata={
            "dynamodb_table_count": len(
                table_names
            ),
        },
    )


async def _list_dynamodb_tables(
    adapter: AWSProviderAdapter,
    request: ProviderCollectionRequest,
) -> tuple[str, ...]:
    """List DynamoDB table names."""

    result: list[str] = []

    start_name: str | None = None

    while True:
        kwargs: dict[
            str,
            Any,
        ] = {}

        if start_name is not None:
            kwargs[
                "ExclusiveStartTableName"
            ] = start_name

        response = await adapter.invoke(
            "dynamodb",
            "list_tables",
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

        names = response.get(
            "TableNames",
            (),
        )

        if isinstance(
            names,
            (
                list,
                tuple,
            ),
        ):
            result.extend(
                str(
                    name
                )
                for name
                in names
                if _optional_text(
                    name
                )
            )

        start_name = _optional_text(
            response.get(
                "LastEvaluatedTableName"
            )
        )

        if start_name is None:
            break

    return tuple(
        dict.fromkeys(
            result
        )
    )


async def _safe_dynamodb_tags(
    adapter: AWSProviderAdapter,
    request: ProviderCollectionRequest,
    arn: str,
) -> tuple[
    dict[str, str],
    ...
]:
    """Collect DynamoDB tags when permitted."""

    try:
        response = await adapter.invoke(
            "dynamodb",
            "list_tags_of_resource",
            region=(
                request.scope.region
            ),
            phase=(
                ProviderCollectionPhase.RESOURCES
            ),
            account_id=(
                request.scope.account_id
            ),
            ResourceArn=arn,
        )

    except CloudProviderError as exc:
        if exc.info.category in {
            ProviderErrorCategory.AUTHORISATION,
            ProviderErrorCategory.NOT_FOUND,
        }:
            return ()

        raise

    return _safe_tags(
        response.get(
            "Tags"
        )
    )


# ---------------------------------------------------------------------------
# ElastiCache
# ---------------------------------------------------------------------------

async def collect_elasticache(
    adapter: AWSProviderAdapter,
    request: ProviderCollectionRequest,
) -> AWSDatabaseInventory:
    """Collect ElastiCache replication groups and cache clusters."""

    replication_task = _paginate(
        adapter,
        request,
        service="elasticache",
        operation="describe_replication_groups",
        result_key="ReplicationGroups",
    )

    cluster_task = _paginate(
        adapter,
        request,
        service="elasticache",
        operation="describe_cache_clusters",
        result_key="CacheClusters",
        parameters={
            "ShowCacheNodeInfo": True,
        },
    )

    subnet_task = _paginate(
        adapter,
        request,
        service="elasticache",
        operation="describe_cache_subnet_groups",
        result_key="CacheSubnetGroups",
    )

    (
        replication_groups,
        clusters,
        subnet_groups,
    ) = await asyncio.gather(
        replication_task,
        cluster_task,
        subnet_task,
    )

    resources: list[
        ResourceNormalizationInput
    ] = []

    relationships: list[
        RelationshipNormalizationInput
    ] = []

    for item in subnet_groups:
        name = _optional_text(
            item.get(
                "CacheSubnetGroupName"
            )
        )

        if name is None:
            continue

        resources.append(
            ResourceNormalizationInput(
                kind=(
                    AWS_ELASTICACHE_SUBNET_GROUP_KIND
                ),
                native_id=name,
                name=name,
                region=(
                    request.scope.region
                ),
                state="active",
                attributes={
                    "aws.description": (
                        item.get(
                            "CacheSubnetGroupDescription"
                        )
                    ),
                    "aws.vpc_id": (
                        item.get(
                            "VpcId"
                        )
                    ),
                },
                source_resource_type=(
                    "AWS::ElastiCache::SubnetGroup"
                ),
            )
        )

        for subnet in _records(
            item.get(
                "Subnets"
            )
        ):
            subnet_id = _optional_text(
                subnet.get(
                    "SubnetIdentifier"
                )
            )

            if subnet_id is not None:
                relationships.append(
                    _relationship(
                        name,
                        subnet_id,
                        RelationshipSemantic.CONTAINS,
                        "ElastiCache subnet-group membership",
                        relationship_name=(
                            "elasticache_subnet_group_subnet"
                        ),
                    )
                )

    for item in replication_groups:
        identifier = _optional_text(
            item.get(
                "ReplicationGroupId"
            )
        )

        arn = _optional_text(
            item.get(
                "ARN"
            )
        )

        if identifier is None:
            continue

        native_id = arn or identifier

        resources.append(
            ResourceNormalizationInput(
                kind=(
                    AWS_ELASTICACHE_REPLICATION_GROUP_KIND
                ),
                native_id=native_id,
                name=identifier,
                region=(
                    request.scope.region
                ),
                state=(
                    item.get(
                        "Status"
                    )
                ),
                attributes={
                    "aws.replication_group_id": (
                        identifier
                    ),
                    "aws.description": (
                        item.get(
                            "Description"
                        )
                    ),
                    "aws.global_replication_group_info": (
                        item.get(
                            "GlobalReplicationGroupInfo"
                        )
                    ),
                    "aws.automatic_failover": (
                        item.get(
                            "AutomaticFailover"
                        )
                    ),
                    "aws.multi_az": (
                        item.get(
                            "MultiAZ"
                        )
                    ),
                    "aws.snapshot_retention_limit": (
                        item.get(
                            "SnapshotRetentionLimit"
                        )
                    ),
                    "aws.snapshot_window": (
                        item.get(
                            "SnapshotWindow"
                        )
                    ),
                    "aws.cluster_enabled": (
                        item.get(
                            "ClusterEnabled"
                        )
                    ),
                    "aws.transit_encryption_enabled": (
                        item.get(
                            "TransitEncryptionEnabled"
                        )
                    ),
                    "aws.at_rest_encryption_enabled": (
                        item.get(
                            "AtRestEncryptionEnabled"
                        )
                    ),
                    "aws.kms_key_id": (
                        item.get(
                            "KmsKeyId"
                        )
                    ),
                    "aws.data_tiering": (
                        item.get(
                            "DataTiering"
                        )
                    ),
                },
                source_resource_type=(
                    "AWS::ElastiCache::ReplicationGroup"
                ),
            )
        )

        kms_key = _optional_text(
            item.get(
                "KmsKeyId"
            )
        )

        if kms_key is not None:
            relationships.append(
                _relationship(
                    native_id,
                    kms_key,
                    RelationshipSemantic.SECURED_BY,
                    "ElastiCache replication-group KMS key",
                    relationship_name=(
                        "elasticache_replication_group_kms_key"
                    ),
                )
            )

        for member in _records(
            item.get(
                "MemberClustersOutpostArns"
            )
        ):
            # This field is normally a sequence of strings rather than
            # mappings, so cluster membership is primarily derived below
            # from CacheCluster.ReplicationGroupId.
            pass

    for item in clusters:
        identifier = _optional_text(
            item.get(
                "CacheClusterId"
            )
        )

        arn = _optional_text(
            item.get(
                "ARN"
            )
        )

        if identifier is None:
            continue

        native_id = arn or identifier

        endpoint = item.get(
            "ConfigurationEndpoint"
        )

        if not isinstance(
            endpoint,
            Mapping,
        ):
            endpoint = {}

        resources.append(
            ResourceNormalizationInput(
                kind=AWS_ELASTICACHE_CLUSTER_KIND,
                native_id=native_id,
                name=identifier,
                region=(
                    request.scope.region
                ),
                availability_zone=(
                    item.get(
                        "PreferredAvailabilityZone"
                    )
                ),
                state=(
                    item.get(
                        "CacheClusterStatus"
                    )
                ),
                created_at=(
                    item.get(
                        "CacheClusterCreateTime"
                    )
                ),
                attributes={
                    "aws.engine": (
                        item.get(
                            "Engine"
                        )
                    ),
                    "aws.engine_version": (
                        item.get(
                            "EngineVersion"
                        )
                    ),
                    "aws.cache_node_type": (
                        item.get(
                            "CacheNodeType"
                        )
                    ),
                    "aws.cache_node_count": (
                        item.get(
                            "NumCacheNodes"
                        )
                    ),
                    "aws.configuration_endpoint": (
                        {
                            "address": (
                                endpoint.get(
                                    "Address"
                                )
                            ),
                            "port": (
                                endpoint.get(
                                    "Port"
                                )
                            ),
                        }
                    ),
                    "aws.preferred_maintenance_window": (
                        item.get(
                            "PreferredMaintenanceWindow"
                        )
                    ),
                    "aws.cache_subnet_group_name": (
                        item.get(
                            "CacheSubnetGroupName"
                        )
                    ),
                    "aws.replication_group_id": (
                        item.get(
                            "ReplicationGroupId"
                        )
                    ),
                    "aws.transit_encryption_enabled": (
                        item.get(
                            "TransitEncryptionEnabled"
                        )
                    ),
                    "aws.at_rest_encryption_enabled": (
                        item.get(
                            "AtRestEncryptionEnabled"
                        )
                    ),
                    "aws.auth_token_enabled": (
                        item.get(
                            "AuthTokenEnabled"
                        )
                    ),
                    "aws.auto_minor_version_upgrade": (
                        item.get(
                            "AutoMinorVersionUpgrade"
                        )
                    ),
                    "aws.network_type": (
                        item.get(
                            "NetworkType"
                        )
                    ),
                    "aws.ip_discovery": (
                        item.get(
                            "IpDiscovery"
                        )
                    ),
                },
                source_resource_type=(
                    "AWS::ElastiCache::CacheCluster"
                ),
            )
        )

        replication_group_id = _optional_text(
            item.get(
                "ReplicationGroupId"
            )
        )

        if replication_group_id is not None:
            relationships.append(
                _relationship(
                    native_id,
                    replication_group_id,
                    RelationshipSemantic.MEMBER_OF,
                    "ElastiCache replication-group membership",
                    relationship_name=(
                        "elasticache_cluster_replication_group"
                    ),
                )
            )

        subnet_group_name = _optional_text(
            item.get(
                "CacheSubnetGroupName"
            )
        )

        if subnet_group_name is not None:
            relationships.append(
                _relationship(
                    native_id,
                    subnet_group_name,
                    RelationshipSemantic.CONNECTED_TO,
                    "ElastiCache subnet group",
                    relationship_name=(
                        "elasticache_cluster_subnet_group"
                    ),
                )
            )

        for group in _records(
            item.get(
                "SecurityGroups"
            )
        ):
            group_id = _optional_text(
                group.get(
                    "SecurityGroupId"
                )
            )

            if group_id is not None:
                relationships.append(
                    _relationship(
                        native_id,
                        group_id,
                        RelationshipSemantic.SECURED_BY,
                        "ElastiCache security group",
                        relationship_name=(
                            "elasticache_security_group"
                        ),
                        attributes={
                            "aws.status": (
                                group.get(
                                    "Status"
                                )
                            ),
                        },
                    )
                )

    return AWSDatabaseInventory(
        resources=tuple(
            resources
        ),
        relationships=tuple(
            relationships
        ),
        metadata={
            "elasticache_replication_group_count": len(
                replication_groups
            ),
            "elasticache_cluster_count": len(
                clusters
            ),
            "elasticache_subnet_group_count": len(
                subnet_groups
            ),
        },
    )


# ---------------------------------------------------------------------------
# Combined collection
# ---------------------------------------------------------------------------

async def collect_aws_database_inventory(
    adapter: AWSProviderAdapter,
    request: ProviderCollectionRequest,
) -> AWSDatabaseInventory:
    """Collect AWS database inventory."""

    cached = adapter.collection_cache_get(
        account_id=(
            request.scope.account_id
        ),
        region=(
            request.scope.region
        ),
        key="aws.database.inventory",
    )

    if isinstance(
        cached,
        AWSDatabaseInventory,
    ):
        return cached

    parts = await asyncio.gather(
        collect_rds_instances(
            adapter,
            request,
        ),
        collect_rds_clusters(
            adapter,
            request,
        ),
        collect_dynamodb(
            adapter,
            request,
        ),
        collect_elasticache(
            adapter,
            request,
        ),
    )

    inventory = AWSDatabaseInventory(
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
        key="aws.database.inventory",
        value=inventory,
    )

    return inventory


# ---------------------------------------------------------------------------
# Plugin functions
# ---------------------------------------------------------------------------

async def collect_aws_database_resources(
    adapter: AWSProviderAdapter,
    request: ProviderCollectionRequest,
) -> Sequence[
    ResourceNormalizationInput
]:
    """Return AWS database resource inputs."""

    return (
        await collect_aws_database_inventory(
            adapter,
            request,
        )
    ).resources


async def collect_aws_database_relationships(
    adapter: AWSProviderAdapter,
    request: ProviderCollectionRequest,
) -> Sequence[
    RelationshipNormalizationInput
]:
    """Return AWS database relationship inputs."""

    return (
        await collect_aws_database_inventory(
            adapter,
            request,
        )
    ).relationships


# ---------------------------------------------------------------------------
# Registration
# ---------------------------------------------------------------------------

def register_aws_database_collectors(
    adapter: AWSProviderAdapter,
) -> None:
    """Register AWS database collectors."""

    adapter.register_collector(
        AWSCollectorRegistration(
            service="database",
            phase=(
                ProviderCollectionPhase.RESOURCES
            ),
            domains=frozenset(
                {
                    NormalizationDomain.DATABASE,
                }
            ),
            collector=(
                collect_aws_database_resources
            ),
        )
    )

    adapter.register_collector(
        AWSCollectorRegistration(
            service="database",
            phase=(
                ProviderCollectionPhase.RELATIONSHIPS
            ),
            domains=frozenset(
                {
                    NormalizationDomain.DATABASE,
                }
            ),
            collector=(
                collect_aws_database_relationships
            ),
        )
    )


# ---------------------------------------------------------------------------
# Public API
# ---------------------------------------------------------------------------

__all__ = [
    "AWS_DYNAMODB_INDEX_KIND",
    "AWS_DYNAMODB_TABLE_KIND",
    "AWS_ELASTICACHE_CLUSTER_KIND",
    "AWS_ELASTICACHE_REPLICATION_GROUP_KIND",
    "AWS_ELASTICACHE_SUBNET_GROUP_KIND",
    "AWS_IDENTITY_ROLE_KIND",
    "AWS_KMS_KEY_KIND",
    "AWS_RDS_CLUSTER_KIND",
    "AWS_RDS_INSTANCE_KIND",
    "AWS_RDS_OPTION_GROUP_KIND",
    "AWS_RDS_PARAMETER_GROUP_KIND",
    "AWS_RDS_SUBNET_GROUP_KIND",
    "AWS_SECURITY_GROUP_KIND",
    "AWS_SUBNET_KIND",
    "AWSDatabaseInventory",
    "collect_aws_database_inventory",
    "collect_aws_database_relationships",
    "collect_aws_database_resources",
    "collect_dynamodb",
    "collect_elasticache",
    "collect_rds_clusters",
    "collect_rds_instances",
    "register_aws_database_collectors",
]
