"""
AWS compute inventory collection for the OSHA cloud collector.

This module collects and translates AWS compute metadata into normalization
inputs.

Initial coverage:

- EC2 instances
- EC2 launch templates
- Auto Scaling groups
- Auto Scaling launch-template relationships
- Auto Scaling instance membership
- EC2 subnet relationships
- EC2 VPC relationships
- EC2 security-group relationships
- EC2 network-interface relationships
- EC2 block-device / EBS volume relationships
- EC2 image relationships
- EC2 instance-profile relationships

The collector intentionally does not retain:

- EC2 user data
- launch-template user data
- instance metadata credentials
- temporary credentials
- secret-bearing tags or fields
- private-key contents
- authorization headers

Provider records are translated into ResourceNormalizationInput and
RelationshipNormalizationInput values. Canonical resource construction is
performed later by normalization/.
"""

from __future__ import annotations

from collections.abc import (
    Iterable,
    Mapping,
    Sequence,
)
from dataclasses import dataclass, field
from datetime import datetime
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
from .provider import (
    AWSCollectorRegistration,
    AWSProviderAdapter,
)


# ---------------------------------------------------------------------------
# Constants
# ---------------------------------------------------------------------------

AWS_EC2_INSTANCE_KIND = "compute.instance"

AWS_EC2_IMAGE_KIND = "compute.image"

AWS_EC2_LAUNCH_TEMPLATE_KIND = (
    "compute.template"
)

AWS_AUTOSCALING_GROUP_KIND = (
    "compute.group"
)

AWS_NETWORK_INTERFACE_KIND = (
    "network.interface"
)

AWS_SUBNET_KIND = "network.subnet"

AWS_VPC_KIND = "network"

AWS_SECURITY_GROUP_KIND = (
    "network.firewall"
)

AWS_STORAGE_VOLUME_KIND = (
    "storage.volume"
)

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

    return (
        text
        if text
        else None
    )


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


def _safe_tags(
    value: Any,
) -> tuple[
    dict[str, str],
    ...
]:
    """Return AWS tags in normalization-compatible form."""

    if not isinstance(
        value,
        (
            list,
            tuple,
        ),
    ):
        return ()

    tags: list[
        dict[str, str]
    ] = []

    for item in value:
        if not isinstance(
            item,
            Mapping,
        ):
            continue

        key = _optional_text(
            item.get(
                "Key"
            )
        )

        if key is None:
            continue

        tag_value = _optional_text(
            item.get(
                "Value"
            )
        )

        tags.append(
            {
                "Key": key,
                "Value": (
                    tag_value
                    or ""
                ),
            }
        )

    return tuple(
        tags
    )


def _name_from_tags(
    tags: Any,
    *,
    fallback: str,
) -> str:
    """Resolve AWS Name tag with native-ID fallback."""

    if isinstance(
        tags,
        (
            list,
            tuple,
        ),
    ):
        for item in tags:
            if not isinstance(
                item,
                Mapping,
            ):
                continue

            if (
                item.get(
                    "Key"
                )
                == "Name"
            ):
                name = _optional_text(
                    item.get(
                        "Value"
                    )
                )

                if name is not None:
                    return name

    return fallback


def _instance_profile_arn(
    instance: Mapping[str, Any],
) -> str | None:
    """Return safe IAM instance-profile ARN."""

    profile = instance.get(
        "IamInstanceProfile"
    )

    if not isinstance(
        profile,
        Mapping,
    ):
        return None

    return _optional_text(
        profile.get(
            "Arn"
        )
    )


def _response_items(
    response: Mapping[str, Any],
    key: str,
) -> tuple[
    Mapping[str, Any],
    ...
]:
    """Return mapping records from one AWS response field."""

    value = response.get(
        key,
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
        item
        for item
        in value
        if isinstance(
            item,
            Mapping,
        )
    )


# ---------------------------------------------------------------------------
# Collection result
# ---------------------------------------------------------------------------

@dataclass(
    frozen=True,
    slots=True,
    kw_only=True,
)
class AWSComputeInventory:
    """AWS compute normalization inputs."""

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
# EC2 paging
# ---------------------------------------------------------------------------

async def _paginate(
    adapter: AWSProviderAdapter,
    *,
    service: str,
    operation: str,
    result_key: str,
    request: ProviderCollectionRequest,
    parameters: Mapping[str, Any] | None = None,
) -> tuple[
    Mapping[str, Any],
    ...
]:
    """Page through a standard AWS NextToken API."""

    records: list[
        Mapping[str, Any]
    ] = []

    next_token: str | None = None

    while True:
        kwargs = dict(
            parameters
            or {}
        )

        if next_token is not None:
            kwargs[
                "NextToken"
            ] = next_token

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
            _response_items(
                response,
                result_key,
            )
        )

        next_token = _optional_text(
            response.get(
                "NextToken"
            )
        )

        if next_token is None:
            break

    return tuple(
        records
    )


# ---------------------------------------------------------------------------
# EC2 instances
# ---------------------------------------------------------------------------

async def collect_ec2_instances(
    adapter: AWSProviderAdapter,
    request: ProviderCollectionRequest,
) -> AWSComputeInventory:
    """Collect EC2 instances and their immediate relationships."""

    resources: list[
        ResourceNormalizationInput
    ] = []

    relationships: list[
        RelationshipNormalizationInput
    ] = []

    reservations = await _paginate(
        adapter,
        service="ec2",
        operation="describe_instances",
        result_key="Reservations",
        request=request,
    )

    instance_count = 0

    for reservation in reservations:
        owner_id = _optional_text(
            reservation.get(
                "OwnerId"
            )
        )

        reservation_id = _optional_text(
            reservation.get(
                "ReservationId"
            )
        )

        instances = _response_items(
            reservation,
            "Instances",
        )

        for instance in instances:
            instance_id = _optional_text(
                instance.get(
                    "InstanceId"
                )
            )

            if instance_id is None:
                continue

            instance_count += 1

            tags = _safe_tags(
                instance.get(
                    "Tags"
                )
            )

            state_record = instance.get(
                "State"
            )

            state = (
                _optional_text(
                    state_record.get(
                        "Name"
                    )
                )
                if isinstance(
                    state_record,
                    Mapping,
                )
                else None
            )

            placement = instance.get(
                "Placement"
            )

            availability_zone = (
                _optional_text(
                    placement.get(
                        "AvailabilityZone"
                    )
                )
                if isinstance(
                    placement,
                    Mapping,
                )
                else None
            )

            monitoring = instance.get(
                "Monitoring"
            )

            monitoring_state = (
                _optional_text(
                    monitoring.get(
                        "State"
                    )
                )
                if isinstance(
                    monitoring,
                    Mapping,
                )
                else None
            )

            metadata_options = instance.get(
                "MetadataOptions"
            )

            if not isinstance(
                metadata_options,
                Mapping,
            ):
                metadata_options = {}

            cpu_options = instance.get(
                "CpuOptions"
            )

            if not isinstance(
                cpu_options,
                Mapping,
            ):
                cpu_options = {}

            hibernation = instance.get(
                "HibernationOptions"
            )

            if not isinstance(
                hibernation,
                Mapping,
            ):
                hibernation = {}

            enclave = instance.get(
                "EnclaveOptions"
            )

            if not isinstance(
                enclave,
                Mapping,
            ):
                enclave = {}

            resources.append(
                ResourceNormalizationInput(
                    kind=(
                        AWS_EC2_INSTANCE_KIND
                    ),
                    native_id=instance_id,
                    name=_name_from_tags(
                        tags,
                        fallback=instance_id,
                    ),
                    region=(
                        request.scope.region
                    ),
                    availability_zone=(
                        availability_zone
                    ),
                    state=state,
                    created_at=(
                        instance.get(
                            "LaunchTime"
                        )
                    ),
                    tags=tags,
                    attributes={
                        "aws.account_id": (
                            request.scope.account_id
                        ),
                        "aws.partition": (
                            request.scope.partition
                        ),
                        "aws.reservation_id": (
                            reservation_id
                        ),
                        "aws.owner_id": (
                            owner_id
                        ),
                        "aws.instance_type": (
                            instance.get(
                                "InstanceType"
                            )
                        ),
                        "aws.image_id": (
                            instance.get(
                                "ImageId"
                            )
                        ),
                        "aws.architecture": (
                            instance.get(
                                "Architecture"
                            )
                        ),
                        "aws.platform": (
                            instance.get(
                                "Platform"
                            )
                        ),
                        "aws.platform_details": (
                            instance.get(
                                "PlatformDetails"
                            )
                        ),
                        "aws.virtualization_type": (
                            instance.get(
                                "VirtualizationType"
                            )
                        ),
                        "aws.hypervisor": (
                            instance.get(
                                "Hypervisor"
                            )
                        ),
                        "aws.root_device_type": (
                            instance.get(
                                "RootDeviceType"
                            )
                        ),
                        "aws.root_device_name": (
                            instance.get(
                                "RootDeviceName"
                            )
                        ),
                        "aws.key_name": (
                            instance.get(
                                "KeyName"
                            )
                        ),
                        "aws.private_dns_name": (
                            instance.get(
                                "PrivateDnsName"
                            )
                        ),
                        "aws.private_ip_address": (
                            instance.get(
                                "PrivateIpAddress"
                            )
                        ),
                        "aws.public_dns_name": (
                            instance.get(
                                "PublicDnsName"
                            )
                        ),
                        "aws.public_ip_address": (
                            instance.get(
                                "PublicIpAddress"
                            )
                        ),
                        "aws.vpc_id": (
                            instance.get(
                                "VpcId"
                            )
                        ),
                        "aws.subnet_id": (
                            instance.get(
                                "SubnetId"
                            )
                        ),
                        "aws.monitoring_state": (
                            monitoring_state
                        ),
                        "aws.source_dest_check": (
                            instance.get(
                                "SourceDestCheck"
                            )
                        ),
                        "aws.ebs_optimized": (
                            instance.get(
                                "EbsOptimized"
                            )
                        ),
                        "aws.core_count": (
                            cpu_options.get(
                                "CoreCount"
                            )
                        ),
                        "aws.threads_per_core": (
                            cpu_options.get(
                                "ThreadsPerCore"
                            )
                        ),
                        "aws.imds_state": (
                            metadata_options.get(
                                "State"
                            )
                        ),
                        "aws.imds_http_tokens": (
                            metadata_options.get(
                                "HttpTokens"
                            )
                        ),
                        "aws.imds_http_endpoint": (
                            metadata_options.get(
                                "HttpEndpoint"
                            )
                        ),
                        "aws.imds_hop_limit": (
                            metadata_options.get(
                                "HttpPutResponseHopLimit"
                            )
                        ),
                        "aws.metadata_tags": (
                            metadata_options.get(
                                "InstanceMetadataTags"
                            )
                        ),
                        "aws.hibernation_configured": (
                            hibernation.get(
                                "Configured"
                            )
                        ),
                        "aws.enclave_enabled": (
                            enclave.get(
                                "Enabled"
                            )
                        ),
                    },
                    provider_data={
                        "client_token_present": bool(
                            instance.get(
                                "ClientToken"
                            )
                        ),
                    },
                    source_resource_type=(
                        "AWS::EC2::Instance"
                    ),
                )
            )

            relationships.extend(
                _instance_relationships(
                    instance_id,
                    instance,
                )
            )

    return AWSComputeInventory(
        resources=tuple(
            resources
        ),
        relationships=tuple(
            relationships
        ),
        metadata={
            "instance_count": (
                instance_count
            ),
            "reservation_count": (
                len(
                    reservations
                )
            ),
        },
    )


def _instance_relationships(
    instance_id: str,
    instance: Mapping[str, Any],
) -> tuple[
    RelationshipNormalizationInput,
    ...
]:
    """Build EC2 instance relationships."""

    relationships: list[
        RelationshipNormalizationInput
    ] = []

    source = RelationshipEndpoint(
        identifier=instance_id,
    )

    subnet_id = _optional_text(
        instance.get(
            "SubnetId"
        )
    )

    if subnet_id is not None:
        relationships.append(
            RelationshipNormalizationInput(
                source=source,
                target=RelationshipEndpoint(
                    identifier=subnet_id,
                ),
                relationship=(
                    RelationshipSemantic.CONNECTED_TO
                ),
                evidence=(
                    "EC2 instance subnet",
                ),
                attributes={
                    "aws.relationship": (
                        "instance_subnet"
                    ),
                },
            )
        )

    vpc_id = _optional_text(
        instance.get(
            "VpcId"
        )
    )

    if vpc_id is not None:
        relationships.append(
            RelationshipNormalizationInput(
                source=source,
                target=RelationshipEndpoint(
                    identifier=vpc_id,
                ),
                relationship=(
                    RelationshipSemantic.BELONGS_TO
                ),
                evidence=(
                    "EC2 instance VPC",
                ),
                attributes={
                    "aws.relationship": (
                        "instance_vpc"
                    ),
                },
            )
        )

    image_id = _optional_text(
        instance.get(
            "ImageId"
        )
    )

    if image_id is not None:
        relationships.append(
            RelationshipNormalizationInput(
                source=source,
                target=RelationshipEndpoint(
                    identifier=image_id,
                ),
                relationship=(
                    RelationshipSemantic.BACKED_BY
                ),
                evidence=(
                    "EC2 instance image",
                ),
                attributes={
                    "aws.relationship": (
                        "instance_image"
                    ),
                },
            )
        )

    profile_arn = _instance_profile_arn(
        instance
    )

    if profile_arn is not None:
        relationships.append(
            RelationshipNormalizationInput(
                source=source,
                target=RelationshipEndpoint(
                    identifier=profile_arn,
                ),
                relationship=(
                    RelationshipSemantic.ASSIGNED_TO
                ),
                evidence=(
                    "EC2 IAM instance profile",
                ),
                attributes={
                    "aws.relationship": (
                        "instance_profile"
                    ),
                },
            )
        )

    for group in _response_items(
        instance,
        "SecurityGroups",
    ):
        group_id = _optional_text(
            group.get(
                "GroupId"
            )
        )

        if group_id is None:
            continue

        relationships.append(
            RelationshipNormalizationInput(
                source=source,
                target=RelationshipEndpoint(
                    identifier=group_id,
                ),
                relationship=(
                    RelationshipSemantic.SECURED_BY
                ),
                evidence=(
                    "EC2 security group attachment",
                ),
                attributes={
                    "aws.relationship": (
                        "instance_security_group"
                    ),
                    "aws.group_name": (
                        group.get(
                            "GroupName"
                        )
                    ),
                },
            )
        )

    for interface in _response_items(
        instance,
        "NetworkInterfaces",
    ):
        interface_id = _optional_text(
            interface.get(
                "NetworkInterfaceId"
            )
        )

        if interface_id is None:
            continue

        attachment = interface.get(
            "Attachment"
        )

        if not isinstance(
            attachment,
            Mapping,
        ):
            attachment = {}

        relationships.append(
            RelationshipNormalizationInput(
                source=source,
                target=RelationshipEndpoint(
                    identifier=interface_id,
                ),
                relationship=(
                    RelationshipSemantic.ATTACHED_TO
                ),
                evidence=(
                    "EC2 network interface attachment",
                ),
                attributes={
                    "aws.relationship": (
                        "instance_network_interface"
                    ),
                    "aws.device_index": (
                        attachment.get(
                            "DeviceIndex"
                        )
                    ),
                    "aws.attachment_id": (
                        attachment.get(
                            "AttachmentId"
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

    block_devices = instance.get(
        "BlockDeviceMappings",
        (),
    )

    if isinstance(
        block_devices,
        (
            list,
            tuple,
        ),
    ):
        for mapping in block_devices:
            if not isinstance(
                mapping,
                Mapping,
            ):
                continue

            ebs = mapping.get(
                "Ebs"
            )

            if not isinstance(
                ebs,
                Mapping,
            ):
                continue

            volume_id = _optional_text(
                ebs.get(
                    "VolumeId"
                )
            )

            if volume_id is None:
                continue

            relationships.append(
                RelationshipNormalizationInput(
                    source=source,
                    target=RelationshipEndpoint(
                        identifier=volume_id,
                    ),
                    relationship=(
                        RelationshipSemantic.ATTACHED_TO
                    ),
                    evidence=(
                        "EC2 block-device mapping",
                    ),
                    attributes={
                        "aws.relationship": (
                            "instance_volume"
                        ),
                        "aws.device_name": (
                            mapping.get(
                                "DeviceName"
                            )
                        ),
                        "aws.attachment_status": (
                            ebs.get(
                                "Status"
                            )
                        ),
                        "aws.delete_on_termination": (
                            ebs.get(
                                "DeleteOnTermination"
                            )
                        ),
                    },
                )
            )

    return tuple(
        relationships
    )


# ---------------------------------------------------------------------------
# Launch templates
# ---------------------------------------------------------------------------

async def collect_launch_templates(
    adapter: AWSProviderAdapter,
    request: ProviderCollectionRequest,
) -> AWSComputeInventory:
    """Collect EC2 launch templates."""

    records = await _paginate(
        adapter,
        service="ec2",
        operation="describe_launch_templates",
        result_key="LaunchTemplates",
        request=request,
    )

    resources: list[
        ResourceNormalizationInput
    ] = []

    for item in records:
        template_id = _optional_text(
            item.get(
                "LaunchTemplateId"
            )
        )

        if template_id is None:
            continue

        template_name = _optional_text(
            item.get(
                "LaunchTemplateName"
            )
        )

        resources.append(
            ResourceNormalizationInput(
                kind=(
                    AWS_EC2_LAUNCH_TEMPLATE_KIND
                ),
                native_id=template_id,
                name=(
                    template_name
                    or template_id
                ),
                region=(
                    request.scope.region
                ),
                state="active",
                created_at=(
                    item.get(
                        "CreateTime"
                    )
                ),
                tags=_safe_tags(
                    item.get(
                        "Tags"
                    )
                ),
                attributes={
                    "aws.launch_template_name": (
                        template_name
                    ),
                    "aws.created_by": (
                        item.get(
                            "CreatedBy"
                        )
                    ),
                    "aws.default_version": (
                        item.get(
                            "DefaultVersionNumber"
                        )
                    ),
                    "aws.latest_version": (
                        item.get(
                            "LatestVersionNumber"
                        )
                    ),
                },
                source_resource_type=(
                    "AWS::EC2::LaunchTemplate"
                ),
            )
        )

    return AWSComputeInventory(
        resources=tuple(
            resources
        ),
        metadata={
            "launch_template_count": (
                len(
                    resources
                )
            ),
        },
    )


# ---------------------------------------------------------------------------
# Auto Scaling groups
# ---------------------------------------------------------------------------

async def collect_autoscaling_groups(
    adapter: AWSProviderAdapter,
    request: ProviderCollectionRequest,
) -> AWSComputeInventory:
    """Collect Auto Scaling groups and memberships."""

    records = await _paginate(
        adapter,
        service="autoscaling",
        operation="describe_auto_scaling_groups",
        result_key="AutoScalingGroups",
        request=request,
    )

    resources: list[
        ResourceNormalizationInput
    ] = []

    relationships: list[
        RelationshipNormalizationInput
    ] = []

    for item in records:
        group_name = _optional_text(
            item.get(
                "AutoScalingGroupName"
            )
        )

        if group_name is None:
            continue

        group_arn = _optional_text(
            item.get(
                "AutoScalingGroupARN"
            )
        )

        native_id = (
            group_arn
            or group_name
        )

        tags = _safe_tags(
            item.get(
                "Tags"
            )
        )

        enabled_metrics = item.get(
            "EnabledMetrics",
            (),
        )

        metric_names = tuple(
            str(
                metric.get(
                    "Metric"
                )
            )
            for metric
            in enabled_metrics
            if (
                isinstance(
                    metric,
                    Mapping,
                )
                and metric.get(
                    "Metric"
                )
            )
        )

        resources.append(
            ResourceNormalizationInput(
                kind=(
                    AWS_AUTOSCALING_GROUP_KIND
                ),
                native_id=native_id,
                name=group_name,
                region=(
                    request.scope.region
                ),
                state="active",
                created_at=(
                    item.get(
                        "CreatedTime"
                    )
                ),
                tags=tags,
                attributes={
                    "aws.autoscaling_group_name": (
                        group_name
                    ),
                    "aws.autoscaling_group_arn": (
                        group_arn
                    ),
                    "aws.min_size": (
                        item.get(
                            "MinSize"
                        )
                    ),
                    "aws.max_size": (
                        item.get(
                            "MaxSize"
                        )
                    ),
                    "aws.desired_capacity": (
                        item.get(
                            "DesiredCapacity"
                        )
                    ),
                    "aws.default_cooldown": (
                        item.get(
                            "DefaultCooldown"
                        )
                    ),
                    "aws.health_check_type": (
                        item.get(
                            "HealthCheckType"
                        )
                    ),
                    "aws.health_check_grace_period": (
                        item.get(
                            "HealthCheckGracePeriod"
                        )
                    ),
                    "aws.new_instances_protected": (
                        item.get(
                            "NewInstancesProtectedFromScaleIn"
                        )
                    ),
                    "aws.capacity_rebalance": (
                        item.get(
                            "CapacityRebalance"
                        )
                    ),
                    "aws.availability_zones": (
                        tuple(
                            item.get(
                                "AvailabilityZones",
                                (),
                            )
                        )
                    ),
                    "aws.vpc_zone_identifier": (
                        item.get(
                            "VPCZoneIdentifier"
                        )
                    ),
                    "aws.target_group_arns": (
                        tuple(
                            item.get(
                                "TargetGroupARNs",
                                (),
                            )
                        )
                    ),
                    "aws.load_balancer_names": (
                        tuple(
                            item.get(
                                "LoadBalancerNames",
                                (),
                            )
                        )
                    ),
                    "aws.enabled_metrics": (
                        metric_names
                    ),
                },
                source_resource_type=(
                    "AWS::AutoScaling::AutoScalingGroup"
                ),
            )
        )

        source = RelationshipEndpoint(
            identifier=native_id,
        )

        launch_template = item.get(
            "LaunchTemplate"
        )

        if isinstance(
            launch_template,
            Mapping,
        ):
            template_id = _optional_text(
                launch_template.get(
                    "LaunchTemplateId"
                )
            )

            if template_id is not None:
                relationships.append(
                    RelationshipNormalizationInput(
                        source=source,
                        target=RelationshipEndpoint(
                            identifier=template_id,
                        ),
                        relationship=(
                            RelationshipSemantic.GOVERNED_BY
                        ),
                        evidence=(
                            "Auto Scaling launch template",
                        ),
                        attributes={
                            "aws.relationship": (
                                "autoscaling_launch_template"
                            ),
                            "aws.version": (
                                launch_template.get(
                                    "Version"
                                )
                            ),
                        },
                    )
                )

        for instance in _response_items(
            item,
            "Instances",
        ):
            instance_id = _optional_text(
                instance.get(
                    "InstanceId"
                )
            )

            if instance_id is None:
                continue

            relationships.append(
                RelationshipNormalizationInput(
                    source=RelationshipEndpoint(
                        identifier=instance_id,
                    ),
                    target=source,
                    relationship=(
                        RelationshipSemantic.MEMBER_OF
                    ),
                    evidence=(
                        "Auto Scaling group membership",
                    ),
                    attributes={
                        "aws.relationship": (
                            "instance_autoscaling_group"
                        ),
                        "aws.lifecycle_state": (
                            instance.get(
                                "LifecycleState"
                            )
                        ),
                        "aws.health_status": (
                            instance.get(
                                "HealthStatus"
                            )
                        ),
                        "aws.protected_from_scale_in": (
                            instance.get(
                                "ProtectedFromScaleIn"
                            )
                        ),
                    },
                )
            )

        for target_group_arn in item.get(
            "TargetGroupARNs",
            (),
        ):
            target_group = _optional_text(
                target_group_arn
            )

            if target_group is None:
                continue

            relationships.append(
                RelationshipNormalizationInput(
                    source=source,
                    target=RelationshipEndpoint(
                        identifier=target_group,
                    ),
                    relationship=(
                        RelationshipSemantic.ROUTES_TO
                    ),
                    evidence=(
                        "Auto Scaling target group",
                    ),
                    attributes={
                        "aws.relationship": (
                            "autoscaling_target_group"
                        ),
                    },
                )
            )

        subnet_value = _optional_text(
            item.get(
                "VPCZoneIdentifier"
            )
        )

        if subnet_value:
            for subnet_id in (
                value.strip()
                for value
                in subnet_value.split(
                    ","
                )
            ):
                if not subnet_id:
                    continue

                relationships.append(
                    RelationshipNormalizationInput(
                        source=source,
                        target=RelationshipEndpoint(
                            identifier=subnet_id,
                        ),
                        relationship=(
                            RelationshipSemantic.CONNECTED_TO
                        ),
                        evidence=(
                            "Auto Scaling VPC zone identifier",
                        ),
                        attributes={
                            "aws.relationship": (
                                "autoscaling_subnet"
                            ),
                        },
                    )
                )

    return AWSComputeInventory(
        resources=tuple(
            resources
        ),
        relationships=tuple(
            relationships
        ),
        metadata={
            "autoscaling_group_count": (
                len(
                    resources
                )
            ),
        },
    )


# ---------------------------------------------------------------------------
# Combined collection
# ---------------------------------------------------------------------------

async def collect_aws_compute_inventory(
    adapter: AWSProviderAdapter,
    request: ProviderCollectionRequest,
) -> AWSComputeInventory:
    """Collect AWS compute resources and relationships."""

    instances = await collect_ec2_instances(
        adapter,
        request,
    )

    templates = await collect_launch_templates(
        adapter,
        request,
    )

    groups = await collect_autoscaling_groups(
        adapter,
        request,
    )

    return AWSComputeInventory(
        resources=(
            *instances.resources,
            *templates.resources,
            *groups.resources,
        ),
        relationships=(
            *instances.relationships,
            *templates.relationships,
            *groups.relationships,
        ),
        metadata={
            **dict(
                instances.metadata
            ),
            **dict(
                templates.metadata
            ),
            **dict(
                groups.metadata
            ),
        },
    )


# ---------------------------------------------------------------------------
# Adapter plugin functions
# ---------------------------------------------------------------------------

async def collect_aws_compute_resources(
    adapter: AWSProviderAdapter,
    request: ProviderCollectionRequest,
) -> Sequence[
    ResourceNormalizationInput
]:
    """AWS adapter plugin returning compute resources."""

    inventory = await collect_aws_compute_inventory(
        adapter,
        request,
    )

    return inventory.resources


async def collect_aws_compute_relationships(
    adapter: AWSProviderAdapter,
    request: ProviderCollectionRequest,
) -> Sequence[
    RelationshipNormalizationInput
]:
    """AWS adapter plugin returning compute relationships."""

    inventory = await collect_aws_compute_inventory(
        adapter,
        request,
    )

    return inventory.relationships


# ---------------------------------------------------------------------------
# Registration
# ---------------------------------------------------------------------------

def register_aws_compute_collectors(
    adapter: AWSProviderAdapter,
) -> None:
    """Register AWS compute collectors with an adapter."""

    adapter.register_collector(
        AWSCollectorRegistration(
            service="ec2",
            phase=(
                ProviderCollectionPhase.RESOURCES
            ),
            domains=frozenset(
                {
                    NormalizationDomain.COMPUTE,
                }
            ),
            collector=(
                collect_aws_compute_resources
            ),
        )
    )

    adapter.register_collector(
        AWSCollectorRegistration(
            service="ec2",
            phase=(
                ProviderCollectionPhase.RELATIONSHIPS
            ),
            domains=frozenset(
                {
                    NormalizationDomain.COMPUTE,
                }
            ),
            collector=(
                collect_aws_compute_relationships
            ),
        )
    )


# ---------------------------------------------------------------------------
# Public API
# ---------------------------------------------------------------------------

__all__ = [
    "AWS_AUTOSCALING_GROUP_KIND",
    "AWS_EC2_IMAGE_KIND",
    "AWS_EC2_INSTANCE_KIND",
    "AWS_EC2_LAUNCH_TEMPLATE_KIND",
    "AWS_IDENTITY_ROLE_KIND",
    "AWS_NETWORK_INTERFACE_KIND",
    "AWS_SECURITY_GROUP_KIND",
    "AWS_STORAGE_VOLUME_KIND",
    "AWS_SUBNET_KIND",
    "AWS_VPC_KIND",
    "AWSComputeInventory",
    "collect_autoscaling_groups",
    "collect_aws_compute_inventory",
    "collect_aws_compute_relationships",
    "collect_aws_compute_resources",
    "collect_ec2_instances",
    "collect_launch_templates",
    "register_aws_compute_collectors",
]
