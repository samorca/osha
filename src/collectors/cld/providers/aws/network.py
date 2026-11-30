"""
AWS network inventory collection for the OSHA cloud collector.

Coverage:

- VPCs
- subnets
- route tables and routes
- internet gateways
- NAT gateways
- security groups
- network interfaces
- Elastic IP addresses
- Elastic Load Balancing v2 load balancers
- target groups
- listeners
- core network topology relationships

The collector produces normalization inputs only. Canonical resource and
relationship construction occurs in normalization/.

Security boundary:

Security-group rules are retained as configuration metadata, but this module
must not retain credentials, tokens, authorization headers, packet payloads,
flow-log bodies, TLS private keys, or decrypted application traffic.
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
from .provider import (
    AWSCollectorRegistration,
    AWSProviderAdapter,
)


# ---------------------------------------------------------------------------
# Resource kinds
# ---------------------------------------------------------------------------

AWS_VPC_KIND = "network"

AWS_SUBNET_KIND = "network.subnet"

AWS_ROUTE_TABLE_KIND = "network.route_table"

AWS_INTERNET_GATEWAY_KIND = "network.gateway"

AWS_NAT_GATEWAY_KIND = "network.nat_gateway"

AWS_SECURITY_GROUP_KIND = "network.firewall"

AWS_NETWORK_INTERFACE_KIND = "network.interface"

AWS_PUBLIC_IP_KIND = "network.public_ip"

AWS_LOAD_BALANCER_KIND = "network.load_balancer"

AWS_TARGET_GROUP_KIND = "service.target_group"

AWS_LISTENER_KIND = "service.listener"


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
        dict(values)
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
    """Construct one AWS network relationship input."""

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
    phase: ProviderCollectionPhase = (
        ProviderCollectionPhase.RESOURCES
    ),
    parameters: Mapping[str, Any] | None = None,
) -> tuple[
    Mapping[str, Any],
    ...
]:
    """Page through an AWS NextToken API."""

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
            phase=phase,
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
# Inventory
# ---------------------------------------------------------------------------

@dataclass(
    frozen=True,
    slots=True,
    kw_only=True,
)
class AWSNetworkInventory:
    """AWS network normalization inputs."""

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
# VPCs
# ---------------------------------------------------------------------------

async def collect_vpcs(
    adapter: AWSProviderAdapter,
    request: ProviderCollectionRequest,
) -> AWSNetworkInventory:
    """Collect VPC inventory."""

    records = await _paginate(
        adapter,
        request,
        service="ec2",
        operation="describe_vpcs",
        result_key="Vpcs",
    )

    resources: list[
        ResourceNormalizationInput
    ] = []

    for item in records:
        vpc_id = _optional_text(
            item.get(
                "VpcId"
            )
        )

        if vpc_id is None:
            continue

        resources.append(
            ResourceNormalizationInput(
                kind=AWS_VPC_KIND,
                native_id=vpc_id,
                name=_name_from_tags(
                    item.get(
                        "Tags"
                    ),
                    fallback=vpc_id,
                ),
                region=(
                    request.scope.region
                ),
                state=(
                    item.get(
                        "State"
                    )
                    or "available"
                ),
                tags=_safe_tags(
                    item.get(
                        "Tags"
                    )
                ),
                attributes={
                    "aws.cidr_block": (
                        item.get(
                            "CidrBlock"
                        )
                    ),
                    "aws.dhcp_options_id": (
                        item.get(
                            "DhcpOptionsId"
                        )
                    ),
                    "aws.instance_tenancy": (
                        item.get(
                            "InstanceTenancy"
                        )
                    ),
                    "aws.default": (
                        item.get(
                            "IsDefault"
                        )
                    ),
                    "aws.owner_id": (
                        item.get(
                            "OwnerId"
                        )
                    ),
                    "aws.ipv6_associations": tuple(
                        item.get(
                            "Ipv6CidrBlockAssociationSet",
                            (),
                        )
                    ),
                },
                source_resource_type=(
                    "AWS::EC2::VPC"
                ),
            )
        )

    return AWSNetworkInventory(
        resources=tuple(
            resources
        ),
        metadata={
            "vpc_count": len(
                resources
            ),
        },
    )


# ---------------------------------------------------------------------------
# Subnets
# ---------------------------------------------------------------------------

async def collect_subnets(
    adapter: AWSProviderAdapter,
    request: ProviderCollectionRequest,
) -> AWSNetworkInventory:
    """Collect subnets and VPC relationships."""

    records = await _paginate(
        adapter,
        request,
        service="ec2",
        operation="describe_subnets",
        result_key="Subnets",
    )

    resources: list[
        ResourceNormalizationInput
    ] = []

    relationships: list[
        RelationshipNormalizationInput
    ] = []

    for item in records:
        subnet_id = _optional_text(
            item.get(
                "SubnetId"
            )
        )

        if subnet_id is None:
            continue

        availability_zone = _optional_text(
            item.get(
                "AvailabilityZone"
            )
        )

        resources.append(
            ResourceNormalizationInput(
                kind=AWS_SUBNET_KIND,
                native_id=subnet_id,
                name=_name_from_tags(
                    item.get(
                        "Tags"
                    ),
                    fallback=subnet_id,
                ),
                region=(
                    request.scope.region
                ),
                availability_zone=(
                    availability_zone
                ),
                state=(
                    item.get(
                        "State"
                    )
                    or "available"
                ),
                tags=_safe_tags(
                    item.get(
                        "Tags"
                    )
                ),
                attributes={
                    "aws.vpc_id": (
                        item.get(
                            "VpcId"
                        )
                    ),
                    "aws.cidr_block": (
                        item.get(
                            "CidrBlock"
                        )
                    ),
                    "aws.available_ip_count": (
                        item.get(
                            "AvailableIpAddressCount"
                        )
                    ),
                    "aws.map_public_ip": (
                        item.get(
                            "MapPublicIpOnLaunch"
                        )
                    ),
                    "aws.assign_ipv6": (
                        item.get(
                            "AssignIpv6AddressOnCreation"
                        )
                    ),
                    "aws.default_for_az": (
                        item.get(
                            "DefaultForAz"
                        )
                    ),
                    "aws.outpost_arn": (
                        item.get(
                            "OutpostArn"
                        )
                    ),
                    "aws.enable_dns64": (
                        item.get(
                            "EnableDns64"
                        )
                    ),
                    "aws.ipv6_native": (
                        item.get(
                            "Ipv6Native"
                        )
                    ),
                    "aws.private_dns_hostname_type": (
                        item.get(
                            "PrivateDnsNameOptionsOnLaunch",
                            {},
                        ).get(
                            "HostnameType"
                        )
                        if isinstance(
                            item.get(
                                "PrivateDnsNameOptionsOnLaunch"
                            ),
                            Mapping,
                        )
                        else None
                    ),
                },
                source_resource_type=(
                    "AWS::EC2::Subnet"
                ),
            )
        )

        vpc_id = _optional_text(
            item.get(
                "VpcId"
            )
        )

        if vpc_id is not None:
            relationships.append(
                _relationship(
                    subnet_id,
                    vpc_id,
                    RelationshipSemantic.BELONGS_TO,
                    "EC2 subnet VPC",
                    relationship_name=(
                        "subnet_vpc"
                    ),
                )
            )

    return AWSNetworkInventory(
        resources=tuple(
            resources
        ),
        relationships=tuple(
            relationships
        ),
        metadata={
            "subnet_count": len(
                resources
            ),
        },
    )


# ---------------------------------------------------------------------------
# Route tables
# ---------------------------------------------------------------------------

async def collect_route_tables(
    adapter: AWSProviderAdapter,
    request: ProviderCollectionRequest,
) -> AWSNetworkInventory:
    """Collect route tables, associations, and route targets."""

    records = await _paginate(
        adapter,
        request,
        service="ec2",
        operation="describe_route_tables",
        result_key="RouteTables",
    )

    resources: list[
        ResourceNormalizationInput
    ] = []

    relationships: list[
        RelationshipNormalizationInput
    ] = []

    for item in records:
        route_table_id = _optional_text(
            item.get(
                "RouteTableId"
            )
        )

        if route_table_id is None:
            continue

        routes = _records(
            item.get(
                "Routes"
            )
        )

        resources.append(
            ResourceNormalizationInput(
                kind=AWS_ROUTE_TABLE_KIND,
                native_id=route_table_id,
                name=_name_from_tags(
                    item.get(
                        "Tags"
                    ),
                    fallback=route_table_id,
                ),
                region=(
                    request.scope.region
                ),
                state="active",
                tags=_safe_tags(
                    item.get(
                        "Tags"
                    )
                ),
                attributes={
                    "aws.vpc_id": (
                        item.get(
                            "VpcId"
                        )
                    ),
                    "aws.owner_id": (
                        item.get(
                            "OwnerId"
                        )
                    ),
                    "aws.route_count": len(
                        routes
                    ),
                    "aws.propagating_vgws": tuple(
                        item.get(
                            "PropagatingVgws",
                            (),
                        )
                    ),
                },
                source_resource_type=(
                    "AWS::EC2::RouteTable"
                ),
            )
        )

        vpc_id = _optional_text(
            item.get(
                "VpcId"
            )
        )

        if vpc_id is not None:
            relationships.append(
                _relationship(
                    route_table_id,
                    vpc_id,
                    RelationshipSemantic.BELONGS_TO,
                    "EC2 route table VPC",
                    relationship_name=(
                        "route_table_vpc"
                    ),
                )
            )

        for association in _records(
            item.get(
                "Associations"
            )
        ):
            subnet_id = _optional_text(
                association.get(
                    "SubnetId"
                )
            )

            if subnet_id is not None:
                relationships.append(
                    _relationship(
                        subnet_id,
                        route_table_id,
                        RelationshipSemantic.GOVERNED_BY,
                        "EC2 route table association",
                        relationship_name=(
                            "subnet_route_table"
                        ),
                        attributes={
                            "aws.association_id": (
                                association.get(
                                    "RouteTableAssociationId"
                                )
                            ),
                            "aws.main": (
                                association.get(
                                    "Main"
                                )
                            ),
                        },
                    )
                )

        for route in routes:
            target = _route_target(
                route
            )

            if target is None:
                continue

            relationships.append(
                _relationship(
                    route_table_id,
                    target,
                    RelationshipSemantic.ROUTES_TO,
                    "EC2 route target",
                    relationship_name=(
                        "route_table_target"
                    ),
                    attributes={
                        "aws.destination_ipv4": (
                            route.get(
                                "DestinationCidrBlock"
                            )
                        ),
                        "aws.destination_ipv6": (
                            route.get(
                                "DestinationIpv6CidrBlock"
                            )
                        ),
                        "aws.destination_prefix_list": (
                            route.get(
                                "DestinationPrefixListId"
                            )
                        ),
                        "aws.route_state": (
                            route.get(
                                "State"
                            )
                        ),
                        "aws.route_origin": (
                            route.get(
                                "Origin"
                            )
                        ),
                    },
                )
            )

    return AWSNetworkInventory(
        resources=tuple(
            resources
        ),
        relationships=tuple(
            relationships
        ),
        metadata={
            "route_table_count": len(
                resources
            ),
        },
    )


def _route_target(
    route: Mapping[str, Any],
) -> str | None:
    """Return one AWS route target identifier."""

    for key in (
        "GatewayId",
        "NatGatewayId",
        "TransitGatewayId",
        "VpcPeeringConnectionId",
        "NetworkInterfaceId",
        "InstanceId",
        "EgressOnlyInternetGatewayId",
        "LocalGatewayId",
        "CarrierGatewayId",
        "CoreNetworkArn",
    ):
        value = _optional_text(
            route.get(
                key
            )
        )

        if (
            value is not None
            and value != "local"
        ):
            return value

    return None


# ---------------------------------------------------------------------------
# Gateways
# ---------------------------------------------------------------------------

async def collect_gateways(
    adapter: AWSProviderAdapter,
    request: ProviderCollectionRequest,
) -> AWSNetworkInventory:
    """Collect internet and NAT gateways."""

    internet_task = _paginate(
        adapter,
        request,
        service="ec2",
        operation="describe_internet_gateways",
        result_key="InternetGateways",
    )

    nat_task = _paginate(
        adapter,
        request,
        service="ec2",
        operation="describe_nat_gateways",
        result_key="NatGateways",
    )

    internet_gateways, nat_gateways = (
        await asyncio.gather(
            internet_task,
            nat_task,
        )
    )

    resources: list[
        ResourceNormalizationInput
    ] = []

    relationships: list[
        RelationshipNormalizationInput
    ] = []

    for item in internet_gateways:
        gateway_id = _optional_text(
            item.get(
                "InternetGatewayId"
            )
        )

        if gateway_id is None:
            continue

        resources.append(
            ResourceNormalizationInput(
                kind=(
                    AWS_INTERNET_GATEWAY_KIND
                ),
                native_id=gateway_id,
                name=_name_from_tags(
                    item.get(
                        "Tags"
                    ),
                    fallback=gateway_id,
                ),
                region=(
                    request.scope.region
                ),
                state="available",
                tags=_safe_tags(
                    item.get(
                        "Tags"
                    )
                ),
                attributes={
                    "aws.owner_id": (
                        item.get(
                            "OwnerId"
                        )
                    ),
                },
                source_resource_type=(
                    "AWS::EC2::InternetGateway"
                ),
            )
        )

        for attachment in _records(
            item.get(
                "Attachments"
            )
        ):
            vpc_id = _optional_text(
                attachment.get(
                    "VpcId"
                )
            )

            if vpc_id is not None:
                relationships.append(
                    _relationship(
                        gateway_id,
                        vpc_id,
                        RelationshipSemantic.ATTACHED_TO,
                        "Internet gateway attachment",
                        relationship_name=(
                            "internet_gateway_vpc"
                        ),
                        attributes={
                            "aws.state": (
                                attachment.get(
                                    "State"
                                )
                            ),
                        },
                    )
                )

    for item in nat_gateways:
        gateway_id = _optional_text(
            item.get(
                "NatGatewayId"
            )
        )

        if gateway_id is None:
            continue

        addresses = _records(
            item.get(
                "NatGatewayAddresses"
            )
        )

        resources.append(
            ResourceNormalizationInput(
                kind=AWS_NAT_GATEWAY_KIND,
                native_id=gateway_id,
                name=_name_from_tags(
                    item.get(
                        "Tags"
                    ),
                    fallback=gateway_id,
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
                        "CreateTime"
                    )
                ),
                tags=_safe_tags(
                    item.get(
                        "Tags"
                    )
                ),
                attributes={
                    "aws.vpc_id": (
                        item.get(
                            "VpcId"
                        )
                    ),
                    "aws.subnet_id": (
                        item.get(
                            "SubnetId"
                        )
                    ),
                    "aws.connectivity_type": (
                        item.get(
                            "ConnectivityType"
                        )
                    ),
                    "aws.private_ip_addresses": tuple(
                        address.get(
                            "PrivateIp"
                        )
                        for address
                        in addresses
                        if address.get(
                            "PrivateIp"
                        )
                    ),
                    "aws.public_ip_addresses": tuple(
                        address.get(
                            "PublicIp"
                        )
                        for address
                        in addresses
                        if address.get(
                            "PublicIp"
                        )
                    ),
                    "aws.failure_code": (
                        item.get(
                            "FailureCode"
                        )
                    ),
                    "aws.failure_message": (
                        item.get(
                            "FailureMessage"
                        )
                    ),
                },
                source_resource_type=(
                    "AWS::EC2::NatGateway"
                ),
            )
        )

        subnet_id = _optional_text(
            item.get(
                "SubnetId"
            )
        )

        if subnet_id is not None:
            relationships.append(
                _relationship(
                    gateway_id,
                    subnet_id,
                    RelationshipSemantic.ATTACHED_TO,
                    "NAT gateway subnet",
                    relationship_name=(
                        "nat_gateway_subnet"
                    ),
                )
            )

        vpc_id = _optional_text(
            item.get(
                "VpcId"
            )
        )

        if vpc_id is not None:
            relationships.append(
                _relationship(
                    gateway_id,
                    vpc_id,
                    RelationshipSemantic.BELONGS_TO,
                    "NAT gateway VPC",
                    relationship_name=(
                        "nat_gateway_vpc"
                    ),
                )
            )

        for address in addresses:
            allocation_id = _optional_text(
                address.get(
                    "AllocationId"
                )
            )

            if allocation_id is not None:
                relationships.append(
                    _relationship(
                        gateway_id,
                        allocation_id,
                        RelationshipSemantic.ATTACHED_TO,
                        "NAT gateway Elastic IP",
                        relationship_name=(
                            "nat_gateway_elastic_ip"
                        ),
                    )
                )

    return AWSNetworkInventory(
        resources=tuple(
            resources
        ),
        relationships=tuple(
            relationships
        ),
        metadata={
            "internet_gateway_count": len(
                internet_gateways
            ),
            "nat_gateway_count": len(
                nat_gateways
            ),
        },
    )


# ---------------------------------------------------------------------------
# Security groups
# ---------------------------------------------------------------------------

async def collect_security_groups(
    adapter: AWSProviderAdapter,
    request: ProviderCollectionRequest,
) -> AWSNetworkInventory:
    """Collect security groups and referenced-group relationships."""

    records = await _paginate(
        adapter,
        request,
        service="ec2",
        operation="describe_security_groups",
        result_key="SecurityGroups",
    )

    resources: list[
        ResourceNormalizationInput
    ] = []

    relationships: list[
        RelationshipNormalizationInput
    ] = []

    for item in records:
        group_id = _optional_text(
            item.get(
                "GroupId"
            )
        )

        if group_id is None:
            continue

        ingress = _records(
            item.get(
                "IpPermissions"
            )
        )

        egress = _records(
            item.get(
                "IpPermissionsEgress"
            )
        )

        resources.append(
            ResourceNormalizationInput(
                kind=AWS_SECURITY_GROUP_KIND,
                native_id=group_id,
                name=(
                    _optional_text(
                        item.get(
                            "GroupName"
                        )
                    )
                    or group_id
                ),
                region=(
                    request.scope.region
                ),
                state="active",
                tags=_safe_tags(
                    item.get(
                        "Tags"
                    )
                ),
                attributes={
                    "aws.description": (
                        item.get(
                            "Description"
                        )
                    ),
                    "aws.vpc_id": (
                        item.get(
                            "VpcId"
                        )
                    ),
                    "aws.owner_id": (
                        item.get(
                            "OwnerId"
                        )
                    ),
                    "aws.ingress_rule_count": len(
                        ingress
                    ),
                    "aws.egress_rule_count": len(
                        egress
                    ),
                    "aws.ingress_rules": tuple(
                        _safe_permission(
                            permission
                        )
                        for permission
                        in ingress
                    ),
                    "aws.egress_rules": tuple(
                        _safe_permission(
                            permission
                        )
                        for permission
                        in egress
                    ),
                },
                source_resource_type=(
                    "AWS::EC2::SecurityGroup"
                ),
            )
        )

        vpc_id = _optional_text(
            item.get(
                "VpcId"
            )
        )

        if vpc_id is not None:
            relationships.append(
                _relationship(
                    group_id,
                    vpc_id,
                    RelationshipSemantic.BELONGS_TO,
                    "Security group VPC",
                    relationship_name=(
                        "security_group_vpc"
                    ),
                )
            )

        for permission in (
            *ingress,
            *egress,
        ):
            for pair in _records(
                permission.get(
                    "UserIdGroupPairs"
                )
            ):
                target_group = _optional_text(
                    pair.get(
                        "GroupId"
                    )
                )

                if target_group is None:
                    continue

                relationships.append(
                    _relationship(
                        group_id,
                        target_group,
                        RelationshipSemantic.CONNECTED_TO,
                        "Security group rule reference",
                        relationship_name=(
                            "security_group_reference"
                        ),
                        attributes={
                            "aws.protocol": (
                                permission.get(
                                    "IpProtocol"
                                )
                            ),
                            "aws.from_port": (
                                permission.get(
                                    "FromPort"
                                )
                            ),
                            "aws.to_port": (
                                permission.get(
                                    "ToPort"
                                )
                            ),
                        },
                    )
                )

    return AWSNetworkInventory(
        resources=tuple(
            resources
        ),
        relationships=tuple(
            relationships
        ),
        metadata={
            "security_group_count": len(
                resources
            ),
        },
    )


def _safe_permission(
    permission: Mapping[str, Any],
) -> dict[str, Any]:
    """Return safe security-group permission metadata."""

    return {
        "protocol": (
            permission.get(
                "IpProtocol"
            )
        ),
        "from_port": (
            permission.get(
                "FromPort"
            )
        ),
        "to_port": (
            permission.get(
                "ToPort"
            )
        ),
        "ipv4_ranges": tuple(
            item.get(
                "CidrIp"
            )
            for item
            in _records(
                permission.get(
                    "IpRanges"
                )
            )
            if item.get(
                "CidrIp"
            )
        ),
        "ipv6_ranges": tuple(
            item.get(
                "CidrIpv6"
            )
            for item
            in _records(
                permission.get(
                    "Ipv6Ranges"
                )
            )
            if item.get(
                "CidrIpv6"
            )
        ),
        "prefix_lists": tuple(
            item.get(
                "PrefixListId"
            )
            for item
            in _records(
                permission.get(
                    "PrefixListIds"
                )
            )
            if item.get(
                "PrefixListId"
            )
        ),
        "referenced_groups": tuple(
            item.get(
                "GroupId"
            )
            for item
            in _records(
                permission.get(
                    "UserIdGroupPairs"
                )
            )
            if item.get(
                "GroupId"
            )
        ),
    }


# ---------------------------------------------------------------------------
# Network interfaces and Elastic IPs
# ---------------------------------------------------------------------------

async def collect_interfaces_and_addresses(
    adapter: AWSProviderAdapter,
    request: ProviderCollectionRequest,
) -> AWSNetworkInventory:
    """Collect network interfaces and Elastic IP addresses."""

    interfaces_task = _paginate(
        adapter,
        request,
        service="ec2",
        operation="describe_network_interfaces",
        result_key="NetworkInterfaces",
    )

    addresses_task = adapter.invoke(
        "ec2",
        "describe_addresses",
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

    interfaces, address_response = (
        await asyncio.gather(
            interfaces_task,
            addresses_task,
        )
    )

    addresses = _records(
        address_response.get(
            "Addresses"
        )
    )

    resources: list[
        ResourceNormalizationInput
    ] = []

    relationships: list[
        RelationshipNormalizationInput
    ] = []

    for item in interfaces:
        interface_id = _optional_text(
            item.get(
                "NetworkInterfaceId"
            )
        )

        if interface_id is None:
            continue

        attachment = item.get(
            "Attachment"
        )

        if not isinstance(
            attachment,
            Mapping,
        ):
            attachment = {}

        resources.append(
            ResourceNormalizationInput(
                kind=AWS_NETWORK_INTERFACE_KIND,
                native_id=interface_id,
                name=_name_from_tags(
                    item.get(
                        "TagSet"
                    ),
                    fallback=interface_id,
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
                        "Status"
                    )
                ),
                tags=_safe_tags(
                    item.get(
                        "TagSet"
                    )
                ),
                attributes={
                    "aws.interface_type": (
                        item.get(
                            "InterfaceType"
                        )
                    ),
                    "aws.description": (
                        item.get(
                            "Description"
                        )
                    ),
                    "aws.mac_address": (
                        item.get(
                            "MacAddress"
                        )
                    ),
                    "aws.private_ip_address": (
                        item.get(
                            "PrivateIpAddress"
                        )
                    ),
                    "aws.private_dns_name": (
                        item.get(
                            "PrivateDnsName"
                        )
                    ),
                    "aws.source_dest_check": (
                        item.get(
                            "SourceDestCheck"
                        )
                    ),
                    "aws.requester_managed": (
                        item.get(
                            "RequesterManaged"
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
                    "aws.attachment_id": (
                        attachment.get(
                            "AttachmentId"
                        )
                    ),
                    "aws.device_index": (
                        attachment.get(
                            "DeviceIndex"
                        )
                    ),
                    "aws.delete_on_termination": (
                        attachment.get(
                            "DeleteOnTermination"
                        )
                    ),
                },
                source_resource_type=(
                    "AWS::EC2::NetworkInterface"
                ),
            )
        )

        for target, semantic, name in (
            (
                _optional_text(
                    item.get(
                        "SubnetId"
                    )
                ),
                RelationshipSemantic.CONNECTED_TO,
                "network_interface_subnet",
            ),
            (
                _optional_text(
                    item.get(
                        "VpcId"
                    )
                ),
                RelationshipSemantic.BELONGS_TO,
                "network_interface_vpc",
            ),
            (
                _optional_text(
                    attachment.get(
                        "InstanceId"
                    )
                ),
                RelationshipSemantic.ATTACHED_TO,
                "network_interface_instance",
            ),
        ):
            if target is not None:
                relationships.append(
                    _relationship(
                        interface_id,
                        target,
                        semantic,
                        "EC2 network interface association",
                        relationship_name=name,
                    )
                )

        for group in _records(
            item.get(
                "Groups"
            )
        ):
            group_id = _optional_text(
                group.get(
                    "GroupId"
                )
            )

            if group_id is not None:
                relationships.append(
                    _relationship(
                        interface_id,
                        group_id,
                        RelationshipSemantic.SECURED_BY,
                        "Network interface security group",
                        relationship_name=(
                            "network_interface_security_group"
                        ),
                    )
                )

    for item in addresses:
        native_id = (
            _optional_text(
                item.get(
                    "AllocationId"
                )
            )
            or _optional_text(
                item.get(
                    "PublicIp"
                )
            )
        )

        if native_id is None:
            continue

        resources.append(
            ResourceNormalizationInput(
                kind=AWS_PUBLIC_IP_KIND,
                native_id=native_id,
                name=(
                    _optional_text(
                        item.get(
                            "PublicIp"
                        )
                    )
                    or native_id
                ),
                region=(
                    request.scope.region
                ),
                state=(
                    "associated"
                    if item.get(
                        "AssociationId"
                    )
                    else "available"
                ),
                tags=_safe_tags(
                    item.get(
                        "Tags"
                    )
                ),
                attributes={
                    "aws.public_ip": (
                        item.get(
                            "PublicIp"
                        )
                    ),
                    "aws.private_ip": (
                        item.get(
                            "PrivateIpAddress"
                        )
                    ),
                    "aws.domain": (
                        item.get(
                            "Domain"
                        )
                    ),
                    "aws.association_id": (
                        item.get(
                            "AssociationId"
                        )
                    ),
                    "aws.network_border_group": (
                        item.get(
                            "NetworkBorderGroup"
                        )
                    ),
                    "aws.customer_owned_ip": (
                        item.get(
                            "CustomerOwnedIp"
                        )
                    ),
                },
                source_resource_type=(
                    "AWS::EC2::EIP"
                ),
            )
        )

        interface_id = _optional_text(
            item.get(
                "NetworkInterfaceId"
            )
        )

        instance_id = _optional_text(
            item.get(
                "InstanceId"
            )
        )

        if interface_id is not None:
            relationships.append(
                _relationship(
                    native_id,
                    interface_id,
                    RelationshipSemantic.ATTACHED_TO,
                    "Elastic IP network interface",
                    relationship_name=(
                        "elastic_ip_network_interface"
                    ),
                )
            )

        elif instance_id is not None:
            relationships.append(
                _relationship(
                    native_id,
                    instance_id,
                    RelationshipSemantic.ATTACHED_TO,
                    "Elastic IP instance",
                    relationship_name=(
                        "elastic_ip_instance"
                    ),
                )
            )

    return AWSNetworkInventory(
        resources=tuple(
            resources
        ),
        relationships=tuple(
            relationships
        ),
        metadata={
            "network_interface_count": len(
                interfaces
            ),
            "elastic_ip_count": len(
                addresses
            ),
        },
    )


# ---------------------------------------------------------------------------
# Load balancing
# ---------------------------------------------------------------------------

async def collect_load_balancing(
    adapter: AWSProviderAdapter,
    request: ProviderCollectionRequest,
) -> AWSNetworkInventory:
    """Collect ELBv2 load balancers, target groups, and listeners."""

    load_balancers_task = _paginate(
        adapter,
        request,
        service="elbv2",
        operation="describe_load_balancers",
        result_key="LoadBalancers",
    )

    target_groups_task = _paginate(
        adapter,
        request,
        service="elbv2",
        operation="describe_target_groups",
        result_key="TargetGroups",
    )

    load_balancers, target_groups = (
        await asyncio.gather(
            load_balancers_task,
            target_groups_task,
        )
    )

    resources: list[
        ResourceNormalizationInput
    ] = []

    relationships: list[
        RelationshipNormalizationInput
    ] = []

    for item in load_balancers:
        arn = _optional_text(
            item.get(
                "LoadBalancerArn"
            )
        )

        if arn is None:
            continue

        state_record = item.get(
            "State"
        )

        state = (
            state_record.get(
                "Code"
            )
            if isinstance(
                state_record,
                Mapping,
            )
            else None
        )

        resources.append(
            ResourceNormalizationInput(
                kind=AWS_LOAD_BALANCER_KIND,
                native_id=arn,
                name=(
                    _optional_text(
                        item.get(
                            "LoadBalancerName"
                        )
                    )
                    or arn
                ),
                region=(
                    request.scope.region
                ),
                state=state,
                created_at=(
                    item.get(
                        "CreatedTime"
                    )
                ),
                attributes={
                    "aws.dns_name": (
                        item.get(
                            "DNSName"
                        )
                    ),
                    "aws.scheme": (
                        item.get(
                            "Scheme"
                        )
                    ),
                    "aws.type": (
                        item.get(
                            "Type"
                        )
                    ),
                    "aws.ip_address_type": (
                        item.get(
                            "IpAddressType"
                        )
                    ),
                    "aws.vpc_id": (
                        item.get(
                            "VpcId"
                        )
                    ),
                    "aws.canonical_hosted_zone_id": (
                        item.get(
                            "CanonicalHostedZoneId"
                        )
                    ),
                },
                source_resource_type=(
                    "AWS::ElasticLoadBalancingV2::LoadBalancer"
                ),
            )
        )

        vpc_id = _optional_text(
            item.get(
                "VpcId"
            )
        )

        if vpc_id is not None:
            relationships.append(
                _relationship(
                    arn,
                    vpc_id,
                    RelationshipSemantic.BELONGS_TO,
                    "Load balancer VPC",
                    relationship_name=(
                        "load_balancer_vpc"
                    ),
                )
            )

        for group_id in item.get(
            "SecurityGroups",
            (),
        ):
            security_group = _optional_text(
                group_id
            )

            if security_group is not None:
                relationships.append(
                    _relationship(
                        arn,
                        security_group,
                        RelationshipSemantic.SECURED_BY,
                        "Load balancer security group",
                        relationship_name=(
                            "load_balancer_security_group"
                        ),
                    )
                )

        for zone in _records(
            item.get(
                "AvailabilityZones"
            )
        ):
            subnet_id = _optional_text(
                zone.get(
                    "SubnetId"
                )
            )

            if subnet_id is not None:
                relationships.append(
                    _relationship(
                        arn,
                        subnet_id,
                        RelationshipSemantic.CONNECTED_TO,
                        "Load balancer subnet",
                        relationship_name=(
                            "load_balancer_subnet"
                        ),
                    )
                )

        listener_records = await _paginate(
            adapter,
            request,
            service="elbv2",
            operation="describe_listeners",
            result_key="Listeners",
            parameters={
                "LoadBalancerArn": arn,
            },
        )

        for listener in listener_records:
            listener_arn = _optional_text(
                listener.get(
                    "ListenerArn"
                )
            )

            if listener_arn is None:
                continue

            resources.append(
                ResourceNormalizationInput(
                    kind=AWS_LISTENER_KIND,
                    native_id=listener_arn,
                    name=(
                        f"{listener.get('Protocol', 'unknown')}:"
                        f"{listener.get('Port', 'unknown')}"
                    ),
                    region=(
                        request.scope.region
                    ),
                    state="active",
                    attributes={
                        "aws.protocol": (
                            listener.get(
                                "Protocol"
                            )
                        ),
                        "aws.port": (
                            listener.get(
                                "Port"
                            )
                        ),
                        "aws.ssl_policy": (
                            listener.get(
                                "SslPolicy"
                            )
                        ),
                        "aws.alpn_policy": tuple(
                            listener.get(
                                "AlpnPolicy",
                                (),
                            )
                        ),
                        "aws.mutual_authentication": (
                            listener.get(
                                "MutualAuthentication"
                            )
                        ),
                    },
                    source_resource_type=(
                        "AWS::ElasticLoadBalancingV2::Listener"
                    ),
                )
            )

            relationships.append(
                _relationship(
                    arn,
                    listener_arn,
                    RelationshipSemantic.EXPOSES,
                    "Load balancer listener",
                    relationship_name=(
                        "load_balancer_listener"
                    ),
                )
            )

            for action in _records(
                listener.get(
                    "DefaultActions"
                )
            ):
                target_group_arn = _optional_text(
                    action.get(
                        "TargetGroupArn"
                    )
                )

                if target_group_arn is not None:
                    relationships.append(
                        _relationship(
                            listener_arn,
                            target_group_arn,
                            RelationshipSemantic.ROUTES_TO,
                            "Listener default action",
                            relationship_name=(
                                "listener_target_group"
                            ),
                            attributes={
                                "aws.action_type": (
                                    action.get(
                                        "Type"
                                    )
                                ),
                                "aws.order": (
                                    action.get(
                                        "Order"
                                    )
                                ),
                            },
                        )
                    )

    for item in target_groups:
        arn = _optional_text(
            item.get(
                "TargetGroupArn"
            )
        )

        if arn is None:
            continue

        resources.append(
            ResourceNormalizationInput(
                kind=AWS_TARGET_GROUP_KIND,
                native_id=arn,
                name=(
                    _optional_text(
                        item.get(
                            "TargetGroupName"
                        )
                    )
                    or arn
                ),
                region=(
                    request.scope.region
                ),
                state="active",
                attributes={
                    "aws.protocol": (
                        item.get(
                            "Protocol"
                        )
                    ),
                    "aws.protocol_version": (
                        item.get(
                            "ProtocolVersion"
                        )
                    ),
                    "aws.port": (
                        item.get(
                            "Port"
                        )
                    ),
                    "aws.target_type": (
                        item.get(
                            "TargetType"
                        )
                    ),
                    "aws.vpc_id": (
                        item.get(
                            "VpcId"
                        )
                    ),
                    "aws.health_check_enabled": (
                        item.get(
                            "HealthCheckEnabled"
                        )
                    ),
                    "aws.health_check_protocol": (
                        item.get(
                            "HealthCheckProtocol"
                        )
                    ),
                    "aws.health_check_port": (
                        item.get(
                            "HealthCheckPort"
                        )
                    ),
                    "aws.health_check_path": (
                        item.get(
                            "HealthCheckPath"
                        )
                    ),
                },
                source_resource_type=(
                    "AWS::ElasticLoadBalancingV2::TargetGroup"
                ),
            )
        )

        vpc_id = _optional_text(
            item.get(
                "VpcId"
            )
        )

        if vpc_id is not None:
            relationships.append(
                _relationship(
                    arn,
                    vpc_id,
                    RelationshipSemantic.BELONGS_TO,
                    "Target group VPC",
                    relationship_name=(
                        "target_group_vpc"
                    ),
                )
            )

        for load_balancer_arn in item.get(
            "LoadBalancerArns",
            (),
        ):
            load_balancer = _optional_text(
                load_balancer_arn
            )

            if load_balancer is not None:
                relationships.append(
                    _relationship(
                        load_balancer,
                        arn,
                        RelationshipSemantic.ROUTES_TO,
                        "Load balancer target group",
                        relationship_name=(
                            "load_balancer_target_group"
                        ),
                    )
                )

        health_records = await _paginate(
            adapter,
            request,
            service="elbv2",
            operation="describe_target_health",
            result_key="TargetHealthDescriptions",
            parameters={
                "TargetGroupArn": arn,
            },
        )

        for health in health_records:
            target = health.get(
                "Target"
            )

            if not isinstance(
                target,
                Mapping,
            ):
                continue

            target_id = _optional_text(
                target.get(
                    "Id"
                )
            )

            if target_id is None:
                continue

            health_state = health.get(
                "TargetHealth"
            )

            if not isinstance(
                health_state,
                Mapping,
            ):
                health_state = {}

            relationships.append(
                _relationship(
                    arn,
                    target_id,
                    RelationshipSemantic.ROUTES_TO,
                    "Target group registered target",
                    relationship_name=(
                        "target_group_target"
                    ),
                    attributes={
                        "aws.port": (
                            target.get(
                                "Port"
                            )
                        ),
                        "aws.availability_zone": (
                            target.get(
                                "AvailabilityZone"
                            )
                        ),
                        "aws.health_state": (
                            health_state.get(
                                "State"
                            )
                        ),
                        "aws.health_reason": (
                            health_state.get(
                                "Reason"
                            )
                        ),
                        "aws.health_description": (
                            health_state.get(
                                "Description"
                            )
                        ),
                    },
                )
            )

    return AWSNetworkInventory(
        resources=tuple(
            resources
        ),
        relationships=tuple(
            relationships
        ),
        metadata={
            "load_balancer_count": len(
                load_balancers
            ),
            "target_group_count": len(
                target_groups
            ),
            "listener_count": sum(
                1
                for resource
                in resources
                if resource.kind
                == AWS_LISTENER_KIND
            ),
        },
    )


# ---------------------------------------------------------------------------
# Combined collection
# ---------------------------------------------------------------------------

async def collect_aws_network_inventory(
    adapter: AWSProviderAdapter,
    request: ProviderCollectionRequest,
) -> AWSNetworkInventory:
    """Collect complete AWS network inventory."""

    cached = adapter.collection_cache_get(
        account_id=(
            request.scope.account_id
        ),
        region=(
            request.scope.region
        ),
        key="aws.network.inventory",
    )

    if isinstance(
        cached,
        AWSNetworkInventory,
    ):
        return cached

    parts = await asyncio.gather(
        collect_vpcs(
            adapter,
            request,
        ),
        collect_subnets(
            adapter,
            request,
        ),
        collect_route_tables(
            adapter,
            request,
        ),
        collect_gateways(
            adapter,
            request,
        ),
        collect_security_groups(
            adapter,
            request,
        ),
        collect_interfaces_and_addresses(
            adapter,
            request,
        ),
        collect_load_balancing(
            adapter,
            request,
        ),
    )

    inventory = AWSNetworkInventory(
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
        key="aws.network.inventory",
        value=inventory,
    )

    return inventory


# ---------------------------------------------------------------------------
# Plugin functions
# ---------------------------------------------------------------------------

async def collect_aws_network_resources(
    adapter: AWSProviderAdapter,
    request: ProviderCollectionRequest,
) -> Sequence[
    ResourceNormalizationInput
]:
    """Return AWS network resource inputs."""

    return (
        await collect_aws_network_inventory(
            adapter,
            request,
        )
    ).resources


async def collect_aws_network_relationships(
    adapter: AWSProviderAdapter,
    request: ProviderCollectionRequest,
) -> Sequence[
    RelationshipNormalizationInput
]:
    """Return AWS network relationship inputs."""

    return (
        await collect_aws_network_inventory(
            adapter,
            request,
        )
    ).relationships


# ---------------------------------------------------------------------------
# Registration
# ---------------------------------------------------------------------------

def register_aws_network_collectors(
    adapter: AWSProviderAdapter,
) -> None:
    """Register AWS network collectors."""

    adapter.register_collector(
        AWSCollectorRegistration(
            service="network",
            phase=(
                ProviderCollectionPhase.RESOURCES
            ),
            domains=frozenset(
                {
                    NormalizationDomain.NETWORK,
                }
            ),
            collector=(
                collect_aws_network_resources
            ),
        )
    )

    adapter.register_collector(
        AWSCollectorRegistration(
            service="network",
            phase=(
                ProviderCollectionPhase.RELATIONSHIPS
            ),
            domains=frozenset(
                {
                    NormalizationDomain.NETWORK,
                }
            ),
            collector=(
                collect_aws_network_relationships
            ),
        )
    )


# ---------------------------------------------------------------------------
# Public API
# ---------------------------------------------------------------------------

__all__ = [
    "AWS_INTERNET_GATEWAY_KIND",
    "AWS_LISTENER_KIND",
    "AWS_LOAD_BALANCER_KIND",
    "AWS_NAT_GATEWAY_KIND",
    "AWS_NETWORK_INTERFACE_KIND",
    "AWS_PUBLIC_IP_KIND",
    "AWS_ROUTE_TABLE_KIND",
    "AWS_SECURITY_GROUP_KIND",
    "AWS_SUBNET_KIND",
    "AWS_TARGET_GROUP_KIND",
    "AWS_VPC_KIND",
    "AWSNetworkInventory",
    "collect_aws_network_inventory",
    "collect_aws_network_relationships",
    "collect_aws_network_resources",
    "collect_gateways",
    "collect_interfaces_and_addresses",
    "collect_load_balancing",
    "collect_route_tables",
    "collect_security_groups",
    "collect_subnets",
    "collect_vpcs",
    "register_aws_network_collectors",
]
