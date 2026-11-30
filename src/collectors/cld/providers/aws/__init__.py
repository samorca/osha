"""
AWS provider integration for the OSHA cloud collector.

This package implements AWS collection across:

- account and region discovery
- compute
- networking
- storage
- databases
- managed services
- IAM identity
- CloudWatch metrics
- CloudWatch Logs
- AWS X-Ray traces
- CloudTrail and AWS Health events

Provider-native observations are converted into normalization inputs before
leaving the providers layer.

Importing this package registers AWSProviderAdapter with OSHA's global
provider registry.

Security boundary:

AWS credentials and secret-bearing provider payloads remain inside the AWS
provider implementation. They must never be emitted through the normalized
collector API.
"""

from __future__ import annotations

from ...core.models import (
    CloudProvider,
)

from ..registry import (
    GLOBAL_PROVIDER_REGISTRY,
    ProviderAlreadyRegisteredError,
    ProviderRegistration,
)


# ---------------------------------------------------------------------------
# Provider
# ---------------------------------------------------------------------------

from .provider import (
    AWS_ADAPTER_VERSION,
    AWS_CAPABILITIES,
    AWS_GLOBAL_REGION,
    AWS_PLATFORM,
    AWSCallerIdentity,
    AWSCollectorFunction,
    AWSCollectorRegistration,
    AWSProviderAdapter,
    AWSProviderConfig,
)


# ---------------------------------------------------------------------------
# Discovery
# ---------------------------------------------------------------------------

from .discovery import (
    AWSAccountState,
    AWSDiscoveredAccount,
    AWSDiscovery,
    AWSDiscoveryConfig,
    AWSDiscoveryDetails,
    AWS_CHINA_PARTITION,
    AWS_DEFAULT_REGION,
    AWS_GOVCLOUD_PARTITION,
    AWS_STANDARD_PARTITION,
    default_region_for_partition,
    discover_aws_scopes,
    partition_from_arn,
)


# ---------------------------------------------------------------------------
# Compute
# ---------------------------------------------------------------------------

from .compute import (
    AWS_AUTOSCALING_GROUP_KIND,
    AWS_EC2_IMAGE_KIND,
    AWS_EC2_INSTANCE_KIND,
    AWS_EC2_LAUNCH_TEMPLATE_KIND,
    AWSComputeInventory,
    collect_autoscaling_groups,
    collect_aws_compute_inventory,
    collect_aws_compute_relationships,
    collect_aws_compute_resources,
    collect_ec2_instances,
    collect_launch_templates,
    register_aws_compute_collectors,
)


# ---------------------------------------------------------------------------
# Network
# ---------------------------------------------------------------------------

from .network import (
    AWS_INTERNET_GATEWAY_KIND,
    AWS_LISTENER_KIND,
    AWS_LOAD_BALANCER_KIND,
    AWS_NAT_GATEWAY_KIND,
    AWS_NETWORK_INTERFACE_KIND,
    AWS_PUBLIC_IP_KIND,
    AWS_ROUTE_TABLE_KIND,
    AWS_SECURITY_GROUP_KIND,
    AWS_SUBNET_KIND,
    AWS_TARGET_GROUP_KIND,
    AWS_VPC_KIND,
    AWSNetworkInventory,
    collect_aws_network_inventory,
    collect_aws_network_relationships,
    collect_aws_network_resources,
    collect_gateways,
    collect_interfaces_and_addresses,
    collect_load_balancing,
    collect_route_tables,
    collect_security_groups,
    collect_subnets,
    collect_vpcs,
    register_aws_network_collectors,
)


# ---------------------------------------------------------------------------
# Storage
# ---------------------------------------------------------------------------

from .storage import (
    AWS_EBS_SNAPSHOT_KIND,
    AWS_EBS_VOLUME_KIND,
    AWS_EFS_FILE_SYSTEM_KIND,
    AWS_EFS_MOUNT_TARGET_KIND,
    AWS_S3_BUCKET_KIND,
    AWSStorageInventory,
    S3BucketConfiguration,
    collect_aws_storage_inventory,
    collect_aws_storage_relationships,
    collect_aws_storage_resources,
    collect_ebs,
    collect_efs,
    collect_s3,
    register_aws_storage_collectors,
)


# ---------------------------------------------------------------------------
# Database
# ---------------------------------------------------------------------------

from .database import (
    AWS_DYNAMODB_INDEX_KIND,
    AWS_DYNAMODB_TABLE_KIND,
    AWS_ELASTICACHE_CLUSTER_KIND,
    AWS_ELASTICACHE_REPLICATION_GROUP_KIND,
    AWS_ELASTICACHE_SUBNET_GROUP_KIND,
    AWS_RDS_CLUSTER_KIND,
    AWS_RDS_INSTANCE_KIND,
    AWS_RDS_OPTION_GROUP_KIND,
    AWS_RDS_PARAMETER_GROUP_KIND,
    AWS_RDS_SUBNET_GROUP_KIND,
    AWSDatabaseInventory,
    collect_aws_database_inventory,
    collect_aws_database_relationships,
    collect_aws_database_resources,
    collect_dynamodb,
    collect_elasticache,
    collect_rds_clusters,
    collect_rds_instances,
    register_aws_database_collectors,
)


# ---------------------------------------------------------------------------
# Managed services
# ---------------------------------------------------------------------------

from .service import (
    AWS_API_GATEWAY_KIND,
    AWS_API_GATEWAY_STAGE_KIND,
    AWS_EVENT_BUS_KIND,
    AWS_EVENT_RULE_KIND,
    AWS_EVENT_TARGET_KIND,
    AWS_LAMBDA_EVENT_SOURCE_KIND,
    AWS_LAMBDA_FUNCTION_KIND,
    AWS_SNS_SUBSCRIPTION_KIND,
    AWS_SNS_TOPIC_KIND,
    AWS_SQS_QUEUE_KIND,
    AWSServiceInventory,
    collect_api_gateway,
    collect_aws_service_inventory,
    collect_aws_service_relationships,
    collect_aws_service_resources,
    collect_eventbridge,
    collect_lambda,
    collect_sns,
    collect_sqs,
    register_aws_service_collectors,
)


# ---------------------------------------------------------------------------
# Identity
# ---------------------------------------------------------------------------

from .identity import (
    AWS_IAM_ACCOUNT_POLICY_KIND,
    AWS_IAM_GROUP_KIND,
    AWS_IAM_INSTANCE_PROFILE_KIND,
    AWS_IAM_POLICY_KIND,
    AWS_IAM_ROLE_KIND,
    AWS_IAM_USER_KIND,
    AWSIdentityInventory,
    IAMTrustSummary,
    collect_account_password_policy,
    collect_aws_identity_inventory,
    collect_aws_identity_relationships,
    collect_aws_identity_resources,
    collect_iam_groups,
    collect_iam_policies,
    collect_iam_roles,
    collect_iam_users,
    collect_instance_profiles,
    register_aws_identity_collectors,
)


# ---------------------------------------------------------------------------
# Metrics
# ---------------------------------------------------------------------------

from .metrics import (
    AWS_METRIC_RULES,
    AWSMetricCollectionConfig,
    collect_aws_metrics,
    collect_cloudwatch_metrics,
    discover_cloudwatch_metrics,
    register_aws_metric_collectors,
)


# ---------------------------------------------------------------------------
# Logs
# ---------------------------------------------------------------------------

from .logs import (
    AWSLogCollectionConfig,
    AWSLogCollectionMode,
    AWSLogGroup,
    AWSLogGroupBinding,
    collect_aws_logs,
    collect_cloudwatch_logs,
    collect_log_group,
    discover_log_groups,
    extract_correlation,
    extract_severity,
    infer_log_group_resource,
    register_aws_log_collectors,
)


# ---------------------------------------------------------------------------
# Traces
# ---------------------------------------------------------------------------

from .traces import (
    AWSXRayCollectionConfig,
    AWSXRayResourceBinding,
    collect_aws_spans,
    collect_xray_traces,
    discover_xray_trace_ids,
    infer_xray_resource,
    register_aws_trace_collectors,
    safe_annotations,
    segment_to_spans,
    xray_span_id_to_hex,
    xray_span_kind,
    xray_status,
    xray_trace_id_to_hex,
)


# ---------------------------------------------------------------------------
# Events
# ---------------------------------------------------------------------------

from .events import (
    AWSEventCollectionConfig,
    classify_cloudtrail_event,
    cloudtrail_actor,
    cloudtrail_outcome,
    collect_aws_event_inputs,
    collect_aws_events,
    collect_cloudtrail_events,
    collect_health_events,
    register_aws_event_collectors,
)


# ---------------------------------------------------------------------------
# Registry
# ---------------------------------------------------------------------------

AWS_REGISTRATION = ProviderRegistration(
    provider=CloudProvider.AWS,
    platform=AWS_PLATFORM,
    aliases=(
        "amazon-web-services",
        "amazon",
    ),
    factory=AWSProviderAdapter,
    capabilities=AWS_CAPABILITIES,
    default=True,
    enabled=True,
    priority=10,
    description=(
        "Amazon Web Services provider adapter"
    ),
    adapter_version=(
        AWS_ADAPTER_VERSION
    ),
)


def register_aws_provider(
    *,
    replace: bool = False,
) -> ProviderRegistration:
    """
    Register AWS with the global provider registry.

    Registration is idempotent when the existing registration represents
    this package's AWS adapter.
    """

    existing = (
        GLOBAL_PROVIDER_REGISTRY.get(
            CloudProvider.AWS,
            platform=AWS_PLATFORM,
            enabled_only=False,
        )
    )

    if existing is not None:
        if (
            existing.factory
            is AWSProviderAdapter
            and not replace
        ):
            return existing

    return GLOBAL_PROVIDER_REGISTRY.register(
        AWS_REGISTRATION,
        replace=replace,
    )


# Register exactly once through the package-level public import surface.
register_aws_provider()


# ---------------------------------------------------------------------------
# Public API
# ---------------------------------------------------------------------------

__all__ = [
    # Provider
    "AWS_ADAPTER_VERSION",
    "AWS_CAPABILITIES",
    "AWS_GLOBAL_REGION",
    "AWS_PLATFORM",
    "AWSCallerIdentity",
    "AWSCollectorFunction",
    "AWSCollectorRegistration",
    "AWSProviderAdapter",
    "AWSProviderConfig",

    # Discovery
    "AWSAccountState",
    "AWSDiscoveredAccount",
    "AWSDiscovery",
    "AWSDiscoveryConfig",
    "AWSDiscoveryDetails",
    "AWS_CHINA_PARTITION",
    "AWS_DEFAULT_REGION",
    "AWS_GOVCLOUD_PARTITION",
    "AWS_STANDARD_PARTITION",
    "default_region_for_partition",
    "discover_aws_scopes",
    "partition_from_arn",

    # Compute
    "AWS_AUTOSCALING_GROUP_KIND",
    "AWS_EC2_IMAGE_KIND",
    "AWS_EC2_INSTANCE_KIND",
    "AWS_EC2_LAUNCH_TEMPLATE_KIND",
    "AWSComputeInventory",
    "collect_autoscaling_groups",
    "collect_aws_compute_inventory",
    "collect_aws_compute_relationships",
    "collect_aws_compute_resources",
    "collect_ec2_instances",
    "collect_launch_templates",
    "register_aws_compute_collectors",

    # Network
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

    # Storage
    "AWS_EBS_SNAPSHOT_KIND",
    "AWS_EBS_VOLUME_KIND",
    "AWS_EFS_FILE_SYSTEM_KIND",
    "AWS_EFS_MOUNT_TARGET_KIND",
    "AWS_S3_BUCKET_KIND",
    "AWSStorageInventory",
    "S3BucketConfiguration",
    "collect_aws_storage_inventory",
    "collect_aws_storage_relationships",
    "collect_aws_storage_resources",
    "collect_ebs",
    "collect_efs",
    "collect_s3",
    "register_aws_storage_collectors",

    # Database
    "AWS_DYNAMODB_INDEX_KIND",
    "AWS_DYNAMODB_TABLE_KIND",
    "AWS_ELASTICACHE_CLUSTER_KIND",
    "AWS_ELASTICACHE_REPLICATION_GROUP_KIND",
    "AWS_ELASTICACHE_SUBNET_GROUP_KIND",
    "AWS_RDS_CLUSTER_KIND",
    "AWS_RDS_INSTANCE_KIND",
    "AWS_RDS_OPTION_GROUP_KIND",
    "AWS_RDS_PARAMETER_GROUP_KIND",
    "AWS_RDS_SUBNET_GROUP_KIND",
    "AWSDatabaseInventory",
    "collect_aws_database_inventory",
    "collect_aws_database_relationships",
    "collect_aws_database_resources",
    "collect_dynamodb",
    "collect_elasticache",
    "collect_rds_clusters",
    "collect_rds_instances",
    "register_aws_database_collectors",

    # Managed service
    "AWS_API_GATEWAY_KIND",
    "AWS_API_GATEWAY_STAGE_KIND",
    "AWS_EVENT_BUS_KIND",
    "AWS_EVENT_RULE_KIND",
    "AWS_EVENT_TARGET_KIND",
    "AWS_LAMBDA_EVENT_SOURCE_KIND",
    "AWS_LAMBDA_FUNCTION_KIND",
    "AWS_SNS_SUBSCRIPTION_KIND",
    "AWS_SNS_TOPIC_KIND",
    "AWS_SQS_QUEUE_KIND",
    "AWSServiceInventory",
    "collect_api_gateway",
    "collect_aws_service_inventory",
    "collect_aws_service_relationships",
    "collect_aws_service_resources",
    "collect_eventbridge",
    "collect_lambda",
    "collect_sns",
    "collect_sqs",
    "register_aws_service_collectors",

    # Identity
    "AWS_IAM_ACCOUNT_POLICY_KIND",
    "AWS_IAM_GROUP_KIND",
    "AWS_IAM_INSTANCE_PROFILE_KIND",
    "AWS_IAM_POLICY_KIND",
    "AWS_IAM_ROLE_KIND",
    "AWS_IAM_USER_KIND",
    "AWSIdentityInventory",
    "IAMTrustSummary",
    "collect_account_password_policy",
    "collect_aws_identity_inventory",
    "collect_aws_identity_relationships",
    "collect_aws_identity_resources",
    "collect_iam_groups",
    "collect_iam_policies",
    "collect_iam_roles",
    "collect_iam_users",
    "collect_instance_profiles",
    "register_aws_identity_collectors",

    # Metrics
    "AWS_METRIC_RULES",
    "AWSMetricCollectionConfig",
    "collect_aws_metrics",
    "collect_cloudwatch_metrics",
    "discover_cloudwatch_metrics",
    "register_aws_metric_collectors",

    # Logs
    "AWSLogCollectionConfig",
    "AWSLogCollectionMode",
    "AWSLogGroup",
    "AWSLogGroupBinding",
    "collect_aws_logs",
    "collect_cloudwatch_logs",
    "collect_log_group",
    "discover_log_groups",
    "extract_correlation",
    "extract_severity",
    "infer_log_group_resource",
    "register_aws_log_collectors",

    # Traces
    "AWSXRayCollectionConfig",
    "AWSXRayResourceBinding",
    "collect_aws_spans",
    "collect_xray_traces",
    "discover_xray_trace_ids",
    "infer_xray_resource",
    "register_aws_trace_collectors",
    "safe_annotations",
    "segment_to_spans",
    "xray_span_id_to_hex",
    "xray_span_kind",
    "xray_status",
    "xray_trace_id_to_hex",

    # Events
    "AWSEventCollectionConfig",
    "classify_cloudtrail_event",
    "cloudtrail_actor",
    "cloudtrail_outcome",
    "collect_aws_event_inputs",
    "collect_aws_events",
    "collect_cloudtrail_events",
    "collect_health_events",
    "register_aws_event_collectors",

    # Registration
    "AWS_REGISTRATION",
    "register_aws_provider",
]
