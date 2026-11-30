"""
AWS CloudWatch metric collection and canonical mapping.

This module:

- declares AWS CloudWatch-to-canonical metric rules
- discovers CloudWatch metric descriptors
- resolves descriptors to collected resources
- retrieves observations through GetMetricData
- emits MetricNormalizationInput records

Boundary:

Inventory-derived metrics do not belong here. For example:

    inventory.compute.instances.total

must be produced by telemetry/derived_metrics.py, not labeled as an AWS
CloudWatch metric.
"""

from __future__ import annotations

import hashlib
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from types import MappingProxyType
from typing import Any

from ...normalization.context import (
    NormalizationDomain,
)
from ...normalization.metrics import (
    MetricNormalizationInput,
    MetricSemantic,
)
from ..base import (
    ProviderCollectionPhase,
    ProviderCollectionRequest,
)
from ..metric_rules import (
    MetricValueTransform,
    ProviderMetricDescriptor,
    ProviderMetricMappingRule,
    ProviderMetricObservation,
    ProviderMetricRuleRegistry,
    map_provider_observation,
    safe_metric_identifier,
)
from .provider import (
    AWSCollectorRegistration,
    AWSProviderAdapter,
)


# ---------------------------------------------------------------------------
# AWS mapping rules
# ---------------------------------------------------------------------------

AWS_METRIC_RULES = (
    ProviderMetricRuleRegistry(
        (
            ProviderMetricMappingRule(
                provider="aws",
                namespace="AWS/EC2",
                provider_name="CPUUtilization",
                canonical_name=(
                    "compute.cpu.utilization"
                ),
                canonical_unit="%",
                metric_type=(
                    MetricSemantic.GAUGE
                ),
                resource_dimension="InstanceId",
            ),
            ProviderMetricMappingRule(
                provider="aws",
                namespace="AWS/EC2",
                provider_name="NetworkIn",
                canonical_name=(
                    "compute.network.received"
                ),
                canonical_unit="By",
                metric_type=(
                    MetricSemantic.COUNTER
                ),
                resource_dimension="InstanceId",
                monotonic=True,
            ),
            ProviderMetricMappingRule(
                provider="aws",
                namespace="AWS/EC2",
                provider_name="NetworkOut",
                canonical_name=(
                    "compute.network.sent"
                ),
                canonical_unit="By",
                metric_type=(
                    MetricSemantic.COUNTER
                ),
                resource_dimension="InstanceId",
                monotonic=True,
            ),
            ProviderMetricMappingRule(
                provider="aws",
                namespace="AWS/RDS",
                provider_name="DatabaseConnections",
                canonical_name=(
                    "database.connections"
                ),
                canonical_unit="{connection}",
                metric_type=(
                    MetricSemantic.GAUGE
                ),
                resource_dimension=(
                    "DBInstanceIdentifier"
                ),
            ),
            ProviderMetricMappingRule(
                provider="aws",
                namespace="AWS/RDS",
                provider_name="CPUUtilization",
                canonical_name=(
                    "database.cpu.utilization"
                ),
                canonical_unit="%",
                metric_type=(
                    MetricSemantic.GAUGE
                ),
                resource_dimension=(
                    "DBInstanceIdentifier"
                ),
            ),
            ProviderMetricMappingRule(
                provider="aws",
                namespace="AWS/RDS",
                provider_name="FreeStorageSpace",
                canonical_name=(
                    "database.storage.free"
                ),
                canonical_unit="By",
                metric_type=(
                    MetricSemantic.GAUGE
                ),
                resource_dimension=(
                    "DBInstanceIdentifier"
                ),
            ),
            ProviderMetricMappingRule(
                provider="aws",
                namespace="AWS/Lambda",
                provider_name="Invocations",
                canonical_name=(
                    "service.invocations"
                ),
                canonical_unit="{invocation}",
                metric_type=(
                    MetricSemantic.COUNTER
                ),
                resource_dimension="FunctionName",
                monotonic=True,
            ),
            ProviderMetricMappingRule(
                provider="aws",
                namespace="AWS/Lambda",
                provider_name="Errors",
                canonical_name=(
                    "service.errors"
                ),
                canonical_unit="{error}",
                metric_type=(
                    MetricSemantic.COUNTER
                ),
                resource_dimension="FunctionName",
                monotonic=True,
            ),
            ProviderMetricMappingRule(
                provider="aws",
                namespace="AWS/Lambda",
                provider_name="Duration",
                canonical_name=(
                    "service.duration"
                ),
                canonical_unit="s",
                metric_type=(
                    MetricSemantic.GAUGE
                ),
                resource_dimension="FunctionName",
                transform=(
                    MetricValueTransform.MILLISECONDS_TO_SECONDS
                ),
            ),
            ProviderMetricMappingRule(
                provider="aws",
                namespace="AWS/SQS",
                provider_name=(
                    "ApproximateNumberOfMessagesVisible"
                ),
                canonical_name=(
                    "queue.messages.visible"
                ),
                canonical_unit="{message}",
                metric_type=(
                    MetricSemantic.GAUGE
                ),
                resource_dimension="QueueName",
            ),
            ProviderMetricMappingRule(
                provider="aws",
                namespace="AWS/SNS",
                provider_name=(
                    "NumberOfMessagesPublished"
                ),
                canonical_name=(
                    "service.messages.published"
                ),
                canonical_unit="{message}",
                metric_type=(
                    MetricSemantic.COUNTER
                ),
                resource_dimension="TopicName",
                monotonic=True,
            ),
            ProviderMetricMappingRule(
                provider="aws",
                namespace="AWS/ApplicationELB",
                provider_name="RequestCount",
                canonical_name=(
                    "service.requests"
                ),
                canonical_unit="{request}",
                metric_type=(
                    MetricSemantic.COUNTER
                ),
                resource_dimension="LoadBalancer",
                monotonic=True,
            ),
            ProviderMetricMappingRule(
                provider="aws",
                namespace="AWS/ApplicationELB",
                provider_name="TargetResponseTime",
                canonical_name=(
                    "service.response.duration"
                ),
                canonical_unit="s",
                metric_type=(
                    MetricSemantic.GAUGE
                ),
                resource_dimension="LoadBalancer",
            ),
        )
    )
)


# ---------------------------------------------------------------------------
# Configuration
# ---------------------------------------------------------------------------

@dataclass(
    frozen=True,
    slots=True,
    kw_only=True,
)
class AWSMetricCollectionConfig:
    """CloudWatch collection policy."""

    namespaces: tuple[str, ...] = (
        "AWS/EC2",
        "AWS/RDS",
        "AWS/Lambda",
        "AWS/SQS",
        "AWS/SNS",
        "AWS/ApplicationELB",
    )

    period_seconds: int = 300

    statistic: str = "Average"

    maximum_descriptors: int = 5000

    maximum_queries_per_request: int = 500

    scan_by: str = "TimestampAscending"

    def __post_init__(self) -> None:
        if self.period_seconds <= 0:
            raise ValueError(
                "period_seconds must be positive"
            )

        if self.maximum_descriptors <= 0:
            raise ValueError(
                "maximum_descriptors must be positive"
            )

        if (
            self.maximum_queries_per_request <= 0
            or self.maximum_queries_per_request
            > 500
        ):
            raise ValueError(
                "maximum_queries_per_request must "
                "be between 1 and 500"
            )


# ---------------------------------------------------------------------------
# Descriptor discovery
# ---------------------------------------------------------------------------

async def discover_cloudwatch_metrics(
    adapter: AWSProviderAdapter,
    request: ProviderCollectionRequest,
    *,
    config: AWSMetricCollectionConfig,
) -> tuple[ProviderMetricDescriptor, ...]:
    """Discover mapped CloudWatch metric descriptors."""

    descriptors: list[
        ProviderMetricDescriptor
    ] = []

    for namespace in config.namespaces:
        next_token: str | None = None

        while True:
            parameters: dict[str, Any] = {
                "Namespace": namespace,
                "RecentlyActive": "PT3H",
            }

            if next_token is not None:
                parameters["NextToken"] = next_token

            response = await adapter.invoke(
                "cloudwatch",
                "list_metrics",
                region=request.scope.region,
                phase=ProviderCollectionPhase.METRICS,
                account_id=request.scope.account_id,
                **parameters,
            )

            for item in response.get(
                "Metrics",
                (),
            ):
                if not isinstance(item, Mapping):
                    continue

                dimensions = {
                    str(dimension.get("Name")):
                        str(dimension.get("Value"))
                    for dimension
                    in item.get(
                        "Dimensions",
                        (),
                    )
                    if (
                        isinstance(dimension, Mapping)
                        and dimension.get("Name")
                        is not None
                        and dimension.get("Value")
                        is not None
                    )
                }

                descriptor = ProviderMetricDescriptor(
                    provider="aws",
                    namespace=str(
                        item.get(
                            "Namespace",
                            namespace,
                        )
                    ),
                    name=str(
                        item.get(
                            "MetricName",
                            "",
                        )
                    ),
                    dimensions=dimensions,
                )

                if (
                    AWS_METRIC_RULES.resolve(
                        descriptor
                    )
                    is not None
                ):
                    descriptors.append(
                        descriptor
                    )

                    if (
                        len(descriptors)
                        >= config.maximum_descriptors
                    ):
                        return tuple(
                            descriptors
                        )

            next_token = response.get(
                "NextToken"
            )

            if not next_token:
                break

    return tuple(
        descriptors
    )


# ---------------------------------------------------------------------------
# Observation collection
# ---------------------------------------------------------------------------

def _query_id(
    descriptor: ProviderMetricDescriptor,
    index: int,
) -> str:
    """Build CloudWatch-safe unique query ID."""

    digest = hashlib.sha1(
        (
            descriptor.namespace
            + "|"
            + descriptor.name
            + "|"
            + repr(
                sorted(
                    descriptor.dimensions.items()
                )
            )
        ).encode(
            "utf-8"
        )
    ).hexdigest()[:10]

    return safe_metric_identifier(
        f"m_{index}_{digest}"
    )


async def collect_cloudwatch_metrics(
    adapter: AWSProviderAdapter,
    request: ProviderCollectionRequest,
    *,
    config: AWSMetricCollectionConfig | None = None,
) -> tuple[MetricNormalizationInput, ...]:
    """Collect and map CloudWatch observations."""

    if request.window is None:
        raise ValueError(
            "CloudWatch collection requires a window"
        )

    config = (
        config
        or AWSMetricCollectionConfig()
    )

    descriptors = await discover_cloudwatch_metrics(
        adapter,
        request,
        config=config,
    )

    output: list[
        MetricNormalizationInput
    ] = []

    for offset in range(
        0,
        len(descriptors),
        config.maximum_queries_per_request,
    ):
        group = descriptors[
            offset:
            offset
            + config.maximum_queries_per_request
        ]

        queries: list[
            Mapping[str, Any]
        ] = []

        query_descriptors: dict[
            str,
            ProviderMetricDescriptor,
        ] = {}

        for index, descriptor in enumerate(
            group,
            start=offset,
        ):
            rule = AWS_METRIC_RULES.resolve(
                descriptor
            )

            if rule is None:
                continue

            query_id = _query_id(
                descriptor,
                index,
            )

            query_descriptors[
                query_id
            ] = descriptor

            queries.append(
                {
                    "Id": query_id,
                    "MetricStat": {
                        "Metric": {
                            "Namespace": (
                                descriptor.namespace
                            ),
                            "MetricName": (
                                descriptor.name
                            ),
                            "Dimensions": [
                                {
                                    "Name": key,
                                    "Value": value,
                                }
                                for key, value
                                in descriptor.dimensions.items()
                            ],
                        },
                        "Period": (
                            config.period_seconds
                        ),
                        "Stat": (
                            config.statistic
                        ),
                    },
                    "ReturnData": True,
                }
            )

        if not queries:
            continue

        next_token: str | None = None

        while True:
            parameters: dict[str, Any] = {
                "MetricDataQueries": queries,
                "StartTime": request.window.start,
                "EndTime": request.window.end,
                "ScanBy": config.scan_by,
            }

            if next_token is not None:
                parameters["NextToken"] = next_token

            response = await adapter.invoke(
                "cloudwatch",
                "get_metric_data",
                region=request.scope.region,
                phase=ProviderCollectionPhase.METRICS,
                account_id=request.scope.account_id,
                **parameters,
            )

            for result in response.get(
                "MetricDataResults",
                (),
            ):
                if not isinstance(result, Mapping):
                    continue

                query_id = result.get("Id")

                descriptor = (
                    query_descriptors.get(
                        str(query_id)
                    )
                )

                if descriptor is None:
                    continue

                timestamps = result.get(
                    "Timestamps",
                    (),
                )

                values = result.get(
                    "Values",
                    (),
                )

                for timestamp, value in zip(
                    timestamps,
                    values,
                ):
                    mapped = map_provider_observation(
                        ProviderMetricObservation(
                            descriptor=descriptor,
                            value=value,
                            timestamp=timestamp,
                            observed_unit=(
                                result.get("Unit")
                            ),
                            attributes={
                                "aws.cloudwatch.status_code": (
                                    result.get(
                                        "StatusCode"
                                    )
                                ),
                                "aws.cloudwatch.statistic": (
                                    config.statistic
                                ),
                                "aws.cloudwatch.period_seconds": (
                                    config.period_seconds
                                ),
                            },
                        ),
                        AWS_METRIC_RULES,
                    )

                    if mapped is not None:
                        output.append(
                            mapped
                        )

            next_token = response.get(
                "NextToken"
            )

            if not next_token:
                break

    return tuple(
        output
    )


async def collect_aws_metrics(
    adapter: AWSProviderAdapter,
    request: ProviderCollectionRequest,
) -> Sequence"""AWS metric collector plugin."""

    return await collect_cloudwatch_metrics(
        adapter,
        request,
    )


def register_aws_metric_collectors(
    adapter: AWSProviderAdapter,
) -> None:
    """Register CloudWatch collection."""

    adapter.register_collector(
        AWSCollectorRegistration(
            service="cloudwatch",
            phase=ProviderCollectionPhase.METRICS,
            domains=frozenset(
                {
                    NormalizationDomain.TELEMETRY,
                }
            ),
            collector=collect_aws_metrics,
        )
    )


__all__ = [
    "AWS_METRIC_RULES",
    "AWSMetricCollectionConfig",
    "collect_aws_metrics",
    "collect_cloudwatch_metrics",
    "discover_cloudwatch_metrics",
    "register_aws_metric_collectors",
]
