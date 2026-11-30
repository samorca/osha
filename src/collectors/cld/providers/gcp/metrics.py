"""
Google Cloud Monitoring metric mappings.

The concrete Google Cloud adapter is responsible for retrieving TimeSeries
records. This module maps those native observations to canonical metrics.

Inventory-derived metrics must remain in telemetry/derived_metrics.py.
"""

from __future__ import annotations

from ...normalization.metrics import MetricSemantic
from ..metric_rules import (
    MetricValueTransform,
    ProviderMetricMappingRule,
    ProviderMetricRuleRegistry,
)


GCP_METRIC_RULES = ProviderMetricRuleRegistry(
    (
        ProviderMetricMappingRule(
            provider="gcp",
            namespace="compute.googleapis.com",
            provider_name=(
                "instance/cpu/utilization"
            ),
            canonical_name=(
                "compute.cpu.utilization"
            ),
            canonical_unit="%",
            metric_type=MetricSemantic.GAUGE,
            resource_dimension="instance_id",
            transform=(
                MetricValueTransform.FRACTION_TO_PERCENT
            ),
        ),
        ProviderMetricMappingRule(
            provider="gcp",
            namespace="compute.googleapis.com",
            provider_name=(
                "instance/network/received_bytes_count"
            ),
            canonical_name=(
                "compute.network.received"
            ),
            canonical_unit="By",
            metric_type=MetricSemantic.COUNTER,
            resource_dimension="instance_id",
            monotonic=True,
        ),
        ProviderMetricMappingRule(
            provider="gcp",
            namespace="compute.googleapis.com",
            provider_name=(
                "instance/network/sent_bytes_count"
            ),
            canonical_name=(
                "compute.network.sent"
            ),
            canonical_unit="By",
            metric_type=MetricSemantic.COUNTER,
            resource_dimension="instance_id",
            monotonic=True,
        ),
        ProviderMetricMappingRule(
            provider="gcp",
            namespace="cloudsql.googleapis.com",
            provider_name=(
                "database/cpu/utilization"
            ),
            canonical_name=(
                "database.cpu.utilization"
            ),
            canonical_unit="%",
            metric_type=MetricSemantic.GAUGE,
            resource_dimension="database_id",
            transform=(
                MetricValueTransform.FRACTION_TO_PERCENT
            ),
        ),
        ProviderMetricMappingRule(
            provider="gcp",
            namespace="cloudsql.googleapis.com",
            provider_name=(
                "database/network/connections"
            ),
            canonical_name=(
                "database.connections"
            ),
            canonical_unit="{connection}",
            metric_type=MetricSemantic.GAUGE,
            resource_dimension="database_id",
        ),
        ProviderMetricMappingRule(
            provider="gcp",
            namespace="run.googleapis.com",
            provider_name=(
                "request_count"
            ),
            canonical_name=(
                "service.requests"
            ),
            canonical_unit="{request}",
            metric_type=MetricSemantic.COUNTER,
            resource_dimension="service_name",
            monotonic=True,
        ),
        ProviderMetricMappingRule(
            provider="gcp",
            namespace="run.googleapis.com",
            provider_name=(
                "request_latencies"
            ),
            canonical_name=(
                "service.response.duration"
            ),
            canonical_unit="s",
            metric_type=MetricSemantic.HISTOGRAM,
            resource_dimension="service_name",
        ),
    )
)


__all__ = [
    "GCP_METRIC_RULES",
]
