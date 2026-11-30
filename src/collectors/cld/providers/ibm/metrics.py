"""
IBM Cloud Monitoring metric mappings.

The IBM Cloud adapter retrieves provider observations and passes them through
these rules. It must not turn arbitrary resource identifiers or configuration
fields into metrics.
"""

from __future__ import annotations

from ...normalization.metrics import MetricSemantic
from ..metric_rules import (
    MetricValueTransform,
    ProviderMetricMappingRule,
    ProviderMetricRuleRegistry,
)


IBM_METRIC_RULES = ProviderMetricRuleRegistry(
    (
        ProviderMetricMappingRule(
            provider="ibm",
            namespace="ibm_is",
            provider_name="instance_cpu_usage",
            canonical_name=(
                "compute.cpu.utilization"
            ),
            canonical_unit="%",
            metric_type=MetricSemantic.GAUGE,
            resource_dimension="instance_id",
        ),
        ProviderMetricMappingRule(
            provider="ibm",
            namespace="ibm_is",
            provider_name=(
                "instance_network_in_bytes"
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
            provider="ibm",
            namespace="ibm_is",
            provider_name=(
                "instance_network_out_bytes"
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
            provider="ibm",
            namespace="ibm_databases",
            provider_name="cpu_usage",
            canonical_name=(
                "database.cpu.utilization"
            ),
            canonical_unit="%",
            metric_type=MetricSemantic.GAUGE,
            resource_dimension="deployment_id",
        ),
        ProviderMetricMappingRule(
            provider="ibm",
            namespace="ibm_databases",
            provider_name="connections",
            canonical_name=(
                "database.connections"
            ),
            canonical_unit="{connection}",
            metric_type=MetricSemantic.GAUGE,
            resource_dimension="deployment_id",
        ),
        ProviderMetricMappingRule(
            provider="ibm",
            namespace="ibm_code_engine",
            provider_name="request_count",
            canonical_name=(
                "service.requests"
            ),
            canonical_unit="{request}",
            metric_type=MetricSemantic.COUNTER,
            resource_dimension="application_id",
            monotonic=True,
        ),
    )
)


__all__ = [
    "IBM_METRIC_RULES",
]
