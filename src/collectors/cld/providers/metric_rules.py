"""
Shared provider metric-mapping contracts.

Provider adapters use these definitions to translate native monitoring
descriptors and observations into MetricNormalizationInput records.

This module does not call AWS CloudWatch, Google Cloud Monitoring, IBM Cloud
Monitoring, or another provider API.

Boundary rules:

- provider modules collect native observations
- mapping rules translate provider names to canonical names
- normalization validates canonical numeric observations
- telemetry/derived_metrics.py generates metrics from canonical inventory
- provider adapters must not claim derived metrics came from the provider
"""

from __future__ import annotations

import math
import re
from collections.abc import Callable, Mapping
from dataclasses import dataclass, field
from enum import StrEnum
from types import MappingProxyType
from typing import Any

from ..normalization.metrics import (
    MetricNormalizationInput,
    MetricSemantic,
)


class MetricProvenance(StrEnum):
    """Origin of a metric observation."""

    PROVIDER = "provider"

    DERIVED = "derived"

    COLLECTOR = "collector"


class MetricValueTransform(StrEnum):
    """Safe numeric transformation applied before normalization."""

    IDENTITY = "identity"

    FRACTION_TO_PERCENT = "fraction_to_percent"

    PERCENT_TO_FRACTION = "percent_to_fraction"

    MILLISECONDS_TO_SECONDS = "milliseconds_to_seconds"

    MICROSECONDS_TO_SECONDS = "microseconds_to_seconds"

    NANOSECONDS_TO_SECONDS = "nanoseconds_to_seconds"

    KILOBYTES_TO_BYTES = "kilobytes_to_bytes"

    MEGABYTES_TO_BYTES = "megabytes_to_bytes"

    GIGABYTES_TO_BYTES = "gigabytes_to_bytes"

    KIBIBYTES_TO_BYTES = "kibibytes_to_bytes"

    MEBIBYTES_TO_BYTES = "mebibytes_to_bytes"

    GIBIBYTES_TO_BYTES = "gibibytes_to_bytes"


@dataclass(
    frozen=True,
    slots=True,
    kw_only=True,
)
class ProviderMetricDescriptor:
    """Provider-native metric descriptor."""

    provider: str

    namespace: str

    name: str

    unit: str | None = None

    metric_type: str | None = None

    dimensions: Mapping[str, str] = field(
        default_factory=lambda: MappingProxyType({})
    )

    attributes: Mapping[str, Any] = field(
        default_factory=lambda: MappingProxyType({})
    )

    def __post_init__(self) -> None:
        for field_name in (
            "provider",
            "namespace",
            "name",
        ):
            value = getattr(
                self,
                field_name,
            ).strip()

            if not value:
                raise ValueError(
                    f"{field_name} must not be empty"
                )

            object.__setattr__(
                self,
                field_name,
                value,
            )

        object.__setattr__(
            self,
            "dimensions",
            MappingProxyType(
                dict(
                    self.dimensions
                )
            ),
        )

        object.__setattr__(
            self,
            "attributes",
            MappingProxyType(
                dict(
                    self.attributes
                )
            ),
        )


@dataclass(
    frozen=True,
    slots=True,
    kw_only=True,
)
class ProviderMetricObservation:
    """One provider-native numeric metric observation."""

    descriptor: ProviderMetricDescriptor

    value: Any

    timestamp: Any

    start_time: Any = None

    resource_id: str | None = None

    observed_unit: str | None = None

    attributes: Mapping[str, Any] = field(
        default_factory=lambda: MappingProxyType({})
    )

    def __post_init__(self) -> None:
        object.__setattr__(
            self,
            "resource_id",
            (
                self.resource_id.strip()
                if (
                    self.resource_id
                    and self.resource_id.strip()
                )
                else None
            ),
        )

        object.__setattr__(
            self,
            "attributes",
            MappingProxyType(
                dict(
                    self.attributes
                )
            ),
        )


@dataclass(
    frozen=True,
    slots=True,
    kw_only=True,
)
class ProviderMetricMappingRule:
    """Translate a provider metric into a canonical metric."""

    provider: str

    namespace: str

    provider_name: str

    canonical_name: str

    canonical_unit: str

    metric_type: MetricSemantic = (
        MetricSemantic.GAUGE
    )

    resource_dimension: str | None = None

    required_dimensions: frozenset[str] = field(
        default_factory=frozenset
    )

    dimension_renames: Mapping[str, str] = field(
        default_factory=lambda: MappingProxyType({})
    )

    transform: MetricValueTransform = (
        MetricValueTransform.IDENTITY
    )

    monotonic: bool | None = None

    enabled: bool = True

    attributes: Mapping[str, Any] = field(
        default_factory=lambda: MappingProxyType({})
    )

    def __post_init__(self) -> None:
        for field_name in (
            "provider",
            "namespace",
            "provider_name",
            "canonical_name",
            "canonical_unit",
        ):
            value = getattr(
                self,
                field_name,
            ).strip()

            if not value:
                raise ValueError(
                    f"{field_name} must not be empty"
                )

            object.__setattr__(
                self,
                field_name,
                value,
            )

        object.__setattr__(
            self,
            "required_dimensions",
            frozenset(
                self.required_dimensions
            ),
        )

        object.__setattr__(
            self,
            "dimension_renames",
            MappingProxyType(
                dict(
                    self.dimension_renames
                )
            ),
        )

        object.__setattr__(
            self,
            "attributes",
            MappingProxyType(
                dict(
                    self.attributes
                )
            ),
        )

    def matches(
        self,
        descriptor: ProviderMetricDescriptor,
    ) -> bool:
        """Return whether this rule applies to the descriptor."""

        if not self.enabled:
            return False

        if (
            descriptor.provider.lower()
            != self.provider.lower()
        ):
            return False

        if (
            descriptor.namespace.lower()
            != self.namespace.lower()
        ):
            return False

        if (
            descriptor.name.lower()
            != self.provider_name.lower()
        ):
            return False

        return self.required_dimensions.issubset(
            descriptor.dimensions
        )


class ProviderMetricRuleRegistry:
    """Provider metric-rule registry."""

    __slots__ = (
        "_rules",
    )

    def __init__(
        self,
        rules: tuple[
            ProviderMetricMappingRule,
            ...
        ] = (),
    ) -> None:
        self._rules: dict[
            tuple[str, str, str],
            ProviderMetricMappingRule,
        ] = {}

        for rule in rules:
            self.register(
                rule
            )

    def register(
        self,
        rule: ProviderMetricMappingRule,
        *,
        replace: bool = False,
    ) -> None:
        """Register one mapping rule."""

        key = (
            rule.provider.lower(),
            rule.namespace.lower(),
            rule.provider_name.lower(),
        )

        if (
            key in self._rules
            and not replace
        ):
            raise ValueError(
                "metric mapping rule already registered: "
                + "/".join(
                    key
                )
            )

        self._rules[
            key
        ] = rule

    def resolve(
        self,
        descriptor: ProviderMetricDescriptor,
    ) -> ProviderMetricMappingRule | None:
        """Resolve a mapping rule."""

        key = (
            descriptor.provider.lower(),
            descriptor.namespace.lower(),
            descriptor.name.lower(),
        )

        rule = self._rules.get(
            key
        )

        if (
            rule is None
            or not rule.matches(
                descriptor
            )
        ):
            return None

        return rule

    def rules_for_provider(
        self,
        provider: str,
    ) -> tuple[
        ProviderMetricMappingRule,
        ...
    ]:
        """Return provider mapping rules."""

        normalized = provider.lower()

        return tuple(
            sorted(
                (
                    rule
                    for rule
                    in self._rules.values()
                    if rule.provider.lower()
                    == normalized
                ),
                key=lambda rule: (
                    rule.namespace,
                    rule.provider_name,
                ),
            )
        )


def transform_metric_value(
    value: Any,
    transform: MetricValueTransform,
) -> float | None:
    """Apply one safe numeric transformation."""

    try:
        numeric = float(
            value
        )

    except (
        TypeError,
        ValueError,
    ):
        return None

    if not math.isfinite(
        numeric
    ):
        return None

    multipliers = {
        MetricValueTransform.IDENTITY:
            1.0,
        MetricValueTransform.FRACTION_TO_PERCENT:
            100.0,
        MetricValueTransform.PERCENT_TO_FRACTION:
            0.01,
        MetricValueTransform.MILLISECONDS_TO_SECONDS:
            0.001,
        MetricValueTransform.MICROSECONDS_TO_SECONDS:
            0.000001,
        MetricValueTransform.NANOSECONDS_TO_SECONDS:
            0.000000001,
        MetricValueTransform.KILOBYTES_TO_BYTES:
            1000.0,
        MetricValueTransform.MEGABYTES_TO_BYTES:
            1000.0 ** 2,
        MetricValueTransform.GIGABYTES_TO_BYTES:
            1000.0 ** 3,
        MetricValueTransform.KIBIBYTES_TO_BYTES:
            1024.0,
        MetricValueTransform.MEBIBYTES_TO_BYTES:
            1024.0 ** 2,
        MetricValueTransform.GIBIBYTES_TO_BYTES:
            1024.0 ** 3,
    }

    return numeric * multipliers[
        transform
    ]


def map_provider_observation(
    observation: ProviderMetricObservation,
    registry: ProviderMetricRuleRegistry,
) -> MetricNormalizationInput | None:
    """Map one provider observation to canonical metric input."""

    rule = registry.resolve(
        observation.descriptor
    )

    if rule is None:
        return None

    value = transform_metric_value(
        observation.value,
        rule.transform,
    )

    if value is None:
        return None

    dimensions = {
        rule.dimension_renames.get(
            key,
            key,
        ): item
        for key, item
        in observation.descriptor.dimensions.items()
    }

    resource_id = (
        observation.resource_id
    )

    if (
        resource_id is None
        and rule.resource_dimension
        is not None
    ):
        resource_id = (
            observation.descriptor.dimensions.get(
                rule.resource_dimension
            )
        )

    if resource_id is None:
        return None

    return MetricNormalizationInput(
        resource_id=resource_id,
        name=rule.canonical_name,
        value=value,
        unit=rule.canonical_unit,
        metric_type=rule.metric_type,
        timestamp=(
            observation.timestamp
        ),
        start_time=(
            observation.start_time
        ),
        monotonic=(
            rule.monotonic
        ),
        dimensions=dimensions,
        attributes={
            **dict(
                rule.attributes
            ),
            **dict(
                observation.attributes
            ),
            "metric.source": (
                MetricProvenance.PROVIDER.value
            ),
            "provider.metric.provider": (
                observation.descriptor.provider
            ),
            "provider.metric.namespace": (
                observation.descriptor.namespace
            ),
            "provider.metric.name": (
                observation.descriptor.name
            ),
            "provider.metric.original_unit": (
                observation.observed_unit
                or observation.descriptor.unit
            ),
        },
        provider_metric_name=(
            observation.descriptor.name
        ),
    )


def safe_metric_identifier(
    value: str,
) -> str:
    """Create a stable identifier suitable for provider query IDs."""

    normalized = re.sub(
        r"[^a-zA-Z0-9_]+",
        "_",
        value,
    ).strip(
        "_"
    )

    if not normalized:
        normalized = "metric"

    if normalized[0].isdigit():
        normalized = (
            "m_"
            + normalized
        )

    return normalized.lower()


__all__ = [
    "MetricProvenance",
    "MetricValueTransform",
    "ProviderMetricDescriptor",
    "ProviderMetricMappingRule",
    "ProviderMetricObservation",
    "ProviderMetricRuleRegistry",
    "map_provider_observation",
    "safe_metric_identifier",
    "transform_metric_value",
]
