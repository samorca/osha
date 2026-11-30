"""
Canonical metric normalization for the OSHA cloud collector.

This module converts provider-native telemetry into provider-neutral
CloudMetric observations.

It centralizes:

- resource resolution
- canonical metric names
- metric type normalization
- values
- units
- timestamps
- counter start times
- monotonic semantics
- dimensions
- safe attributes
- unit conversion
- duplicate detection
- normalization warnings

Domain modules such as:

    compute/metrics.py
    database/metrics.py
    storage/metrics.py
    service/metrics.py

remain responsible for their domain-specific metric vocabularies.

This module provides the shared provider -> CloudMetric normalization layer.

Security boundary:

Metric dimensions and attributes must not contain:

- credentials
- passwords
- tokens
- client secrets
- authorization headers
- cookies
- message bodies
- request bodies
- customer payloads
"""

from __future__ import annotations

import math
import re
from collections import Counter
from collections.abc import Iterable, Mapping
from dataclasses import dataclass, field
from enum import Enum, StrEnum
from types import MappingProxyType
from typing import Any

from ..core.models import (
    CloudMetric,
    CloudResource,
    MetricType,
    ResourceRef,
)
from .context import (
    NormalizationContext,
    NormalizationInputKind,
    NormalizationWarning,
    NormalizationWarningCode,
)
from .values import (
    normalize_bool,
    normalize_datetime,
    normalize_float,
    normalize_safe_attributes,
    normalize_string,
    normalize_string_mapping,
)


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def _require_text(
    name: str,
    value: str,
) -> str:
    """Validate required non-empty text."""

    value = value.strip()

    if not value:
        raise ValueError(
            f"{name} must not be empty"
        )

    return value


def _optional_text(
    value: str | None,
) -> str | None:
    """Normalize optional text."""

    if value is None:
        return None

    value = value.strip()

    return (
        value
        if value
        else None
    )


def _freeze_mapping(
    values: Mapping[str, Any] | None,
) -> Mapping[str, Any]:
    """Return immutable mapping."""

    if not values:
        return MappingProxyType({})

    return MappingProxyType(
        dict(values)
    )


def _enum_member(
    enum_type: type[Enum],
    *names: str,
) -> Enum | None:
    """Return first available enum member."""

    for name in names:
        if hasattr(
            enum_type,
            name,
        ):
            return getattr(
                enum_type,
                name,
            )

    return None


def _default_metric_type() -> MetricType:
    """Return safe MetricType fallback."""

    member = _enum_member(
        MetricType,
        "GAUGE",
        "UNKNOWN",
    )

    if member is not None:
        return member

    return next(
        iter(
            MetricType
        )
    )


# ---------------------------------------------------------------------------
# Metric semantic
# ---------------------------------------------------------------------------

class MetricSemantic(StrEnum):
    """Provider-neutral metric semantic."""

    GAUGE = "gauge"

    COUNTER = "counter"

    UP_DOWN_COUNTER = "up_down_counter"

    HISTOGRAM = "histogram"

    SUMMARY = "summary"

    UNKNOWN = "unknown"


# ---------------------------------------------------------------------------
# Value semantic
# ---------------------------------------------------------------------------

class MetricValueSemantic(StrEnum):
    """Meaning of a numeric metric value."""

    RAW = "raw"

    COUNT = "count"

    RATE = "rate"

    RATIO = "ratio"

    PERCENT = "percent"

    BYTES = "bytes"

    BYTES_PER_SECOND = "bytes_per_second"

    SECONDS = "seconds"

    MILLISECONDS = "milliseconds"

    MICROSECONDS = "microseconds"

    NANOSECONDS = "nanoseconds"

    OPERATIONS_PER_SECOND = (
        "operations_per_second"
    )

    UNKNOWN = "unknown"


# ---------------------------------------------------------------------------
# Unit definitions
# ---------------------------------------------------------------------------

@dataclass(
    frozen=True,
    slots=True,
    kw_only=True,
)
class MetricUnitDefinition:
    """Canonical metric-unit definition."""

    canonical_unit: str

    semantic: MetricValueSemantic

    multiplier: float = 1.0

    offset: float = 0.0

    description: str | None = None

    def convert(
        self,
        value: float,
    ) -> float:
        """Convert provider value into canonical unit."""

        return (
            value
            * self.multiplier
            + self.offset
        )


METRIC_UNIT_DEFINITIONS: Mapping[
    str,
    MetricUnitDefinition,
] = MappingProxyType(
    {
        # dimensionless
        "1": MetricUnitDefinition(
            canonical_unit="1",
            semantic=(
                MetricValueSemantic.RATIO
            ),
        ),
        "ratio": MetricUnitDefinition(
            canonical_unit="1",
            semantic=(
                MetricValueSemantic.RATIO
            ),
        ),

        # percentages
        "%": MetricUnitDefinition(
            canonical_unit="%",
            semantic=(
                MetricValueSemantic.PERCENT
            ),
        ),
        "percent": MetricUnitDefinition(
            canonical_unit="%",
            semantic=(
                MetricValueSemantic.PERCENT
            ),
        ),
        "percentage": MetricUnitDefinition(
            canonical_unit="%",
            semantic=(
                MetricValueSemantic.PERCENT
            ),
        ),

        # count
        "count": MetricUnitDefinition
cat > src/collectors/cld/normalization/pipeline.py <<'PY'
"""
Collection-level normalization pipeline for the OSHA cloud collector.

The normalization pipeline coordinates:

1. resource normalization
2. relationship normalization
3. metric normalization
4. resource-reference resolution
5. duplicate suppression
6. unresolved-reference reporting
7. warning aggregation
8. collection-level normalization statistics

The processing order is important:

    provider records
          |
          v
      resources
          |
          v
    resource index
       /       \
      v         v
relationships metrics
      \         /
       v       v
    normalized
    collection

Relationships and metrics are normalized only after resources so provider-
native identifiers can be resolved to canonical ResourceRef objects.

The pipeline remains provider-neutral and contains no AWS, Azure, Google
Cloud, IBM Cloud, or OpenStack SDK dependencies.

Security boundary:

The pipeline must not retain credentials, secrets, tokens, passwords,
private keys, authorization headers, cookies, message bodies, request
payloads, or customer data.
"""

from __future__ import annotations

from collections import Counter
from collections.abc import (
    Iterable,
    Mapping,
)
from dataclasses import dataclass, field
from datetime import datetime, timezone
from enum import StrEnum
from types import MappingProxyType
from typing import Any

from ..core.models import (
    CloudMetric,
    CloudRelationship,
    CloudResource,
)
from .context import (
    NormalizationContext,
    NormalizationWarning,
    NormalizationWarningSeverity,
)
from .metrics import (
    MetricNormalizationBatch,
    MetricNormalizationInput,
    MetricNormalizer,
    MetricResourceIndex,
)
from .relationships import (
    RelationshipNormalizationBatch,
    RelationshipNormalizationInput,
    RelationshipNormalizer,
    RelationshipResourceIndex,
    UnresolvedRelationship,
)
from .resources import (
    ResourceNormalizationBatch,
    ResourceNormalizationInput,
    ResourceNormalizationResult,
    ResourceNormalizer,
)


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def utc_now() -> datetime:
    """Return timezone-aware UTC time."""

    return datetime.now(
        timezone.utc
    )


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
    """Return an immutable shallow mapping."""

    if not values:
        return MappingProxyType({})

    return MappingProxyType(
        dict(values)
    )


# ---------------------------------------------------------------------------
# Pipeline status
# ---------------------------------------------------------------------------

class NormalizationPipelineStatus(StrEnum):
    """Overall normalization pipeline status."""

    SUCCESS = "success"

    PARTIAL = "partial"

    FAILED = "failed"

    EMPTY = "empty"


# ---------------------------------------------------------------------------
# Stage
# ---------------------------------------------------------------------------

class NormalizationStage(StrEnum):
    """Normalization pipeline stage."""

    RESOURCES = "resources"

    RELATIONSHIPS = "relationships"

    METRICS = "metrics"


# ---------------------------------------------------------------------------
# Stage result
# ---------------------------------------------------------------------------

@dataclass(
    frozen=True,
    slots=True,
    kw_only=True,
)
class NormalizationStageSummary:
    """Summary for one normalization pipeline stage."""

    stage: NormalizationStage

    input_count: int

    output_count: int

    warning_count: int

    error_count: int

    unresolved_count: int = 0

    duplicate_count: int = 0

    def __post_init__(self) -> None:
        for name in (
            "input_count",
            "output_count",
            "warning_count",
            "error_count",
            "unresolved_count",
            "duplicate_count",
        ):
            if getattr(
                self,
                name,
            ) < 0:
                raise ValueError(
                    f"{name} must not be negative"
                )


# ---------------------------------------------------------------------------
# Pipeline input
# ---------------------------------------------------------------------------

@dataclass(
    frozen=True,
    slots=True,
    kw_only=True,
)
class NormalizationPipelineInput:
    """Raw normalized provider-adapter records for one collection pass."""

    resources: tuple[
        ResourceNormalizationInput,
        ...
    ] = ()

    relationships: tuple[
        RelationshipNormalizationInput,
        ...
    ] = ()

    metrics: tuple[
        MetricNormalizationInput,
        ...
    ] = ()

    additional_resources: tuple[
        CloudResource,
        ...
    ] = ()

    metadata: Mapping[str, Any] = field(
        default_factory=lambda: MappingProxyType({})
    )

    def __post_init__(self) -> None:
        for name in (
            "resources",
            "relationships",
            "metrics",
            "additional_resources",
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
            "metadata",
            _freeze_mapping(
                self.metadata
            ),
        )


# ---------------------------------------------------------------------------
# Complete normalization result
# ---------------------------------------------------------------------------

@dataclass(
    frozen=True,
    slots=True,
    kw_only=True,
)
class NormalizationPipelineResult:
    """Complete provider-neutral normalization output."""

    context: NormalizationContext

    resource_batch: ResourceNormalizationBatch

    relationship_batch: RelationshipNormalizationBatch

    metric_batch: MetricNormalizationBatch

    started_at: datetime

    completed_at: datetime

    status: NormalizationPipelineStatus

    metadata: Mapping[str, Any] = field(
        default_factory=lambda: MappingProxyType({})
    )

    def __post_init__(self) -> None:
        object.__setattr__(
            self,
            "started_at",
            _as_utc(
                "started_at",
                self.started_at,
            ),
        )

        object.__setattr__(
            self,
            "completed_at",
            _as_utc(
                "completed_at",
                self.completed_at,
            ),
        )

        if (
            self.completed_at
            < self.started_at
        ):
            raise ValueError(
                "completed_at must not be "
                "earlier than started_at"
            )

        object.__setattr__(
            self,
            "metadata",
            _freeze_mapping(
                self.metadata
            ),
        )

    # ------------------------------------------------------------------
    # Canonical outputs
    # ------------------------------------------------------------------

    @property
    def resources(
        self,
    ) -> tuple[
        CloudResource,
        ...
    ]:
        """Return normalized canonical resources."""

        return self.resource_batch.resources

    @property
    def relationships(
        self,
    ) -> tuple[
        CloudRelationship,
        ...
    ]:
        """Return normalized canonical relationships."""

        return (
            self.relationship_batch.relationships
        )

    @property
    def metrics(
        self,
    ) -> tuple[
        CloudMetric,
        ...
    ]:
        """Return normalized canonical metrics."""

        return self.metric_batch.metrics

    @property
    def unresolved_relationships(
        self,
    ) -> tuple[
        UnresolvedRelationship,
        ...
    ]:
        """Return unresolved relationship records."""

        return (
            self.relationship_batch.unresolved
        )

    @property
    def unresolved_metric_resource_ids(
        self,
    ) -> tuple[
        str,
        ...
    ]:
        """Return unresolved metric resource identifiers."""

        return (
            self.metric_batch.unresolved_resource_ids
        )

    # ------------------------------------------------------------------
    # Warning aggregation
    # ------------------------------------------------------------------

    @property
    def warnings(
        self,
    ) -> tuple[
        NormalizationWarning,
        ...
    ]:
        """Return deduplicated warnings from all normalization stages."""

        warnings: list[
            NormalizationWarning
        ] = []

        seen: set[
            tuple[
                str,
                str,
                str | None,
                str | None,
            ]
        ] = set()

        for collection in (
            self.resource_batch.warnings,
            self.relationship_batch.warnings,
            self.metric_batch.warnings,
        ):
            for warning in collection:
                key = (
                    warning.code.value,
                    warning.message,
                    warning.field,
                    warning.resource_id,
                )

                if key in seen:
                    continue

                seen.add(
                    key
                )

                warnings.append(
                    warning
                )

        return tuple(
            warnings
        )

    @property
    def error_count(
        self,
    ) -> int:
        """Return number of ERROR-severity normalization warnings."""

        return sum(
            1
            for warning
            in self.warnings
            if (
                warning.severity
                == NormalizationWarningSeverity.ERROR
            )
        )

    @property
    def duration_seconds(
        self,
    ) -> float:
        """Return normalization wall-clock duration."""

        return (
            self.completed_at
            - self.started_at
        ).total_seconds()

    # ------------------------------------------------------------------
    # Stage summaries
    # ------------------------------------------------------------------

    def stages(
        self,
    ) -> tuple[
        NormalizationStageSummary,
        ...
    ]:
        """Return pipeline stage summaries."""

        resource_errors = sum(
            1
            for warning
            in self.resource_batch.warnings
            if (
                warning.severity
                == NormalizationWarningSeverity.ERROR
            )
        )

        relationship_errors = sum(
            1
            for warning
            in self.relationship_batch.warnings
            if (
                warning.severity
                == NormalizationWarningSeverity.ERROR
            )
        )

        metric_errors = sum(
            1
            for warning
            in self.metric_batch.warnings
            if (
                warning.severity
                == NormalizationWarningSeverity.ERROR
            )
        )

        return (
            NormalizationStageSummary(
                stage=(
                    NormalizationStage.RESOURCES
                ),
                input_count=(
                    len(
                        self.resource_batch.results
                    )
                ),
                output_count=(
                    len(
                        self.resource_batch.resources
                    )
                ),
                warning_count=(
                    len(
                        self.resource_batch.warnings
                    )
                ),
                error_count=(
                    resource_errors
                ),
            ),
            NormalizationStageSummary(
                stage=(
                    NormalizationStage.RELATIONSHIPS
                ),
                input_count=(
                    len(
                        self.relationship_batch.results
                    )
                ),
                output_count=(
                    len(
                        self.relationship_batch.relationships
                    )
                ),
                warning_count=(
                    len(
                        self.relationship_batch.warnings
                    )
                ),
                error_count=(
                    relationship_errors
                ),
                unresolved_count=(
                    len(
                        self.relationship_batch.unresolved
                    )
                ),
                duplicate_count=(
                    self.relationship_batch.duplicates
                ),
            ),
            NormalizationStageSummary(
                stage=(
                    NormalizationStage.METRICS
                ),
                input_count=(
                    len(
                        self.metric_batch.results
                    )
                ),
                output_count=(
                    len(
                        self.metric_batch.metrics
                    )
                ),
                warning_count=(
                    len(
                        self.metric_batch.warnings
                    )
                ),
                error_count=(
                    metric_errors
                ),
                unresolved_count=(
                    len(
                        self.metric_batch.unresolved_resource_ids
                    )
                ),
                duplicate_count=(
                    self.metric_batch.duplicate_count
                ),
            ),
        )

    # ------------------------------------------------------------------
    # Summary
    # ------------------------------------------------------------------

    def summary(
        self,
    ) -> dict[str, Any]:
        """Return API/logging-friendly pipeline summary."""

        warning_codes = Counter(
            warning.code.value
            for warning
            in self.warnings
        )

        warning_severity = Counter(
            warning.severity.value
            for warning
            in self.warnings
        )

        return {
            "status": (
                self.status.value
            ),
            "collection_id": (
                self.context.collection_id
            ),
            "provider": (
                self.context.provider.value
            ),
            "platform": (
                self.context.platform
            ),
            "account_id": (
                self.context.account_id
            ),
            "region": (
                self.context.region
            ),
            "resource_count": (
                len(
                    self.resources
                )
            ),
            "relationship_count": (
                len(
                    self.relationships
                )
            ),
            "metric_count": (
                len(
                    self.metrics
                )
            ),
            "unresolved_relationship_count": (
                len(
                    self.unresolved_relationships
                )
            ),
            "unresolved_metric_resource_count": (
                len(
                    self.unresolved_metric_resource_ids
                )
            ),
            "warning_count": (
                len(
                    self.warnings
                )
            ),
            "error_count": (
                self.error_count
            ),
            "by_warning_code": dict(
                sorted(
                    warning_codes.items()
                )
            ),
            "by_warning_severity": dict(
                sorted(
                    warning_severity.items()
                )
            ),
            "duration_seconds": (
                self.duration_seconds
            ),
            "started_at": (
                self.started_at.isoformat()
            ),
            "completed_at": (
                self.completed_at.isoformat()
            ),
            "stages": [
                {
                    "stage": (
                        stage.stage.value
                    ),
                    "input_count": (
                        stage.input_count
                    ),
                    "output_count": (
                        stage.output_count
                    ),
                    "warning_count": (
                        stage.warning_count
                    ),
                    "error_count": (
                        stage.error_count
                    ),
                    "unresolved_count": (
                        stage.unresolved_count
                    ),
                    "duplicate_count": (
                        stage.duplicate_count
                    ),
                }
                for stage
                in self.stages()
            ],
        }


# ---------------------------------------------------------------------------
# Pipeline policy
# ---------------------------------------------------------------------------

@dataclass(
    frozen=True,
    slots=True,
    kw_only=True,
)
class NormalizationPipelinePolicy:
    """Behavior of the collection normalization pipeline."""

    allow_partial_results: bool = True

    fail_on_error_warning: bool = False

    require_resource_for_relationship: bool = True

    require_resource_for_metric: bool = True

    include_additional_resources_in_output: bool = False


# ---------------------------------------------------------------------------
# Pipeline
# ---------------------------------------------------------------------------

class NormalizationPipeline:
    """Run collection-level provider normalization."""

    __slots__ = (
        "_context",
        "_policy",
    )

    def __init__(
        self,
        context: NormalizationContext,
        *,
        policy: NormalizationPipelinePolicy | None = None,
    ) -> None:
        self._context = context

        self._policy = (
            policy
            or NormalizationPipelinePolicy()
        )

    @property
    def context(
        self,
    ) -> NormalizationContext:
        """Return root collection context."""

        return self._context

    @property
    def policy(
        self,
    ) -> NormalizationPipelinePolicy:
        """Return active normalization policy."""

        return self._policy

    # ------------------------------------------------------------------
    # Run
    # ------------------------------------------------------------------

    def run(
        self,
        value: NormalizationPipelineInput,
    ) -> NormalizationPipelineResult:
        """Run full resource -> relationship -> metric normalization."""

        started_at = (
            utc_now()
        )

        # --------------------------------------------------------------
        # Stage 1: resources
        # --------------------------------------------------------------

        resource_normalizer = (
            ResourceNormalizer(
                self._context
            )
        )

        resource_results: list[
            ResourceNormalizationResult
        ] = []

        for resource_input in (
            value.resources
        ):
            resource_results.append(
                resource_normalizer.normalize(
                    resource_input
                )
            )

        resource_batch = (
            ResourceNormalizationBatch(
                results=tuple(
                    resource_results
                ),
                context=(
                    resource_normalizer.context
                ),
            )
        )

        canonical_resources = list(
            resource_batch.resources
        )

        resolution_resources = [
            *canonical_resources,
            *value.additional_resources,
        ]

        # --------------------------------------------------------------
        # Stage 2: relationships
        # --------------------------------------------------------------

        relationship_index = (
            RelationshipResourceIndex(
                resolution_resources
            )
        )

        relationship_normalizer = (
            RelationshipNormalizer(
                self._context,
                index=relationship_index,
            )
        )

        relationship_results = tuple(
            relationship_normalizer.normalize(
                relationship_input
            )
            for relationship_input
            in value.relationships
        )

        relationship_batch = (
            RelationshipNormalizationBatch(
                results=(
                    relationship_results
                ),
                context=(
                    relationship_normalizer.context
                ),
            )
        )

        # --------------------------------------------------------------
        # Stage 3: metrics
        # --------------------------------------------------------------

        metric_index = (
            MetricResourceIndex(
                resolution_resources
            )
        )

        metric_normalizer = (
            MetricNormalizer(
                self._context,
                index=metric_index,
            )
        )

        metric_results = tuple(
            metric_normalizer.normalize(
                metric_input
            )
            for metric_input
            in value.metrics
        )

        metric_batch = (
            MetricNormalizationBatch(
                results=(
                    metric_results
                ),
                context=(
                    metric_normalizer.context
                ),
            )
        )

        completed_at = (
            utc_now()
        )

        status = (
            self._status(
                resource_batch,
                relationship_batch,
                metric_batch,
            )
        )

        metadata = dict(
            value.metadata
        )

        metadata.update(
            {
                "additional_resource_count": (
                    len(
                        value.additional_resources
                    )
                ),
            }
        )

        result = (
            NormalizationPipelineResult(
                context=(
                    self._context
                ),
                resource_batch=(
                    resource_batch
                ),
                relationship_batch=(
                    relationship_batch
                ),
                metric_batch=(
                    metric_batch
                ),
                started_at=(
                    started_at
                ),
                completed_at=(
                    completed_at
                ),
                status=status,
                metadata=metadata,
            )
        )

        if (
            status
            == NormalizationPipelineStatus.FAILED
            and not self._policy.allow_partial_results
        ):
            raise RuntimeError(
                "normalization pipeline failed "
                "and partial results are disabled"
            )

        return result

    # ------------------------------------------------------------------
    # Status
    # ------------------------------------------------------------------

    def _status(
        self,
        resources: ResourceNormalizationBatch,
        relationships: RelationshipNormalizationBatch,
        metrics: MetricNormalizationBatch,
    ) -> NormalizationPipelineStatus:
        """Determine overall pipeline status."""

        input_count = (
            len(
                resources.results
            )
            + len(
                relationships.results
            )
            + len(
                metrics.results
            )
        )

        if input_count == 0:
            return (
                NormalizationPipelineStatus.EMPTY
            )

        warnings = (
            *resources.warnings,
            *relationships.warnings,
            *metrics.warnings,
        )

        errors = tuple(
            warning
            for warning
            in warnings
            if (
                warning.severity
                == NormalizationWarningSeverity.ERROR
            )
        )

        if (
            errors
            and self._policy.fail_on_error_warning
        ):
            return (
                NormalizationPipelineStatus.FAILED
            )

        unresolved = (
            bool(
                relationships.unresolved
            )
            or bool(
                metrics.unresolved_resource_ids
            )
        )

        suppressed = (
            relationships.duplicates > 0
            or metrics.duplicate_count > 0
        )

        if (
            errors
            or unresolved
            or suppressed
            or warnings
        ):
            return (
                NormalizationPipelineStatus.PARTIAL
            )

        return (
            NormalizationPipelineStatus.SUCCESS
        )


# ---------------------------------------------------------------------------
# Convenience function
# ---------------------------------------------------------------------------

def normalize_collection(
    context: NormalizationContext,
    *,
    resources: Iterable[
        ResourceNormalizationInput
    ] = (),
    relationships: Iterable[
        RelationshipNormalizationInput
    ] = (),
    metrics: Iterable[
        MetricNormalizationInput
    ] = (),
    additional_resources: Iterable[
        CloudResource
    ] = (),
    metadata: Mapping[str, Any] | None = None,
    policy: NormalizationPipelinePolicy | None = None,
) -> NormalizationPipelineResult:
    """Normalize one complete provider collection."""

    return NormalizationPipeline(
        context,
        policy=policy,
    ).run(
        NormalizationPipelineInput(
            resources=tuple(
                resources
            ),
            relationships=tuple(
                relationships
            ),
            metrics=tuple(
                metrics
            ),
            additional_resources=tuple(
                additional_resources
            ),
            metadata=(
                metadata
                or {}
            ),
        )
    )


# ---------------------------------------------------------------------------
# Dashboard representation
# ---------------------------------------------------------------------------

def normalization_pipeline_data(
    result: NormalizationPipelineResult,
) -> dict[str, Any]:
    """Return safe normalization data for API/diagnostic output."""

    return {
        "summary": (
            result.summary()
        ),
        "unresolved_relationships": [
            {
                "source_identifier": (
                    item.source_identifier
                ),
                "target_identifier": (
                    item.target_identifier
                ),
                "semantic": (
                    item.semantic.value
                ),
                "reason": (
                    item.reason
                ),
                "source_state": (
                    item.source_state.value
                ),
                "target_state": (
                    item.target_state.value
                ),
            }
            for item
            in result.unresolved_relationships
        ],
        "unresolved_metric_resource_ids": list(
            result.unresolved_metric_resource_ids
        ),
        "warnings": [
            {
                "code": (
                    warning.code.value
                ),
                "severity": (
                    warning.severity.value
                ),
                "message": (
                    warning.message
                ),
                "field": (
                    warning.field
                ),
                "resource_id": (
                    warning.resource_id
                ),
                "attributes": dict(
                    warning.attributes
                ),
            }
            for warning
            in result.warnings
        ],
    }


# ---------------------------------------------------------------------------
# Public API
# ---------------------------------------------------------------------------

__all__ = [
    "NormalizationPipeline",
    "NormalizationPipelineInput",
    "NormalizationPipelinePolicy",
    "NormalizationPipelineResult",
    "NormalizationPipelineStatus",
    "NormalizationStage",
    "NormalizationStageSummary",
    "normalization_pipeline_data",
    "normalize_collection",
]
