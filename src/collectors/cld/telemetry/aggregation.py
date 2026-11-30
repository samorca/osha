"""
Provider-neutral telemetry aggregation for the OSHA multi-cloud monitor.

Aggregation converts canonical telemetry observations into bounded analytical
rollups.

Supported inputs:

- canonical metrics
- canonical logs
- canonical spans
- canonical traces
- canonical events
- telemetry correlations

Supported groupings:

- collection-wide
- resource
- provider
- service
- resource kind
- configurable additional dimensions

Supported summaries:

Metrics:
    count
    sum
    minimum
    maximum
    mean
    latest
    p50
    p95
    p99

Logs:
    total
    errors
    warnings
    severity counts

Spans:
    total
    errors
    error rate
    duration minimum
    duration maximum
    duration mean
    duration p50
    duration p95
    duration p99

Traces:
    total
    error traces

Events:
    total
    failures
    outcome counts
    category counts

Correlations:
    total
    correlation-type counts

Boundary:

Aggregation does not change provenance and does not emit provider-native
metrics. It creates analytical rollups referencing canonical telemetry.

Derived MetricNormalizationInput records remain the responsibility of
telemetry/derived_metrics.py.
"""

from __future__ import annotations

import math
from bisect import insort
from collections import Counter, defaultdict
from collections.abc import (
    Iterable,
    Mapping,
    Sequence,
)
from dataclasses import dataclass, field
from datetime import (
    datetime,
    timedelta,
    timezone,
)
from enum import StrEnum
from types import MappingProxyType
from typing import Any

from ..normalization.pipeline import (
    NormalizationPipelineResult,
)
from .models import (
    TelemetryCorrelation,
    TelemetryWindow,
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
    value: Any,
) -> datetime | None:
    """Return a timezone-aware UTC datetime."""

    if not isinstance(
        value,
        datetime,
    ):
        return None

    if (
        value.tzinfo is None
        or value.utcoffset() is None
    ):
        return None

    return value.astimezone(
        timezone.utc
    )


def _optional_text(
    value: Any,
) -> str | None:
    """Normalize optional enum or text value."""

    if value is None:
        return None

    raw = getattr(
        value,
        "value",
        value,
    )

    text = str(
        raw
    ).strip()

    return text if text else None


def _get(
    value: Any,
    name: str,
    default: Any = None,
) -> Any:
    """Read an attribute or mapping item."""

    if isinstance(
        value,
        Mapping,
    ):
        return value.get(
            name,
            default,
        )

    return getattr(
        value,
        name,
        default,
    )


def _first(
    value: Any,
    names: Iterable[str],
) -> Any:
    """Return first non-None field."""

    for name in names:
        item = _get(
            value,
            name,
        )

        if item is not None:
            return item

    return None


def _mapping(
    value: Any,
) -> Mapping[str, Any]:
    """Return value as a mapping when possible."""

    return (
        value
        if isinstance(
            value,
            Mapping,
        )
        else {}
    )


def _freeze_mapping(
    value: Mapping[str, Any] | None,
) -> Mapping[str, Any]:
    """Return immutable shallow mapping."""

    return MappingProxyType(
        dict(
            value
            or {}
        )
    )


def _timestamp(
    value: Any,
) -> datetime | None:
    """Resolve observation timestamp."""

    return _as_utc(
        _first(
            value,
            (
                "timestamp",
                "time",
                "observed_at",
                "observed_timestamp",
                "start_time",
                "event_time",
                "created_at",
            ),
        )
    )


def _end_timestamp(
    value: Any,
) -> datetime | None:
    """Resolve observation end timestamp."""

    return _as_utc(
        _first(
            value,
            (
                "end_time",
                "completed_at",
                "timestamp",
                "time",
            ),
        )
    )


def _resource(
    value: Any,
) -> Any:
    """Return attached canonical resource."""

    return _get(
        value,
        "resource",
    )


def _resource_id(
    value: Any,
) -> str | None:
    """Resolve canonical resource ID."""

    direct = _optional_text(
        _first(
            value,
            (
                "resource_id",
                "canonical_resource_id",
            ),
        )
    )

    if direct is not None:
        return direct

    resource = _resource(
        value
    )

    if resource is None:
        return None

    return _optional_text(
        _first(
            resource,
            (
                "resource_id",
                "canonical_resource_id",
            ),
        )
    )


def _provider(
    value: Any,
) -> str:
    """Resolve cloud provider."""

    direct = _optional_text(
        _get(
            value,
            "provider",
        )
    )

    if direct is not None:
        return direct.lower()

    resource = _resource(
        value
    )

    if resource is not None:
        result = _optional_text(
            _get(
                resource,
                "provider",
            )
        )

        if result is not None:
            return result.lower()

    attributes = _mapping(
        _get(
            value,
            "attributes",
        )
    )

    return (
        _optional_text(
            attributes.get(
                "cloud.provider"
            )
            or attributes.get(
                "provider"
            )
        )
        or "unknown"
    ).lower()


def _service(
    value: Any,
) -> str:
    """Resolve logical/provider service."""

    for candidate in (
        _get(
            value,
            "service",
        ),
        _get(
            value,
            "service_name",
        ),
    ):
        result = _optional_text(
            candidate
        )

        if result is not None:
            return result.lower()

    attributes = _mapping(
        _get(
            value,
            "attributes",
        )
    )

    for name in (
        "service.name",
        "cloud.service",
        "aws.service",
        "gcp.service",
        "ibm.service",
    ):
        result = _optional_text(
            attributes.get(
                name
            )
        )

        if result is not None:
            return result.lower()

    resource = _resource(
        value
    )

    if resource is not None:
        resource_attributes = _mapping(
            _get(
                resource,
                "attributes",
            )
        )

        for name in (
            "service.name",
            "cloud.service",
            "aws.service",
            "gcp.service",
            "ibm.service",
        ):
            result = _optional_text(
                resource_attributes.get(
                    name
                )
            )

            if result is not None:
                return result.lower()

    return "unknown"


def _resource_kind(
    value: Any,
) -> str:
    """Resolve canonical resource kind."""

    resource = _resource(
        value
    )

    candidate = (
        _get(
            resource,
            "kind",
        )
        if resource is not None
        else _get(
            value,
            "resource_kind",
        )
    )

    return (
        _optional_text(
            candidate
        )
        or "unknown"
    ).lower()


def _metric_name(
    value: Any,
) -> str:
    """Resolve canonical metric name."""

    return (
        _optional_text(
            _first(
                value,
                (
                    "name",
                    "metric_name",
                ),
            )
        )
        or "unknown"
    )


def _metric_unit(
    value: Any,
) -> str:
    """Resolve metric unit."""

    return (
        _optional_text(
            _get(
                value,
                "unit",
            )
        )
        or "1"
    )


def _numeric_value(
    value: Any,
) -> float | None:
    """Resolve finite numeric metric value."""

    candidate = _first(
        value,
        (
            "value",
            "numeric_value",
            "double_value",
            "int_value",
        ),
    )

    if isinstance(
        candidate,
        bool,
    ):
        return None

    try:
        numeric = float(
            candidate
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

    return numeric


def _severity(
    value: Any,
) -> str:
    """Resolve normalized log severity."""

    result = _optional_text(
        _first(
            value,
            (
                "severity_class",
                "severity_text",
                "severity",
            ),
        )
    )

    return (
        result.lower()
        if result
        else "unknown"
    )


def _span_status(
    value: Any,
) -> str:
    """Resolve span status."""

    result = _optional_text(
        _first(
            value,
            (
                "status_code",
                "status",
            ),
        )
    )

    return (
        result.lower()
        if result
        else "unset"
    )


def _span_duration_seconds(
    value: Any,
) -> float | None:
    """Resolve completed span duration."""

    direct = _first(
        value,
        (
            "duration_seconds",
            "duration",
        ),
    )

    if isinstance(
        direct,
        timedelta,
    ):
        numeric = direct.total_seconds()

    elif direct is not None:
        try:
            numeric = float(
                direct
            )

        except (
            TypeError,
            ValueError,
        ):
            numeric = None

    else:
        start = _timestamp(
            value
        )

        end = _end_timestamp(
            value
        )

        numeric = (
            (
                end
                - start
            ).total_seconds()
            if (
                start is not None
                and end is not None
            )
            else None
        )

    if (
        numeric is None
        or not math.isfinite(
            numeric
        )
        or numeric < 0
    ):
        return None

    return numeric


def _event_outcome(
    value: Any,
) -> str:
    """Resolve event outcome."""

    result = _optional_text(
        _get(
            value,
            "outcome",
        )
    )

    return (
        result.lower()
        if result
        else "unknown"
    )


def _event_category(
    value: Any,
) -> str:
    """Resolve event category."""

    result = _optional_text(
        _get(
            value,
            "category",
        )
    )

    return (
        result.lower()
        if result
        else "unknown"
    )


def _correlation_type(
    value: Any,
) -> str:
    """Resolve telemetry correlation type."""

    result = _optional_text(
        _get(
            value,
            "correlation_type",
        )
    )

    return (
        result.lower()
        if result
        else "unknown"
    )


def _trace_error(
    trace: Any,
    spans_by_trace: Mapping[
        str,
        Sequence[Any],
    ],
) -> bool:
    """Return whether trace contains an error span."""

    trace_id = _optional_text(
        _get(
            trace,
            "trace_id",
        )
    )

    if trace_id is None:
        return False

    return any(
        _span_status(
            span
        )
        in {
            "error",
            "failed",
            "failure",
        }
        for span in spans_by_trace.get(
            trace_id,
            (),
        )
    )


# ---------------------------------------------------------------------------
# Percentiles
# ---------------------------------------------------------------------------

def percentile(
    values: Sequence[float],
    quantile: float,
) -> float | None:
    """
    Return linearly interpolated percentile.

    quantile must be between 0 and 1.
    """

    if not (
        0.0
        <= quantile
        <= 1.0
    ):
        raise ValueError(
            "quantile must be between 0 and 1"
        )

    if not values:
        return None

    selected = sorted(
        float(
            value
        )
        for value
        in values
        if math.isfinite(
            float(
                value
            )
        )
    )

    if not selected:
        return None

    if len(
        selected
    ) == 1:
        return selected[0]

    position = quantile * (
        len(
            selected
        )
        - 1
    )

    lower_index = math.floor(
        position
    )

    upper_index = math.ceil(
        position
    )

    if lower_index == upper_index:
        return selected[
            lower_index
        ]

    lower = selected[
        lower_index
    ]

    upper = selected[
        upper_index
    ]

    fraction = (
        position
        - lower_index
    )

    return (
        lower
        + (
            upper
            - lower
        )
        * fraction
    )


# ---------------------------------------------------------------------------
# Bucket alignment
# ---------------------------------------------------------------------------

def align_bucket_start(
    timestamp: datetime,
    *,
    bucket_seconds: int,
    origin: datetime | None = None,
) -> datetime:
    """Align a timestamp to a deterministic bucket boundary."""

    timestamp = _as_utc(
        timestamp
    )

    if timestamp is None:
        raise ValueError(
            "timestamp must be timezone-aware"
        )

    if bucket_seconds <= 0:
        raise ValueError(
            "bucket_seconds must be positive"
        )

    if origin is None:
        origin = datetime(
            1970,
            1,
            1,
            tzinfo=timezone.utc,
        )

    origin = _as_utc(
        origin
    )

    if origin is None:
        raise ValueError(
            "origin must be timezone-aware"
        )

    elapsed = (
        timestamp
        - origin
    ).total_seconds()

    offset = math.floor(
        elapsed
        / bucket_seconds
    ) * bucket_seconds

    return (
        origin
        + timedelta(
            seconds=offset
        )
    )


# ---------------------------------------------------------------------------
# Grouping
# ---------------------------------------------------------------------------

class AggregationScope(StrEnum):
    """Aggregation grouping scope."""

    COLLECTION = "collection"

    RESOURCE = "resource"

    PROVIDER = "provider"

    SERVICE = "service"

    RESOURCE_KIND = "resource_kind"


@dataclass(
    frozen=True,
    slots=True,
    kw_only=True,
)
class AggregationKey:
    """One telemetry aggregation series key."""

    scope: AggregationScope

    value: str

    provider: str | None = None

    service: str | None = None

    resource_id: str | None = None

    resource_kind: str | None = None

    dimensions: Mapping[str, str] = field(
        default_factory=lambda: MappingProxyType({})
    )

    def __post_init__(self) -> None:
        if not self.value.strip():
            raise ValueError(
                "value must not be empty"
            )

        object.__setattr__(
            self,
            "value",
            self.value.strip(),
        )

        object.__setattr__(
            self,
            "dimensions",
            MappingProxyType(
                {
                    str(
                        key
                    ): str(
                        value
                    )
                    for key, value
                    in self.dimensions.items()
                }
            ),
        )

    @property
    def series_id(
        self,
    ) -> str:
        """Return deterministic grouping identity."""

        parts = [
            self.scope.value,
            self.value,
            self.provider or "",
            self.service or "",
            self.resource_id or "",
            self.resource_kind or "",
        ]

        parts.extend(
            f"{key}={value}"
            for key, value
            in sorted(
                self.dimensions.items()
            )
        )

        return "|".join(
            parts
        )


# ---------------------------------------------------------------------------
# Numeric summary
# ---------------------------------------------------------------------------

@dataclass(
    frozen=True,
    slots=True,
    kw_only=True,
)
class NumericSummary:
    """Statistical summary of finite numeric observations."""

    count: int

    total: float

    minimum: float | None

    maximum: float | None

    mean: float | None

    latest: float | None

    p50: float | None

    p95: float | None

    p99: float | None

    first_timestamp: datetime | None = None

    latest_timestamp: datetime | None = None


class _NumericAccumulator:
    """Internal numeric accumulator."""

    __slots__ = (
        "count",
        "total",
        "minimum",
        "maximum",
        "latest",
        "first_timestamp",
        "latest_timestamp",
        "values",
    )

    def __init__(
        self,
    ) -> None:
        self.count = 0

        self.total = 0.0

        self.minimum: float | None = None

        self.maximum: float | None = None

        self.latest: float | None = None

        self.first_timestamp: (
            datetime
            | None
        ) = None

        self.latest_timestamp: (
            datetime
            | None
        ) = None

        self.values: list[
            float
        ] = []

    def add(
        self,
        value: float,
        timestamp: datetime | None,
        *,
        maximum_samples: int,
    ) -> None:
        """Add one finite observation."""

        if not math.isfinite(
            value
        ):
            return

        self.count += 1

        self.total += value

        self.minimum = (
            value
            if self.minimum is None
            else min(
                self.minimum,
                value,
            )
        )

        self.maximum = (
            value
            if self.maximum is None
            else max(
                self.maximum,
                value,
            )
        )

        if (
            self.first_timestamp is None
            or (
                timestamp is not None
                and timestamp
                < self.first_timestamp
            )
        ):
            self.first_timestamp = (
                timestamp
            )

        if (
            self.latest_timestamp is None
            or timestamp is None
            or timestamp
            >= self.latest_timestamp
        ):
            self.latest = value

            self.latest_timestamp = (
                timestamp
            )

        if (
            len(
                self.values
            )
            < maximum_samples
        ):
            insort(
                self.values,
                value,
            )

    def build(
        self,
    ) -> NumericSummary:
        """Build immutable summary."""

        mean = (
            self.total
            / self.count
            if self.count
            else None
        )

        return NumericSummary(
            count=self.count,
            total=self.total,
            minimum=self.minimum,
            maximum=self.maximum,
            mean=mean,
            latest=self.latest,
            p50=percentile(
                self.values,
                0.50,
            ),
            p95=percentile(
                self.values,
                0.95,
            ),
            p99=percentile(
                self.values,
                0.99,
            ),
            first_timestamp=(
                self.first_timestamp
            ),
            latest_timestamp=(
                self.latest_timestamp
            ),
        )


# ---------------------------------------------------------------------------
# Aggregate outputs
# ---------------------------------------------------------------------------

@dataclass(
    frozen=True,
    slots=True,
    kw_only=True,
)
class MetricRollup:
    """One metric-series rollup."""

    name: str

    unit: str

    summary: NumericSummary

    dimensions: Mapping[str, str] = field(
        default_factory=lambda: MappingProxyType({})
    )

    def __post_init__(self) -> None:
        object.__setattr__(
            self,
            "dimensions",
            MappingProxyType(
                dict(
                    self.dimensions
                )
            ),
        )


@dataclass(
    frozen=True,
    slots=True,
    kw_only=True,
)
class LogRollup:
    """Log aggregate counters."""

    total: int = 0

    errors: int = 0

    warnings: int = 0

    by_severity: Mapping[str, int] = field(
        default_factory=lambda: MappingProxyType({})
    )


@dataclass(
    frozen=True,
    slots=True,
    kw_only=True,
)
class SpanRollup:
    """Span aggregate counters and latency."""

    total: int = 0

    errors: int = 0

    error_rate: float = 0.0

    duration: NumericSummary | None = None


@dataclass(
    frozen=True,
    slots=True,
    kw_only=True,
)
class TraceRollup:
    """Trace aggregate counters."""

    total: int = 0

    errors: int = 0

    error_rate: float = 0.0


@dataclass(
    frozen=True,
    slots=True,
    kw_only=True,
)
class EventRollup:
    """Event aggregate counters."""

    total: int = 0

    failures: int = 0

    by_outcome: Mapping[str, int] = field(
        default_factory=lambda: MappingProxyType({})
    )

    by_category: Mapping[str, int] = field(
        default_factory=lambda: MappingProxyType({})
    )


@dataclass(
    frozen=True,
    slots=True,
    kw_only=True,
)
class CorrelationRollup:
    """Correlation aggregate counters."""

    total: int = 0

    by_type: Mapping[str, int] = field(
        default_factory=lambda: MappingProxyType({})
    )


@dataclass(
    frozen=True,
    slots=True,
    kw_only=True,
)
class TelemetryAggregate:
    """One time-bucket and grouping-key aggregate."""

    key: AggregationKey

    window: TelemetryWindow

    metrics: tuple[
        MetricRollup,
        ...
    ] = ()

    logs: LogRollup = field(
        default_factory=LogRollup
    )

    spans: SpanRollup = field(
        default_factory=SpanRollup
    )

    traces: TraceRollup = field(
        default_factory=TraceRollup
    )

    events: EventRollup = field(
        default_factory=EventRollup
    )

    correlations: CorrelationRollup = field(
        default_factory=CorrelationRollup
    )

    evidence_count: int = 0

    attributes: Mapping[str, Any] = field(
        default_factory=lambda: MappingProxyType({})
    )

    def __post_init__(self) -> None:
        object.__setattr__(
            self,
            "metrics",
            tuple(
                self.metrics
            ),
        )

        object.__setattr__(
            self,
            "attributes",
            _freeze_mapping(
                self.attributes
            ),
        )


# ---------------------------------------------------------------------------
# Policy
# ---------------------------------------------------------------------------

@dataclass(
    frozen=True,
    slots=True,
    kw_only=True,
)
class AggregationPolicy:
    """Controls aggregation behavior and cardinality."""

    bucket_seconds: int = 300

    scopes: frozenset[
        AggregationScope
    ] = field(
        default_factory=lambda: frozenset(
            {
                AggregationScope.COLLECTION,
                AggregationScope.RESOURCE,
                AggregationScope.PROVIDER,
                AggregationScope.SERVICE,
            }
        )
    )

    maximum_buckets: int = 2016

    maximum_series: int = 50_000

    maximum_metric_series: int = 50_000

    maximum_percentile_samples: int = 10_000

    error_log_severities: frozenset[str] = field(
        default_factory=lambda: frozenset(
            {
                "error",
                "fatal",
                "critical",
                "alert",
                "emergency",
            }
        )
    )

    warning_log_severities: frozenset[str] = field(
        default_factory=lambda: frozenset(
            {
                "warn",
                "warning",
            }
        )
    )

    error_span_statuses: frozenset[str] = field(
        default_factory=lambda: frozenset(
            {
                "error",
                "failed",
                "failure",
            }
        )
    )

    failed_event_outcomes: frozenset[str] = field(
        default_factory=lambda: frozenset(
            {
                "failure",
                "failed",
                "denied",
                "partial",
            }
        )
    )

    def __post_init__(self) -> None:
        for name in (
            "bucket_seconds",
            "maximum_buckets",
            "maximum_series",
            "maximum_metric_series",
            "maximum_percentile_samples",
        ):
            if getattr(
                self,
                name,
            ) <= 0:
                raise ValueError(
                    f"{name} must be positive"
                )


# ---------------------------------------------------------------------------
# Mutable bucket state
# ---------------------------------------------------------------------------

class _BucketState:
    """Internal mutable aggregation state."""

    __slots__ = (
        "key",
        "window",
        "metrics",
        "log_severities",
        "span_total",
        "span_errors",
        "span_durations",
        "trace_total",
        "trace_errors",
        "event_outcomes",
        "event_categories",
        "correlation_types",
        "evidence_count",
    )

    def __init__(
        self,
        *,
        key: AggregationKey,
        window: TelemetryWindow,
    ) -> None:
        self.key = key

        self.window = window

        self.metrics: dict[
            tuple[
                str,
                str,
                tuple[
                    tuple[
                        str,
                        str,
                    ],
                    ...,
                ],
            ],
            _NumericAccumulator,
        ] = {}

        self.log_severities: Counter[
            str
        ] = Counter()

        self.span_total = 0

        self.span_errors = 0

        self.span_durations = (
            _NumericAccumulator()
        )

        self.trace_total = 0

        self.trace_errors = 0

        self.event_outcomes: Counter[
            str
        ] = Counter()

        self.event_categories: Counter[
            str
        ] = Counter()

        self.correlation_types: Counter[
            str
        ] = Counter()

        self.evidence_count = 0


# ---------------------------------------------------------------------------
# Aggregator
# ---------------------------------------------------------------------------

class TelemetryAggregator:
    """Bounded provider-neutral telemetry rollup engine."""

    __slots__ = (
        "_policy",
        "_anchor_resource_id",
        "_states",
        "_dropped_series",
        "_dropped_observations",
    )

    def __init__(
        self,
        *,
        policy: AggregationPolicy | None = None,
        anchor_resource_id: str | None = None,
    ) -> None:
        self._policy = (
            policy
            or AggregationPolicy()
        )

        self._anchor_resource_id = (
            anchor_resource_id
        )

        self._states: dict[
            tuple[
                datetime,
                str,
            ],
            _BucketState,
        ] = {}

        self._dropped_series = 0

        self._dropped_observations = 0

    @property
    def policy(
        self,
    ) -> AggregationPolicy:
        """Return aggregation policy."""

        return self._policy

    def _keys(
        self,
        value: Any,
    ) -> tuple[
        AggregationKey,
        ...
    ]:
        """Build enabled group keys for an observation."""

        keys: list[
            AggregationKey
        ] = []

        provider = _provider(
            value
        )

        service = _service(
            value
        )

        resource_id = _resource_id(
            value
        )

        resource_kind = _resource_kind(
            value
        )

        if (
            AggregationScope.COLLECTION
            in self._policy.scopes
        ):
            keys.append(
                AggregationKey(
                    scope=(
                        AggregationScope.COLLECTION
                    ),
                    value=(
                        self._anchor_resource_id
                        or "collection"
                    ),
                    resource_id=(
                        self._anchor_resource_id
                    ),
                )
            )

        if (
            AggregationScope.RESOURCE
            in self._policy.scopes
            and resource_id is not None
        ):
            keys.append(
                AggregationKey(
                    scope=(
                        AggregationScope.RESOURCE
                    ),
                    value=resource_id,
                    provider=provider,
                    service=service,
                    resource_id=resource_id,
                    resource_kind=(
                        resource_kind
                    ),
                )
            )

        if (
            AggregationScope.PROVIDER
            in self._policy.scopes
        ):
            keys.append(
                AggregationKey(
                    scope=(
                        AggregationScope.PROVIDER
                    ),
                    value=provider,
                    provider=provider,
                )
            )

        if (
            AggregationScope.SERVICE
            in self._policy.scopes
        ):
            keys.append(
                AggregationKey(
                    scope=(
                        AggregationScope.SERVICE
                    ),
                    value=(
                        provider
                        + ":"
                        + service
                    ),
                    provider=provider,
                    service=service,
                )
            )

        if (
            AggregationScope.RESOURCE_KIND
            in self._policy.scopes
        ):
            keys.append(
                AggregationKey(
                    scope=(
                        AggregationScope.RESOURCE_KIND
                    ),
                    value=resource_kind,
                    provider=provider,
                    resource_kind=(
                        resource_kind
                    ),
                )
            )

        return tuple(
            keys
        )

    def _state(
        self,
        timestamp: datetime,
        key: AggregationKey,
    ) -> _BucketState | None:
        """Return or create bounded bucket state."""

        bucket_start = align_bucket_start(
            timestamp,
            bucket_seconds=(
                self._policy.bucket_seconds
            ),
        )

        identifier = (
            bucket_start,
            key.series_id,
        )

        existing = self._states.get(
            identifier
        )

        if existing is not None:
            return existing

        if (
            len(
                self._states
            )
            >= self._policy.maximum_series
        ):
            self._dropped_series += 1

            return None

        bucket_end = (
            bucket_start
            + timedelta(
                seconds=(
                    self._policy.bucket_seconds
                )
            )
        )

        state = _BucketState(
            key=key,
            window=TelemetryWindow(
                start=bucket_start,
                end=bucket_end,
            ),
        )

        self._states[
            identifier
        ] = state

        return state

    def add_metric(
        self,
        metric: Any,
    ) -> None:
        """Add one canonical metric."""

        timestamp = _timestamp(
            metric
        )

        numeric = _numeric_value(
            metric
        )

        if (
            timestamp is None
            or numeric is None
        ):
            self._dropped_observations += 1

            return

        dimensions = {
            str(
                key
            ): str(
                value
            )
            for key, value
            in _mapping(
                _get(
                    metric,
                    "dimensions",
                )
            ).items()
            if value is not None
        }

        metric_key = (
            _metric_name(
                metric
            ),
            _metric_unit(
                metric
            ),
            tuple(
                sorted(
                    dimensions.items()
                )
            ),
        )

        for key in self._keys(
            metric
        ):
            state = self._state(
                timestamp,
                key,
            )

            if state is None:
                continue

            accumulator = (
                state.metrics.get(
                    metric_key
                )
            )

            if accumulator is None:
                if (
                    sum(
                        len(
                            item.metrics
                        )
                        for item
                        in self._states.values()
                    )
                    >= self._policy.maximum_metric_series
                ):
                    self._dropped_series += 1

                    continue

                accumulator = (
                    _NumericAccumulator()
                )

                state.metrics[
                    metric_key
                ] = accumulator

            accumulator.add(
                numeric,
                timestamp,
                maximum_samples=(
                    self._policy.maximum_percentile_samples
                ),
            )

            state.evidence_count += 1

    def add_log(
        self,
        record: Any,
    ) -> None:
        """Add one canonical log record."""

        timestamp = _timestamp(
            record
        )

        if timestamp is None:
            self._dropped_observations += 1

            return

        severity = _severity(
            record
        )

        for key in self._keys(
            record
        ):
            state = self._state(
                timestamp,
                key,
            )

            if state is None:
                continue

            state.log_severities[
                severity
            ] += 1

            state.evidence_count += 1

    def add_span(
        self,
        span: Any,
    ) -> None:
        """Add one canonical span."""

        timestamp = _timestamp(
            span
        )

        if timestamp is None:
            self._dropped_observations += 1

            return

        status = _span_status(
            span
        )

        duration = _span_duration_seconds(
            span
        )

        for key in self._keys(
            span
        ):
            state = self._state(
                timestamp,
                key,
            )

            if state is None:
                continue

            state.span_total += 1

            if (
                status
                in self._policy.error_span_statuses
            ):
                state.span_errors += 1

            if duration is not None:
                state.span_durations.add(
                    duration,
                    timestamp,
                    maximum_samples=(
                        self._policy.maximum_percentile_samples
                    ),
                )

            state.evidence_count += 1

    def add_trace(
        self,
        trace: Any,
        *,
        spans_by_trace: Mapping[
            str,
            Sequence[Any],
        ],
    ) -> None:
        """Add one canonical trace."""

        timestamp = _timestamp(
            trace
        )

        if timestamp is None:
            spans = spans_by_trace.get(
                _optional_text(
                    _get(
                        trace,
                        "trace_id",
                    )
                )
                or "",
                (),
            )

            timestamp = min(
                (
                    item
                    for span
                    in spans
                    if (
                        item := _timestamp(
                            span
                        )
                    )
                ),
                default=None,
            )

        if timestamp is None:
            self._dropped_observations += 1

            return

        error = _trace_error(
            trace,
            spans_by_trace,
        )

        for key in self._keys(
            trace
        ):
            state = self._state(
                timestamp,
                key,
            )

            if state is None:
                continue

            state.trace_total += 1

            if error:
                state.trace_errors += 1

            state.evidence_count += 1

    def add_event(
        self,
        event: Any,
    ) -> None:
        """Add one canonical event."""

        timestamp = _timestamp(
            event
        )

        if timestamp is None:
            self._dropped_observations += 1

            return

        outcome = _event_outcome(
            event
        )

        category = _event_category(
            event
        )

        for key in self._keys(
            event
        ):
            state = self._state(
                timestamp,
                key,
            )

            if state is None:
                continue

            state.event_outcomes[
                outcome
            ] += 1

            state.event_categories[
                category
            ] += 1

            state.evidence_count += 1

    def add_correlation(
        self,
        correlation: TelemetryCorrelation,
    ) -> None:
        """Add one telemetry correlation."""

        timestamp = (
            correlation.window.start
        )

        correlation_type = (
            _correlation_type(
                correlation
            )
        )

        resource_ids = (
            correlation.resource_ids
            or (
                None,
            )
        )

        for resource_id in resource_ids:
            proxy = {
                "timestamp": timestamp,
                "resource_id": resource_id,
                "provider": (
                    correlation.attributes.get(
                        "provider"
                    )
                ),
                "service": (
                    correlation.attributes.get(
                        "service"
                    )
                ),
            }

            for key in self._keys(
                proxy
            ):
                state = self._state(
                    timestamp,
                    key,
                )

                if state is None:
                    continue

                state.correlation_types[
                    correlation_type
                ] += 1

                state.evidence_count += 1

    def build(
        self,
    ) -> tuple[
        TelemetryAggregate,
        ...
    ]:
        """Build immutable aggregates."""

        output: list[
            TelemetryAggregate
        ] = []

        for state in self._states.values():
            metric_rollups = tuple(
                MetricRollup(
                    name=name,
                    unit=unit,
                    summary=(
                        accumulator.build()
                    ),
                    dimensions=dict(
                        dimensions
                    ),
                )
                for (
                    name,
                    unit,
                    dimensions,
                ),
                accumulator
                in sorted(
                    state.metrics.items(),
                    key=lambda item: (
                        item[0][0],
                        item[0][1],
                        item[0][2],
                    ),
                )
            )

            log_total = sum(
                state.log_severities.values()
            )

            log_errors = sum(
                count
                for severity, count
                in state.log_severities.items()
                if severity
                in self._policy.error_log_severities
            )

            log_warnings = sum(
                count
                for severity, count
                in state.log_severities.items()
                if severity
                in self._policy.warning_log_severities
            )

            event_total = sum(
                state.event_outcomes.values()
            )

            event_failures = sum(
                count
                for outcome, count
                in state.event_outcomes.items()
                if outcome
                in self._policy.failed_event_outcomes
            )

            correlation_total = sum(
                state.correlation_types.values()
            )

            output.append(
                TelemetryAggregate(
                    key=state.key,
                    window=state.window,
                    metrics=metric_rollups,
                    logs=LogRollup(
                        total=log_total,
                        errors=log_errors,
                        warnings=log_warnings,
                        by_severity=(
                            MappingProxyType(
                                dict(
                                    sorted(
                                        state.log_severities.items()
                                    )
                                )
                            )
                        ),
                    ),
                    spans=SpanRollup(
                        total=(
                            state.span_total
                        ),
                        errors=(
                            state.span_errors
                        ),
                        error_rate=(
                            state.span_errors
                            / state.span_total
                            if state.span_total
                            else 0.0
                        ),
                        duration=(
                            state.span_durations.build()
                            if state.span_durations.count
                            else None
                        ),
                    ),
                    traces=TraceRollup(
                        total=(
                            state.trace_total
                        ),
                        errors=(
                            state.trace_errors
                        ),
                        error_rate=(
                            state.trace_errors
                            / state.trace_total
                            if state.trace_total
                            else 0.0
                        ),
                    ),
                    events=EventRollup(
                        total=event_total,
                        failures=(
                            event_failures
                        ),
                        by_outcome=(
                            MappingProxyType(
                                dict(
                                    sorted(
                                        state.event_outcomes.items()
                                    )
                                )
                            )
                        ),
                        by_category=(
                            MappingProxyType(
                                dict(
                                    sorted(
                                        state.event_categories.items()
                                    )
                                )
                            )
                        ),
                    ),
                    correlations=(
                        CorrelationRollup(
                            total=(
                                correlation_total
                            ),
                            by_type=(
                                MappingProxyType(
                                    dict(
                                        sorted(
                                            state.correlation_types.items()
                                        )
                                    )
                                )
                            ),
                        )
                    ),
                    evidence_count=(
                        state.evidence_count
                    ),
                )
            )

        return tuple(
            sorted(
                output,
                key=lambda item: (
                    item.window.start,
                    item.key.scope.value,
                    item.key.value,
                ),
            )
        )

    @property
    def dropped_series(
        self,
    ) -> int:
        """Return cardinality-dropped series count."""

        return self._dropped_series

    @property
    def dropped_observations(
        self,
    ) -> int:
        """Return rejected observation count."""

        return self._dropped_observations


# ---------------------------------------------------------------------------
# Result
# ---------------------------------------------------------------------------

@dataclass(
    frozen=True,
    slots=True,
    kw_only=True,
)
class AggregationResult:
    """Output of one telemetry aggregation pass."""

    aggregates: tuple[
        TelemetryAggregate,
        ...
    ]

    generated_at: datetime = field(
        default_factory=utc_now
    )

    dropped_series: int = 0

    dropped_observations: int = 0

    attributes: Mapping[str, Any] = field(
        default_factory=lambda: MappingProxyType({})
    )

    def __post_init__(self) -> None:
        object.__setattr__(
            self,
            "aggregates",
            tuple(
                self.aggregates
            ),
        )

        generated_at = _as_utc(
            self.generated_at
        )

        if generated_at is None:
            raise ValueError(
                "generated_at must be timezone-aware"
            )

        object.__setattr__(
            self,
            "generated_at",
            generated_at,
        )

        if self.dropped_series < 0:
            raise ValueError(
                "dropped_series must not be negative"
            )

        if self.dropped_observations < 0:
            raise ValueError(
                "dropped_observations must not be negative"
            )

        object.__setattr__(
            self,
            "attributes",
            _freeze_mapping(
                self.attributes
            ),
        )

    def summary(
        self,
    ) -> dict[str, Any]:
        """Return safe aggregation summary."""

        scopes = Counter(
            aggregate.key.scope.value
            for aggregate
            in self.aggregates
        )

        return {
            "aggregate_count": len(
                self.aggregates
            ),
            "by_scope": dict(
                sorted(
                    scopes.items()
                )
            ),
            "dropped_series": (
                self.dropped_series
            ),
            "dropped_observations": (
                self.dropped_observations
            ),
            "generated_at": (
                self.generated_at.isoformat()
            ),
        }


# ---------------------------------------------------------------------------
# Pipeline
# ---------------------------------------------------------------------------

def aggregate_telemetry(
    result: NormalizationPipelineResult,
    *,
    correlations: Sequence[
        TelemetryCorrelation
    ] = (),
    policy: AggregationPolicy | None = None,
    anchor_resource_id: str | None = None,
) -> AggregationResult:
    """Aggregate one normalized telemetry collection."""

    aggregator = TelemetryAggregator(
        policy=policy,
        anchor_resource_id=(
            anchor_resource_id
        ),
    )

    for metric in result.metrics:
        aggregator.add_metric(
            metric
        )

    for record in result.logs:
        aggregator.add_log(
            record
        )

    spans_by_trace: defaultdict[
        str,
        list[Any],
    ] = defaultdict(
        list
    )

    for span in result.spans:
        aggregator.add_span(
            span
        )

        trace_id = _optional_text(
            _get(
                span,
                "trace_id",
            )
        )

        if trace_id is not None:
            spans_by_trace[
                trace_id
            ].append(
                span
            )

    for trace in result.traces:
        aggregator.add_trace(
            trace,
            spans_by_trace=(
                spans_by_trace
            ),
        )

    for event in result.events:
        aggregator.add_event(
            event
        )

    for correlation in correlations:
        aggregator.add_correlation(
            correlation
        )

    aggregates = aggregator.build()

    return AggregationResult(
        aggregates=aggregates,
        dropped_series=(
            aggregator.dropped_series
        ),
        dropped_observations=(
            aggregator.dropped_observations
        ),
        attributes={
            "bucket_seconds": (
                aggregator.policy.bucket_seconds
            ),
            "anchor_resource_id": (
                anchor_resource_id
            ),
        },
    )


def aggregate(
    result: NormalizationPipelineResult,
    *,
    correlations: Sequence[
        TelemetryCorrelation
    ] = (),
    policy: AggregationPolicy | None = None,
    anchor_resource_id: str | None = None,
) -> tuple[
    TelemetryAggregate,
    ...
]:
    """Return only telemetry aggregates."""

    return aggregate_telemetry(
        result,
        correlations=correlations,
        policy=policy,
        anchor_resource_id=(
            anchor_resource_id
        ),
    ).aggregates


# ---------------------------------------------------------------------------
# Queries
# ---------------------------------------------------------------------------

def resource_aggregates(
    result: AggregationResult,
    resource_id: str,
) -> tuple[
    TelemetryAggregate,
    ...
]:
    """Return time-ordered aggregates for one resource."""

    return tuple(
        aggregate
        for aggregate
        in result.aggregates
        if (
            aggregate.key.scope
            == AggregationScope.RESOURCE
            and aggregate.key.resource_id
            == resource_id
        )
    )


def latest_aggregate(
    aggregates: Iterable[
        TelemetryAggregate
    ],
) -> TelemetryAggregate | None:
    """Return most recent aggregate."""

    return max(
        aggregates,
        key=lambda item: (
            item.window.end
        ),
        default=None,
    )


def metric_rollup(
    aggregate: TelemetryAggregate,
    name: str,
) -> tuple[
    MetricRollup,
    ...
]:
    """Return metric rollups matching canonical metric name."""

    return tuple(
        item
        for item
        in aggregate.metrics
        if item.name == name
    )


# ---------------------------------------------------------------------------
# Public API
# ---------------------------------------------------------------------------

__all__ = [
    "AggregationKey",
    "AggregationPolicy",
    "AggregationResult",
    "AggregationScope",
    "CorrelationRollup",
    "EventRollup",
    "LogRollup",
    "MetricRollup",
    "NumericSummary",
    "SpanRollup",
    "TelemetryAggregate",
    "TelemetryAggregator",
    "TraceRollup",
    "aggregate",
    "aggregate_telemetry",
    "align_bucket_start",
    "latest_aggregate",
    "metric_rollup",
    "percentile",
    "resource_aggregates",
    "utc_now",
]
