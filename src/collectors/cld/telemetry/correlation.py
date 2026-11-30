"""
Telemetry correlation for the OSHA multi-cloud monitor.

This module connects already-normalized evidence across providers.

Supported correlation paths:

- log -> span by trace ID and span ID
- log -> trace by trace ID
- event -> resource by canonical resource reference
- telemetry -> resource by canonical resource reference
- nearby events and failures on the same resource
- configuration/deployment events followed by errors
- topology-aware failure propagation
- cross-cloud traces spanning related canonical resources

The provider boundary has already been crossed before this module runs.
Correlation therefore uses canonical resources, relationships, metrics,
logs, spans, traces, and events rather than AWS, Azure, Google Cloud,
IBM Cloud, or OpenStack SDK records.

Security boundary:

Correlation stores references and short operational summaries. It does not
copy complete log bodies, stack traces, raw event payloads, trace documents,
provider responses, credentials, or customer payloads into correlation
objects.
"""

from __future__ import annotations

import hashlib
from collections import defaultdict, deque
from collections.abc import (
    Iterable,
    Mapping,
    Sequence,
)
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from types import MappingProxyType
from typing import Any

from ..normalization.pipeline import (
    NormalizationPipelineResult,
)
from .models import (
    CorrelationType,
    TelemetryConfidence,
    TelemetryCorrelation,
    TelemetryEvidence,
    TelemetrySignalType,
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
    """Return timezone-aware UTC datetime when possible."""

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
    """Normalize optional text."""

    if value is None:
        return None

    text = str(
        getattr(
            value,
            "value",
            value,
        )
    ).strip()

    return text if text else None


def _freeze_mapping(
    values: Mapping[str, Any] | None,
) -> Mapping[str, Any]:
    """Return immutable shallow mapping."""

    return MappingProxyType(
        dict(
            values
            or {}
        )
    )


def _get(
    value: Any,
    name: str,
    default: Any = None,
) -> Any:
    """Safely retrieve an attribute or mapping item."""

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


def _resource_id(
    value: Any,
) -> str | None:
    """Resolve canonical resource ID from a canonical signal."""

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

    resource = _get(
        value,
        "resource",
    )

    if resource is not None:
        return _optional_text(
            _first(
                resource,
                (
                    "resource_id",
                    "canonical_resource_id",
                ),
            )
        )

    return None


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
    """Resolve end timestamp."""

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


def _identifier(
    value: Any,
    signal_type: TelemetrySignalType,
) -> str:
    """Return stable evidence identifier."""

    fields = {
        TelemetrySignalType.RESOURCE: (
            "resource_id",
            "canonical_resource_id",
            "native_id",
        ),
        TelemetrySignalType.RELATIONSHIP: (
            "relationship_id",
            "resource_id",
        ),
        TelemetrySignalType.METRIC: (
            "metric_id",
            "provider_metric_name",
            "name",
        ),
        TelemetrySignalType.LOG: (
            "log_id",
            "provider_log_id",
            "event_id",
        ),
        TelemetrySignalType.TRACE: (
            "trace_id",
        ),
        TelemetrySignalType.SPAN: (
            "span_id",
        ),
        TelemetrySignalType.EVENT: (
            "event_id",
            "provider_event_id",
        ),
        TelemetrySignalType.HEALTH: (
            "resource_id",
        ),
        TelemetrySignalType.COLLECTOR: (
            "collection_id",
        ),
    }

    result = _optional_text(
        _first(
            value,
            fields[
                signal_type
            ],
        )
    )

    if result is not None:
        return result

    material = (
        signal_type.value
        + "|"
        + repr(
            value
        )[
            :2048
        ]
    )

    return hashlib.sha256(
        material.encode(
            "utf-8",
            errors="replace",
        )
    ).hexdigest()[
        :32
    ]


def _trace_id(
    value: Any,
) -> str | None:
    """Return canonical trace ID."""

    return _optional_text(
        _get(
            value,
            "trace_id",
        )
    )


def _span_id(
    value: Any,
) -> str | None:
    """Return canonical span ID."""

    return _optional_text(
        _get(
            value,
            "span_id",
        )
    )


def _severity(
    value: Any,
) -> str:
    """Return normalized severity."""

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


def _status(
    value: Any,
) -> str:
    """Return normalized status/outcome."""

    result = _optional_text(
        _first(
            value,
            (
                "status_code",
                "status",
                "outcome",
                "state",
            ),
        )
    )

    return (
        result.lower()
        if result
        else "unknown"
    )


def _category(
    value: Any,
) -> str:
    """Return normalized event category."""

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


def _action(
    value: Any,
) -> str:
    """Return normalized event action."""

    result = _optional_text(
        _get(
            value,
            "action",
        )
    )

    return (
        result.lower()
        if result
        else "unknown"
    )


def _provider(
    value: Any,
) -> str | None:
    """Return provider from the signal or its resource."""

    provider = _optional_text(
        _get(
            value,
            "provider",
        )
    )

    if provider is not None:
        return provider

    resource = _get(
        value,
        "resource",
    )

    if resource is not None:
        return _optional_text(
            _get(
                resource,
                "provider",
            )
        )

    return None


def _bounded_summary(
    value: Any,
    *,
    signal_type: TelemetrySignalType,
    maximum_length: int,
) -> str | None:
    """Create a short operational summary without copying full payloads."""

    selected: Any = None

    if signal_type == TelemetrySignalType.LOG:
        selected = _first(
            value,
            (
                "body",
                "message",
            ),
        )

    elif signal_type == TelemetrySignalType.EVENT:
        selected = _first(
            value,
            (
                "name",
                "event_type",
                "reason_code",
            ),
        )

    elif signal_type == TelemetrySignalType.SPAN:
        selected = _first(
            value,
            (
                "name",
                "status_message",
            ),
        )

    elif signal_type == TelemetrySignalType.TRACE:
        selected = _first(
            value,
            (
                "name",
                "trace_id",
            ),
        )

    elif signal_type == TelemetrySignalType.RESOURCE:
        selected = _first(
            value,
            (
                "name",
                "resource_id",
            ),
        )

    text = _optional_text(
        selected
    )

    if text is None:
        return None

    # Correlation summaries must remain compact. Full log bodies remain in
    # canonical log storage and are referenced by identifier.
    text = " ".join(
        text.split()
    )

    if len(
        text
    ) > maximum_length:
        return (
            text[
                :maximum_length
            ].rstrip()
            + "..."
        )

    return text


def _window_for_evidence(
    evidence: Sequence[
        TelemetryEvidence
    ],
    fallback: TelemetryWindow,
) -> TelemetryWindow:
    """Build the smallest time window containing all evidence."""

    timestamps = tuple(
        item.timestamp
        for item
        in evidence
        if item.timestamp is not None
    )

    if not timestamps:
        return fallback

    return TelemetryWindow(
        start=min(
            timestamps
        ),
        end=max(
            timestamps
        ),
    )


def _stable_id(
    correlation_type: CorrelationType,
    evidence: Iterable[
        TelemetryEvidence
    ],
) -> str:
    """Build deterministic correlation identifier."""

    material = (
        correlation_type.value
        + "|"
        + "|".join(
            sorted(
                (
                    item.signal_type.value
                    + ":"
                    + item.identifier
                )
                for item
                in evidence
            )
        )
    )

    return (
        "correlation:"
        + hashlib.sha256(
            material.encode(
                "utf-8"
            )
        ).hexdigest()[
            :32
        ]
    )


# ---------------------------------------------------------------------------
# Policy
# ---------------------------------------------------------------------------

@dataclass(
    frozen=True,
    slots=True,
    kw_only=True,
)
class CorrelationPolicy:
    """Controls telemetry correlation behavior."""

    correlate_logs_to_spans: bool = True

    correlate_logs_to_traces: bool = True

    correlate_same_resource: bool = True

    correlate_change_to_failure: bool = True

    correlate_topology_failures: bool = True

    correlate_cross_cloud_traces: bool = True

    same_resource_window_seconds: float = 300.0

    change_failure_window_seconds: float = 900.0

    topology_window_seconds: float = 300.0

    topology_max_depth: int = 3

    maximum_evidence_per_correlation: int = 50

    maximum_correlations: int = 20_000

    maximum_summary_length: int = 512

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

    failure_span_statuses: frozenset[str] = field(
        default_factory=lambda: frozenset(
            {
                "error",
                "failed",
                "failure",
            }
        )
    )

    failure_event_outcomes: frozenset[str] = field(
        default_factory=lambda: frozenset(
            {
                "failure",
                "failed",
                "denied",
                "partial",
            }
        )
    )

    change_event_categories: frozenset[str] = field(
        default_factory=lambda: frozenset(
            {
                "deployment",
                "configuration",
                "lifecycle",
                "identity",
                "security",
            }
        )
    )

    change_event_actions: frozenset[str] = field(
        default_factory=lambda: frozenset(
            {
                "create",
                "update",
                "delete",
                "deploy",
                "start",
                "stop",
                "assign",
                "revoke",
                "modify_policy",
                "modify_network",
            }
        )
    )

    topology_relationships: frozenset[str] = field(
        default_factory=lambda: frozenset(
            {
                "depends_on",
                "routes_to",
                "connected_to",
                "attached_to",
                "member_of",
                "contains",
                "backed_by",
                "publishes_to",
                "consumes_from",
                "triggers",
            }
        )
    )

    def __post_init__(self) -> None:
        for name in (
            "same_resource_window_seconds",
            "change_failure_window_seconds",
            "topology_window_seconds",
        ):
            if getattr(
                self,
                name,
            ) < 0:
                raise ValueError(
                    f"{name} must not be negative"
                )

        for name in (
            "topology_max_depth",
            "maximum_evidence_per_correlation",
            "maximum_correlations",
            "maximum_summary_length",
        ):
            if getattr(
                self,
                name,
            ) <= 0:
                raise ValueError(
                    f"{name} must be positive"
                )


# ---------------------------------------------------------------------------
# Indexes
# ---------------------------------------------------------------------------

@dataclass(
    slots=True,
    kw_only=True,
)
class TelemetryCorrelationIndex:
    """Indexes used by correlation passes."""

    resources: Mapping[str, Any]

    logs_by_trace: Mapping[
        str,
        tuple[Any, ...],
    ]

    logs_by_span: Mapping[
        tuple[str, str],
        tuple[Any, ...],
    ]

    spans_by_trace: Mapping[
        str,
        tuple[Any, ...],
    ]

    spans_by_identity: Mapping[
        tuple[str, str],
        Any,
    ]

    evidence_by_resource: Mapping[
        str,
        tuple[
            tuple[
                TelemetrySignalType,
                Any,
            ],
            ...,
        ],
    ]

    events_by_resource: Mapping[
        str,
        tuple[Any, ...],
    ]

    topology: Mapping[
        str,
        frozenset[str],
    ]


def build_correlation_index(
    result: NormalizationPipelineResult,
    *,
    policy: CorrelationPolicy | None = None,
) -> TelemetryCorrelationIndex:
    """Build reusable canonical telemetry indexes."""

    policy = (
        policy
        or CorrelationPolicy()
    )

    resources = {
        identifier: resource
        for resource
        in result.resources
        if (
            identifier := _resource_id(
                resource
            )
        )
    }

    logs_by_trace: defaultdict[
        str,
        list[Any],
    ] = defaultdict(
        list
    )

    logs_by_span: defaultdict[
        tuple[str, str],
        list[Any],
    ] = defaultdict(
        list
    )

    spans_by_trace: defaultdict[
        str,
        list[Any],
    ] = defaultdict(
        list
    )

    spans_by_identity: dict[
        tuple[str, str],
        Any,
    ] = {}

    evidence_by_resource: defaultdict[
        str,
        list[
            tuple[
                TelemetrySignalType,
                Any,
            ]
        ],
    ] = defaultdict(
        list
    )

    events_by_resource: defaultdict[
        str,
        list[Any],
    ] = defaultdict(
        list
    )

    for log in result.logs:
        trace_id = _trace_id(
            log
        )

        span_id = _span_id(
            log
        )

        if trace_id is not None:
            logs_by_trace[
                trace_id
            ].append(
                log
            )

        if (
            trace_id is not None
            and span_id is not None
        ):
            logs_by_span[
                (
                    trace_id,
                    span_id,
                )
            ].append(
                log
            )

        resource_id = _resource_id(
            log
        )

        if resource_id is not None:
            evidence_by_resource[
                resource_id
            ].append(
                (
                    TelemetrySignalType.LOG,
                    log,
                )
            )

    for span in result.spans:
        trace_id = _trace_id(
            span
        )

        span_id = _span_id(
            span
        )

        if trace_id is not None:
            spans_by_trace[
                trace_id
            ].append(
                span
            )

        if (
            trace_id is not None
            and span_id is not None
        ):
            spans_by_identity[
                (
                    trace_id,
                    span_id,
                )
            ] = span

        resource_id = _resource_id(
            span
        )

        if resource_id is not None:
            evidence_by_resource[
                resource_id
            ].append(
                (
                    TelemetrySignalType.SPAN,
                    span,
                )
            )

    for event in result.events:
        resource_id = _resource_id(
            event
        )

        if resource_id is not None:
            evidence_by_resource[
                resource_id
            ].append(
                (
                    TelemetrySignalType.EVENT,
                    event,
                )
            )

            events_by_resource[
                resource_id
            ].append(
                event
            )

        related_ids = _get(
            event,
            "related_resource_ids",
            (),
        )

        if isinstance(
            related_ids,
            (
                list,
                tuple,
                set,
                frozenset,
            ),
        ):
            for related_id in related_ids:
                identifier = _optional_text(
                    related_id
                )

                if identifier is None:
                    continue

                evidence_by_resource[
                    identifier
                ].append(
                    (
                        TelemetrySignalType.EVENT,
                        event,
                    )
                )

                events_by_resource[
                    identifier
                ].append(
                    event
                )

    topology_builder: defaultdict[
        str,
        set[str],
    ] = defaultdict(
        set
    )

    for relationship in result.relationships:
        source_id = _optional_text(
            _first(
                relationship,
                (
                    "source_resource_id",
                    "source_id",
                ),
            )
        )

        target_id = _optional_text(
            _first(
                relationship,
                (
                    "target_resource_id",
                    "target_id",
                ),
            )
        )

        if source_id is None:
            source = _get(
                relationship,
                "source",
            )

            source_id = _resource_id(
                source
            )

        if target_id is None:
            target = _get(
                relationship,
                "target",
            )

            target_id = _resource_id(
                target
            )

        semantic = _optional_text(
            _first(
                relationship,
                (
                    "relationship_type",
                    "semantic",
                    "relationship",
                ),
            )
        )

        if (
            source_id is None
            or target_id is None
            or semantic is None
            or semantic.lower()
            not in policy.topology_relationships
        ):
            continue

        topology_builder[
            source_id
        ].add(
            target_id
        )

        # Use an undirected lookup for operational-neighbor correlation.
        # Direction remains available on the canonical relationship itself.
        topology_builder[
            target_id
        ].add(
            source_id
        )

    return TelemetryCorrelationIndex(
        resources=MappingProxyType(
            resources
        ),
        logs_by_trace=MappingProxyType(
            {
                key: tuple(
                    value
                )
                for key, value
                in logs_by_trace.items()
            }
        ),
        logs_by_span=MappingProxyType(
            {
                key: tuple(
                    value
                )
                for key, value
                in logs_by_span.items()
            }
        ),
        spans_by_trace=MappingProxyType(
            {
                key: tuple(
                    value
                )
                for key, value
                in spans_by_trace.items()
            }
        ),
        spans_by_identity=MappingProxyType(
            spans_by_identity
        ),
        evidence_by_resource=MappingProxyType(
            {
                key: tuple(
                    sorted(
                        value,
                        key=lambda item: (
                            _timestamp(
                                item[1]
                            )
                            or datetime.min.replace(
                                tzinfo=timezone.utc
                            )
                        ),
                    )
                )
                for key, value
                in evidence_by_resource.items()
            }
        ),
        events_by_resource=MappingProxyType(
            {
                key: tuple(
                    sorted(
                        value,
                        key=lambda item: (
                            _timestamp(
                                item
                            )
                            or datetime.min.replace(
                                tzinfo=timezone.utc
                            )
                        ),
                    )
                )
                for key, value
                in events_by_resource.items()
            }
        ),
        topology=MappingProxyType(
            {
                key: frozenset(
                    value
                )
                for key, value
                in topology_builder.items()
            }
        ),
    )


# ---------------------------------------------------------------------------
# Evidence
# ---------------------------------------------------------------------------

def make_evidence(
    value: Any,
    signal_type: TelemetrySignalType,
    *,
    policy: CorrelationPolicy,
) -> TelemetryEvidence:
    """Create a safe reference to normalized evidence."""

    return TelemetryEvidence(
        signal_type=signal_type,
        identifier=_identifier(
            value,
            signal_type,
        ),
        timestamp=_timestamp(
            value
        ),
        resource_id=_resource_id(
            value
        ),
        provider=_provider(
            value
        ),
        summary=_bounded_summary(
            value,
            signal_type=signal_type,
            maximum_length=(
                policy.maximum_summary_length
            ),
        ),
        attributes={
            key: item
            for key, item
            in {
                "trace_id": _trace_id(
                    value
                ),
                "span_id": _span_id(
                    value
                ),
                "severity": (
                    _severity(
                        value
                    )
                    if signal_type
                    == TelemetrySignalType.LOG
                    else None
                ),
                "status": (
                    _status(
                        value
                    )
                    if signal_type
                    in {
                        TelemetrySignalType.SPAN,
                        TelemetrySignalType.EVENT,
                    }
                    else None
                ),
            }.items()
            if item is not None
        },
    )


# ---------------------------------------------------------------------------
# Failure and change predicates
# ---------------------------------------------------------------------------

def _is_failure(
    signal_type: TelemetrySignalType,
    value: Any,
    policy: CorrelationPolicy,
) -> bool:
    """Return whether evidence represents failure/degradation."""

    if signal_type == TelemetrySignalType.LOG:
        return (
            _severity(
                value
            )
            in policy.error_log_severities
        )

    if signal_type == TelemetrySignalType.SPAN:
        return (
            _status(
                value
            )
            in policy.failure_span_statuses
        )

    if signal_type == TelemetrySignalType.EVENT:
        return (
            _status(
                value
            )
            in policy.failure_event_outcomes
        )

    return False


def _is_change_event(
    value: Any,
    policy: CorrelationPolicy,
) -> bool:
    """Return whether event represents a meaningful change."""

    return (
        _category(
            value
        )
        in policy.change_event_categories
        or _action(
            value
        )
        in policy.change_event_actions
    )


# ---------------------------------------------------------------------------
# Direct trace correlations
# ---------------------------------------------------------------------------

def correlate_logs_and_spans(
    result: NormalizationPipelineResult,
    index: TelemetryCorrelationIndex,
    *,
    window: TelemetryWindow,
    policy: CorrelationPolicy,
) -> tuple[
    TelemetryCorrelation,
    ...
]:
    """Correlate logs to spans and traces."""

    correlations: list[
        TelemetryCorrelation
    ] = []

    for trace_id, logs in index.logs_by_trace.items():
        spans = index.spans_by_trace.get(
            trace_id,
            (),
        )

        if not spans:
            continue

        if policy.correlate_logs_to_spans:
            for log in logs:
                span_id = _span_id(
                    log
                )

                if span_id is None:
                    continue

                span = index.spans_by_identity.get(
                    (
                        trace_id,
                        span_id,
                    )
                )

                if span is None:
                    continue

                evidence = (
                    make_evidence(
                        log,
                        TelemetrySignalType.LOG,
                        policy=policy,
                    ),
                    make_evidence(
                        span,
                        TelemetrySignalType.SPAN,
                        policy=policy,
                    ),
                )

                resource_ids = tuple(
                    dict.fromkeys(
                        identifier
                        for identifier
                        in (
                            _resource_id(
                                log
                            ),
                            _resource_id(
                                span
                            ),
                        )
                        if identifier
                    )
                )

                correlation = TelemetryCorrelation(
                    correlation_id=_stable_id(
                        CorrelationType.TRACE,
                        evidence,
                    ),
                    correlation_type=(
                        CorrelationType.TRACE
                    ),
                    confidence=(
                        TelemetryConfidence.VERY_HIGH
                    ),
                    window=_window_for_evidence(
                        evidence,
                        window,
                    ),
                    evidence=evidence,
                    resource_ids=resource_ids,
                    summary=(
                        "Log record matched a span "
                        f"through trace {trace_id} "
                        f"and span {span_id}."
                    ),
                    attributes={
                        "trace_id": trace_id,
                        "span_id": span_id,
                        "correlation.method": (
                            "trace_and_span_id"
                        ),
                    },
                )

                correlations.append(
                    correlation
                )

                if (
                    len(
                        correlations
                    )
                    >= policy.maximum_correlations
                ):
                    return tuple(
                        correlations
                    )

        if policy.correlate_logs_to_traces:
            evidence_values: list[
                TelemetryEvidence
            ] = []

            for log in logs:
                evidence_values.append(
                    make_evidence(
                        log,
                        TelemetrySignalType.LOG,
                        policy=policy,
                    )
                )

            for span in spans:
                evidence_values.append(
                    make_evidence(
                        span,
                        TelemetrySignalType.SPAN,
                        policy=policy,
                    )
                )

            evidence = tuple(
                evidence_values[
                    :policy.maximum_evidence_per_correlation
                ]
            )

            if len(
                evidence
            ) < 2:
                continue

            providers = {
                item.provider
                for item
                in evidence
                if item.provider
            }

            resources = tuple(
                dict.fromkeys(
                    item.resource_id
                    for item
                    in evidence
                    if item.resource_id
                )
            )

            correlation_type = (
                CorrelationType.DEPENDENCY
                if (
                    policy.correlate_cross_cloud_traces
                    and len(
                        providers
                    )
                    > 1
                )
                else CorrelationType.TRACE
            )

            confidence = (
                TelemetryConfidence.VERY_HIGH
                if len(
                    providers
                )
                <= 1
                else TelemetryConfidence.HIGH
            )

            correlations.append(
                TelemetryCorrelation(
                    correlation_id=_stable_id(
                        correlation_type,
                        evidence,
                    ),
                    correlation_type=(
                        correlation_type
                    ),
                    confidence=confidence,
                    window=_window_for_evidence(
                        evidence,
                        window,
                    ),
                    evidence=evidence,
                    resource_ids=resources,
                    summary=(
                        f"Trace {trace_id} connects "
                        f"{len(logs)} log record(s) and "
                        f"{len(spans)} span(s)"
                        + (
                            " across multiple cloud providers."
                            if len(
                                providers
                            )
                            > 1
                            else "."
                        )
                    ),
                    attributes={
                        "trace_id": trace_id,
                        "provider_count": len(
                            providers
                        ),
                        "resource_count": len(
                            resources
                        ),
                        "correlation.method": (
                            "trace_id"
                        ),
                    },
                )
            )

            if (
                len(
                    correlations
                )
                >= policy.maximum_correlations
            ):
                return tuple(
                    correlations
                )

    return tuple(
        correlations
    )


# ---------------------------------------------------------------------------
# Same-resource temporal correlations
# ---------------------------------------------------------------------------

def correlate_same_resource(
    index: TelemetryCorrelationIndex,
    *,
    window: TelemetryWindow,
    policy: CorrelationPolicy,
) -> tuple[
    TelemetryCorrelation,
    ...
]:
    """Correlate temporally nearby evidence on the same resource."""

    correlations: list[
        TelemetryCorrelation
    ] = []

    maximum_delta = timedelta(
        seconds=(
            policy.same_resource_window_seconds
        )
    )

    for resource_id, records in index.evidence_by_resource.items():
        for left_index, (
            left_type,
            left_value,
        ) in enumerate(
            records
        ):
            left_time = _timestamp(
                left_value
            )

            if left_time is None:
                continue

            for (
                right_type,
                right_value,
            ) in records[
                left_index + 1:
            ]:
                if left_type == right_type:
                    continue

                right_time = _timestamp(
                    right_value
                )

                if right_time is None:
                    continue

                delta = (
                    right_time
                    - left_time
                )

                if delta > maximum_delta:
                    break

                if delta < -maximum_delta:
                    continue

                # Avoid creating correlations for two purely informational
                # observations. At least one side should represent failure
                # or a meaningful change.
                if not (
                    _is_failure(
                        left_type,
                        left_value,
                        policy,
                    )
                    or _is_failure(
                        right_type,
                        right_value,
                        policy,
                    )
                    or (
                        left_type
                        == TelemetrySignalType.EVENT
                        and _is_change_event(
                            left_value,
                            policy,
                        )
                    )
                    or (
                        right_type
                        == TelemetrySignalType.EVENT
                        and _is_change_event(
                            right_value,
                            policy,
                        )
                    )
                ):
                    continue

                evidence = (
                    make_evidence(
                        left_value,
                        left_type,
                        policy=policy,
                    ),
                    make_evidence(
                        right_value,
                        right_type,
                        policy=policy,
                    ),
                )

                correlations.append(
                    TelemetryCorrelation(
                        correlation_id=_stable_id(
                            CorrelationType.RESOURCE,
                            evidence,
                        ),
                        correlation_type=(
                            CorrelationType.RESOURCE
                        ),
                        confidence=(
                            TelemetryConfidence.HIGH
                        ),
                        window=_window_for_evidence(
                            evidence,
                            window,
                        ),
                        evidence=evidence,
                        resource_ids=(
                            resource_id,
                        ),
                        summary=(
                            "Related telemetry occurred on "
                            f"resource {resource_id} within "
                            f"{abs(delta.total_seconds()):.1f} seconds."
                        ),
                        attributes={
                            "time_delta_seconds": (
                                delta.total_seconds()
                            ),
                            "correlation.method": (
                                "resource_and_time"
                            ),
                        },
                    )
                )

                if (
                    len(
                        correlations
                    )
                    >= policy.maximum_correlations
                ):
                    return tuple(
                        correlations
                    )

    return tuple(
        correlations
    )


# ---------------------------------------------------------------------------
# Change-to-failure correlations
# ---------------------------------------------------------------------------

def correlate_changes_to_failures(
    index: TelemetryCorrelationIndex,
    *,
    window: TelemetryWindow,
    policy: CorrelationPolicy,
) -> tuple[
    TelemetryCorrelation,
    ...
]:
    """Correlate configuration/deployment events with later failures."""

    correlations: list[
        TelemetryCorrelation
    ] = []

    maximum_delta = timedelta(
        seconds=(
            policy.change_failure_window_seconds
        )
    )

    for resource_id, records in index.evidence_by_resource.items():
        changes = tuple(
            value
            for signal_type, value
            in records
            if (
                signal_type
                == TelemetrySignalType.EVENT
                and _is_change_event(
                    value,
                    policy,
                )
            )
        )

        failures = tuple(
            (
                signal_type,
                value,
            )
            for signal_type, value
            in records
            if _is_failure(
                signal_type,
                value,
                policy,
            )
        )

        for change in changes:
            change_time = _timestamp(
                change
            )

            if change_time is None:
                continue

            matched: list[
                tuple[
                    TelemetrySignalType,
                    Any,
                ]
            ] = []

            for failure_type, failure in failures:
                failure_time = _timestamp(
                    failure
                )

                if failure_time is None:
                    continue

                delta = (
                    failure_time
                    - change_time
                )

                # A possible cause should precede the failure.
                if (
                    timedelta(0)
                    <= delta
                    <= maximum_delta
                ):
                    matched.append(
                        (
                            failure_type,
                            failure,
                        )
                    )

            if not matched:
                continue

            evidence_values = [
                make_evidence(
                    change,
                    TelemetrySignalType.EVENT,
                    policy=policy,
                )
            ]

            evidence_values.extend(
                make_evidence(
                    failure,
                    failure_type,
                    policy=policy,
                )
                for failure_type, failure
                in matched[
                    :(
                        policy.maximum_evidence_per_correlation
                        - 1
                    )
                ]
            )

            evidence = tuple(
                evidence_values
            )

            correlations.append(
                TelemetryCorrelation(
                    correlation_id=_stable_id(
                        CorrelationType.CONFIGURATION_CHANGE,
                        evidence,
                    ),
                    correlation_type=(
                        CorrelationType.CONFIGURATION_CHANGE
                    ),
                    confidence=(
                        TelemetryConfidence.MEDIUM
                    ),
                    window=_window_for_evidence(
                        evidence,
                        window,
                    ),
                    evidence=evidence,
                    resource_ids=(
                        resource_id,
                    ),
                    summary=(
                        f"{len(matched)} failure observation(s) "
                        "occurred after a configuration, deployment, "
                        f"lifecycle, identity, or security change on "
                        f"{resource_id}."
                    ),
                    attributes={
                        "event.category": (
                            _category(
                                change
                            )
                        ),
                        "event.action": (
                            _action(
                                change
                            )
                        ),
                        "failure_count": len(
                            matched
                        ),
                        "maximum_window_seconds": (
                            policy.change_failure_window_seconds
                        ),
                        "correlation.method": (
                            "change_before_failure"
                        ),
                    },
                )
            )

            if (
                len(
                    correlations
                )
                >= policy.maximum_correlations
            ):
                return tuple(
                    correlations
                )

    return tuple(
        correlations
    )


# ---------------------------------------------------------------------------
# Topology-aware failure correlations
# ---------------------------------------------------------------------------

def _topology_neighbors(
    topology: Mapping[
        str,
        frozenset[str],
    ],
    resource_id: str,
    *,
    maximum_depth: int,
) -> Mapping[str, int]:
    """Return neighboring resources and shortest topology depth."""

    depths: dict[
        str,
        int,
    ] = {}

    queue: deque[
        tuple[
            str,
            int,
        ]
    ] = deque(
        [
            (
                resource_id,
                0,
            )
        ]
    )

    seen = {
        resource_id
    }

    while queue:
        current, depth = (
            queue.popleft()
        )

        if depth >= maximum_depth:
            continue

        for neighbor in topology.get(
            current,
            frozenset(),
        ):
            if neighbor in seen:
                continue

            seen.add(
                neighbor
            )

            next_depth = (
                depth + 1
            )

            depths[
                neighbor
            ] = next_depth

            queue.append(
                (
                    neighbor,
                    next_depth,
                )
            )

    return MappingProxyType(
        depths
    )


def correlate_topology_failures(
    index: TelemetryCorrelationIndex,
    *,
    window: TelemetryWindow,
    policy: CorrelationPolicy,
) -> tuple[
    TelemetryCorrelation,
    ...
]:
    """Correlate failures on topologically related resources."""

    failures_by_resource: dict[
        str,
        tuple[
            tuple[
                TelemetrySignalType,
                Any,
            ],
            ...,
        ],
    ] = {}

    for resource_id, records in index.evidence_by_resource.items():
        failures = tuple(
            (
                signal_type,
                value,
            )
            for signal_type, value
            in records
            if _is_failure(
                signal_type,
                value,
                policy,
            )
        )

        if failures:
            failures_by_resource[
                resource_id
            ] = failures

    maximum_delta = timedelta(
        seconds=(
            policy.topology_window_seconds
        )
    )

    correlations: list[
        TelemetryCorrelation
    ] = []

    seen_pairs: set[
        tuple[
            str,
            str,
        ]
    ] = set()

    for source_id, source_failures in failures_by_resource.items():
        neighbors = _topology_neighbors(
            index.topology,
            source_id,
            maximum_depth=(
                policy.topology_max_depth
            ),
        )

        for target_id, depth in neighbors.items():
            target_failures = (
                failures_by_resource.get(
                    target_id
                )
            )

            if not target_failures:
                continue

            pair = tuple(
                sorted(
                    (
                        source_id,
                        target_id,
                    )
                )
            )

            if pair in seen_pairs:
                continue

            matched: list[
                tuple[
                    TelemetrySignalType,
                    Any,
                ]
            ] = []

            for source_type, source in source_failures:
                source_time = _timestamp(
                    source
                )

                if source_time is None:
                    continue

                for target_type, target in target_failures:
                    target_time = _timestamp(
                        target
                    )

                    if target_time is None:
                        continue

                    if abs(
                        target_time
                        - source_time
                    ) <= maximum_delta:
                        matched.extend(
                            (
                                (
                                    source_type,
                                    source,
                                ),
                                (
                                    target_type,
                                    target,
                                ),
                            )
                        )

            if not matched:
                continue

            seen_pairs.add(
                pair
            )

            evidence = tuple(
                make_evidence(
                    value,
                    signal_type,
                    policy=policy,
                )
                for signal_type, value
                in matched[
                    :policy.maximum_evidence_per_correlation
                ]
            )

            confidence = (
                TelemetryConfidence.HIGH
                if depth == 1
                else TelemetryConfidence.MEDIUM
            )

            correlations.append(
                TelemetryCorrelation(
                    correlation_id=_stable_id(
                        CorrelationType.FAILURE_CHAIN,
                        evidence,
                    ),
                    correlation_type=(
                        CorrelationType.FAILURE_CHAIN
                    ),
                    confidence=confidence,
                    window=_window_for_evidence(
                        evidence,
                        window,
                    ),
                    evidence=evidence,
                    resource_ids=pair,
                    summary=(
                        "Failures occurred on topologically related "
                        f"resources {source_id} and {target_id} "
                        f"within {policy.topology_window_seconds:.0f} "
                        f"seconds at graph depth {depth}."
                    ),
                    attributes={
                        "topology.depth": depth,
                        "correlation.method": (
                            "topology_and_time"
                        ),
                    },
                )
            )

            if (
                len(
                    correlations
                )
                >= policy.maximum_correlations
            ):
                return tuple(
                    correlations
                )

    return tuple(
        correlations
    )


# ---------------------------------------------------------------------------
# Result
# ---------------------------------------------------------------------------

@dataclass(
    frozen=True,
    slots=True,
    kw_only=True,
)
class CorrelationResult:
    """Output of one telemetry correlation pass."""

    correlations: tuple[
        TelemetryCorrelation,
        ...
    ]

    generated_at: datetime = field(
        default_factory=utc_now
    )

    by_type: Mapping[str, int] = field(
        default_factory=lambda: MappingProxyType({})
    )

    attributes: Mapping[str, Any] = field(
        default_factory=lambda: MappingProxyType({})
    )

    def __post_init__(self) -> None:
        object.__setattr__(
            self,
            "correlations",
            tuple(
                self.correlations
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

        if self.by_type:
            by_type = {
                str(
                    key
                ): int(
                    value
                )
                for key, value
                in self.by_type.items()
            }

        else:
            counts: defaultdict[
                str,
                int,
            ] = defaultdict(
                int
            )

            for correlation in (
                self.correlations
            ):
                counts[
                    correlation.correlation_type.value
                ] += 1

            by_type = dict(
                counts
            )

        object.__setattr__(
            self,
            "by_type",
            MappingProxyType(
                by_type
            ),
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
        """Return safe correlation summary."""

        return {
            "correlation_count": len(
                self.correlations
            ),
            "by_type": dict(
                sorted(
                    self.by_type.items()
                )
            ),
            "generated_at": (
                self.generated_at.isoformat()
            ),
        }


# ---------------------------------------------------------------------------
# Pipeline
# ---------------------------------------------------------------------------

def correlate_telemetry(
    result: NormalizationPipelineResult,
    *,
    window: TelemetryWindow | None = None,
    policy: CorrelationPolicy | None = None,
) -> CorrelationResult:
    """Run all enabled telemetry correlation passes."""

    policy = (
        policy
        or CorrelationPolicy()
    )

    if window is None:
        timestamps: list[
            datetime
        ] = []

        for collection in (
            result.logs,
            result.spans,
            result.events,
        ):
            for item in collection:
                timestamp = _timestamp(
                    item
                )

                if timestamp is not None:
                    timestamps.append(
                        timestamp
                    )

                end_time = _end_timestamp(
                    item
                )

                if end_time is not None:
                    timestamps.append(
                        end_time
                    )

        if timestamps:
            window = TelemetryWindow(
                start=min(
                    timestamps
                ),
                end=max(
                    timestamps
                ),
            )

        else:
            window = TelemetryWindow(
                start=(
                    result.started_at
                ),
                end=(
                    result.completed_at
                ),
            )

    index = build_correlation_index(
        result,
        policy=policy,
    )

    correlations: list[
        TelemetryCorrelation
    ] = []

    if (
        policy.correlate_logs_to_spans
        or policy.correlate_logs_to_traces
    ):
        correlations.extend(
            correlate_logs_and_spans(
                result,
                index,
                window=window,
                policy=policy,
            )
        )

    if policy.correlate_same_resource:
        correlations.extend(
            correlate_same_resource(
                index,
                window=window,
                policy=policy,
            )
        )

    if policy.correlate_change_to_failure:
        correlations.extend(
            correlate_changes_to_failures(
                index,
                window=window,
                policy=policy,
            )
        )

    if policy.correlate_topology_failures:
        correlations.extend(
            correlate_topology_failures(
                index,
                window=window,
                policy=policy,
            )
        )

    deduplicated: dict[
        str,
        TelemetryCorrelation,
    ] = {}

    for correlation in correlations:
        existing = deduplicated.get(
            correlation.correlation_id
        )

        if existing is None:
            deduplicated[
                correlation.correlation_id
            ] = correlation

        elif (
            len(
                correlation.evidence
            )
            > len(
                existing.evidence
            )
        ):
            deduplicated[
                correlation.correlation_id
            ] = correlation

        if (
            len(
                deduplicated
            )
            >= policy.maximum_correlations
        ):
            break

    selected = tuple(
        sorted(
            deduplicated.values(),
            key=lambda item: (
                item.window.start,
                item.correlation_type.value,
                item.correlation_id,
            ),
        )
    )

    return CorrelationResult(
        correlations=selected,
        attributes={
            "resource_count": len(
                index.resources
            ),
            "topology_node_count": len(
                index.topology
            ),
            "trace_count": len(
                index.spans_by_trace
            ),
        },
    )


def correlate(
    result: NormalizationPipelineResult,
    *,
    window: TelemetryWindow | None = None,
    policy: CorrelationPolicy | None = None,
) -> tuple[
    TelemetryCorrelation,
    ...
]:
    """Convenience function returning only correlations."""

    return correlate_telemetry(
        result,
        window=window,
        policy=policy,
    ).correlations


# ---------------------------------------------------------------------------
# Public API
# ---------------------------------------------------------------------------

__all__ = [
    "CorrelationPolicy",
    "CorrelationResult",
    "TelemetryCorrelationIndex",
    "build_correlation_index",
    "correlate",
    "correlate_changes_to_failures",
    "correlate_logs_and_spans",
    "correlate_same_resource",
    "correlate_telemetry",
    "correlate_topology_failures",
    "make_evidence",
    "utc_now",
]
