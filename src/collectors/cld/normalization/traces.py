"""
Canonical distributed-trace normalization for the OSHA cloud collector.

This module converts provider-native tracing records into provider-neutral
CloudSpan objects.

The model follows OpenTelemetry tracing concepts where practical:

- trace ID
- span ID
- parent span ID
- span name
- span kind
- start/end timestamps
- duration
- status code
- status message
- ResourceRef
- instrumentation scope
- span attributes
- span events
- span links
- trace flags

Supported upstream sources can include:

- OpenTelemetry
- AWS X-Ray
- Azure Application Insights
- Google Cloud Trace
- IBM Instana / tracing integrations
- Jaeger
- Zipkin
- provider-native application tracing systems

Trace normalization is particularly useful for cross-domain topology and
service correlation because a trace provides observed runtime evidence that
one resource called another.

Security boundary:

Span attributes, events, and links must never retain:

- passwords
- access tokens
- refresh tokens
- session tokens
- client secrets
- API keys
- Authorization header values
- cookies
- private keys
- database passwords
- request bodies
- response bodies
- customer payloads

Sensitive-key attributes are omitted using normalization.values safeguards.
"""

from __future__ import annotations

import re
from collections import Counter, defaultdict
from collections.abc import Iterable, Mapping
from dataclasses import dataclass, field
from datetime import datetime, timezone
from enum import StrEnum
from types import MappingProxyType
from typing import Any

from ..core.models import (
    CloudResource,
    ResourceRef,
)
from .context import (
    NormalizationContext,
    NormalizationInputKind,
    NormalizationWarning,
    NormalizationWarningCode,
)
from .values import (
    normalize_datetime,
    normalize_int,
    normalize_safe_attributes,
    normalize_string,
)


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def _require_text(
    name: str,
    value: str,
) -> str:
    """Validate required text."""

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
    """Return immutable shallow mapping."""

    if not values:
        return MappingProxyType({})

    return MappingProxyType(
        dict(values)
    )


# ---------------------------------------------------------------------------
# Span kind
# ---------------------------------------------------------------------------

class SpanKind(StrEnum):
    """OpenTelemetry-style span kind."""

    INTERNAL = "internal"

    SERVER = "server"

    CLIENT = "client"

    PRODUCER = "producer"

    CONSUMER = "consumer"

    UNKNOWN = "unknown"


SPAN_KIND_ALIASES: Mapping[
    str,
    SpanKind,
] = MappingProxyType(
    {
        "internal":
            SpanKind.INTERNAL,
        "local":
            SpanKind.INTERNAL,

        "server":
            SpanKind.SERVER,
        "inbound":
            SpanKind.SERVER,
        "request":
            SpanKind.SERVER,

        "client":
            SpanKind.CLIENT,
        "outbound":
            SpanKind.CLIENT,
        "dependency":
            SpanKind.CLIENT,

        "producer":
            SpanKind.PRODUCER,
        "publisher":
            SpanKind.PRODUCER,
        "publish":
            SpanKind.PRODUCER,

        "consumer":
            SpanKind.CONSUMER,
        "subscriber":
            SpanKind.CONSUMER,
        "receive":
            SpanKind.CONSUMER,
    }
)


# ---------------------------------------------------------------------------
# Span status
# ---------------------------------------------------------------------------

class SpanStatusCode(StrEnum):
    """OpenTelemetry-style span status code."""

    UNSET = "unset"

    OK = "ok"

    ERROR = "error"


SPAN_STATUS_ALIASES: Mapping[
    str,
    SpanStatusCode,
] = MappingProxyType(
    {
        "unset":
            SpanStatusCode.UNSET,
        "unknown":
            SpanStatusCode.UNSET,

        "ok":
            SpanStatusCode.OK,
        "success":
            SpanStatusCode.OK,
        "successful":
            SpanStatusCode.OK,
        "passed":
            SpanStatusCode.OK,

        "error":
            SpanStatusCode.ERROR,
        "failed":
            SpanStatusCode.ERROR,
        "failure":
            SpanStatusCode.ERROR,
        "fault":
            SpanStatusCode.ERROR,
        "faulted":
            SpanStatusCode.ERROR,
    }
)


# ---------------------------------------------------------------------------
# Link relationship
# ---------------------------------------------------------------------------

class SpanLinkType(StrEnum):
    """Semantic meaning of a span link."""

    FOLLOWS_FROM = "follows_from"

    BATCH = "batch"

    ASYNC = "async"

    RETRY = "retry"

    RELATED = "related"

    UNKNOWN = "unknown"


# ---------------------------------------------------------------------------
# Trace identifier normalization
# ---------------------------------------------------------------------------

def normalize_trace_id(
    value: Any,
    *,
    context: NormalizationContext,
    field: str = "trace.trace_id",
) -> tuple[
    str | None,
    NormalizationContext,
]:
    """Normalize a 128-bit hexadecimal trace ID."""

    if value is None:
        return (
            None,
            context,
        )

    original = str(
        value
    ).strip()

    text = re.sub(
        r"[^0-9a-fA-F]",
        "",
        original,
    ).lower()

    if (
        len(
            text
        )
        != 32
    ):
        context = context.warn(
            NormalizationWarningCode.INVALID_VALUE,
            (
                "Trace identifier is not a "
                "128-bit hexadecimal value."
            ),
            field=field,
        )

        return (
            None,
            context,
        )

    if set(
        text
    ) == {
        "0"
    }:
        context = context.warn(
            NormalizationWarningCode.INVALID_VALUE,
            (
                "All-zero trace identifier "
                "is invalid."
            ),
            field=field,
        )

        return (
            None,
            context,
        )

    return (
        text,
        context,
    )


def normalize_span_id(
    value: Any,
    *,
    context: NormalizationContext,
    field: str = "trace.span_id",
) -> tuple[
    str | None,
    NormalizationContext,
]:
    """Normalize a 64-bit hexadecimal span ID."""

    if value is None:
        return (
            None,
            context,
        )

    original = str(
        value
    ).strip()

    text = re.sub(
        r"[^0-9a-fA-F]",
        "",
        original,
    ).lower()

    if (
        len(
            text
        )
        != 16
    ):
        context = context.warn(
            NormalizationWarningCode.INVALID_VALUE,
            (
                "Span identifier is not a "
                "64-bit hexadecimal value."
            ),
            field=field,
        )

        return (
            None,
            context,
        )

    if set(
        text
    ) == {
        "0"
    }:
        context = context.warn(
            NormalizationWarningCode.INVALID_VALUE,
            (
                "All-zero span identifier "
                "is invalid."
            ),
            field=field,
        )

        return (
            None,
            context,
        )

    return (
        text,
        context,
    )


# ---------------------------------------------------------------------------
# Span event
# ---------------------------------------------------------------------------

@dataclass(
    frozen=True,
    slots=True,
    kw_only=True,
)
class CloudSpanEvent:
    """Event associated with one normalized span."""

    name: str

    timestamp: datetime

    attributes: Mapping[str, Any] = field(
        default_factory=lambda: MappingProxyType({})
    )

    dropped_attribute_count: int = 0

    def __post_init__(self) -> None:
        object.__setattr__(
            self,
            "name",
            _require_text(
                "name",
                self.name,
            ),
        )

        if (
            self.timestamp.tzinfo is None
            or self.timestamp.utcoffset()
            is None
        ):
            raise ValueError(
                "timestamp must be timezone-aware"
            )

        object.__setattr__(
            self,
            "timestamp",
            self.timestamp.astimezone(
                timezone.utc
            ),
        )

        if (
            self.dropped_attribute_count
            < 0
        ):
            raise ValueError(
                "dropped_attribute_count "
                "must not be negative"
            )

        object.__setattr__(
            self,
            "attributes",
            _freeze_mapping(
                self.attributes
            ),
        )


# ---------------------------------------------------------------------------
# Span link
# ---------------------------------------------------------------------------

@dataclass(
    frozen=True,
    slots=True,
    kw_only=True,
)
class CloudSpanLink:
    """Link from a span to another trace/span."""

    trace_id: str

    span_id: str

    link_type: SpanLinkType = (
        SpanLinkType.UNKNOWN
    )

    attributes: Mapping[str, Any] = field(
        default_factory=lambda: MappingProxyType({})
    )

    trace_state: str | None = None

    def __post_init__(self) -> None:
        object.__setattr__(
            self,
            "trace_id",
            _require_text(
                "trace_id",
                self.trace_id,
            ),
        )

        object.__setattr__(
            self,
            "span_id",
            _require_text(
                "span_id",
                self.span_id,
            ),
        )

        object.__setattr__(
            self,
            "trace_state",
            _optional_text(
                self.trace_state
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
# Canonical span
# ---------------------------------------------------------------------------

@dataclass(
    frozen=True,
    slots=True,
    kw_only=True,
)
class CloudSpan:
    """Provider-neutral distributed tracing span."""

    resource: ResourceRef

    trace_id: str

    span_id: str

    name: str

    start_time: datetime

    end_time: datetime

    kind: SpanKind = (
        SpanKind.INTERNAL
    )

    parent_span_id: str | None = None

    status_code: SpanStatusCode = (
        SpanStatusCode.UNSET
    )

    status_message: str | None = None

    trace_state: str | None = None

    flags: int | None = None

    instrumentation_scope: str | None = None

    instrumentation_version: str | None = None

    events: tuple[
        CloudSpanEvent,
        ...
    ] = ()

    links: tuple[
        CloudSpanLink,
        ...
    ] = ()

    attributes: Mapping[str, Any] = field(
        default_factory=lambda: MappingProxyType({})
    )

    provider_span_id: str | None = None

    def __post_init__(self) -> None:
        for name in (
            "trace_id",
            "span_id",
            "name",
        ):
            object.__setattr__(
                self,
                name,
                _require_text(
                    name,
                    getattr(
                        self,
                        name,
                    ),
                ),
            )

        for name in (
            "start_time",
            "end_time",
        ):
            value = getattr(
                self,
                name,
            )

            if (
                value.tzinfo is None
                or value.utcoffset() is None
            ):
                raise ValueError(
                    f"{name} must be timezone-aware"
                )

            object.__setattr__(
                self,
                name,
                value.astimezone(
                    timezone.utc
                ),
            )

        if (
            self.end_time
            < self.start_time
        ):
            raise ValueError(
                "end_time must not precede "
                "start_time"
            )

        for name in (
            "parent_span_id",
            "status_message",
            "trace_state",
            "instrumentation_scope",
            "instrumentation_version",
            "provider_span_id",
        ):
            object.__setattr__(
                self,
                name,
                _optional_text(
                    getattr(
                        self,
                        name,
                    )
                ),
            )

        if (
            self.flags is not None
            and self.flags < 0
        ):
            raise ValueError(
                "flags must not be negative"
            )

        object.__setattr__(
            self,
            "events",
            tuple(
                self.events
            ),
        )

        object.__setattr__(
            self,
            "links",
            tuple(
                self.links
            ),
        )

        object.__setattr__(
            self,
            "attributes",
            _freeze_mapping(
                self.attributes
            ),
        )

    @property
    def duration_seconds(
        self,
    ) -> float:
        """Return span duration in seconds."""

        return (
            self.end_time
            - self.start_time
        ).total_seconds()

    @property
    def duration_ms(
        self,
    ) -> float:
        """Return span duration in milliseconds."""

        return (
            self.duration_seconds
            * 1000.0
        )

    @property
    def root(
        self,
    ) -> bool:
        """Return whether this is a root span."""

        return (
            self.parent_span_id
            is None
        )

    @property
    def error(
        self,
    ) -> bool:
        """Return whether span status is ERROR."""

        return (
            self.status_code
            == SpanStatusCode.ERROR
        )


# ---------------------------------------------------------------------------
# Input event/link
# ---------------------------------------------------------------------------

@dataclass(
    frozen=True,
    slots=True,
    kw_only=True,
)
class SpanEventInput:
    """Provider-neutral span event input."""

    name: Any

    timestamp: Any

    attributes: Any = None

    dropped_attribute_count: Any = 0


@dataclass(
    frozen=True,
    slots=True,
    kw_only=True,
)
class SpanLinkInput:
    """Provider-neutral span link input."""

    trace_id: Any

    span_id: Any

    link_type: (
        SpanLinkType
        | str
        | None
    ) = None

    attributes: Any = None

    trace_state: Any = None


# ---------------------------------------------------------------------------
# Span input
# ---------------------------------------------------------------------------

@dataclass(
    frozen=True,
    slots=True,
    kw_only=True,
)
class SpanNormalizationInput:
    """Provider-neutral input for one trace span."""

    resource: ResourceRef | None = None

    resource_id: str | None = None

    trace_id: Any = None

    span_id: Any = None

    parent_span_id: Any = None

    name: Any = None

    kind: (
        SpanKind
        | str
        | None
    ) = None

    start_time: Any = None

    end_time: Any = None

    duration_seconds: Any = None

    status_code: (
        SpanStatusCode
        | str
        | None
    ) = None

    status_message: Any = None

    trace_state: Any = None

    flags: Any = None

    instrumentation_scope: Any = None

    instrumentation_version: Any = None

    events: tuple[
        SpanEventInput,
        ...
    ] = ()

    links: tuple[
        SpanLinkInput,
        ...
    ] = ()

    attributes: Any = None

    provider_span_id: Any = None

    source_operation: str | None = None

    metadata: Mapping[str, Any] = field(
        default_factory=lambda: MappingProxyType({})
    )

    def __post_init__(self) -> None:
        object.__setattr__(
            self,
            "resource_id",
            _optional_text(
                self.resource_id
            ),
        )

        object.__setattr__(
            self,
            "events",
            tuple(
                self.events
            ),
        )

        object.__setattr__(
            self,
            "links",
            tuple(
                self.links
            ),
        )

        object.__setattr__(
            self,
            "source_operation",
            _optional_text(
                self.source_operation
            ),
        )

        object.__setattr__(
            self,
            "metadata",
            _freeze_mapping(
                self.metadata
            ),
        )

        if (
            self.resource is None
            and self.resource_id is None
        ):
            raise ValueError(
                "span requires resource "
                "or resource_id"
            )


# ---------------------------------------------------------------------------
# Result
# ---------------------------------------------------------------------------

@dataclass(
    frozen=True,
    slots=True,
    kw_only=True,
)
class SpanNormalizationResult:
    """Result of normalizing one provider trace span."""

    span: CloudSpan | None

    context: NormalizationContext

    duplicate: bool = False

    unresolved_resource_id: str | None = None

    dropped: bool = False

    @property
    def warnings(
        self,
    ) -> tuple[
        NormalizationWarning,
        ...
    ]:
        """Return normalization warnings."""

        return self.context.warnings


# ---------------------------------------------------------------------------
# Resource index
# ---------------------------------------------------------------------------

class TraceResourceIndex:
    """Resolve canonical/native resource IDs for spans."""

    __slots__ = (
        "_canonical",
        "_native",
        "_ambiguous_native",
    )

    def __init__(
        self,
        resources: Iterable[
            CloudResource
        ] = (),
    ) -> None:
        self._canonical: dict[
            str,
            CloudResource,
        ] = {}

        self._native: dict[
            str,
            CloudResource,
        ] = {}

        self._ambiguous_native: set[
            str
        ] = set()

        for resource in resources:
            self.add(
                resource
            )

    def add(
        self,
        resource: CloudResource,
    ) -> None:
        """Register resource."""

        self._canonical[
            resource.resource_id
        ] = resource

        existing = (
            self._native.get(
                resource.native_id
            )
        )

        if (
            existing is not None
            and existing.resource_id
            != resource.resource_id
        ):
            self._ambiguous_native.add(
                resource.native_id
            )

            return

        self._native[
            resource.native_id
        ] = resource

    def resolve(
        self,
        identifier: str,
    ) -> CloudResource | None:
        """Resolve canonical or native resource ID."""

        resource = (
            self._canonical.get(
                identifier
            )
        )

        if resource is not None:
            return resource

        if (
            identifier
            in self._ambiguous_native
        ):
            return None

        return self._native.get(
            identifier
        )

    def ambiguous(
        self,
        identifier: str,
    ) -> bool:
        """Return whether native identifier is ambiguous."""

        return (
            identifier
            in self._ambiguous_native
        )


# ---------------------------------------------------------------------------
# Normalizer
# ---------------------------------------------------------------------------

class TraceNormalizer:
    """Normalize provider-native distributed tracing spans."""

    __slots__ = (
        "_context",
        "_resources",
        "_seen",
    )

    def __init__(
        self,
        context: NormalizationContext,
        *,
        resources: Iterable[
            CloudResource
        ] = (),
        index: TraceResourceIndex | None = None,
    ) -> None:
        span_kind = getattr(
            NormalizationInputKind,
            "SPAN",
            getattr(
                NormalizationInputKind,
                "TRACE",
                NormalizationInputKind.OTHER,
            ),
        )

        self._context = context.child(
            input_kind=span_kind,
        )

        self._resources = (
            index
            if index is not None
            else TraceResourceIndex(
                resources
            )
        )

        self._seen: set[
            tuple[
                str,
                str,
                str,
            ]
        ] = set()

    @property
    def context(
        self,
    ) -> NormalizationContext:
        """Return root trace-normalization context."""

        return self._context

    # ------------------------------------------------------------------
    # Main normalization
    # ------------------------------------------------------------------

    def normalize(
        self,
        item: SpanNormalizationInput,
    ) -> SpanNormalizationResult:
        """Normalize one provider tracing span."""

        context = self._context

        if item.source_operation:
            context = context.with_provenance(
                source_operation=(
                    item.source_operation
                ),
            )

        resource, unresolved, context = (
            self._resolve_resource(
                item,
                context,
            )
        )

        trace_id, context = (
            normalize_trace_id(
                item.trace_id,
                context=context,
            )
        )

        span_id, context = (
            normalize_span_id(
                item.span_id,
                context=context,
            )
        )

        parent_span_id, context = (
            normalize_span_id(
                item.parent_span_id,
                context=context,
                field=(
                    "trace.parent_span_id"
                ),
            )
        )

        name, context = normalize_string(
            item.name,
            context=context,
            field="trace.name",
            required=True,
            max_length=2048,
        )

        kind, context = (
            self.normalize_kind(
                item.kind,
                context=context,
            )
        )

        start_time, context = (
            normalize_datetime(
                item.start_time,
                context=context,
                field="trace.start_time",
                default=None,
            )
        )

        end_time, context = (
            normalize_datetime(
                item.end_time,
                context=context,
                field="trace.end_time",
                default=None,
            )
        )

        if (
            end_time is None
            and start_time is not None
            and item.duration_seconds
            is not None
        ):
            duration, context = (
                self._normalize_duration(
                    item.duration_seconds,
                    context=context,
                )
            )

            if duration is not None:
                from datetime import timedelta

                end_time = (
                    start_time
                    + timedelta(
                        seconds=duration
                    )
                )

        if (
            start_time is not None
            and end_time is not None
            and end_time < start_time
        ):
            context = context.warn(
                NormalizationWarningCode.INVALID_VALUE,
                (
                    "Trace span end time occurs "
                    "before start time."
                ),
                field="trace.end_time",
            )

            end_time = None

        status_code, context = (
            self.normalize_status(
                item.status_code,
                context=context,
            )
        )

        status_message, context = (
            normalize_string(
                item.status_message,
                context=context,
                field=(
                    "trace.status_message"
                ),
                max_length=4096,
            )
        )

        trace_state, context = (
            normalize_string(
                item.trace_state,
                context=context,
                field="trace.trace_state",
                max_length=1024,
            )
        )

        flags, context = normalize_int(
            item.flags,
            context=context,
            field="trace.flags",
            default=None,
            minimum=0,
        )

        instrumentation_scope, context = (
            normalize_string(
                item.instrumentation_scope,
                context=context,
                field=(
                    "trace.instrumentation_scope"
                ),
                max_length=1024,
            )
        )

        instrumentation_version, context = (
            normalize_string(
                item.instrumentation_version,
                context=context,
                field=(
                    "trace.instrumentation_version"
                ),
                max_length=256,
            )
        )

        provider_span_id, context = (
            normalize_string(
                item.provider_span_id,
                context=context,
                field="trace.provider_span_id",
                max_length=1024,
            )
        )

        attributes, context = (
            normalize_safe_attributes(
                item.attributes,
                context=context,
                field="trace.attributes",
            )
        )

        metadata, context = (
            normalize_safe_attributes(
                item.metadata,
                context=context,
                field="trace.metadata",
            )
        )

        events, context = (
            self._normalize_events(
                item.events,
                context=context,
                span_start=(
                    start_time
                ),
                span_end=(
                    end_time
                ),
            )
        )

        links, context = (
            self._normalize_links(
                item.links,
                context=context,
            )
        )

        if (
            parent_span_id is not None
            and span_id is not None
            and parent_span_id
            == span_id
        ):
            context = context.warn(
                NormalizationWarningCode.INVALID_VALUE,
                (
                    "Trace span cannot be its "
                    "own parent."
                ),
                field=(
                    "trace.parent_span_id"
                ),
            )

            parent_span_id = None

        canonical_attributes = {
            **dict(
                attributes
            ),
            "normalization.collection_id": (
                context.collection_id
            ),
            "normalization.trace.kind": (
                kind.value
            ),
            "normalization.trace.status": (
                status_code.value
            ),
        }

        for key, value in (
            metadata.items()
        ):
            canonical_attributes[
                "normalization."
                + key
            ] = value

        required = (
            resource,
            trace_id,
            span_id,
            name,
            start_time,
            end_time,
        )

        if any(
            value is None
            for value
            in required
        ):
            context = context.warn(
                NormalizationWarningCode.PARTIAL_DATA,
                (
                    "Trace span was dropped because "
                    "one or more required fields "
                    "could not be normalized."
                ),
                field="trace",
            )

            return SpanNormalizationResult(
                span=None,
                context=context,
                unresolved_resource_id=(
                    unresolved
                ),
                dropped=True,
            )

        assert resource is not None
        assert trace_id is not None
        assert span_id is not None
        assert name is not None
        assert start_time is not None
        assert end_time is not None

        duplicate_key = (
            resource.resource_id,
            trace_id,
            span_id,
        )

        if duplicate_key in self._seen:
            context = context.warn(
                NormalizationWarningCode.DUPLICATE,
                (
                    "Duplicate trace span was "
                    "not emitted."
                ),
                attributes={
                    "resource_id": (
                        resource.resource_id
                    ),
                    "trace_id": (
                        trace_id
                    ),
                    "span_id": (
                        span_id
                    ),
                },
            )

            return SpanNormalizationResult(
                span=None,
                context=context,
                duplicate=True,
            )

        self._seen.add(
            duplicate_key
        )

        return SpanNormalizationResult(
            span=CloudSpan(
                resource=resource,
                trace_id=trace_id,
                span_id=span_id,
                parent_span_id=(
                    parent_span_id
                ),
                name=name,
                kind=kind,
                start_time=start_time,
                end_time=end_time,
                status_code=(
                    status_code
                ),
                status_message=(
                    status_message
                ),
                trace_state=trace_state,
                flags=flags,
                instrumentation_scope=(
                    instrumentation_scope
                ),
                instrumentation_version=(
                    instrumentation_version
                ),
                events=events,
                links=links,
                attributes=(
                    canonical_attributes
                ),
                provider_span_id=(
                    provider_span_id
                ),
            ),
            context=context,
        )

    # ------------------------------------------------------------------
    # Resource resolution
    # ------------------------------------------------------------------

    def _resolve_resource(
        self,
        item: SpanNormalizationInput,
        context: NormalizationContext,
    ) -> tuple[
        ResourceRef | None,
        str | None,
        NormalizationContext,
    ]:
        """Resolve span resource."""

        if item.resource is not None:
            return (
                item.resource,
                None,
                context,
            )

        assert item.resource_id is not None

        resource = (
            self._resources.resolve(
                item.resource_id
            )
        )

        if resource is not None:
            return (
                resource.ref,
                None,
                context,
            )

        if self._resources.ambiguous(
            item.resource_id
        ):
            context = context.warn(
                NormalizationWarningCode.AMBIGUOUS_VALUE,
                (
                    "Trace native resource "
                    "identifier matched multiple "
                    "resources."
                ),
                field="trace.resource_id",
                native_value=(
                    item.resource_id
                ),
            )

        else:
            context = context.warn(
                NormalizationWarningCode.UNRESOLVED_REFERENCE,
                (
                    "Trace resource could not "
                    "be resolved."
                ),
                field="trace.resource_id",
                native_value=(
                    item.resource_id
                ),
            )

        return (
            None,
            item.resource_id,
            context,
        )

    # ------------------------------------------------------------------
    # Kind
    # ------------------------------------------------------------------

    @staticmethod
    def normalize_kind(
        value: (
            SpanKind
            | str
            | None
        ),
        *,
        context: NormalizationContext,
    ) -> tuple[
        SpanKind,
        NormalizationContext,
    ]:
        """Normalize span kind."""

        if value is None:
            return (
                SpanKind.INTERNAL,
                context,
            )

        if isinstance(
            value,
            SpanKind,
        ):
            return (
                value,
                context,
            )

        normalized = (
            str(
                value
            )
            .strip()
            .lower()
            .replace(
                "-",
                "_",
            )
        )

        kind = (
            SPAN_KIND_ALIASES.get(
                normalized
            )
        )

        if kind is None:
            context = context.warn(
                NormalizationWarningCode.UNKNOWN_VALUE,
                (
                    "Trace span kind could "
                    "not be mapped."
                ),
                field="trace.kind",
                native_value=value,
            )

            kind = (
                SpanKind.UNKNOWN
            )

        return (
            kind,
            context,
        )

    # ------------------------------------------------------------------
    # Status
    # ------------------------------------------------------------------

    @staticmethod
    def normalize_status(
        value: (
            SpanStatusCode
            | str
            | None
        ),
        *,
        context: NormalizationContext,
    ) -> tuple[
        SpanStatusCode,
        NormalizationContext,
    ]:
        """Normalize span status."""

        if value is None:
            return (
                SpanStatusCode.UNSET,
                context,
            )

        if isinstance(
            value,
            SpanStatusCode,
        ):
            return (
                value,
                context,
            )

        normalized = (
            str(
                value
            )
            .strip()
            .lower()
        )

        status = (
            SPAN_STATUS_ALIASES.get(
                normalized
            )
        )

        if status is None:
            context = context.warn(
                NormalizationWarningCode.UNKNOWN_VALUE,
                (
                    "Trace span status could "
                    "not be mapped."
                ),
                field="trace.status_code",
                native_value=value,
            )

            status = (
                SpanStatusCode.UNSET
            )

        return (
            status,
            context,
        )

    # ------------------------------------------------------------------
    # Duration
    # ------------------------------------------------------------------

    @staticmethod
    def _normalize_duration(
        value: Any,
        *,
        context: NormalizationContext,
    ) -> tuple[
        float | None,
        NormalizationContext,
    ]:
        """Normalize explicit span duration in seconds."""

        from .values import normalize_float

        duration, context = normalize_float(
            value,
            context=context,
            field="trace.duration_seconds",
            default=None,
            minimum=0.0,
        )

        return (
            duration,
            context,
        )

    # ------------------------------------------------------------------
    # Events
    # ------------------------------------------------------------------

    def _normalize_events(
        self,
        values: Iterable[
            SpanEventInput
        ],
        *,
        context: NormalizationContext,
        span_start: datetime | None,
        span_end: datetime | None,
    ) -> tuple[
        tuple[
            CloudSpanEvent,
            ...
        ],
        NormalizationContext,
    ]:
        """Normalize events attached to a span."""

        events: list[
            CloudSpanEvent
        ] = []

        for value in values:
            name, context = normalize_string(
                value.name,
                context=context,
                field="trace.event.name",
                required=True,
                max_length=1024,
            )

            timestamp, context = (
                normalize_datetime(
                    value.timestamp,
                    context=context,
                    field=(
                        "trace.event.timestamp"
                    ),
                    default=None,
                )
            )

            attributes, context = (
                normalize_safe_attributes(
                    value.attributes,
                    context=context,
                    field=(
                        "trace.event.attributes"
                    ),
                )
            )

            dropped, context = normalize_int(
                value.dropped_attribute_count,
                context=context,
                field=(
                    "trace.event."
                    "dropped_attribute_count"
                ),
                default=0,
                minimum=0,
            )

            if (
                name is None
                or timestamp is None
            ):
                context = context.warn(
                    NormalizationWarningCode.PARTIAL_DATA,
                    (
                        "Invalid trace span event "
                        "was omitted."
                    ),
                    field="trace.events",
                )

                continue

            if (
                span_start is not None
                and timestamp < span_start
            ):
                context = context.warn(
                    NormalizationWarningCode.INVALID_VALUE,
                    (
                        "Span event timestamp occurs "
                        "before span start."
                    ),
                    field=(
                        "trace.event.timestamp"
                    ),
                )

            if (
                span_end is not None
                and timestamp > span_end
            ):
                context = context.warn(
                    NormalizationWarningCode.INVALID_VALUE,
                    (
                        "Span event timestamp occurs "
                        "after span end."
                    ),
                    field=(
                        "trace.event.timestamp"
                    ),
                )

            events.append(
                CloudSpanEvent(
                    name=name,
                    timestamp=timestamp,
                    attributes=attributes,
                    dropped_attribute_count=(
                        dropped
                        or 0
                    ),
                )
            )

        return (
            tuple(
                events
            ),
            context,
        )

    # ------------------------------------------------------------------
    # Links
    # ------------------------------------------------------------------

    def _normalize_links(
        self,
        values: Iterable[
            SpanLinkInput
        ],
        *,
        context: NormalizationContext,
    ) -> tuple[
        tuple[
            CloudSpanLink,
            ...
        ],
        NormalizationContext,
    ]:
        """Normalize span links."""

        links: list[
            CloudSpanLink
        ] = []

        seen: set[
            tuple[
                str,
                str,
            ]
        ] = set()

        for value in values:
            trace_id, context = (
                normalize_trace_id(
                    value.trace_id,
                    context=context,
                    field=(
                        "trace.link.trace_id"
                    ),
                )
            )

            span_id, context = (
                normalize_span_id(
                    value.span_id,
                    context=context,
                    field=(
                        "trace.link.span_id"
                    ),
                )
            )

            link_type, context = (
                self._normalize_link_type(
                    value.link_type,
                    context=context,
                )
            )

            attributes, context = (
                normalize_safe_attributes(
                    value.attributes,
                    context=context,
                    field=(
                        "trace.link.attributes"
                    ),
                )
            )

            trace_state, context = (
                normalize_string(
                    value.trace_state,
                    context=context,
                    field=(
                        "trace.link.trace_state"
                    ),
                    max_length=1024,
                )
            )

            if (
                trace_id is None
                or span_id is None
            ):
                context = context.warn(
                    NormalizationWarningCode.PARTIAL_DATA,
                    (
                        "Invalid trace span link "
                        "was omitted."
                    ),
                    field="trace.links",
                )

                continue

            key = (
                trace_id,
                span_id,
            )

            if key in seen:
                continue

            seen.add(
                key
            )

            links.append(
                CloudSpanLink(
                    trace_id=trace_id,
                    span_id=span_id,
                    link_type=link_type,
                    attributes=attributes,
                    trace_state=(
                        trace_state
                    ),
                )
            )

        return (
            tuple(
                links
            ),
            context,
        )

    @staticmethod
    def _normalize_link_type(
        value: (
            SpanLinkType
            | str
            | None
        ),
        *,
        context: NormalizationContext,
    ) -> tuple[
        SpanLinkType,
        NormalizationContext,
    ]:
        """Normalize semantic link type."""

        if value is None:
            return (
                SpanLinkType.UNKNOWN,
                context,
            )

        if isinstance(
            value,
            SpanLinkType,
        ):
            return (
                value,
                context,
            )

        normalized = (
            str(
                value
            )
            .strip()
            .lower()
            .replace(
                "-",
                "_",
            )
            .replace(
                " ",
                "_",
            )
        )

        aliases = {
            "follows_from":
                SpanLinkType.FOLLOWS_FROM,
            "batch":
                SpanLinkType.BATCH,
            "async":
                SpanLinkType.ASYNC,
            "asynchronous":
                SpanLinkType.ASYNC,
            "retry":
                SpanLinkType.RETRY,
            "related":
                SpanLinkType.RELATED,
        }

        link_type = aliases.get(
            normalized
        )

        if link_type is None:
            context = context.warn(
                NormalizationWarningCode.UNKNOWN_VALUE,
                (
                    "Trace span link type could "
                    "not be mapped."
                ),
                field=(
                    "trace.link.link_type"
                ),
                native_value=value,
            )

            link_type = (
                SpanLinkType.UNKNOWN
            )

        return (
            link_type,
            context,
        )


# ---------------------------------------------------------------------------
# Trace representation
# ---------------------------------------------------------------------------

@dataclass(
    frozen=True,
    slots=True,
    kw_only=True,
)
class CloudTrace:
    """Collection of normalized spans belonging to one trace."""

    trace_id: str

    spans: tuple[
        CloudSpan,
        ...
    ]

    started_at: datetime

    ended_at: datetime

    root_span_ids: tuple[
        str,
        ...
    ]

    resource_ids: tuple[
        str,
        ...
    ]

    error_span_count: int

    def __post_init__(self) -> None:
        object.__setattr__(
            self,
            "trace_id",
            _require_text(
                "trace_id",
                self.trace_id,
            ),
        )

        object.__setattr__(
            self,
            "spans",
            tuple(
                self.spans
            ),
        )

        object.__setattr__(
            self,
            "root_span_ids",
            tuple(
                self.root_span_ids
            ),
        )

        object.__setattr__(
            self,
            "resource_ids",
            tuple(
                self.resource_ids
            ),
        )

        if self.error_span_count < 0:
            raise ValueError(
                "error_span_count must "
                "not be negative"
            )

    @property
    def duration_seconds(
        self,
    ) -> float:
        """Return end-to-end trace duration."""

        return (
            self.ended_at
            - self.started_at
        ).total_seconds()


# ---------------------------------------------------------------------------
# Batch
# ---------------------------------------------------------------------------

@dataclass(
    frozen=True,
    slots=True,
    kw_only=True,
)
class TraceNormalizationBatch:
    """Immutable normalized trace-span collection."""

    results: tuple[
        SpanNormalizationResult,
        ...
    ]

    context: NormalizationContext

    def __post_init__(self) -> None:
        object.__setattr__(
            self,
            "results",
            tuple(
                self.results
            ),
        )

    @property
    def spans(
        self,
    ) -> tuple[
        CloudSpan,
        ...
    ]:
        """Return emitted canonical spans."""

        return tuple(
            result.span
            for result
            in self.results
            if result.span
            is not None
        )

    @property
    def unresolved_resource_ids(
        self,
    ) -> tuple[
        str,
        ...
    ]:
        """Return unresolved resource identifiers."""

        return tuple(
            dict.fromkeys(
                result.unresolved_resource_id
                for result
                in self.results
                if (
                    result.unresolved_resource_id
                    is not None
                )
            )
        )

    @property
    def duplicate_count(
        self,
    ) -> int:
        """Return duplicate span count."""

        return sum(
            1
            for result
            in self.results
            if result.duplicate
        )

    @property
    def dropped_count(
        self,
    ) -> int:
        """Return dropped span count."""

        return sum(
            1
            for result
            in self.results
            if result.dropped
        )

    @property
    def warnings(
        self,
    ) -> tuple[
        NormalizationWarning,
        ...
    ]:
        """Return deduplicated warnings."""

        selected: list[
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

        for result in self.results:
            for warning in (
                result.warnings
            ):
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

                selected.append(
                    warning
                )

        return tuple(
            selected
        )

    def traces(
        self,
    ) -> tuple[
        CloudTrace,
        ...
    ]:
        """Group normalized spans into traces."""

        grouped: dict[
            str,
            list[
                CloudSpan
            ],
        ] = defaultdict(
            list
        )

        for span in self.spans:
            grouped[
                span.trace_id
            ].append(
                span
            )

        traces: list[
            CloudTrace
        ] = []

        for trace_id, spans in (
            grouped.items()
        ):
            ordered = sorted(
                spans,
                key=lambda span: (
                    span.start_time,
                    span.span_id,
                ),
            )

            known_span_ids = {
                span.span_id
                for span
                in ordered
            }

            root_ids = tuple(
                span.span_id
                for span
                in ordered
                if (
                    span.parent_span_id
                    is None
                    or span.parent_span_id
                    not in known_span_ids
                )
            )

            resource_ids = tuple(
                dict.fromkeys(
                    span.resource.resource_id
                    for span
                    in ordered
                )
            )

            traces.append(
                CloudTrace(
                    trace_id=trace_id,
                    spans=tuple(
                        ordered
                    ),
                    started_at=min(
                        span.start_time
                        for span
                        in ordered
                    ),
                    ended_at=max(
                        span.end_time
                        for span
                        in ordered
                    ),
                    root_span_ids=(
                        root_ids
                    ),
                    resource_ids=(
                        resource_ids
                    ),
                    error_span_count=sum(
                        1
                        for span
                        in ordered
                        if span.error
                    ),
                )
            )

        return tuple(
            sorted(
                traces,
                key=lambda trace: (
                    trace.started_at,
                    trace.trace_id,
                ),
            )
        )

    def summary(
        self,
    ) -> dict[str, Any]:
        """Return trace normalization summary."""

        kinds = Counter(
            span.kind.value
            for span
            in self.spans
        )

        statuses = Counter(
            span.status_code.value
            for span
            in self.spans
        )

        resources = {
            span.resource.resource_id
            for span
            in self.spans
        }

        traces = self.traces()

        return {
            "input_count": (
                len(
                    self.results
                )
            ),
            "span_count": (
                len(
                    self.spans
                )
            ),
            "trace_count": (
                len(
                    traces
                )
            ),
            "resource_count": (
                len(
                    resources
                )
            ),
            "error_span_count": sum(
                1
                for span
                in self.spans
                if span.error
            ),
            "unresolved_resource_count": (
                len(
                    self.unresolved_resource_ids
                )
            ),
            "duplicate_count": (
                self.duplicate_count
            ),
            "dropped_count": (
                self.dropped_count
            ),
            "warning_count": (
                len(
                    self.warnings
                )
            ),
            "by_kind": dict(
                sorted(
                    kinds.items()
                )
            ),
            "by_status": dict(
                sorted(
                    statuses.items()
                )
            ),
            "collection_id": (
                self.context.collection_id
            ),
        }


# ---------------------------------------------------------------------------
# Convenience functions
# ---------------------------------------------------------------------------

def normalize_span(
    context: NormalizationContext,
    *,
    resources: Iterable[
        CloudResource
    ] = (),
    resource: ResourceRef | None = None,
    resource_id: str | None = None,
    trace_id: Any,
    span_id: Any,
    name: Any,
    start_time: Any,
    end_time: Any = None,
    duration_seconds: Any = None,
    parent_span_id: Any = None,
    kind: (
        SpanKind
        | str
        | None
    ) = None,
    status_code: (
        SpanStatusCode
        | str
        | None
    ) = None,
    status_message: Any = None,
    trace_state: Any = None,
    flags: Any = None,
    instrumentation_scope: Any = None,
    instrumentation_version: Any = None,
    events: Iterable[
        SpanEventInput
    ] = (),
    links: Iterable[
        SpanLinkInput
    ] = (),
    attributes: Any = None,
    provider_span_id: Any = None,
    source_operation: str | None = None,
    metadata: Mapping[str, Any] | None = None,
) -> SpanNormalizationResult:
    """Normalize one provider trace span."""

    return TraceNormalizer(
        context,
        resources=resources,
    ).normalize(
        SpanNormalizationInput(
            resource=resource,
            resource_id=resource_id,
            trace_id=trace_id,
            span_id=span_id,
            parent_span_id=(
                parent_span_id
            ),
            name=name,
            kind=kind,
            start_time=(
                start_time
            ),
            end_time=end_time,
            duration_seconds=(
                duration_seconds
            ),
            status_code=(
                status_code
            ),
            status_message=(
                status_message
            ),
            trace_state=trace_state,
            flags=flags,
            instrumentation_scope=(
                instrumentation_scope
            ),
            instrumentation_version=(
                instrumentation_version
            ),
            events=tuple(
                events
            ),
            links=tuple(
                links
            ),
            attributes=attributes,
            provider_span_id=(
                provider_span_id
            ),
            source_operation=(
                source_operation
            ),
            metadata=(
                metadata
                or {}
            ),
        )
    )


def normalize_spans(
    context: NormalizationContext,
    values: Iterable[
        SpanNormalizationInput
    ],
    *,
    resources: Iterable[
        CloudResource
    ] = (),
) -> TraceNormalizationBatch:
    """Normalize several provider trace spans."""

    normalizer = TraceNormalizer(
        context,
        resources=resources,
    )

    results = tuple(
        normalizer.normalize(
            value
        )
        for value
        in values
    )

    return TraceNormalizationBatch(
        results=results,
        context=(
            normalizer.context
        ),
    )


# ---------------------------------------------------------------------------
# Diagnostic representation
# ---------------------------------------------------------------------------

def trace_normalization_data(
    batch: TraceNormalizationBatch,
) -> dict[str, Any]:
    """Return safe tracing data for OSHA API/diagnostics."""

    return {
        "summary": (
            batch.summary()
        ),
        "traces": [
            {
                "trace_id": (
                    trace.trace_id
                ),
                "started_at": (
                    trace.started_at.isoformat()
                ),
                "ended_at": (
                    trace.ended_at.isoformat()
                ),
                "duration_seconds": (
                    trace.duration_seconds
                ),
                "span_count": (
                    len(
                        trace.spans
                    )
                ),
                "root_span_ids": list(
                    trace.root_span_ids
                ),
                "resource_ids": list(
                    trace.resource_ids
                ),
                "error_span_count": (
                    trace.error_span_count
                ),
                "spans": [
                    {
                        "resource_id": (
                            span.resource.resource_id
                        ),
                        "span_id": (
                            span.span_id
                        ),
                        "parent_span_id": (
                            span.parent_span_id
                        ),
                        "name": (
                            span.name
                        ),
                        "kind": (
                            span.kind.value
                        ),
                        "status": (
                            span.status_code.value
                        ),
                        "status_message": (
                            span.status_message
                        ),
                        "start_time": (
                            span.start_time.isoformat()
                        ),
                        "end_time": (
                            span.end_time.isoformat()
                        ),
                        "duration_ms": (
                            span.duration_ms
                        ),
                        "instrumentation_scope": (
                            span.instrumentation_scope
                        ),
                        "instrumentation_version": (
                            span.instrumentation_version
                        ),
                        "provider_span_id": (
                            span.provider_span_id
                        ),
                        "event_count": (
                            len(
                                span.events
                            )
                        ),
                        "link_count": (
                            len(
                                span.links
                            )
                        ),
                        "attributes": dict(
                            span.attributes
                        ),
                    }
                    for span
                    in trace.spans
                ],
            }
            for trace
            in batch.traces()
        ],
    }


# ---------------------------------------------------------------------------
# Public API
# ---------------------------------------------------------------------------

__all__ = [
    "CloudSpan",
    "CloudSpanEvent",
    "CloudSpanLink",
    "CloudTrace",
    "SPAN_KIND_ALIASES",
    "SPAN_STATUS_ALIASES",
    "SpanEventInput",
    "SpanKind",
    "SpanLinkInput",
    "SpanLinkType",
    "SpanNormalizationInput",
    "SpanNormalizationResult",
    "SpanStatusCode",
    "TraceNormalizationBatch",
    "TraceNormalizer",
    "TraceResourceIndex",
    "normalize_span",
    "normalize_span_id",
    "normalize_spans",
    "normalize_trace_id",
    "trace_normalization_data",
]
