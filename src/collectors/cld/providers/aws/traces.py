"""
AWS X-Ray trace collection for the OSHA cloud collector.

Collection flow:

    X-Ray GetTraceSummaries
              |
              v
       discovered trace IDs
              |
              v
       BatchGetTraces
              |
              v
    segment JSON documents
              |
              v
    segment / subsegment tree
              |
              v
    SpanNormalizationInput
              |
              v
    normalization/traces.py

Responsibilities:

- enforce ProviderCollectionWindow
- page GetTraceSummaries
- retrieve traces in bounded BatchGetTraces requests
- decode X-Ray segment documents
- recursively flatten subsegments
- convert X-Ray trace IDs into canonical 128-bit hexadecimal IDs
- preserve parent/child span relationships
- map X-Ray error/fault/throttle state to span status
- retain safe annotations and AWS metadata
- correlate X-Ray segments to canonical AWS resource identifiers where
  possible

Security boundary:

X-Ray segment documents can contain:

- HTTP URLs and headers
- SQL metadata
- AWS SDK request information
- exception metadata
- user/application metadata
- customer annotations

Raw segment documents are never emitted.

This module deliberately excludes:

- request bodies
- response bodies
- raw HTTP headers
- authorization data
- cookies
- SQL query text
- stack traces
- exception cause chains
- arbitrary X-Ray metadata
- customer payload data

Only explicitly selected safe fields leave this provider module.
"""

from __future__ import annotations

import hashlib
import json
import re
from collections.abc import (
    Iterable,
    Mapping,
    Sequence,
)
from dataclasses import dataclass, field
from datetime import datetime, timezone
from types import MappingProxyType
from typing import Any

from ...normalization.context import (
    NormalizationDomain,
)
from ...normalization.traces import (
    SpanEventInput,
    SpanKind,
    SpanNormalizationInput,
    SpanStatusCode,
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
# Constants
# ---------------------------------------------------------------------------

DEFAULT_MAX_TRACES = 1000

DEFAULT_MAX_SEGMENTS = 25_000

DEFAULT_BATCH_SIZE = 5

DEFAULT_MAX_SUBSEGMENT_DEPTH = 32


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def _optional_text(
    value: Any,
) -> str | None:
    """Normalize optional text."""

    if value is None:
        return None

    text = str(
        value
    ).strip()

    return (
        text
        if text
        else None
    )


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


def _records(
    value: Any,
) -> tuple[
    Mapping[str, Any],
    ...
]:
    """Return mapping records."""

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


def _epoch_datetime(
    value: Any,
) -> datetime | None:
    """Convert X-Ray epoch seconds to UTC datetime."""

    try:
        numeric = float(
            value
        )

    except (
        TypeError,
        ValueError,
    ):
        return None

    try:
        return datetime.fromtimestamp(
            numeric,
            tz=timezone.utc,
        )

    except (
        OverflowError,
        OSError,
        ValueError,
    ):
        return None


def _valid_hex(
    value: str,
) -> bool:
    """Return whether value contains only hexadecimal characters."""

    return bool(
        value
    ) and all(
        character
        in "0123456789abcdef"
        for character
        in value.lower()
    )


# ---------------------------------------------------------------------------
# X-Ray trace ID conversion
# ---------------------------------------------------------------------------

_XRAY_TRACE_ID = re.compile(
    r"^1-"
    r"(?P<epoch>[0-9a-fA-F]{8})-"
    r"(?P<unique>[0-9a-fA-F]{24})$"
)


def xray_trace_id_to_hex(
    value: Any,
) -> str | None:
    """
    Convert an AWS X-Ray trace ID to canonical 128-bit hexadecimal form.

    X-Ray trace IDs have the form:

        1-xxxxxxxx-yyyyyyyyyyyyyyyyyyyyyyyy

    where:

        xxxxxxxx                  = 32-bit epoch component
        yyyyyyyyyyyyyyyyyyyyyyyy = 96-bit unique component

    Concatenating those hexadecimal components yields exactly 128 bits:

        xxxxxxxxyyyyyyyyyyyyyyyyyyyyyyyy

    That representation is deterministic and suitable for the canonical
    tracing layer.
    """

    text = _optional_text(
        value
    )

    if text is None:
        return None

    # Accept an already-normalized OTel-style 128-bit ID.
    normalized = text.lower()

    if (
        len(
            normalized
        )
        == 32
        and _valid_hex(
            normalized
        )
        and set(
            normalized
        )
        != {
            "0"
        }
    ):
        return normalized

    match = _XRAY_TRACE_ID.fullmatch(
        text
    )

    if match is None:
        return None

    result = (
        match.group(
            "epoch"
        )
        + match.group(
            "unique"
        )
    ).lower()

    if set(
        result
    ) == {
        "0"
    }:
        return None

    return result


def xray_span_id_to_hex(
    value: Any,
) -> str | None:
    """Normalize the native 64-bit X-Ray segment/subsegment ID."""

    text = _optional_text(
        value
    )

    if text is None:
        return None

    normalized = text.lower()

    if (
        len(
            normalized
        )
        != 16
        or not _valid_hex(
            normalized
        )
        or set(
            normalized
        )
        == {
            "0"
        }
    ):
        return None

    return normalized


# ---------------------------------------------------------------------------
# Configuration
# ---------------------------------------------------------------------------

@dataclass(
    frozen=True,
    slots=True,
    kw_only=True,
)
class AWSXRayCollectionConfig:
    """Bounded X-Ray collection policy."""

    maximum_traces: int = (
        DEFAULT_MAX_TRACES
    )

    maximum_spans: int = (
        DEFAULT_MAX_SEGMENTS
    )

    batch_size: int = (
        DEFAULT_BATCH_SIZE
    )

    maximum_subsegment_depth: int = (
        DEFAULT_MAX_SUBSEGMENT_DEPTH
    )

    include_annotations: bool = True

    include_http_metadata: bool = True

    include_aws_metadata: bool = True

    include_exception_events: bool = True

    filter_expression: str | None = None

    def __post_init__(self) -> None:
        if self.maximum_traces <= 0:
            raise ValueError(
                "maximum_traces must be positive"
            )

        if self.maximum_spans <= 0:
            raise ValueError(
                "maximum_spans must be positive"
            )

        if not (
            1
            <= self.batch_size
            <= 5
        ):
            raise ValueError(
                "batch_size must be between 1 and 5"
            )

        if (
            self.maximum_subsegment_depth
            <= 0
        ):
            raise ValueError(
                "maximum_subsegment_depth "
                "must be positive"
            )

        object.__setattr__(
            self,
            "filter_expression",
            (
                self.filter_expression.strip()
                if (
                    self.filter_expression
                    and self.filter_expression.strip()
                )
                else None
            ),
        )


# ---------------------------------------------------------------------------
# Resource binding
# ---------------------------------------------------------------------------

@dataclass(
    frozen=True,
    slots=True,
    kw_only=True,
)
class AWSXRayResourceBinding:
    """Explicit X-Ray service/segment to collected-resource mapping."""

    segment_name: str

    resource_id: str

    origin: str | None = None

    attributes: Mapping[str, Any] = field(
        default_factory=lambda: MappingProxyType({})
    )

    def __post_init__(self) -> None:
        if not self.segment_name.strip():
            raise ValueError(
                "segment_name must not be empty"
            )

        if not self.resource_id.strip():
            raise ValueError(
                "resource_id must not be empty"
            )

        object.__setattr__(
            self,
            "segment_name",
            self.segment_name.strip(),
        )

        object.__setattr__(
            self,
            "resource_id",
            self.resource_id.strip(),
        )

        object.__setattr__(
            self,
            "origin",
            _optional_text(
                self.origin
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
# Safe annotation handling
# ---------------------------------------------------------------------------

_SAFE_ANNOTATION_KEY = re.compile(
    r"^[A-Za-z0-9_.:-]{1,128}$"
)


def safe_annotations(
    value: Any,
) -> Mapping[str, Any]:
    """
    Return bounded scalar X-Ray annotations.

    Arbitrary X-Ray metadata is intentionally not copied.
    """

    if not isinstance(
        value,
        Mapping,
    ):
        return MappingProxyType({})

    output: dict[
        str,
        Any,
    ] = {}

    for raw_key, raw_value in value.items():
        key = str(
            raw_key
        )

        if not _SAFE_ANNOTATION_KEY.fullmatch(
            key
        ):
            continue

        if isinstance(
            raw_value,
            bool,
        ):
            output[
                "xray.annotation." + key
            ] = raw_value

        elif isinstance(
            raw_value,
            (
                int,
                float,
            ),
        ):
            output[
                "xray.annotation." + key
            ] = raw_value

        elif isinstance(
            raw_value,
            str,
        ):
            # Keep annotation strings bounded. Final sensitive-key filtering
            # still occurs in normalization/traces.py.
            output[
                "xray.annotation." + key
            ] = raw_value[
                :1024
            ]

        if len(
            output
        ) >= 64:
            break

    return MappingProxyType(
        output
    )


# ---------------------------------------------------------------------------
# Status
# ---------------------------------------------------------------------------

def xray_status(
    segment: Mapping[str, Any],
) -> tuple[
    SpanStatusCode,
    str | None,
]:
    """Map X-Ray error indicators to canonical span status."""

    if bool(
        segment.get(
            "fault"
        )
    ):
        return (
            SpanStatusCode.ERROR,
            "xray.fault",
        )

    if bool(
        segment.get(
            "error"
        )
    ):
        return (
            SpanStatusCode.ERROR,
            "xray.error",
        )

    if bool(
        segment.get(
            "throttle"
        )
    ):
        return (
            SpanStatusCode.ERROR,
            "xray.throttle",
        )

    # X-Ray absence of fault/error/throttle is not equivalent to explicit
    # application success, so preserve UNSET rather than manufacturing OK.
    return (
        SpanStatusCode.UNSET,
        None,
    )


# ---------------------------------------------------------------------------
# Span kind
# ---------------------------------------------------------------------------

def xray_span_kind(
    segment: Mapping[str, Any],
    *,
    subsegment: bool,
) -> SpanKind:
    """Infer an OpenTelemetry-style span kind."""

    namespace = _optional_text(
        segment.get(
            "namespace"
        )
    )

    if namespace == "aws":
        return SpanKind.CLIENT

    if namespace == "remote":
        return SpanKind.CLIENT

    if subsegment:
        return SpanKind.INTERNAL

    # Top-level X-Ray segments usually represent server/service processing.
    return SpanKind.SERVER


# ---------------------------------------------------------------------------
# Safe selected metadata
# ---------------------------------------------------------------------------

def _safe_http_attributes(
    value: Any,
) -> Mapping[str, Any]:
    """Select safe HTTP attributes from X-Ray data."""

    if not isinstance(
        value,
        Mapping,
    ):
        return MappingProxyType({})

    request = value.get(
        "request"
    )

    response = value.get(
        "response"
    )

    if not isinstance(
        request,
        Mapping,
    ):
        request = {}

    if not isinstance(
        response,
        Mapping,
    ):
        response = {}

    url = _optional_text(
        request.get(
            "url"
        )
    )

    # URLs can contain query-string secrets. Retain only the portion before
    # the first '?'.
    if url is not None:
        url = url.split(
            "?",
            1,
        )[0][
            :2048
        ]

    return MappingProxyType(
        {
            key: item
            for key, item
            in {
                "http.request.method":
                    request.get(
                        "method"
                    ),
                "url.path":
                    url,
                "http.response.status_code":
                    response.get(
                        "status"
                    ),
                "http.response.content_length":
                    response.get(
                        "content_length"
                    ),
            }.items()
            if item is not None
        }
    )


def _safe_aws_attributes(
    value: Any,
) -> Mapping[str, Any]:
    """Select safe AWS SDK/service metadata from an X-Ray segment."""

    if not isinstance(
        value,
        Mapping,
    ):
        return MappingProxyType({})

    allowed = (
        "account_id",
        "operation",
        "region",
        "request_id",
        "resource_names",
        "table_name",
        "queue_url",
        "topic_arn",
        "function_name",
    )

    output: dict[
        str,
        Any,
    ] = {}

    for key in allowed:
        item = value.get(
            key
        )

        if item is None:
            continue

        if key == "queue_url":
            # Queue URLs carry identifiers but not credentials; still bound
            # their length.
            item = str(
                item
            )[
                :2048
            ]

        elif isinstance(
            item,
            str,
        ):
            item = item[
                :2048
            ]

        elif isinstance(
            item,
            (
                list,
                tuple,
            ),
        ):
            item = tuple(
                str(
                    child
                )[
                    :512
                ]
                for child in item[
                    :50
                ]
            )

        elif not isinstance(
            item,
            (
                bool,
                int,
                float,
            ),
        ):
            continue

        output[
            "aws.xray." + key
        ] = item

    return MappingProxyType(
        output
    )


# ---------------------------------------------------------------------------
# Exception-event extraction
# ---------------------------------------------------------------------------

def _exception_events(
    segment: Mapping[str, Any],
) -> tuple[
    SpanEventInput,
    ...
]:
    """
    Build safe exception events.

    Exception messages, stack frames, causes, and remote payload details are
    deliberately excluded.
    """

    cause = segment.get(
        "cause"
    )

    if not isinstance(
        cause,
        Mapping,
    ):
        return ()

    events: list[
        SpanEventInput
    ] = []

    timestamp = (
        _epoch_datetime(
            segment.get(
                "end_time"
            )
        )
        or _epoch_datetime(
            segment.get(
                "start_time"
            )
        )
    )

    if timestamp is None:
        return ()

    for exception in _records(
        cause.get(
            "exceptions"
        )
    ):
        exception_type = (
            _optional_text(
                exception.get(
                    "type"
                )
            )
            or "Exception"
        )

        attributes: dict[
            str,
            Any,
        ] = {
            "exception.type": (
                exception_type[
                    :512
                ]
            ),
        }

        if exception.get(
            "remote"
        ) is not None:
            attributes[
                "exception.remote"
            ] = bool(
                exception.get(
                    "remote"
                )
            )

        # Deliberately do not copy:
        # - exception.message
        # - exception.stack
        # - exception.cause
        # They can contain customer payloads and secrets.

        events.append(
            SpanEventInput(
                name="exception",
                timestamp=timestamp,
                attributes=attributes,
            )
        )

        if len(
            events
        ) >= 16:
            break

    return tuple(
        events
    )


# ---------------------------------------------------------------------------
# AWS resource correlation
# ---------------------------------------------------------------------------

def infer_xray_resource(
    segment: Mapping[str, Any],
    request: ProviderCollectionRequest,
    bindings: Iterable[
        AWSXRayResourceBinding
    ] = (),
) -> str | None:
    """Infer provider-native resource identity from safe X-Ray metadata."""

    name = _optional_text(
        segment.get(
            "name"
        )
    )

    origin = _optional_text(
        segment.get(
            "origin"
        )
    )

    for binding in bindings:
        if (
            binding.segment_name
            == name
            and (
                binding.origin is None
                or binding.origin
                == origin
            )
        ):
            return binding.resource_id

    aws = segment.get(
        "aws"
    )

    if not isinstance(
        aws,
        Mapping,
    ):
        aws = {}

    account_id = (
        _optional_text(
            aws.get(
                "account_id"
            )
        )
        or request.scope.account_id
    )

    region = (
        _optional_text(
            aws.get(
                "region"
            )
        )
        or request.scope.region
    )

    partition = (
        request.scope.partition
        or "aws"
    )

    function_name = _optional_text(
        aws.get(
            "function_name"
        )
    )

    if (
        function_name is not None
        and region is not None
    ):
        return (
            f"arn:{partition}:lambda:"
            f"{region}:{account_id}:"
            f"function:{function_name}"
        )

    table_name = _optional_text(
        aws.get(
            "table_name"
        )
    )

    if (
        table_name is not None
        and region is not None
    ):
        return (
            f"arn:{partition}:dynamodb:"
            f"{region}:{account_id}:"
            f"table/{table_name}"
        )

    topic_arn = _optional_text(
        aws.get(
            "topic_arn"
        )
    )

    if topic_arn is not None:
        return topic_arn

    # X-Ray origin values often identify the service type. Segment name can
    # then be useful as a resource identifier where inventory carries aliases.
    if origin in {
        "AWS::EC2::Instance",
        "AWS::ECS::Container",
        "AWS::ECS::Task",
        "AWS::ElasticBeanstalk::Environment",
    }:
        return name

    return name


# ---------------------------------------------------------------------------
# Segment translation
# ---------------------------------------------------------------------------

def segment_to_spans(
    segment: Mapping[str, Any],
    request: ProviderCollectionRequest,
    *,
    trace_id: str,
    bindings: Iterable[
        AWSXRayResourceBinding
    ] = (),
    config: AWSXRayCollectionConfig,
    inherited_parent_span_id: str | None = None,
    depth: int = 0,
) -> tuple[
    SpanNormalizationInput,
    ...
]:
    """Recursively convert an X-Ray segment/subsegment tree."""

    if depth > config.maximum_subsegment_depth:
        return ()

    native_span_id = xray_span_id_to_hex(
        segment.get(
            "id"
        )
    )

    if native_span_id is None:
        return ()

    explicit_parent = xray_span_id_to_hex(
        segment.get(
            "parent_id"
        )
    )

    parent_span_id = (
        explicit_parent
        or inherited_parent_span_id
    )

    name = (
        _optional_text(
            segment.get(
                "name"
            )
        )
        or "aws.xray.segment"
    )

    start_time = _epoch_datetime(
        segment.get(
            "start_time"
        )
    )

    end_time = _epoch_datetime(
        segment.get(
            "end_time"
        )
    )

    # In-progress segments have no complete end time and should not be
    # emitted as completed canonical spans.
    if (
        start_time is None
        or end_time is None
    ):
        return ()

    subsegment = (
        depth > 0
    )

    status, status_message = (
        xray_status(
            segment
        )
    )

    attributes: dict[
        str,
        Any,
    ] = {
        "aws.xray.segment": True,
        "aws.xray.origin": (
            segment.get(
                "origin"
            )
        ),
        "aws.xray.namespace": (
            segment.get(
                "namespace"
            )
        ),
        "aws.xray.fault": bool(
            segment.get(
                "fault"
            )
        ),
        "aws.xray.error": bool(
            segment.get(
                "error"
            )
        ),
        "aws.xray.throttle": bool(
            segment.get(
                "throttle"
            )
        ),
        "aws.xray.in_progress": bool(
            segment.get(
                "in_progress"
            )
        ),
    }

    if config.include_annotations:
        attributes.update(
            safe_annotations(
                segment.get(
                    "annotations"
                )
            )
        )

    if config.include_http_metadata:
        attributes.update(
            _safe_http_attributes(
                segment.get(
                    "http"
                )
            )
        )

    if config.include_aws_metadata:
        attributes.update(
            _safe_aws_attributes(
                segment.get(
                    "aws"
                )
            )
        )

    resource_id = infer_xray_resource(
        segment,
        request,
        bindings,
    )

    if resource_id is None:
        return ()

    root_span = SpanNormalizationInput(
        resource_id=resource_id,
        trace_id=trace_id,
        span_id=native_span_id,
        parent_span_id=(
            parent_span_id
        ),
        name=name[
            :2048
        ],
        kind=xray_span_kind(
            segment,
            subsegment=subsegment,
        ),
        start_time=start_time,
        end_time=end_time,
        status_code=status,
        status_message=(
            status_message
        ),
        events=(
            _exception_events(
                segment
            )
            if (
                config.include_exception_events
            )
            else ()
        ),
        attributes=attributes,
        provider_span_id=(
            _optional_text(
                segment.get(
                    "id"
                )
            )
        ),
        source_operation=(
            "BatchGetTraces"
        ),
        metadata={
            "signal.provider": "aws",
            "signal.source": "xray",
            "xray.subsegment_depth": (
                depth
            ),
        },
    )

    output: list[
        SpanNormalizationInput
    ] = [
        root_span
    ]

    for child in _records(
        segment.get(
            "subsegments"
        )
    ):
        output.extend(
            segment_to_spans(
                child,
                request,
                trace_id=trace_id,
                bindings=bindings,
                config=config,
                inherited_parent_span_id=(
                    native_span_id
                ),
                depth=(
                    depth + 1
                ),
            )
        )

    return tuple(
        output
    )


# ---------------------------------------------------------------------------
# Trace summary discovery
# ---------------------------------------------------------------------------

async def discover_xray_trace_ids(
    adapter: AWSProviderAdapter,
    request: ProviderCollectionRequest,
    *,
    config: AWSXRayCollectionConfig,
) -> tuple[str, ...]:
    """Discover X-Ray trace IDs in the collection window."""

    if request.window is None:
        raise ValueError(
            "AWS X-Ray collection requires "
            "a collection window"
        )

    trace_ids: list[
        str
    ] = []

    next_token: str | None = None

    while True:
        parameters: dict[
            str,
            Any,
        ] = {
            "StartTime": (
                request.window.start
            ),
            "EndTime": (
                request.window.end
            ),
        }

        if config.filter_expression:
            parameters[
                "FilterExpression"
            ] = config.filter_expression

        if next_token is not None:
            parameters[
                "NextToken"
            ] = next_token

        response = await adapter.invoke(
            "xray",
            "get_trace_summaries",
            region=request.scope.region,
            phase=(
                ProviderCollectionPhase.TRACES
            ),
            account_id=(
                request.scope.account_id
            ),
            **parameters,
        )

        for summary in response.get(
            "TraceSummaries",
            (),
        ):
            if not isinstance(
                summary,
                Mapping,
            ):
                continue

            trace_id = _optional_text(
                summary.get(
                    "Id"
                )
            )

            if trace_id is None:
                continue

            if (
                xray_trace_id_to_hex(
                    trace_id
                )
                is None
            ):
                continue

            trace_ids.append(
                trace_id
            )

            if (
                len(
                    trace_ids
                )
                >= config.maximum_traces
            ):
                return tuple(
                    dict.fromkeys(
                        trace_ids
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
        dict.fromkeys(
            trace_ids
        )
    )


# ---------------------------------------------------------------------------
# Batch trace retrieval
# ---------------------------------------------------------------------------

async def collect_xray_traces(
    adapter: AWSProviderAdapter,
    request: ProviderCollectionRequest,
    *,
    config: AWSXRayCollectionConfig | None = None,
    bindings: Iterable[
        AWSXRayResourceBinding
    ] = (),
) -> tuple[
    SpanNormalizationInput,
    ...
]:
    """Collect X-Ray traces and convert them into span inputs."""

    if request.window is None:
        raise ValueError(
            "AWS X-Ray collection requires "
            "a collection window"
        )

    config = (
        config
        or AWSXRayCollectionConfig()
    )

    bindings = tuple(
        bindings
    )

    cache_material = (
        request.window.start.isoformat()
        + "|"
        + request.window.end.isoformat()
        + "|"
        + str(
            config.maximum_traces
        )
        + "|"
        + str(
            config.maximum_spans
        )
        + "|"
        + (
            config.filter_expression
            or ""
        )
    )

    cache_key = (
        "aws.xray."
        + hashlib.sha256(
            cache_material.encode(
                "utf-8"
            )
        ).hexdigest()[
            :16
        ]
    )

    cached = adapter.collection_cache_get(
        account_id=(
            request.scope.account_id
        ),
        region=(
            request.scope.region
        ),
        key=cache_key,
    )

    if isinstance(
        cached,
        tuple,
    ):
        return cached

    trace_ids = await discover_xray_trace_ids(
        adapter,
        request,
        config=config,
    )

    output: list[
        SpanNormalizationInput
    ] = []

    for offset in range(
        0,
        len(
            trace_ids
        ),
        config.batch_size,
    ):
        batch_ids = trace_ids[
            offset:
            offset
            + config.batch_size
        ]

        response = await adapter.invoke(
            "xray",
            "batch_get_traces",
            region=request.scope.region,
            phase=(
                ProviderCollectionPhase.TRACES
            ),
            account_id=(
                request.scope.account_id
            ),
            TraceIds=list(
                batch_ids
            ),
        )

        for trace in response.get(
            "Traces",
            (),
        ):
            if not isinstance(
                trace,
                Mapping,
            ):
                continue

            aws_trace_id = _optional_text(
                trace.get(
                    "Id"
                )
            )

            canonical_trace_id = (
                xray_trace_id_to_hex(
                    aws_trace_id
                )
            )

            if canonical_trace_id is None:
                continue

            for segment_wrapper in trace.get(
                "Segments",
                (),
            ):
                if not isinstance(
                    segment_wrapper,
                    Mapping,
                ):
                    continue

                document = segment_wrapper.get(
                    "Document"
                )

                if not isinstance(
                    document,
                    str,
                ):
                    continue

                try:
                    segment = json.loads(
                        document
                    )

                except (
                    TypeError,
                    ValueError,
                ):
                    continue

                if not isinstance(
                    segment,
                    Mapping,
                ):
                    continue

                spans = segment_to_spans(
                    segment,
                    request,
                    trace_id=(
                        canonical_trace_id
                    ),
                    bindings=bindings,
                    config=config,
                )

                for span in spans:
                    output.append(
                        span
                    )

                    if (
                        len(
                            output
                        )
                        >= config.maximum_spans
                    ):
                        result = tuple(
                            output
                        )

                        adapter.collection_cache_set(
                            account_id=(
                                request.scope.account_id
                            ),
                            region=(
                                request.scope.region
                            ),
                            key=cache_key,
                            value=result,
                        )

                        return result

    result = tuple(
        output
    )

    adapter.collection_cache_set(
        account_id=(
            request.scope.account_id
        ),
        region=(
            request.scope.region
        ),
        key=cache_key,
        value=result,
    )

    return result


# ---------------------------------------------------------------------------
# Adapter plugin
# ---------------------------------------------------------------------------

async def collect_aws_spans(
    adapter: AWSProviderAdapter,
    request: ProviderCollectionRequest,
) -> Sequence[
    SpanNormalizationInput
]:
    """AWS X-Ray trace collector plugin."""

    return await collect_xray_traces(
        adapter,
        request,
    )


def register_aws_trace_collectors(
    adapter: AWSProviderAdapter,
) -> None:
    """Register AWS X-Ray collection."""

    adapter.register_collector(
        AWSCollectorRegistration(
            service="xray",
            phase=(
                ProviderCollectionPhase.TRACES
            ),
            domains=frozenset(
                {
                    NormalizationDomain.TELEMETRY,
                    NormalizationDomain.SERVICE,
                }
            ),
            collector=(
                collect_aws_spans
            ),
        )
    )


# ---------------------------------------------------------------------------
# Public API
# ---------------------------------------------------------------------------

__all__ = [
    "AWSXRayCollectionConfig",
    "AWSXRayResourceBinding",
    "DEFAULT_BATCH_SIZE",
    "DEFAULT_MAX_SEGMENTS",
    "DEFAULT_MAX_SUBSEGMENT_DEPTH",
    "DEFAULT_MAX_TRACES",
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
]
