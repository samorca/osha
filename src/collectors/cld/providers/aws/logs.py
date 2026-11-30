"""
AWS CloudWatch Logs collection for the OSHA multi-cloud monitor.

This collector preserves operationally useful log evidence while leaving
secret redaction and final canonicalization to normalization/logs.py.

Collection flow:

    AWS CloudWatch Logs
        |
        +-- DescribeLogGroups
        +-- FilterLogEvents
        |
        v
    LogNormalizationInput
        |
        v
    normalization/logs.py
        |
        v
    CloudLogRecord

The platform should retain enough information to answer:

- what happened?
- when did it happen?
- which resource emitted it?
- how severe was it?
- which service/log group/log stream produced it?
- what trace/span/request does it belong to?
- what structured diagnostic fields were present?
- what happened immediately before and after it?

Useful operational evidence should be retained, including error messages,
exception messages, stack traces, error codes, dependency names, durations,
status codes, retry information, module/function names, and resource IDs.

Actual secrets should be surgically redacted by normalization/logs.py.

This module must not intentionally extract credential values from structured
logs. In particular, it never promotes password/token/secret fields into
attributes.

Raw CloudWatch response objects are never persisted.
"""

from __future__ import annotations

import hashlib
import json
import re
from collections.abc import (
    Mapping,
    Sequence,
)
from dataclasses import dataclass, field
from datetime import datetime, timezone
from enum import StrEnum
from types import MappingProxyType
from typing import Any

from ...normalization.context import (
    NormalizationDomain,
)
from ...normalization.logs import (
    LogNormalizationInput,
    LogSourceType,
)
from ...normalization.values import (
    is_sensitive_key,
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
# Limits
# ---------------------------------------------------------------------------

DEFAULT_MAX_LOG_GROUPS = 500

DEFAULT_MAX_EVENTS = 50_000

DEFAULT_PAGE_SIZE = 10_000

DEFAULT_MAX_STRUCTURED_FIELDS = 64

DEFAULT_MAX_STRUCTURED_DEPTH = 4

DEFAULT_MAX_STRUCTURED_STRING_LENGTH = 8_192

DEFAULT_MAX_CORRELATION_PARSE_LENGTH = (
    256 * 1024
)


# ---------------------------------------------------------------------------
# Collection mode
# ---------------------------------------------------------------------------

class AWSLogCollectionMode(StrEnum):
    """CloudWatch Logs collection strategy."""

    DISCOVER = "discover"

    EXPLICIT = "explicit"


# ---------------------------------------------------------------------------
# Binding
# ---------------------------------------------------------------------------

@dataclass(
    frozen=True,
    slots=True,
    kw_only=True,
)
class AWSLogGroupBinding:
    """
    Explicit relationship between a CloudWatch log group and cloud resource.

    Use this where the CloudWatch group name cannot safely identify the
    resource on its own.
    """

    log_group: str

    resource_id: str

    source_type: LogSourceType = (
        LogSourceType.UNKNOWN
    )

    service: str | None = None

    attributes: Mapping[str, Any] = field(
        default_factory=lambda: MappingProxyType({})
    )

    def __post_init__(self) -> None:
        log_group = self.log_group.strip()

        resource_id = self.resource_id.strip()

        if not log_group:
            raise ValueError(
                "log_group must not be empty"
            )

        if not resource_id:
            raise ValueError(
                "resource_id must not be empty"
            )

        object.__setattr__(
            self,
            "log_group",
            log_group,
        )

        object.__setattr__(
            self,
            "resource_id",
            resource_id,
        )

        object.__setattr__(
            self,
            "service",
            (
                self.service.strip()
                if (
                    self.service
                    and self.service.strip()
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


# ---------------------------------------------------------------------------
# Configuration
# ---------------------------------------------------------------------------

@dataclass(
    frozen=True,
    slots=True,
    kw_only=True,
)
class AWSLogCollectionConfig:
    """Bounded CloudWatch Logs collection configuration."""

    mode: AWSLogCollectionMode = (
        AWSLogCollectionMode.DISCOVER
    )

    log_groups: tuple[
        str,
        ...
    ] = ()

    bindings: tuple[
        AWSLogGroupBinding,
        ...
    ] = ()

    log_group_prefix: str | None = None

    filter_pattern: str | None = None

    include_unbound_groups: bool = False

    infer_resources: bool = True

    parse_structured_logs: bool = True

    extract_correlation: bool = True

    extract_diagnostics: bool = True

    maximum_log_groups: int = (
        DEFAULT_MAX_LOG_GROUPS
    )

    maximum_events: int = (
        DEFAULT_MAX_EVENTS
    )

    page_size: int = (
        DEFAULT_PAGE_SIZE
    )

    maximum_structured_fields: int = (
        DEFAULT_MAX_STRUCTURED_FIELDS
    )

    maximum_structured_depth: int = (
        DEFAULT_MAX_STRUCTURED_DEPTH
    )

    maximum_structured_string_length: int = (
        DEFAULT_MAX_STRUCTURED_STRING_LENGTH
    )

    def __post_init__(self) -> None:
        object.__setattr__(
            self,
            "log_groups",
            tuple(
                dict.fromkeys(
                    value.strip()
                    for value
                    in self.log_groups
                    if value.strip()
                )
            ),
        )

        object.__setattr__(
            self,
            "bindings",
            tuple(
                self.bindings
            ),
        )

        for name in (
            "log_group_prefix",
            "filter_pattern",
        ):
            value = getattr(
                self,
                name,
            )

            object.__setattr__(
                self,
                name,
                (
                    value.strip()
                    if (
                        value
                        and value.strip()
                    )
                    else None
                ),
            )

        for name in (
            "maximum_log_groups",
            "maximum_events",
            "page_size",
            "maximum_structured_fields",
            "maximum_structured_depth",
            "maximum_structured_string_length",
        ):
            if getattr(
                self,
                name,
            ) <= 0:
                raise ValueError(
                    f"{name} must be positive"
                )

        if self.page_size > 10_000:
            raise ValueError(
                "page_size must not exceed 10000"
            )

    def binding(
        self,
        log_group: str,
    ) -> AWSLogGroupBinding | None:
        """Return explicit resource binding."""

        for item in self.bindings:
            if item.log_group == log_group:
                return item

        return None


# ---------------------------------------------------------------------------
# Log group
# ---------------------------------------------------------------------------

@dataclass(
    frozen=True,
    slots=True,
    kw_only=True,
)
class AWSLogGroup:
    """Safe CloudWatch log-group descriptor."""

    name: str

    arn: str | None = None

    resource_id: str | None = None

    service: str | None = None

    source_type: LogSourceType = (
        LogSourceType.UNKNOWN
    )

    creation_time: datetime | None = None

    retention_days: int | None = None

    stored_bytes: int | None = None

    kms_key_id: str | None = None

    log_class: str | None = None

    attributes: Mapping[str, Any] = field(
        default_factory=lambda: MappingProxyType({})
    )

    def __post_init__(self) -> None:
        name = self.name.strip()

        if not name:
            raise ValueError(
                "name must not be empty"
            )

        object.__setattr__(
            self,
            "name",
            name,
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


# ---------------------------------------------------------------------------
# Timestamp handling
# ---------------------------------------------------------------------------

def _epoch_milliseconds(
    value: datetime,
) -> int:
    """Convert timezone-aware datetime into epoch milliseconds."""

    if (
        value.tzinfo is None
        or value.utcoffset() is None
    ):
        raise ValueError(
            "datetime must be timezone-aware"
        )

    return int(
        value.astimezone(
            timezone.utc
        ).timestamp()
        * 1000
    )


def _datetime_from_ms(
    value: Any,
) -> datetime | None:
    """Convert epoch milliseconds into UTC datetime."""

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
            numeric / 1000.0,
            tz=timezone.utc,
        )

    except (
        OSError,
        OverflowError,
        ValueError,
    ):
        return None


# ---------------------------------------------------------------------------
# Resource inference
# ---------------------------------------------------------------------------

_LAMBDA_GROUP = re.compile(
    r"^/aws/lambda/(?P<name>.+)$"
)

_RDS_GROUP = re.compile(
    r"^/aws/rds/"
    r"(?P<kind>instance|cluster)/"
    r"(?P<name>[^/]+)/"
)

_API_GATEWAY_EXECUTION_GROUP = re.compile(
    r"^API-Gateway-Execution-Logs_"
    r"(?P<api_id>[^/]+)/"
    r"(?P<stage>.+)$"
)


def infer_log_group_resource(
    name: str,
    *,
    partition: str,
    region: str,
    account_id: str,
) -> tuple[
    str | None,
    LogSourceType,
    str | None,
]:
    """Infer known AWS resource identities conservatively."""

    match = _LAMBDA_GROUP.fullmatch(
        name
    )

    if match:
        function_name = match.group(
            "name"
        )

        return (
            (
                f"arn:{partition}:lambda:"
                f"{region}:{account_id}:"
                f"function:{function_name}"
            ),
            LogSourceType.SERVERLESS,
            "lambda",
        )

    match = _RDS_GROUP.match(
        name
    )

    if match:
        identifier = match.group(
            "name"
        )

        resource_type = (
            "db"
            if match.group(
                "kind"
            )
            == "instance"
            else "cluster"
        )

        return (
            (
                f"arn:{partition}:rds:"
                f"{region}:{account_id}:"
                f"{resource_type}:{identifier}"
            ),
            LogSourceType.DATABASE,
            "rds",
        )

    match = (
        _API_GATEWAY_EXECUTION_GROUP.fullmatch(
            name
        )
    )

    if match:
        api_id = match.group(
            "api_id"
        )

        return (
            (
                f"arn:{partition}:apigateway:"
                f"{region}::/restapis/{api_id}"
            ),
            LogSourceType.ACCESS,
            "apigateway",
        )

    lowered = name.lower()

    if lowered.startswith(
        "/aws/ecs/"
    ):
        return (
            None,
            LogSourceType.CONTAINER,
            "ecs",
        )

    if lowered.startswith(
        "/aws/eks/"
    ):
        return (
            None,
            LogSourceType.KUBERNETES,
            "eks",
        )

    if (
        "cloudtrail"
        in lowered
    ):
        return (
            None,
            LogSourceType.AUDIT,
            "cloudtrail",
        )

    if (
        "vpc"
        in lowered
        and "flow"
        in lowered
    ):
        return (
            None,
            LogSourceType.NETWORK,
            "vpc-flow-logs",
        )

    return (
        None,
        LogSourceType.UNKNOWN,
        None,
    )


# ---------------------------------------------------------------------------
# Structured-log parsing
# ---------------------------------------------------------------------------

def _json_object(
    message: Any,
) -> Mapping[str, Any]:
    """Parse a structured JSON log when it is safely bounded."""

    if not isinstance(
        message,
        str,
    ):
        return MappingProxyType({})

    if len(
        message
    ) > DEFAULT_MAX_CORRELATION_PARSE_LENGTH:
        return MappingProxyType({})

    stripped = message.strip()

    if not (
        stripped.startswith(
            "{"
        )
        and stripped.endswith(
            "}"
        )
    ):
        return MappingProxyType({})

    try:
        value = json.loads(
            stripped
        )

    except (
        TypeError,
        ValueError,
    ):
        return MappingProxyType({})

    if not isinstance(
        value,
        Mapping,
    ):
        return MappingProxyType({})

    return value


def _nested_value(
    value: Mapping[str, Any],
    key: str,
) -> Any:
    """Resolve exact or dotted structured field."""

    if key in value:
        return value[
            key
        ]

    current: Any = value

    for part in key.split(
        "."
    ):
        if not isinstance(
            current,
            Mapping,
        ):
            return None

        current = current.get(
            part
        )

    return current


# ---------------------------------------------------------------------------
# Correlation
# ---------------------------------------------------------------------------

_TRACE_FIELDS = (
    "trace_id",
    "traceId",
    "trace.id",
    "otel.trace_id",
)

_SPAN_FIELDS = (
    "span_id",
    "spanId",
    "span.id",
    "otel.span_id",
)

_REQUEST_FIELDS = (
    "request_id",
    "requestId",
    "request.id",
    "aws_request_id",
)


def _hex_identifier(
    value: Any,
    length: int,
) -> str | None:
    """Normalize an already-valid hexadecimal correlation ID."""

    text = (
        str(
            value
        ).strip().lower()
        if value is not None
        else ""
    )

    if len(
        text
    ) != length:
        return None

    if any(
        character
        not in "0123456789abcdef"
        for character
        in text
    ):
        return None

    if set(
        text
    ) == {
        "0"
    }:
        return None

    return text


def extract_correlation(
    message: Any,
) -> tuple[
    str | None,
    str | None,
    str | None,
]:
    """Extract trace, span, and request IDs from structured logs."""

    payload = _json_object(
        message
    )

    if not payload:
        return (
            None,
            None,
            None,
        )

    trace_id: str | None = None

    span_id: str | None = None

    request_id: str | None = None

    for key in _TRACE_FIELDS:
        trace_id = _hex_identifier(
            _nested_value(
                payload,
                key,
            ),
            32,
        )

        if trace_id is not None:
            break

    for key in _SPAN_FIELDS:
        span_id = _hex_identifier(
            _nested_value(
                payload,
                key,
            ),
            16,
        )

        if span_id is not None:
            break

    for key in _REQUEST_FIELDS:
        request_id = (
            _optional_text(
                _nested_value(
                    payload,
                    key,
                )
            )
        )

        if request_id is not None:
            request_id = request_id[
                :512
            ]

            break

    return (
        trace_id,
        span_id,
        request_id,
    )


# ---------------------------------------------------------------------------
# Severity
# ---------------------------------------------------------------------------

_SEVERITY_FIELDS = (
    "severity",
    "severity_text",
    "level",
    "log_level",
    "log.level",
)


def extract_severity(
    message: Any,
) -> str | None:
    """Extract explicit structured severity."""

    payload = _json_object(
        message
    )

    for key in _SEVERITY_FIELDS:
        value = _optional_text(
            _nested_value(
                payload,
                key,
            )
        )

        if value is not None:
            return value[
                :128
            ]

    return None


# ---------------------------------------------------------------------------
# Useful diagnostic extraction
# ---------------------------------------------------------------------------

_DIAGNOSTIC_FIELDS = (
    "error",
    "error_code",
    "error.code",
    "exception.type",
    "exception.message",
    "exception.stacktrace",
    "exception.stack_trace",
    "message",
    "msg",
    "operation",
    "operation_name",
    "method",
    "http.method",
    "http.request.method",
    "http.status_code",
    "http.response.status_code",
    "status",
    "status_code",
    "duration",
    "duration_ms",
    "duration_seconds",
    "elapsed_ms",
    "latency_ms",
    "retry_count",
    "attempt",
    "dependency",
    "database",
    "db.system",
    "db.operation",
    "db.operation.name",
    "host",
    "hostname",
    "service",
    "service.name",
    "component",
    "module",
    "function",
    "file",
    "line",
)


def extract_diagnostics(
    message: Any,
    *,
    maximum_fields: int,
    maximum_depth: int,
    maximum_string_length: int,
) -> Mapping[str, Any]:
    """
    Extract useful structured operational fields.

    Sensitive keys are skipped here entirely. The canonical log
    normalizer remains the second redaction boundary.
    """

    payload = _json_object(
        message
    )

    if not payload:
        return MappingProxyType({})

    output: dict[
        str,
        Any,
    ] = {}

    for field_name in _DIAGNOSTIC_FIELDS:
        if len(
            output
        ) >= maximum_fields:
            break

        leaf = field_name.rsplit(
            ".",
            1,
        )[-1]

        if is_sensitive_key(
            leaf
        ):
            continue

        value = _nested_value(
            payload,
            field_name,
        )

        safe = _safe_structured_value(
            value,
            key=field_name,
            depth=0,
            maximum_depth=maximum_depth,
            maximum_string_length=(
                maximum_string_length
            ),
        )

        if safe is not None:
            output[
                "log." + field_name
            ] = safe

    return MappingProxyType(
        output
    )


def _safe_structured_value(
    value: Any,
    *,
    key: str,
    depth: int,
    maximum_depth: int,
    maximum_string_length: int,
) -> Any:
    """Convert bounded structured diagnostic value."""

    if is_sensitive_key(
        key.rsplit(
            ".",
            1,
        )[-1]
    ):
        return None

    if value is None:
        return None

    if isinstance(
        value,
        (
            bool,
            int,
            float,
        ),
    ):
        return value

    if isinstance(
        value,
        str,
    ):
        return value[
            :maximum_string_length
        ]

    if depth >= maximum_depth:
        return None

    if isinstance(
        value,
        Mapping,
    ):
        result: dict[
            str,
            Any,
        ] = {}

        for child_key, child_value in list(
            value.items()
        )[
            :32
        ]:
            child_name = str(
                child_key
            )[
                :128
            ]

            if is_sensitive_key(
                child_name
            ):
                continue

            safe = _safe_structured_value(
                child_value,
                key=child_name,
                depth=(
                    depth + 1
                ),
                maximum_depth=maximum_depth,
                maximum_string_length=(
                    maximum_string_length
                ),
            )

            if safe is not None:
                result[
                    child_name
                ] = safe

        return (
            result
            if result
            else None
        )

    if isinstance(
        value,
        (
            list,
            tuple,
        ),
    ):
        result = []

        for child in value[
            :32
        ]:
            safe = _safe_structured_value(
                child,
                key=key,
                depth=(
                    depth + 1
                ),
                maximum_depth=maximum_depth,
                maximum_string_length=(
                    maximum_string_length
                ),
            )

            if safe is not None:
                result.append(
                    safe
                )

        return (
            tuple(
                result
            )
            if result
            else None
        )

    return None


# ---------------------------------------------------------------------------
# Log-group discovery
# ---------------------------------------------------------------------------

async def discover_log_groups(
    adapter: AWSProviderAdapter,
    request: ProviderCollectionRequest,
    *,
    config: AWSLogCollectionConfig,
) -> tuple[
    AWSLogGroup,
    ...
]:
    """Discover eligible CloudWatch log groups."""

    explicit_names = set(
        config.log_groups
    )

    explicit_names.update(
        binding.log_group
        for binding
        in config.bindings
    )

    groups: list[
        AWSLogGroup
    ] = []

    next_token: str | None = None

    while True:
        parameters: dict[
            str,
            Any,
        ] = {
            "limit": 50,
        }

        if config.log_group_prefix:
            parameters[
                "logGroupNamePrefix"
            ] = config.log_group_prefix

        if next_token is not None:
            parameters[
                "nextToken"
            ] = next_token

        response = await adapter.invoke(
            "logs",
            "describe_log_groups",
            region=(
                request.scope.region
            ),
            phase=(
                ProviderCollectionPhase.LOGS
            ),
            account_id=(
                request.scope.account_id
            ),
            **parameters,
        )

        for item in response.get(
            "logGroups",
            (),
        ):
            if not isinstance(
                item,
                Mapping,
            ):
                continue

            name = _optional_text(
                item.get(
                    "logGroupName"
                )
            )

            if name is None:
                continue

            if (
                explicit_names
                and name
                not in explicit_names
            ):
                continue

            binding = config.binding(
                name
            )

            resource_id: str | None = None

            source_type = (
                LogSourceType.UNKNOWN
            )

            service: str | None = None

            attributes: Mapping[
                str,
                Any
            ] = {}

            if binding is not None:
                resource_id = (
                    binding.resource_id
                )

                source_type = (
                    binding.source_type
                )

                service = (
                    binding.service
                )

                attributes = (
                    binding.attributes
                )

            elif config.infer_resources:
                (
                    resource_id,
                    source_type,
                    service,
                ) = infer_log_group_resource(
                    name,
                    partition=(
                        request.scope.partition
                        or "aws"
                    ),
                    region=(
                        request.scope.region
                        or "us-east-1"
                    ),
                    account_id=(
                        request.scope.account_id
                    ),
                )

            arn = _optional_text(
                item.get(
                    "logGroupArn"
                )
                or item.get(
                    "arn"
                )
            )

            if (
                resource_id is None
                and not config.include_unbound_groups
            ):
                continue

            groups.append(
                AWSLogGroup(
                    name=name,
                    arn=arn,
                    resource_id=resource_id,
                    service=service,
                    source_type=source_type,
                    creation_time=(
                        _datetime_from_ms(
                            item.get(
                                "creationTime"
                            )
                        )
                    ),
                    retention_days=(
                        item.get(
                            "retentionInDays"
                        )
                    ),
                    stored_bytes=(
                        item.get(
                            "storedBytes"
                        )
                    ),
                    kms_key_id=(
                        _optional_text(
                            item.get(
                                "kmsKeyId"
                            )
                        )
                    ),
                    log_class=(
                        _optional_text(
                            item.get(
                                "logGroupClass"
                            )
                        )
                    ),
                    attributes=attributes,
                )
            )

            if (
                len(
                    groups
                )
                >= config.maximum_log_groups
            ):
                return tuple(
                    groups
                )

        next_token = _optional_text(
            response.get(
                "nextToken"
            )
        )

        if next_token is None:
            break

    return tuple(
        groups
    )


# ---------------------------------------------------------------------------
# One group
# ---------------------------------------------------------------------------

async def collect_log_group(
    adapter: AWSProviderAdapter,
    request: ProviderCollectionRequest,
    group: AWSLogGroup,
    *,
    config: AWSLogCollectionConfig,
    maximum_events: int,
) -> tuple[
    LogNormalizationInput,
    ...
]:
    """Collect one CloudWatch log group."""

    if request.window is None:
        raise ValueError(
            "AWS log collection requires "
            "a collection window"
        )

    if maximum_events <= 0:
        return ()

    start_ms = _epoch_milliseconds(
        request.window.start
    )

    end_ms = _epoch_milliseconds(
        request.window.end
    )

    output: list[
        LogNormalizationInput
    ] = []

    next_token: str | None = None

    seen_tokens: set[
        str
    ] = set()

    while len(
        output
    ) < maximum_events:
        parameters: dict[
            str,
            Any,
        ] = {
            "logGroupName": (
                group.name
            ),
            "startTime": start_ms,
            "endTime": end_ms,
            "limit": min(
                config.page_size,
                maximum_events
                - len(
                    output
                ),
            ),
            "interleaved": True,
        }

        if config.filter_pattern:
            parameters[
                "filterPattern"
            ] = config.filter_pattern

        if next_token is not None:
            parameters[
                "nextToken"
            ] = next_token

        response = await adapter.invoke(
            "logs",
            "filter_log_events",
            region=(
                request.scope.region
            ),
            phase=(
                ProviderCollectionPhase.LOGS
            ),
            account_id=(
                request.scope.account_id
            ),
            **parameters,
        )

        for event in response.get(
            "events",
            (),
        ):
            if not isinstance(
                event,
                Mapping,
            ):
                continue

            message = event.get(
                "message"
            )

            event_timestamp = (
                _datetime_from_ms(
                    event.get(
                        "timestamp"
                    )
                )
            )

            ingestion_timestamp = (
                _datetime_from_ms(
                    event.get(
                        "ingestionTime"
                    )
                )
            )

            if event_timestamp is None:
                continue

            trace_id: str | None = None

            span_id: str | None = None

            request_id: str | None = None

            if config.extract_correlation:
                (
                    trace_id,
                    span_id,
                    request_id,
                ) = extract_correlation(
                    message
                )

            diagnostic_attributes: Mapping[
                str,
                Any
            ] = MappingProxyType({})

            if (
                config.parse_structured_logs
                and config.extract_diagnostics
            ):
                diagnostic_attributes = (
                    extract_diagnostics(
                        message,
                        maximum_fields=(
                            config.maximum_structured_fields
                        ),
                        maximum_depth=(
                            config.maximum_structured_depth
                        ),
                        maximum_string_length=(
                            config.maximum_structured_string_length
                        ),
                    )
                )

            stream = _optional_text(
                event.get(
                    "logStreamName"
                )
            )

            provider_log_id = _optional_text(
                event.get(
                    "eventId"
                )
            )

            resource_id = (
                group.resource_id
            )

            if (
                resource_id is None
                and config.include_unbound_groups
            ):
                # This only resolves successfully if log groups are emitted
                # into resource inventory by a later inventory collector.
                resource_id = (
                    group.arn
                )

            if resource_id is None:
                continue

            event_attributes = {
                "aws.log_group": (
                    group.name
                ),
                "aws.log_group_arn": (
                    group.arn
                ),
                "aws.log_stream": (
                    stream
                ),
                "aws.log_class": (
                    group.log_class
                ),
                "aws.log_retention_days": (
                    group.retention_days
                ),
                "aws.log_group_stored_bytes": (
                    group.stored_bytes
                ),
                "aws.log_group_kms_key_id": (
                    group.kms_key_id
                ),
                "aws.service": (
                    group.service
                ),
                "aws.region": (
                    request.scope.region
                ),
                "aws.account_id": (
                    request.scope.account_id
                ),
                "log.request_id": (
                    request_id
                ),
                **dict(
                    group.attributes
                ),
                **dict(
                    diagnostic_attributes
                ),
            }

            output.append(
                LogNormalizationInput(
                    resource_id=(
                        resource_id
                    ),
                    timestamp=(
                        event_timestamp
                    ),
                    observed_timestamp=(
                        ingestion_timestamp
                        or event_timestamp
                    ),

                    # Preserve the complete operational message here.
                    # normalization/logs.py performs targeted secret
                    # redaction and body-size enforcement.
                    body=message,

                    severity=(
                        extract_severity(
                            message
                        )
                    ),
                    source_type=(
                        group.source_type
                    ),
                    logger_name=stream,
                    instrumentation_scope=(
                        (
                            "aws.cloudwatch.logs."
                            + group.service
                        )
                        if group.service
                        else "aws.cloudwatch.logs"
                    ),
                    trace_id=trace_id,
                    span_id=span_id,
                    attributes=(
                        event_attributes
                    ),
                    provider_log_id=(
                        provider_log_id
                    ),
                    source_operation=(
                        "FilterLogEvents"
                    ),
                    metadata={
                        "signal.provider": "aws",
                        "signal.source": (
                            "cloudwatch_logs"
                        ),
                        "log.message_preserved": True,
                    },
                )
            )

            if len(
                output
            ) >= maximum_events:
                break

        returned_token = _optional_text(
            response.get(
                "nextToken"
            )
        )

        if returned_token is None:
            break

        # Defend against a provider/API returning an unchanged token.
        if returned_token in seen_tokens:
            break

        seen_tokens.add(
            returned_token
        )

        next_token = returned_token

    return tuple(
        output
    )


# ---------------------------------------------------------------------------
# Complete CloudWatch collection
# ---------------------------------------------------------------------------

async def collect_cloudwatch_logs(
    adapter: AWSProviderAdapter,
    request: ProviderCollectionRequest,
    *,
    config: AWSLogCollectionConfig | None = None,
) -> tuple[
    LogNormalizationInput,
    ...
]:
    """Collect bounded CloudWatch Logs observations."""

    if request.window is None:
        raise ValueError(
            "AWS log collection requires "
            "a collection window"
        )

    config = (
        config
        or AWSLogCollectionConfig()
    )

    cache_material = (
        request.window.start.isoformat()
        + "|"
        + request.window.end.isoformat()
        + "|"
        + repr(
            config.log_groups
        )
        + "|"
        + (
            config.log_group_prefix
            or ""
        )
        + "|"
        + (
            config.filter_pattern
            or ""
        )
        + "|"
        + str(
            config.maximum_events
        )
    )

    cache_key = (
        "aws.logs."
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

    groups = await discover_log_groups(
        adapter,
        request,
        config=config,
    )

    output: list[
        LogNormalizationInput
    ] = []

    for group in groups:
        remaining = (
            config.maximum_events
            - len(
                output
            )
        )

        if remaining <= 0:
            break

        records = await collect_log_group(
            adapter,
            request,
            group,
            config=config,
            maximum_events=remaining,
        )

        output.extend(
            records
        )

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

async def collect_aws_logs(
    adapter: AWSProviderAdapter,
    request: ProviderCollectionRequest,
) -> Sequence[
    LogNormalizationInput
]:
    """AWS CloudWatch Logs plugin."""

    return await collect_cloudwatch_logs(
        adapter,
        request,
    )


def register_aws_log_collectors(
    adapter: AWSProviderAdapter,
) -> None:
    """Register CloudWatch Logs collection."""

    adapter.register_collector(
        AWSCollectorRegistration(
            service="logs",
            phase=(
                ProviderCollectionPhase.LOGS
            ),
            domains=frozenset(
                {
                    NormalizationDomain.TELEMETRY,
                    NormalizationDomain.SERVICE,
                }
            ),
            collector=(
                collect_aws_logs
            ),
        )
    )


# ---------------------------------------------------------------------------
# Public API
# ---------------------------------------------------------------------------

__all__ = [
    "AWSLogCollectionConfig",
    "AWSLogCollectionMode",
    "AWSLogGroup",
    "AWSLogGroupBinding",
    "DEFAULT_MAX_CORRELATION_PARSE_LENGTH",
    "DEFAULT_MAX_EVENTS",
    "DEFAULT_MAX_LOG_GROUPS",
    "DEFAULT_MAX_STRUCTURED_DEPTH",
    "DEFAULT_MAX_STRUCTURED_FIELDS",
    "DEFAULT_MAX_STRUCTURED_STRING_LENGTH",
    "DEFAULT_PAGE_SIZE",
    "collect_aws_logs",
    "collect_cloudwatch_logs",
    "collect_log_group",
    "discover_log_groups",
    "extract_correlation",
    "extract_diagnostics",
    "extract_severity",
    "infer_log_group_resource",
    "register_aws_log_collectors",
]
