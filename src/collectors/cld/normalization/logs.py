"""
Canonical log normalization for the OSHA cloud collector.

This module converts provider-native log records into provider-neutral
CloudLogRecord objects.

The model follows OpenTelemetry log concepts where practical:

- Timestamp
- ObservedTimestamp
- SeverityText
- SeverityNumber
- Body
- Resource
- Attributes
- TraceId
- SpanId
- InstrumentationScope

Supported upstream sources can include:

- AWS CloudWatch Logs
- Azure Monitor / Log Analytics
- Google Cloud Logging
- IBM Cloud Logs
- OpenStack logs
- Kubernetes logs
- container runtime logs
- application logs
- OpenTelemetry log records

Security boundary:

Logs are substantially more likely than metrics to contain sensitive data.
This module therefore applies conservative sanitization to log bodies and
attributes.

Sensitive material that must not be retained includes:

- passwords
- access tokens
- bearer tokens
- refresh tokens
- session tokens
- client secrets
- API keys
- Authorization header values
- cookies
- private keys
- connection-string passwords
- MFA seeds
- recovery codes

The normalizer preserves useful diagnostic text while replacing recognized
secret values with a redaction marker.
"""

from __future__ import annotations

import json
import re
from collections import Counter
from collections.abc import Iterable, Mapping
from dataclasses import dataclass, field
from datetime import datetime, timezone
from enum import IntEnum, StrEnum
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
    is_sensitive_key,
    normalize_datetime,
    normalize_int,
    normalize_safe_attributes,
    normalize_string,
)


# ---------------------------------------------------------------------------
# Constants
# ---------------------------------------------------------------------------

REDACTED = "[REDACTED]"

DEFAULT_MAX_LOG_BODY_LENGTH = 64 * 1024

DEFAULT_MAX_ATTRIBUTE_STRING_LENGTH = 4096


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
# Severity
# ---------------------------------------------------------------------------

class LogSeverityNumber(IntEnum):
    """
    OpenTelemetry-style severity ranges.

    Values intentionally follow the conventional OpenTelemetry numbering:

        TRACE  1-4
        DEBUG  5-8
        INFO   9-12
        WARN  13-16
        ERROR 17-20
        FATAL 21-24
    """

    UNSPECIFIED = 0

    TRACE = 1

    TRACE2 = 2

    TRACE3 = 3

    TRACE4 = 4

    DEBUG = 5

    DEBUG2 = 6

    DEBUG3 = 7

    DEBUG4 = 8

    INFO = 9

    INFO2 = 10

    INFO3 = 11

    INFO4 = 12

    WARN = 13

    WARN2 = 14

    WARN3 = 15

    WARN4 = 16

    ERROR = 17

    ERROR2 = 18

    ERROR3 = 19

    ERROR4 = 20

    FATAL = 21

    FATAL2 = 22

    FATAL3 = 23

    FATAL4 = 24


class LogSeverityClass(StrEnum):
    """Display-oriented log severity class."""

    TRACE = "trace"

    DEBUG = "debug"

    INFO = "info"

    WARNING = "warning"

    ERROR = "error"

    FATAL = "fatal"

    UNKNOWN = "unknown"


# ---------------------------------------------------------------------------
# Severity aliases
# ---------------------------------------------------------------------------

LOG_SEVERITY_ALIASES: Mapping[
    str,
    LogSeverityNumber,
] = MappingProxyType(
    {
        "trace":
            LogSeverityNumber.TRACE,
        "verbose":
            LogSeverityNumber.TRACE,

        "debug":
            LogSeverityNumber.DEBUG,
        "dbg":
            LogSeverityNumber.DEBUG,

        "info":
            LogSeverityNumber.INFO,
        "information":
            LogSeverityNumber.INFO,
        "informational":
            LogSeverityNumber.INFO,
        "notice":
            LogSeverityNumber.INFO2,

        "warn":
            LogSeverityNumber.WARN,
        "warning":
            LogSeverityNumber.WARN,

        "error":
            LogSeverityNumber.ERROR,
        "err":
            LogSeverityNumber.ERROR,
        "failure":
            LogSeverityNumber.ERROR,

        "critical":
            LogSeverityNumber.FATAL,
        "crit":
            LogSeverityNumber.FATAL,
        "fatal":
            LogSeverityNumber.FATAL,
        "alert":
            LogSeverityNumber.FATAL2,
        "emergency":
            LogSeverityNumber.FATAL3,
        "emerg":
            LogSeverityNumber.FATAL3,
    }
)


# ---------------------------------------------------------------------------
# Log source
# ---------------------------------------------------------------------------

class LogSourceType(StrEnum):
    """Normalized origin of a log record."""

    APPLICATION = "application"

    SYSTEM = "system"

    AUDIT = "audit"

    SECURITY = "security"

    ACCESS = "access"

    DATABASE = "database"

    NETWORK = "network"

    CONTAINER = "container"

    KUBERNETES = "kubernetes"

    SERVERLESS = "serverless"

    PROVIDER = "provider"

    UNKNOWN = "unknown"


# ---------------------------------------------------------------------------
# Redaction result
# ---------------------------------------------------------------------------

@dataclass(
    frozen=True,
    slots=True,
    kw_only=True,
)
class LogRedactionResult:
    """Result of sanitizing a log body."""

    body: str

    redacted: bool

    redaction_count: int

    truncated: bool = False

    def __post_init__(self) -> None:
        if self.redaction_count < 0:
            raise ValueError(
                "redaction_count must not "
                "be negative"
            )


# ---------------------------------------------------------------------------
# Resource index
# ---------------------------------------------------------------------------

class LogResourceIndex:
    """Resolve canonical and provider-native resource identifiers."""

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
        """Register one resource."""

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
        """Resolve canonical or unambiguous native identifier."""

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
        """Return whether a native identifier is ambiguous."""

        return (
            identifier
            in self._ambiguous_native
        )


# ---------------------------------------------------------------------------
# Cloud log record
# ---------------------------------------------------------------------------

@dataclass(
    frozen=True,
    slots=True,
    kw_only=True,
)
class CloudLogRecord:
    """Provider-neutral normalized log record."""

    resource: ResourceRef

    timestamp: datetime

    observed_timestamp: datetime

    body: str

    severity_number: LogSeverityNumber = (
        LogSeverityNumber.UNSPECIFIED
    )

    severity_text: str | None = None

    severity_class: LogSeverityClass = (
        LogSeverityClass.UNKNOWN
    )

    source_type: LogSourceType = (
        LogSourceType.UNKNOWN
    )

    event_name: str | None = None

    logger_name: str | None = None

    instrumentation_scope: str | None = None

    trace_id: str | None = None

    span_id: str | None = None

    flags: int | None = None

    attributes: Mapping[str, Any] = field(
        default_factory=lambda: MappingProxyType({})
    )

    provider_log_id: str | None = None

    redacted: bool = False

    redaction_count: int = 0

    truncated: bool = False

    def __post_init__(self) -> None:
        for name in (
            "timestamp",
            "observed_timestamp",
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

        object.__setattr__(
            self,
            "body",
            _require_text(
                "body",
                self.body,
            ),
        )

        for name in (
            "severity_text",
            "event_name",
            "logger_name",
            "instrumentation_scope",
            "trace_id",
            "span_id",
            "provider_log_id",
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

        if self.redaction_count < 0:
            raise ValueError(
                "redaction_count must not "
                "be negative"
            )

        object.__setattr__(
            self,
            "attributes",
            _freeze_mapping(
                self.attributes
            ),
        )


# ---------------------------------------------------------------------------
# Input
# ---------------------------------------------------------------------------

@dataclass(
    frozen=True,
    slots=True,
    kw_only=True,
)
class LogNormalizationInput:
    """Provider-neutral input for one log record."""

    resource: ResourceRef | None = None

    resource_id: str | None = None

    timestamp: Any = None

    observed_timestamp: Any = None

    body: Any = None

    severity: Any = None

    severity_number: Any = None

    source_type: (
        LogSourceType
        | str
        | None
    ) = None

    event_name: Any = None

    logger_name: Any = None

    instrumentation_scope: Any = None

    trace_id: Any = None

    span_id: Any = None

    flags: Any = None

    attributes: Any = None

    provider_log_id: Any = None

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
                "log record requires resource "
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
class LogNormalizationResult:
    """Result of normalizing one provider log record."""

    record: CloudLogRecord | None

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
# Sensitive body patterns
# ---------------------------------------------------------------------------

SENSITIVE_ASSIGNMENT_PATTERNS: tuple[
    re.Pattern[str],
    ...
] = (
    re.compile(
        r'(?i)\b(password|passwd|pwd|secret|'
        r'client_secret|access_token|refresh_token|'
        r'session_token|api_key|apikey|mfa_seed|'
        r'recovery_code)\b'
        r'(\s*[:=]\s*)'
        r'("([^"]*)"|\'([^\']*)\'|[^\s,;]+)'
    ),

    re.compile(
        r'(?i)\b(authorization)\b'
        r'(\s*[:=]\s*)'
        r'(bearer\s+[^\s,;]+|basic\s+[^\s,;]+|[^\s,;]+)'
    ),

    re.compile(
        r'(?i)\b(cookie|set-cookie)\b'
        r'(\s*[:=]\s*)'
        r'([^\r\n]+)'
    ),
)


# ---------------------------------------------------------------------------
# Sanitization
# ---------------------------------------------------------------------------

def sanitize_log_body(
    value: Any,
    *,
    max_length: int = (
        DEFAULT_MAX_LOG_BODY_LENGTH
    ),
) -> LogRedactionResult:
    """
    Convert log body to text and redact recognizable secret assignments.

    Structured mappings are serialized after recursively removing
    sensitive-key values.
    """

    if max_length <= 0:
        raise ValueError(
            "max_length must be greater "
            "than zero"
        )

    if value is None:
        body = ""

    elif isinstance(
        value,
        str,
    ):
        body = value

    elif isinstance(
        value,
        bytes,
    ):
        body = value.decode(
            "utf-8",
            errors="replace",
        )

    elif isinstance(
        value,
        Mapping,
    ):
        cleaned, count = (
            _sanitize_structured_value(
                value
            )
        )

        body = json.dumps(
            cleaned,
            ensure_ascii=False,
            separators=(
                ",",
                ":",
            ),
            default=str,
        )

        truncated = (
            len(
                body
            )
            > max_length
        )

        if truncated:
            body = body[
                :max_length
            ]

        return LogRedactionResult(
            body=body,
            redacted=(
                count > 0
            ),
            redaction_count=count,
            truncated=truncated,
        )

    elif isinstance(
        value,
        (
            list,
            tuple,
            set,
            frozenset,
        ),
    ):
        cleaned, count = (
            _sanitize_structured_value(
                value
            )
        )

        body = json.dumps(
            cleaned,
            ensure_ascii=False,
            separators=(
                ",",
                ":",
            ),
            default=str,
        )

        truncated = (
            len(
                body
            )
            > max_length
        )

        if truncated:
            body = body[
                :max_length
            ]

        return LogRedactionResult(
            body=body,
            redacted=(
                count > 0
            ),
            redaction_count=count,
            truncated=truncated,
        )

    else:
        body = str(
            value
        )

    redaction_count = 0

    for pattern in (
        SENSITIVE_ASSIGNMENT_PATTERNS
    ):
        def replace(
            match: re.Match[str],
        ) -> str:
            nonlocal redaction_count

            redaction_count += 1

            return (
                match.group(
                    1
                )
                + match.group(
                    2
                )
                + REDACTED
            )

        body = pattern.sub(
            replace,
            body,
        )

    truncated = (
        len(
            body
        )
        > max_length
    )

    if truncated:
        body = body[
            :max_length
        ]

    return LogRedactionResult(
        body=body,
        redacted=(
            redaction_count > 0
        ),
        redaction_count=(
            redaction_count
        ),
        truncated=truncated,
    )


def _sanitize_structured_value(
    value: Any,
    *,
    depth: int = 0,
) -> tuple[
    Any,
    int,
]:
    """Recursively sanitize structured log values."""

    if depth > 6:
        return (
            "[OMITTED]",
            0,
        )

    if isinstance(
        value,
        Mapping,
    ):
        result: dict[
            str,
            Any,
        ] = {}

        count = 0

        for raw_key, raw_value in (
            value.items()
        ):
            key = str(
                raw_key
            )

            if is_sensitive_key(
                key
            ):
                result[
                    key
                ] = REDACTED

                count += 1

                continue

            cleaned, child_count = (
                _sanitize_structured_value(
                    raw_value,
                    depth=(
                        depth + 1
                    ),
                )
            )

            result[
                key
            ] = cleaned

            count += (
                child_count
            )

        return (
            result,
            count,
        )

    if isinstance(
        value,
        (
            list,
            tuple,
            set,
            frozenset,
        ),
    ):
        output: list[
            Any
        ] = []

        count = 0

        for item in value:
            cleaned, child_count = (
                _sanitize_structured_value(
                    item,
                    depth=(
                        depth + 1
                    ),
                )
            )

            output.append(
                cleaned
            )

            count += (
                child_count
            )

        return (
            output,
            count,
        )

    if isinstance(
        value,
        str,
    ):
        result = sanitize_log_body(
            value,
            max_length=(
                DEFAULT_MAX_LOG_BODY_LENGTH
            ),
        )

        return (
            result.body,
            result.redaction_count,
        )

    if isinstance(
        value,
        (
            type(None),
            bool,
            int,
            float,
        ),
    ):
        return (
            value,
            0,
        )

    return (
        str(
            value
        ),
        0,
    )


# ---------------------------------------------------------------------------
# Normalizer
# ---------------------------------------------------------------------------

class LogNormalizer:
    """Normalize provider-native log records."""

    __slots__ = (
        "_context",
        "_resources",
        "_seen",
        "_max_body_length",
    )

    def __init__(
        self,
        context: NormalizationContext,
        *,
        resources: Iterable[
            CloudResource
        ] = (),
        index: LogResourceIndex | None = None,
        max_body_length: int = (
            DEFAULT_MAX_LOG_BODY_LENGTH
        ),
    ) -> None:
        # LOG may not yet be present in context.py, so keep this compatible
        # until NormalizationInputKind.LOG is added.
        log_kind = getattr(
            NormalizationInputKind,
            "LOG",
            NormalizationInputKind.OTHER,
        )

        self._context = context.child(
            input_kind=log_kind,
        )

        self._resources = (
            index
            if index is not None
            else LogResourceIndex(
                resources
            )
        )

        if max_body_length <= 0:
            raise ValueError(
                "max_body_length must be "
                "greater than zero"
            )

        self._max_body_length = (
            max_body_length
        )

        self._seen: set[
            tuple[
                str,
                str,
                str,
                str | None,
            ]
        ] = set()

    @property
    def context(
        self,
    ) -> NormalizationContext:
        """Return root log-normalization context."""

        return self._context

    # ------------------------------------------------------------------
    # Main normalization
    # ------------------------------------------------------------------

    def normalize(
        self,
        item: LogNormalizationInput,
    ) -> LogNormalizationResult:
        """Normalize one log record."""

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

        timestamp, context = (
            normalize_datetime(
                (
                    item.timestamp
                    if item.timestamp
                    is not None
                    else context.collected_at
                ),
                context=context,
                field="log.timestamp",
                default=(
                    context.collected_at
                ),
            )
        )

        observed_timestamp, context = (
            normalize_datetime(
                (
                    item.observed_timestamp
                    if item.observed_timestamp
                    is not None
                    else context.collected_at
                ),
                context=context,
                field=(
                    "log.observed_timestamp"
                ),
                default=(
                    context.collected_at
                ),
            )
        )

        severity_number, severity_text, severity_class, context = (
            self.normalize_severity(
                item.severity,
                item.severity_number,
                context=context,
            )
        )

        source_type, context = (
            self.normalize_source_type(
                item.source_type,
                context=context,
            )
        )

        body_result = (
            sanitize_log_body(
                item.body,
                max_length=(
                    self._max_body_length
                ),
            )
        )

        body = (
            body_result.body.strip()
        )

        if not body:
            context = context.warn(
                NormalizationWarningCode.MISSING_FIELD,
                (
                    "Log record body is empty "
                    "after normalization."
                ),
                field="log.body",
            )

            return LogNormalizationResult(
                record=None,
                context=context,
                unresolved_resource_id=(
                    unresolved
                ),
                dropped=True,
            )

        if body_result.redacted:
            context = context.warn(
                NormalizationWarningCode.PARTIAL_DATA,
                (
                    "Sensitive-looking values "
                    "were redacted from log body."
                ),
                field="log.body",
                attributes={
                    "redaction_count": (
                        body_result.redaction_count
                    ),
                },
            )

        if body_result.truncated:
            context = context.warn(
                NormalizationWarningCode.PARTIAL_DATA,
                (
                    "Log body exceeded maximum "
                    "length and was truncated."
                ),
                field="log.body",
                attributes={
                    "maximum_length": (
                        self._max_body_length
                    ),
                },
            )

        event_name, context = normalize_string(
            item.event_name,
            context=context,
            field="log.event_name",
        )

        logger_name, context = normalize_string(
            item.logger_name,
            context=context,
            field="log.logger_name",
        )

        instrumentation_scope, context = normalize_string(
            item.instrumentation_scope,
            context=context,
            field=(
                "log.instrumentation_scope"
            ),
        )

        trace_id, context = (
            self.normalize_trace_id(
                item.trace_id,
                context=context,
            )
        )

        span_id, context = (
            self.normalize_span_id(
                item.span_id,
                context=context,
            )
        )

        flags, context = normalize_int(
            item.flags,
            context=context,
            field="log.flags",
            default=None,
            minimum=0,
        )

        provider_log_id, context = (
            normalize_string(
                item.provider_log_id,
                context=context,
                field="log.provider_log_id",
                max_length=1024,
            )
        )

        attributes, context = (
            normalize_safe_attributes(
                item.attributes,
                context=context,
                field="log.attributes",
                max_string_length=(
                    DEFAULT_MAX_ATTRIBUTE_STRING_LENGTH
                ),
            )
        )

        metadata, context = (
            normalize_safe_attributes(
                item.metadata,
                context=context,
                field="log.metadata",
                max_string_length=(
                    DEFAULT_MAX_ATTRIBUTE_STRING_LENGTH
                ),
            )
        )

        canonical_attributes = {
            **dict(
                attributes
            ),
            "normalization.collection_id": (
                context.collection_id
            ),
            "normalization.log.redacted": (
                body_result.redacted
            ),
            "normalization.log.redaction_count": (
                body_result.redaction_count
            ),
            "normalization.log.truncated": (
                body_result.truncated
            ),
        }

        for key, value in (
            metadata.items()
        ):
            canonical_attributes[
                "normalization."
                + key
            ] = value

        if (
            resource is None
            or timestamp is None
            or observed_timestamp is None
        ):
            return LogNormalizationResult(
                record=None,
                context=context,
                unresolved_resource_id=(
                    unresolved
                ),
                dropped=True,
            )

        duplicate_key = (
            resource.resource_id,
            timestamp.isoformat(),
            body,
            provider_log_id,
        )

        if duplicate_key in self._seen:
            context = context.warn(
                NormalizationWarningCode.DUPLICATE,
                (
                    "Duplicate log record "
                    "was not emitted."
                ),
                attributes={
                    "resource_id": (
                        resource.resource_id
                    ),
                    "provider_log_id": (
                        provider_log_id
                    ),
                },
            )

            return LogNormalizationResult(
                record=None,
                context=context,
                duplicate=True,
            )

        self._seen.add(
            duplicate_key
        )

        return LogNormalizationResult(
            record=CloudLogRecord(
                resource=resource,
                timestamp=timestamp,
                observed_timestamp=(
                    observed_timestamp
                ),
                body=body,
                severity_number=(
                    severity_number
                ),
                severity_text=(
                    severity_text
                ),
                severity_class=(
                    severity_class
                ),
                source_type=(
                    source_type
                ),
                event_name=(
                    event_name
                ),
                logger_name=(
                    logger_name
                ),
                instrumentation_scope=(
                    instrumentation_scope
                ),
                trace_id=trace_id,
                span_id=span_id,
                flags=flags,
                attributes=(
                    canonical_attributes
                ),
                provider_log_id=(
                    provider_log_id
                ),
                redacted=(
                    body_result.redacted
                ),
                redaction_count=(
                    body_result.redaction_count
                ),
                truncated=(
                    body_result.truncated
                ),
            ),
            context=context,
        )

    # ------------------------------------------------------------------
    # Resource resolution
    # ------------------------------------------------------------------

    def _resolve_resource(
        self,
        item: LogNormalizationInput,
        context: NormalizationContext,
    ) -> tuple[
        ResourceRef | None,
        str | None,
        NormalizationContext,
    ]:
        """Resolve log resource."""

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
                    "Log native resource identifier "
                    "matched multiple resources."
                ),
                field="log.resource_id",
                native_value=(
                    item.resource_id
                ),
            )

        else:
            context = context.warn(
                NormalizationWarningCode.UNRESOLVED_REFERENCE,
                (
                    "Log resource could not "
                    "be resolved."
                ),
                field="log.resource_id",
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
    # Severity
    # ------------------------------------------------------------------

    @staticmethod
    def normalize_severity(
        severity: Any,
        severity_number: Any,
        *,
        context: NormalizationContext,
    ) -> tuple[
        LogSeverityNumber,
        str | None,
        LogSeverityClass,
        NormalizationContext,
    ]:
        """Normalize provider severity."""

        text: str | None = None

        number: LogSeverityNumber | None = None

        if severity_number is not None:
            numeric, context = normalize_int(
                severity_number,
                context=context,
                field=(
                    "log.severity_number"
                ),
                minimum=0,
                maximum=24,
            )

            if numeric is not None:
                try:
                    number = (
                        LogSeverityNumber(
                            numeric
                        )
                    )

                except ValueError:
                    # OpenTelemetry allows values in
                    # the 1..24 ranges. If the exact
                    # value is not explicitly declared,
                    # map to the corresponding class
                    # base value.
                    number = (
                        LogNormalizer._severity_base(
                            numeric
                        )
                    )

        if severity is not None:
            text = str(
                severity
            ).strip()

            alias = (
                LOG_SEVERITY_ALIASES.get(
                    text.lower()
                )
            )

            if (
                number is None
                and alias is not None
            ):
                number = alias

            elif (
                number is None
                and alias is None
            ):
                try:
                    numeric = int(
                        text
                    )

                    if (
                        0
                        <= numeric
                        <= 24
                    ):
                        number = (
                            LogNormalizer._severity_base(
                                numeric
                            )
                        )

                except ValueError:
                    pass

                if number is None:
                    context = context.warn(
                        NormalizationWarningCode.UNKNOWN_VALUE,
                        (
                            "Log severity could not "
                            "be mapped."
                        ),
                        field="log.severity",
                        native_value=severity,
                    )

        if number is None:
            number = (
                LogSeverityNumber.UNSPECIFIED
            )

        return (
            number,
            text,
            LogNormalizer._severity_class(
                number
            ),
            context,
        )

    @staticmethod
    def _severity_base(
        value: int,
    ) -> LogSeverityNumber:
        """Map arbitrary 0..24 severity number to defined base member."""

        if value <= 0:
            return (
                LogSeverityNumber.UNSPECIFIED
            )

        if value <= 4:
            return (
                LogSeverityNumber.TRACE
            )

        if value <= 8:
            return (
                LogSeverityNumber.DEBUG
            )

        if value <= 12:
            return (
                LogSeverityNumber.INFO
            )

        if value <= 16:
            return (
                LogSeverityNumber.WARN
            )

        if value <= 20:
            return (
                LogSeverityNumber.ERROR
            )

        return (
            LogSeverityNumber.FATAL
        )

    @staticmethod
    def _severity_class(
        value: LogSeverityNumber,
    ) -> LogSeverityClass:
        """Return display severity class."""

        numeric = int(
            value
        )

        if numeric == 0:
            return (
                LogSeverityClass.UNKNOWN
            )

        if numeric <= 4:
            return (
                LogSeverityClass.TRACE
            )

        if numeric <= 8:
            return (
                LogSeverityClass.DEBUG
            )

        if numeric <= 12:
            return (
                LogSeverityClass.INFO
            )

        if numeric <= 16:
            return (
                LogSeverityClass.WARNING
            )

        if numeric <= 20:
            return (
                LogSeverityClass.ERROR
            )

        return (
            LogSeverityClass.FATAL
        )

    # ------------------------------------------------------------------
    # Source type
    # ------------------------------------------------------------------

    @staticmethod
    def normalize_source_type(
        value: (
            LogSourceType
            | str
            | None
        ),
        *,
        context: NormalizationContext,
    ) -> tuple[
        LogSourceType,
        NormalizationContext,
    ]:
        """Normalize log source classification."""

        if value is None:
            return (
                LogSourceType.UNKNOWN,
                context,
            )

        if isinstance(
            value,
            LogSourceType,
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
            "app":
                LogSourceType.APPLICATION,
            "application":
                LogSourceType.APPLICATION,
            "system":
                LogSourceType.SYSTEM,
            "syslog":
                LogSourceType.SYSTEM,
            "audit":
                LogSourceType.AUDIT,
            "security":
                LogSourceType.SECURITY,
            "access":
                LogSourceType.ACCESS,
            "access_log":
                LogSourceType.ACCESS,
            "database":
                LogSourceType.DATABASE,
            "db":
                LogSourceType.DATABASE,
            "network":
                LogSourceType.NETWORK,
            "container":
                LogSourceType.CONTAINER,
            "kubernetes":
                LogSourceType.KUBERNETES,
            "k8s":
                LogSourceType.KUBERNETES,
            "serverless":
                LogSourceType.SERVERLESS,
            "provider":
                LogSourceType.PROVIDER,
        }

        source = aliases.get(
            normalized
        )

        if source is None:
            context = context.warn(
                NormalizationWarningCode.UNKNOWN_VALUE,
                (
                    "Log source type could not "
                    "be mapped."
                ),
                field="log.source_type",
                native_value=value,
            )

            source = (
                LogSourceType.UNKNOWN
            )

        return (
            source,
            context,
        )

    # ------------------------------------------------------------------
    # Trace/span IDs
    # ------------------------------------------------------------------

    @staticmethod
    def normalize_trace_id(
        value: Any,
        *,
        context: NormalizationContext,
    ) -> tuple[
        str | None,
        NormalizationContext,
    ]:
        """Normalize 128-bit trace identifier."""

        if value is None:
            return (
                None,
                context,
            )

        text = re.sub(
            r"[^0-9a-fA-F]",
            "",
            str(
                value
            ),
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
                    "Trace identifier is not "
                    "a 128-bit hexadecimal ID."
                ),
                field="log.trace_id",
            )

            return (
                None,
                context,
            )

        return (
            text,
            context,
        )

    @staticmethod
    def normalize_span_id(
        value: Any,
        *,
        context: NormalizationContext,
    ) -> tuple[
        str | None,
        NormalizationContext,
    ]:
        """Normalize 64-bit span identifier."""

        if value is None:
            return (
                None,
                context,
            )

        text = re.sub(
            r"[^0-9a-fA-F]",
            "",
            str(
                value
            ),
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
                    "Span identifier is not "
                    "a 64-bit hexadecimal ID."
                ),
                field="log.span_id",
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
# Batch
# ---------------------------------------------------------------------------

@dataclass(
    frozen=True,
    slots=True,
    kw_only=True,
)
class LogNormalizationBatch:
    """Immutable normalized log batch."""

    results: tuple[
        LogNormalizationResult,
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
    def records(
        self,
    ) -> tuple[
        CloudLogRecord,
        ...
    ]:
        """Return emitted canonical log records."""

        return tuple(
            result.record
            for result
            in self.results
            if result.record
            is not None
        )

    @property
    def unresolved_resource_ids(
        self,
    ) -> tuple[
        str,
        ...
    ]:
        """Return unresolved resource IDs."""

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
        """Return duplicate log count."""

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
        """Return dropped log count."""

        return sum(
            1
            for result
            in self.results
            if result.dropped
        )

    @property
    def redacted_count(
        self,
    ) -> int:
        """Return emitted records containing one or more redactions."""

        return sum(
            1
            for record
            in self.records
            if record.redacted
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

    def summary(
        self,
    ) -> dict[str, Any]:
        """Return log normalization summary."""

        severity = Counter(
            record.severity_class.value
            for record
            in self.records
        )

        source_types = Counter(
            record.source_type.value
            for record
            in self.records
        )

        resources = {
            record.resource.resource_id
            for record
            in self.records
        }

        return {
            "input_count": (
                len(
                    self.results
                )
            ),
            "log_count": (
                len(
                    self.records
                )
            ),
            "resource_count": (
                len(
                    resources
                )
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
            "redacted_record_count": (
                self.redacted_count
            ),
            "warning_count": (
                len(
                    self.warnings
                )
            ),
            "by_severity": dict(
                sorted(
                    severity.items()
                )
            ),
            "by_source_type": dict(
                sorted(
                    source_types.items()
                )
            ),
            "collection_id": (
                self.context.collection_id
            ),
        }


# ---------------------------------------------------------------------------
# Convenience functions
# ---------------------------------------------------------------------------

def normalize_log(
    context: NormalizationContext,
    *,
    resources: Iterable[
        CloudResource
    ] = (),
    resource: ResourceRef | None = None,
    resource_id: str | None = None,
    timestamp: Any = None,
    observed_timestamp: Any = None,
    body: Any = None,
    severity: Any = None,
    severity_number: Any = None,
    source_type: (
        LogSourceType
        | str
        | None
    ) = None,
    event_name: Any = None,
    logger_name: Any = None,
    instrumentation_scope: Any = None,
    trace_id: Any = None,
    span_id: Any = None,
    flags: Any = None,
    attributes: Any = None,
    provider_log_id: Any = None,
    source_operation: str | None = None,
    metadata: Mapping[str, Any] | None = None,
    max_body_length: int = (
        DEFAULT_MAX_LOG_BODY_LENGTH
    ),
) -> LogNormalizationResult:
    """Normalize one provider log record."""

    return LogNormalizer(
        context,
        resources=resources,
        max_body_length=(
            max_body_length
        ),
    ).normalize(
        LogNormalizationInput(
            resource=resource,
            resource_id=resource_id,
            timestamp=timestamp,
            observed_timestamp=(
                observed_timestamp
            ),
            body=body,
            severity=severity,
            severity_number=(
                severity_number
            ),
            source_type=source_type,
            event_name=event_name,
            logger_name=logger_name,
            instrumentation_scope=(
                instrumentation_scope
            ),
            trace_id=trace_id,
            span_id=span_id,
            flags=flags,
            attributes=attributes,
            provider_log_id=(
                provider_log_id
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


def normalize_logs(
    context: NormalizationContext,
    values: Iterable[
        LogNormalizationInput
    ],
    *,
    resources: Iterable[
        CloudResource
    ] = (),
    max_body_length: int = (
        DEFAULT_MAX_LOG_BODY_LENGTH
    ),
) -> LogNormalizationBatch:
    """Normalize several provider log records."""

    normalizer = LogNormalizer(
        context,
        resources=resources,
        max_body_length=(
            max_body_length
        ),
    )

    results = tuple(
        normalizer.normalize(
            value
        )
        for value
        in values
    )

    return LogNormalizationBatch(
        results=results,
        context=(
            normalizer.context
        ),
    )


# ---------------------------------------------------------------------------
# Dashboard/diagnostic representation
# ---------------------------------------------------------------------------

def log_normalization_data(
    batch: LogNormalizationBatch,
) -> dict[str, Any]:
    """Return safe log-normalization diagnostic data."""

    return {
        "summary": (
            batch.summary()
        ),
        "records": [
            {
                "resource_id": (
                    record.resource.resource_id
                ),
                "timestamp": (
                    record.timestamp.isoformat()
                ),
                "observed_timestamp": (
                    record.observed_timestamp.isoformat()
                ),
                "severity_number": (
                    int(
                        record.severity_number
                    )
                ),
                "severity_text": (
                    record.severity_text
                ),
                "severity_class": (
                    record.severity_class.value
                ),
                "source_type": (
                    record.source_type.value
                ),
                "event_name": (
                    record.event_name
                ),
                "logger_name": (
                    record.logger_name
                ),
                "instrumentation_scope": (
                    record.instrumentation_scope
                ),
                "trace_id": (
                    record.trace_id
                ),
                "span_id": (
                    record.span_id
                ),
                "provider_log_id": (
                    record.provider_log_id
                ),
                "redacted": (
                    record.redacted
                ),
                "redaction_count": (
                    record.redaction_count
                ),
                "truncated": (
                    record.truncated
                ),
                "attributes": dict(
                    record.attributes
                ),
            }
            for record
            in batch.records
        ],
    }


# ---------------------------------------------------------------------------
# Public API
# ---------------------------------------------------------------------------

__all__ = [
    "DEFAULT_MAX_ATTRIBUTE_STRING_LENGTH",
    "DEFAULT_MAX_LOG_BODY_LENGTH",
    "LOG_SEVERITY_ALIASES",
    "REDACTED",
    "ActivitySourceType",
    "CloudLogRecord",
    "LogNormalizationBatch",
    "LogNormalizationInput",
    "LogNormalizationResult",
    "LogNormalizer",
    "LogRedactionResult",
    "LogResourceIndex",
    "LogSeverityClass",
    "LogSeverityNumber",
    "LogSourceType",
    "log_normalization_data",
    "normalize_log",
    "normalize_logs",
    "sanitize_log_body",
]
