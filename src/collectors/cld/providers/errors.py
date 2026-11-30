"""
Provider error taxonomy for the OSHA cloud collector.

This module provides provider-neutral error classification for cloud
provider adapters.

Concrete adapters for AWS, Microsoft Azure, Google Cloud, IBM Cloud, and
OpenStack should translate SDK/API exceptions into these errors before
returning control to provider orchestration or runtime.

Typical classifications include:

- authentication failure
- authorisation / permission failure
- throttling / rate limiting
- quota exhaustion
- timeout
- transient network failure
- unavailable provider API
- unsupported capability
- invalid collection request
- missing provider resource
- malformed provider response
- pagination failure
- provider conflict
- collection cancellation
- internal adapter failure

This module classifies errors but deliberately does not implement retry
loops. Retry scheduling belongs in runtime/retries.py.

Security boundary:

Provider errors may contain credentials or tokens in SDK exception messages,
HTTP headers, URLs, query parameters, request bodies, or response bodies.

Raw provider exceptions therefore must not be serialised directly into
persisted diagnostics.

Use safe_message and safe attributes only.
"""

from __future__ import annotations

import re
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

from .base import (
    ProviderCollectionPhase,
    ProviderIssueSeverity,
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
    """Normalise timezone-aware datetime to UTC."""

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
    """Normalise optional text."""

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
# Error category
# ---------------------------------------------------------------------------

class ProviderErrorCategory(StrEnum):
    """Provider-neutral error classification."""

    AUTHENTICATION = "authentication"

    AUTHORISATION = "authorisation"

    THROTTLING = "throttling"

    QUOTA = "quota"

    TIMEOUT = "timeout"

    NETWORK = "network"

    UNAVAILABLE = "unavailable"

    NOT_FOUND = "not_found"

    CONFLICT = "conflict"

    INVALID_REQUEST = "invalid_request"

    UNSUPPORTED = "unsupported"

    MALFORMED_RESPONSE = "malformed_response"

    PAGINATION = "pagination"

    CANCELLATION = "cancellation"

    CONFIGURATION = "configuration"

    SDK = "sdk"

    INTERNAL = "internal"

    UNKNOWN = "unknown"


# ---------------------------------------------------------------------------
# Retry classification
# ---------------------------------------------------------------------------

class ProviderRetryClass(StrEnum):
    """High-level retry recommendation."""

    NEVER = "never"

    IMMEDIATE = "immediate"

    BACKOFF = "backoff"

    RATE_LIMIT = "rate_limit"

    AFTER_HINT = "after_hint"

    CONDITIONAL = "conditional"

    UNKNOWN = "unknown"


# ---------------------------------------------------------------------------
# Error disposition
# ---------------------------------------------------------------------------

class ProviderErrorDisposition(StrEnum):
    """Impact of an error on the collection."""

    IGNORE = "ignore"

    CONTINUE = "continue"

    PARTIAL = "partial"

    ABORT_PHASE = "abort_phase"

    ABORT_SCOPE = "abort_scope"

    ABORT_PROVIDER = "abort_provider"


# ---------------------------------------------------------------------------
# Common provider codes
# ---------------------------------------------------------------------------

class ProviderErrorCode(StrEnum):
    """Stable collector-side provider error codes."""

    AUTHENTICATION_FAILED = (
        "authentication_failed"
    )

    PERMISSION_DENIED = (
        "permission_denied"
    )

    RATE_LIMITED = "rate_limited"

    QUOTA_EXCEEDED = "quota_exceeded"

    REQUEST_TIMEOUT = "request_timeout"

    NETWORK_FAILURE = "network_failure"

    SERVICE_UNAVAILABLE = (
        "service_unavailable"
    )

    RESOURCE_NOT_FOUND = (
        "resource_not_found"
    )

    CONFLICT = "conflict"

    INVALID_REQUEST = "invalid_request"

    UNSUPPORTED_CAPABILITY = (
        "unsupported_capability"
    )

    MALFORMED_RESPONSE = (
        "malformed_response"
    )

    PAGINATION_FAILED = (
        "pagination_failed"
    )

    COLLECTION_CANCELLED = (
        "collection_cancelled"
    )

    INVALID_CONFIGURATION = (
        "invalid_configuration"
    )

    SDK_ERROR = "sdk_error"

    ADAPTER_ERROR = "adapter_error"

    UNKNOWN = "unknown"


# ---------------------------------------------------------------------------
# Retry hint
# ---------------------------------------------------------------------------

@dataclass(
    frozen=True,
    slots=True,
    kw_only=True,
)
class ProviderRetryHint:
    """Safe retry metadata extracted from a provider failure."""

    retry_class: ProviderRetryClass

    retryable: bool

    retry_after_seconds: float | None = None

    minimum_delay_seconds: float | None = None

    maximum_delay_seconds: float | None = None

    provider_request_id: str | None = None

    reason: str | None = None

    def __post_init__(self) -> None:
        for name in (
            "retry_after_seconds",
            "minimum_delay_seconds",
            "maximum_delay_seconds",
        ):
            value = getattr(
                self,
                name,
            )

            if (
                value is not None
                and value < 0
            ):
                raise ValueError(
                    f"{name} must not be negative"
                )

        if (
            self.minimum_delay_seconds
            is not None
            and self.maximum_delay_seconds
            is not None
            and self.maximum_delay_seconds
            < self.minimum_delay_seconds
        ):
            raise ValueError(
                "maximum_delay_seconds must "
                "not be below minimum"
            )

        object.__setattr__(
            self,
            "provider_request_id",
            _optional_text(
                self.provider_request_id
            ),
        )

        object.__setattr__(
            self,
            "reason",
            _optional_text(
                self.reason
            ),
        )


# ---------------------------------------------------------------------------
# Provider error context
# ---------------------------------------------------------------------------

@dataclass(
    frozen=True,
    slots=True,
    kw_only=True,
)
class ProviderErrorContext:
    """Safe provider-operation context attached to an error."""

    phase: ProviderCollectionPhase

    provider: str

    platform: str

    account_id: str | None = None

    region: str | None = None

    service: str | None = None

    operation: str | None = None

    resource_id: str | None = None

    request_id: str | None = None

    occurred_at: datetime = field(
        default_factory=utc_now
    )

    attributes: Mapping[str, Any] = field(
        default_factory=lambda: MappingProxyType({})
    )

    def __post_init__(self) -> None:
        object.__setattr__(
            self,
            "provider",
            _require_text(
                "provider",
                self.provider,
            ),
        )

        object.__setattr__(
            self,
            "platform",
            _require_text(
                "platform",
                self.platform,
            ),
        )

        for name in (
            "account_id",
            "region",
            "service",
            "operation",
            "resource_id",
            "request_id",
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

        object.__setattr__(
            self,
            "occurred_at",
            _as_utc(
                "occurred_at",
                self.occurred_at,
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
# Safe provider error
# ---------------------------------------------------------------------------

@dataclass(
    frozen=True,
    slots=True,
    kw_only=True,
)
class ProviderErrorInfo:
    """Serializable safe provider error representation."""

    code: ProviderErrorCode

    category: ProviderErrorCategory

    message: str

    disposition: ProviderErrorDisposition

    retry: ProviderRetryHint

    context: ProviderErrorContext

    provider_code: str | None = None

    http_status: int | None = None

    attributes: Mapping[str, Any] = field(
        default_factory=lambda: MappingProxyType({})
    )

    def __post_init__(self) -> None:
        object.__setattr__(
            self,
            "message",
            _require_text(
                "message",
                self.message,
            ),
        )

        object.__setattr__(
            self,
            "provider_code",
            _optional_text(
                self.provider_code
            ),
        )

        if (
            self.http_status is not None
            and not (
                100
                <= self.http_status
                <= 599
            )
        ):
            raise ValueError(
                "http_status must be between "
                "100 and 599"
            )

        object.__setattr__(
            self,
            "attributes",
            _freeze_mapping(
                self.attributes
            ),
        )

    @property
    def retryable(
        self,
    ) -> bool:
        """Return retry recommendation."""

        return self.retry.retryable

    @property
    def issue_severity(
        self,
    ) -> ProviderIssueSeverity:
        """Map provider error to collection issue severity."""

        if self.disposition in {
            ProviderErrorDisposition.ABORT_SCOPE,
            ProviderErrorDisposition.ABORT_PROVIDER,
        }:
            return (
                ProviderIssueSeverity.ERROR
            )

        if self.disposition in {
            ProviderErrorDisposition.PARTIAL,
            ProviderErrorDisposition.ABORT_PHASE,
        }:
            return (
                ProviderIssueSeverity.WARNING
            )

        return (
            ProviderIssueSeverity.INFO
        )

    def to_dict(
        self,
    ) -> dict[str, Any]:
        """Return safe diagnostic representation."""

        return {
            "code": (
                self.code.value
            ),
            "category": (
                self.category.value
            ),
            "message": (
                self.message
            ),
            "provider_code": (
                self.provider_code
            ),
            "http_status": (
                self.http_status
            ),
            "disposition": (
                self.disposition.value
            ),
            "retry": {
                "retryable": (
                    self.retry.retryable
                ),
                "retry_class": (
                    self.retry.retry_class.value
                ),
                "retry_after_seconds": (
                    self.retry.retry_after_seconds
                ),
                "minimum_delay_seconds": (
                    self.retry.minimum_delay_seconds
                ),
                "maximum_delay_seconds": (
                    self.retry.maximum_delay_seconds
                ),
                "provider_request_id": (
                    self.retry.provider_request_id
                ),
                "reason": (
                    self.retry.reason
                ),
            },
            "context": {
                "phase": (
                    self.context.phase.value
                ),
                "provider": (
                    self.context.provider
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
                "service": (
                    self.context.service
                ),
                "operation": (
                    self.context.operation
                ),
                "resource_id": (
                    self.context.resource_id
                ),
                "request_id": (
                    self.context.request_id
                ),
                "occurred_at": (
                    self.context.occurred_at.isoformat()
                ),
            },
            "attributes": dict(
                self.attributes
            ),
        }


# ---------------------------------------------------------------------------
# Provider exception
# ---------------------------------------------------------------------------

class CloudProviderError(Exception):
    """Base exception carrying safe provider error information."""

    def __init__(
        self,
        info: ProviderErrorInfo,
        *,
        cause: BaseException | None = None,
    ) -> None:
        super().__init__(
            info.message
        )

        self.info = info

        # cause remains process-local. It is not included in
        # serialised diagnostics.
        self.cause = cause

    @property
    def retryable(
        self,
    ) -> bool:
        """Return whether retry is recommended."""

        return self.info.retryable


class ProviderAuthenticationError(
    CloudProviderError
):
    """Provider authentication failed."""


class ProviderAuthorisationError(
    CloudProviderError
):
    """Provider permission/authorisation failure."""


class ProviderThrottleError(
    CloudProviderError
):
    """Provider request was throttled."""


class ProviderQuotaError(
    CloudProviderError
):
    """Provider quota was exhausted."""


class ProviderTimeoutError(
    CloudProviderError
):
    """Provider request timed out."""


class ProviderNetworkError(
    CloudProviderError
):
    """Network transport failure."""


class ProviderUnavailableError(
    CloudProviderError
):
    """Provider service temporarily unavailable."""


class ProviderNotFoundError(
    CloudProviderError
):
    """Provider resource does not exist."""


class ProviderConflictError(
    CloudProviderError
):
    """Provider operation conflicted with current state."""


class ProviderInvalidRequestError(
    CloudProviderError
):
    """Provider collection request was invalid."""


class ProviderUnsupportedError(
    CloudProviderError
):
    """Provider capability/operation is unsupported."""


class ProviderMalformedResponseError(
    CloudProviderError
):
    """Provider returned malformed or unexpected data."""


class ProviderPaginationError(
    CloudProviderError
):
    """Provider pagination failed."""


class ProviderConfigurationError(
    CloudProviderError
):
    """Provider adapter configuration is invalid."""


class ProviderCancelledError(
    CloudProviderError
):
    """Provider collection was cancelled."""


class ProviderSDKError(
    CloudProviderError
):
    """Unclassified provider SDK error."""


class ProviderAdapterError(
    CloudProviderError
):
    """Internal provider adapter error."""


# ---------------------------------------------------------------------------
# HTTP classification
# ---------------------------------------------------------------------------

@dataclass(
    frozen=True,
    slots=True,
    kw_only=True,
)
class ProviderErrorClassification:
    """Default classification generated from provider failure metadata."""

    code: ProviderErrorCode

    category: ProviderErrorCategory

    disposition: ProviderErrorDisposition

    retry_class: ProviderRetryClass

    retryable: bool


HTTP_ERROR_CLASSIFICATION: Mapping[
    int,
    ProviderErrorClassification,
] = MappingProxyType(
    {
        400: ProviderErrorClassification(
            code=(
                ProviderErrorCode.INVALID_REQUEST
            ),
            category=(
                ProviderErrorCategory.INVALID_REQUEST
            ),
            disposition=(
                ProviderErrorDisposition.ABORT_PHASE
            ),
            retry_class=(
                ProviderRetryClass.NEVER
            ),
            retryable=False,
        ),
        401: ProviderErrorClassification(
            code=(
                ProviderErrorCode.AUTHENTICATION_FAILED
            ),
            category=(
                ProviderErrorCategory.AUTHENTICATION
            ),
            disposition=(
                ProviderErrorDisposition.ABORT_SCOPE
            ),
            retry_class=(
                ProviderRetryClass.CONDITIONAL
            ),
            retryable=False,
        ),
        403: ProviderErrorClassification(
            code=(
                ProviderErrorCode.PERMISSION_DENIED
            ),
            category=(
                ProviderErrorCategory.AUTHORISATION
            ),
            disposition=(
                ProviderErrorDisposition.PARTIAL
            ),
            retry_class=(
                ProviderRetryClass.NEVER
            ),
            retryable=False,
        ),
        404: ProviderErrorClassification(
            code=(
                ProviderErrorCode.RESOURCE_NOT_FOUND
            ),
            category=(
                ProviderErrorCategory.NOT_FOUND
            ),
            disposition=(
                ProviderErrorDisposition.CONTINUE
            ),
            retry_class=(
                ProviderRetryClass.NEVER
            ),
            retryable=False,
        ),
        408: ProviderErrorClassification(
            code=(
                ProviderErrorCode.REQUEST_TIMEOUT
            ),
            category=(
                ProviderErrorCategory.TIMEOUT
            ),
            disposition=(
                ProviderErrorDisposition.PARTIAL
            ),
            retry_class=(
                ProviderRetryClass.BACKOFF
            ),
            retryable=True,
        ),
        409: ProviderErrorClassification(
            code=(
                ProviderErrorCode.CONFLICT
            ),
            category=(
                ProviderErrorCategory.CONFLICT
            ),
            disposition=(
                ProviderErrorDisposition.CONTINUE
            ),
            retry_class=(
                ProviderRetryClass.CONDITIONAL
            ),
            retryable=False,
        ),
        429: ProviderErrorClassification(
            code=(
                ProviderErrorCode.RATE_LIMITED
            ),
            category=(
                ProviderErrorCategory.THROTTLING
            ),
            disposition=(
                ProviderErrorDisposition.PARTIAL
            ),
            retry_class=(
                ProviderRetryClass.RATE_LIMIT
            ),
            retryable=True,
        ),
        500: ProviderErrorClassification(
            code=(
                ProviderErrorCode.SERVICE_UNAVAILABLE
            ),
            category=(
                ProviderErrorCategory.UNAVAILABLE
            ),
            disposition=(
                ProviderErrorDisposition.PARTIAL
            ),
            retry_class=(
                ProviderRetryClass.BACKOFF
            ),
            retryable=True,
        ),
        502: ProviderErrorClassification(
            code=(
                ProviderErrorCode.SERVICE_UNAVAILABLE
            ),
            category=(
                ProviderErrorCategory.UNAVAILABLE
            ),
            disposition=(
                ProviderErrorDisposition.PARTIAL
            ),
            retry_class=(
                ProviderRetryClass.BACKOFF
            ),
            retryable=True,
        ),
        503: ProviderErrorClassification(
            code=(
                ProviderErrorCode.SERVICE_UNAVAILABLE
            ),
            category=(
                ProviderErrorCategory.UNAVAILABLE
            ),
            disposition=(
                ProviderErrorDisposition.PARTIAL
            ),
            retry_class=(
                ProviderRetryClass.BACKOFF
            ),
            retryable=True,
        ),
        504: ProviderErrorClassification(
            code=(
                ProviderErrorCode.REQUEST_TIMEOUT
            ),
            category=(
                ProviderErrorCategory.TIMEOUT
            ),
            disposition=(
                ProviderErrorDisposition.PARTIAL
            ),
            retry_class=(
                ProviderRetryClass.BACKOFF
            ),
            retryable=True,
        ),
    }
)


# ---------------------------------------------------------------------------
# Provider code classification
# ---------------------------------------------------------------------------

AUTHENTICATION_CODE_FRAGMENTS: tuple[str, ...] = (
    "invalidcredential",
    "invalid_client",
    "unauthenticated",
    "authenticationfailed",
    "invalidtoken",
    "expiredtoken",
    "signaturedoesnotmatch",
)

AUTHORISATION_CODE_FRAGMENTS: tuple[str, ...] = (
    "accessdenied",
    "permissiondenied",
    "forbidden",
    "authorizationfailed",
    "authorisationfailed",
    "unauthorizedoperation",
)

THROTTLE_CODE_FRAGMENTS: tuple[str, ...] = (
    "throttl",
    "ratelimit",
    "too_many_requests",
    "toomanyrequests",
    "requestlimitexceeded",
)

QUOTA_CODE_FRAGMENTS: tuple[str, ...] = (
    "quota",
    "limitexceeded",
    "resourceexhausted",
)

TIMEOUT_CODE_FRAGMENTS: tuple[str, ...] = (
    "timeout",
    "timedout",
    "deadlineexceeded",
)

NOT_FOUND_CODE_FRAGMENTS: tuple[str, ...] = (
    "notfound",
    "not_found",
    "nosuch",
    "resourcenotfound",
)


# ---------------------------------------------------------------------------
# Classification
# ---------------------------------------------------------------------------

def classify_provider_error(
    *,
    http_status: int | None = None,
    provider_code: str | None = None,
) -> ProviderErrorClassification:
    """Classify provider failure using safe provider metadata."""

    code = (
        provider_code
        or ""
    )

    normalised = re.sub(
        r"[^a-z0-9_]+",
        "",
        code.lower(),
    )

    if any(
        fragment
        in normalised
        for fragment
        in AUTHENTICATION_CODE_FRAGMENTS
    ):
        return ProviderErrorClassification(
            code=(
                ProviderErrorCode.AUTHENTICATION_FAILED
            ),
            category=(
                ProviderErrorCategory.AUTHENTICATION
            ),
            disposition=(
                ProviderErrorDisposition.ABORT_SCOPE
            ),
            retry_class=(
                ProviderRetryClass.CONDITIONAL
            ),
            retryable=False,
        )

    if any(
        fragment
        in normalised
        for fragment
        in AUTHORISATION_CODE_FRAGMENTS
    ):
        return ProviderErrorClassification(
            code=(
                ProviderErrorCode.PERMISSION_DENIED
            ),
            category=(
                ProviderErrorCategory.AUTHORISATION
            ),
            disposition=(
                ProviderErrorDisposition.PARTIAL
            ),
            retry_class=(
                ProviderRetryClass.NEVER
            ),
            retryable=False,
        )

    if any(
        fragment
        in normalised
        for fragment
        in THROTTLE_CODE_FRAGMENTS
    ):
        return ProviderErrorClassification(
            code=(
                ProviderErrorCode.RATE_LIMITED
            ),
            category=(
                ProviderErrorCategory.THROTTLING
            ),
            disposition=(
                ProviderErrorDisposition.PARTIAL
            ),
            retry_class=(
                ProviderRetryClass.RATE_LIMIT
            ),
            retryable=True,
        )

    if any(
        fragment
        in normalised
        for fragment
        in QUOTA_CODE_FRAGMENTS
    ):
        return ProviderErrorClassification(
            code=(
                ProviderErrorCode.QUOTA_EXCEEDED
            ),
            category=(
                ProviderErrorCategory.QUOTA
            ),
            disposition=(
                ProviderErrorDisposition.PARTIAL
            ),
            retry_class=(
                ProviderRetryClass.CONDITIONAL
            ),
            retryable=False,
        )

    if any(
        fragment
        in normalised
        for fragment
        in TIMEOUT_CODE_FRAGMENTS
    ):
        return ProviderErrorClassification(
            code=(
                ProviderErrorCode.REQUEST_TIMEOUT
            ),
            category=(
                ProviderErrorCategory.TIMEOUT
            ),
            disposition=(
                ProviderErrorDisposition.PARTIAL
            ),
            retry_class=(
                ProviderRetryClass.BACKOFF
            ),
            retryable=True,
        )

    if any(
        fragment
        in normalised
        for fragment
        in NOT_FOUND_CODE_FRAGMENTS
    ):
        return ProviderErrorClassification(
            code=(
                ProviderErrorCode.RESOURCE_NOT_FOUND
            ),
            category=(
                ProviderErrorCategory.NOT_FOUND
            ),
            disposition=(
                ProviderErrorDisposition.CONTINUE
            ),
            retry_class=(
                ProviderRetryClass.NEVER
            ),
            retryable=False,
        )

    if (
        http_status is not None
        and http_status
        in HTTP_ERROR_CLASSIFICATION
    ):
        return (
            HTTP_ERROR_CLASSIFICATION[
                http_status
            ]
        )

    if (
        http_status is not None
        and 500 <= http_status <= 599
    ):
        return ProviderErrorClassification(
            code=(
                ProviderErrorCode.SERVICE_UNAVAILABLE
            ),
            category=(
                ProviderErrorCategory.UNAVAILABLE
            ),
            disposition=(
                ProviderErrorDisposition.PARTIAL
            ),
            retry_class=(
                ProviderRetryClass.BACKOFF
            ),
            retryable=True,
        )

    return ProviderErrorClassification(
        code=(
            ProviderErrorCode.UNKNOWN
        ),
        category=(
            ProviderErrorCategory.UNKNOWN
        ),
        disposition=(
            ProviderErrorDisposition.PARTIAL
        ),
        retry_class=(
            ProviderRetryClass.CONDITIONAL
        ),
        retryable=False,
    )


# ---------------------------------------------------------------------------
# Error construction
# ---------------------------------------------------------------------------

def provider_error_info(
    *,
    context: ProviderErrorContext,
    message: str,
    provider_code: str | None = None,
    http_status: int | None = None,
    retry_after_seconds: float | None = None,
    classification: ProviderErrorClassification | None = None,
    attributes: Mapping[str, Any] | None = None,
) -> ProviderErrorInfo:
    """Build safe provider error information."""

    selected = (
        classification
        or classify_provider_error(
            http_status=http_status,
            provider_code=provider_code,
        )
    )

    retry_class = (
        ProviderRetryClass.AFTER_HINT
        if (
            selected.retryable
            and retry_after_seconds
            is not None
        )
        else selected.retry_class
    )

    return ProviderErrorInfo(
        code=selected.code,
        category=(
            selected.category
        ),
        message=message,
        disposition=(
            selected.disposition
        ),
        retry=(
            ProviderRetryHint(
                retry_class=(
                    retry_class
                ),
                retryable=(
                    selected.retryable
                ),
                retry_after_seconds=(
                    retry_after_seconds
                ),
                provider_request_id=(
                    context.request_id
                ),
            )
        ),
        context=context,
        provider_code=(
            provider_code
        ),
        http_status=http_status,
        attributes=(
            attributes
            or {}
        ),
    )


def provider_exception(
    info: ProviderErrorInfo,
    *,
    cause: BaseException | None = None,
) -> CloudProviderError:
    """Construct specialised provider exception."""

    constructors: Mapping[
        ProviderErrorCategory,
        type[
            CloudProviderError
        ],
    ] = {
        ProviderErrorCategory.AUTHENTICATION:
            ProviderAuthenticationError,

        ProviderErrorCategory.AUTHORISATION:
            ProviderAuthorisationError,

        ProviderErrorCategory.THROTTLING:
            ProviderThrottleError,

        ProviderErrorCategory.QUOTA:
            ProviderQuotaError,

        ProviderErrorCategory.TIMEOUT:
            ProviderTimeoutError,

        ProviderErrorCategory.NETWORK:
            ProviderNetworkError,

        ProviderErrorCategory.UNAVAILABLE:
            ProviderUnavailableError,

        ProviderErrorCategory.NOT_FOUND:
            ProviderNotFoundError,

        ProviderErrorCategory.CONFLICT:
            ProviderConflictError,

        ProviderErrorCategory.INVALID_REQUEST:
            ProviderInvalidRequestError,

        ProviderErrorCategory.UNSUPPORTED:
            ProviderUnsupportedError,

        ProviderErrorCategory.MALFORMED_RESPONSE:
            ProviderMalformedResponseError,

        ProviderErrorCategory.PAGINATION:
            ProviderPaginationError,

        ProviderErrorCategory.CONFIGURATION:
            ProviderConfigurationError,

        ProviderErrorCategory.CANCELLATION:
            ProviderCancelledError,

        ProviderErrorCategory.SDK:
            ProviderSDKError,

        ProviderErrorCategory.INTERNAL:
            ProviderAdapterError,
    }

    exception_type = (
        constructors.get(
            info.category,
            CloudProviderError,
        )
    )

    return exception_type(
        info,
        cause=cause,
    )


# ---------------------------------------------------------------------------
# Error collection
# ---------------------------------------------------------------------------

@dataclass(
    frozen=True,
    slots=True,
    kw_only=True,
)
class ProviderErrorBatch:
    """Immutable collection of provider errors."""

    errors: tuple[
        ProviderErrorInfo,
        ...
    ] = ()

    def __post_init__(self) -> None:
        object.__setattr__(
            self,
            "errors",
            tuple(
                self.errors
            ),
        )

    @property
    def retryable(
        self,
    ) -> tuple[
        ProviderErrorInfo,
        ...
    ]:
        """Return retryable provider errors."""

        return tuple(
            error
            for error
            in self.errors
            if error.retryable
        )

    @property
    def fatal(
        self,
    ) -> tuple[
        ProviderErrorInfo,
        ...
    ]:
        """Return errors that abort scope/provider."""

        return tuple(
            error
            for error
            in self.errors
            if error.disposition
            in {
                ProviderErrorDisposition.ABORT_SCOPE,
                ProviderErrorDisposition.ABORT_PROVIDER,
            }
        )

    def summary(
        self,
    ) -> dict[str, Any]:
        """Return provider error summary."""

        categories = Counter(
            error.category.value
            for error
            in self.errors
        )

        codes = Counter(
            error.code.value
            for error
            in self.errors
        )

        dispositions = Counter(
            error.disposition.value
            for error
            in self.errors
        )

        return {
            "error_count": (
                len(
                    self.errors
                )
            ),
            "retryable_count": (
                len(
                    self.retryable
                )
            ),
            "fatal_count": (
                len(
                    self.fatal
                )
            ),
            "by_category": dict(
                sorted(
                    categories.items()
                )
            ),
            "by_code": dict(
                sorted(
                    codes.items()
                )
            ),
            "by_disposition": dict(
                sorted(
                    dispositions.items()
                )
            ),
        }


# ---------------------------------------------------------------------------
# Public API
# ---------------------------------------------------------------------------

__all__ = [
    "AUTHENTICATION_CODE_FRAGMENTS",
    "AUTHORISATION_CODE_FRAGMENTS",
    "CloudProviderError",
    "HTTP_ERROR_CLASSIFICATION",
    "NOT_FOUND_CODE_FRAGMENTS",
    "ProviderAdapterError",
    "ProviderAuthenticationError",
    "ProviderAuthorisationError",
    "ProviderCancelledError",
    "ProviderConfigurationError",
    "ProviderConflictError",
    "ProviderErrorBatch",
    "ProviderErrorCategory",
    "ProviderErrorClassification",
    "ProviderErrorCode",
    "ProviderErrorContext",
    "ProviderErrorDisposition",
    "ProviderErrorInfo",
    "ProviderInvalidRequestError",
    "ProviderMalformedResponseError",
    "ProviderNetworkError",
    "ProviderNotFoundError",
    "ProviderPaginationError",
    "ProviderQuotaError",
    "ProviderRetryClass",
    "ProviderRetryHint",
    "ProviderSDKError",
    "ProviderThrottleError",
    "ProviderTimeoutError",
    "ProviderUnavailableError",
    "ProviderUnsupportedError",
    "QUOTA_CODE_FRAGMENTS",
    "THROTTLE_CODE_FRAGMENTS",
    "TIMEOUT_CODE_FRAGMENTS",
    "classify_provider_error",
    "provider_error_info",
    "provider_exception",
    "utc_now",
]
