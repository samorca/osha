"""
Error model for the OSHA cloud collector.

This module provides a provider-neutral exception hierarchy used throughout
the cloud collection subsystem.

The goal is to prevent provider-specific exceptions from leaking into OSHA's
runtime, correlation, scheduling, and observability layers.

Provider adapters should translate native SDK/API exceptions into the most
appropriate exception defined here.

Examples:

    provider timeout
        -> CloudTimeoutError

    HTTP/API rate limit
        -> CloudRateLimitError

    invalid or expired credentials
        -> CloudAuthenticationError

    insufficient IAM permissions
        -> CloudAuthorizationError

    provider API unavailable
        -> CloudServiceUnavailableError

    invalid provider configuration
        -> CloudConfigurationError

    malformed provider response
        -> CloudProtocolError

    provider resource missing
        -> CloudResourceNotFoundError

    normalization failure
        -> CloudNormalizationError

Exceptions carry structured context suitable for logging, API responses,
runtime decisions, retry logic, and collector health reporting.

Secret values must never be placed in error metadata.
"""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass, field
from enum import StrEnum
from types import MappingProxyType
from typing import Any

from .models import CloudProvider


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def _require_text(
    name: str,
    value: str,
) -> str:
    """Validate and normalize required text."""

    value = value.strip()

    if not value:
        raise ValueError(
            f"{name} must not be empty"
        )

    return value


def _freeze_mapping(
    values: Mapping[str, Any] | None,
) -> Mapping[str, Any]:
    """Create an immutable shallow metadata mapping."""

    if not values:
        return MappingProxyType({})

    return MappingProxyType(
        dict(values)
    )


# ---------------------------------------------------------------------------
# Error category
# ---------------------------------------------------------------------------

class CloudErrorCategory(StrEnum):
    """High-level classification of cloud collector failures."""

    UNKNOWN = "unknown"

    CONFIGURATION = "configuration"

    AUTHENTICATION = "authentication"

    AUTHORIZATION = "authorization"

    NOT_FOUND = "not_found"

    CONFLICT = "conflict"

    VALIDATION = "validation"

    RATE_LIMIT = "rate_limit"

    TIMEOUT = "timeout"

    NETWORK = "network"

    SERVICE_UNAVAILABLE = "service_unavailable"

    PROTOCOL = "protocol"

    PROVIDER = "provider"

    COLLECTION = "collection"

    NORMALIZATION = "normalization"

    CHECKPOINT = "checkpoint"

    STORAGE = "storage"

    CANCELLED = "cancelled"

    UNSUPPORTED = "unsupported"

    INTERNAL = "internal"


# ---------------------------------------------------------------------------
# Retry classification
# ---------------------------------------------------------------------------

class RetryDisposition(StrEnum):
    """
    Indicates whether retrying an operation is appropriate.

    RETRY:
        The operation may normally be attempted again.

    DO_NOT_RETRY:
        Repeating the same request without a configuration or state change is
        unlikely to succeed.

    RETRY_AFTER:
        The provider supplied or implied a delay before another attempt.

    UNKNOWN:
        The adapter cannot safely determine retry behavior.
    """

    RETRY = "retry"

    DO_NOT_RETRY = "do_not_retry"

    RETRY_AFTER = "retry_after"

    UNKNOWN = "unknown"


# ---------------------------------------------------------------------------
# Error severity
# ---------------------------------------------------------------------------

class CloudErrorSeverity(StrEnum):
    """Operational severity of an error."""

    DEBUG = "debug"

    INFO = "info"

    WARNING = "warning"

    ERROR = "error"

    CRITICAL = "critical"


# ---------------------------------------------------------------------------
# Structured context
# ---------------------------------------------------------------------------

@dataclass(
    frozen=True,
    slots=True,
    kw_only=True,
)
class CloudErrorContext:
    """
    Structured context associated with an OSHA cloud error.

    This object intentionally contains operational identifiers rather than
    credentials.
    """

    provider: CloudProvider = (
        CloudProvider.UNKNOWN
    )

    service: str | None = None

    operation: str | None = None

    account_id: str | None = None

    region: str | None = None

    availability_zone: str | None = None

    resource_id: str | None = None

    request_id: str | None = None

    collector: str | None = None

    metadata: Mapping[str, Any] = field(
        default_factory=lambda: MappingProxyType({})
    )

    def __post_init__(self) -> None:
        for attribute in (
            "service",
            "operation",
            "account_id",
            "region",
            "availability_zone",
            "resource_id",
            "request_id",
            "collector",
        ):
            value = getattr(
                self,
                attribute,
            )

            if value is not None:
                object.__setattr__(
                    self,
                    attribute,
                    _require_text(
                        attribute,
                        value,
                    ),
                )

        object.__setattr__(
            self,
            "metadata",
            _freeze_mapping(
                self.metadata
            ),
        )

    def to_dict(
        self,
    ) -> dict[str, Any]:
        """Return JSON-friendly error context."""

        return {
            "provider": self.provider.value,
            "service": self.service,
            "operation": self.operation,
            "account_id": self.account_id,
            "region": self.region,
            "availability_zone": (
                self.availability_zone
            ),
            "resource_id": self.resource_id,
            "request_id": self.request_id,
            "collector": self.collector,
            "metadata": dict(
                self.metadata
            ),
        }


# ---------------------------------------------------------------------------
# Base exception
# ---------------------------------------------------------------------------

class CloudCollectorError(Exception):
    """
    Base exception for OSHA cloud collection failures.

    Every normalized cloud error contains:

    - human-readable message
    - stable error code
    - error category
    - retry disposition
    - severity
    - structured cloud context
    - optional retry-after delay
    - optional provider-native status/code
    """

    default_code = (
        "cloud.collector.error"
    )

    default_category = (
        CloudErrorCategory.UNKNOWN
    )

    default_retry = (
        RetryDisposition.UNKNOWN
    )

    default_severity = (
        CloudErrorSeverity.ERROR
    )

    def __init__(
        self,
        message: str,
        *,
        code: str | None = None,
        category: CloudErrorCategory | None = None,
        retry: RetryDisposition | None = None,
        severity: CloudErrorSeverity | None = None,
        context: CloudErrorContext | None = None,
        retry_after_seconds: float | None = None,
        provider_code: str | None = None,
        status_code: int | None = None,
        cause: BaseException | None = None,
    ) -> None:
        self.message = _require_text(
            "message",
            message,
        )

        self.code = _require_text(
            "code",
            code or self.default_code,
        )

        self.category = (
            category
            or self.default_category
        )

        self.retry = (
            retry
            or self.default_retry
        )

        self.severity = (
            severity
            or self.default_severity
        )

        self.context = (
            context
            or CloudErrorContext()
        )

        if (
            retry_after_seconds is not None
            and retry_after_seconds < 0
        ):
            raise ValueError(
                "retry_after_seconds must not "
                "be negative"
            )

        self.retry_after_seconds = (
            retry_after_seconds
        )

        self.provider_code = (
            str(provider_code)
            if provider_code is not None
            else None
        )

        self.status_code = (
            status_code
        )

        self.cause = (
            cause
        )

        super().__init__(
            self.message
        )

    @property
    def retryable(
        self,
    ) -> bool:
        """Return whether runtime retry is permitted."""

        return self.retry in {
            RetryDisposition.RETRY,
            RetryDisposition.RETRY_AFTER,
        }

    def to_dict(
        self,
    ) -> dict[str, Any]:
        """Return JSON-friendly structured error information."""

        return {
            "type": type(self).__name__,
            "code": self.code,
            "message": self.message,
            "category": (
                self.category.value
            ),
            "retry": self.retry.value,
            "retryable": (
                self.retryable
            ),
            "retry_after_seconds": (
                self.retry_after_seconds
            ),
            "severity": (
                self.severity.value
            ),
            "provider_code": (
                self.provider_code
            ),
            "status_code": (
                self.status_code
            ),
            "context": (
                self.context.to_dict()
            ),
            "cause_type": (
                type(self.cause).__name__
                if self.cause is not None
                else None
            ),
        }

    def __str__(
        self,
    ) -> str:
        fragments = [
            self.message,
        ]

        provider = (
            self.context.provider
        )

        if provider != CloudProvider.UNKNOWN:
            fragments.append(
                f"provider={provider.value}"
            )

        if self.context.service:
            fragments.append(
                f"service={self.context.service}"
            )

        if self.context.operation:
            fragments.append(
                f"operation={self.context.operation}"
            )

        if self.context.resource_id:
            fragments.append(
                f"resource={self.context.resource_id}"
            )

        if self.provider_code:
            fragments.append(
                f"provider_code={self.provider_code}"
            )

        if self.context.request_id:
            fragments.append(
                f"request_id={self.context.request_id}"
            )

        return " | ".join(
            fragments
        )


# ---------------------------------------------------------------------------
# Configuration
# ---------------------------------------------------------------------------

class CloudConfigurationError(
    CloudCollectorError
):
    """Cloud collector/provider configuration is invalid."""

    default_code = (
        "cloud.configuration.invalid"
    )

    default_category = (
        CloudErrorCategory.CONFIGURATION
    )

    default_retry = (
        RetryDisposition.DO_NOT_RETRY
    )


# ---------------------------------------------------------------------------
# Authentication
# ---------------------------------------------------------------------------

class CloudAuthenticationError(
    CloudCollectorError
):
    """
    Authentication failed or credentials cannot establish provider identity.
    """

    default_code = (
        "cloud.authentication.failed"
    )

    default_category = (
        CloudErrorCategory.AUTHENTICATION
    )

    default_retry = (
        RetryDisposition.DO_NOT_RETRY
    )


# ---------------------------------------------------------------------------
# Authorization
# ---------------------------------------------------------------------------

class CloudAuthorizationError(
    CloudCollectorError
):
    """Authenticated identity lacks required provider permission."""

    default_code = (
        "cloud.authorization.denied"
    )

    default_category = (
        CloudErrorCategory.AUTHORIZATION
    )

    default_retry = (
        RetryDisposition.DO_NOT_RETRY
    )


# ---------------------------------------------------------------------------
# Not found
# ---------------------------------------------------------------------------

class CloudResourceNotFoundError(
    CloudCollectorError
):
    """Requested provider resource no longer exists or cannot be found."""

    default_code = (
        "cloud.resource.not_found"
    )

    default_category = (
        CloudErrorCategory.NOT_FOUND
    )

    default_retry = (
        RetryDisposition.DO_NOT_RETRY
    )


# ---------------------------------------------------------------------------
# Conflict
# ---------------------------------------------------------------------------

class CloudConflictError(
    CloudCollectorError
):
    """Provider operation conflicts with current resource state."""

    default_code = (
        "cloud.resource.conflict"
    )

    default_category = (
        CloudErrorCategory.CONFLICT
    )

    default_retry = (
        RetryDisposition.UNKNOWN
    )


# ---------------------------------------------------------------------------
# Validation
# ---------------------------------------------------------------------------

class CloudValidationError(
    CloudCollectorError
):
    """Provider input or normalized record failed validation."""

    default_code = (
        "cloud.validation.failed"
    )

    default_category = (
        CloudErrorCategory.VALIDATION
    )

    default_retry = (
        RetryDisposition.DO_NOT_RETRY
    )


# ---------------------------------------------------------------------------
# Rate limiting
# ---------------------------------------------------------------------------

class CloudRateLimitError(
    CloudCollectorError
):
    """Provider rejected an operation due to throttling or quota pressure."""

    default_code = (
        "cloud.rate_limit.exceeded"
    )

    default_category = (
        CloudErrorCategory.RATE_LIMIT
    )

    default_retry = (
        RetryDisposition.RETRY_AFTER
    )

    default_severity = (
        CloudErrorSeverity.WARNING
    )


# ---------------------------------------------------------------------------
# Timeout
# ---------------------------------------------------------------------------

class CloudTimeoutError(
    CloudCollectorError
):
    """Cloud operation exceeded its allowed execution time."""

    default_code = (
        "cloud.operation.timeout"
    )

    default_category = (
        CloudErrorCategory.TIMEOUT
    )

    default_retry = (
        RetryDisposition.RETRY
    )

    default_severity = (
        CloudErrorSeverity.WARNING
    )


# ---------------------------------------------------------------------------
# Network
# ---------------------------------------------------------------------------

class CloudNetworkError(
    CloudCollectorError
):
    """Network communication with a provider or endpoint failed."""

    default_code = (
        "cloud.network.error"
    )

    default_category = (
        CloudErrorCategory.NETWORK
    )

    default_retry = (
        RetryDisposition.RETRY
    )

    default_severity = (
        CloudErrorSeverity.WARNING
    )


# ---------------------------------------------------------------------------
# Provider service unavailable
# ---------------------------------------------------------------------------

class CloudServiceUnavailableError(
    CloudCollectorError
):
    """Provider service is temporarily unavailable."""

    default_code = (
        "cloud.service.unavailable"
    )

    default_category = (
        CloudErrorCategory.SERVICE_UNAVAILABLE
    )

    default_retry = (
        RetryDisposition.RETRY
    )

    default_severity = (
        CloudErrorSeverity.WARNING
    )


# ---------------------------------------------------------------------------
# Protocol / response
# ---------------------------------------------------------------------------

class CloudProtocolError(
    CloudCollectorError
):
    """
    Provider response or protocol behavior cannot be understood safely.
    """

    default_code = (
        "cloud.protocol.error"
    )

    default_category = (
        CloudErrorCategory.PROTOCOL
    )

    default_retry = (
        RetryDisposition.UNKNOWN
    )


# ---------------------------------------------------------------------------
# Provider error
# ---------------------------------------------------------------------------

class CloudProviderError(
    CloudCollectorError
):
    """
    Provider returned an error that does not map to a more specific category.
    """

    default_code = (
        "cloud.provider.error"
    )

    default_category = (
        CloudErrorCategory.PROVIDER
    )

    default_retry = (
        RetryDisposition.UNKNOWN
    )


# ---------------------------------------------------------------------------
# Collection error
# ---------------------------------------------------------------------------

class CloudCollectionError(
    CloudCollectorError
):
    """Collector failed while gathering cloud observations."""

    default_code = (
        "cloud.collection.failed"
    )

    default_category = (
        CloudErrorCategory.COLLECTION
    )

    default_retry = (
        RetryDisposition.UNKNOWN
    )


# ---------------------------------------------------------------------------
# Partial collection
# ---------------------------------------------------------------------------

class CloudPartialCollectionError(
    CloudCollectionError
):
    """
    Collection produced usable data but one or more portions failed.

    Runtime code may preserve successfully collected records while recording
    this condition in collector health.
    """

    default_code = (
        "cloud.collection.partial"
    )

    default_severity = (
        CloudErrorSeverity.WARNING
    )


# ---------------------------------------------------------------------------
# Normalization
# ---------------------------------------------------------------------------

class CloudNormalizationError(
    CloudCollectorError
):
    """
    Provider-native data could not be translated into OSHA's canonical model.
    """

    default_code = (
        "cloud.normalization.failed"
    )

    default_category = (
        CloudErrorCategory.NORMALIZATION
    )

    default_retry = (
        RetryDisposition.DO_NOT_RETRY
    )


# ---------------------------------------------------------------------------
# Checkpoint
# ---------------------------------------------------------------------------

class CloudCheckpointError(
    CloudCollectorError
):
    """Incremental collection checkpoint operation failed."""

    default_code = (
        "cloud.checkpoint.error"
    )

    default_category = (
        CloudErrorCategory.CHECKPOINT
    )

    default_retry = (
        RetryDisposition.UNKNOWN
    )


# ---------------------------------------------------------------------------
# Storage
# ---------------------------------------------------------------------------

class CloudStorageError(
    CloudCollectorError
):
    """
    OSHA collection-storage operation failed.

    This error represents collector pipeline storage failures rather than a
    monitored cloud storage resource being unhealthy.
    """

    default_code = (
        "cloud.storage.error"
    )

    default_category = (
        CloudErrorCategory.STORAGE
    )

    default_retry = (
        RetryDisposition.RETRY
    )


# ---------------------------------------------------------------------------
# Unsupported capability
# ---------------------------------------------------------------------------

class CloudUnsupportedError(
    CloudCollectorError
):
    """Provider or adapter does not support the requested capability."""

    default_code = (
        "cloud.capability.unsupported"
    )

    default_category = (
        CloudErrorCategory.UNSUPPORTED
    )

    default_retry = (
        RetryDisposition.DO_NOT_RETRY
    )

    default_severity = (
        CloudErrorSeverity.INFO
    )


# ---------------------------------------------------------------------------
# Cancellation
# ---------------------------------------------------------------------------

class CloudCancellationError(
    CloudCollectorError
):
    """Collection was intentionally cancelled."""

    default_code = (
        "cloud.collection.cancelled"
    )

    default_category = (
        CloudErrorCategory.CANCELLED
    )

    default_retry = (
        RetryDisposition.DO_NOT_RETRY
    )

    default_severity = (
        CloudErrorSeverity.INFO
    )


# ---------------------------------------------------------------------------
# Internal error
# ---------------------------------------------------------------------------

class CloudInternalError(
    CloudCollectorError
):
    """
    Unexpected internal OSHA collector error.

    Internal errors normally indicate a collector implementation issue rather
    than an infrastructure problem in the monitored environment.
    """

    default_code = (
        "cloud.internal.error"
    )

    default_category = (
        CloudErrorCategory.INTERNAL
    )

    default_retry = (
        RetryDisposition.UNKNOWN
    )

    default_severity = (
        CloudErrorSeverity.ERROR
    )


# ---------------------------------------------------------------------------
# Error conversion
# ---------------------------------------------------------------------------

def normalize_exception(
    exc: BaseException,
    *,
    context: CloudErrorContext | None = None,
    message: str | None = None,
) -> CloudCollectorError:
    """
    Convert a generic Python exception into the OSHA cloud error hierarchy.

    Provider-specific adapters should perform more accurate translation when
    they understand their SDK's exception types.

    This helper only handles generic runtime exception classes.
    """

    if isinstance(
        exc,
        CloudCollectorError,
    ):
        return exc

    error_message = (
        message
        or str(exc).strip()
        or type(exc).__name__
    )

    if isinstance(
        exc,
        TimeoutError,
    ):
        return CloudTimeoutError(
            error_message,
            context=context,
            cause=exc,
        )

    if isinstance(
        exc,
        PermissionError,
    ):
        return CloudAuthorizationError(
            error_message,
            context=context,
            cause=exc,
        )

    if isinstance(
        exc,
        FileNotFoundError,
    ):
        return CloudResourceNotFoundError(
            error_message,
            context=context,
            cause=exc,
        )

    if isinstance(
        exc,
        ConnectionError,
    ):
        return CloudNetworkError(
            error_message,
            context=context,
            cause=exc,
        )

    if isinstance(
        exc,
        ValueError,
    ):
        return CloudValidationError(
            error_message,
            context=context,
            cause=exc,
        )

    return CloudInternalError(
        error_message,
        context=context,
        cause=exc,
    )


# ---------------------------------------------------------------------------
# Retry helper
# ---------------------------------------------------------------------------

def is_retryable(
    exc: BaseException,
) -> bool:
    """
    Return whether a normalized cloud error is retryable.

    Generic exceptions default to False because retrying unknown failures
    automatically can amplify provider or collector problems.
    """

    return bool(
        isinstance(
            exc,
            CloudCollectorError,
        )
        and exc.retryable
    )


# ---------------------------------------------------------------------------
# Public API
# ---------------------------------------------------------------------------

__all__ = [
    "CloudAuthenticationError",
    "CloudAuthorizationError",
    "CloudCancellationError",
    "CloudCheckpointError",
    "CloudCollectionError",
    "CloudCollectorError",
    "CloudConfigurationError",
    "CloudConflictError",
    "CloudErrorCategory",
    "CloudErrorContext",
    "CloudErrorSeverity",
    "CloudInternalError",
    "CloudNetworkError",
    "CloudNormalizationError",
    "CloudPartialCollectionError",
    "CloudProtocolError",
    "CloudProviderError",
    "CloudRateLimitError",
    "CloudResourceNotFoundError",
    "CloudServiceUnavailableError",
    "CloudStorageError",
    "CloudTimeoutError",
    "CloudUnsupportedError",
    "CloudValidationError",
    "RetryDisposition",
    "is_retryable",
    "normalize_exception",
]
