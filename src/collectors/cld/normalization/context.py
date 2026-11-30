"""
Normalization context for the OSHA cloud collector.

Normalization converts provider-native inventory and telemetry into OSHA's
provider-neutral core models.

Every normalization operation needs stable contextual information such as:

- cloud provider
- platform/provider adapter
- account / subscription / project identifier
- region and availability zone
- collection identifier
- collection timestamp
- source service
- source operation
- provider API version
- collector version
- provenance metadata
- normalization warnings

The normalization context is intentionally independent of AWS, Azure,
Google Cloud, IBM Cloud, OpenStack, and other provider SDK objects.

Provider-specific SDK clients, credentials, tokens, sessions, secret values,
and raw authentication material must never be stored in this context.
"""

from __future__ import annotations

import uuid
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field, replace
from datetime import datetime, timezone
from enum import StrEnum
from types import MappingProxyType
from typing import Any

from ..core.models import (
    CloudProvider,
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
    """Normalize a timezone-aware datetime to UTC."""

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
    """Return immutable shallow copy of a mapping."""

    if not values:
        return MappingProxyType({})

    return MappingProxyType(
        dict(values)
    )


def _new_collection_id() -> str:
    """Generate opaque collection identifier."""

    return str(
        uuid.uuid4()
    )


# ---------------------------------------------------------------------------
# Normalization domain
# ---------------------------------------------------------------------------

class NormalizationDomain(StrEnum):
    """High-level subsystem being normalized."""

    COMPUTE = "compute"

    DATABASE = "database"

    IDENTITY = "identity"

    NETWORK = "network"

    SECURITY = "security"

    SERVICE = "service"

    STORAGE = "storage"

    TELEMETRY = "telemetry"

    GENERAL = "general"

    UNKNOWN = "unknown"


# ---------------------------------------------------------------------------
# Input kind
# ---------------------------------------------------------------------------

class NormalizationInputKind(StrEnum):
    """Type of provider-native input being normalized."""

    INVENTORY = "inventory"

    METRIC = "metric"

    EVENT = "event"

    ACTIVITY = "activity"

    RELATIONSHIP = "relationship"

    HEALTH = "health"

    CONFIGURATION = "configuration"

    DISCOVERY = "discovery"

    OTHER = "other"

    UNKNOWN = "unknown"


# ---------------------------------------------------------------------------
# Warning severity
# ---------------------------------------------------------------------------

class NormalizationWarningSeverity(StrEnum):
    """Severity of a non-fatal normalization issue."""

    INFO = "info"

    WARNING = "warning"

    ERROR = "error"


# ---------------------------------------------------------------------------
# Warning codes
# ---------------------------------------------------------------------------

class NormalizationWarningCode(StrEnum):
    """Common normalization warning classes."""

    MISSING_FIELD = "missing_field"

    UNKNOWN_VALUE = "unknown_value"

    UNSUPPORTED_VALUE = "unsupported_value"

    INVALID_VALUE = "invalid_value"

    AMBIGUOUS_VALUE = "ambiguous_value"

    PARTIAL_DATA = "partial_data"

    UNRESOLVED_REFERENCE = "unresolved_reference"

    UNKNOWN_RESOURCE_TYPE = "unknown_resource_type"

    UNKNOWN_STATE = "unknown_state"

    UNKNOWN_HEALTH = "unknown_health"

    UNKNOWN_UNIT = "unknown_unit"

    UNIT_CONVERSION = "unit_conversion"

    COUNTER_RESET = "counter_reset"

    DUPLICATE = "duplicate"

    PROVIDER_EXTENSION = "provider_extension"

    OTHER = "other"


# ---------------------------------------------------------------------------
# Warning
# ---------------------------------------------------------------------------

@dataclass(
    frozen=True,
    slots=True,
    kw_only=True,
)
class NormalizationWarning:
    """Non-fatal issue encountered while normalizing provider data."""

    code: NormalizationWarningCode

    message: str

    severity: NormalizationWarningSeverity = (
        NormalizationWarningSeverity.WARNING
    )

    field: str | None = None

    native_value: Any = None

    resource_id: str | None = None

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
            "field",
            _optional_text(
                self.field
            ),
        )

        object.__setattr__(
            self,
            "resource_id",
            _optional_text(
                self.resource_id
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
# Provenance
# ---------------------------------------------------------------------------

@dataclass(
    frozen=True,
    slots=True,
    kw_only=True,
)
class NormalizationProvenance:
    """
    Safe description of where provider-native data originated.

    This stores metadata about collection, not authentication material.
    """

    source_service: str | None = None

    source_operation: str | None = None

    source_api_version: str | None = None

    source_resource_type: str | None = None

    source_record_id: str | None = None

    collector: str | None = None

    collector_version: str | None = None

    observed_at: datetime | None = None

    attributes: Mapping[str, Any] = field(
        default_factory=lambda: MappingProxyType({})
    )

    def __post_init__(self) -> None:
        for name in (
            "source_service",
            "source_operation",
            "source_api_version",
            "source_resource_type",
            "source_record_id",
            "collector",
            "collector_version",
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

        if self.observed_at is not None:
            object.__setattr__(
                self,
                "observed_at",
                _as_utc(
                    "observed_at",
                    self.observed_at,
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
# Scope
# ---------------------------------------------------------------------------

@dataclass(
    frozen=True,
    slots=True,
    kw_only=True,
)
class NormalizationScope:
    """Provider/account/location scope for normalization."""

    provider: CloudProvider

    platform: str

    account_id: str

    tenant_id: str | None = None

    organization_id: str | None = None

    region: str | None = None

    availability_zone: str | None = None

    partition: str | None = None

    endpoint: str | None = None

    attributes: Mapping[str, Any] = field(
        default_factory=lambda: MappingProxyType({})
    )

    def __post_init__(self) -> None:
        object.__setattr__(
            self,
            "platform",
            _require_text(
                "platform",
                self.platform,
            ),
        )

        object.__setattr__(
            self,
            "account_id",
            _require_text(
                "account_id",
                self.account_id,
            ),
        )

        for name in (
            "tenant_id",
            "organization_id",
            "region",
            "availability_zone",
            "partition",
            "endpoint",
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
            "attributes",
            _freeze_mapping(
                self.attributes
            ),
        )

    def with_region(
        self,
        region: str | None,
        *,
        availability_zone: str | None = None,
    ) -> NormalizationScope:
        """Return scope specialized to a region/zone."""

        return replace(
            self,
            region=region,
            availability_zone=(
                availability_zone
            ),
        )


# ---------------------------------------------------------------------------
# Main normalization context
# ---------------------------------------------------------------------------

@dataclass(
    frozen=True,
    slots=True,
    kw_only=True,
)
class NormalizationContext:
    """
    Immutable context shared by one normalization operation.

    Child contexts preserve collection identity while specializing domain,
    input type, resource, location, provenance, and metadata.
    """

    scope: NormalizationScope

    domain: NormalizationDomain = (
        NormalizationDomain.GENERAL
    )

    input_kind: NormalizationInputKind = (
        NormalizationInputKind.UNKNOWN
    )

    collection_id: str = field(
        default_factory=_new_collection_id
    )

    collected_at: datetime = field(
        default_factory=utc_now
    )

    resource_id: str | None = None

    native_resource_id: str | None = None

    provenance: NormalizationProvenance = field(
        default_factory=NormalizationProvenance
    )

    warnings: tuple[
        NormalizationWarning,
        ...
    ] = ()

    attributes: Mapping[str, Any] = field(
        default_factory=lambda: MappingProxyType({})
    )

    def __post_init__(self) -> None:
        object.__setattr__(
            self,
            "collection_id",
            _require_text(
                "collection_id",
                self.collection_id,
            ),
        )

        object.__setattr__(
            self,
            "collected_at",
            _as_utc(
                "collected_at",
                self.collected_at,
            ),
        )

        object.__setattr__(
            self,
            "resource_id",
            _optional_text(
                self.resource_id
            ),
        )

        object.__setattr__(
            self,
            "native_resource_id",
            _optional_text(
                self.native_resource_id
            ),
        )

        object.__setattr__(
            self,
            "warnings",
            tuple(
                self.warnings
            ),
        )

        object.__setattr__(
            self,
            "attributes",
            _freeze_mapping(
                self.attributes
            ),
        )

    # ------------------------------------------------------------------
    # Convenience properties
    # ------------------------------------------------------------------

    @property
    def provider(
        self,
    ) -> CloudProvider:
        """Return scoped cloud provider."""

        return self.scope.provider

    @property
    def platform(
        self,
    ) -> str:
        """Return provider adapter/platform identifier."""

        return self.scope.platform

    @property
    def account_id(
        self,
    ) -> str:
        """Return account/subscription/project identifier."""

        return self.scope.account_id

    @property
    def region(
        self,
    ) -> str | None:
        """Return scoped region."""

        return self.scope.region

    @property
    def availability_zone(
        self,
    ) -> str | None:
        """Return scoped availability zone."""

        return self.scope.availability_zone

    # ------------------------------------------------------------------
    # Child context
    # ------------------------------------------------------------------

    def child(
        self,
        *,
        domain: NormalizationDomain | None = None,
        input_kind: NormalizationInputKind | None = None,
        region: str | None = None,
        availability_zone: str | None = None,
        resource_id: str | None = None,
        native_resource_id: str | None = None,
        provenance: NormalizationProvenance | None = None,
        attributes: Mapping[str, Any] | None = None,
    ) -> NormalizationContext:
        """
        Create child context while preserving collection identity.

        Passing region or availability_zone specializes the child scope.
        """

        child_scope = self.scope

        if (
            region is not None
            or availability_zone is not None
        ):
            child_scope = (
                self.scope.with_region(
                    (
                        region
                        if region is not None
                        else self.scope.region
                    ),
                    availability_zone=(
                        availability_zone
                        if availability_zone is not None
                        else self.scope.availability_zone
                    ),
                )
            )

        child_attributes = dict(
            self.attributes
        )

        if attributes:
            child_attributes.update(
                attributes
            )

        return NormalizationContext(
            scope=child_scope,
            domain=(
                domain
                if domain is not None
                else self.domain
            ),
            input_kind=(
                input_kind
                if input_kind is not None
                else self.input_kind
            ),
            collection_id=(
                self.collection_id
            ),
            collected_at=(
                self.collected_at
            ),
            resource_id=(
                resource_id
                if resource_id is not None
                else self.resource_id
            ),
            native_resource_id=(
                native_resource_id
                if native_resource_id is not None
                else self.native_resource_id
            ),
            provenance=(
                provenance
                if provenance is not None
                else self.provenance
            ),
            warnings=self.warnings,
            attributes=(
                child_attributes
            ),
        )

    # ------------------------------------------------------------------
    # Warnings
    # ------------------------------------------------------------------

    def warn(
        self,
        code: NormalizationWarningCode,
        message: str,
        *,
        severity: NormalizationWarningSeverity = (
            NormalizationWarningSeverity.WARNING
        ),
        field: str | None = None,
        native_value: Any = None,
        resource_id: str | None = None,
        attributes: Mapping[str, Any] | None = None,
    ) -> NormalizationContext:
        """Return context with one additional normalization warning."""

        warning = NormalizationWarning(
            code=code,
            message=message,
            severity=severity,
            field=field,
            native_value=native_value,
            resource_id=(
                resource_id
                or self.resource_id
            ),
            attributes=(
                attributes
                or {}
            ),
        )

        return replace(
            self,
            warnings=(
                *self.warnings,
                warning,
            ),
        )

    def extend_warnings(
        self,
        warnings: Iterable[
            NormalizationWarning
        ],
    ) -> NormalizationContext:
        """Return context with additional warnings."""

        return replace(
            self,
            warnings=(
                *self.warnings,
                *tuple(
                    warnings
                ),
            ),
        )

    @property
    def warning_count(
        self,
    ) -> int:
        """Return total normalization warnings."""

        return len(
            self.warnings
        )

    @property
    def has_errors(
        self,
    ) -> bool:
        """Return whether context contains error-severity warnings."""

        return any(
            warning.severity
            == NormalizationWarningSeverity.ERROR
            for warning
            in self.warnings
        )

    # ------------------------------------------------------------------
    # Provenance
    # ------------------------------------------------------------------

    def with_provenance(
        self,
        *,
        source_service: str | None = None,
        source_operation: str | None = None,
        source_api_version: str | None = None,
        source_resource_type: str | None = None,
        source_record_id: str | None = None,
        collector: str | None = None,
        collector_version: str | None = None,
        observed_at: datetime | None = None,
        attributes: Mapping[str, Any] | None = None,
    ) -> NormalizationContext:
        """Return child context with updated provenance."""

        current = (
            self.provenance
        )

        provenance_attributes = dict(
            current.attributes
        )

        if attributes:
            provenance_attributes.update(
                attributes
            )

        provenance = (
            NormalizationProvenance(
                source_service=(
                    source_service
                    if source_service is not None
                    else current.source_service
                ),
                source_operation=(
                    source_operation
                    if source_operation is not None
                    else current.source_operation
                ),
                source_api_version=(
                    source_api_version
                    if source_api_version is not None
                    else current.source_api_version
                ),
                source_resource_type=(
                    source_resource_type
                    if source_resource_type is not None
                    else current.source_resource_type
                ),
                source_record_id=(
                    source_record_id
                    if source_record_id is not None
                    else current.source_record_id
                ),
                collector=(
                    collector
                    if collector is not None
                    else current.collector
                ),
                collector_version=(
                    collector_version
                    if collector_version is not None
                    else current.collector_version
                ),
                observed_at=(
                    observed_at
                    if observed_at is not None
                    else current.observed_at
                ),
                attributes=(
                    provenance_attributes
                ),
            )
        )

        return replace(
            self,
            provenance=provenance,
        )

    # ------------------------------------------------------------------
    # Attributes
    # ------------------------------------------------------------------

    def with_attributes(
        self,
        **attributes: Any,
    ) -> NormalizationContext:
        """Return context with merged normalization attributes."""

        merged = dict(
            self.attributes
        )

        merged.update(
            attributes
        )

        return replace(
            self,
            attributes=merged,
        )

    # ------------------------------------------------------------------
    # Serialization
    # ------------------------------------------------------------------

    def to_dict(
        self,
    ) -> dict[str, Any]:
        """Return safe API/logging representation."""

        return {
            "collection_id": (
                self.collection_id
            ),
            "collected_at": (
                self.collected_at.isoformat()
            ),
            "domain": (
                self.domain.value
            ),
            "input_kind": (
                self.input_kind.value
            ),
            "provider": (
                self.scope.provider.value
            ),
            "platform": (
                self.scope.platform
            ),
            "account_id": (
                self.scope.account_id
            ),
            "tenant_id": (
                self.scope.tenant_id
            ),
            "organization_id": (
                self.scope.organization_id
            ),
            "region": (
                self.scope.region
            ),
            "availability_zone": (
                self.scope.availability_zone
            ),
            "partition": (
                self.scope.partition
            ),
            "resource_id": (
                self.resource_id
            ),
            "native_resource_id": (
                self.native_resource_id
            ),
            "provenance": {
                "source_service": (
                    self.provenance.source_service
                ),
                "source_operation": (
                    self.provenance.source_operation
                ),
                "source_api_version": (
                    self.provenance.source_api_version
                ),
                "source_resource_type": (
                    self.provenance.source_resource_type
                ),
                "source_record_id": (
                    self.provenance.source_record_id
                ),
                "collector": (
                    self.provenance.collector
                ),
                "collector_version": (
                    self.provenance.collector_version
                ),
                "observed_at": (
                    self.provenance.observed_at.isoformat()
                    if self.provenance.observed_at
                    else None
                ),
                "attributes": dict(
                    self.provenance.attributes
                ),
            },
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
                    "native_value": (
                        warning.native_value
                    ),
                    "resource_id": (
                        warning.resource_id
                    ),
                    "attributes": dict(
                        warning.attributes
                    ),
                }
                for warning
                in self.warnings
            ],
            "attributes": dict(
                self.attributes
            ),
        }


# ---------------------------------------------------------------------------
# Context builder
# ---------------------------------------------------------------------------

@dataclass(
    slots=True,
    kw_only=True,
)
class NormalizationContextBuilder:
    """Mutable builder for a root normalization context."""

    provider: CloudProvider

    platform: str

    account_id: str

    tenant_id: str | None = None

    organization_id: str | None = None

    region: str | None = None

    availability_zone: str | None = None

    partition: str | None = None

    endpoint: str | None = None

    domain: NormalizationDomain = (
        NormalizationDomain.GENERAL
    )

    input_kind: NormalizationInputKind = (
        NormalizationInputKind.UNKNOWN
    )

    collection_id: str = field(
        default_factory=_new_collection_id
    )

    collected_at: datetime = field(
        default_factory=utc_now
    )

    source_service: str | None = None

    source_operation: str | None = None

    source_api_version: str | None = None

    source_resource_type: str | None = None

    collector: str | None = None

    collector_version: str | None = None

    scope_attributes: Mapping[str, Any] = field(
        default_factory=dict
    )

    provenance_attributes: Mapping[str, Any] = field(
        default_factory=dict
    )

    attributes: Mapping[str, Any] = field(
        default_factory=dict
    )

    def build(
        self,
    ) -> NormalizationContext:
        """Build immutable root normalization context."""

        return NormalizationContext(
            scope=NormalizationScope(
                provider=self.provider,
                platform=self.platform,
                account_id=self.account_id,
                tenant_id=self.tenant_id,
                organization_id=(
                    self.organization_id
                ),
                region=self.region,
                availability_zone=(
                    self.availability_zone
                ),
                partition=self.partition,
                endpoint=self.endpoint,
                attributes=(
                    self.scope_attributes
                ),
            ),
            domain=self.domain,
            input_kind=self.input_kind,
            collection_id=(
                self.collection_id
            ),
            collected_at=(
                self.collected_at
            ),
            provenance=(
                NormalizationProvenance(
                    source_service=(
                        self.source_service
                    ),
                    source_operation=(
                        self.source_operation
                    ),
                    source_api_version=(
                        self.source_api_version
                    ),
                    source_resource_type=(
                        self.source_resource_type
                    ),
                    collector=self.collector,
                    collector_version=(
                        self.collector_version
                    ),
                    observed_at=(
                        self.collected_at
                    ),
                    attributes=(
                        self.provenance_attributes
                    ),
                )
            ),
            attributes=(
                self.attributes
            ),
        )


# ---------------------------------------------------------------------------
# Public API
# ---------------------------------------------------------------------------

__all__ = [
    "NormalizationContext",
    "NormalizationContextBuilder",
    "NormalizationDomain",
    "NormalizationInputKind",
    "NormalizationProvenance",
    "NormalizationScope",
    "NormalizationWarning",
    "NormalizationWarningCode",
    "NormalizationWarningSeverity",
    "utc_now",
]
