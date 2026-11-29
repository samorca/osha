"""
Pydantic schemas for OSHA API Client Settings.

The API Settings subsystem contains two layers:

1. API defaults
   Versioned defaults for authentication, credential lifetime,
   ownership, scope policy, and rate limits.

2. API clients
   Dedicated machine identities with scopes, rate limits,
   usage metadata, and credential lifecycle state.

Credential security boundary:

Existing credential values must never appear in:

- client list responses
- client detail responses
- audit events
- exception messages
- structured logs
- database columns

A newly generated credential may appear only in the response
from an explicit create or rotate operation, and only once.
"""

from __future__ import annotations

from datetime import datetime
from typing import Literal
from uuid import UUID

from pydantic import Field
from pydantic import field_validator
from pydantic import model_validator

from ..schemas import OneTimeSecretMetadata
from ..schemas import SettingsPagination
from ..schemas import StrictModel


# ============================================================
# Core Types
# ============================================================

ApiAuthenticationMode = Literal[
    "credential",
    "federated",
    "managed-identity",
]


ApiClientType = Literal[
    "service-account",
    "machine",
    "automation",
    "integration",
    "managed-identity",
    "federated",
    "other",
]


ApiClientState = Literal[
    "active",
    "disabled",
    "revoked",
    "expired",
    "pending",
    "unknown",
]


ApiCredentialType = Literal[
    "api-key",
    "client-secret",
    "certificate",
    "federated",
    "managed-identity",
]


ApiCredentialState = Literal[
    "current",
    "expiring",
    "expired",
    "rotating",
    "revoked",
    "missing",
    "not-required",
    "unknown",
]


ApiScopeRisk = Literal[
    "low",
    "medium",
    "high",
    "critical",
]


ApiScopeAccess = Literal[
    "read",
    "write",
    "read-write",
    "execute",
    "admin",
]


# ============================================================
# API Defaults
# ============================================================


class ApiDefaults(StrictModel):
    """
    Default policy applied to newly created API clients.

    More restrictive server policy may override these values.
    """

    enabled: bool = True

    authentication_mode: ApiAuthenticationMode = "credential"

    default_credential_lifetime_days: int = Field(
        default=90,
        ge=1,
        le=730,
    )

    rotation_warning_days: int = Field(
        default=14,
        ge=1,
        le=365,
    )

    default_requests_per_minute: int = Field(
        default=600,
        ge=1,
        le=1_000_000,
    )

    default_requests_per_hour: int = Field(
        default=20_000,
        ge=1,
        le=10_000_000,
    )

    default_burst: int = Field(
        default=100,
        ge=1,
        le=1_000_000,
    )

    default_concurrent_requests: int = Field(
        default=20,
        ge=1,
        le=10_000,
    )

    require_explicit_scopes: bool = True

    require_owner: bool = True

    require_expiration: bool = True

    allow_high_risk_scopes: bool = False


    @model_validator(mode="after")
    def validate_relationships(
        self,
    ) -> "ApiDefaults":
        if (
            self.rotation_warning_days
            >= self.default_credential_lifetime_days
        ):
            raise ValueError(
                "rotation_warning_days must be shorter than "
                "default_credential_lifetime_days."
            )

        if (
            self.default_requests_per_hour
            < self.default_requests_per_minute
        ):
            raise ValueError(
                "default_requests_per_hour must be at least "
                "default_requests_per_minute."
            )

        if (
            self.default_burst
            > self.default_requests_per_minute
        ):
            raise ValueError(
                "default_burst cannot exceed "
                "default_requests_per_minute."
            )

        if (
            self.authentication_mode
            in {
                "federated",
                "managed-identity",
            }
            and self.require_expiration
        ):
            raise ValueError(
                "Federated and managed identities do not use "
                "ordinary credential expiration."
            )

        return self


class UpdateApiDefaultsRequest(StrictModel):
    """Versioned API defaults update."""

    expected_version: int = Field(
        ge=1,
    )

    settings: ApiDefaults


class ApiDefaultsResponse(StrictModel):
    """Authoritative API defaults response."""

    namespace: Literal[
        "api.defaults"
    ] = "api.defaults"

    version: int = Field(
        ge=1,
    )

    settings: ApiDefaults

    updated_at: datetime

    updated_by: UUID


# ============================================================
# API Scope
# ============================================================


class ApiClientScope(StrictModel):
    """
    Scope assigned to or available for an API client.

    Scope definitions remain server-authoritative.
    """

    id: str = Field(
        min_length=1,
        max_length=255,
    )

    name: str = Field(
        min_length=1,
        max_length=255,
    )

    description: str | None = Field(
        default=None,
        max_length=2000,
    )

    access: ApiScopeAccess

    risk: ApiScopeRisk

    granted: bool = True

    required: bool = False


# ============================================================
# Rate Limits
# ============================================================


class ApiClientRateLimit(StrictModel):
    """Effective rate limits for one API client."""

    requests_per_minute: int = Field(
        ge=1,
        le=1_000_000,
    )

    requests_per_hour: int = Field(
        ge=1,
        le=10_000_000,
    )

    burst: int = Field(
        ge=1,
        le=1_000_000,
    )

    concurrent_requests: int = Field(
        ge=1,
        le=10_000,
    )


    @model_validator(mode="after")
    def validate_relationships(
        self,
    ) -> "ApiClientRateLimit":
        if (
            self.requests_per_hour
            < self.requests_per_minute
        ):
            raise ValueError(
                "requests_per_hour must be at least "
                "requests_per_minute."
            )

        if (
            self.burst
            > self.requests_per_minute
        ):
            raise ValueError(
                "burst cannot exceed requests_per_minute."
            )

        return self


# ============================================================
# Credential Metadata
# ============================================================


class ApiClientCredential(StrictModel):
    """
    Non-secret credential lifecycle metadata.

    Existing credential values are intentionally absent.
    """

    id: UUID

    type: ApiCredentialType

    state: ApiCredentialState

    prefix: str | None = Field(
        default=None,
        max_length=100,
    )

    fingerprint: str | None = Field(
        default=None,
        max_length=255,
    )

    version: int = Field(
        ge=1,
    )

    created_at: datetime

    created_by: UUID

    expires_at: datetime | None = None

    last_used_at: datetime | None = None

    revoked_at: datetime | None = None

    revoked_by: UUID | None = None

    rotation_overlap_ends_at: datetime | None = None

    managed: bool = False


# ============================================================
# API Client
# ============================================================


class ApiClientRecord(StrictModel):
    """Browser-facing API client resource."""

    id: UUID

    name: str = Field(
        min_length=1,
        max_length=150,
    )

    description: str | None = Field(
        default=None,
        max_length=2000,
    )

    type: ApiClientType

    state: ApiClientState

    owner: str | None = Field(
        default=None,
        max_length=255,
    )

    owner_team: str | None = Field(
        default=None,
        max_length=255,
    )

    environment: str | None = Field(
        default=None,
        max_length=100,
    )

    audience: str | None = Field(
        default=None,
        max_length=500,
    )

    scopes: list[
        ApiClientScope
    ] = Field(
        default_factory=list,
        max_length=500,
    )

    rate_limit: ApiClientRateLimit

    credentials: list[
        ApiClientCredential
    ] = Field(
        default_factory=list,
        max_length=100,
    )

    requests_24h: int = Field(
        default=0,
        ge=0,
    )

    denied_24h: int = Field(
        default=0,
        ge=0,
    )

    last_used_at: datetime | None = None

    rotation_required: bool = False

    credential_expires_at: datetime | None = None

    managed: bool = False

    read_only: bool = False

    version: int = Field(
        ge=1,
    )

    created_at: datetime

    created_by: UUID

    updated_at: datetime

    updated_by: UUID


    @field_validator("scopes")
    @classmethod
    def validate_unique_scopes(
        cls,
        value: list[ApiClientScope],
    ) -> list[ApiClientScope]:
        identifiers = [
            scope.id
            for scope in value
        ]

        if len(identifiers) != len(
            set(identifiers)
        ):
            raise ValueError(
                "API client scope IDs must be unique."
            )

        return value


# ============================================================
# API Client Creation
# ============================================================


class CreateApiClientRequest(StrictModel):
    """
    Create a machine identity.

    Credential material is generated by the backend. The
    browser cannot select or submit the issued secret value.
    """

    name: str = Field(
        min_length=1,
        max_length=150,
    )

    description: str | None = Field(
        default=None,
        max_length=2000,
    )

    type: ApiClientType = "service-account"

    owner: str | None = Field(
        default=None,
        max_length=255,
    )

    owner_team: str | None = Field(
        default=None,
        max_length=255,
    )

    environment: str | None = Field(
        default=None,
        max_length=100,
    )

    audience: str | None = Field(
        default=None,
        max_length=500,
    )

    scope_ids: list[str] = Field(
        min_length=1,
        max_length=500,
    )

    rate_limit: ApiClientRateLimit | None = None

    credential_type: ApiCredentialType = "api-key"

    credential_lifetime_days: int | None = Field(
        default=None,
        ge=1,
        le=730,
    )


    @field_validator("scope_ids")
    @classmethod
    def validate_unique_scope_ids(
        cls,
        value: list[str],
    ) -> list[str]:
        normalized = [
            scope_id.strip()
            for scope_id in value
        ]

        if any(
            not scope_id
            for scope_id in normalized
        ):
            raise ValueError(
                "Scope IDs must not be empty."
            )

        if len(normalized) != len(
            set(normalized)
        ):
            raise ValueError(
                "Scope IDs must be unique."
            )

        return normalized


    @model_validator(mode="after")
    def validate_credential_type(
        self,
    ) -> "CreateApiClientRequest":
        if (
            self.type
            in {
                "managed-identity",
                "federated",
            }
            and self.credential_type
            not in {
                "managed-identity",
                "federated",
            }
        ):
            raise ValueError(
                "Managed or federated clients must use the "
                "matching credential type."
            )

        if (
            self.credential_type
            in {
                "managed-identity",
                "federated",
            }
            and self.credential_lifetime_days
            is not None
        ):
            raise ValueError(
                "Managed and federated credentials do not use "
                "ordinary credential lifetime values."
            )

        return self


# ============================================================
# API Client Update
# ============================================================


class UpdateApiClientRequest(StrictModel):
    """
    Update editable client metadata.

    Scope replacement is explicit when scope_ids is supplied.
    """

    expected_version: int = Field(
        ge=1,
    )

    name: str | None = Field(
        default=None,
        min_length=1,
        max_length=150,
    )

    description: str | None = Field(
        default=None,
        max_length=2000,
    )

    owner: str | None = Field(
        default=None,
        max_length=255,
    )

    owner_team: str | None = Field(
        default=None,
        max_length=255,
    )

    environment: str | None = Field(
        default=None,
        max_length=100,
    )

    audience: str | None = Field(
        default=None,
        max_length=500,
    )

    scope_ids: list[str] | None = Field(
        default=None,
        min_length=1,
        max_length=500,
    )

    rate_limit: ApiClientRateLimit | None = None


    @field_validator("scope_ids")
    @classmethod
    def validate_unique_scope_ids(
        cls,
        value: list[str] | None,
    ) -> list[str] | None:
        if value is None:
            return None

        normalized = [
            scope_id.strip()
            for scope_id in value
        ]

        if any(
            not scope_id
            for scope_id in normalized
        ):
            raise ValueError(
                "Scope IDs must not be empty."
            )

        if len(normalized) != len(
            set(normalized)
        ):
            raise ValueError(
                "Scope IDs must be unique."
            )

        return normalized


    @model_validator(mode="after")
    def require_change(
        self,
    ) -> "UpdateApiClientRequest":
        editable_fields = {
            "name",
            "description",
            "owner",
            "owner_team",
            "environment",
            "audience",
            "scope_ids",
            "rate_limit",
        }

        if not (
            editable_fields
            & self.model_fields_set
        ):
            raise ValueError(
                "API client update must contain at least one "
                "editable field."
            )

        return self


# ============================================================
# Versioned Client Operation
# ============================================================


class ApiClientVersionRequest(StrictModel):
    """Request for enable, disable, or revoke operations."""

    expected_version: int = Field(
        ge=1,
    )


class RevokeApiClientRequest(
    ApiClientVersionRequest
):
    """Explicit destructive client revocation."""

    reason: str | None = Field(
        default=None,
        max_length=1000,
    )


# ============================================================
# Credential Rotation
# ============================================================


class RotateApiClientCredentialRequest(
    StrictModel
):
    """
    Issue a replacement credential.

    overlap_minutes permits a bounded transition period where
    the old and new credentials may both remain valid.
    """

    expected_client_version: int = Field(
        ge=1,
    )

    credential_type: ApiCredentialType | None = None

    credential_lifetime_days: int | None = Field(
        default=None,
        ge=1,
        le=730,
    )

    overlap_minutes: int = Field(
        default=0,
        ge=0,
        le=1440,
    )

    reason: str | None = Field(
        default=None,
        max_length=1000,
    )


# ============================================================
# One-Time Credential Response
# ============================================================


class IssuedApiCredential(StrictModel):
    """
    One-time credential value returned only by create/rotate.

    Never use this model in GET or list responses.
    """

    value: str = Field(
        min_length=16,
        max_length=16_384,
        repr=False,
    )

    metadata: OneTimeSecretMetadata


class ApiClientIssuedResponse(StrictModel):
    """
    API client plus an optional one-time credential.

    Managed and federated identities may not issue a reusable
    secret, so credential may be None.
    """

    client: ApiClientRecord

    credential: IssuedApiCredential | None = None


# ============================================================
# Standard Client Responses
# ============================================================


class ApiClientResponse(StrictModel):
    client: ApiClientRecord


class ApiClientListResponse(StrictModel):
    items: list[
        ApiClientRecord
    ] = Field(
        default_factory=list,
    )

    pagination: SettingsPagination


class ApiClientSummary(StrictModel):
    """Aggregate API client posture."""

    active_clients: int = Field(
        default=0,
        ge=0,
    )

    disabled_clients: int = Field(
        default=0,
        ge=0,
    )

    revoked_clients: int = Field(
        default=0,
        ge=0,
    )

    rotation_required: int = Field(
        default=0,
        ge=0,
    )

    requests_24h: int = Field(
        default=0,
        ge=0,
    )

    denied_24h: int = Field(
        default=0,
        ge=0,
    )

    clients: list[
        ApiClientRecord
    ] = Field(
        default_factory=list,
    )


class ApiClientSummaryResponse(StrictModel):
    api: ApiClientSummary


# ============================================================
# Revocation Response
# ============================================================


class RevokeApiClientResponse(StrictModel):
    client: ApiClientRecord

    revoked: bool = True

    credentials_revoked: int = Field(
        ge=0,
    )

    correlation_id: str | None = None
