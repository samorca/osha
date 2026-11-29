"""
Pydantic schemas for OSHA Integration Settings.

Integrations are resource-oriented configuration. They should
use dedicated relational persistence rather than the generic
settings_documents table.

Security boundary:

Browser-facing integration models may contain:

- credential state
- credential version
- credential fingerprint
- credential update timestamp
- credential expiration

They must never contain an existing:

- password
- access token
- refresh token
- API key
- client secret
- private key
- signing secret

New or replacement credential material is accepted only by
write-only mutation request schemas.
"""

from __future__ import annotations

from datetime import datetime
from typing import Literal
from uuid import UUID

from pydantic import Field
from pydantic import HttpUrl
from pydantic import field_validator
from pydantic import model_validator

from ..schemas import SettingsPagination
from ..schemas import StrictModel


# ============================================================
# Types
# ============================================================

IntegrationCategory = Literal[
    "cloud",
    "identity",
    "source-control",
    "ci-cd",
    "security",
    "observability",
    "ticketing",
    "notifications",
    "secrets",
    "data",
    "other",
]


IntegrationState = Literal[
    "connected",
    "connecting",
    "degraded",
    "error",
    "disconnected",
    "disabled",
    "unknown",
]


IntegrationSyncState = Literal[
    "idle",
    "syncing",
    "success",
    "partial",
    "failed",
    "never",
    "unknown",
]


IntegrationCredentialState = Literal[
    "configured",
    "expiring",
    "expired",
    "revoked",
    "missing",
    "not-required",
    "unknown",
]


IntegrationPermissionMode = Literal[
    "read",
    "write",
    "read-write",
    "webhook",
    "delegated",
    "application",
]


IntegrationAuthenticationType = Literal[
    "oauth2",
    "api-key",
    "client-secret",
    "service-principal",
    "service-account",
    "access-token",
    "basic",
    "certificate",
    "managed-identity",
    "federated-identity",
    "none",
    "other",
]


IntegrationAvailability = Literal[
    "available",
    "preview",
    "restricted",
    "unavailable",
]


# ============================================================
# Permission
# ============================================================


class IntegrationPermission(StrictModel):
    """Permission requested or granted by an integration."""

    id: str = Field(
        min_length=1,
        max_length=255,
    )

    label: str = Field(
        min_length=1,
        max_length=255,
    )

    description: str | None = Field(
        default=None,
        max_length=1000,
    )

    mode: IntegrationPermissionMode

    required: bool = False

    granted: bool | None = None


# ============================================================
# Provider Permission
# ============================================================


class IntegrationProviderPermission(
    StrictModel
):
    """
    Permission advertised by an integration provider before
    a connection exists.
    """

    id: str = Field(
        min_length=1,
        max_length=255,
    )

    label: str = Field(
        min_length=1,
        max_length=255,
    )

    description: str | None = Field(
        default=None,
        max_length=1000,
    )

    mode: IntegrationPermissionMode

    required: bool = False


# ============================================================
# Provider
# ============================================================


class IntegrationProvider(StrictModel):
    """
    Catalog definition for an available integration provider.
    """

    id: str = Field(
        min_length=1,
        max_length=100,
    )

    name: str = Field(
        min_length=1,
        max_length=150,
    )

    description: str | None = Field(
        default=None,
        max_length=2000,
    )

    category: IntegrationCategory

    availability: IntegrationAvailability = (
        "available"
    )

    authentication_type: IntegrationAuthenticationType

    capabilities: list[str] = Field(
        default_factory=list,
        max_length=100,
    )

    permissions: list[
        IntegrationProviderPermission
    ] = Field(
        default_factory=list,
        max_length=500,
    )

    supports_multiple_connections: bool = True

    connection_count: int = Field(
        default=0,
        ge=0,
    )

    documentation_url: HttpUrl | None = None

    managed: bool = False


    @field_validator("capabilities")
    @classmethod
    def validate_capabilities(
        cls,
        value: list[str],
    ) -> list[str]:
        normalized = [
            item.strip()
            for item in value
            if item.strip()
        ]

        if (
            len(normalized)
            != len(set(normalized))
        ):
            raise ValueError(
                "Provider capabilities must be unique."
            )

        return normalized


# ============================================================
# Credential Metadata
# ============================================================


class IntegrationCredentialMetadata(
    StrictModel
):
    """
    Non-secret credential lifecycle metadata.

    There is intentionally no credential value field.
    """

    state: IntegrationCredentialState

    version: str | None = Field(
        default=None,
        max_length=100,
    )

    fingerprint: str | None = Field(
        default=None,
        max_length=255,
    )

    created_at: datetime | None = None

    updated_at: datetime | None = None

    expires_at: datetime | None = None

    managed: bool = False


# ============================================================
# Connection
# ============================================================


class IntegrationConnection(StrictModel):
    """Browser-facing configured integration."""

    id: UUID

    provider_id: str = Field(
        min_length=1,
        max_length=100,
    )

    provider_name: str = Field(
        min_length=1,
        max_length=150,
    )

    display_name: str = Field(
        min_length=1,
        max_length=150,
    )

    description: str | None = Field(
        default=None,
        max_length=2000,
    )

    category: IntegrationCategory

    state: IntegrationState

    sync_state: IntegrationSyncState

    credential: IntegrationCredentialMetadata

    environment: str | None = Field(
        default=None,
        max_length=100,
    )

    region: str | None = Field(
        default=None,
        max_length=100,
    )

    account_name: str | None = Field(
        default=None,
        max_length=255,
    )

    account_id: str | None = Field(
        default=None,
        max_length=255,
    )

    tenant_reference: str | None = Field(
        default=None,
        max_length=255,
    )

    organization_reference: str | None = Field(
        default=None,
        max_length=255,
    )

    subscription_id: str | None = Field(
        default=None,
        max_length=255,
    )

    project_id: str | None = Field(
        default=None,
        max_length=255,
    )

    permissions: list[
        IntegrationPermission
    ] = Field(
        default_factory=list,
        max_length=500,
    )

    resources_discovered: int = Field(
        default=0,
        ge=0,
    )

    findings_imported: int = Field(
        default=0,
        ge=0,
    )

    events_imported: int = Field(
        default=0,
        ge=0,
    )

    last_sync_at: datetime | None = None

    last_successful_sync_at: datetime | None = None

    next_sync_at: datetime | None = None

    last_error: str | None = Field(
        default=None,
        max_length=2000,
    )

    managed: bool = False

    read_only: bool = False

    version: int = Field(
        ge=1,
    )

    connected_at: datetime | None = None

    created_at: datetime

    created_by: UUID

    updated_at: datetime

    updated_by: UUID


# ============================================================
# Connection Create Request
# ============================================================


class CreateIntegrationConnectionRequest(
    StrictModel
):
    """
    Create a new integration connection.

    credential is WRITE-ONLY request data.

    It must be passed to the credential store and must never
    be copied into IntegrationConnection responses or ordinary
    application logs.
    """

    provider_id: str = Field(
        min_length=1,
        max_length=100,
    )

    display_name: str = Field(
        min_length=1,
        max_length=150,
    )

    environment: str | None = Field(
        default=None,
        max_length=100,
    )

    region: str | None = Field(
        default=None,
        max_length=100,
    )

    account_name: str | None = Field(
        default=None,
        max_length=255,
    )

    account_id: str | None = Field(
        default=None,
        max_length=255,
    )

    tenant_reference: str | None = Field(
        default=None,
        max_length=255,
    )

    organization_reference: str | None = Field(
        default=None,
        max_length=255,
    )

    subscription_id: str | None = Field(
        default=None,
        max_length=255,
    )

    project_id: str | None = Field(
        default=None,
        max_length=255,
    )

    credential: str | None = Field(
        default=None,
        min_length=1,
        max_length=16_384,
        repr=False,
    )


# ============================================================
# Connection Update Request
# ============================================================


class UpdateIntegrationConnectionRequest(
    StrictModel
):
    """
    Update integration metadata and optionally replace the
    stored credential.

    credential=None means preserve the current credential.
    """

    expected_version: int = Field(
        ge=1,
    )

    display_name: str | None = Field(
        default=None,
        min_length=1,
        max_length=150,
    )

    environment: str | None = Field(
        default=None,
        max_length=100,
    )

    region: str | None = Field(
        default=None,
        max_length=100,
    )

    account_name: str | None = Field(
        default=None,
        max_length=255,
    )

    account_id: str | None = Field(
        default=None,
        max_length=255,
    )

    tenant_reference: str | None = Field(
        default=None,
        max_length=255,
    )

    organization_reference: str | None = Field(
        default=None,
        max_length=255,
    )

    subscription_id: str | None = Field(
        default=None,
        max_length=255,
    )

    project_id: str | None = Field(
        default=None,
        max_length=255,
    )

    credential: str | None = Field(
        default=None,
        min_length=1,
        max_length=16_384,
        repr=False,
    )


    @model_validator(mode="after")
    def require_change(
        self,
    ) -> "UpdateIntegrationConnectionRequest":
        fields = (
            "display_name",
            "environment",
            "region",
            "account_name",
            "account_id",
            "tenant_reference",
            "organization_reference",
            "subscription_id",
            "project_id",
            "credential",
        )

        if not any(
            field_name
            in self.model_fields_set
            for field_name in fields
        ):
            raise ValueError(
                "Integration update must contain "
                "at least one editable field."
            )

        return self


# ============================================================
# State Mutations
# ============================================================


class IntegrationVersionRequest(StrictModel):
    """Versioned integration mutation request."""

    expected_version: int = Field(
        ge=1,
    )


class DisconnectIntegrationRequest(
    IntegrationVersionRequest
):
    """
    Explicit disconnect request.

    reason becomes audit metadata and must not contain secret
    material.
    """

    reason: str | None = Field(
        default=None,
        max_length=1000,
    )


# ============================================================
# Sync
# ============================================================


class IntegrationSyncRequest(StrictModel):
    """
    Request an asynchronous synchronization.

    force should remain subject to server-side rate limits and
    provider-specific safety rules.
    """

    force: bool = False


class IntegrationSyncResponse(StrictModel):
    connection_id: UUID

    accepted: bool = True

    sync_state: IntegrationSyncState

    job_id: UUID | None = None

    requested_at: datetime

    correlation_id: str | None = None


# ============================================================
# Connection List
# ============================================================


class IntegrationConnectionListResponse(
    StrictModel
):
    items: list[
        IntegrationConnection
    ] = Field(
        default_factory=list,
    )

    pagination: SettingsPagination


# ============================================================
# Provider List
# ============================================================


class IntegrationProviderListResponse(
    StrictModel
):
    items: list[
        IntegrationProvider
    ] = Field(
        default_factory=list,
    )


# ============================================================
# Connection Response
# ============================================================


class IntegrationConnectionResponse(
    StrictModel
):
    integration: IntegrationConnection


# ============================================================
# Disconnect Response
# ============================================================


class DisconnectIntegrationResponse(
    StrictModel
):
    integration: IntegrationConnection

    disconnected: bool = True

    credentials_revoked: bool | None = None

    synchronization_stopped: bool = True

    correlation_id: str | None = None
