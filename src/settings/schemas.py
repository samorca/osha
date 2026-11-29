"""
Shared Pydantic schemas for the OSHA Settings subsystem.

This module contains contracts that are common across Settings
namespaces. Domain-specific schemas belong in their respective
packages, for example:

    settings/general/schemas.py
    settings/organization/schemas.py
    settings/notifications/schemas.py
    settings/data/schemas.py
    settings/api_clients/schemas.py
    settings/webhooks/schemas.py
    settings/advanced/schemas.py

All externally supplied Settings models should inherit from
StrictModel so unexpected fields are rejected rather than
silently persisted.
"""

from __future__ import annotations

from datetime import datetime
from typing import Any
from typing import Generic
from typing import TypeVar
from uuid import UUID

from pydantic import BaseModel
from pydantic import ConfigDict
from pydantic import Field


# ============================================================
# Generic Type
# ============================================================

SettingsT = TypeVar(
    "SettingsT",
    bound=BaseModel,
)


# ============================================================
# Strict Base Model
# ============================================================


class StrictModel(BaseModel):
    """
    Base model for Settings API contracts.

    extra="forbid"
        Rejects unexpected request fields. This is important
        for configuration endpoints because unknown fields
        should never be silently stored.

    str_strip_whitespace=True
        Trims surrounding whitespace from strings when
        Pydantic validates them.

    validate_assignment=True
        Revalidates fields when models are mutated in Python.

    populate_by_name=True
        Allows internal Python field names and aliases when
        aliases are introduced by domain schemas.
    """

    model_config = ConfigDict(
        extra="forbid",
        str_strip_whitespace=True,
        validate_assignment=True,
        populate_by_name=True,
    )


# ============================================================
# Settings Namespace Metadata
# ============================================================


class SettingsVersionMetadata(StrictModel):
    """
    Version metadata returned by a Settings namespace.

    Version is monotonically increased by the backend whenever
    an authoritative configuration update succeeds.
    """

    namespace: str = Field(
        min_length=1,
        max_length=100,
    )

    version: int = Field(
        ge=1,
    )

    updated_at: datetime

    updated_by: UUID


# ============================================================
# Generic Settings Document Response
# ============================================================


class SettingsDocumentResponse(
    StrictModel,
    Generic[SettingsT],
):
    """
    Generic response for document-backed Settings namespaces.

    Example:

        SettingsDocumentResponse[GeneralSettings]
    """

    namespace: str = Field(
        min_length=1,
        max_length=100,
    )

    version: int = Field(
        ge=1,
    )

    settings: SettingsT

    updated_at: datetime

    updated_by: UUID


# ============================================================
# Generic Update Envelope
# ============================================================


class SettingsUpdateRequest(
    StrictModel,
    Generic[SettingsT],
):
    """
    Generic update request using optimistic concurrency.

    expected_version must match the current authoritative
    Settings version. A mismatch should produce HTTP 409.

    If the HTTP API also accepts If-Match, the router should
    reject conflicting values rather than silently choosing
    one.
    """

    expected_version: int = Field(
        ge=1,
    )

    settings: SettingsT


# ============================================================
# Mutation Metadata
# ============================================================


class SettingsMutationMetadata(StrictModel):
    """
    Metadata describing a successful Settings mutation.

    This can be embedded in specialized mutation responses
    such as integration disconnect, client revocation, or
    advanced-settings reset.
    """

    previous_version: int | None = Field(
        default=None,
        ge=1,
    )

    version: int = Field(
        ge=1,
    )

    changed_fields: list[str] = Field(
        default_factory=list,
    )

    updated_at: datetime

    updated_by: UUID

    correlation_id: str = Field(
        min_length=1,
        max_length=255,
    )


# ============================================================
# Common Error Detail
# ============================================================


class SettingsErrorDetail(StrictModel):
    """
    Optional structured detail for errors involving one
    particular field or reference.
    """

    field: str | None = None

    message: str

    code: str | None = None


# ============================================================
# Generic Error Response
# ============================================================


class SettingsErrorResponse(StrictModel):
    """
    Common error envelope for Settings endpoints.

    Do not include credentials, tokens, passwords, private
    keys, signing secrets, or raw sensitive values in details.
    """

    code: str

    message: str

    correlation_id: str | None = None

    details: list[SettingsErrorDetail] = Field(
        default_factory=list,
    )


# ============================================================
# Version Conflict Response
# ============================================================


class SettingsConflictResponse(StrictModel):
    """
    HTTP 409 response for optimistic-concurrency conflicts.
    """

    code: str = Field(
        default="SETTINGS_VERSION_CONFLICT",
    )

    message: str

    namespace: str = Field(
        min_length=1,
        max_length=100,
    )

    expected_version: int = Field(
        ge=1,
    )

    current_version: int | None = Field(
        default=None,
        ge=1,
    )

    correlation_id: str | None = None


# ============================================================
# Validation Error Response
# ============================================================


class SettingsValidationResponse(StrictModel):
    """
    HTTP 400/422-style domain validation response.

    FastAPI/Pydantic request-shape validation may still use
    FastAPI's standard 422 response. This schema is primarily
    for Settings domain rules validated by services.
    """

    code: str = Field(
        default="SETTINGS_VALIDATION_ERROR",
    )

    message: str = Field(
        default="The Settings request is invalid.",
    )

    details: list[SettingsErrorDetail] = Field(
        default_factory=list,
    )

    correlation_id: str | None = None


# ============================================================
# Permission Error Response
# ============================================================


class SettingsPermissionResponse(StrictModel):
    """
    HTTP 403 response for an authenticated principal that
    lacks the required Settings permission.
    """

    code: str = Field(
        default="SETTINGS_PERMISSION_DENIED",
    )

    message: str

    permission: str

    correlation_id: str | None = None


# ============================================================
# Not Found Response
# ============================================================


class SettingsNotFoundResponse(StrictModel):
    """HTTP 404 response for unavailable Settings resources."""

    code: str = Field(
        default="SETTINGS_NOT_FOUND",
    )

    message: str

    resource_type: str

    resource_id: str | None = None

    correlation_id: str | None = None


# ============================================================
# Operation Result
# ============================================================


class SettingsOperationResponse(StrictModel):
    """
    Generic response for Settings commands that do not need
    to return an entire configuration document.

    Examples:

        integration sync requested
        integration disconnected
        notification test sent
        API client disabled
        webhook test queued
        advanced configuration reset
    """

    success: bool = True

    code: str

    message: str

    resource_id: str | None = None

    correlation_id: str | None = None


# ============================================================
# Pagination
# ============================================================


class SettingsPagination(StrictModel):
    """
    Common pagination metadata for resource-oriented Settings
    APIs such as API clients, integrations, webhooks, and
    notification channels.
    """

    limit: int = Field(
        ge=1,
        le=500,
    )

    offset: int = Field(
        ge=0,
    )

    total: int = Field(
        ge=0,
    )


# ============================================================
# Resource List Response
# ============================================================


class SettingsResourceListResponse(StrictModel):
    """
    Generic fallback list response.

    Specialized resource modules can define strongly typed
    generic responses later. This form is useful only when a
    resource contract cannot yet be represented by a typed
    Pydantic model.
    """

    items: list[dict[str, Any]] = Field(
        default_factory=list,
    )

    pagination: SettingsPagination


# ============================================================
# Audit Summary
# ============================================================


class SettingsAuditMetadata(StrictModel):
    """
    Non-sensitive audit metadata that can be returned with
    administrative Settings operations.

    This intentionally contains no before/after secret values.
    """

    event_id: UUID | None = None

    actor_id: UUID

    correlation_id: str = Field(
        min_length=1,
        max_length=255,
    )

    occurred_at: datetime


# ============================================================
# One-Time Secret Metadata
# ============================================================


class OneTimeSecretMetadata(StrictModel):
    """
    Metadata accompanying a newly issued secret.

    The secret value itself should be defined only on the
    specialized response that issues it and must never appear
    in ordinary GET/list responses.
    """

    credential_id: str = Field(
        min_length=1,
        max_length=255,
    )

    fingerprint: str | None = Field(
        default=None,
        max_length=255,
    )

    version: str | None = Field(
        default=None,
        max_length=100,
    )

    created_at: datetime

    expires_at: datetime | None = None

    displayed_once: bool = True
