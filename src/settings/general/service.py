"""
Application service for OSHA General Settings.

This layer adapts the generic versioned SettingsService to the
General Settings domain.

Responsibilities:

- initialize General Settings from server-approved defaults
- validate persisted JSON through GeneralSettings
- normalize incoming configuration
- perform General-specific domain validation
- delegate versioned persistence and audit coordination to
  SettingsService

Authorization belongs at the router/auth dependency boundary.
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime
from uuid import UUID

from pydantic import ValidationError

from ..exceptions import SettingsValidationError
from ..repository import SettingsDocument
from ..service import SettingsService
from .defaults import DEFAULT_GENERAL_SETTINGS
from .defaults import GENERAL_SETTINGS_NAMESPACE
from .schemas import GeneralSettings


# ============================================================
# Domain Result
# ============================================================


@dataclass(frozen=True, slots=True)
class GeneralSettingsDocument:
    """
    Typed representation of the authoritative General Settings
    document returned by the GeneralSettingsService.
    """

    version: int
    settings: GeneralSettings
    updated_at: datetime
    updated_by: UUID


# ============================================================
# Service
# ============================================================


class GeneralSettingsService:
    """
    Domain service for General Settings.

    This wraps SettingsService so routers do not need to know
    about generic namespace handling or raw JSON documents.
    """

    def __init__(
        self,
        settings_service: SettingsService,
    ) -> None:
        self._settings_service = settings_service


    # ========================================================
    # Read / Initialize
    # ========================================================

    async def get(
        self,
        *,
        tenant_id: UUID,
        actor_id: UUID,
        correlation_id: str | None = None,
    ) -> GeneralSettingsDocument:
        """
        Return authoritative General Settings.

        On first access, initialize the namespace using the
        server-approved defaults.
        """

        document = await self._settings_service.get_or_create(
            tenant_id=tenant_id,
            actor_id=actor_id,
            namespace=GENERAL_SETTINGS_NAMESPACE,
            defaults=DEFAULT_GENERAL_SETTINGS,
            correlation_id=correlation_id,
        )

        return self._to_general_document(
            document
        )


    # ========================================================
    # Update
    # ========================================================

    async def update(
        self,
        *,
        tenant_id: UUID,
        actor_id: UUID,
        expected_version: int,
        settings: GeneralSettings,
        correlation_id: str | None = None,
    ) -> GeneralSettingsDocument:
        """
        Validate, normalize, and persist General Settings.

        The generic SettingsService performs:

            optimistic concurrency
            version increment
            persistence
            audit coordination
            transaction commit / rollback
        """

        normalized = self._normalize(
            settings
        )

        self._validate_domain_rules(
            normalized
        )

        document = await self._settings_service.update(
            tenant_id=tenant_id,
            actor_id=actor_id,
            namespace=GENERAL_SETTINGS_NAMESPACE,
            expected_version=expected_version,
            settings=normalized,
            correlation_id=correlation_id,
        )

        return self._to_general_document(
            document
        )


    # ========================================================
    # Validation / Preview
    # ========================================================

    def preview(
        self,
        settings: GeneralSettings,
    ) -> GeneralSettings:
        """
        Validate and normalize General Settings without
        persisting them.

        This is useful if a preview endpoint is added later.
        """

        normalized = self._normalize(
            settings
        )

        self._validate_domain_rules(
            normalized
        )

        return normalized


    # ========================================================
    # Normalization
    # ========================================================

    @staticmethod
    def _normalize(
        settings: GeneralSettings,
    ) -> GeneralSettings:
        """
        Return a normalized copy of General Settings.

        Pydantic already strips surrounding whitespace through
        StrictModel. This method applies normalization where
        casing has stable semantics.

        We deliberately do NOT lowercase user-facing labels
        such as console_name or environment_label.
        """

        payload = settings.model_dump(
            mode="python"
        )

        support_email = payload.get(
            "support_email"
        )

        if support_email is not None:
            support_email = str(
                support_email
            ).strip().lower()

            if not support_email:
                support_email = None

        payload["support_email"] = (
            support_email
        )

        payload["default_environment"] = (
            payload["default_environment"]
            .strip()
        )

        payload["default_region"] = (
            payload["default_region"]
            .strip()
        )

        try:
            return GeneralSettings.model_validate(
                payload
            )

        except ValidationError as error:
            # Normally impossible because the incoming object
            # is already GeneralSettings. Keep this boundary
            # defensive because normalization can evolve.
            raise SettingsValidationError(
                field="settings",
                message=(
                    "Normalized General Settings "
                    "failed validation."
                ),
                code=(
                    "GENERAL_SETTINGS_INVALID"
                ),
            ) from error


    # ========================================================
    # Domain Validation
    # ========================================================

    @staticmethod
    def _validate_domain_rules(
        settings: GeneralSettings,
    ) -> None:
        """
        Validate relationships that involve more than one
        General Settings field.
        """

        if (
            settings.refresh_interval_seconds
            != 0
            and settings.refresh_interval_seconds
            < 30
        ):
            raise SettingsValidationError(
                field=(
                    "refresh_interval_seconds"
                ),
                message=(
                    "Automatic refresh must be disabled "
                    "with 0 or use an interval of at "
                    "least 30 seconds."
                ),
                code=(
                    "GENERAL_REFRESH_INTERVAL_INVALID"
                ),
            )

        #
        # Keep this validation intentionally conservative.
        # Actual environment/region existence belongs in the
        # Organization domain, not General Settings.
        #
        if (
            len(
                settings.default_environment
            )
            > 80
        ):
            raise SettingsValidationError(
                field="default_environment",
                message=(
                    "Default environment is too long."
                ),
                code=(
                    "GENERAL_DEFAULT_ENVIRONMENT_INVALID"
                ),
            )


    # ========================================================
    # Persistence Conversion
    # ========================================================

    @staticmethod
    def _to_general_document(
        document: SettingsDocument,
    ) -> GeneralSettingsDocument:
        """
        Validate persisted JSON before returning it.

        This prevents malformed or legacy-invalid JSON stored
        in PostgreSQL from bypassing the current domain schema.
        """

        try:
            settings = (
                GeneralSettings.model_validate(
                    document.document
                )
            )

        except ValidationError as error:
            raise SettingsValidationError(
                field="general",
                message=(
                    "Stored General Settings are not "
                    "valid under the current schema."
                ),
                code=(
                    "GENERAL_SETTINGS_STORAGE_INVALID"
                ),
            ) from error


        return GeneralSettingsDocument(
            version=document.version,
            settings=settings,
            updated_at=document.updated_at,
            updated_by=document.updated_by,
        )
