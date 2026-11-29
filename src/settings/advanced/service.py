"""
Application service for OSHA Advanced Settings.

Responsibilities:

- initialize Advanced Settings from server-approved defaults
- validate persisted JSON through AdvancedSettings
- normalize incoming configuration
- validate feature keys against the server-owned catalog
- protect fail-open resilience changes
- protect diagnostic request/response body capture
- calculate restart requirements
- produce safe runtime posture
- update or reset Advanced Settings through SettingsService

Authorization remains at the router boundary. The router passes
explicit capability flags for sensitive changes so this service
can enforce the domain rule without importing a concrete
authentication implementation.

Security boundaries:

- deployment secrets never belong in Advanced Settings
- arbitrary browser-supplied feature keys are rejected
- fail-open changes require an elevated permission
- request/response body capture requires an elevated permission
- managed or read-only feature flags cannot be modified
- reset uses server-approved defaults only
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime
from typing import Any
from uuid import UUID

from pydantic import ValidationError

from ..exceptions import SettingsOperationNotAllowedError
from ..exceptions import SettingsValidationError
from ..repository import SettingsDocument
from ..service import SettingsService

from .defaults import ADVANCED_SETTINGS_NAMESPACE
from .defaults import DEFAULT_ADVANCED_SETTINGS
from .schemas import AdvancedFeatureFlag
from .schemas import AdvancedRuntimePosture
from .schemas import AdvancedRuntimePostureResponse
from .schemas import AdvancedSettings
from .schemas import AdvancedSettingsPreview
from .schemas import AdvancedSettingsResponse
from .schemas import ResetAdvancedSettingsResponse


# ============================================================
# Feature Catalog
# ============================================================


@dataclass(frozen=True, slots=True)
class AdvancedFeatureDefinition:
    """
    Server-owned feature definition.

    A feature key only has meaning when it exists in this
    catalog. The browser cannot create arbitrary executable
    capabilities.
    """

    key: str

    description: str

    default_state: str = "disabled"

    available_states: tuple[
        str,
        ...,
    ] = (
        "disabled",
        "enabled",
    )

    restart_required: bool = False

    managed: bool = False

    read_only: bool = False

    requires_elevated_permission: bool = False


DEFAULT_ADVANCED_FEATURE_DEFINITIONS: tuple[
    AdvancedFeatureDefinition,
    ...,
] = (
    AdvancedFeatureDefinition(
        key="findings.bulk-actions",
        description=(
            "Enable supported bulk actions for security "
            "finding workflows."
        ),
        default_state="enabled",
        available_states=(
            "disabled",
            "enabled",
        ),
        restart_required=False,
    ),

    AdvancedFeatureDefinition(
        key="incidents.automation",
        description=(
            "Enable supported incident automation workflows."
        ),
        default_state="disabled",
        available_states=(
            "disabled",
            "preview",
            "enabled",
        ),
        restart_required=False,
    ),

    AdvancedFeatureDefinition(
        key="integrations.concurrent-sync",
        description=(
            "Allow supported integration synchronization jobs "
            "to run concurrently."
        ),
        default_state="disabled",
        available_states=(
            "disabled",
            "preview",
            "enabled",
        ),
        restart_required=True,
    ),

    AdvancedFeatureDefinition(
        key="search.experimental-index",
        description=(
            "Enable the preview search-index implementation."
        ),
        default_state="disabled",
        available_states=(
            "disabled",
            "preview",
        ),
        restart_required=True,
    ),

    AdvancedFeatureDefinition(
        key="runtime.extended-diagnostics",
        description=(
            "Expose additional redacted runtime diagnostics."
        ),
        default_state="disabled",
        available_states=(
            "disabled",
            "enabled",
        ),
        restart_required=False,
        requires_elevated_permission=True,
    ),
)


class AdvancedFeatureCatalog:
    """
    Immutable server-authoritative Advanced feature catalog.
    """

    def __init__(
        self,
        definitions: tuple[
            AdvancedFeatureDefinition,
            ...,
        ] = DEFAULT_ADVANCED_FEATURE_DEFINITIONS,
    ) -> None:
        index = {
            definition.key:
                definition
            for definition in definitions
        }

        if len(index) != len(
            definitions
        ):
            raise RuntimeError(
                "Advanced feature keys must be unique."
            )

        self._definitions = definitions
        self._index = index


    def list_definitions(
        self,
    ) -> tuple[
        AdvancedFeatureDefinition,
        ...,
    ]:
        """Return all server-owned feature definitions."""

        return self._definitions


    def get_definition(
        self,
        key: str,
    ) -> AdvancedFeatureDefinition | None:
        """Return one feature definition by key."""

        return self._index.get(
            key
        )


    def require_definition(
        self,
        key: str,
    ) -> AdvancedFeatureDefinition:
        """
        Return a feature definition or reject an unknown key.
        """

        definition = self.get_definition(
            key
        )

        if definition is None:
            raise SettingsValidationError(
                field="features",
                message=(
                    "Unknown Advanced Settings feature "
                    f"'{key}'."
                ),
                code=(
                    "ADVANCED_FEATURE_UNKNOWN"
                ),
            )

        return definition


DEFAULT_ADVANCED_FEATURE_CATALOG = (
    AdvancedFeatureCatalog()
)


# ============================================================
# Domain Result
# ============================================================


@dataclass(frozen=True, slots=True)
class AdvancedSettingsDocument:
    """Typed authoritative Advanced Settings document."""

    version: int

    settings: AdvancedSettings

    restart_required: bool

    updated_at: datetime

    updated_by: UUID


# ============================================================
# Service
# ============================================================


class AdvancedSettingsService:
    """
    Domain service for Advanced Settings.

    Parameters
    ----------
    settings_service:
        Shared versioned Settings service.

    feature_catalog:
        Server-authoritative feature definitions.
    """

    def __init__(
        self,
        settings_service: SettingsService,
        *,
        feature_catalog:
            AdvancedFeatureCatalog | None = None,
    ) -> None:
        self._settings_service = settings_service

        self._feature_catalog = (
            feature_catalog
            or DEFAULT_ADVANCED_FEATURE_CATALOG
        )


    # ========================================================
    # Read / Initialize
    # ========================================================

    async def get(
        self,
        *,
        tenant_id: UUID,
        actor_id: UUID,
        correlation_id: str | None = None,
    ) -> AdvancedSettingsResponse:
        """
        Return authoritative Advanced Settings.

        On first access, initialize the namespace with
        server-approved defaults.
        """

        document = (
            await self._settings_service.get_or_create(
                tenant_id=tenant_id,
                actor_id=actor_id,
                namespace=(
                    ADVANCED_SETTINGS_NAMESPACE
                ),
                defaults=(
                    DEFAULT_ADVANCED_SETTINGS
                ),
                correlation_id=correlation_id,
            )
        )

        result = self._to_advanced_document(
            document
        )

        return self._to_response(
            result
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
        settings: AdvancedSettings,
        allow_fail_open: bool = False,
        allow_body_capture: bool = False,
        allow_elevated_features: bool = False,
        correlation_id: str | None = None,
    ) -> AdvancedSettingsResponse:
        """
        Normalize, validate, and persist Advanced Settings.

        Sensitive changes require explicit capability flags
        supplied by the authenticated router boundary.
        """

        current_document = (
            await self._settings_service.get(
                tenant_id=tenant_id,
                namespace=(
                    ADVANCED_SETTINGS_NAMESPACE
                ),
            )
        )

        current = self._validate_stored_settings(
            current_document
        )

        normalized = self._normalize(
            settings
        )

        self._validate_update(
            current=current,
            proposed=normalized,
            allow_fail_open=allow_fail_open,
            allow_body_capture=(
                allow_body_capture
            ),
            allow_elevated_features=(
                allow_elevated_features
            ),
        )

        restart_required = (
            self._calculate_restart_required(
                current=current,
                proposed=normalized,
            )
        )

        document = await self._settings_service.update(
            tenant_id=tenant_id,
            actor_id=actor_id,
            namespace=(
                ADVANCED_SETTINGS_NAMESPACE
            ),
            expected_version=expected_version,
            settings=normalized,
            correlation_id=correlation_id,
        )

        result = self._to_advanced_document(
            document,
            restart_required=(
                restart_required
            ),
        )

        return self._to_response(
            result
        )


    # ========================================================
    # Reset
    # ========================================================

    async def reset(
        self,
        *,
        tenant_id: UUID,
        actor_id: UUID,
        expected_version: int,
        reason: str | None = None,
        correlation_id: str | None = None,
    ) -> ResetAdvancedSettingsResponse:
        """
        Reset Advanced Settings to server-approved defaults.

        The caller must enforce the dedicated reset permission.

        `reason` is intentionally reduced to a boolean in audit
        metadata by the shared routing/application boundary.
        """

        del reason

        current_document = (
            await self._settings_service.get(
                tenant_id=tenant_id,
                namespace=(
                    ADVANCED_SETTINGS_NAMESPACE
                ),
            )
        )

        current = self._validate_stored_settings(
            current_document
        )

        defaults = self._normalize(
            DEFAULT_ADVANCED_SETTINGS
        )

        restart_required = (
            self._calculate_restart_required(
                current=current,
                proposed=defaults,
            )
        )

        document = await self._settings_service.reset(
            tenant_id=tenant_id,
            actor_id=actor_id,
            namespace=(
                ADVANCED_SETTINGS_NAMESPACE
            ),
            expected_version=expected_version,
            defaults=defaults,
            correlation_id=correlation_id,
        )

        result = self._to_advanced_document(
            document,
            restart_required=(
                restart_required
            ),
        )

        return ResetAdvancedSettingsResponse(
            settings=self._to_response(
                result
            ),
            reset=True,
            correlation_id=correlation_id,
        )


    # ========================================================
    # Preview
    # ========================================================

    async def preview(
        self,
        *,
        tenant_id: UUID,
        settings: AdvancedSettings,
        allow_fail_open: bool = False,
        allow_body_capture: bool = False,
        allow_elevated_features: bool = False,
    ) -> AdvancedSettingsPreview:
        """
        Validate and normalize a draft without persisting it.
        """

        current_document = (
            await self._settings_service.get(
                tenant_id=tenant_id,
                namespace=(
                    ADVANCED_SETTINGS_NAMESPACE
                ),
            )
        )

        current = self._validate_stored_settings(
            current_document
        )

        normalized = self._normalize(
            settings
        )

        self._validate_update(
            current=current,
            proposed=normalized,
            allow_fail_open=allow_fail_open,
            allow_body_capture=(
                allow_body_capture
            ),
            allow_elevated_features=(
                allow_elevated_features
            ),
        )

        restart_required = (
            self._calculate_restart_required(
                current=current,
                proposed=normalized,
            )
        )

        warnings = self._build_warnings(
            settings=normalized
        )

        return AdvancedSettingsPreview(
            valid=True,
            settings=normalized,
            restart_required=(
                restart_required
            ),
            warnings=warnings,
        )


    # ========================================================
    # Runtime Posture
    # ========================================================

    async def get_runtime_posture(
        self,
        *,
        tenant_id: UUID,
        actor_id: UUID,
        correlation_id: str | None = None,
    ) -> AdvancedRuntimePostureResponse:
        """
        Return safe effective runtime posture metadata.

        This does not expose environment variables, database
        URLs, queue credentials, cache connection strings, or
        secret-store configuration.
        """

        response = await self.get(
            tenant_id=tenant_id,
            actor_id=actor_id,
            correlation_id=correlation_id,
        )

        settings = response.settings

        enabled_feature_count = sum(
            1
            for feature in settings.features
            if feature.state == "enabled"
        )

        preview_feature_count = sum(
            1
            for feature in settings.features
            if feature.state == "preview"
        )

        maintenance_active = (
            settings.maintenance.mode
            == "maintenance"
        )

        background_jobs_active = (
            settings.background_jobs.mode
            == "enabled"
            and (
                not maintenance_active
                or settings.maintenance
                .allow_background_jobs
            )
        )

        return AdvancedRuntimePostureResponse(
            runtime=AdvancedRuntimePosture(
                maintenance_active=(
                    maintenance_active
                ),
                background_jobs_active=(
                    background_jobs_active
                ),
                cache_active=(
                    settings.cache.mode
                    == "enabled"
                ),
                fail_open_active=(
                    settings.resilience.failure_mode
                    == "fail-open"
                ),
                detailed_telemetry_active=(
                    settings.diagnostics.telemetry_mode
                    == "detailed"
                ),
                restart_required=(
                    response.restart_required
                ),
                enabled_feature_count=(
                    enabled_feature_count
                ),
                preview_feature_count=(
                    preview_feature_count
                ),
            )
        )


    # ========================================================
    # Feature Catalog
    # ========================================================

    def list_available_features(
        self,
    ) -> list[
        AdvancedFeatureFlag
    ]:
        """
        Return the server-owned feature catalog as safe feature
        metadata.

        The catalog's default state is returned. Tenant state
        remains in AdvancedSettings.
        """

        return [
            AdvancedFeatureFlag(
                key=definition.key,
                state=definition.default_state,
                description=(
                    definition.description
                ),
                restart_required=(
                    definition.restart_required
                ),
                managed=definition.managed,
                read_only=definition.read_only,
            )
            for definition
            in self._feature_catalog
            .list_definitions()
        ]


    # ========================================================
    # Normalization
    # ========================================================

    def _normalize(
        self,
        settings: AdvancedSettings,
    ) -> AdvancedSettings:
        """
        Normalize Advanced Settings and enrich feature metadata
        from the server-owned catalog.

        Browser-supplied feature descriptions, management
        state, and restart metadata are ignored in favor of the
        catalog.
        """

        payload = settings.model_dump(
            mode="python"
        )

        normalized_features: list[
            dict[str, Any]
        ] = []

        for feature in settings.features:
            definition = (
                self._feature_catalog
                .require_definition(
                    feature.key
                )
            )

            if (
                feature.state
                not in definition.available_states
            ):
                raise SettingsValidationError(
                    field=(
                        f"features.{feature.key}.state"
                    ),
                    message=(
                        f"Feature '{feature.key}' does "
                        "not support state "
                        f"'{feature.state}'."
                    ),
                    code=(
                        "ADVANCED_FEATURE_STATE_INVALID"
                    ),
                )

            normalized_features.append(
                {
                    "key":
                        definition.key,

                    "state":
                        feature.state,

                    "description":
                        definition.description,

                    "restart_required":
                        definition
                        .restart_required,

                    "managed":
                        definition.managed,

                    "read_only":
                        definition.read_only,
                }
            )

        normalized_features.sort(
            key=lambda item: item["key"]
        )

        payload["features"] = (
            normalized_features
        )

        try:
            return AdvancedSettings.model_validate(
                payload
            )

        except ValidationError as error:
            raise SettingsValidationError(
                field="advanced",
                message=(
                    "Normalized Advanced Settings "
                    "failed validation."
                ),
                code=(
                    "ADVANCED_SETTINGS_INVALID"
                ),
            ) from error


    # ========================================================
    # Update Validation
    # ========================================================

    def _validate_update(
        self,
        *,
        current: AdvancedSettings,
        proposed: AdvancedSettings,
        allow_fail_open: bool,
        allow_body_capture: bool,
        allow_elevated_features: bool,
    ) -> None:
        """Validate sensitive Advanced Settings transitions."""

        self._validate_fail_open(
            current=current,
            proposed=proposed,
            allowed=allow_fail_open,
        )

        self._validate_body_capture(
            current=current,
            proposed=proposed,
            allowed=allow_body_capture,
        )

        self._validate_features(
            current=current,
            proposed=proposed,
            allow_elevated_features=(
                allow_elevated_features
            ),
        )

        self._validate_operational_limits(
            proposed
        )


    @staticmethod
    def _validate_fail_open(
        *,
        current: AdvancedSettings,
        proposed: AdvancedSettings,
        allowed: bool,
    ) -> None:
        """
        Require elevated authorization when entering fail-open.

        Remaining in fail-open also requires the elevated
        capability so an ordinary Advanced Settings update
        cannot silently preserve a dangerous posture.
        """

        proposed_fail_open = (
            proposed.resilience.failure_mode
            == "fail-open"
        )

        if (
            proposed_fail_open
            and not allowed
        ):
            raise SettingsOperationNotAllowedError(
                operation=(
                    "advanced.fail-open.enable"
                ),
                reason=(
                    "Fail-open resilience requires the "
                    "dedicated elevated permission."
                ),
            )

        del current


    @staticmethod
    def _validate_body_capture(
        *,
        current: AdvancedSettings,
        proposed: AdvancedSettings,
        allowed: bool,
    ) -> None:
        """
        Protect request/response body diagnostics.

        Remaining in a body-capture posture also requires the
        elevated capability.
        """

        body_capture_enabled = (
            proposed.diagnostics
            .capture_request_bodies
            or proposed.diagnostics
            .capture_response_bodies
        )

        if (
            body_capture_enabled
            and not allowed
        ):
            raise SettingsOperationNotAllowedError(
                operation=(
                    "advanced.diagnostics.body-capture"
                ),
                reason=(
                    "Diagnostic request or response body "
                    "capture requires the dedicated "
                    "elevated permission."
                ),
            )

        del current


    def _validate_features(
        self,
        *,
        current: AdvancedSettings,
        proposed: AdvancedSettings,
        allow_elevated_features: bool,
    ) -> None:
        """Validate feature transitions and catalog policy."""

        current_by_key = {
            feature.key:
                feature
            for feature
            in current.features
        }

        proposed_by_key = {
            feature.key:
                feature
            for feature
            in proposed.features
        }

        all_keys = (
            set(current_by_key)
            | set(proposed_by_key)
        )

        for key in all_keys:
            definition = (
                self._feature_catalog
                .require_definition(
                    key
                )
            )

            current_feature = (
                current_by_key.get(
                    key
                )
            )

            proposed_feature = (
                proposed_by_key.get(
                    key
                )
            )

            current_state = (
                current_feature.state
                if current_feature
                is not None
                else definition.default_state
            )

            proposed_state = (
                proposed_feature.state
                if proposed_feature
                is not None
                else definition.default_state
            )

            changed = (
                current_state
                != proposed_state
            )

            if not changed:
                continue

            if (
                definition.managed
                or definition.read_only
            ):
                raise SettingsOperationNotAllowedError(
                    operation=(
                        "advanced.feature.update"
                    ),
                    reason=(
                        f"Feature '{key}' is managed "
                        "or read-only."
                    ),
                )

            if (
                definition
                .requires_elevated_permission
                and not allow_elevated_features
            ):
                raise SettingsOperationNotAllowedError(
                    operation=(
                        "advanced.feature.elevated"
                    ),
                    reason=(
                        f"Feature '{key}' requires the "
                        "dedicated elevated permission."
                    ),
                )


    @staticmethod
    def _validate_operational_limits(
        proposed: AdvancedSettings,
    ) -> None:
        """
        Apply conservative platform-level operational limits.

        Schema limits remain broader so trusted deployment
        policy can evolve without redesigning the API.
        """

        if (
            proposed.background_jobs
            .worker_concurrency > 64
        ):
            raise SettingsValidationError(
                field=(
                    "background_jobs."
                    "worker_concurrency"
                ),
                message=(
                    "Tenant-configurable worker "
                    "concurrency cannot exceed 64."
                ),
                code=(
                    "ADVANCED_WORKER_CONCURRENCY_INVALID"
                ),
            )

        if (
            proposed.diagnostics
            .diagnostic_retention_days > 180
        ):
            raise SettingsValidationError(
                field=(
                    "diagnostics."
                    "diagnostic_retention_days"
                ),
                message=(
                    "Tenant-configurable diagnostic "
                    "retention cannot exceed 180 days."
                ),
                code=(
                    "ADVANCED_DIAGNOSTIC_RETENTION_INVALID"
                ),
            )

        if (
            proposed.maintenance.mode
            == "maintenance"
            and not proposed.maintenance
            .allow_health_endpoints
        ):
            raise SettingsOperationNotAllowedError(
                operation=(
                    "advanced.maintenance.update"
                ),
                reason=(
                    "Health endpoints must remain "
                    "available during maintenance."
                ),
            )


    # ========================================================
    # Restart Calculation
    # ========================================================

    def _calculate_restart_required(
        self,
        *,
        current: AdvancedSettings,
        proposed: AdvancedSettings,
    ) -> bool:
        """
        Determine whether the proposed transition requires a
        runtime restart or controlled worker recycle.
        """

        if (
            current.background_jobs
            .worker_concurrency
            != proposed.background_jobs
            .worker_concurrency
        ):
            return True

        if (
            current.background_jobs.mode
            != proposed.background_jobs.mode
        ):
            return True

        if (
            current.diagnostics.log_level
            != proposed.diagnostics.log_level
        ):
            return True

        if (
            current.diagnostics.telemetry_mode
            != proposed.diagnostics.telemetry_mode
        ):
            return True

        if (
            current.diagnostics
            .capture_request_bodies
            != proposed.diagnostics
            .capture_request_bodies
        ):
            return True

        if (
            current.diagnostics
            .capture_response_bodies
            != proposed.diagnostics
            .capture_response_bodies
        ):
            return True

        current_features = {
            feature.key:
                feature.state
            for feature
            in current.features
        }

        proposed_features = {
            feature.key:
                feature.state
            for feature
            in proposed.features
        }

        feature_keys = (
            set(current_features)
            | set(proposed_features)
        )

        for key in feature_keys:
            definition = (
                self._feature_catalog
                .require_definition(
                    key
                )
            )

            if not definition.restart_required:
                continue

            current_state = (
                current_features.get(
                    key,
                    definition.default_state,
                )
            )

            proposed_state = (
                proposed_features.get(
                    key,
                    definition.default_state,
                )
            )

            if current_state != proposed_state:
                return True

        return False


    # ========================================================
    # Warnings
    # ========================================================

    @staticmethod
    def _build_warnings(
        *,
        settings: AdvancedSettings,
    ) -> list[str]:
        warnings: list[str] = []

        if (
            settings.resilience.failure_mode
            == "fail-open"
        ):
            warnings.append(
                "Fail-open resilience may allow operations "
                "to continue when a required dependency or "
                "control cannot be evaluated."
            )

        if (
            settings.diagnostics
            .capture_request_bodies
        ):
            warnings.append(
                "Request-body diagnostics can increase "
                "sensitive-data exposure and storage volume."
            )

        if (
            settings.diagnostics
            .capture_response_bodies
        ):
            warnings.append(
                "Response-body diagnostics can increase "
                "sensitive-data exposure and storage volume."
            )

        if (
            settings.diagnostics.log_level
            == "debug"
        ):
            warnings.append(
                "Debug logging can significantly increase "
                "log volume and operational cost."
            )

        if (
            settings.maintenance.mode
            == "maintenance"
        ):
            warnings.append(
                "Maintenance mode restricts normal platform "
                "availability."
            )

        if (
            settings.background_jobs
            .worker_concurrency > 32
        ):
            warnings.append(
                "Worker concurrency above 32 can increase "
                "database, queue, and provider pressure."
            )

        return warnings


    # ========================================================
    # Persistence Conversion
    # ========================================================

    def _validate_stored_settings(
        self,
        document: SettingsDocument,
    ) -> AdvancedSettings:
        """Validate and normalize persisted Advanced Settings."""

        try:
            settings = AdvancedSettings.model_validate(
                document.document
            )

        except ValidationError as error:
            raise SettingsValidationError(
                field="advanced",
                message=(
                    "Stored Advanced Settings are not "
                    "valid under the current schema."
                ),
                code=(
                    "ADVANCED_SETTINGS_STORAGE_INVALID"
                ),
            ) from error

        return self._normalize(
            settings
        )


    def _to_advanced_document(
        self,
        document: SettingsDocument,
        *,
        restart_required: bool = False,
    ) -> AdvancedSettingsDocument:
        settings = self._validate_stored_settings(
            document
        )

        return AdvancedSettingsDocument(
            version=document.version,
            settings=settings,
            restart_required=(
                restart_required
            ),
            updated_at=document.updated_at,
            updated_by=document.updated_by,
        )


    @staticmethod
    def _to_response(
        document: AdvancedSettingsDocument,
    ) -> AdvancedSettingsResponse:
        return AdvancedSettingsResponse(
            namespace=(
                ADVANCED_SETTINGS_NAMESPACE
            ),
            version=document.version,
            settings=document.settings,
            restart_required=(
                document.restart_required
            ),
            updated_at=document.updated_at,
            updated_by=document.updated_by,
        )
