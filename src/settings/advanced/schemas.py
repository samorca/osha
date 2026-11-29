"""
Pydantic schemas for OSHA Advanced Settings.

Advanced Settings control platform-wide operational behavior
that does not belong to a more-specific Settings domain.

Examples:

- feature flags
- diagnostics and telemetry
- cache behavior
- background-job behavior
- resilience policy
- maintenance behavior
- experimental functionality

Security boundary:

Advanced Settings must not contain:

- passwords
- API keys
- access tokens
- signing secrets
- private keys
- database credentials
- connection strings
- credential-store values

Dangerous or security-sensitive options must also be enforced
server-side. Hiding a control in the UI is not authorization.
"""

from __future__ import annotations

import re
from datetime import datetime
from typing import Literal
from uuid import UUID

from pydantic import Field
from pydantic import field_validator
from pydantic import model_validator

from ..schemas import StrictModel


# ============================================================
# Core Types
# ============================================================

LogLevel = Literal[
    "error",
    "warning",
    "info",
    "debug",
]


TelemetryMode = Literal[
    "disabled",
    "minimal",
    "standard",
    "detailed",
]


FailureMode = Literal[
    "fail-closed",
    "fail-open",
]


FeatureState = Literal[
    "enabled",
    "disabled",
    "preview",
]


BackgroundJobMode = Literal[
    "enabled",
    "paused",
]


CacheMode = Literal[
    "enabled",
    "disabled",
]


MaintenanceMode = Literal[
    "normal",
    "maintenance",
]


# ============================================================
# Diagnostics
# ============================================================


class AdvancedDiagnosticsSettings(
    StrictModel
):
    """
    Diagnostic and telemetry configuration.

    Detailed telemetry may increase operational visibility but
    must still pass through the application's redaction and
    data-classification pipeline.
    """

    log_level: LogLevel = "info"

    telemetry_mode: TelemetryMode = "standard"

    include_request_ids: bool = True

    include_correlation_ids: bool = True

    include_timing_metadata: bool = True

    capture_request_bodies: bool = False

    capture_response_bodies: bool = False

    diagnostic_retention_days: int = Field(
        default=30,
        ge=1,
        le=365,
    )


# ============================================================
# Cache
# ============================================================


class AdvancedCacheSettings(
    StrictModel
):
    """Application cache behavior."""

    mode: CacheMode = "enabled"

    default_ttl_seconds: int = Field(
        default=300,
        ge=0,
        le=86_400,
    )

    settings_cache_ttl_seconds: int = Field(
        default=60,
        ge=0,
        le=3600,
    )

    stale_while_revalidate_seconds: int = Field(
        default=30,
        ge=0,
        le=3600,
    )


    @model_validator(mode="after")
    def validate_cache(
        self,
    ) -> "AdvancedCacheSettings":
        if (
            self.mode == "disabled"
            and (
                self.default_ttl_seconds != 0
                or self.settings_cache_ttl_seconds != 0
                or self.stale_while_revalidate_seconds != 0
            )
        ):
            raise ValueError(
                "Disabled caching requires all cache "
                "TTL values to be 0."
            )

        return self


# ============================================================
# Background Jobs
# ============================================================


class AdvancedBackgroundJobSettings(
    StrictModel
):
    """Background-work execution configuration."""

    mode: BackgroundJobMode = "enabled"

    worker_concurrency: int = Field(
        default=4,
        ge=1,
        le=128,
    )

    maximum_retries: int = Field(
        default=5,
        ge=0,
        le=20,
    )

    retry_base_delay_seconds: int = Field(
        default=5,
        ge=1,
        le=3600,
    )

    retry_maximum_delay_seconds: int = Field(
        default=300,
        ge=1,
        le=86_400,
    )

    job_timeout_seconds: int = Field(
        default=900,
        ge=1,
        le=86_400,
    )


    @model_validator(mode="after")
    def validate_retry_delays(
        self,
    ) -> "AdvancedBackgroundJobSettings":
        if (
            self.retry_maximum_delay_seconds
            < self.retry_base_delay_seconds
        ):
            raise ValueError(
                "retry_maximum_delay_seconds must be "
                "at least retry_base_delay_seconds."
            )

        return self


# ============================================================
# Resilience
# ============================================================


class AdvancedResilienceSettings(
    StrictModel
):
    """
    Failure and circuit-breaker policy.

    failure_mode=fail-open is security-sensitive and should
    require SettingsPermissions.ADVANCED_FAIL_OPEN in addition
    to normal Advanced Settings write permission.
    """

    failure_mode: FailureMode = "fail-closed"

    circuit_breaker_enabled: bool = True

    circuit_breaker_failure_threshold: int = Field(
        default=5,
        ge=1,
        le=1000,
    )

    circuit_breaker_recovery_seconds: int = Field(
        default=60,
        ge=1,
        le=86_400,
    )

    dependency_timeout_seconds: int = Field(
        default=15,
        ge=1,
        le=300,
    )

    health_check_interval_seconds: int = Field(
        default=30,
        ge=5,
        le=3600,
    )


# ============================================================
# Maintenance
# ============================================================


class AdvancedMaintenanceSettings(
    StrictModel
):
    """Administrative maintenance behavior."""

    mode: MaintenanceMode = "normal"

    message: str | None = Field(
        default=None,
        max_length=1000,
    )

    allow_read_only_access: bool = True

    allow_health_endpoints: bool = True

    allow_background_jobs: bool = False


    @model_validator(mode="after")
    def validate_maintenance(
        self,
    ) -> "AdvancedMaintenanceSettings":
        if (
            self.mode == "maintenance"
            and not self.message
        ):
            raise ValueError(
                "Maintenance mode requires an operator "
                "message."
            )

        return self


# ============================================================
# Feature Flag
# ============================================================

FEATURE_KEY_PATTERN = re.compile(
    r"^[a-z][a-z0-9]*(?:[._-][a-z0-9]+)*$"
)


class AdvancedFeatureFlag(
    StrictModel
):
    """
    Tenant-visible advanced feature configuration.

    The backend still owns the complete feature catalog. The
    browser cannot create arbitrary executable capabilities.
    """

    key: str = Field(
        min_length=1,
        max_length=150,
    )

    state: FeatureState

    description: str | None = Field(
        default=None,
        max_length=1000,
    )

    restart_required: bool = False

    managed: bool = False

    read_only: bool = False


    @field_validator("key")
    @classmethod
    def validate_key(
        cls,
        value: str,
    ) -> str:
        normalized = (
            value.strip()
            .lower()
        )

        if not FEATURE_KEY_PATTERN.fullmatch(
            normalized
        ):
            raise ValueError(
                "Feature key contains unsupported "
                "characters."
            )

        return normalized


# ============================================================
# Advanced Settings Document
# ============================================================


class AdvancedSettings(
    StrictModel
):
    """
    Authoritative editable Advanced Settings document.

    Highly sensitive deployment settings, including database
    URLs and credential-store configuration, do not belong in
    this model.
    """

    diagnostics: AdvancedDiagnosticsSettings = Field(
        default_factory=AdvancedDiagnosticsSettings,
    )

    cache: AdvancedCacheSettings = Field(
        default_factory=AdvancedCacheSettings,
    )

    background_jobs: AdvancedBackgroundJobSettings = Field(
        default_factory=AdvancedBackgroundJobSettings,
    )

    resilience: AdvancedResilienceSettings = Field(
        default_factory=AdvancedResilienceSettings,
    )

    maintenance: AdvancedMaintenanceSettings = Field(
        default_factory=AdvancedMaintenanceSettings,
    )

    features: list[
        AdvancedFeatureFlag
    ] = Field(
        default_factory=list,
        max_length=500,
    )


    @field_validator("features")
    @classmethod
    def validate_unique_features(
        cls,
        value: list[
            AdvancedFeatureFlag
        ],
    ) -> list[
        AdvancedFeatureFlag
    ]:
        keys = [
            feature.key
            for feature in value
        ]

        if len(keys) != len(
            set(keys)
        ):
            raise ValueError(
                "Advanced feature keys must be unique."
            )

        return value


    @model_validator(mode="after")
    def validate_security_relationships(
        self,
    ) -> "AdvancedSettings":
        """
        Apply baseline cross-setting safety rules.

        Stronger deployment policy belongs in the service.
        """

        if (
            self.diagnostics.capture_request_bodies
            or self.diagnostics.capture_response_bodies
        ):
            if (
                self.diagnostics.telemetry_mode
                != "detailed"
            ):
                raise ValueError(
                    "Request or response body capture "
                    "requires detailed telemetry mode."
                )

        if (
            self.maintenance.mode
            == "maintenance"
            and self.background_jobs.mode
            == "enabled"
            and not self.maintenance
            .allow_background_jobs
        ):
            #
            # This is valid configuration. Maintenance policy
            # overrides normal job mode while maintenance is
            # active.
            #
            pass

        return self


# ============================================================
# Update Request
# ============================================================


class UpdateAdvancedSettingsRequest(
    StrictModel
):
    """Versioned Advanced Settings update."""

    expected_version: int = Field(
        ge=1,
    )

    settings: AdvancedSettings


# ============================================================
# Response
# ============================================================


class AdvancedSettingsResponse(
    StrictModel
):
    """Authoritative Advanced Settings response."""

    namespace: Literal[
        "advanced"
    ] = "advanced"

    version: int = Field(
        ge=1,
    )

    settings: AdvancedSettings

    restart_required: bool = False

    updated_at: datetime

    updated_by: UUID


# ============================================================
# Reset
# ============================================================


class ResetAdvancedSettingsRequest(
    StrictModel
):
    """
    Explicit destructive reset request.

    Reset returns the namespace to server-approved defaults.
    """

    expected_version: int = Field(
        ge=1,
    )

    reason: str | None = Field(
        default=None,
        max_length=1000,
    )


class ResetAdvancedSettingsResponse(
    StrictModel
):
    settings: AdvancedSettingsResponse

    reset: bool = True

    correlation_id: str | None = None


# ============================================================
# Validation / Preview
# ============================================================


class AdvancedSettingsPreview(
    StrictModel
):
    """Normalized preview before persistence."""

    valid: bool = True

    settings: AdvancedSettings

    restart_required: bool = False

    warnings: list[str] = Field(
        default_factory=list,
    )


# ============================================================
# Effective Runtime Posture
# ============================================================


class AdvancedRuntimePosture(
    StrictModel
):
    """
    Safe runtime posture metadata for the Advanced Settings UI.

    No process environment variables, database URLs, tokens,
    keys, or credentials belong here.
    """

    maintenance_active: bool

    background_jobs_active: bool

    cache_active: bool

    fail_open_active: bool

    detailed_telemetry_active: bool

    restart_required: bool = False

    enabled_feature_count: int = Field(
        default=0,
        ge=0,
    )

    preview_feature_count: int = Field(
        default=0,
        ge=0,
    )


class AdvancedRuntimePostureResponse(
    StrictModel
):
    runtime: AdvancedRuntimePosture
