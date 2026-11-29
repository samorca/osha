"""
OSHA Advanced Settings package.

Public exports for the Advanced Settings domain.

Advanced Settings contain high-impact operational controls,
including:

- diagnostics and telemetry
- cache behavior
- background-job behavior
- resilience policy
- maintenance mode
- server-authoritative feature flags

Sensitive deployment configuration such as credentials,
tokens, database URLs, connection strings, and secret-store
configuration does not belong in this package's editable
settings document.
"""

from __future__ import annotations


# ============================================================
# FastAPI Router
# ============================================================

from .router import router


# ============================================================
# Defaults
# ============================================================

from .defaults import ADVANCED_SETTINGS_NAMESPACE
from .defaults import DEFAULT_ADVANCED_SETTINGS


# ============================================================
# Schemas - Core Types
# ============================================================

from .schemas import BackgroundJobMode
from .schemas import CacheMode
from .schemas import FailureMode
from .schemas import FeatureState
from .schemas import LogLevel
from .schemas import MaintenanceMode
from .schemas import TelemetryMode


# ============================================================
# Schemas - Operational Sections
# ============================================================

from .schemas import AdvancedBackgroundJobSettings
from .schemas import AdvancedCacheSettings
from .schemas import AdvancedDiagnosticsSettings
from .schemas import AdvancedMaintenanceSettings
from .schemas import AdvancedResilienceSettings


# ============================================================
# Schemas - Feature Flags
# ============================================================

from .schemas import AdvancedFeatureFlag


# ============================================================
# Schemas - Settings Document
# ============================================================

from .schemas import AdvancedSettings
from .schemas import AdvancedSettingsPreview
from .schemas import AdvancedSettingsResponse
from .schemas import UpdateAdvancedSettingsRequest


# ============================================================
# Schemas - Reset
# ============================================================

from .schemas import ResetAdvancedSettingsRequest
from .schemas import ResetAdvancedSettingsResponse


# ============================================================
# Schemas - Runtime Posture
# ============================================================

from .schemas import AdvancedRuntimePosture
from .schemas import AdvancedRuntimePostureResponse


# ============================================================
# Feature Catalog
# ============================================================

from .service import AdvancedFeatureCatalog
from .service import AdvancedFeatureDefinition
from .service import DEFAULT_ADVANCED_FEATURE_CATALOG
from .service import DEFAULT_ADVANCED_FEATURE_DEFINITIONS


# ============================================================
# Service
# ============================================================

from .service import AdvancedSettingsDocument
from .service import AdvancedSettingsService


# ============================================================
# Public API
# ============================================================

__all__ = [
    # Router
    "router",

    # Namespace / defaults
    "ADVANCED_SETTINGS_NAMESPACE",
    "DEFAULT_ADVANCED_SETTINGS",

    # Core types
    "LogLevel",
    "TelemetryMode",
    "FailureMode",
    "FeatureState",
    "BackgroundJobMode",
    "CacheMode",
    "MaintenanceMode",

    # Operational sections
    "AdvancedDiagnosticsSettings",
    "AdvancedCacheSettings",
    "AdvancedBackgroundJobSettings",
    "AdvancedResilienceSettings",
    "AdvancedMaintenanceSettings",

    # Features
    "AdvancedFeatureFlag",

    # Settings document
    "AdvancedSettings",
    "UpdateAdvancedSettingsRequest",
    "AdvancedSettingsResponse",
    "AdvancedSettingsPreview",

    # Reset
    "ResetAdvancedSettingsRequest",
    "ResetAdvancedSettingsResponse",

    # Runtime posture
    "AdvancedRuntimePosture",
    "AdvancedRuntimePostureResponse",

    # Server-owned feature catalog
    "AdvancedFeatureDefinition",
    "AdvancedFeatureCatalog",
    "DEFAULT_ADVANCED_FEATURE_DEFINITIONS",
    "DEFAULT_ADVANCED_FEATURE_CATALOG",

    # Service
    "AdvancedSettingsDocument",
    "AdvancedSettingsService",
]
