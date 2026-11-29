"""
OSHA General Settings package.

Public exports for the General Settings domain.
"""

from __future__ import annotations

from .defaults import DEFAULT_GENERAL_SETTINGS
from .defaults import GENERAL_SETTINGS_NAMESPACE
from .router import router
from .schemas import GeneralSettings
from .schemas import GeneralSettingsPreview
from .schemas import GeneralSettingsResponse
from .schemas import UpdateGeneralSettingsRequest
from .service import GeneralSettingsDocument
from .service import GeneralSettingsService


__all__ = [
    "DEFAULT_GENERAL_SETTINGS",
    "GENERAL_SETTINGS_NAMESPACE",
    "GeneralSettings",
    "GeneralSettingsDocument",
    "GeneralSettingsPreview",
    "GeneralSettingsResponse",
    "GeneralSettingsService",
    "UpdateGeneralSettingsRequest",
    "router",
]
