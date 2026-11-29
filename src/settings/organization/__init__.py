"""
OSHA Organization Settings package.

Public exports for the Organization Settings domain.
"""

from __future__ import annotations

from .defaults import DEFAULT_ORGANIZATION_SETTINGS
from .defaults import DEFAULT_PLATFORM_TEAM_ID
from .defaults import DEFAULT_PRIMARY_REGION_ID
from .defaults import DEFAULT_PRODUCTION_ENVIRONMENT_ID
from .defaults import ORGANIZATION_SETTINGS_NAMESPACE

from .router import router

from .schemas import EscalationContact
from .schemas import EscalationSeverity
from .schemas import EnvironmentCriticality
from .schemas import EnvironmentTier
from .schemas import OrganizationEnvironment
from .schemas import OrganizationRegion
from .schemas import OrganizationSettings
from .schemas import OrganizationSettingsResponse
from .schemas import OrganizationTeam
from .schemas import OwnershipMapping
from .schemas import UpdateOrganizationSettingsRequest

from .service import OrganizationSettingsDocument
from .service import OrganizationSettingsService


__all__ = [
    # Namespace / defaults
    "ORGANIZATION_SETTINGS_NAMESPACE",
    "DEFAULT_ORGANIZATION_SETTINGS",
    "DEFAULT_PRODUCTION_ENVIRONMENT_ID",
    "DEFAULT_PRIMARY_REGION_ID",
    "DEFAULT_PLATFORM_TEAM_ID",

    # Schemas
    "EnvironmentTier",
    "EnvironmentCriticality",
    "EscalationSeverity",
    "OrganizationEnvironment",
    "OrganizationRegion",
    "OrganizationTeam",
    "OwnershipMapping",
    "EscalationContact",
    "OrganizationSettings",
    "UpdateOrganizationSettingsRequest",
    "OrganizationSettingsResponse",

    # Service
    "OrganizationSettingsDocument",
    "OrganizationSettingsService",

    # FastAPI router
    "router",
]
