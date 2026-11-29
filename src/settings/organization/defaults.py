"""
Server-approved defaults for OSHA Organization Settings.

These defaults initialize the editable Organization Settings
document for a tenant that does not yet have one.

Important boundaries:

- tenant_id is server-owned and is not stored here.
- organization_id is server-owned and is not stored here.
- IDs defined here are configuration resource identifiers,
  not database tenant identifiers.
- Every default cross-reference must be internally valid.
"""

from __future__ import annotations

from .schemas import OrganizationSettings


# ============================================================
# Namespace
# ============================================================

ORGANIZATION_SETTINGS_NAMESPACE = "organization"


# ============================================================
# Stable Default Resource IDs
# ============================================================

DEFAULT_PRODUCTION_ENVIRONMENT_ID = (
    "env-production"
)

DEFAULT_PRIMARY_REGION_ID = (
    "region-primary"
)

DEFAULT_PLATFORM_TEAM_ID = (
    "team-platform"
)


# ============================================================
# Default Organization Settings
# ============================================================

DEFAULT_ORGANIZATION_SETTINGS = OrganizationSettings(
    organization_name="Organization",
    organization_slug="organization",
    legal_name="",
    primary_domain="",
    support_email=None,
    security_contact_email=None,

    default_environment_id=(
        DEFAULT_PRODUCTION_ENVIRONMENT_ID
    ),

    default_region_id=(
        DEFAULT_PRIMARY_REGION_ID
    ),

    # --------------------------------------------------------
    # Environments
    # --------------------------------------------------------

    environments=[
        {
            "id": (
                DEFAULT_PRODUCTION_ENVIRONMENT_ID
            ),

            "name": "Production",

            "slug": "production",

            "tier": "production",

            "criticality": "critical",

            "region_ids": [
                DEFAULT_PRIMARY_REGION_ID,
            ],

            "owner_team_id": (
                DEFAULT_PLATFORM_TEAM_ID
            ),

            "enabled": True,
        },

        {
            "id": "env-staging",

            "name": "Staging",

            "slug": "staging",

            "tier": "staging",

            "criticality": "medium",

            "region_ids": [
                DEFAULT_PRIMARY_REGION_ID,
            ],

            "owner_team_id": (
                DEFAULT_PLATFORM_TEAM_ID
            ),

            "enabled": True,
        },

        {
            "id": "env-development",

            "name": "Development",

            "slug": "development",

            "tier": "development",

            "criticality": "low",

            "region_ids": [
                DEFAULT_PRIMARY_REGION_ID,
            ],

            "owner_team_id": (
                DEFAULT_PLATFORM_TEAM_ID
            ),

            "enabled": True,
        },
    ],

    # --------------------------------------------------------
    # Regions
    # --------------------------------------------------------

    regions=[
        {
            "id": (
                DEFAULT_PRIMARY_REGION_ID
            ),

            "name": "Primary Region",

            "code": "primary",

            "provider": None,

            "jurisdiction": None,

            "data_residency": None,

            "enabled": True,
        },
    ],

    # --------------------------------------------------------
    # Teams
    # --------------------------------------------------------

    teams=[
        {
            "id": (
                DEFAULT_PLATFORM_TEAM_ID
            ),

            "name": "Platform",

            "slug": "platform",

            "email": None,

            "escalation_email": None,

            "owner": None,

            "enabled": True,
        },
    ],

    # --------------------------------------------------------
    # Ownership
    # --------------------------------------------------------

    ownership_mappings=[],

    # --------------------------------------------------------
    # Escalation
    # --------------------------------------------------------

    escalation_contacts=[],
)
