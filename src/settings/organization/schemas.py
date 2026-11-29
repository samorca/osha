"""
Pydantic schemas for OSHA Organization Settings.

Organization Settings define the tenant's operational
structure:

- organization profile
- environments
- infrastructure/cloud regions
- teams
- resource ownership mappings
- escalation contacts

Server-owned tenant and organization identifiers are exposed
in responses but must not be accepted as editable fields in
the update payload.
"""

from __future__ import annotations

import re
from datetime import datetime
from typing import Literal
from uuid import UUID

from pydantic import EmailStr
from pydantic import Field
from pydantic import field_validator
from pydantic import model_validator

from ..schemas import StrictModel


# ============================================================
# Types
# ============================================================

EnvironmentTier = Literal[
    "production",
    "staging",
    "development",
    "test",
    "sandbox",
]


EnvironmentCriticality = Literal[
    "critical",
    "high",
    "medium",
    "low",
]


EscalationSeverity = Literal[
    "critical",
    "high",
    "medium",
]


# ============================================================
# Validation Patterns
# ============================================================

SLUG_PATTERN = re.compile(
    r"^[a-z0-9]+(?:-[a-z0-9]+)*$"
)

REGION_CODE_PATTERN = re.compile(
    r"^[A-Za-z0-9][A-Za-z0-9._-]{0,99}$"
)

DOMAIN_PATTERN = re.compile(
    r"^(?=.{1,253}$)"
    r"(?:[A-Za-z0-9]"
    r"(?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.)+"
    r"[A-Za-z]{2,63}$"
)


# ============================================================
# Environment
# ============================================================


class OrganizationEnvironment(StrictModel):
    """
    Operational environment definition.

    IDs are stable references used by ownership, routing,
    findings, and resource metadata.
    """

    id: str = Field(
        min_length=1,
        max_length=100,
    )

    name: str = Field(
        min_length=1,
        max_length=100,
    )

    slug: str = Field(
        min_length=1,
        max_length=80,
    )

    tier: EnvironmentTier

    criticality: EnvironmentCriticality

    region_ids: list[str] = Field(
        default_factory=list,
        max_length=100,
    )

    owner_team_id: str | None = Field(
        default=None,
        max_length=100,
    )

    enabled: bool = True


    @field_validator("slug")
    @classmethod
    def validate_slug(
        cls,
        value: str,
    ) -> str:
        value = value.lower()

        if not SLUG_PATTERN.fullmatch(
            value
        ):
            raise ValueError(
                "Environment slug must contain only "
                "lowercase letters, numbers, and single "
                "hyphens."
            )

        return value


    @field_validator("region_ids")
    @classmethod
    def validate_region_ids(
        cls,
        value: list[str],
    ) -> list[str]:
        if len(value) != len(set(value)):
            raise ValueError(
                "Environment region_ids must be unique."
            )

        return value


# ============================================================
# Region
# ============================================================


class OrganizationRegion(StrictModel):
    """Infrastructure or cloud region metadata."""

    id: str = Field(
        min_length=1,
        max_length=100,
    )

    name: str = Field(
        min_length=1,
        max_length=120,
    )

    code: str = Field(
        min_length=1,
        max_length=100,
    )

    provider: str | None = Field(
        default=None,
        max_length=120,
    )

    jurisdiction: str | None = Field(
        default=None,
        max_length=160,
    )

    data_residency: str | None = Field(
        default=None,
        max_length=160,
    )

    enabled: bool = True


    @field_validator("code")
    @classmethod
    def validate_code(
        cls,
        value: str,
    ) -> str:
        if not REGION_CODE_PATTERN.fullmatch(
            value
        ):
            raise ValueError(
                "Region code contains unsupported characters."
            )

        return value


# ============================================================
# Team
# ============================================================


class OrganizationTeam(StrictModel):
    """Operational ownership team."""

    id: str = Field(
        min_length=1,
        max_length=100,
    )

    name: str = Field(
        min_length=1,
        max_length=120,
    )

    slug: str = Field(
        min_length=1,
        max_length=80,
    )

    email: EmailStr | None = None

    escalation_email: EmailStr | None = None

    owner: str | None = Field(
        default=None,
        max_length=160,
    )

    enabled: bool = True


    @field_validator("slug")
    @classmethod
    def validate_slug(
        cls,
        value: str,
    ) -> str:
        value = value.lower()

        if not SLUG_PATTERN.fullmatch(
            value
        ):
            raise ValueError(
                "Team slug must contain only lowercase "
                "letters, numbers, and single hyphens."
            )

        return value


# ============================================================
# Ownership Mapping
# ============================================================


class OwnershipMapping(StrictModel):
    """
    Maps a resource pattern/type/environment to an owning
    organization team.
    """

    id: str = Field(
        min_length=1,
        max_length=100,
    )

    resource_pattern: str = Field(
        min_length=1,
        max_length=500,
    )

    resource_type: str = Field(
        min_length=1,
        max_length=100,
    )

    environment: str | None = Field(
        default=None,
        max_length=100,
    )

    team_id: str = Field(
        min_length=1,
        max_length=100,
    )

    priority: int = Field(
        ge=0,
        le=1_000_000,
    )

    enabled: bool = True


# ============================================================
# Escalation Contact
# ============================================================


class EscalationContact(StrictModel):
    """Administrative escalation contact metadata."""

    id: str = Field(
        min_length=1,
        max_length=100,
    )

    name: str = Field(
        min_length=1,
        max_length=160,
    )

    role: str = Field(
        min_length=1,
        max_length=160,
    )

    email: EmailStr

    team_id: str | None = Field(
        default=None,
        max_length=100,
    )

    severity: EscalationSeverity

    enabled: bool = True


# ============================================================
# Editable Organization Settings
# ============================================================


class OrganizationSettings(StrictModel):
    """
    Editable Organization configuration.

    organization_id and tenant_id are deliberately omitted.
    Those identifiers are controlled by the server.
    """

    organization_name: str = Field(
        min_length=1,
        max_length=100,
    )

    organization_slug: str = Field(
        min_length=1,
        max_length=80,
    )

    legal_name: str = Field(
        default="",
        max_length=160,
    )

    primary_domain: str = Field(
        default="",
        max_length=253,
    )

    support_email: EmailStr | None = None

    security_contact_email: EmailStr | None = None

    default_environment_id: str = Field(
        min_length=1,
        max_length=100,
    )

    default_region_id: str = Field(
        min_length=1,
        max_length=100,
    )

    environments: list[
        OrganizationEnvironment
    ] = Field(
        default_factory=list,
        max_length=500,
    )

    regions: list[
        OrganizationRegion
    ] = Field(
        default_factory=list,
        max_length=500,
    )

    teams: list[
        OrganizationTeam
    ] = Field(
        default_factory=list,
        max_length=1000,
    )

    ownership_mappings: list[
        OwnershipMapping
    ] = Field(
        default_factory=list,
        max_length=10_000,
    )

    escalation_contacts: list[
        EscalationContact
    ] = Field(
        default_factory=list,
        max_length=1000,
    )


    # ========================================================
    # Field Validators
    # ========================================================

    @field_validator(
        "organization_slug",
    )
    @classmethod
    def validate_organization_slug(
        cls,
        value: str,
    ) -> str:
        value = value.lower()

        if not SLUG_PATTERN.fullmatch(
            value
        ):
            raise ValueError(
                "Organization slug must contain only "
                "lowercase letters, numbers, and single "
                "hyphens."
            )

        return value


    @field_validator(
        "primary_domain",
    )
    @classmethod
    def validate_primary_domain(
        cls,
        value: str,
    ) -> str:
        value = value.lower().strip()

        if not value:
            return ""


        if "://" in value:
            raise ValueError(
                "Primary domain must not include a URL scheme."
            )


        if "/" in value:
            raise ValueError(
                "Primary domain must not include a path."
            )


        if not DOMAIN_PATTERN.fullmatch(
            value
        ):
            raise ValueError(
                "Primary domain must be a valid DNS domain."
            )


        return value


    # ========================================================
    # Cross-Reference Validation
    # ========================================================

    @model_validator(mode="after")
    def validate_relationships(
        self,
    ) -> "OrganizationSettings":
        environment_ids = {
            item.id
            for item in self.environments
        }

        region_ids = {
            item.id
            for item in self.regions
        }

        team_ids = {
            item.id
            for item in self.teams
        }


        # ----------------------------------------------------
        # Duplicate IDs / Slugs
        # ----------------------------------------------------

        if (
            len(environment_ids)
            != len(self.environments)
        ):
            raise ValueError(
                "Environment IDs must be unique."
            )


        if (
            len(region_ids)
            != len(self.regions)
        ):
            raise ValueError(
                "Region IDs must be unique."
            )


        if (
            len(team_ids)
            != len(self.teams)
        ):
            raise ValueError(
                "Team IDs must be unique."
            )


        environment_slugs = [
            item.slug
            for item in self.environments
        ]

        if (
            len(environment_slugs)
            != len(set(environment_slugs))
        ):
            raise ValueError(
                "Environment slugs must be unique."
            )


        team_slugs = [
            item.slug
            for item in self.teams
        ]

        if (
            len(team_slugs)
            != len(set(team_slugs))
        ):
            raise ValueError(
                "Team slugs must be unique."
            )


        region_codes = [
            item.code.lower()
            for item in self.regions
        ]

        if (
            len(region_codes)
            != len(set(region_codes))
        ):
            raise ValueError(
                "Region codes must be unique."
            )


        mapping_ids = [
            item.id
            for item in self.ownership_mappings
        ]

        if (
            len(mapping_ids)
            != len(set(mapping_ids))
        ):
            raise ValueError(
                "Ownership mapping IDs must be unique."
            )


        contact_ids = [
            item.id
            for item in self.escalation_contacts
        ]

        if (
            len(contact_ids)
            != len(set(contact_ids))
        ):
            raise ValueError(
                "Escalation contact IDs must be unique."
            )


        # ----------------------------------------------------
        # Defaults
        # ----------------------------------------------------

        if (
            self.default_environment_id
            not in environment_ids
        ):
            raise ValueError(
                "default_environment_id must reference "
                "an existing environment."
            )


        if (
            self.default_region_id
            not in region_ids
        ):
            raise ValueError(
                "default_region_id must reference "
                "an existing region."
            )


        # ----------------------------------------------------
        # Environment References
        # ----------------------------------------------------

        for environment in self.environments:
            if (
                environment.owner_team_id
                is not None
                and environment.owner_team_id
                not in team_ids
            ):
                raise ValueError(
                    f"Environment '{environment.id}' "
                    "references an unknown owner team."
                )


            unknown_regions = (
                set(environment.region_ids)
                - region_ids
            )


            if unknown_regions:
                raise ValueError(
                    f"Environment '{environment.id}' "
                    "references unknown region(s): "
                    + ", ".join(
                        sorted(
                            unknown_regions
                        )
                    )
                )


        # ----------------------------------------------------
        # Ownership References
        # ----------------------------------------------------

        for mapping in self.ownership_mappings:
            if (
                mapping.team_id
                not in team_ids
            ):
                raise ValueError(
                    f"Ownership mapping '{mapping.id}' "
                    "references an unknown team."
                )


            if (
                mapping.environment
                is not None
                and mapping.environment
                not in environment_ids
                and mapping.environment
                not in environment_slugs
            ):
                raise ValueError(
                    f"Ownership mapping '{mapping.id}' "
                    "references an unknown environment."
                )


        # ----------------------------------------------------
        # Escalation References
        # ----------------------------------------------------

        for contact in self.escalation_contacts:
            if (
                contact.team_id
                is not None
                and contact.team_id
                not in team_ids
            ):
                raise ValueError(
                    f"Escalation contact '{contact.id}' "
                    "references an unknown team."
                )


        return self


# ============================================================
# Update Request
# ============================================================


class UpdateOrganizationSettingsRequest(
    StrictModel
):
    """Versioned Organization Settings update."""

    expected_version: int = Field(
        ge=1,
    )

    settings: OrganizationSettings


# ============================================================
# Response
# ============================================================


class OrganizationSettingsResponse(
    StrictModel
):
    """
    Authoritative Organization response.

    Server-controlled tenant and organization IDs are included
    here instead of in the editable OrganizationSettings
    document.
    """

    namespace: Literal[
        "organization"
    ] = "organization"

    version: int = Field(
        ge=1,
    )

    tenant_id: UUID

    organization_id: UUID

    settings: OrganizationSettings

    updated_at: datetime

    updated_by: UUID
