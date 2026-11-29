"""
Application service for OSHA Organization Settings.

This layer adapts the generic SettingsService to the
Organization domain.

Responsibilities:

- initialize Organization Settings from server defaults
- validate stored JSON through OrganizationSettings
- normalize editable organization metadata
- enforce organization-wide relationship rules
- prevent active resources from depending on disabled
  resources
- delegate versioning, persistence, concurrency, audit, and
  transactions to SettingsService

Tenant and organization identities remain server-owned and
are never accepted from the editable settings document.
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime
from uuid import UUID

from pydantic import ValidationError

from ..exceptions import SettingsValidationError
from ..repository import SettingsDocument
from ..service import SettingsService
from .defaults import DEFAULT_ORGANIZATION_SETTINGS
from .defaults import ORGANIZATION_SETTINGS_NAMESPACE
from .schemas import OrganizationSettings


# ============================================================
# Domain Result
# ============================================================


@dataclass(
    frozen=True,
    slots=True,
)
class OrganizationSettingsDocument:
    """
    Typed authoritative Organization Settings document.

    tenant_id comes from the persistence/authentication
    boundary.

    organization_id is intentionally not manufactured here.
    The router/service integrating your authoritative
    organization store should supply it separately.
    """

    tenant_id: UUID

    version: int

    settings: OrganizationSettings

    updated_at: datetime

    updated_by: UUID


# ============================================================
# Service
# ============================================================


class OrganizationSettingsService:
    """
    Domain service for Organization Settings.

    OrganizationSettings already performs structural
    cross-reference validation with Pydantic.

    This service adds operational rules that depend on enabled
    state and normalization semantics.
    """

    def __init__(
        self,
        settings_service: SettingsService,
    ) -> None:
        self._settings_service = (
            settings_service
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
    ) -> OrganizationSettingsDocument:
        """
        Return authoritative Organization Settings.

        On first access, initialize the namespace using the
        server-approved Organization defaults.
        """

        document = (
            await self._settings_service.get_or_create(
                tenant_id=tenant_id,
                actor_id=actor_id,
                namespace=(
                    ORGANIZATION_SETTINGS_NAMESPACE
                ),
                defaults=(
                    DEFAULT_ORGANIZATION_SETTINGS
                ),
                correlation_id=correlation_id,
            )
        )


        return self._to_organization_document(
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
        settings: OrganizationSettings,
        correlation_id: str | None = None,
    ) -> OrganizationSettingsDocument:
        """
        Normalize, validate, and persist Organization Settings.

        Optimistic concurrency and the database transaction are
        handled by the shared SettingsService.
        """

        normalized = self._normalize(
            settings
        )


        self._validate_domain_rules(
            normalized
        )


        document = (
            await self._settings_service.update(
                tenant_id=tenant_id,
                actor_id=actor_id,
                namespace=(
                    ORGANIZATION_SETTINGS_NAMESPACE
                ),
                expected_version=(
                    expected_version
                ),
                settings=normalized,
                correlation_id=correlation_id,
            )
        )


        return self._to_organization_document(
            document
        )


    # ========================================================
    # Preview
    # ========================================================

    def preview(
        self,
        settings: OrganizationSettings,
    ) -> OrganizationSettings:
        """
        Normalize and validate an Organization draft without
        persisting it.

        This can later back a validation/preview endpoint.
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
        settings: OrganizationSettings,
    ) -> OrganizationSettings:
        """
        Normalize fields with stable casing or empty-value
        semantics.

        IDs are deliberately not regenerated here. Stable
        resource IDs should be created by explicit create
        workflows or accepted from existing authoritative
        configuration.
        """

        payload = settings.model_dump(
            mode="python"
        )


        # ----------------------------------------------------
        # Organization
        # ----------------------------------------------------

        payload["organization_slug"] = (
            payload["organization_slug"]
            .strip()
            .lower()
        )

        payload["primary_domain"] = (
            payload["primary_domain"]
            .strip()
            .lower()
        )


        for field_name in (
            "support_email",
            "security_contact_email",
        ):
            value = payload.get(
                field_name
            )


            if value is not None:
                value = (
                    str(value)
                    .strip()
                    .lower()
                )


                payload[field_name] = (
                    value or None
                )


        # ----------------------------------------------------
        # Environments
        # ----------------------------------------------------

        for environment in payload[
            "environments"
        ]:
            environment["id"] = (
                environment["id"].strip()
            )

            environment["name"] = (
                environment["name"].strip()
            )

            environment["slug"] = (
                environment["slug"]
                .strip()
                .lower()
            )

            environment["region_ids"] = [
                region_id.strip()
                for region_id
                in environment[
                    "region_ids"
                ]
            ]


            owner_team_id = (
                environment.get(
                    "owner_team_id"
                )
            )


            if owner_team_id is not None:
                owner_team_id = (
                    owner_team_id.strip()
                )


                environment[
                    "owner_team_id"
                ] = (
                    owner_team_id
                    or None
                )


        # ----------------------------------------------------
        # Regions
        # ----------------------------------------------------

        for region in payload[
            "regions"
        ]:
            region["id"] = (
                region["id"].strip()
            )

            region["name"] = (
                region["name"].strip()
            )

            region["code"] = (
                region["code"].strip()
            )


            for field_name in (
                "provider",
                "jurisdiction",
                "data_residency",
            ):
                value = region.get(
                    field_name
                )


                if value is not None:
                    value = value.strip()


                    region[field_name] = (
                        value or None
                    )


        # ----------------------------------------------------
        # Teams
        # ----------------------------------------------------

        for team in payload[
            "teams"
        ]:
            team["id"] = (
                team["id"].strip()
            )

            team["name"] = (
                team["name"].strip()
            )

            team["slug"] = (
                team["slug"]
                .strip()
                .lower()
            )


            for field_name in (
                "email",
                "escalation_email",
            ):
                value = team.get(
                    field_name
                )


                if value is not None:
                    value = (
                        str(value)
                        .strip()
                        .lower()
                    )


                    team[field_name] = (
                        value or None
                    )


            owner = team.get(
                "owner"
            )


            if owner is not None:
                owner = owner.strip()


                team["owner"] = (
                    owner or None
                )


        # ----------------------------------------------------
        # Ownership Mappings
        # ----------------------------------------------------

        for mapping in payload[
            "ownership_mappings"
        ]:
            mapping["id"] = (
                mapping["id"].strip()
            )

            mapping[
                "resource_pattern"
            ] = (
                mapping[
                    "resource_pattern"
                ].strip()
            )

            mapping[
                "resource_type"
            ] = (
                mapping[
                    "resource_type"
                ].strip()
            )

            mapping["team_id"] = (
                mapping["team_id"].strip()
            )


            environment = (
                mapping.get(
                    "environment"
                )
            )


            if environment is not None:
                environment = (
                    environment.strip()
                )


                mapping[
                    "environment"
                ] = (
                    environment
                    or None
                )


        # ----------------------------------------------------
        # Escalation Contacts
        # ----------------------------------------------------

        for contact in payload[
            "escalation_contacts"
        ]:
            contact["id"] = (
                contact["id"].strip()
            )

            contact["name"] = (
                contact["name"].strip()
            )

            contact["role"] = (
                contact["role"].strip()
            )

            contact["email"] = (
                str(
                    contact["email"]
                )
                .strip()
                .lower()
            )


            team_id = contact.get(
                "team_id"
            )


            if team_id is not None:
                team_id = (
                    team_id.strip()
                )


                contact["team_id"] = (
                    team_id
                    or None
                )


        try:
            return (
                OrganizationSettings.model_validate(
                    payload
                )
            )

        except ValidationError as error:
            raise SettingsValidationError(
                field="organization",
                message=(
                    "Normalized Organization Settings "
                    "failed validation."
                ),
                code=(
                    "ORGANIZATION_SETTINGS_INVALID"
                ),
            ) from error


    # ========================================================
    # Domain Validation
    # ========================================================

    @staticmethod
    def _validate_domain_rules(
        settings: OrganizationSettings,
    ) -> None:
        """
        Apply operational rules that go beyond structural
        reference validation.

        The Pydantic schema already ensures that references
        exist. Here we verify that active/default resources
        are also usable.
        """

        environments = {
            item.id: item
            for item in settings.environments
        }

        regions = {
            item.id: item
            for item in settings.regions
        }

        teams = {
            item.id: item
            for item in settings.teams
        }


        # ----------------------------------------------------
        # At Least One Active Resource
        # ----------------------------------------------------

        enabled_environments = [
            item
            for item
            in settings.environments
            if item.enabled
        ]


        if not enabled_environments:
            raise SettingsValidationError(
                field="environments",
                message=(
                    "At least one environment must "
                    "remain enabled."
                ),
                code=(
                    "ORGANIZATION_ENVIRONMENT_REQUIRED"
                ),
            )


        enabled_regions = [
            item
            for item
            in settings.regions
            if item.enabled
        ]


        if not enabled_regions:
            raise SettingsValidationError(
                field="regions",
                message=(
                    "At least one region must remain "
                    "enabled."
                ),
                code=(
                    "ORGANIZATION_REGION_REQUIRED"
                ),
            )


        # ----------------------------------------------------
        # Default Environment
        # ----------------------------------------------------

        default_environment = (
            environments[
                settings.default_environment_id
            ]
        )


        if not default_environment.enabled:
            raise SettingsValidationError(
                field=(
                    "default_environment_id"
                ),
                message=(
                    "Default environment must be "
                    "enabled."
                ),
                code=(
                    "ORGANIZATION_DEFAULT_"
                    "ENVIRONMENT_DISABLED"
                ),
            )


        # ----------------------------------------------------
        # Default Region
        # ----------------------------------------------------

        default_region = regions[
            settings.default_region_id
        ]


        if not default_region.enabled:
            raise SettingsValidationError(
                field="default_region_id",
                message=(
                    "Default region must be enabled."
                ),
                code=(
                    "ORGANIZATION_DEFAULT_"
                    "REGION_DISABLED"
                ),
            )


        # ----------------------------------------------------
        # Enabled Environment Dependencies
        # ----------------------------------------------------

        for environment in (
            settings.environments
        ):
            if not environment.enabled:
                continue


            for region_id in (
                environment.region_ids
            ):
                region = regions[
                    region_id
                ]


                if not region.enabled:
                    raise SettingsValidationError(
                        field=(
                            "environments."
                            f"{environment.id}."
                            "region_ids"
                        ),
                        message=(
                            f"Enabled environment "
                            f"'{environment.name}' "
                            "references disabled region "
                            f"'{region.name}'."
                        ),
                        code=(
                            "ORGANIZATION_DISABLED_"
                            "REGION_REFERENCE"
                        ),
                    )


            if (
                environment.owner_team_id
                is not None
            ):
                team = teams[
                    environment.owner_team_id
                ]


                if not team.enabled:
                    raise SettingsValidationError(
                        field=(
                            "environments."
                            f"{environment.id}."
                            "owner_team_id"
                        ),
                        message=(
                            f"Enabled environment "
                            f"'{environment.name}' "
                            "references disabled team "
                            f"'{team.name}'."
                        ),
                        code=(
                            "ORGANIZATION_DISABLED_"
                            "OWNER_TEAM"
                        ),
                    )


        # ----------------------------------------------------
        # Enabled Ownership Mappings
        # ----------------------------------------------------

        for mapping in (
            settings.ownership_mappings
        ):
            if not mapping.enabled:
                continue


            team = teams[
                mapping.team_id
            ]


            if not team.enabled:
                raise SettingsValidationError(
                    field=(
                        "ownership_mappings."
                        f"{mapping.id}.team_id"
                    ),
                    message=(
                        f"Enabled ownership mapping "
                        f"'{mapping.id}' references "
                        f"disabled team '{team.name}'."
                    ),
                    code=(
                        "ORGANIZATION_DISABLED_"
                        "MAPPING_TEAM"
                    ),
                )


            if (
                mapping.environment
                is not None
            ):
                environment = (
                    OrganizationSettingsService
                    ._resolve_environment(
                        mapping.environment,
                        settings,
                    )
                )


                if (
                    environment is not None
                    and not environment.enabled
                ):
                    raise SettingsValidationError(
                        field=(
                            "ownership_mappings."
                            f"{mapping.id}."
                            "environment"
                        ),
                        message=(
                            "Enabled ownership mapping "
                            f"'{mapping.id}' references "
                            "a disabled environment."
                        ),
                        code=(
                            "ORGANIZATION_DISABLED_"
                            "MAPPING_ENVIRONMENT"
                        ),
                    )


        # ----------------------------------------------------
        # Enabled Escalation Contacts
        # ----------------------------------------------------

        for contact in (
            settings.escalation_contacts
        ):
            if (
                not contact.enabled
                or contact.team_id is None
            ):
                continue


            team = teams[
                contact.team_id
            ]


            if not team.enabled:
                raise SettingsValidationError(
                    field=(
                        "escalation_contacts."
                        f"{contact.id}.team_id"
                    ),
                    message=(
                        f"Enabled escalation contact "
                        f"'{contact.name}' references "
                        f"disabled team '{team.name}'."
                    ),
                    code=(
                        "ORGANIZATION_DISABLED_"
                        "ESCALATION_TEAM"
                    ),
                )


    # ========================================================
    # Environment Resolution
    # ========================================================

    @staticmethod
    def _resolve_environment(
        reference: str,
        settings: OrganizationSettings,
    ):
        """
        Resolve an ownership mapping environment reference.

        The Organization schema currently permits mappings to
        reference either environment ID or slug.
        """

        for environment in (
            settings.environments
        ):
            if (
                environment.id
                == reference
                or environment.slug
                == reference
            ):
                return environment


        return None


    # ========================================================
    # Persistence Conversion
    # ========================================================

    @staticmethod
    def _to_organization_document(
        document: SettingsDocument,
    ) -> OrganizationSettingsDocument:
        """
        Revalidate PostgreSQL JSON against the current
        Organization Settings schema before returning it.
        """

        try:
            settings = (
                OrganizationSettings.model_validate(
                    document.document
                )
            )

        except ValidationError as error:
            raise SettingsValidationError(
                field="organization",
                message=(
                    "Stored Organization Settings "
                    "are not valid under the current "
                    "schema."
                ),
                code=(
                    "ORGANIZATION_SETTINGS_"
                    "STORAGE_INVALID"
                ),
            ) from error


        return OrganizationSettingsDocument(
            tenant_id=document.tenant_id,
            version=document.version,
            settings=settings,
            updated_at=document.updated_at,
            updated_by=document.updated_by,
        )
