"""
Server-controlled integration provider catalog for OSHA.

Provider definitions describe which connectors OSHA knows
how to configure and operate.

The browser may request a provider by ID, but it cannot define
or override:

- provider category
- authentication mechanism
- required permissions
- availability
- multi-connection policy
- managed status
- supported capabilities

Those properties remain server-authoritative.

Credential VALUES are never defined in this catalog.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Iterable

from ..exceptions import SettingsOperationNotAllowedError
from ..exceptions import SettingsValidationError
from .schemas import IntegrationAuthenticationType
from .schemas import IntegrationAvailability
from .schemas import IntegrationCategory
from .schemas import IntegrationPermissionMode
from .schemas import IntegrationProvider
from .schemas import IntegrationProviderPermission


# ============================================================
# Internal Provider Definition
# ============================================================


@dataclass(
    frozen=True,
    slots=True,
)
class ProviderPermissionDefinition:
    """Internal provider permission definition."""

    id: str

    label: str

    mode: IntegrationPermissionMode

    required: bool = False

    description: str | None = None


@dataclass(
    frozen=True,
    slots=True,
)
class ProviderDefinition:
    """
    Internal server-owned provider definition.

    ProviderDefinition is deliberately separate from the API
    response model so operational metadata can remain internal
    if needed later.
    """

    id: str

    name: str

    category: IntegrationCategory

    authentication_type: IntegrationAuthenticationType

    description: str | None = None

    availability: IntegrationAvailability = "available"

    capabilities: tuple[
        str,
        ...,
    ] = ()

    permissions: tuple[
        ProviderPermissionDefinition,
        ...,
    ] = ()

    supports_multiple_connections: bool = True

    documentation_url: str | None = None

    managed: bool = False

    credential_required: bool = True


# ============================================================
# Provider Definitions
# ============================================================

#
# Start with providers that OSHA actually intends to support.
#
# Authentication specifics should later be connected to a
# provider adapter implementation rather than inferred from
# these display definitions alone.
#

_PROVIDER_DEFINITIONS: tuple[
    ProviderDefinition,
    ...,
] = (
    # --------------------------------------------------------
    # Microsoft Azure
    # --------------------------------------------------------

    ProviderDefinition(
        id="microsoft-azure",
        name="Microsoft Azure",
        category="cloud",
        authentication_type=(
            "service-principal"
        ),
        description=(
            "Discover Azure resources and import "
            "security and configuration metadata."
        ),
        capabilities=(
            "resource-discovery",
            "security-findings",
            "configuration-inventory",
        ),
        permissions=(
            ProviderPermissionDefinition(
                id="azure.resources.read",
                label="Read Azure resources",
                mode="read",
                required=True,
                description=(
                    "Allows OSHA to inventory resources "
                    "within the configured Azure scope."
                ),
            ),

            ProviderPermissionDefinition(
                id="azure.security.read",
                label="Read security posture",
                mode="read",
                required=True,
                description=(
                    "Allows OSHA to import supported "
                    "security posture and finding metadata."
                ),
            ),
        ),
        supports_multiple_connections=True,
        managed=False,
        credential_required=True,
    ),

    # --------------------------------------------------------
    # Microsoft Entra ID
    # --------------------------------------------------------

    ProviderDefinition(
        id="microsoft-entra-id",
        name="Microsoft Entra ID",
        category="identity",
        authentication_type=(
            "service-principal"
        ),
        description=(
            "Import supported identity, application, "
            "service-principal, and risk metadata."
        ),
        capabilities=(
            "identity-inventory",
            "application-inventory",
            "identity-risk",
        ),
        permissions=(
            ProviderPermissionDefinition(
                id="entra.directory.read",
                label="Read directory metadata",
                mode="application",
                required=True,
            ),

            ProviderPermissionDefinition(
                id="entra.audit.read",
                label="Read supported audit metadata",
                mode="application",
                required=False,
            ),
        ),
        supports_multiple_connections=True,
        credential_required=True,
    ),

    # --------------------------------------------------------
    # GitHub
    # --------------------------------------------------------

    ProviderDefinition(
        id="github",
        name="GitHub",
        category="source-control",
        authentication_type="access-token",
        description=(
            "Discover repositories and import supported "
            "source-control and security metadata."
        ),
        capabilities=(
            "repository-discovery",
            "security-findings",
            "dependency-metadata",
        ),
        permissions=(
            ProviderPermissionDefinition(
                id="github.metadata.read",
                label="Read repository metadata",
                mode="read",
                required=True,
            ),

            ProviderPermissionDefinition(
                id="github.security.read",
                label="Read security findings",
                mode="read",
                required=False,
            ),
        ),
        supports_multiple_connections=True,
        credential_required=True,
    ),

    # --------------------------------------------------------
    # GitLab
    # --------------------------------------------------------

    ProviderDefinition(
        id="gitlab",
        name="GitLab",
        category="source-control",
        authentication_type="access-token",
        description=(
            "Discover GitLab projects and import supported "
            "repository and security metadata."
        ),
        capabilities=(
            "repository-discovery",
            "security-findings",
            "ci-cd-metadata",
        ),
        permissions=(
            ProviderPermissionDefinition(
                id="gitlab.api.read",
                label="Read GitLab API metadata",
                mode="read",
                required=True,
            ),
        ),
        supports_multiple_connections=True,
        credential_required=True,
    ),

    # --------------------------------------------------------
    # AWS
    # --------------------------------------------------------

    ProviderDefinition(
        id="aws",
        name="Amazon Web Services",
        category="cloud",
        authentication_type=(
            "federated-identity"
        ),
        description=(
            "Discover AWS resources and import supported "
            "security and configuration metadata."
        ),
        capabilities=(
            "resource-discovery",
            "security-findings",
            "configuration-inventory",
        ),
        permissions=(
            ProviderPermissionDefinition(
                id="aws.resources.read",
                label="Read AWS resource metadata",
                mode="read",
                required=True,
            ),

            ProviderPermissionDefinition(
                id="aws.security.read",
                label="Read supported security metadata",
                mode="read",
                required=False,
            ),
        ),
        supports_multiple_connections=True,
        managed=False,
        credential_required=False,
    ),

    # --------------------------------------------------------
    # Google Cloud
    # --------------------------------------------------------

    ProviderDefinition(
        id="google-cloud",
        name="Google Cloud",
        category="cloud",
        authentication_type=(
            "federated-identity"
        ),
        description=(
            "Discover Google Cloud resources and import "
            "supported security metadata."
        ),
        capabilities=(
            "resource-discovery",
            "security-findings",
            "configuration-inventory",
        ),
        permissions=(
            ProviderPermissionDefinition(
                id="gcp.resources.read",
                label="Read Google Cloud resources",
                mode="read",
                required=True,
            ),
        ),
        supports_multiple_connections=True,
        credential_required=False,
    ),

    # --------------------------------------------------------
    # Jira
    # --------------------------------------------------------

    ProviderDefinition(
        id="jira",
        name="Jira",
        category="ticketing",
        authentication_type="api-key",
        description=(
            "Create and synchronize supported issue and "
            "ticket workflows."
        ),
        capabilities=(
            "ticket-create",
            "ticket-update",
            "ticket-status",
        ),
        permissions=(
            ProviderPermissionDefinition(
                id="jira.issue.read-write",
                label="Read and update issues",
                mode="read-write",
                required=True,
            ),
        ),
        supports_multiple_connections=True,
        credential_required=True,
    ),

    # --------------------------------------------------------
    # Slack
    # --------------------------------------------------------

    ProviderDefinition(
        id="slack",
        name="Slack",
        category="notifications",
        authentication_type="oauth2",
        description=(
            "Deliver supported OSHA notification events "
            "to authorized Slack destinations."
        ),
        capabilities=(
            "notification-delivery",
        ),
        permissions=(
            ProviderPermissionDefinition(
                id="slack.messages.write",
                label="Send messages",
                mode="write",
                required=True,
            ),
        ),
        supports_multiple_connections=True,
        credential_required=False,
    ),

    # --------------------------------------------------------
    # Microsoft Teams
    # --------------------------------------------------------

    ProviderDefinition(
        id="microsoft-teams",
        name="Microsoft Teams",
        category="notifications",
        authentication_type="oauth2",
        description=(
            "Deliver supported OSHA notification events "
            "to authorized Microsoft Teams destinations."
        ),
        capabilities=(
            "notification-delivery",
        ),
        permissions=(
            ProviderPermissionDefinition(
                id="teams.messages.write",
                label="Send supported notifications",
                mode="write",
                required=True,
            ),
        ),
        supports_multiple_connections=True,
        credential_required=False,
    ),

    # --------------------------------------------------------
    # HashiCorp Vault
    # --------------------------------------------------------

    ProviderDefinition(
        id="hashicorp-vault",
        name="HashiCorp Vault",
        category="secrets",
        authentication_type="other",
        description=(
            "Connect OSHA to an authorized HashiCorp Vault "
            "environment for supported secret-management "
            "workflows."
        ),
        capabilities=(
            "secret-metadata",
            "credential-storage",
        ),
        permissions=(
            ProviderPermissionDefinition(
                id="vault.metadata.read",
                label="Read authorized secret metadata",
                mode="read",
                required=True,
            ),
        ),
        supports_multiple_connections=True,
        availability="preview",
        credential_required=True,
    ),
)


# ============================================================
# Catalog Index
# ============================================================

_PROVIDER_INDEX: dict[
    str,
    ProviderDefinition,
] = {
    provider.id:
        provider
    for provider
    in _PROVIDER_DEFINITIONS
}


# ============================================================
# Provider Catalog
# ============================================================


class IntegrationProviderCatalog:
    """
    Server-authoritative provider catalog.

    The provider catalog is intentionally immutable at runtime
    in this first implementation.

    Later, provider availability may be layered with trusted
    server configuration, tenant licensing, deployment
    capability, or feature flags.
    """

    def __init__(
        self,
        providers: Iterable[
            ProviderDefinition
        ] | None = None,
    ) -> None:
        definitions = tuple(
            providers
            if providers is not None
            else _PROVIDER_DEFINITIONS
        )


        index = {
            provider.id:
                provider
            for provider
            in definitions
        }


        if len(index) != len(
            definitions
        ):
            raise RuntimeError(
                "Integration provider IDs "
                "must be unique."
            )


        self._providers = (
            definitions
        )

        self._index = index


    # ========================================================
    # List
    # ========================================================

    def list_definitions(
        self,
    ) -> tuple[
        ProviderDefinition,
        ...,
    ]:
        """Return all provider definitions."""

        return self._providers


    # ========================================================
    # Get
    # ========================================================

    def get_definition(
        self,
        provider_id: str,
    ) -> ProviderDefinition | None:
        """Return a provider definition by ID."""

        return self._index.get(
            provider_id
        )


    def require_definition(
        self,
        provider_id: str,
    ) -> ProviderDefinition:
        """
        Return a provider or raise a Settings validation error.
        """

        provider = (
            self.get_definition(
                provider_id
            )
        )


        if provider is None:
            raise SettingsValidationError(
                field="provider_id",
                message=(
                    "Unknown integration provider "
                    f"'{provider_id}'."
                ),
                code=(
                    "INTEGRATION_PROVIDER_UNKNOWN"
                ),
            )


        return provider


    # ========================================================
    # Connection Eligibility
    # ========================================================

    def require_connectable(
        self,
        provider_id: str,
    ) -> ProviderDefinition:
        """
        Require a provider that can currently be connected.

        Preview remains connectable. Restricted and
        unavailable providers require a more-specific server
        workflow.
        """

        provider = (
            self.require_definition(
                provider_id
            )
        )


        if provider.availability == (
            "unavailable"
        ):
            raise SettingsOperationNotAllowedError(
                operation=(
                    "integration.connect"
                ),
                reason=(
                    f"Provider '{provider.name}' "
                    "is unavailable."
                ),
            )


        if provider.availability == (
            "restricted"
        ):
            raise SettingsOperationNotAllowedError(
                operation=(
                    "integration.connect"
                ),
                reason=(
                    f"Provider '{provider.name}' "
                    "requires an approved restricted "
                    "connection workflow."
                ),
            )


        return provider


    # ========================================================
    # Credential Requirement
    # ========================================================

    def validate_credential_input(
        self,
        provider: ProviderDefinition,
        credential: str | None,
    ) -> None:
        """
        Validate whether direct credential material is expected
        for this provider.

        This does not validate the credential with the remote
        provider. The provider adapter or credential service
        performs that operation.
        """

        if (
            provider.credential_required
            and not credential
        ):
            raise SettingsValidationError(
                field="credential",
                message=(
                    f"Provider '{provider.name}' "
                    "requires credential material."
                ),
                code=(
                    "INTEGRATION_CREDENTIAL_REQUIRED"
                ),
            )


        if (
            not provider.credential_required
            and credential
        ):
            raise SettingsValidationError(
                field="credential",
                message=(
                    f"Provider '{provider.name}' "
                    "does not accept direct credential "
                    "material in this connection flow."
                ),
                code=(
                    "INTEGRATION_CREDENTIAL_"
                    "NOT_ACCEPTED"
                ),
            )


    # ========================================================
    # API Serialization
    # ========================================================

    @staticmethod
    def to_schema(
        provider: ProviderDefinition,
        *,
        connection_count: int = 0,
    ) -> IntegrationProvider:
        """
        Convert a server-owned provider definition to the
        browser-facing provider catalog schema.
        """

        permissions = [
            IntegrationProviderPermission(
                id=permission.id,
                label=permission.label,
                description=(
                    permission.description
                ),
                mode=permission.mode,
                required=permission.required,
            )
            for permission
            in provider.permissions
        ]


        payload = {
            "id":
                provider.id,

            "name":
                provider.name,

            "description":
                provider.description,

            "category":
                provider.category,

            "availability":
                provider.availability,

            "authentication_type":
                provider.authentication_type,

            "capabilities":
                list(
                    provider.capabilities
                ),

            "permissions":
                permissions,

            "supports_multiple_connections":
                provider.supports_multiple_connections,

            "connection_count":
                connection_count,

            "documentation_url":
                provider.documentation_url,

            "managed":
                provider.managed,
        }


        return IntegrationProvider.model_validate(
            payload
        )


# ============================================================
# Default Catalog
# ============================================================

DEFAULT_INTEGRATION_PROVIDER_CATALOG = (
    IntegrationProviderCatalog()
)
