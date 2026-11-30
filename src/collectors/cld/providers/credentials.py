"""
Credential-source configuration for OSHA cloud provider adapters.

This module describes how a provider adapter should obtain authentication
credentials without storing secret-bearing credential values.

Supported patterns include:

- provider default credential chains
- environment-based credentials
- workload identity
- managed identity
- instance / workload metadata identity
- AWS role assumption
- Azure federated identity
- Google workload identity federation
- IBM trusted-profile authentication
- OpenStack application credentials
- external credential processes
- secret-manager references
- named SDK profiles

Security boundary:

Objects defined here may contain safe references such as:

    AWS_PROFILE=production-readonly
    role ARN
    Azure tenant/client IDs
    managed-identity client ID
    Google workload identity provider name
    IBM trusted-profile ID
    secret-manager reference URI

They must never contain:

- AWS secret access keys
- AWS session tokens
- Azure client-secret values
- Google service-account private keys
- IBM API-key values
- OpenStack passwords
- OpenStack application-credential secrets
- bearer/access/refresh tokens
- private keys
- certificates containing private-key material

Provider SDK credential objects should remain process-local inside concrete
provider adapters.
"""

from __future__ import annotations

import os
import re
from collections.abc import Mapping
from dataclasses import dataclass, field
from enum import StrEnum
from types import MappingProxyType
from typing import Any

from ..core.models import (
    CloudProvider,
)


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def _require_text(
    name: str,
    value: str,
) -> str:
    """Validate required non-empty text."""

    value = value.strip()

    if not value:
        raise ValueError(
            f"{name} must not be empty"
        )

    return value


def _optional_text(
    value: str | None,
) -> str | None:
    """Normalize optional text."""

    if value is None:
        return None

    value = value.strip()

    return (
        value
        if value
        else None
    )


def _freeze_mapping(
    value: Mapping[str, Any] | None,
) -> Mapping[str, Any]:
    """Return immutable shallow mapping."""

    if not value:
        return MappingProxyType({})

    return MappingProxyType(
        dict(
            value
        )
    )


# ---------------------------------------------------------------------------
# Credential source
# ---------------------------------------------------------------------------

class CredentialSourceType(StrEnum):
    """Safe classification of credential acquisition mechanism."""

    DEFAULT_CHAIN = "default_chain"

    ENVIRONMENT = "environment"

    PROFILE = "profile"

    MANAGED_IDENTITY = "managed_identity"

    WORKLOAD_IDENTITY = "workload_identity"

    INSTANCE_IDENTITY = "instance_identity"

    ASSUME_ROLE = "assume_role"

    FEDERATED_IDENTITY = "federated_identity"

    EXTERNAL_PROCESS = "external_process"

    SECRET_REFERENCE = "secret_reference"

    APPLICATION_CREDENTIAL = (
        "application_credential"
    )

    TRUSTED_PROFILE = "trusted_profile"

    ANONYMOUS = "anonymous"

    CUSTOM = "custom"


# ---------------------------------------------------------------------------
# Authentication mechanism
# ---------------------------------------------------------------------------

class AuthenticationMechanism(StrEnum):
    """Provider-neutral authentication mechanism."""

    SDK_DEFAULT = "sdk_default"

    ACCESS_KEY = "access_key"

    OAUTH2 = "oauth2"

    OIDC = "oidc"

    SAML = "saml"

    CERTIFICATE = "certificate"

    TOKEN_EXCHANGE = "token_exchange"

    ROLE_ASSUMPTION = "role_assumption"

    MANAGED_IDENTITY = "managed_identity"

    WORKLOAD_IDENTITY = "workload_identity"

    APPLICATION_CREDENTIAL = (
        "application_credential"
    )

    API_KEY = "api_key"

    PASSWORD = "password"

    ANONYMOUS = "anonymous"

    CUSTOM = "custom"


# ---------------------------------------------------------------------------
# Credential scope
# ---------------------------------------------------------------------------

@dataclass(
    frozen=True,
    slots=True,
    kw_only=True,
)
class CredentialScope:
    """Provider/account scope associated with a credential source."""

    provider: CloudProvider

    account_id: str | None = None

    tenant_id: str | None = None

    organisation_id: str | None = None

    project_id: str | None = None

    subscription_id: str | None = None

    region: str | None = None

    endpoint: str | None = None

    def __post_init__(self) -> None:
        for name in (
            "account_id",
            "tenant_id",
            "organisation_id",
            "project_id",
            "subscription_id",
            "region",
            "endpoint",
        ):
            object.__setattr__(
                self,
                name,
                _optional_text(
                    getattr(
                        self,
                        name,
                    )
                ),
            )


# ---------------------------------------------------------------------------
# Secret reference
# ---------------------------------------------------------------------------

@dataclass(
    frozen=True,
    slots=True,
    kw_only=True,
)
class SecretReference:
    """
    Reference to external secret material.

    This object identifies where a secret can be resolved. It never contains
    the secret itself.

    Examples:

        env://AWS_SECRET_ACCESS_KEY

        azure-key-vault://vault-name/secret-name

        aws-secrets-manager://secret-id

        gcp-secret-manager://project/secret

        ibm-secrets-manager://instance/secret

        file-ref://configuration-name

    file-ref is intentionally a logical reference rather than a path to raw
    secret material.
    """

    reference: str

    field_name: str | None = None

    version: str | None = None

    attributes: Mapping[str, Any] = field(
        default_factory=lambda: MappingProxyType({})
    )

    def __post_init__(self) -> None:
        object.__setattr__(
            self,
            "reference",
            _require_text(
                "reference",
                self.reference,
            ),
        )

        for name in (
            "field_name",
            "version",
        ):
            object.__setattr__(
                self,
                name,
                _optional_text(
                    getattr(
                        self,
                        name,
                    )
                ),
            )

        object.__setattr__(
            self,
            "attributes",
            _freeze_mapping(
                self.attributes
            ),
        )


# ---------------------------------------------------------------------------
# Credential source base
# ---------------------------------------------------------------------------

@dataclass(
    frozen=True,
    slots=True,
    kw_only=True,
)
class CredentialSource:
    """Provider-neutral safe credential-source description."""

    provider: CloudProvider

    source_type: CredentialSourceType

    mechanism: AuthenticationMechanism

    scope: CredentialScope | None = None

    name: str | None = None

    enabled: bool = True

    interactive: bool = False

    references: tuple[
        SecretReference,
        ...
    ] = ()

    attributes: Mapping[str, Any] = field(
        default_factory=lambda: MappingProxyType({})
    )

    def __post_init__(self) -> None:
        object.__setattr__(
            self,
            "name",
            _optional_text(
                self.name
            ),
        )

        object.__setattr__(
            self,
            "references",
            tuple(
                self.references
            ),
        )

        object.__setattr__(
            self,
            "attributes",
            _freeze_mapping(
                self.attributes
            ),
        )

        if (
            self.scope is not None
            and self.scope.provider
            != self.provider
        ):
            raise ValueError(
                "credential scope provider must "
                "match credential source provider"
            )


# ---------------------------------------------------------------------------
# Provider default chain
# ---------------------------------------------------------------------------

@dataclass(
    frozen=True,
    slots=True,
    kw_only=True,
)
class DefaultCredentialSource:
    """Provider SDK default credential chain configuration."""

    provider: CloudProvider

    scope: CredentialScope | None = None

    exclude_interactive: bool = True

    attributes: Mapping[str, Any] = field(
        default_factory=lambda: MappingProxyType({})
    )

    def as_source(
        self,
    ) -> CredentialSource:
        """Return generic credential source."""

        return CredentialSource(
            provider=self.provider,
            source_type=(
                CredentialSourceType.DEFAULT_CHAIN
            ),
            mechanism=(
                AuthenticationMechanism.SDK_DEFAULT
            ),
            scope=self.scope,
            interactive=(
                not self.exclude_interactive
            ),
            attributes=self.attributes,
        )


# ---------------------------------------------------------------------------
# Named profile
# ---------------------------------------------------------------------------

@dataclass(
    frozen=True,
    slots=True,
    kw_only=True,
)
class ProfileCredentialSource:
    """
    Named provider SDK profile.

    Examples include AWS shared-configuration profiles or equivalent
    provider-specific named configurations.
    """

    provider: CloudProvider

    profile_name: str

    scope: CredentialScope | None = None

    configuration_reference: str | None = None

    def __post_init__(self) -> None:
        object.__setattr__(
            self,
            "profile_name",
            _require_text(
                "profile_name",
                self.profile_name,
            ),
        )

        object.__setattr__(
            self,
            "configuration_reference",
            _optional_text(
                self.configuration_reference
            ),
        )

    def as_source(
        self,
    ) -> CredentialSource:
        """Return generic credential source."""

        attributes: dict[
            str,
            Any,
        ] = {
            "profile_name": (
                self.profile_name
            ),
        }

        if (
            self.configuration_reference
            is not None
        ):
            attributes[
                "configuration_reference"
            ] = (
                self.configuration_reference
            )

        return CredentialSource(
            provider=self.provider,
            source_type=(
                CredentialSourceType.PROFILE
            ),
            mechanism=(
                AuthenticationMechanism.SDK_DEFAULT
            ),
            scope=self.scope,
            name=self.profile_name,
            attributes=attributes,
        )


# ---------------------------------------------------------------------------
# Workload / managed identity
# ---------------------------------------------------------------------------

@dataclass(
    frozen=True,
    slots=True,
    kw_only=True,
)
class WorkloadIdentityCredentialSource:
    """Managed/workload/federated identity configuration."""

    provider: CloudProvider

    identity_id: str | None = None

    tenant_id: str | None = None

    audience: str | None = None

    issuer: str | None = None

    subject: str | None = None

    provider_resource: str | None = None

    token_reference: SecretReference | None = None

    managed: bool = False

    scope: CredentialScope | None = None

    def __post_init__(self) -> None:
        for name in (
            "identity_id",
            "tenant_id",
            "audience",
            "issuer",
            "subject",
            "provider_resource",
        ):
            object.__setattr__(
                self,
                name,
                _optional_text(
                    getattr(
                        self,
                        name,
                    )
                ),
            )

    def as_source(
        self,
    ) -> CredentialSource:
        """Return generic credential source."""

        source_type = (
            CredentialSourceType.MANAGED_IDENTITY
            if self.managed
            else CredentialSourceType.WORKLOAD_IDENTITY
        )

        mechanism = (
            AuthenticationMechanism.MANAGED_IDENTITY
            if self.managed
            else AuthenticationMechanism.WORKLOAD_IDENTITY
        )

        references = (
            (
                self.token_reference,
            )
            if self.token_reference
            is not None
            else ()
        )

        return CredentialSource(
            provider=self.provider,
            source_type=source_type,
            mechanism=mechanism,
            scope=self.scope,
            references=references,
            attributes={
                key: value
                for key, value
                in {
                    "identity_id":
                        self.identity_id,
                    "tenant_id":
                        self.tenant_id,
                    "audience":
                        self.audience,
                    "issuer":
                        self.issuer,
                    "subject":
                        self.subject,
                    "provider_resource":
                        self.provider_resource,
                }.items()
                if value is not None
            },
        )


# ---------------------------------------------------------------------------
# AWS role assumption
# ---------------------------------------------------------------------------

@dataclass(
    frozen=True,
    slots=True,
    kw_only=True,
)
class AssumeRoleCredentialSource:
    """AWS-style role-assumption configuration."""

    provider: CloudProvider

    role_id: str

    session_name: str = "osha-collector"

    external_id_reference: SecretReference | None = None

    source_profile: str | None = None

    duration_seconds: int | None = None

    scope: CredentialScope | None = None

    def __post_init__(self) -> None:
        object.__setattr__(
            self,
            "role_id",
            _require_text(
                "role_id",
                self.role_id,
            ),
        )

        object.__setattr__(
            self,
            "session_name",
            _require_text(
                "session_name",
                self.session_name,
            ),
        )

        object.__setattr__(
            self,
            "source_profile",
            _optional_text(
                self.source_profile
            ),
        )

        if (
            self.duration_seconds is not None
            and self.duration_seconds <= 0
        ):
            raise ValueError(
                "duration_seconds must be "
                "greater than zero"
            )

    def as_source(
        self,
    ) -> CredentialSource:
        """Return generic credential source."""

        references = (
            (
                self.external_id_reference,
            )
            if self.external_id_reference
            is not None
            else ()
        )

        return CredentialSource(
            provider=self.provider,
            source_type=(
                CredentialSourceType.ASSUME_ROLE
            ),
            mechanism=(
                AuthenticationMechanism.ROLE_ASSUMPTION
            ),
            scope=self.scope,
            references=references,
            attributes={
                key: value
                for key, value
                in {
                    "role_id":
                        self.role_id,
                    "session_name":
                        self.session_name,
                    "source_profile":
                        self.source_profile,
                    "duration_seconds":
                        self.duration_seconds,
                }.items()
                if value is not None
            },
        )


# ---------------------------------------------------------------------------
# Application credential
# ---------------------------------------------------------------------------

@dataclass(
    frozen=True,
    slots=True,
    kw_only=True,
)
class ApplicationCredentialSource:
    """Secret-reference based application authentication configuration."""

    provider: CloudProvider

    client_id: str

    secret_reference: SecretReference

    tenant_id: str | None = None

    scope: CredentialScope | None = None

    mechanism: AuthenticationMechanism = (
        AuthenticationMechanism.OAUTH2
    )

    def __post_init__(self) -> None:
        object.__setattr__(
            self,
            "client_id",
            _require_text(
                "client_id",
                self.client_id,
            ),
        )

        object.__setattr__(
            self,
            "tenant_id",
            _optional_text(
                self.tenant_id
            ),
        )

    def as_source(
        self,
    ) -> CredentialSource:
        """Return generic credential source."""

        return CredentialSource(
            provider=self.provider,
            source_type=(
                CredentialSourceType.APPLICATION_CREDENTIAL
            ),
            mechanism=self.mechanism,
            scope=self.scope,
            references=(
                self.secret_reference,
            ),
            attributes={
                "client_id": (
                    self.client_id
                ),
                **(
                    {
                        "tenant_id": (
                            self.tenant_id
                        ),
                    }
                    if self.tenant_id
                    else {}
                ),
            },
        )


# ---------------------------------------------------------------------------
# External credential process
# ---------------------------------------------------------------------------

@dataclass(
    frozen=True,
    slots=True,
    kw_only=True,
)
class ExternalProcessCredentialSource:
    """
    External credential-process configuration.

    executable is a configured executable identifier/path. Arguments must
    contain no secret values.
    """

    provider: CloudProvider

    executable: str

    arguments: tuple[
        str,
        ...
    ] = ()

    timeout_seconds: float = 30.0

    scope: CredentialScope | None = None

    def __post_init__(self) -> None:
        object.__setattr__(
            self,
            "executable",
            _require_text(
                "executable",
                self.executable,
            ),
        )

        object.__setattr__(
            self,
            "arguments",
            tuple(
                str(
                    argument
                )
                for argument
                in self.arguments
            ),
        )

        if self.timeout_seconds <= 0:
            raise ValueError(
                "timeout_seconds must be "
                "greater than zero"
            )

    def as_source(
        self,
    ) -> CredentialSource:
        """Return generic credential source."""

        return CredentialSource(
            provider=self.provider,
            source_type=(
                CredentialSourceType.EXTERNAL_PROCESS
            ),
            mechanism=(
                AuthenticationMechanism.CUSTOM
            ),
            scope=self.scope,
            attributes={
                "executable": (
                    self.executable
                ),
                "arguments": (
                    self.arguments
                ),
                "timeout_seconds": (
                    self.timeout_seconds
                ),
            },
        )


# ---------------------------------------------------------------------------
# Credential policy
# ---------------------------------------------------------------------------

@dataclass(
    frozen=True,
    slots=True,
    kw_only=True,
)
class CredentialPolicy:
    """Safe provider credential-selection policy."""

    prefer_workload_identity: bool = True

    prefer_managed_identity: bool = True

    allow_environment: bool = True

    allow_profiles: bool = True

    allow_external_process: bool = False

    allow_application_credentials: bool = True

    allow_static_secret_references: bool = True

    allow_interactive: bool = False

    allow_anonymous: bool = False


# ---------------------------------------------------------------------------
# Validation
# ---------------------------------------------------------------------------

class CredentialValidationCode(StrEnum):
    """Credential-source validation result."""

    VALID = "valid"

    DISABLED = "disabled"

    PROVIDER_MISMATCH = "provider_mismatch"

    INTERACTIVE_NOT_ALLOWED = (
        "interactive_not_allowed"
    )

    SOURCE_NOT_ALLOWED = (
        "source_not_allowed"
    )

    SECRET_REFERENCE_REQUIRED = (
        "secret_reference_required"
    )


@dataclass(
    frozen=True,
    slots=True,
    kw_only=True,
)
class CredentialValidationResult:
    """Validation result for one credential source."""

    valid: bool

    code: CredentialValidationCode

    message: str

    source: CredentialSource


def validate_credential_source(
    source: CredentialSource,
    *,
    provider: CloudProvider | None = None,
    policy: CredentialPolicy | None = None,
) -> CredentialValidationResult:
    """Validate credential source against provider/policy."""

    policy = (
        policy
        or CredentialPolicy()
    )

    if not source.enabled:
        return CredentialValidationResult(
            valid=False,
            code=(
                CredentialValidationCode.DISABLED
            ),
            message=(
                "Credential source is disabled."
            ),
            source=source,
        )

    if (
        provider is not None
        and source.provider
        != provider
    ):
        return CredentialValidationResult(
            valid=False,
            code=(
                CredentialValidationCode.PROVIDER_MISMATCH
            ),
            message=(
                "Credential source provider does "
                "not match requested provider."
            ),
            source=source,
        )

    if (
        source.interactive
        and not policy.allow_interactive
    ):
        return CredentialValidationResult(
            valid=False,
            code=(
                CredentialValidationCode.INTERACTIVE_NOT_ALLOWED
            ),
            message=(
                "Interactive authentication is "
                "not permitted by credential policy."
            ),
            source=source,
        )

    allowed = {
        CredentialSourceType.DEFAULT_CHAIN:
            True,

        CredentialSourceType.ENVIRONMENT:
            policy.allow_environment,

        CredentialSourceType.PROFILE:
            policy.allow_profiles,

        CredentialSourceType.MANAGED_IDENTITY:
            True,

        CredentialSourceType.WORKLOAD_IDENTITY:
            True,

        CredentialSourceType.INSTANCE_IDENTITY:
            True,

        CredentialSourceType.ASSUME_ROLE:
            True,

        CredentialSourceType.FEDERATED_IDENTITY:
            True,

        CredentialSourceType.EXTERNAL_PROCESS:
            policy.allow_external_process,

        CredentialSourceType.SECRET_REFERENCE:
            policy.allow_static_secret_references,

        CredentialSourceType.APPLICATION_CREDENTIAL:
            policy.allow_application_credentials,

        CredentialSourceType.TRUSTED_PROFILE:
            True,

        CredentialSourceType.ANONYMOUS:
            policy.allow_anonymous,

        CredentialSourceType.CUSTOM:
            True,
    }.get(
        source.source_type,
        False,
    )

    if not allowed:
        return CredentialValidationResult(
            valid=False,
            code=(
                CredentialValidationCode.SOURCE_NOT_ALLOWED
            ),
            message=(
                "Credential source type is not "
                "permitted by policy."
            ),
            source=source,
        )

    return CredentialValidationResult(
        valid=True,
        code=(
            CredentialValidationCode.VALID
        ),
        message=(
            "Credential source is valid."
        ),
        source=source,
    )


# ---------------------------------------------------------------------------
# Credential chain
# ---------------------------------------------------------------------------

@dataclass(
    frozen=True,
    slots=True,
    kw_only=True,
)
class CredentialChain:
    """Ordered safe credential-source candidates."""

    provider: CloudProvider

    sources: tuple[
        CredentialSource,
        ...
    ]

    policy: CredentialPolicy = field(
        default_factory=CredentialPolicy
    )

    def __post_init__(self) -> None:
        object.__setattr__(
            self,
            "sources",
            tuple(
                self.sources
            ),
        )

    def usable(
        self,
    ) -> tuple[
        CredentialSource,
        ...
    ]:
        """Return sources permitted by policy."""

        return tuple(
            source
            for source
            in self.sources
            if validate_credential_source(
                source,
                provider=self.provider,
                policy=self.policy,
            ).valid
        )

    def preferred(
        self,
    ) -> CredentialSource | None:
        """Return highest-priority usable credential source."""

        usable = self.usable()

        if not usable:
            return None

        def priority(
            source: CredentialSource,
        ) -> int:
            if (
                self.policy.prefer_managed_identity
                and source.source_type
                == CredentialSourceType.MANAGED_IDENTITY
            ):
                return 0

            if (
                self.policy.prefer_workload_identity
                and source.source_type
                == CredentialSourceType.WORKLOAD_IDENTITY
            ):
                return 1

            order = {
                CredentialSourceType.INSTANCE_IDENTITY: 2,
                CredentialSourceType.ASSUME_ROLE: 3,
                CredentialSourceType.DEFAULT_CHAIN: 4,
                CredentialSourceType.PROFILE: 5,
                CredentialSourceType.ENVIRONMENT: 6,
                CredentialSourceType.APPLICATION_CREDENTIAL: 7,
                CredentialSourceType.TRUSTED_PROFILE: 8,
                CredentialSourceType.EXTERNAL_PROCESS: 9,
                CredentialSourceType.SECRET_REFERENCE: 10,
                CredentialSourceType.CUSTOM: 11,
                CredentialSourceType.ANONYMOUS: 99,
            }

            return order.get(
                source.source_type,
                50,
            )

        return min(
            usable,
            key=priority,
        )


# ---------------------------------------------------------------------------
# Environment references
# ---------------------------------------------------------------------------

SAFE_ENVIRONMENT_VARIABLES: Mapping[
    str,
    tuple[
        str,
        ...
    ],
] = MappingProxyType(
    {
        "aws": (
            "AWS_PROFILE",
            "AWS_ROLE_ARN",
            "AWS_DEFAULT_REGION",
            "AWS_REGION",
            "AWS_WEB_IDENTITY_TOKEN_FILE",
        ),
        "azure": (
            "AZURE_CLIENT_ID",
            "AZURE_TENANT_ID",
            "AZURE_FEDERATED_TOKEN_FILE",
            "AZURE_AUTHORITY_HOST",
        ),
        "gcp": (
            "GOOGLE_CLOUD_PROJECT",
            "GOOGLE_APPLICATION_CREDENTIALS",
        ),
        "ibm": (
            "IBM_CLOUD_REGION",
        ),
        "openstack": (
            "OS_AUTH_URL",
            "OS_PROJECT_ID",
            "OS_PROJECT_NAME",
            "OS_REGION_NAME",
            "OS_USER_ID",
            "OS_USERNAME",
            "OS_APPLICATION_CREDENTIAL_ID",
        ),
    }
)


SENSITIVE_ENVIRONMENT_FRAGMENTS: tuple[
    str,
    ...
] = (
    "SECRET",
    "PASSWORD",
    "TOKEN",
    "PRIVATE_KEY",
    "API_KEY",
    "ACCESS_KEY",
    "APPLICATION_CREDENTIAL_SECRET",
)


def safe_environment_metadata(
    *,
    environment: Mapping[
        str,
        str
    ] | None = None,
) -> Mapping[str, str]:
    """
    Return safe non-secret provider environment metadata.

    Secret-bearing environment variables are never returned.
    """

    environment = (
        environment
        if environment is not None
        else os.environ
    )

    allowed = {
        variable
        for variables
        in SAFE_ENVIRONMENT_VARIABLES.values()
        for variable
        in variables
    }

    result: dict[
        str,
        str,
    ] = {}

    for key in allowed:
        value = environment.get(
            key
        )

        if not value:
            continue

        upper = key.upper()

        if any(
            fragment
            in upper
            for fragment
            in SENSITIVE_ENVIRONMENT_FRAGMENTS
        ):
            # Web identity token *file* references are safe to identify,
            # even though their variable name contains TOKEN.
            if not upper.endswith(
                "_TOKEN_FILE"
            ):
                continue

        result[
            key
        ] = value

    return MappingProxyType(
        result
    )


# ---------------------------------------------------------------------------
# Safe serialization
# ---------------------------------------------------------------------------

def credential_source_data(
    source: CredentialSource,
) -> dict[str, Any]:
    """Return safe diagnostic representation of a credential source."""

    return {
        "provider": (
            source.provider.value
        ),
        "source_type": (
            source.source_type.value
        ),
        "mechanism": (
            source.mechanism.value
        ),
        "name": (
            source.name
        ),
        "enabled": (
            source.enabled
        ),
        "interactive": (
            source.interactive
        ),
        "scope": (
            {
                "account_id": (
                    source.scope.account_id
                ),
                "tenant_id": (
                    source.scope.tenant_id
                ),
                "organisation_id": (
                    source.scope.organisation_id
                ),
                "project_id": (
                    source.scope.project_id
                ),
                "subscription_id": (
                    source.scope.subscription_id
                ),
                "region": (
                    source.scope.region
                ),
                "endpoint": (
                    source.scope.endpoint
                ),
            }
            if source.scope
            else None
        ),
        "references": [
            {
                "reference": (
                    reference.reference
                ),
                "field_name": (
                    reference.field_name
                ),
                "version": (
                    reference.version
                ),
            }
            for reference
            in source.references
        ],
        "attributes": dict(
            source.attributes
        ),
    }


# ---------------------------------------------------------------------------
# Public API
# ---------------------------------------------------------------------------

__all__ = [
    "ApplicationCredentialSource",
    "AssumeRoleCredentialSource",
    "AuthenticationMechanism",
    "CredentialChain",
    "CredentialPolicy",
    "CredentialScope",
    "CredentialSource",
    "CredentialSourceType",
    "CredentialValidationCode",
    "CredentialValidationResult",
    "DefaultCredentialSource",
    "ExternalProcessCredentialSource",
    "ProfileCredentialSource",
    "SAFE_ENVIRONMENT_VARIABLES",
    "SENSITIVE_ENVIRONMENT_FRAGMENTS",
    "SecretReference",
    "WorkloadIdentityCredentialSource",
    "credential_source_data",
    "safe_environment_metadata",
    "validate_credential_source",
]
