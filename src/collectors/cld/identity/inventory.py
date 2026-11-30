"""
Identity and access inventory for the OSHA cloud collector.

This module provides provider-neutral identity inventory for:

- human users
- groups
- roles
- service accounts
- managed identities
- workload identities
- applications
- service principals
- policies
- permissions
- credentials
- MFA posture
- role assignments
- group memberships
- policy attachments
- federation and trust relationships

Examples of provider-native identity systems include:

- AWS IAM
- AWS IAM Identity Center
- Microsoft Entra ID
- Azure managed identities
- Google Cloud IAM
- Google service accounts
- IBM Cloud IAM
- OpenStack Keystone

Security boundary:

This module may retain safe credential metadata such as:

- credential identifier
- credential type
- creation time
- expiration time
- last-used time
- enabled/disabled state

It must never retain:

- passwords
- password hashes
- private keys
- access-key secrets
- client secrets
- refresh tokens
- session tokens
- authentication cookies
- certificate private material
- recovery codes
- MFA seeds
"""

from __future__ import annotations

from collections import Counter, defaultdict
from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass, field
from datetime import datetime, timezone
from enum import StrEnum
from types import MappingProxyType
from typing import Any

from ..core.models import (
    CloudRelationship,
    CloudResource,
    RelationshipType,
    ResourceRef,
)


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def utc_now() -> datetime:
    """Return timezone-aware UTC time."""

    return datetime.now(
        timezone.utc
    )


def _as_utc(
    name: str,
    value: datetime,
) -> datetime:
    """Normalize a timezone-aware datetime to UTC."""

    if (
        value.tzinfo is None
        or value.utcoffset() is None
    ):
        raise ValueError(
            f"{name} must be timezone-aware"
        )

    return value.astimezone(
        timezone.utc
    )


def _require_text(
    name: str,
    value: str,
) -> str:
    """Validate required text."""

    value = value.strip()

    if not value:
        raise ValueError(
            f"{name} must not be empty"
        )

    return value


def _freeze_mapping(
    values: Mapping[str, Any] | None,
) -> Mapping[str, Any]:
    """Return an immutable shallow mapping."""

    if not values:
        return MappingProxyType({})

    return MappingProxyType(
        dict(values)
    )


def _relationship_type(
    preferred: str,
    fallback: str = "DEPENDS_ON",
) -> RelationshipType:
    """
    Return a relationship enum member with a compatibility fallback.

    This allows the identity subsystem to work before identity-specific
    RelationshipType members are added to core/models.py.
    """

    if hasattr(
        RelationshipType,
        preferred,
    ):
        return getattr(
            RelationshipType,
            preferred,
        )

    return getattr(
        RelationshipType,
        fallback,
    )


# ---------------------------------------------------------------------------
# Principal classification
# ---------------------------------------------------------------------------

class IdentityPrincipalType(StrEnum):
    """Normalized identity principal type."""

    USER = "user"

    GROUP = "group"

    ROLE = "role"

    SERVICE_ACCOUNT = "service_account"

    MANAGED_IDENTITY = "managed_identity"

    WORKLOAD_IDENTITY = "workload_identity"

    APPLICATION = "application"

    SERVICE_PRINCIPAL = "service_principal"

    FEDERATED_IDENTITY = "federated_identity"

    ANONYMOUS = "anonymous"

    ROOT = "root"

    OTHER = "other"

    UNKNOWN = "unknown"


# ---------------------------------------------------------------------------
# Principal lifecycle
# ---------------------------------------------------------------------------

class IdentityLifecycleState(StrEnum):
    """Normalized identity lifecycle state."""

    ACTIVE = "active"

    DISABLED = "disabled"

    SUSPENDED = "suspended"

    LOCKED = "locked"

    PENDING = "pending"

    EXPIRED = "expired"

    DELETED = "deleted"

    UNKNOWN = "unknown"


# ---------------------------------------------------------------------------
# Principal origin
# ---------------------------------------------------------------------------

class IdentityOrigin(StrEnum):
    """Origin or management boundary of an identity."""

    LOCAL = "local"

    CLOUD_NATIVE = "cloud_native"

    DIRECTORY = "directory"

    FEDERATED = "federated"

    EXTERNAL = "external"

    GUEST = "guest"

    WORKLOAD = "workload"

    UNKNOWN = "unknown"


# ---------------------------------------------------------------------------
# Credential types
# ---------------------------------------------------------------------------

class CredentialType(StrEnum):
    """Safe credential metadata classification."""

    PASSWORD = "password"

    ACCESS_KEY = "access_key"

    API_KEY = "api_key"

    CLIENT_SECRET = "client_secret"

    CERTIFICATE = "certificate"

    SSH_PUBLIC_KEY = "ssh_public_key"

    FEDERATED = "federated"

    MANAGED = "managed"

    SESSION = "session"

    OTHER = "other"

    UNKNOWN = "unknown"


# ---------------------------------------------------------------------------
# MFA
# ---------------------------------------------------------------------------

class MFAState(StrEnum):
    """Normalized multi-factor authentication state."""

    ENABLED = "enabled"

    DISABLED = "disabled"

    REQUIRED = "required"

    PARTIAL = "partial"

    EXEMPT = "exempt"

    NOT_APPLICABLE = "not_applicable"

    UNKNOWN = "unknown"


class MFAMethod(StrEnum):
    """Normalized MFA method."""

    AUTHENTICATOR_APP = "authenticator_app"

    FIDO2 = "fido2"

    SECURITY_KEY = "security_key"

    PASSKEY = "passkey"

    HARDWARE_TOKEN = "hardware_token"

    SOFTWARE_TOKEN = "software_token"

    CERTIFICATE = "certificate"

    SMS = "sms"

    PHONE_CALL = "phone_call"

    EMAIL = "email"

    OTHER = "other"

    UNKNOWN = "unknown"


# ---------------------------------------------------------------------------
# Policy and permission effects
# ---------------------------------------------------------------------------

class PermissionEffect(StrEnum):
    """Permission statement effect."""

    ALLOW = "allow"

    DENY = "deny"

    UNKNOWN = "unknown"


class PolicyType(StrEnum):
    """Normalized access-policy type."""

    MANAGED = "managed"

    INLINE = "inline"

    RESOURCE = "resource"

    SERVICE_CONTROL = "service_control"

    PERMISSION_BOUNDARY = "permission_boundary"

    SESSION = "session"

    CONDITIONAL_ACCESS = "conditional_access"

    CUSTOM = "custom"

    OTHER = "other"

    UNKNOWN = "unknown"


# ---------------------------------------------------------------------------
# Assignment types
# ---------------------------------------------------------------------------

class AssignmentType(StrEnum):
    """How access is assigned to a principal."""

    DIRECT = "direct"

    GROUP = "group"

    INHERITED = "inherited"

    FEDERATED = "federated"

    RESOURCE = "resource"

    TEMPORARY = "temporary"

    ELIGIBLE = "eligible"

    UNKNOWN = "unknown"


# ---------------------------------------------------------------------------
# Trust types
# ---------------------------------------------------------------------------

class TrustType(StrEnum):
    """Normalized identity trust relationship."""

    ASSUME_ROLE = "assume_role"

    FEDERATION = "federation"

    WORKLOAD_FEDERATION = "workload_federation"

    CROSS_ACCOUNT = "cross_account"

    CROSS_TENANT = "cross_tenant"

    APPLICATION = "application"

    DELEGATION = "delegation"

    UNKNOWN = "unknown"


# ---------------------------------------------------------------------------
# MFA configuration
# ---------------------------------------------------------------------------

@dataclass(
    frozen=True,
    slots=True,
    kw_only=True,
)
class MFAConfiguration:
    """MFA posture for an identity principal."""

    state: MFAState = (
        MFAState.UNKNOWN
    )

    methods: tuple[
        MFAMethod,
        ...
    ] = ()

    default_method: MFAMethod | None = None

    registered_at: datetime | None = None

    last_verified_at: datetime | None = None

    attributes: Mapping[str, Any] = field(
        default_factory=lambda: MappingProxyType({})
    )

    def __post_init__(self) -> None:
        object.__setattr__(
            self,
            "methods",
            tuple(
                dict.fromkeys(
                    self.methods
                )
            ),
        )

        if self.registered_at is not None:
            object.__setattr__(
                self,
                "registered_at",
                _as_utc(
                    "registered_at",
                    self.registered_at,
                ),
            )

        if self.last_verified_at is not None:
            object.__setattr__(
                self,
                "last_verified_at",
                _as_utc(
                    "last_verified_at",
                    self.last_verified_at,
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
# Credential metadata
# ---------------------------------------------------------------------------

@dataclass(
    frozen=True,
    slots=True,
    kw_only=True,
)
class IdentityCredential:
    """
    Safe credential metadata.

    secret_value, private_key, password, token, and similar secret material
    are intentionally not represented.
    """

    credential_id: str

    credential_type: CredentialType

    name: str | None = None

    enabled: bool | None = None

    created_at: datetime | None = None

    expires_at: datetime | None = None

    last_used_at: datetime | None = None

    last_rotated_at: datetime | None = None

    fingerprint: str | None = None

    issuer: str | None = None

    audience: str | None = None

    attributes: Mapping[str, Any] = field(
        default_factory=lambda: MappingProxyType({})
    )

    def __post_init__(self) -> None:
        object.__setattr__(
            self,
            "credential_id",
            _require_text(
                "credential_id",
                self.credential_id,
            ),
        )

        for name in (
            "created_at",
            "expires_at",
            "last_used_at",
            "last_rotated_at",
        ):
            value = getattr(
                self,
                name,
            )

            if value is not None:
                object.__setattr__(
                    self,
                    name,
                    _as_utc(
                        name,
                        value,
                    ),
                )

        object.__setattr__(
            self,
            "attributes",
            _freeze_mapping(
                self.attributes
            ),
        )

    def expired(
        self,
        *,
        now: datetime | None = None,
    ) -> bool | None:
        """Return whether the credential is expired."""

        if self.expires_at is None:
            return None

        evaluated_at = (
            _as_utc(
                "now",
                now,
            )
            if now is not None
            else utc_now()
        )

        return (
            self.expires_at
            <= evaluated_at
        )


# ---------------------------------------------------------------------------
# Identity principal
# ---------------------------------------------------------------------------

@dataclass(
    frozen=True,
    slots=True,
    kw_only=True,
)
class IdentityPrincipal:
    """Provider-neutral human or workload identity."""

    resource: CloudResource

    principal_type: IdentityPrincipalType

    principal_name: str

    display_name: str | None = None

    email: str | None = None

    lifecycle_state: IdentityLifecycleState = (
        IdentityLifecycleState.UNKNOWN
    )

    origin: IdentityOrigin = (
        IdentityOrigin.UNKNOWN
    )

    mfa: MFAConfiguration | None = None

    credentials: tuple[
        IdentityCredential,
        ...
    ] = ()

    group_resource_ids: tuple[
        str,
        ...
    ] = ()

    role_resource_ids: tuple[
        str,
        ...
    ] = ()

    policy_resource_ids: tuple[
        str,
        ...
    ] = ()

    owner_resource_ids: tuple[
        str,
        ...
    ] = ()

    home_tenant_id: str | None = None

    external: bool = False

    privileged: bool | None = None

    created_at: datetime | None = None

    last_sign_in_at: datetime | None = None

    last_activity_at: datetime | None = None

    metadata: Mapping[str, Any] = field(
        default_factory=lambda: MappingProxyType({})
    )

    def __post_init__(self) -> None:
        object.__setattr__(
            self,
            "principal_name",
            _require_text(
                "principal_name",
                self.principal_name,
            ),
        )

        if self.email is not None:
            object.__setattr__(
                self,
                "email",
                self.email.strip().lower(),
            )

        for name in (
            "credentials",
            "group_resource_ids",
            "role_resource_ids",
            "policy_resource_ids",
            "owner_resource_ids",
        ):
            object.__setattr__(
                self,
                name,
                tuple(
                    dict.fromkeys(
                        getattr(
                            self,
                            name,
                        )
                    )
                ),
            )

        for name in (
            "created_at",
            "last_sign_in_at",
            "last_activity_at",
        ):
            value = getattr(
                self,
                name,
            )

            if value is not None:
                object.__setattr__(
                    self,
                    name,
                    _as_utc(
                        name,
                        value,
                    ),
                )

        object.__setattr__(
            self,
            "metadata",
            _freeze_mapping(
                self.metadata
            ),
        )

    @property
    def ref(
        self,
    ) -> ResourceRef:
        """Return canonical resource reference."""

        return self.resource.ref

    @property
    def human(
        self,
    ) -> bool:
        """Return whether the principal represents a human user."""

        return self.principal_type in {
            IdentityPrincipalType.USER,
            IdentityPrincipalType.ROOT,
        }

    @property
    def workload(
        self,
    ) -> bool:
        """Return whether the principal represents workload identity."""

        return self.principal_type in {
            IdentityPrincipalType.SERVICE_ACCOUNT,
            IdentityPrincipalType.MANAGED_IDENTITY,
            IdentityPrincipalType.WORKLOAD_IDENTITY,
            IdentityPrincipalType.APPLICATION,
            IdentityPrincipalType.SERVICE_PRINCIPAL,
        }


# ---------------------------------------------------------------------------
# Group membership
# ---------------------------------------------------------------------------

@dataclass(
    frozen=True,
    slots=True,
    kw_only=True,
)
class GroupMembership:
    """Principal or group membership in a group."""

    member_resource_id: str

    group_resource_id: str

    assignment_type: AssignmentType = (
        AssignmentType.DIRECT
    )

    created_at: datetime | None = None

    expires_at: datetime | None = None

    attributes: Mapping[str, Any] = field(
        default_factory=lambda: MappingProxyType({})
    )

    def __post_init__(self) -> None:
        object.__setattr__(
            self,
            "member_resource_id",
            _require_text(
                "member_resource_id",
                self.member_resource_id,
            ),
        )

        object.__setattr__(
            self,
            "group_resource_id",
            _require_text(
                "group_resource_id",
                self.group_resource_id,
            ),
        )

        if (
            self.member_resource_id
            == self.group_resource_id
        ):
            raise ValueError(
                "identity cannot be a member "
                "of itself"
            )

        for name in (
            "created_at",
            "expires_at",
        ):
            value = getattr(
                self,
                name,
            )

            if value is not None:
                object.__setattr__(
                    self,
                    name,
                    _as_utc(
                        name,
                        value,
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
# Permission statement
# ---------------------------------------------------------------------------

@dataclass(
    frozen=True,
    slots=True,
    kw_only=True,
)
class PermissionStatement:
    """Normalized access-policy statement."""

    statement_id: str

    effect: PermissionEffect

    actions: tuple[
        str,
        ...
    ]

    resources: tuple[
        str,
        ...
    ] = ()

    not_actions: tuple[
        str,
        ...
    ] = ()

    not_resources: tuple[
        str,
        ...
    ] = ()

    conditions: Mapping[str, Any] = field(
        default_factory=lambda: MappingProxyType({})
    )

    attributes: Mapping[str, Any] = field(
        default_factory=lambda: MappingProxyType({})
    )

    def __post_init__(self) -> None:
        object.__setattr__(
            self,
            "statement_id",
            _require_text(
                "statement_id",
                self.statement_id,
            ),
        )

        for name in (
            "actions",
            "resources",
            "not_actions",
            "not_resources",
        ):
            object.__setattr__(
                self,
                name,
                tuple(
                    dict.fromkeys(
                        _require_text(
                            name,
                            item,
                        )
                        for item
                        in getattr(
                            self,
                            name,
                        )
                    )
                ),
            )

        if (
            not self.actions
            and not self.not_actions
        ):
            raise ValueError(
                "permission statement must "
                "contain actions or not_actions"
            )

        object.__setattr__(
            self,
            "conditions",
            _freeze_mapping(
                self.conditions
            ),
        )

        object.__setattr__(
            self,
            "attributes",
            _freeze_mapping(
                self.attributes
            ),
        )

    @property
    def wildcard_action(
        self,
    ) -> bool:
        """Return whether the statement allows a broad action wildcard."""

        return any(
            action in {
                "*",
                "*:*",
            }
            or action.endswith(
                ":*"
            )
            for action
            in self.actions
        )

    @property
    def wildcard_resource(
        self,
    ) -> bool:
        """Return whether the statement targets all resources."""

        return any(
            resource == "*"
            for resource
            in self.resources
        )


# ---------------------------------------------------------------------------
# Access policy
# ---------------------------------------------------------------------------

@dataclass(
    frozen=True,
    slots=True,
    kw_only=True,
)
class AccessPolicy:
    """Provider-neutral identity or resource access policy."""

    resource: CloudResource

    policy_type: PolicyType

    name: str

    version: str | None = None

    statements: tuple[
        PermissionStatement,
        ...
    ] = ()

    managed: bool | None = None

    default_version: bool | None = None

    attached_principal_ids: tuple[
        str,
        ...
    ] = ()

    attached_resource_ids: tuple[
        str,
        ...
    ] = ()

    created_at: datetime | None = None

    updated_at: datetime | None = None

    metadata: Mapping[str, Any] = field(
        default_factory=lambda: MappingProxyType({})
    )

    def __post_init__(self) -> None:
        object.__setattr__(
            self,
            "name",
            _require_text(
                "name",
                self.name,
            ),
        )

        object.__setattr__(
            self,
            "statements",
            tuple(
                self.statements
            ),
        )

        object.__setattr__(
            self,
            "attached_principal_ids",
            tuple(
                dict.fromkeys(
                    self.attached_principal_ids
                )
            ),
        )

        object.__setattr__(
            self,
            "attached_resource_ids",
            tuple(
                dict.fromkeys(
                    self.attached_resource_ids
                )
            ),
        )

        for name in (
            "created_at",
            "updated_at",
        ):
            value = getattr(
                self,
                name,
            )

            if value is not None:
                object.__setattr__(
                    self,
                    name,
                    _as_utc(
                        name,
                        value,
                    ),
                )

        object.__setattr__(
            self,
            "metadata",
            _freeze_mapping(
                self.metadata
            ),
        )

    @property
    def ref(
        self,
    ) -> ResourceRef:
        """Return canonical policy resource reference."""

        return self.resource.ref


# ---------------------------------------------------------------------------
# Role assignment
# ---------------------------------------------------------------------------

@dataclass(
    frozen=True,
    slots=True,
    kw_only=True,
)
class RoleAssignment:
    """Assignment of role/policy access to a principal."""

    assignment_id: str

    principal_resource_id: str

    role_resource_id: str

    scope_resource_id: str | None = None

    assignment_type: AssignmentType = (
        AssignmentType.DIRECT
    )

    eligible: bool = False

    active: bool = True

    created_at: datetime | None = None

    starts_at: datetime | None = None

    expires_at: datetime | None = None

    approved_by_resource_id: str | None = None

    attributes: Mapping[str, Any] = field(
        default_factory=lambda: MappingProxyType({})
    )

    def __post_init__(self) -> None:
        for name in (
            "assignment_id",
            "principal_resource_id",
            "role_resource_id",
        ):
            object.__setattr__(
                self,
                name,
                _require_text(
                    name,
                    getattr(
                        self,
                        name,
                    ),
                ),
            )

        for name in (
            "created_at",
            "starts_at",
            "expires_at",
        ):
            value = getattr(
                self,
                name,
            )

            if value is not None:
                object.__setattr__(
                    self,
                    name,
                    _as_utc(
                        name,
                        value,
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
# Policy attachment
# ---------------------------------------------------------------------------

@dataclass(
    frozen=True,
    slots=True,
    kw_only=True,
)
class PolicyAttachment:
    """Attachment of a policy to a principal, group, role, or resource."""

    policy_resource_id: str

    target_resource_id: str

    assignment_type: AssignmentType = (
        AssignmentType.DIRECT
    )

    scope_resource_id: str | None = None

    created_at: datetime | None = None

    attributes: Mapping[str, Any] = field(
        default_factory=lambda: MappingProxyType({})
    )

    def __post_init__(self) -> None:
        object.__setattr__(
            self,
            "policy_resource_id",
            _require_text(
                "policy_resource_id",
                self.policy_resource_id,
            ),
        )

        object.__setattr__(
            self,
            "target_resource_id",
            _require_text(
                "target_resource_id",
                self.target_resource_id,
            ),
        )

        if self.created_at is not None:
            object.__setattr__(
                self,
                "created_at",
                _as_utc(
                    "created_at",
                    self.created_at,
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
# Trust relationship
# ---------------------------------------------------------------------------

@dataclass(
    frozen=True,
    slots=True,
    kw_only=True,
)
class IdentityTrust:
    """Trust or federation relationship between identities."""

    trust_id: str

    source_resource_id: str

    target_resource_id: str

    trust_type: TrustType

    external_id_required: bool | None = None

    audience: str | None = None

    issuer: str | None = None

    conditions: Mapping[str, Any] = field(
        default_factory=lambda: MappingProxyType({})
    )

    attributes: Mapping[str, Any] = field(
        default_factory=lambda: MappingProxyType({})
    )

    def __post_init__(self) -> None:
        for name in (
            "trust_id",
            "source_resource_id",
            "target_resource_id",
        ):
            object.__setattr__(
                self,
                name,
                _require_text(
                    name,
                    getattr(
                        self,
                        name,
                    ),
                ),
            )

        if (
            self.source_resource_id
            == self.target_resource_id
        ):
            raise ValueError(
                "identity trust source and "
                "target must differ"
            )

        object.__setattr__(
            self,
            "conditions",
            _freeze_mapping(
                self.conditions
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
# Identity inventory
# ---------------------------------------------------------------------------

@dataclass(
    frozen=True,
    slots=True,
    kw_only=True,
)
class IdentityInventory:
    """Immutable provider-neutral identity inventory."""

    principals: tuple[
        IdentityPrincipal,
        ...
    ] = ()

    policies: tuple[
        AccessPolicy,
        ...
    ] = ()

    memberships: tuple[
        GroupMembership,
        ...
    ] = ()

    role_assignments: tuple[
        RoleAssignment,
        ...
    ] = ()

    policy_attachments: tuple[
        PolicyAttachment,
        ...
    ] = ()

    trusts: tuple[
        IdentityTrust,
        ...
    ] = ()

    collected_at: datetime = field(
        default_factory=utc_now
    )

    metadata: Mapping[str, Any] = field(
        default_factory=lambda: MappingProxyType({})
    )

    def __post_init__(self) -> None:
        for name in (
            "principals",
            "policies",
            "memberships",
            "role_assignments",
            "policy_attachments",
            "trusts",
        ):
            object.__setattr__(
                self,
                name,
                tuple(
                    getattr(
                        self,
                        name,
                    )
                ),
            )

        object.__setattr__(
            self,
            "collected_at",
            _as_utc(
                "collected_at",
                self.collected_at,
            ),
        )

        object.__setattr__(
            self,
            "metadata",
            _freeze_mapping(
                self.metadata
            ),
        )

        self._validate_uniqueness()

    def _validate_uniqueness(
        self,
    ) -> None:
        """Ensure canonical inventory identifiers are unique."""

        resources: set[str] = set()

        for resource in self.resources:
            if (
                resource.resource_id
                in resources
            ):
                raise ValueError(
                    "duplicate identity resource: "
                    f"{resource.resource_id}"
                )

            resources.add(
                resource.resource_id
            )

        assignments: set[str] = set()

        for assignment in (
            self.role_assignments
        ):
            if (
                assignment.assignment_id
                in assignments
            ):
                raise ValueError(
                    "duplicate role assignment: "
                    f"{assignment.assignment_id}"
                )

            assignments.add(
                assignment.assignment_id
            )

        trusts: set[str] = set()

        for trust in self.trusts:
            if trust.trust_id in trusts:
                raise ValueError(
                    "duplicate identity trust: "
                    f"{trust.trust_id}"
                )

            trusts.add(
                trust.trust_id
            )

    @property
    def resources(
        self,
    ) -> tuple[
        CloudResource,
        ...
    ]:
        """Return canonical identity and policy resources."""

        return (
            *(
                principal.resource
                for principal
                in self.principals
            ),
            *(
                policy.resource
                for policy
                in self.policies
            ),
        )

    def principal(
        self,
        resource_id: str,
    ) -> IdentityPrincipal | None:
        """Return principal by canonical resource identifier."""

        for principal in (
            self.principals
        ):
            if (
                principal.resource.resource_id
                == resource_id
            ):
                return principal

        return None

    def policy(
        self,
        resource_id: str,
    ) -> AccessPolicy | None:
        """Return policy by canonical resource identifier."""

        for policy in self.policies:
            if (
                policy.resource.resource_id
                == resource_id
            ):
                return policy

        return None

    def by_type(
        self,
        principal_type: IdentityPrincipalType,
    ) -> tuple[
        IdentityPrincipal,
        ...
    ]:
        """Return principals matching a normalized type."""

        return tuple(
            principal
            for principal
            in self.principals
            if (
                principal.principal_type
                == principal_type
            )
        )

    def summary(
        self,
    ) -> dict[str, Any]:
        """Return API/dashboard-friendly identity summary."""

        principal_types = Counter(
            principal.principal_type.value
            for principal
            in self.principals
        )

        lifecycle = Counter(
            principal.lifecycle_state.value
            for principal
            in self.principals
        )

        mfa = Counter(
            (
                principal.mfa.state.value
                if principal.mfa
                else MFAState.UNKNOWN.value
            )
            for principal
            in self.principals
            if principal.human
        )

        credential_types = Counter(
            credential.credential_type.value
            for principal
            in self.principals
            for credential
            in principal.credentials
        )

        policy_types = Counter(
            policy.policy_type.value
            for policy
            in self.policies
        )

        return {
            "principal_count": (
                len(
                    self.principals
                )
            ),
            "human_principal_count": sum(
                1
                for principal
                in self.principals
                if principal.human
            ),
            "workload_principal_count": sum(
                1
                for principal
                in self.principals
                if principal.workload
            ),
            "external_principal_count": sum(
                1
                for principal
                in self.principals
                if principal.external
            ),
            "privileged_principal_count": sum(
                1
                for principal
                in self.principals
                if principal.privileged is True
            ),
            "policy_count": (
                len(
                    self.policies
                )
            ),
            "membership_count": (
                len(
                    self.memberships
                )
            ),
            "role_assignment_count": (
                len(
                    self.role_assignments
                )
            ),
            "policy_attachment_count": (
                len(
                    self.policy_attachments
                )
            ),
            "trust_count": (
                len(
                    self.trusts
                )
            ),
            "credential_count": sum(
                len(
                    principal.credentials
                )
                for principal
                in self.principals
            ),
            "by_principal_type": dict(
                sorted(
                    principal_types.items()
                )
            ),
            "by_lifecycle_state": dict(
                sorted(
                    lifecycle.items()
                )
            ),
            "human_mfa": dict(
                sorted(
                    mfa.items()
                )
            ),
            "by_credential_type": dict(
                sorted(
                    credential_types.items()
                )
            ),
            "by_policy_type": dict(
                sorted(
                    policy_types.items()
                )
            ),
            "collected_at": (
                self.collected_at.isoformat()
            ),
        }


# ---------------------------------------------------------------------------
# Inventory index
# ---------------------------------------------------------------------------

class IdentityInventoryIndex:
    """Fast index over identity inventory."""

    __slots__ = (
        "_inventory",
        "_principals",
        "_policies",
        "_resources",
        "_native",
        "_groups_by_member",
        "_members_by_group",
        "_roles_by_principal",
        "_principals_by_role",
        "_policies_by_target",
        "_targets_by_policy",
        "_outgoing_trusts",
        "_incoming_trusts",
    )

    def __init__(
        self,
        inventory: IdentityInventory,
    ) -> None:
        self._inventory = inventory

        self._principals = {
            principal.resource.resource_id:
                principal
            for principal
            in inventory.principals
        }

        self._policies = {
            policy.resource.resource_id:
                policy
            for policy
            in inventory.policies
        }

        self._resources = {
            resource.resource_id:
                resource
            for resource
            in inventory.resources
        }

        self._native = {
            resource.native_id:
                resource
            for resource
            in inventory.resources
        }

        self._groups_by_member: dict[
            str,
            list[str],
        ] = defaultdict(
            list
        )

        self._members_by_group: dict[
            str,
            list[str],
        ] = defaultdict(
            list
        )

        self._roles_by_principal: dict[
            str,
            list[
                RoleAssignment
            ],
        ] = defaultdict(
            list
        )

        self._principals_by_role: dict[
            str,
            list[
                RoleAssignment
            ],
        ] = defaultdict(
            list
        )

        self._policies_by_target: dict[
            str,
            list[
                PolicyAttachment
            ],
        ] = defaultdict(
            list
        )

        self._targets_by_policy: dict[
            str,
            list[
                PolicyAttachment
            ],
        ] = defaultdict(
            list
        )

        self._outgoing_trusts: dict[
            str,
            list[
                IdentityTrust
            ],
        ] = defaultdict(
            list
        )

        self._incoming_trusts: dict[
            str,
            list[
                IdentityTrust
            ],
        ] = defaultdict(
            list
        )

        for membership in (
            inventory.memberships
        ):
            self._groups_by_member[
                membership.member_resource_id
            ].append(
                membership.group_resource_id
            )

            self._members_by_group[
                membership.group_resource_id
            ].append(
                membership.member_resource_id
            )

        for assignment in (
            inventory.role_assignments
        ):
            self._roles_by_principal[
                assignment.principal_resource_id
            ].append(
                assignment
            )

            self._principals_by_role[
                assignment.role_resource_id
            ].append(
                assignment
            )

        for attachment in (
            inventory.policy_attachments
        ):
            self._policies_by_target[
                attachment.target_resource_id
            ].append(
                attachment
            )

            self._targets_by_policy[
                attachment.policy_resource_id
            ].append(
                attachment
            )

        for trust in inventory.trusts:
            self._outgoing_trusts[
                trust.source_resource_id
            ].append(
                trust
            )

            self._incoming_trusts[
                trust.target_resource_id
            ].append(
                trust
            )

    @property
    def inventory(
        self,
    ) -> IdentityInventory:
        """Return indexed inventory."""

        return self._inventory

    def principal(
        self,
        resource_id: str,
    ) -> IdentityPrincipal | None:
        """Return identity principal."""

        return self._principals.get(
            resource_id
        )

    def policy(
        self,
        resource_id: str,
    ) -> AccessPolicy | None:
        """Return access policy."""

        return self._policies.get(
            resource_id
        )

    def resource(
        self,
        identifier: str,
    ) -> CloudResource | None:
        """Resolve canonical or provider-native identity resource."""

        return (
            self._resources.get(
                identifier
            )
            or self._native.get(
                identifier
            )
        )

    def groups_for(
        self,
        member_resource_id: str,
    ) -> tuple[
        IdentityPrincipal,
        ...
    ]:
        """Return groups containing a principal or nested group."""

        return tuple(
            group
            for resource_id
            in self._groups_by_member.get(
                member_resource_id,
                (),
            )
            if (
                group := self._principals.get(
                    resource_id
                )
            )
            is not None
        )

    def members_of(
        self,
        group_resource_id: str,
    ) -> tuple[
        IdentityPrincipal,
        ...
    ]:
        """Return direct members of a group."""

        return tuple(
            member
            for resource_id
            in self._members_by_group.get(
                group_resource_id,
                (),
            )
            if (
                member := self._principals.get(
                    resource_id
                )
            )
            is not None
        )

    def role_assignments_for(
        self,
        principal_resource_id: str,
    ) -> tuple[
        RoleAssignment,
        ...
    ]:
        """Return role assignments for a principal."""

        return tuple(
            self._roles_by_principal.get(
                principal_resource_id,
                (),
            )
        )

    def principals_with_role(
        self,
        role_resource_id: str,
    ) -> tuple[
        RoleAssignment,
        ...
    ]:
        """Return assignments using a role."""

        return tuple(
            self._principals_by_role.get(
                role_resource_id,
                (),
            )
        )

    def policy_attachments_for(
        self,
        target_resource_id: str,
    ) -> tuple[
        PolicyAttachment,
        ...
    ]:
        """Return policies attached to a target."""

        return tuple(
            self._policies_by_target.get(
                target_resource_id,
                (),
            )
        )

    def targets_for_policy(
        self,
        policy_resource_id: str,
    ) -> tuple[
        PolicyAttachment,
        ...
    ]:
        """Return targets receiving a policy."""

        return tuple(
            self._targets_by_policy.get(
                policy_resource_id,
                (),
            )
        )

    def outgoing_trusts(
        self,
        resource_id: str,
    ) -> tuple[
        IdentityTrust,
        ...
    ]:
        """Return trusts declared by a resource."""

        return tuple(
            self._outgoing_trusts.get(
                resource_id,
                (),
            )
        )

    def incoming_trusts(
        self,
        resource_id: str,
    ) -> tuple[
        IdentityTrust,
        ...
    ]:
        """Return trusts targeting a resource."""

        return tuple(
            self._incoming_trusts.get(
                resource_id,
                (),
            )
        )


# ---------------------------------------------------------------------------
# Builder
# ---------------------------------------------------------------------------

class IdentityInventoryBuilder:
    """Incremental identity inventory builder."""

    __slots__ = (
        "_principals",
        "_policies",
        "_memberships",
        "_role_assignments",
        "_policy_attachments",
        "_trusts",
        "_metadata",
    )

    def __init__(
        self,
        *,
        metadata: Mapping[str, Any] | None = None,
    ) -> None:
        self._principals: dict[
            str,
            IdentityPrincipal,
        ] = {}

        self._policies: dict[
            str,
            AccessPolicy,
        ] = {}

        self._memberships: list[
            GroupMembership
        ] = []

        self._role_assignments: dict[
            str,
            RoleAssignment,
        ] = {}

        self._policy_attachments: list[
            PolicyAttachment
        ] = []

        self._trusts: dict[
            str,
            IdentityTrust,
        ] = {}

        self._metadata = dict(
            metadata
            or {}
        )

    def add_principal(
        self,
        principal: IdentityPrincipal,
        *,
        replace: bool = False,
    ) -> IdentityInventoryBuilder:
        """Add a principal."""

        resource_id = (
            principal.resource.resource_id
        )

        if (
            resource_id
            in self._principals
            and not replace
        ):
            raise ValueError(
                "identity principal already "
                f"registered: {resource_id}"
            )

        self._principals[
            resource_id
        ] = principal

        return self

    def add_policy(
        self,
        policy: AccessPolicy,
        *,
        replace: bool = False,
    ) -> IdentityInventoryBuilder:
        """Add an access policy."""

        resource_id = (
            policy.resource.resource_id
        )

        if (
            resource_id
            in self._policies
            and not replace
        ):
            raise ValueError(
                "identity policy already "
                f"registered: {resource_id}"
            )

        self._policies[
            resource_id
        ] = policy

        return self

    def add_membership(
        self,
        membership: GroupMembership,
    ) -> IdentityInventoryBuilder:
        """Add group membership."""

        self._memberships.append(
            membership
        )

        return self

    def add_role_assignment(
        self,
        assignment: RoleAssignment,
        *,
        replace: bool = False,
    ) -> IdentityInventoryBuilder:
        """Add role assignment."""

        if (
            assignment.assignment_id
            in self._role_assignments
            and not replace
        ):
            raise ValueError(
                "role assignment already "
                f"registered: "
                f"{assignment.assignment_id}"
            )

        self._role_assignments[
            assignment.assignment_id
        ] = assignment

        return self

    def add_policy_attachment(
        self,
        attachment: PolicyAttachment,
    ) -> IdentityInventoryBuilder:
        """Add policy attachment."""

        self._policy_attachments.append(
            attachment
        )

        return self

    def add_trust(
        self,
        trust: IdentityTrust,
        *,
        replace: bool = False,
    ) -> IdentityInventoryBuilder:
        """Add trust relationship."""

        if (
            trust.trust_id
            in self._trusts
            and not replace
        ):
            raise ValueError(
                "identity trust already "
                f"registered: {trust.trust_id}"
            )

        self._trusts[
            trust.trust_id
        ] = trust

        return self

    def build(
        self,
    ) -> IdentityInventory:
        """Build immutable identity inventory."""

        return IdentityInventory(
            principals=tuple(
                sorted(
                    self._principals.values(),
                    key=lambda principal: (
                        principal.principal_type.value,
                        principal.display_name
                        or principal.principal_name,
                        principal.resource.resource_id,
                    ),
                )
            ),
            policies=tuple(
                sorted(
                    self._policies.values(),
                    key=lambda policy: (
                        policy.policy_type.value,
                        policy.name,
                        policy.resource.resource_id,
                    ),
                )
            ),
            memberships=tuple(
                self._memberships
            ),
            role_assignments=tuple(
                sorted(
                    self._role_assignments.values(),
                    key=lambda assignment: (
                        assignment.principal_resource_id,
                        assignment.role_resource_id,
                        assignment.assignment_id,
                    ),
                )
            ),
            policy_attachments=tuple(
                self._policy_attachments
            ),
            trusts=tuple(
                sorted(
                    self._trusts.values(),
                    key=lambda trust: (
                        trust.source_resource_id,
                        trust.target_resource_id,
                        trust.trust_id,
                    ),
                )
            ),
            metadata=self._metadata,
        )


# ---------------------------------------------------------------------------
# Relationship generation
# ---------------------------------------------------------------------------

def identity_relationships(
    inventory: IdentityInventory,
    *,
    additional_resources: Iterable[
        CloudResource
    ] = (),
) -> tuple[
    CloudRelationship,
    ...
]:
    """Build identity membership, assignment, policy, and trust edges."""

    resource_list = (
        *inventory.resources,
        *tuple(
            additional_resources
        ),
    )

    resources = {
        resource.resource_id:
            resource
        for resource
        in resource_list
    }

    native = {
        resource.native_id:
            resource
        for resource
        in resource_list
    }

    def resolve(
        identifier: str | None,
    ) -> CloudResource | None:
        if identifier is None:
            return None

        return (
            resources.get(
                identifier
            )
            or native.get(
                identifier
            )
        )

    relationships: list[
        CloudRelationship
    ] = []

    seen: set[
        tuple[
            str,
            str,
            RelationshipType,
            str,
        ]
    ] = set()

    def add(
        source: ResourceRef,
        target: ResourceRef,
        preferred_relationship: str,
        evidence: str,
        *,
        attributes: Mapping[
            str,
            Any
        ] | None = None,
    ) -> None:
        if (
            source.resource_id
            == target.resource_id
        ):
            return

        relationship = (
            _relationship_type(
                preferred_relationship
            )
        )

        semantic = (
            preferred_relationship.lower()
        )

        key = (
            source.resource_id,
            target.resource_id,
            relationship,
            semantic,
        )

        if key in seen:
            return

        seen.add(
            key
        )

        relationships.append(
            CloudRelationship(
                source=source,
                target=target,
                relationship=relationship,
                confidence=1.0,
                evidence=(
                    evidence,
                ),
                attributes={
                    **dict(
                        attributes
                        or {}
                    ),
                    "identity.relationship": (
                        semantic
                    ),
                },
            )
        )

    for membership in (
        inventory.memberships
    ):
        member = resolve(
            membership.member_resource_id
        )

        group = resolve(
            membership.group_resource_id
        )

        if (
            member is not None
            and group is not None
        ):
            add(
                member.ref,
                group.ref,
                "MEMBER_OF",
                (
                    "normalized identity group "
                    "membership"
                ),
                attributes={
                    "identity.assignment.type": (
                        membership.assignment_type.value
                    ),
                },
            )

    for assignment in (
        inventory.role_assignments
    ):
        principal = resolve(
            assignment.principal_resource_id
        )

        role = resolve(
            assignment.role_resource_id
        )

        scope = resolve(
            assignment.scope_resource_id
        )

        if (
            principal is not None
            and role is not None
        ):
            add(
                principal.ref,
                role.ref,
                "ASSIGNED_TO",
                (
                    "normalized identity role "
                    "assignment"
                ),
                attributes={
                    "identity.assignment.id": (
                        assignment.assignment_id
                    ),
                    "identity.assignment.type": (
                        assignment.assignment_type.value
                    ),
                    "identity.assignment.eligible": (
                        assignment.eligible
                    ),
                    "identity.assignment.active": (
                        assignment.active
                    ),
                    "identity.assignment.scope": (
                        assignment.scope_resource_id
                    ),
                },
            )

        if (
            role is not None
            and scope is not None
        ):
            add(
                role.ref,
                scope.ref,
                "GRANTS_ACCESS_TO",
                (
                    "identity role assignment "
                    "references access scope"
                ),
                attributes={
                    "identity.assignment.id": (
                        assignment.assignment_id
                    ),
                },
            )

    for attachment in (
        inventory.policy_attachments
    ):
        policy = resolve(
            attachment.policy_resource_id
        )

        target = resolve(
            attachment.target_resource_id
        )

        scope = resolve(
            attachment.scope_resource_id
        )

        if (
            policy is not None
            and target is not None
        ):
            add(
                target.ref,
                policy.ref,
                "GOVERNED_BY",
                (
                    "normalized identity policy "
                    "attachment"
                ),
                attributes={
                    "identity.assignment.type": (
                        attachment.assignment_type.value
                    ),
                    "identity.assignment.scope": (
                        attachment.scope_resource_id
                    ),
                },
            )

        if (
            policy is not None
            and scope is not None
        ):
            add(
                policy.ref,
                scope.ref,
                "GRANTS_ACCESS_TO",
                (
                    "identity policy attachment "
                    "references access scope"
                ),
            )

    for policy in inventory.policies:
        for principal_id in (
            policy.attached_principal_ids
        ):
            principal = resolve(
                principal_id
            )

            if principal is not None:
                add(
                    principal.ref,
                    policy.resource.ref,
                    "GOVERNED_BY",
                    (
                        "access policy references "
                        "attached principal"
                    ),
                )

        for resource_id in (
            policy.attached_resource_ids
        ):
            attached_resource = resolve(
                resource_id
            )

            if attached_resource is not None:
                add(
                    policy.resource.ref,
                    attached_resource.ref,
                    "GRANTS_ACCESS_TO",
                    (
                        "access policy references "
                        "attached cloud resource"
                    ),
                )

    for trust in inventory.trusts:
        source = resolve(
            trust.source_resource_id
        )

        target = resolve(
            trust.target_resource_id
        )

        if (
            source is not None
            and target is not None
        ):
            add(
                source.ref,
                target.ref,
                "TRUSTS",
                (
                    "normalized identity trust "
                    "relationship"
                ),
                attributes={
                    "identity.trust.id": (
                        trust.trust_id
                    ),
                    "identity.trust.type": (
                        trust.trust_type.value
                    ),
                    "identity.trust.external_id_required": (
                        trust.external_id_required
                    ),
                    "identity.trust.issuer": (
                        trust.issuer
                    ),
                    "identity.trust.audience": (
                        trust.audience
                    ),
                },
            )

    for principal in inventory.principals:
        for owner_id in (
            principal.owner_resource_ids
        ):
            owner = resolve(
                owner_id
            )

            if owner is not None:
                add(
                    owner.ref,
                    principal.resource.ref,
                    "OWNS",
                    (
                        "identity principal references "
                        "normalized owner"
                    ),
                )

    return tuple(
        relationships
    )


# ---------------------------------------------------------------------------
# Validation
# ---------------------------------------------------------------------------

def validate_identity_inventory(
    inventory: IdentityInventory,
    *,
    additional_resources: Iterable[
        CloudResource
    ] = (),
) -> tuple[str, ...]:
    """
    Validate identity references.

    Returns unresolved-reference descriptions rather than rejecting partial
    inventories. Cross-account and cross-tenant references may legitimately
    be absent from the current collection scope.
    """

    known = {
        resource.resource_id
        for resource
        in (
            *inventory.resources,
            *tuple(
                additional_resources
            ),
        )
    }

    known.update(
        resource.native_id
        for resource
        in (
            *inventory.resources,
            *tuple(
                additional_resources
            ),
        )
    )

    unresolved: list[str] = []

    def check(
        label: str,
        identifier: str | None,
    ) -> None:
        if (
            identifier is not None
            and identifier not in known
        ):
            unresolved.append(
                f"{label}: {identifier}"
            )

    for membership in (
        inventory.memberships
    ):
        check(
            "membership member",
            membership.member_resource_id,
        )

        check(
            "membership group",
            membership.group_resource_id,
        )

    for assignment in (
        inventory.role_assignments
    ):
        check(
            "role assignment principal",
            assignment.principal_resource_id,
        )

        check(
            "role assignment role",
            assignment.role_resource_id,
        )

        check(
            "role assignment scope",
            assignment.scope_resource_id,
        )

    for attachment in (
        inventory.policy_attachments
    ):
        check(
            "policy attachment policy",
            attachment.policy_resource_id,
        )

        check(
            "policy attachment target",
            attachment.target_resource_id,
        )

        check(
            "policy attachment scope",
            attachment.scope_resource_id,
        )

    for trust in inventory.trusts:
        check(
            "trust source",
            trust.source_resource_id,
        )

        check(
            "trust target",
            trust.target_resource_id,
        )

    return tuple(
        unresolved
    )


# ---------------------------------------------------------------------------
# Dashboard representation
# ---------------------------------------------------------------------------

def identity_dashboard_data(
    inventory: IdentityInventory,
) -> dict[str, Any]:
    """Return identity inventory suitable for OSHA's API/console."""

    return {
        "summary": (
            inventory.summary()
        ),
        "principals": [
            {
                "resource_id": (
                    principal.resource.resource_id
                ),
                "name": (
                    principal.display_name
                    or principal.principal_name
                ),
                "principal_name": (
                    principal.principal_name
                ),
                "principal_type": (
                    principal.principal_type.value
                ),
                "lifecycle_state": (
                    principal.lifecycle_state.value
                ),
                "origin": (
                    principal.origin.value
                ),
                "external": (
                    principal.external
                ),
                "privileged": (
                    principal.privileged
                ),
                "mfa_state": (
                    principal.mfa.state.value
                    if principal.mfa
                    else MFAState.UNKNOWN.value
                ),
                "mfa_methods": (
                    [
                        method.value
                        for method
                        in principal.mfa.methods
                    ]
                    if principal.mfa
                    else []
                ),
                "credential_count": (
                    len(
                        principal.credentials
                    )
                ),
                "group_count": (
                    len(
                        principal.group_resource_ids
                    )
                ),
                "role_count": (
                    len(
                        principal.role_resource_ids
                    )
                ),
                "policy_count": (
                    len(
                        principal.policy_resource_ids
                    )
                ),
                "last_sign_in_at": (
                    principal.last_sign_in_at.isoformat()
                    if principal.last_sign_in_at
                    else None
                ),
                "last_activity_at": (
                    principal.last_activity_at.isoformat()
                    if principal.last_activity_at
                    else None
                ),
            }
            for principal
            in inventory.principals
        ],
        "policies": [
            {
                "resource_id": (
                    policy.resource.resource_id
                ),
                "name": (
                    policy.name
                ),
                "policy_type": (
                    policy.policy_type.value
                ),
                "version": (
                    policy.version
                ),
                "managed": (
                    policy.managed
                ),
                "statement_count": (
                    len(
                        policy.statements
                    )
                ),
                "allow_statement_count": sum(
                    1
                    for statement
                    in policy.statements
                    if (
                        statement.effect
                        == PermissionEffect.ALLOW
                    )
                ),
                "deny_statement_count": sum(
                    1
                    for statement
                    in policy.statements
                    if (
                        statement.effect
                        == PermissionEffect.DENY
                    )
                ),
                "wildcard_action_statement_count": sum(
                    1
                    for statement
                    in policy.statements
                    if statement.wildcard_action
                ),
                "wildcard_resource_statement_count": sum(
                    1
                    for statement
                    in policy.statements
                    if statement.wildcard_resource
                ),
            }
            for policy
            in inventory.policies
        ],
        "role_assignments": [
            {
                "assignment_id": (
                    assignment.assignment_id
                ),
                "principal_resource_id": (
                    assignment.principal_resource_id
                ),
                "role_resource_id": (
                    assignment.role_resource_id
                ),
                "scope_resource_id": (
                    assignment.scope_resource_id
                ),
                "assignment_type": (
                    assignment.assignment_type.value
                ),
                "eligible": (
                    assignment.eligible
                ),
                "active": (
                    assignment.active
                ),
                "starts_at": (
                    assignment.starts_at.isoformat()
                    if assignment.starts_at
                    else None
                ),
                "expires_at": (
                    assignment.expires_at.isoformat()
                    if assignment.expires_at
                    else None
                ),
            }
            for assignment
            in inventory.role_assignments
        ],
        "trusts": [
            {
                "trust_id": (
                    trust.trust_id
                ),
                "source_resource_id": (
                    trust.source_resource_id
                ),
                "target_resource_id": (
                    trust.target_resource_id
                ),
                "trust_type": (
                    trust.trust_type.value
                ),
                "external_id_required": (
                    trust.external_id_required
                ),
                "issuer": (
                    trust.issuer
                ),
                "audience": (
                    trust.audience
                ),
            }
            for trust
            in inventory.trusts
        ],
    }


# ---------------------------------------------------------------------------
# Public API
# ---------------------------------------------------------------------------

__all__ = [
    "AccessPolicy",
    "AssignmentType",
    "CredentialType",
    "GroupMembership",
    "IdentityCredential",
    "IdentityInventory",
    "IdentityInventoryBuilder",
    "IdentityInventoryIndex",
    "IdentityLifecycleState",
    "IdentityOrigin",
    "IdentityPrincipal",
    "IdentityPrincipalType",
    "IdentityTrust",
    "MFAConfiguration",
    "MFAMethod",
    "MFAState",
    "PermissionEffect",
    "PermissionStatement",
    "PolicyAttachment",
    "PolicyType",
    "RoleAssignment",
    "TrustType",
    "identity_dashboard_data",
    "identity_relationships",
    "validate_identity_inventory",
]
