"""
Identity-resource discovery for the OSHA cloud collector.

This module passively classifies provider-native identity resources already
collected by authorized provider adapters.

Supported identity systems include:

- AWS IAM
- AWS IAM Identity Center
- Microsoft Entra ID
- Azure managed identities
- Google Cloud IAM
- Google service accounts
- IBM Cloud IAM
- OpenStack Keystone
- generic SAML and OIDC federation

Discovery may use:

- provider resource type
- canonical resource kind
- platform identifier
- provider metadata
- normalized attributes
- tags and labels
- explicit adapter hints

Discovery must not:

- enumerate users directly from an identity provider
- attempt authentication
- request tokens
- test credentials
- retrieve secrets
- inspect passwords or password hashes
- retrieve private keys
- retrieve MFA seeds or recovery codes

Provider adapters remain responsible for authorized inventory collection.
"""

from __future__ import annotations

import re
from collections import Counter
from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass, field
from datetime import datetime, timezone
from enum import StrEnum
from types import MappingProxyType
from typing import Any

from ..core.models import (
    CloudResource,
    ResourceRef,
)
from .inventory import (
    IdentityLifecycleState,
    IdentityOrigin,
    IdentityPrincipalType,
    MFAState,
    PolicyType,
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
    """Normalize timezone-aware datetime to UTC."""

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


def _confidence(
    value: float,
) -> float:
    """Validate confidence score."""

    if not (
        0.0
        <= value
        <= 1.0
    ):
        raise ValueError(
            "confidence must be between "
            "0 and 1"
        )

    return value


def _freeze_mapping(
    values: Mapping[str, Any] | None,
) -> Mapping[str, Any]:
    """Return immutable shallow mapping."""

    if not values:
        return MappingProxyType({})

    return MappingProxyType(
        dict(values)
    )


def _token(
    value: Any,
) -> str:
    """Normalize metadata into a matching token."""

    if value is None:
        return ""

    if isinstance(
        value,
        Mapping,
    ):
        value = " ".join(
            f"{key} {item}"
            for key, item
            in value.items()
        )

    elif isinstance(
        value,
        (
            list,
            tuple,
            set,
            frozenset,
        ),
    ):
        value = " ".join(
            str(item)
            for item
            in value
        )

    return re.sub(
        r"[^a-z0-9]+",
        " ",
        str(
            value
        ).lower(),
    ).strip()


def _metadata_value(
    resource: CloudResource,
    keys: Sequence[str],
) -> Any:
    """Return first metadata value matching normalized keys."""

    expected = {
        _token(
            key
        )
        for key
        in keys
    }

    for values in (
        resource.attributes,
        resource.provider_data,
        resource.labels,
        resource.tags,
    ):
        for key, value in values.items():
            if (
                _token(
                    key
                )
                in expected
            ):
                return value

    return None


def _metadata_bool(
    resource: CloudResource,
    keys: Sequence[str],
) -> bool | None:
    """Return normalized boolean metadata."""

    value = _metadata_value(
        resource,
        keys,
    )

    if isinstance(
        value,
        bool,
    ):
        return value

    if isinstance(
        value,
        int,
    ):
        if value == 1:
            return True

        if value == 0:
            return False

    if isinstance(
        value,
        str,
    ):
        normalized = (
            value.strip().lower()
        )

        if normalized in {
            "true",
            "yes",
            "1",
            "enabled",
            "active",
            "required",
        }:
            return True

        if normalized in {
            "false",
            "no",
            "0",
            "disabled",
            "inactive",
        }:
            return False

    return None


# ---------------------------------------------------------------------------
# Discovery classification
# ---------------------------------------------------------------------------

class IdentityDiscoveryKind(StrEnum):
    """High-level discovered identity resource kind."""

    PRINCIPAL = "principal"

    POLICY = "policy"

    UNKNOWN = "unknown"


class IdentityDiscoverySource(StrEnum):
    """Evidence source used for identity classification."""

    EXPLICIT_HINT = "explicit_hint"

    PLATFORM = "platform"

    RESOURCE_KIND = "resource_kind"

    PROVIDER_METADATA = "provider_metadata"

    RESOURCE_ATTRIBUTES = "resource_attributes"

    RESOURCE_NAME = "resource_name"

    TAG = "tag"

    LABEL = "label"


# ---------------------------------------------------------------------------
# Identity definition
# ---------------------------------------------------------------------------

@dataclass(
    frozen=True,
    slots=True,
    kw_only=True,
)
class IdentityDefinition:
    """Known provider-native identity resource definition."""

    identity_type: str

    discovery_kind: IdentityDiscoveryKind

    aliases: tuple[
        str,
        ...
    ]

    principal_type: IdentityPrincipalType | None = None

    policy_type: PolicyType | None = None

    origin: IdentityOrigin = (
        IdentityOrigin.CLOUD_NATIVE
    )

    confidence: float = 0.90

    def __post_init__(self) -> None:
        object.__setattr__(
            self,
            "identity_type",
            _require_text(
                "identity_type",
                self.identity_type,
            ),
        )

        _confidence(
            self.confidence
        )

        object.__setattr__(
            self,
            "aliases",
            tuple(
                _token(
                    alias
                )
                for alias
                in self.aliases
            ),
        )

        if (
            self.discovery_kind
            == IdentityDiscoveryKind.PRINCIPAL
            and self.principal_type is None
        ):
            raise ValueError(
                "principal definition requires "
                "principal_type"
            )

        if (
            self.discovery_kind
            == IdentityDiscoveryKind.POLICY
            and self.policy_type is None
        ):
            raise ValueError(
                "policy definition requires "
                "policy_type"
            )


# ---------------------------------------------------------------------------
# Known provider definitions
# ---------------------------------------------------------------------------

IDENTITY_DEFINITIONS: tuple[
    IdentityDefinition,
    ...
] = (
    # AWS IAM
    IdentityDefinition(
        identity_type="aws.iam.user",
        discovery_kind=(
            IdentityDiscoveryKind.PRINCIPAL
        ),
        principal_type=(
            IdentityPrincipalType.USER
        ),
        aliases=(
            "aws iam user",
            "iam user",
            "aws iam users",
        ),
        confidence=0.99,
    ),

    IdentityDefinition(
        identity_type="aws.iam.group",
        discovery_kind=(
            IdentityDiscoveryKind.PRINCIPAL
        ),
        principal_type=(
            IdentityPrincipalType.GROUP
        ),
        aliases=(
            "aws iam group",
            "iam group",
        ),
        confidence=0.99,
    ),

    IdentityDefinition(
        identity_type="aws.iam.role",
        discovery_kind=(
            IdentityDiscoveryKind.PRINCIPAL
        ),
        principal_type=(
            IdentityPrincipalType.ROLE
        ),
        aliases=(
            "aws iam role",
            "iam role",
            "assumable role",
        ),
        confidence=0.99,
    ),

    IdentityDefinition(
        identity_type="aws.iam.root",
        discovery_kind=(
            IdentityDiscoveryKind.PRINCIPAL
        ),
        principal_type=(
            IdentityPrincipalType.ROOT
        ),
        aliases=(
            "aws root user",
            "aws account root",
            "root user",
        ),
        confidence=0.99,
    ),

    IdentityDefinition(
        identity_type="aws.iam.policy",
        discovery_kind=(
            IdentityDiscoveryKind.POLICY
        ),
        policy_type=(
            PolicyType.MANAGED
        ),
        aliases=(
            "aws iam policy",
            "iam managed policy",
            "customer managed policy",
        ),
        confidence=0.99,
    ),

    IdentityDefinition(
        identity_type="aws.iam.inline_policy",
        discovery_kind=(
            IdentityDiscoveryKind.POLICY
        ),
        policy_type=(
            PolicyType.INLINE
        ),
        aliases=(
            "aws iam inline policy",
            "iam inline policy",
        ),
        confidence=0.99,
    ),

    IdentityDefinition(
        identity_type="aws.organizations.scp",
        discovery_kind=(
            IdentityDiscoveryKind.POLICY
        ),
        policy_type=(
            PolicyType.SERVICE_CONTROL
        ),
        aliases=(
            "service control policy",
            "aws organizations scp",
            "organizations policy",
        ),
        confidence=0.99,
    ),

    IdentityDefinition(
        identity_type="aws.identity_center.user",
        discovery_kind=(
            IdentityDiscoveryKind.PRINCIPAL
        ),
        principal_type=(
            IdentityPrincipalType.USER
        ),
        origin=(
            IdentityOrigin.DIRECTORY
        ),
        aliases=(
            "identity center user",
            "aws sso user",
            "aws identity store user",
        ),
        confidence=0.98,
    ),

    IdentityDefinition(
        identity_type="aws.identity_center.group",
        discovery_kind=(
            IdentityDiscoveryKind.PRINCIPAL
        ),
        principal_type=(
            IdentityPrincipalType.GROUP
        ),
        origin=(
            IdentityOrigin.DIRECTORY
        ),
        aliases=(
            "identity center group",
            "aws sso group",
            "aws identity store group",
        ),
        confidence=0.98,
    ),

    # Microsoft Entra ID and Azure
    IdentityDefinition(
        identity_type="entra.user",
        discovery_kind=(
            IdentityDiscoveryKind.PRINCIPAL
        ),
        principal_type=(
            IdentityPrincipalType.USER
        ),
        origin=(
            IdentityOrigin.DIRECTORY
        ),
        aliases=(
            "microsoft entra user",
            "entra id user",
            "azure ad user",
            "microsoft graph user",
        ),
        confidence=0.99,
    ),

    IdentityDefinition(
        identity_type="entra.group",
        discovery_kind=(
            IdentityDiscoveryKind.PRINCIPAL
        ),
        principal_type=(
            IdentityPrincipalType.GROUP
        ),
        origin=(
            IdentityOrigin.DIRECTORY
        ),
        aliases=(
            "microsoft entra group",
            "entra id group",
            "azure ad group",
            "microsoft graph group",
        ),
        confidence=0.99,
    ),

    IdentityDefinition(
        identity_type="entra.application",
        discovery_kind=(
            IdentityDiscoveryKind.PRINCIPAL
        ),
        principal_type=(
            IdentityPrincipalType.APPLICATION
        ),
        origin=(
            IdentityOrigin.DIRECTORY
        ),
        aliases=(
            "entra application",
            "azure ad application",
            "application registration",
            "app registration",
        ),
        confidence=0.99,
    ),

    IdentityDefinition(
        identity_type="entra.service_principal",
        discovery_kind=(
            IdentityDiscoveryKind.PRINCIPAL
        ),
        principal_type=(
            IdentityPrincipalType.SERVICE_PRINCIPAL
        ),
        origin=(
            IdentityOrigin.DIRECTORY
        ),
        aliases=(
            "entra service principal",
            "azure ad service principal",
            "enterprise application",
            "microsoft graph service principal",
        ),
        confidence=0.99,
    ),

    IdentityDefinition(
        identity_type="azure.managed_identity",
        discovery_kind=(
            IdentityDiscoveryKind.PRINCIPAL
        ),
        principal_type=(
            IdentityPrincipalType.MANAGED_IDENTITY
        ),
        origin=(
            IdentityOrigin.WORKLOAD
        ),
        aliases=(
            "azure managed identity",
            "user assigned managed identity",
            "system assigned managed identity",
            "microsoft managedidentity",
        ),
        confidence=0.99,
    ),

    IdentityDefinition(
        identity_type="azure.role_definition",
        discovery_kind=(
            IdentityDiscoveryKind.PRINCIPAL
        ),
        principal_type=(
            IdentityPrincipalType.ROLE
        ),
        aliases=(
            "azure role definition",
            "microsoft authorization roledefinitions",
            "azure rbac role",
        ),
        confidence=0.98,
    ),

    IdentityDefinition(
        identity_type="entra.conditional_access",
        discovery_kind=(
            IdentityDiscoveryKind.POLICY
        ),
        policy_type=(
            PolicyType.CONDITIONAL_ACCESS
        ),
        origin=(
            IdentityOrigin.DIRECTORY
        ),
        aliases=(
            "conditional access policy",
            "entra conditional access",
            "azure ad conditional access",
        ),
        confidence=0.99,
    ),

    # Google Cloud IAM
    IdentityDefinition(
        identity_type="gcp.service_account",
        discovery_kind=(
            IdentityDiscoveryKind.PRINCIPAL
        ),
        principal_type=(
            IdentityPrincipalType.SERVICE_ACCOUNT
        ),
        origin=(
            IdentityOrigin.WORKLOAD
        ),
        aliases=(
            "google service account",
            "gcp service account",
            "iam serviceaccounts",
        ),
        confidence=0.99,
    ),

    IdentityDefinition(
        identity_type="gcp.iam.role",
        discovery_kind=(
            IdentityDiscoveryKind.PRINCIPAL
        ),
        principal_type=(
            IdentityPrincipalType.ROLE
        ),
        aliases=(
            "google cloud iam role",
            "gcp iam role",
            "custom iam role",
        ),
        confidence=0.99,
    ),

    IdentityDefinition(
        identity_type="gcp.iam.policy",
        discovery_kind=(
            IdentityDiscoveryKind.POLICY
        ),
        policy_type=(
            PolicyType.RESOURCE
        ),
        aliases=(
            "google cloud iam policy",
            "gcp iam policy",
            "resource iam policy",
        ),
        confidence=0.99,
    ),

    IdentityDefinition(
        identity_type="gcp.workload_identity",
        discovery_kind=(
            IdentityDiscoveryKind.PRINCIPAL
        ),
        principal_type=(
            IdentityPrincipalType.WORKLOAD_IDENTITY
        ),
        origin=(
            IdentityOrigin.FEDERATED
        ),
        aliases=(
            "workload identity",
            "workload identity pool",
            "workload identity provider",
            "gcp workload federation",
        ),
        confidence=0.97,
    ),

    # IBM Cloud IAM
    IdentityDefinition(
        identity_type="ibm.iam.user",
        discovery_kind=(
            IdentityDiscoveryKind.PRINCIPAL
        ),
        principal_type=(
            IdentityPrincipalType.USER
        ),
        aliases=(
            "ibm cloud iam user",
            "ibm account user",
        ),
        confidence=0.98,
    ),

    IdentityDefinition(
        identity_type="ibm.iam.service_id",
        discovery_kind=(
            IdentityDiscoveryKind.PRINCIPAL
        ),
        principal_type=(
            IdentityPrincipalType.SERVICE_ACCOUNT
        ),
        origin=(
            IdentityOrigin.WORKLOAD
        ),
        aliases=(
            "ibm cloud service id",
            "ibm service id",
        ),
        confidence=0.99,
    ),

    IdentityDefinition(
        identity_type="ibm.iam.policy",
        discovery_kind=(
            IdentityDiscoveryKind.POLICY
        ),
        policy_type=(
            PolicyType.MANAGED
        ),
        aliases=(
            "ibm cloud iam policy",
            "ibm access policy",
        ),
        confidence=0.98,
    ),

    # OpenStack Keystone
    IdentityDefinition(
        identity_type="openstack.keystone.user",
        discovery_kind=(
            IdentityDiscoveryKind.PRINCIPAL
        ),
        principal_type=(
            IdentityPrincipalType.USER
        ),
        aliases=(
            "openstack keystone user",
            "keystone user",
        ),
        confidence=0.99,
    ),

    IdentityDefinition(
        identity_type="openstack.keystone.group",
        discovery_kind=(
            IdentityDiscoveryKind.PRINCIPAL
        ),
        principal_type=(
            IdentityPrincipalType.GROUP
        ),
        aliases=(
            "openstack keystone group",
            "keystone group",
        ),
        confidence=0.99,
    ),

    IdentityDefinition(
        identity_type="openstack.keystone.role",
        discovery_kind=(
            IdentityDiscoveryKind.PRINCIPAL
        ),
        principal_type=(
            IdentityPrincipalType.ROLE
        ),
        aliases=(
            "openstack keystone role",
            "keystone role",
        ),
        confidence=0.99,
    ),

    # Generic federation
    IdentityDefinition(
        identity_type="generic.saml_identity",
        discovery_kind=(
            IdentityDiscoveryKind.PRINCIPAL
        ),
        principal_type=(
            IdentityPrincipalType.FEDERATED_IDENTITY
        ),
        origin=(
            IdentityOrigin.FEDERATED
        ),
        aliases=(
            "saml identity",
            "saml principal",
            "saml federation",
        ),
        confidence=0.85,
    ),

    IdentityDefinition(
        identity_type="generic.oidc_identity",
        discovery_kind=(
            IdentityDiscoveryKind.PRINCIPAL
        ),
        principal_type=(
            IdentityPrincipalType.FEDERATED_IDENTITY
        ),
        origin=(
            IdentityOrigin.FEDERATED
        ),
        aliases=(
            "oidc identity",
            "openid connect identity",
            "oidc principal",
        ),
        confidence=0.85,
    ),
)


# ---------------------------------------------------------------------------
# Evidence
# ---------------------------------------------------------------------------

@dataclass(
    frozen=True,
    slots=True,
    kw_only=True,
)
class IdentityDiscoveryEvidence:
    """Evidence supporting identity classification."""

    source: IdentityDiscoverySource

    description: str

    confidence: float

    value: str | None = None

    attributes: Mapping[str, Any] = field(
        default_factory=lambda: MappingProxyType({})
    )

    def __post_init__(self) -> None:
        object.__setattr__(
            self,
            "description",
            _require_text(
                "description",
                self.description,
            ),
        )

        _confidence(
            self.confidence
        )

        object.__setattr__(
            self,
            "attributes",
            _freeze_mapping(
                self.attributes
            ),
        )


# ---------------------------------------------------------------------------
# Explicit hint
# ---------------------------------------------------------------------------

@dataclass(
    frozen=True,
    slots=True,
    kw_only=True,
)
class IdentityDiscoveryHint:
    """Explicit provider-adapter identity classification."""

    identity_type: str

    discovery_kind: IdentityDiscoveryKind

    principal_type: IdentityPrincipalType | None = None

    policy_type: PolicyType | None = None

    origin: IdentityOrigin = (
        IdentityOrigin.CLOUD_NATIVE
    )

    lifecycle_state: IdentityLifecycleState = (
        IdentityLifecycleState.UNKNOWN
    )

    mfa_state: MFAState = (
        MFAState.UNKNOWN
    )

    external: bool | None = None

    privileged: bool | None = None

    confidence: float = 1.0

    attributes: Mapping[str, Any] = field(
        default_factory=lambda: MappingProxyType({})
    )

    def __post_init__(self) -> None:
        object.__setattr__(
            self,
            "identity_type",
            _require_text(
                "identity_type",
                self.identity_type,
            ),
        )

        _confidence(
            self.confidence
        )

        if (
            self.discovery_kind
            == IdentityDiscoveryKind.PRINCIPAL
            and self.principal_type is None
        ):
            raise ValueError(
                "principal hint requires "
                "principal_type"
            )

        if (
            self.discovery_kind
            == IdentityDiscoveryKind.POLICY
            and self.policy_type is None
        ):
            raise ValueError(
                "policy hint requires "
                "policy_type"
            )

        object.__setattr__(
            self,
            "attributes",
            _freeze_mapping(
                self.attributes
            ),
        )


# ---------------------------------------------------------------------------
# Discovery result
# ---------------------------------------------------------------------------

@dataclass(
    frozen=True,
    slots=True,
    kw_only=True,
)
class IdentityDiscoveryResult:
    """Normalized identity resource discovery result."""

    resource: ResourceRef

    identity_type: str

    discovery_kind: IdentityDiscoveryKind

    confidence: float

    principal_type: IdentityPrincipalType | None = None

    policy_type: PolicyType | None = None

    origin: IdentityOrigin = (
        IdentityOrigin.UNKNOWN
    )

    lifecycle_state: IdentityLifecycleState = (
        IdentityLifecycleState.UNKNOWN
    )

    mfa_state: MFAState = (
        MFAState.UNKNOWN
    )

    external: bool | None = None

    privileged: bool | None = None

    evidence: tuple[
        IdentityDiscoveryEvidence,
        ...
    ] = ()

    discovered_at: datetime = field(
        default_factory=utc_now
    )

    attributes: Mapping[str, Any] = field(
        default_factory=lambda: MappingProxyType({})
    )

    def __post_init__(self) -> None:
        object.__setattr__(
            self,
            "identity_type",
            _require_text(
                "identity_type",
                self.identity_type,
            ),
        )

        _confidence(
            self.confidence
        )

        if (
            self.discovery_kind
            == IdentityDiscoveryKind.PRINCIPAL
            and self.principal_type is None
        ):
            raise ValueError(
                "principal result requires "
                "principal_type"
            )

        if (
            self.discovery_kind
            == IdentityDiscoveryKind.POLICY
            and self.policy_type is None
        ):
            raise ValueError(
                "policy result requires "
                "policy_type"
            )

        object.__setattr__(
            self,
            "evidence",
            tuple(
                self.evidence
            ),
        )

        object.__setattr__(
            self,
            "discovered_at",
            _as_utc(
                "discovered_at",
                self.discovered_at,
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
# Configuration
# ---------------------------------------------------------------------------

@dataclass(
    frozen=True,
    slots=True,
    kw_only=True,
)
class IdentityDiscoveryConfig:
    """Passive identity discovery configuration."""

    minimum_confidence: float = 0.60

    allow_name_detection: bool = True

    allow_tag_detection: bool = True

    allow_label_detection: bool = True

    allow_unknown: bool = False

    def __post_init__(self) -> None:
        _confidence(
            self.minimum_confidence
        )


# ---------------------------------------------------------------------------
# Detector
# ---------------------------------------------------------------------------

class IdentityDetector:
    """Passive identity-resource classifier."""

    __slots__ = (
        "_config",
    )

    def __init__(
        self,
        *,
        config: IdentityDiscoveryConfig | None = None,
    ) -> None:
        self._config = (
            config
            or IdentityDiscoveryConfig()
        )

    @property
    def config(
        self,
    ) -> IdentityDiscoveryConfig:
        """Return discovery configuration."""

        return self._config

    def detect(
        self,
        resource: CloudResource,
        *,
        hint: IdentityDiscoveryHint | None = None,
    ) -> IdentityDiscoveryResult | None:
        """Classify one already-collected cloud resource."""

        if hint is not None:
            return IdentityDiscoveryResult(
                resource=resource.ref,
                identity_type=(
                    hint.identity_type
                ),
                discovery_kind=(
                    hint.discovery_kind
                ),
                confidence=(
                    hint.confidence
                ),
                principal_type=(
                    hint.principal_type
                ),
                policy_type=(
                    hint.policy_type
                ),
                origin=(
                    hint.origin
                ),
                lifecycle_state=(
                    hint.lifecycle_state
                ),
                mfa_state=(
                    hint.mfa_state
                ),
                external=(
                    hint.external
                ),
                privileged=(
                    hint.privileged
                ),
                evidence=(
                    IdentityDiscoveryEvidence(
                        source=(
                            IdentityDiscoverySource.EXPLICIT_HINT
                        ),
                        description=(
                            "identity classification "
                            "provided by authorized "
                            "provider adapter"
                        ),
                        confidence=(
                            hint.confidence
                        ),
                        value=(
                            hint.identity_type
                        ),
                    ),
                ),
                attributes=(
                    hint.attributes
                ),
            )

        candidates: dict[
            str,
            tuple[
                IdentityDefinition,
                list[
                    IdentityDiscoveryEvidence
                ],
            ],
        ] = {}

        self._detect_text(
            candidates,
            resource.platform,
            source=(
                IdentityDiscoverySource.PLATFORM
            ),
            confidence=0.90,
        )

        self._detect_mapping(
            candidates,
            resource.provider_data,
            source=(
                IdentityDiscoverySource.PROVIDER_METADATA
            ),
            confidence=0.95,
        )

        self._detect_mapping(
            candidates,
            resource.attributes,
            source=(
                IdentityDiscoverySource.RESOURCE_ATTRIBUTES
            ),
            confidence=0.90,
        )

        if (
            self._config.allow_name_detection
            and resource.name
        ):
            self._detect_text(
                candidates,
                resource.name,
                source=(
                    IdentityDiscoverySource.RESOURCE_NAME
                ),
                confidence=0.62,
            )

        if self._config.allow_tag_detection:
            self._detect_mapping(
                candidates,
                resource.tags,
                source=(
                    IdentityDiscoverySource.TAG
                ),
                confidence=0.65,
            )

        if self._config.allow_label_detection:
            self._detect_mapping(
                candidates,
                resource.labels,
                source=(
                    IdentityDiscoverySource.LABEL
                ),
                confidence=0.65,
            )

        if not candidates:
            if not self._config.allow_unknown:
                return None

            return IdentityDiscoveryResult(
                resource=resource.ref,
                identity_type="unknown",
                discovery_kind=(
                    IdentityDiscoveryKind.UNKNOWN
                ),
                confidence=0.50,
                evidence=(
                    IdentityDiscoveryEvidence(
                        source=(
                            IdentityDiscoverySource.RESOURCE_KIND
                        ),
                        description=(
                            "resource could not be "
                            "classified as a known "
                            "identity type"
                        ),
                        confidence=0.50,
                        value=(
                            resource.kind.value
                        ),
                    ),
                ),
            )

        definition, evidence = (
            self._select_candidate(
                candidates
            )
        )

        confidence = max(
            item.confidence
            for item
            in evidence
        )

        if (
            confidence
            < self._config.minimum_confidence
        ):
            return None

        return IdentityDiscoveryResult(
            resource=resource.ref,
            identity_type=(
                definition.identity_type
            ),
            discovery_kind=(
                definition.discovery_kind
            ),
            confidence=confidence,
            principal_type=(
                definition.principal_type
            ),
            policy_type=(
                definition.policy_type
            ),
            origin=(
                self._origin(
                    resource,
                    definition,
                )
            ),
            lifecycle_state=(
                self._lifecycle_state(
                    resource
                )
            ),
            mfa_state=(
                self._mfa_state(
                    resource
                )
            ),
            external=(
                _metadata_bool(
                    resource,
                    (
                        "external",
                        "guest",
                        "is_external",
                        "external_identity",
                    ),
                )
            ),
            privileged=(
                _metadata_bool(
                    resource,
                    (
                        "privileged",
                        "is_privileged",
                        "admin",
                        "administrator",
                    ),
                )
            ),
            evidence=tuple(
                sorted(
                    evidence,
                    key=lambda item: (
                        -item.confidence,
                        item.source.value,
                    ),
                )
            ),
        )

    def detect_many(
        self,
        resources: Iterable[
            CloudResource
        ],
        *,
        hints: Mapping[
            str,
            IdentityDiscoveryHint,
        ] | None = None,
    ) -> tuple[
        IdentityDiscoveryResult,
        ...
    ]:
        """Classify several normalized cloud resources."""

        hints = (
            hints
            or {}
        )

        results: list[
            IdentityDiscoveryResult
        ] = []

        for resource in resources:
            result = self.detect(
                resource,
                hint=hints.get(
                    resource.resource_id
                ),
            )

            if result is not None:
                results.append(
                    result
                )

        return tuple(
            sorted(
                results,
                key=lambda item: (
                    item.discovery_kind.value,
                    item.identity_type,
                    item.resource.resource_id,
                ),
            )
        )

    # ------------------------------------------------------------------
    # Matching
    # ------------------------------------------------------------------

    def _detect_mapping(
        self,
        candidates: dict[
            str,
            tuple[
                IdentityDefinition,
                list[
                    IdentityDiscoveryEvidence
                ],
            ],
        ],
        values: Mapping[str, Any],
        *,
        source: IdentityDiscoverySource,
        confidence: float,
    ) -> None:
        """Inspect metadata keys and values."""

        explicit_keys = {
            "type",
            "kind",
            "resource type",
            "principal type",
            "identity type",
            "object type",
            "policy type",
            "service",
            "product",
        }

        for key, value in values.items():
            key_token = _token(
                key
            )

            adjusted = (
                min(
                    1.0,
                    confidence + 0.03,
                )
                if key_token
                in explicit_keys
                else confidence
            )

            self._detect_text(
                candidates,
                f"{key} {value}",
                source=source,
                confidence=adjusted,
            )

    def _detect_text(
        self,
        candidates: dict[
            str,
            tuple[
                IdentityDefinition,
                list[
                    IdentityDiscoveryEvidence
                ],
            ],
        ],
        text: Any,
        *,
        source: IdentityDiscoverySource,
        confidence: float,
    ) -> None:
        """Match normalized text against known definitions."""

        normalized = _token(
            text
        )

        if not normalized:
            return

        padded = (
            f" {normalized} "
        )

        for definition in (
            IDENTITY_DEFINITIONS
        ):
            match: str | None = None

            for alias in definition.aliases:
                if (
                    normalized == alias
                    or (
                        f" {alias} "
                        in padded
                    )
                ):
                    match = alias

                    break

            if match is None:
                continue

            score = min(
                1.0,
                max(
                    confidence,
                    definition.confidence
                    if source
                    in {
                        IdentityDiscoverySource.PROVIDER_METADATA,
                        IdentityDiscoverySource.RESOURCE_ATTRIBUTES,
                    }
                    else confidence,
                ),
            )

            evidence = (
                IdentityDiscoveryEvidence(
                    source=source,
                    description=(
                        "identity type token matched "
                        "normalized resource metadata"
                    ),
                    confidence=score,
                    value=match,
                    attributes={
                        "identity_type": (
                            definition.identity_type
                        ),
                        "discovery_kind": (
                            definition.discovery_kind.value
                        ),
                    },
                )
            )

            existing = candidates.get(
                definition.identity_type
            )

            if existing is None:
                candidates[
                    definition.identity_type
                ] = (
                    definition,
                    [
                        evidence
                    ],
                )

            else:
                _, items = existing

                signature = (
                    evidence.source,
                    evidence.value,
                )

                if not any(
                    (
                        item.source,
                        item.value,
                    )
                    == signature
                    for item
                    in items
                ):
                    items.append(
                        evidence
                    )

    @staticmethod
    def _select_candidate(
        candidates: Mapping[
            str,
            tuple[
                IdentityDefinition,
                Sequence[
                    IdentityDiscoveryEvidence
                ],
            ],
        ],
    ) -> tuple[
        IdentityDefinition,
        tuple[
            IdentityDiscoveryEvidence,
            ...
        ],
    ]:
        """Select strongest identity classification candidate."""

        _, (
            definition,
            evidence,
        ) = max(
            candidates.items(),
            key=lambda item: (
                max(
                    point.confidence
                    for point
                    in item[1][1]
                ),
                len(
                    item[1][1]
                ),
                item[0],
            ),
        )

        return (
            definition,
            tuple(
                evidence
            ),
        )

    # ------------------------------------------------------------------
    # Metadata normalization
    # ------------------------------------------------------------------

    @staticmethod
    def _origin(
        resource: CloudResource,
        definition: IdentityDefinition,
    ) -> IdentityOrigin:
        """Derive identity origin from metadata."""

        value = _token(
            _metadata_value(
                resource,
                (
                    "origin",
                    "identity_origin",
                    "user_type",
                    "source",
                ),
            )
        )

        mapping = {
            "local":
                IdentityOrigin.LOCAL,
            "cloud native":
                IdentityOrigin.CLOUD_NATIVE,
            "directory":
                IdentityOrigin.DIRECTORY,
            "federated":
                IdentityOrigin.FEDERATED,
            "external":
                IdentityOrigin.EXTERNAL,
            "guest":
                IdentityOrigin.GUEST,
            "workload":
                IdentityOrigin.WORKLOAD,
        }

        return mapping.get(
            value,
            definition.origin,
        )

    @staticmethod
    def _lifecycle_state(
        resource: CloudResource,
    ) -> IdentityLifecycleState:
        """Derive normalized identity lifecycle state."""

        enabled = _metadata_bool(
            resource,
            (
                "enabled",
                "account_enabled",
                "active",
                "is_active",
            ),
        )

        if enabled is True:
            return (
                IdentityLifecycleState.ACTIVE
            )

        if enabled is False:
            return (
                IdentityLifecycleState.DISABLED
            )

        value = _token(
            _metadata_value(
                resource,
                (
                    "lifecycle_state",
                    "identity_state",
                    "account_status",
                    "status",
                ),
            )
        )

        aliases = {
            "active":
                IdentityLifecycleState.ACTIVE,
            "enabled":
                IdentityLifecycleState.ACTIVE,
            "disabled":
                IdentityLifecycleState.DISABLED,
            "inactive":
                IdentityLifecycleState.DISABLED,
            "suspended":
                IdentityLifecycleState.SUSPENDED,
            "locked":
                IdentityLifecycleState.LOCKED,
            "locked out":
                IdentityLifecycleState.LOCKED,
            "pending":
                IdentityLifecycleState.PENDING,
            "expired":
                IdentityLifecycleState.EXPIRED,
            "deleted":
                IdentityLifecycleState.DELETED,
        }

        return aliases.get(
            value,
            IdentityLifecycleState.UNKNOWN,
        )

    @staticmethod
    def _mfa_state(
        resource: CloudResource,
    ) -> MFAState:
        """Derive normalized MFA state."""

        enabled = _metadata_bool(
            resource,
            (
                "mfa_enabled",
                "mfa",
                "multifactor_enabled",
                "multi_factor_authentication",
            ),
        )

        if enabled is True:
            return MFAState.ENABLED

        if enabled is False:
            return MFAState.DISABLED

        value = _token(
            _metadata_value(
                resource,
                (
                    "mfa_state",
                    "mfa_status",
                    "authentication_strength",
                ),
            )
        )

        aliases = {
            "enabled":
                MFAState.ENABLED,
            "disabled":
                MFAState.DISABLED,
            "required":
                MFAState.REQUIRED,
            "enforced":
                MFAState.REQUIRED,
            "partial":
                MFAState.PARTIAL,
            "exempt":
                MFAState.EXEMPT,
            "not applicable":
                MFAState.NOT_APPLICABLE,
        }

        return aliases.get(
            value,
            MFAState.UNKNOWN,
        )


# ---------------------------------------------------------------------------
# Discovery inventory
# ---------------------------------------------------------------------------

@dataclass(
    frozen=True,
    slots=True,
    kw_only=True,
)
class IdentityDiscoveryInventory:
    """Immutable identity discovery results."""

    identities: tuple[
        IdentityDiscoveryResult,
        ...
    ]

    discovered_at: datetime = field(
        default_factory=utc_now
    )

    metadata: Mapping[str, Any] = field(
        default_factory=lambda: MappingProxyType({})
    )

    def __post_init__(self) -> None:
        object.__setattr__(
            self,
            "identities",
            tuple(
                self.identities
            ),
        )

        object.__setattr__(
            self,
            "discovered_at",
            _as_utc(
                "discovered_at",
                self.discovered_at,
            ),
        )

        object.__setattr__(
            self,
            "metadata",
            _freeze_mapping(
                self.metadata
            ),
        )

        seen: set[str] = set()

        for identity in self.identities:
            resource_id = (
                identity.resource.resource_id
            )

            if resource_id in seen:
                raise ValueError(
                    "duplicate discovered "
                    "identity resource: "
                    f"{resource_id}"
                )

            seen.add(
                resource_id
            )

    def __len__(
        self,
    ) -> int:
        return len(
            self.identities
        )

    def principals(
        self,
    ) -> tuple[
        IdentityDiscoveryResult,
        ...
    ]:
        """Return discovered principals."""

        return tuple(
            identity
            for identity
            in self.identities
            if (
                identity.discovery_kind
                == IdentityDiscoveryKind.PRINCIPAL
            )
        )

    def policies(
        self,
    ) -> tuple[
        IdentityDiscoveryResult,
        ...
    ]:
        """Return discovered policies."""

        return tuple(
            identity
            for identity
            in self.identities
            if (
                identity.discovery_kind
                == IdentityDiscoveryKind.POLICY
            )
        )

    def summary(
        self,
    ) -> dict[str, Any]:
        """Return identity-discovery summary."""

        types = Counter(
            item.identity_type
            for item
            in self.identities
        )

        kinds = Counter(
            item.discovery_kind.value
            for item
            in self.identities
        )

        principals = Counter(
            item.principal_type.value
            for item
            in self.identities
            if item.principal_type
            is not None
        )

        policies = Counter(
            item.policy_type.value
            for item
            in self.identities
            if item.policy_type
            is not None
        )

        origins = Counter(
            item.origin.value
            for item
            in self.identities
        )

        return {
            "identity_count": (
                len(
                    self.identities
                )
            ),
            "principal_count": (
                len(
                    self.principals()
                )
            ),
            "policy_count": (
                len(
                    self.policies()
                )
            ),
            "external_count": sum(
                1
                for item
                in self.identities
                if item.external is True
            ),
            "privileged_count": sum(
                1
                for item
                in self.identities
                if item.privileged is True
            ),
            "by_discovery_kind": dict(
                sorted(
                    kinds.items()
                )
            ),
            "by_identity_type": dict(
                sorted(
                    types.items()
                )
            ),
            "by_principal_type": dict(
                sorted(
                    principals.items()
                )
            ),
            "by_policy_type": dict(
                sorted(
                    policies.items()
                )
            ),
            "by_origin": dict(
                sorted(
                    origins.items()
                )
            ),
            "discovered_at": (
                self.discovered_at.isoformat()
            ),
        }


# ---------------------------------------------------------------------------
# Discovery service
# ---------------------------------------------------------------------------

class IdentityDiscovery:
    """High-level passive identity discovery service."""

    __slots__ = (
        "_detector",
    )

    def __init__(
        self,
        *,
        detector: IdentityDetector | None = None,
        config: IdentityDiscoveryConfig | None = None,
    ) -> None:
        if (
            detector is not None
            and config is not None
        ):
            raise ValueError(
                "provide detector or config, "
                "not both"
            )

        self._detector = (
            detector
            or IdentityDetector(
                config=config
            )
        )

    def discover(
        self,
        resources: Iterable[
            CloudResource
        ],
        *,
        hints: Mapping[
            str,
            IdentityDiscoveryHint,
        ] | None = None,
        metadata: Mapping[
            str,
            Any
        ] | None = None,
    ) -> IdentityDiscoveryInventory:
        """Discover identity resources from normalized cloud inventory."""

        return IdentityDiscoveryInventory(
            identities=(
                self._detector.detect_many(
                    resources,
                    hints=hints,
                )
            ),
            metadata=(
                metadata
                or {}
            ),
        )


# ---------------------------------------------------------------------------
# Dashboard representation
# ---------------------------------------------------------------------------

def identity_discovery_dashboard_data(
    inventory: IdentityDiscoveryInventory,
) -> dict[str, Any]:
    """Return identity discovery data for OSHA's API/console."""

    return {
        "summary": (
            inventory.summary()
        ),
        "identities": [
            {
                "resource_id": (
                    identity.resource.resource_id
                ),
                "provider": (
                    identity.resource.provider.value
                ),
                "identity_type": (
                    identity.identity_type
                ),
                "discovery_kind": (
                    identity.discovery_kind.value
                ),
                "principal_type": (
                    identity.principal_type.value
                    if identity.principal_type
                    else None
                ),
                "policy_type": (
                    identity.policy_type.value
                    if identity.policy_type
                    else None
                ),
                "origin": (
                    identity.origin.value
                ),
                "lifecycle_state": (
                    identity.lifecycle_state.value
                ),
                "mfa_state": (
                    identity.mfa_state.value
                ),
                "external": (
                    identity.external
                ),
                "privileged": (
                    identity.privileged
                ),
                "confidence": (
                    identity.confidence
                ),
                "evidence": [
                    {
                        "source": (
                            evidence.source.value
                        ),
                        "description": (
                            evidence.description
                        ),
                        "confidence": (
                            evidence.confidence
                        ),
                        "value": (
                            evidence.value
                        ),
                    }
                    for evidence
                    in identity.evidence
                ],
            }
            for identity
            in inventory.identities
        ],
    }


# ---------------------------------------------------------------------------
# Public API
# ---------------------------------------------------------------------------

__all__ = [
    "IDENTITY_DEFINITIONS",
    "IdentityDefinition",
    "IdentityDetector",
    "IdentityDiscovery",
    "IdentityDiscoveryConfig",
    "IdentityDiscoveryEvidence",
    "IdentityDiscoveryHint",
    "IdentityDiscoveryInventory",
    "IdentityDiscoveryKind",
    "IdentityDiscoveryResult",
    "IdentityDiscoverySource",
    "identity_discovery_dashboard_data",
]
