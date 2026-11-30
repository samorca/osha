"""
Identity-security posture analysis for the OSHA cloud collector.

This module evaluates normalized identity inventory for posture findings
including:

- human identities without MFA
- privileged identities without MFA
- stale human identities
- stale workload identities
- stale credentials
- expired credentials
- credentials that do not expire
- disabled identities with active credentials
- broad wildcard allow policies
- privileged external identities
- permanent privileged role assignments
- expired role assignments
- risky cross-account / cross-tenant trusts
- trusts without external-ID protection
- orphaned workload identities
- ownerless applications/service principals
- root identities
- unknown MFA posture

The module is observational. It does not:

- disable identities
- rotate credentials
- revoke sessions
- remove role assignments
- edit policies
- change MFA configuration
- alter federation or trust relationships

Thresholds are configurable policy defaults and are not provider-specific
security guarantees.
"""

from __future__ import annotations

from collections import Counter
from collections.abc import Mapping
from dataclasses import dataclass, field
from datetime import datetime, timezone
from enum import StrEnum
from types import MappingProxyType
from typing import Any

from .inventory import (
    AccessPolicy,
    AssignmentType,
    CredentialType,
    IdentityCredential,
    IdentityInventory,
    IdentityLifecycleState,
    IdentityPrincipal,
    IdentityPrincipalType,
    IdentityTrust,
    MFAState,
    PermissionEffect,
    RoleAssignment,
    TrustType,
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


def _freeze_mapping(
    values: Mapping[str, Any] | None,
) -> Mapping[str, Any]:
    """Return immutable shallow mapping."""

    if not values:
        return MappingProxyType({})

    return MappingProxyType(
        dict(values)
    )


# ---------------------------------------------------------------------------
# Finding severity
# ---------------------------------------------------------------------------

class IdentityPostureSeverity(StrEnum):
    """Identity security finding severity."""

    INFO = "info"

    LOW = "low"

    MEDIUM = "medium"

    HIGH = "high"

    CRITICAL = "critical"


SEVERITY_ORDER: Mapping[
    IdentityPostureSeverity,
    int,
] = MappingProxyType(
    {
        IdentityPostureSeverity.INFO: 0,
        IdentityPostureSeverity.LOW: 1,
        IdentityPostureSeverity.MEDIUM: 2,
        IdentityPostureSeverity.HIGH: 3,
        IdentityPostureSeverity.CRITICAL: 4,
    }
)


# ---------------------------------------------------------------------------
# Finding category
# ---------------------------------------------------------------------------

class IdentityPostureCategory(StrEnum):
    """Security domain represented by a posture finding."""

    AUTHENTICATION = "authentication"

    CREDENTIAL = "credential"

    PRIVILEGE = "privilege"

    POLICY = "policy"

    LIFECYCLE = "lifecycle"

    OWNERSHIP = "ownership"

    TRUST = "trust"

    FEDERATION = "federation"

    HYGIENE = "hygiene"


# ---------------------------------------------------------------------------
# Finding type
# ---------------------------------------------------------------------------

class IdentityPostureFindingType(StrEnum):
    """Normalized identity posture finding."""

    MFA_DISABLED = "mfa_disabled"

    MFA_UNKNOWN = "mfa_unknown"

    PRIVILEGED_WITHOUT_MFA = (
        "privileged_without_mfa"
    )

    ROOT_IDENTITY = "root_identity"

    STALE_HUMAN_IDENTITY = (
        "stale_human_identity"
    )

    STALE_WORKLOAD_IDENTITY = (
        "stale_workload_identity"
    )

    STALE_CREDENTIAL = (
        "stale_credential"
    )

    EXPIRED_CREDENTIAL = (
        "expired_credential"
    )

    NON_EXPIRING_CREDENTIAL = (
        "non_expiring_credential"
    )

    DISABLED_IDENTITY_ACTIVE_CREDENTIAL = (
        "disabled_identity_active_credential"
    )

    WILDCARD_ACTION_POLICY = (
        "wildcard_action_policy"
    )

    WILDCARD_RESOURCE_POLICY = (
        "wildcard_resource_policy"
    )

    FULL_WILDCARD_ALLOW = (
        "full_wildcard_allow"
    )

    PRIVILEGED_EXTERNAL_IDENTITY = (
        "privileged_external_identity"
    )

    PERMANENT_PRIVILEGED_ASSIGNMENT = (
        "permanent_privileged_assignment"
    )

    EXPIRED_ROLE_ASSIGNMENT = (
        "expired_role_assignment"
    )

    OWNERLESS_WORKLOAD_IDENTITY = (
        "ownerless_workload_identity"
    )

    CROSS_ACCOUNT_TRUST = (
        "cross_account_trust"
    )

    CROSS_TENANT_TRUST = (
        "cross_tenant_trust"
    )

    TRUST_WITHOUT_EXTERNAL_ID = (
        "trust_without_external_id"
    )

    UNKNOWN = "unknown"


# ---------------------------------------------------------------------------
# Policy
# ---------------------------------------------------------------------------

@dataclass(
    frozen=True,
    slots=True,
    kw_only=True,
)
class IdentityPosturePolicy:
    """Configurable identity-security posture policy."""

    human_stale_after_days: int = 90

    workload_stale_after_days: int = 90

    credential_stale_after_days: int = 90

    credential_rotation_warning_days: int = 60

    credential_rotation_critical_days: int = 180

    require_mfa_for_humans: bool = True

    require_mfa_for_privileged: bool = True

    report_unknown_mfa: bool = True

    flag_non_expiring_credentials: bool = True

    flag_wildcard_actions: bool = True

    flag_wildcard_resources: bool = True

    flag_external_privileged_identities: bool = True

    flag_permanent_privileged_assignments: bool = True

    flag_ownerless_workload_identities: bool = True

    flag_cross_account_trust: bool = True

    flag_cross_tenant_trust: bool = True

    require_external_id_for_cross_account: bool = False

    def __post_init__(self) -> None:
        for name in (
            "human_stale_after_days",
            "workload_stale_after_days",
            "credential_stale_after_days",
            "credential_rotation_warning_days",
            "credential_rotation_critical_days",
        ):
            value = getattr(
                self,
                name,
            )

            if value < 0:
                raise ValueError(
                    f"{name} must not be negative"
                )

        if (
            self.credential_rotation_critical_days
            < self.credential_rotation_warning_days
        ):
            raise ValueError(
                "credential_rotation_critical_days "
                "must not be below warning"
            )


# ---------------------------------------------------------------------------
# Finding
# ---------------------------------------------------------------------------

@dataclass(
    frozen=True,
    slots=True,
    kw_only=True,
)
class IdentityPostureFinding:
    """One normalized identity-security posture finding."""

    finding_id: str

    finding_type: IdentityPostureFindingType

    category: IdentityPostureCategory

    severity: IdentityPostureSeverity

    resource_id: str

    title: str

    summary: str

    related_resource_ids: tuple[
        str,
        ...
    ] = ()

    evidence: Mapping[str, Any] = field(
        default_factory=lambda: MappingProxyType({})
    )

    observed_at: datetime = field(
        default_factory=utc_now
    )

    def __post_init__(self) -> None:
        for name in (
            "finding_id",
            "resource_id",
            "title",
            "summary",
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

        object.__setattr__(
            self,
            "related_resource_ids",
            tuple(
                dict.fromkeys(
                    self.related_resource_ids
                )
            ),
        )

        object.__setattr__(
            self,
            "evidence",
            _freeze_mapping(
                self.evidence
            ),
        )

        object.__setattr__(
            self,
            "observed_at",
            _as_utc(
                "observed_at",
                self.observed_at,
            ),
        )


# ---------------------------------------------------------------------------
# Report
# ---------------------------------------------------------------------------

@dataclass(
    frozen=True,
    slots=True,
    kw_only=True,
)
class IdentityPostureReport:
    """Complete identity-security posture report."""

    findings: tuple[
        IdentityPostureFinding,
        ...
    ]

    evaluated_at: datetime

    metadata: Mapping[str, Any] = field(
        default_factory=lambda: MappingProxyType({})
    )

    def __post_init__(self) -> None:
        object.__setattr__(
            self,
            "findings",
            tuple(
                self.findings
            ),
        )

        object.__setattr__(
            self,
            "evaluated_at",
            _as_utc(
                "evaluated_at",
                self.evaluated_at,
            ),
        )

        object.__setattr__(
            self,
            "metadata",
            _freeze_mapping(
                self.metadata
            ),
        )

    def by_resource(
        self,
        resource_id: str,
    ) -> tuple[
        IdentityPostureFinding,
        ...
    ]:
        """Return findings for one identity resource."""

        return tuple(
            finding
            for finding
            in self.findings
            if (
                finding.resource_id
                == resource_id
                or resource_id
                in finding.related_resource_ids
            )
        )

    def summary(
        self,
    ) -> dict[str, Any]:
        """Return report summary."""

        severities = Counter(
            finding.severity.value
            for finding
            in self.findings
        )

        categories = Counter(
            finding.category.value
            for finding
            in self.findings
        )

        types = Counter(
            finding.finding_type.value
            for finding
            in self.findings
        )

        affected = {
            finding.resource_id
            for finding
            in self.findings
        }

        return {
            "finding_count": (
                len(
                    self.findings
                )
            ),
            "affected_resource_count": (
                len(
                    affected
                )
            ),
            "critical": (
                severities[
                    IdentityPostureSeverity.CRITICAL.value
                ]
            ),
            "high": (
                severities[
                    IdentityPostureSeverity.HIGH.value
                ]
            ),
            "medium": (
                severities[
                    IdentityPostureSeverity.MEDIUM.value
                ]
            ),
            "low": (
                severities[
                    IdentityPostureSeverity.LOW.value
                ]
            ),
            "info": (
                severities[
                    IdentityPostureSeverity.INFO.value
                ]
            ),
            "by_category": dict(
                sorted(
                    categories.items()
                )
            ),
            "by_type": dict(
                sorted(
                    types.items()
                )
            ),
            "evaluated_at": (
                self.evaluated_at.isoformat()
            ),
        }


# ---------------------------------------------------------------------------
# Evaluator
# ---------------------------------------------------------------------------

class IdentityPostureEvaluator:
    """Evaluate normalized identity inventory for posture findings."""

    __slots__ = (
        "_inventory",
        "_policy",
    )

    def __init__(
        self,
        inventory: IdentityInventory,
        *,
        policy: IdentityPosturePolicy | None = None,
    ) -> None:
        self._inventory = inventory

        self._policy = (
            policy
            or IdentityPosturePolicy()
        )

    @property
    def policy(
        self,
    ) -> IdentityPosturePolicy:
        """Return active posture policy."""

        return self._policy

    # ------------------------------------------------------------------
    # Full evaluation
    # ------------------------------------------------------------------

    def evaluate(
        self,
        *,
        now: datetime | None = None,
    ) -> IdentityPostureReport:
        """Evaluate complete identity posture."""

        evaluated_at = (
            _as_utc(
                "now",
                now,
            )
            if now is not None
            else utc_now()
        )

        findings: list[
            IdentityPostureFinding
        ] = []

        for principal in (
            self._inventory.principals
        ):
            findings.extend(
                self._evaluate_principal(
                    principal,
                    evaluated_at,
                )
            )

        for policy in (
            self._inventory.policies
        ):
            findings.extend(
                self._evaluate_policy(
                    policy,
                    evaluated_at,
                )
            )

        for assignment in (
            self._inventory.role_assignments
        ):
            findings.extend(
                self._evaluate_assignment(
                    assignment,
                    evaluated_at,
                )
            )

        for trust in (
            self._inventory.trusts
        ):
            findings.extend(
                self._evaluate_trust(
                    trust,
                    evaluated_at,
                )
            )

        findings.sort(
            key=lambda finding: (
                -SEVERITY_ORDER[
                    finding.severity
                ],
                finding.category.value,
                finding.finding_type.value,
                finding.resource_id,
                finding.finding_id,
            )
        )

        return IdentityPostureReport(
            findings=tuple(
                findings
            ),
            evaluated_at=(
                evaluated_at
            ),
            metadata={
                "principal_count": (
                    len(
                        self._inventory.principals
                    )
                ),
                "policy_count": (
                    len(
                        self._inventory.policies
                    )
                ),
                "role_assignment_count": (
                    len(
                        self._inventory.role_assignments
                    )
                ),
                "trust_count": (
                    len(
                        self._inventory.trusts
                    )
                ),
            },
        )

    # ------------------------------------------------------------------
    # Principal
    # ------------------------------------------------------------------

    def _evaluate_principal(
        self,
        principal: IdentityPrincipal,
        now: datetime,
    ) -> list[
        IdentityPostureFinding
    ]:
        """Evaluate one identity principal."""

        findings: list[
            IdentityPostureFinding
        ] = []

        resource_id = (
            principal.resource.resource_id
        )

        # Root identity.
        if (
            principal.principal_type
            == IdentityPrincipalType.ROOT
        ):
            findings.append(
                self._finding(
                    finding_type=(
                        IdentityPostureFindingType.ROOT_IDENTITY
                    ),
                    category=(
                        IdentityPostureCategory.PRIVILEGE
                    ),
                    severity=(
                        IdentityPostureSeverity.CRITICAL
                    ),
                    resource_id=resource_id,
                    title=(
                        "Root identity present"
                    ),
                    summary=(
                        "A provider root identity "
                        "exists in normalized inventory."
                    ),
                    evidence={
                        "principal_name": (
                            principal.principal_name
                        ),
                    },
                    now=now,
                )
            )

        # MFA.
        if principal.human:
            mfa_state = (
                principal.mfa.state
                if principal.mfa
                else MFAState.UNKNOWN
            )

            if (
                principal.privileged is True
                and self._policy.require_mfa_for_privileged
                and mfa_state
                in {
                    MFAState.DISABLED,
                    MFAState.UNKNOWN,
                    MFAState.PARTIAL,
                }
            ):
                findings.append(
                    self._finding(
                        finding_type=(
                            IdentityPostureFindingType.PRIVILEGED_WITHOUT_MFA
                        ),
                        category=(
                            IdentityPostureCategory.AUTHENTICATION
                        ),
                        severity=(
                            IdentityPostureSeverity.CRITICAL
                        ),
                        resource_id=resource_id,
                        title=(
                            "Privileged identity lacks "
                            "confirmed MFA"
                        ),
                        summary=(
                            "A privileged human identity "
                            "does not have confirmed MFA "
                            "coverage."
                        ),
                        evidence={
                            "mfa_state": (
                                mfa_state.value
                            ),
                        },
                        now=now,
                    )
                )

            elif (
                self._policy.require_mfa_for_humans
                and mfa_state
                == MFAState.DISABLED
            ):
                findings.append(
                    self._finding(
                        finding_type=(
                            IdentityPostureFindingType.MFA_DISABLED
                        ),
                        category=(
                            IdentityPostureCategory.AUTHENTICATION
                        ),
                        severity=(
                            IdentityPostureSeverity.HIGH
                        ),
                        resource_id=resource_id,
                        title=(
                            "Human identity has MFA disabled"
                        ),
                        summary=(
                            "A human identity does not "
                            "have MFA enabled."
                        ),
                        evidence={
                            "mfa_state": (
                                mfa_state.value
                            ),
                        },
                        now=now,
                    )
                )

            elif (
                self._policy.report_unknown_mfa
                and mfa_state
                == MFAState.UNKNOWN
                and principal.privileged
                is not True
            ):
                findings.append(
                    self._finding(
                        finding_type=(
                            IdentityPostureFindingType.MFA_UNKNOWN
                        ),
                        category=(
                            IdentityPostureCategory.AUTHENTICATION
                        ),
                        severity=(
                            IdentityPostureSeverity.MEDIUM
                        ),
                        resource_id=resource_id,
                        title=(
                            "Human identity MFA state "
                            "is unknown"
                        ),
                        summary=(
                            "MFA coverage could not be "
                            "confirmed from normalized "
                            "inventory."
                        ),
                        now=now,
                    )
                )

        # External privileged identity.
        if (
            self._policy.flag_external_privileged_identities
            and principal.external
            and principal.privileged is True
        ):
            findings.append(
                self._finding(
                    finding_type=(
                        IdentityPostureFindingType.PRIVILEGED_EXTERNAL_IDENTITY
                    ),
                    category=(
                        IdentityPostureCategory.PRIVILEGE
                    ),
                    severity=(
                        IdentityPostureSeverity.HIGH
                    ),
                    resource_id=resource_id,
                    title=(
                        "External identity is privileged"
                    ),
                    summary=(
                        "An external or guest identity "
                        "has normalized privileged status."
                    ),
                    evidence={
                        "origin": (
                            principal.origin.value
                        ),
                    },
                    now=now,
                )
            )

        # Stale identity.
        activity = (
            principal.last_activity_at
            or principal.last_sign_in_at
        )

        if activity is not None:
            age_days = (
                (
                    now - activity
                ).total_seconds()
                / 86400.0
            )

            if (
                principal.human
                and age_days
                >= self._policy.human_stale_after_days
            ):
                findings.append(
                    self._finding(
                        finding_type=(
                            IdentityPostureFindingType.STALE_HUMAN_IDENTITY
                        ),
                        category=(
                            IdentityPostureCategory.LIFECYCLE
                        ),
                        severity=(
                            IdentityPostureSeverity.MEDIUM
                        ),
                        resource_id=resource_id,
                        title=(
                            "Human identity appears stale"
                        ),
                        summary=(
                            "The identity has not shown "
                            "normalized activity within "
                            "the configured period."
                        ),
                        evidence={
                            "activity_age_days": (
                                age_days
                            ),
                            "threshold_days": (
                                self._policy.human_stale_after_days
                            ),
                        },
                        now=now,
                    )
                )

            elif (
                principal.workload
                and age_days
                >= self._policy.workload_stale_after_days
            ):
                findings.append(
                    self._finding(
                        finding_type=(
                            IdentityPostureFindingType.STALE_WORKLOAD_IDENTITY
                        ),
                        category=(
                            IdentityPostureCategory.LIFECYCLE
                        ),
                        severity=(
                            IdentityPostureSeverity.MEDIUM
                        ),
                        resource_id=resource_id,
                        title=(
                            "Workload identity appears stale"
                        ),
                        summary=(
                            "The workload identity has not "
                            "shown normalized activity "
                            "within the configured period."
                        ),
                        evidence={
                            "activity_age_days": (
                                age_days
                            ),
                            "threshold_days": (
                                self._policy.workload_stale_after_days
                            ),
                        },
                        now=now,
                    )
                )

        # Ownership.
        if (
            self._policy.flag_ownerless_workload_identities
            and principal.principal_type
            in {
                IdentityPrincipalType.APPLICATION,
                IdentityPrincipalType.SERVICE_PRINCIPAL,
                IdentityPrincipalType.SERVICE_ACCOUNT,
                IdentityPrincipalType.WORKLOAD_IDENTITY,
            }
            and not principal.owner_resource_ids
        ):
            findings.append(
                self._finding(
                    finding_type=(
                        IdentityPostureFindingType.OWNERLESS_WORKLOAD_IDENTITY
                    ),
                    category=(
                        IdentityPostureCategory.OWNERSHIP
                    ),
                    severity=(
                        IdentityPostureSeverity.MEDIUM
                    ),
                    resource_id=resource_id,
                    title=(
                        "Workload identity has no "
                        "normalized owner"
                    ),
                    summary=(
                        "No owner is recorded for this "
                        "workload identity."
                    ),
                    now=now,
                )
            )

        # Credential posture.
        for credential in (
            principal.credentials
        ):
            findings.extend(
                self._evaluate_credential(
                    principal,
                    credential,
                    now,
                )
            )

        return findings

    # ------------------------------------------------------------------
    # Credential
    # ------------------------------------------------------------------

    def _evaluate_credential(
        self,
        principal: IdentityPrincipal,
        credential: IdentityCredential,
        now: datetime,
    ) -> list[
        IdentityPostureFinding
    ]:
        """Evaluate safe credential metadata."""

        findings: list[
            IdentityPostureFinding
        ] = []

        resource_id = (
            principal.resource.resource_id
        )

        evidence = {
            "credential_id": (
                credential.credential_id
            ),
            "credential_type": (
                credential.credential_type.value
            ),
        }

        if (
            credential.expires_at is not None
            and credential.expires_at <= now
        ):
            findings.append(
                self._finding(
                    finding_type=(
                        IdentityPostureFindingType.EXPIRED_CREDENTIAL
                    ),
                    category=(
                        IdentityPostureCategory.CREDENTIAL
                    ),
                    severity=(
                        IdentityPostureSeverity.HIGH
                    ),
                    resource_id=resource_id,
                    title=(
                        "Identity credential has expired"
                    ),
                    summary=(
                        "Credential metadata indicates "
                        "that the credential is past "
                        "its expiration time."
                    ),
                    evidence={
                        **evidence,
                        "expires_at": (
                            credential.expires_at.isoformat()
                        ),
                    },
                    now=now,
                )
            )

        if (
            self._policy.flag_non_expiring_credentials
            and credential.expires_at is None
            and credential.credential_type
            in {
                CredentialType.ACCESS_KEY,
                CredentialType.API_KEY,
                CredentialType.CLIENT_SECRET,
                CredentialType.CERTIFICATE,
                CredentialType.PASSWORD,
            }
        ):
            findings.append(
                self._finding(
                    finding_type=(
                        IdentityPostureFindingType.NON_EXPIRING_CREDENTIAL
                    ),
                    category=(
                        IdentityPostureCategory.CREDENTIAL
                    ),
                    severity=(
                        IdentityPostureSeverity.MEDIUM
                    ),
                    resource_id=resource_id,
                    title=(
                        "Credential has no known "
                        "expiration"
                    ),
                    summary=(
                        "A long-lived credential has no "
                        "normalized expiration time."
                    ),
                    evidence=evidence,
                    now=now,
                )
            )

        rotation_time = (
            credential.last_rotated_at
            or credential.created_at
        )

        if rotation_time is not None:
            rotation_age_days = (
                (
                    now - rotation_time
                ).total_seconds()
                / 86400.0
            )

            if (
                rotation_age_days
                >= self._policy.credential_rotation_critical_days
            ):
                severity = (
                    IdentityPostureSeverity.HIGH
                )

            elif (
                rotation_age_days
                >= self._policy.credential_rotation_warning_days
            ):
                severity = (
                    IdentityPostureSeverity.MEDIUM
                )

            else:
                severity = None

            if severity is not None:
                findings.append(
                    self._finding(
                        finding_type=(
                            IdentityPostureFindingType.STALE_CREDENTIAL
                        ),
                        category=(
                            IdentityPostureCategory.CREDENTIAL
                        ),
                        severity=severity,
                        resource_id=resource_id,
                        title=(
                            "Credential rotation appears stale"
                        ),
                        summary=(
                            "Credential metadata indicates "
                            "that rotation age exceeds "
                            "configured policy."
                        ),
                        evidence={
                            **evidence,
                            "rotation_age_days": (
                                rotation_age_days
                            ),
                        },
                        now=now,
                    )
                )

        elif credential.last_used_at is not None:
            use_age_days = (
                (
                    now
                    - credential.last_used_at
                ).total_seconds()
                / 86400.0
            )

            if (
                use_age_days
                >= self._policy.credential_stale_after_days
            ):
                findings.append(
                    self._finding(
                        finding_type=(
                            IdentityPostureFindingType.STALE_CREDENTIAL
                        ),
                        category=(
                            IdentityPostureCategory.CREDENTIAL
                        ),
                        severity=(
                            IdentityPostureSeverity.MEDIUM
                        ),
                        resource_id=resource_id,
                        title=(
                            "Credential appears unused"
                        ),
                        summary=(
                            "Credential metadata indicates "
                            "no recent use within the "
                            "configured period."
                        ),
                        evidence={
                            **evidence,
                            "last_used_age_days": (
                                use_age_days
                            ),
                        },
                        now=now,
                    )
                )

        if (
            principal.lifecycle_state
            in {
                IdentityLifecycleState.DISABLED,
                IdentityLifecycleState.SUSPENDED,
                IdentityLifecycleState.LOCKED,
                IdentityLifecycleState.EXPIRED,
            }
            and credential.enabled is True
        ):
            findings.append(
                self._finding(
                    finding_type=(
                        IdentityPostureFindingType.DISABLED_IDENTITY_ACTIVE_CREDENTIAL
                    ),
                    category=(
                        IdentityPostureCategory.CREDENTIAL
                    ),
                    severity=(
                        IdentityPostureSeverity.HIGH
                    ),
                    resource_id=resource_id,
                    title=(
                        "Inactive identity retains an "
                        "enabled credential"
                    ),
                    summary=(
                        "The principal is not active, "
                        "but credential metadata still "
                        "reports an enabled credential."
                    ),
                    evidence=evidence,
                    now=now,
                )
            )

        return findings

    # ------------------------------------------------------------------
    # Access policies
    # ------------------------------------------------------------------

    def _evaluate_policy(
        self,
        policy: AccessPolicy,
        now: datetime,
    ) -> list[
        IdentityPostureFinding
    ]:
        """Evaluate access policy breadth."""

        findings: list[
            IdentityPostureFinding
        ] = []

        for statement in policy.statements:
            if (
                statement.effect
                != PermissionEffect.ALLOW
            ):
                continue

            wildcard_action = (
                statement.wildcard_action
            )

            wildcard_resource = (
                statement.wildcard_resource
            )

            if (
                wildcard_action
                and wildcard_resource
            ):
                findings.append(
                    self._finding(
                        finding_type=(
                            IdentityPostureFindingType.FULL_WILDCARD_ALLOW
                        ),
                        category=(
                            IdentityPostureCategory.POLICY
                        ),
                        severity=(
                            IdentityPostureSeverity.CRITICAL
                        ),
                        resource_id=(
                            policy.resource.resource_id
                        ),
                        title=(
                            "Policy contains broad "
                            "wildcard allow"
                        ),
                        summary=(
                            "An allow statement contains "
                            "both wildcard action and "
                            "wildcard resource scope."
                        ),
                        evidence={
                            "statement_id": (
                                statement.statement_id
                            ),
                            "actions": (
                                list(
                                    statement.actions
                                )
                            ),
                            "resources": (
                                list(
                                    statement.resources
                                )
                            ),
                        },
                        now=now,
                    )
                )

                continue

            if (
                self._policy.flag_wildcard_actions
                and wildcard_action
            ):
                findings.append(
                    self._finding(
                        finding_type=(
                            IdentityPostureFindingType.WILDCARD_ACTION_POLICY
                        ),
                        category=(
                            IdentityPostureCategory.POLICY
                        ),
                        severity=(
                            IdentityPostureSeverity.HIGH
                        ),
                        resource_id=(
                            policy.resource.resource_id
                        ),
                        title=(
                            "Policy contains wildcard "
                            "action permission"
                        ),
                        summary=(
                            "An allow statement permits "
                            "a broad action wildcard."
                        ),
                        evidence={
                            "statement_id": (
                                statement.statement_id
                            ),
                            "actions": (
                                list(
                                    statement.actions
                                )
                            ),
                        },
                        now=now,
                    )
                )

            if (
                self._policy.flag_wildcard_resources
                and wildcard_resource
            ):
                findings.append(
                    self._finding(
                        finding_type=(
                            IdentityPostureFindingType.WILDCARD_RESOURCE_POLICY
                        ),
                        category=(
                            IdentityPostureCategory.POLICY
                        ),
                        severity=(
                            IdentityPostureSeverity.HIGH
                        ),
                        resource_id=(
                            policy.resource.resource_id
                        ),
                        title=(
                            "Policy contains wildcard "
                            "resource scope"
                        ),
                        summary=(
                            "An allow statement targets "
                            "all normalized resources."
                        ),
                        evidence={
                            "statement_id": (
                                statement.statement_id
                            ),
                            "resources": (
                                list(
                                    statement.resources
                                )
                            ),
                        },
                        now=now,
                    )
                )

        return findings

    # ------------------------------------------------------------------
    # Role assignments
    # ------------------------------------------------------------------

    def _evaluate_assignment(
        self,
        assignment: RoleAssignment,
        now: datetime,
    ) -> list[
        IdentityPostureFinding
    ]:
        """Evaluate role-assignment lifecycle and privilege."""

        findings: list[
            IdentityPostureFinding
        ] = []

        if (
            assignment.expires_at is not None
            and assignment.expires_at <= now
        ):
            findings.append(
                self._finding(
                    finding_type=(
                        IdentityPostureFindingType.EXPIRED_ROLE_ASSIGNMENT
                    ),
                    category=(
                        IdentityPostureCategory.LIFECYCLE
                    ),
                    severity=(
                        IdentityPostureSeverity.LOW
                    ),
                    resource_id=(
                        assignment.principal_resource_id
                    ),
                    title=(
                        "Role assignment has expired"
                    ),
                    summary=(
                        "The normalized role assignment "
                        "expiration time has passed."
                    ),
                    related_resource_ids=(
                        assignment.role_resource_id,
                    ),
                    evidence={
                        "assignment_id": (
                            assignment.assignment_id
                        ),
                        "expires_at": (
                            assignment.expires_at.isoformat()
                        ),
                    },
                    now=now,
                )
            )

        principal = next(
            (
                item
                for item
                in self._inventory.principals
                if (
                    item.resource.resource_id
                    == assignment.principal_resource_id
                )
            ),
            None,
        )

        role = next(
            (
                item
                for item
                in self._inventory.principals
                if (
                    item.resource.resource_id
                    == assignment.role_resource_id
                )
            ),
            None,
        )

        privileged = (
            (
                principal is not None
                and principal.privileged is True
            )
            or (
                role is not None
                and role.privileged is True
            )
        )

        if (
            self._policy.flag_permanent_privileged_assignments
            and privileged
            and assignment.active
            and not assignment.eligible
            and assignment.expires_at is None
        ):
            findings.append(
                self._finding(
                    finding_type=(
                        IdentityPostureFindingType.PERMANENT_PRIVILEGED_ASSIGNMENT
                    ),
                    category=(
                        IdentityPostureCategory.PRIVILEGE
                    ),
                    severity=(
                        IdentityPostureSeverity.HIGH
                    ),
                    resource_id=(
                        assignment.principal_resource_id
                    ),
                    title=(
                        "Privileged role assignment is "
                        "permanent"
                    ),
                    summary=(
                        "An active privileged assignment "
                        "has no normalized expiration."
                    ),
                    related_resource_ids=(
                        assignment.role_resource_id,
                    ),
                    evidence={
                        "assignment_id": (
                            assignment.assignment_id
                        ),
                        "scope_resource_id": (
                            assignment.scope_resource_id
                        ),
                        "assignment_type": (
                            assignment.assignment_type.value
                        ),
                    },
                    now=now,
                )
            )

        return findings

    # ------------------------------------------------------------------
    # Trust
    # ------------------------------------------------------------------

    def _evaluate_trust(
        self,
        trust: IdentityTrust,
        now: datetime,
    ) -> list[
        IdentityPostureFinding
    ]:
        """Evaluate cross-boundary identity trust."""

        findings: list[
            IdentityPostureFinding
        ] = []

        if (
            self._policy.flag_cross_account_trust
            and trust.trust_type
            == TrustType.CROSS_ACCOUNT
        ):
            findings.append(
                self._finding(
                    finding_type=(
                        IdentityPostureFindingType.CROSS_ACCOUNT_TRUST
                    ),
                    category=(
                        IdentityPostureCategory.TRUST
                    ),
                    severity=(
                        IdentityPostureSeverity.MEDIUM
                    ),
                    resource_id=(
                        trust.source_resource_id
                    ),
                    title=(
                        "Cross-account identity trust"
                    ),
                    summary=(
                        "A normalized identity trust "
                        "crosses an account boundary."
                    ),
                    related_resource_ids=(
                        trust.target_resource_id,
                    ),
                    evidence={
                        "trust_id": (
                            trust.trust_id
                        ),
                    },
                    now=now,
                )
            )

        if (
            self._policy.flag_cross_tenant_trust
            and trust.trust_type
            == TrustType.CROSS_TENANT
        ):
            findings.append(
                self._finding(
                    finding_type=(
                        IdentityPostureFindingType.CROSS_TENANT_TRUST
                    ),
                    category=(
                        IdentityPostureCategory.TRUST
                    ),
                    severity=(
                        IdentityPostureSeverity.MEDIUM
                    ),
                    resource_id=(
                        trust.source_resource_id
                    ),
                    title=(
                        "Cross-tenant identity trust"
                    ),
                    summary=(
                        "A normalized identity trust "
                        "crosses a tenant boundary."
                    ),
                    related_resource_ids=(
                        trust.target_resource_id,
                    ),
                    evidence={
                        "trust_id": (
                            trust.trust_id
                        ),
                    },
                    now=now,
                )
            )

        if (
            self._policy.require_external_id_for_cross_account
            and trust.trust_type
            == TrustType.CROSS_ACCOUNT
            and trust.external_id_required
            is not True
        ):
            findings.append(
                self._finding(
                    finding_type=(
                        IdentityPostureFindingType.TRUST_WITHOUT_EXTERNAL_ID
                    ),
                    category=(
                        IdentityPostureCategory.TRUST
                    ),
                    severity=(
                        IdentityPostureSeverity.HIGH
                    ),
                    resource_id=(
                        trust.source_resource_id
                    ),
                    title=(
                        "Cross-account trust lacks "
                        "external-ID requirement"
                    ),
                    summary=(
                        "Policy requires external-ID "
                        "protection for normalized "
                        "cross-account trust."
                    ),
                    related_resource_ids=(
                        trust.target_resource_id,
                    ),
                    evidence={
                        "trust_id": (
                            trust.trust_id
                        ),
                        "external_id_required": (
                            trust.external_id_required
                        ),
                    },
                    now=now,
                )
            )

        return findings

    # ------------------------------------------------------------------
    # Finding builder
    # ------------------------------------------------------------------

    @staticmethod
    def _finding(
        *,
        finding_type: IdentityPostureFindingType,
        category: IdentityPostureCategory,
        severity: IdentityPostureSeverity,
        resource_id: str,
        title: str,
        summary: str,
        now: datetime,
        related_resource_ids: tuple[
            str,
            ...
        ] = (),
        evidence: Mapping[
            str,
            Any
        ] | None = None,
    ) -> IdentityPostureFinding:
        """Construct deterministic posture finding."""

        discriminator = ""

        if evidence:
            for key in (
                "credential_id",
                "statement_id",
                "assignment_id",
                "trust_id",
            ):
                value = evidence.get(
                    key
                )

                if value:
                    discriminator = (
                        ":" + str(
                            value
                        )
                    )

                    break

        finding_id = (
            "identity:"
            + finding_type.value
            + ":"
            + resource_id
            + discriminator
        )

        return IdentityPostureFinding(
            finding_id=finding_id,
            finding_type=finding_type,
            category=category,
            severity=severity,
            resource_id=resource_id,
            title=title,
            summary=summary,
            related_resource_ids=(
                related_resource_ids
            ),
            evidence=(
                evidence
                or {}
            ),
            observed_at=now,
        )


# ---------------------------------------------------------------------------
# Dashboard representation
# ---------------------------------------------------------------------------

def identity_posture_dashboard_data(
    report: IdentityPostureReport,
) -> dict[str, Any]:
    """Return identity posture suitable for OSHA's API/console."""

    return {
        "summary": (
            report.summary()
        ),
        "findings": [
            {
                "finding_id": (
                    finding.finding_id
                ),
                "finding_type": (
                    finding.finding_type.value
                ),
                "category": (
                    finding.category.value
                ),
                "severity": (
                    finding.severity.value
                ),
                "resource_id": (
                    finding.resource_id
                ),
                "title": (
                    finding.title
                ),
                "summary": (
                    finding.summary
                ),
                "related_resource_ids": list(
                    finding.related_resource_ids
                ),
                "evidence": dict(
                    finding.evidence
                ),
                "observed_at": (
                    finding.observed_at.isoformat()
                ),
            }
            for finding
            in report.findings
        ],
    }


# ---------------------------------------------------------------------------
# Public API
# ---------------------------------------------------------------------------

__all__ = [
    "IdentityPostureCategory",
    "IdentityPostureEvaluator",
    "IdentityPostureFinding",
    "IdentityPostureFindingType",
    "IdentityPosturePolicy",
    "IdentityPostureReport",
    "IdentityPostureSeverity",
    "SEVERITY_ORDER",
    "identity_posture_dashboard_data",
]
