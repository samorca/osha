"""
Provider-neutral identity access analysis for the OSHA cloud collector.

This module analyzes normalized identity inventory to answer questions such
as:

- Which groups contain a principal?
- Which roles are assigned directly or through groups?
- Which policies apply directly or indirectly?
- Which normalized statements match an action and resource?
- Is access explicitly denied?
- Which principals may access a resource?
- Through which membership, role, and policy path is access obtained?
- Which assignments are expired, inactive, or not yet active?

Important limitation:

This is a normalized access analyzer, not a complete provider-native IAM
policy simulator.

For authoritative authorization decisions, provider-native evaluators remain
the source of truth, including:

- AWS IAM policy evaluation
- Microsoft Entra Conditional Access
- Azure RBAC and deny assignments
- Google Cloud IAM conditions
- IBM Cloud IAM
- OpenStack Keystone policy

This module uses conservative semantics:

1. Matching explicit deny statements take precedence over matching allows.
2. Direct and inherited normalized assignments are expanded.
3. Conditions are surfaced but are not assumed satisfied unless the caller
   explicitly supplies compatible condition context.
4. Unknown or unsupported conditions result in indeterminate access rather
   than automatic allow.
5. Expired, inactive, or not-yet-active assignments are excluded by default.

No credentials, tokens, secrets, password material, private keys, or customer
payloads are processed by this module.
"""

from __future__ import annotations

import fnmatch
from collections import Counter, defaultdict, deque
from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass, field
from datetime import datetime, timezone
from enum import StrEnum
from types import MappingProxyType
from typing import Any

from .inventory import (
    AccessPolicy,
    AssignmentType,
    GroupMembership,
    IdentityInventory,
    IdentityInventoryIndex,
    IdentityPrincipal,
    IdentityPrincipalType,
    PermissionEffect,
    PermissionStatement,
    PolicyAttachment,
    RoleAssignment,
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


def _matches_pattern(
    value: str,
    pattern: str,
) -> bool:
    """Match normalized IAM-style wildcard pattern."""

    return fnmatch.fnmatchcase(
        value.lower(),
        pattern.lower(),
    )


# ---------------------------------------------------------------------------
# Access outcome
# ---------------------------------------------------------------------------

class AccessDecision(StrEnum):
    """Normalized access evaluation result."""

    ALLOWED = "allowed"

    DENIED = "denied"

    NOT_ALLOWED = "not_allowed"

    INDETERMINATE = "indeterminate"

    UNKNOWN = "unknown"


# ---------------------------------------------------------------------------
# Evidence source
# ---------------------------------------------------------------------------

class AccessEvidenceSource(StrEnum):
    """Origin of access evidence."""

    DIRECT_POLICY = "direct_policy"

    GROUP_POLICY = "group_policy"

    ROLE_POLICY = "role_policy"

    PRINCIPAL_REFERENCE = (
        "principal_reference"
    )

    GROUP_MEMBERSHIP = (
        "group_membership"
    )

    ROLE_ASSIGNMENT = (
        "role_assignment"
    )

    POLICY_ATTACHMENT = (
        "policy_attachment"
    )

    POLICY_STATEMENT = (
        "policy_statement"
    )

    CONDITION = "condition"


# ---------------------------------------------------------------------------
# Path step
# ---------------------------------------------------------------------------

class AccessPathStepType(StrEnum):
    """Step in an effective-access path."""

    PRINCIPAL = "principal"

    GROUP = "group"

    ROLE = "role"

    POLICY = "policy"

    STATEMENT = "statement"

    SCOPE = "scope"


# ---------------------------------------------------------------------------
# Access path step
# ---------------------------------------------------------------------------

@dataclass(
    frozen=True,
    slots=True,
    kw_only=True,
)
class AccessPathStep:
    """One step in an access-grant path."""

    step_type: AccessPathStepType

    resource_id: str | None = None

    label: str | None = None

    assignment_type: AssignmentType | None = None

    attributes: Mapping[str, Any] = field(
        default_factory=lambda: MappingProxyType({})
    )

    def __post_init__(self) -> None:
        if (
            self.resource_id is None
            and self.label is None
        ):
            raise ValueError(
                "access path step requires "
                "resource_id or label"
            )

        object.__setattr__(
            self,
            "attributes",
            _freeze_mapping(
                self.attributes
            ),
        )


# ---------------------------------------------------------------------------
# Statement match
# ---------------------------------------------------------------------------

@dataclass(
    frozen=True,
    slots=True,
    kw_only=True,
)
class StatementMatch:
    """Result of matching one policy statement."""

    policy: AccessPolicy

    statement: PermissionStatement

    action: str

    resource_id: str

    action_matches: bool

    resource_matches: bool

    conditions_satisfied: bool | None

    effect: PermissionEffect

    evidence_source: AccessEvidenceSource

    path: tuple[
        AccessPathStep,
        ...
    ]

    reasons: tuple[str, ...] = ()

    def __post_init__(self) -> None:
        object.__setattr__(
            self,
            "action",
            _require_text(
                "action",
                self.action,
            ),
        )

        object.__setattr__(
            self,
            "resource_id",
            _require_text(
                "resource_id",
                self.resource_id,
            ),
        )

        object.__setattr__(
            self,
            "path",
            tuple(
                self.path
            ),
        )

        object.__setattr__(
            self,
            "reasons",
            tuple(
                self.reasons
            ),
        )

    @property
    def matches(
        self,
    ) -> bool:
        """Return whether action/resource/conditions match."""

        return (
            self.action_matches
            and self.resource_matches
            and self.conditions_satisfied
            is not False
        )

    @property
    def conditional(
        self,
    ) -> bool:
        """Return whether matching depends on unresolved conditions."""

        return (
            self.matches
            and self.conditions_satisfied
            is None
        )


# ---------------------------------------------------------------------------
# Effective policy
# ---------------------------------------------------------------------------

@dataclass(
    frozen=True,
    slots=True,
    kw_only=True,
)
class EffectivePolicy:
    """Policy applicable to a principal through one access path."""

    policy: AccessPolicy

    source: AccessEvidenceSource

    path: tuple[
        AccessPathStep,
        ...
    ]

    scope_resource_id: str | None = None

    assignment_type: AssignmentType = (
        AssignmentType.DIRECT
    )

    def __post_init__(self) -> None:
        object.__setattr__(
            self,
            "path",
            tuple(
                self.path
            ),
        )


# ---------------------------------------------------------------------------
# Access evaluation
# ---------------------------------------------------------------------------

@dataclass(
    frozen=True,
    slots=True,
    kw_only=True,
)
class AccessEvaluation:
    """Effective normalized access decision."""

    principal: IdentityPrincipal

    action: str

    resource_id: str

    decision: AccessDecision

    allow_matches: tuple[
        StatementMatch,
        ...
    ] = ()

    deny_matches: tuple[
        StatementMatch,
        ...
    ] = ()

    conditional_matches: tuple[
        StatementMatch,
        ...
    ] = ()

    evaluated_at: datetime = field(
        default_factory=utc_now
    )

    reasons: tuple[str, ...] = ()

    metadata: Mapping[str, Any] = field(
        default_factory=lambda: MappingProxyType({})
    )

    def __post_init__(self) -> None:
        object.__setattr__(
            self,
            "action",
            _require_text(
                "action",
                self.action,
            ),
        )

        object.__setattr__(
            self,
            "resource_id",
            _require_text(
                "resource_id",
                self.resource_id,
            ),
        )

        for name in (
            "allow_matches",
            "deny_matches",
            "conditional_matches",
            "reasons",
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

    @property
    def allowed(
        self,
    ) -> bool:
        """Return whether normalized access is allowed."""

        return (
            self.decision
            == AccessDecision.ALLOWED
        )


# ---------------------------------------------------------------------------
# Principal access result
# ---------------------------------------------------------------------------

@dataclass(
    frozen=True,
    slots=True,
    kw_only=True,
)
class PrincipalAccess:
    """Principal with evaluated access to a resource."""

    principal: IdentityPrincipal

    evaluation: AccessEvaluation


# ---------------------------------------------------------------------------
# Access policy
# ---------------------------------------------------------------------------

@dataclass(
    frozen=True,
    slots=True,
    kw_only=True,
)
class AccessAnalysisPolicy:
    """Configuration for normalized effective-access analysis."""

    maximum_group_depth: int = 20

    include_eligible_assignments: bool = False

    include_inactive_assignments: bool = False

    include_expired_assignments: bool = False

    unresolved_conditions_are_indeterminate: bool = True

    empty_resource_list_matches_all: bool = True

    deny_precedence: bool = True

    def __post_init__(self) -> None:
        if self.maximum_group_depth <= 0:
            raise ValueError(
                "maximum_group_depth must "
                "be greater than zero"
            )


# ---------------------------------------------------------------------------
# Analyzer
# ---------------------------------------------------------------------------

class IdentityAccessAnalyzer:
    """
    Analyze direct and inherited normalized identity access.

    This analyzer intentionally does not implement every provider-specific
    IAM rule. It provides conservative normalized access evidence suitable
    for inventory review, posture analysis, and topology correlation.
    """

    __slots__ = (
        "_inventory",
        "_index",
        "_policy",
        "_memberships_by_member",
        "_attachments_by_target",
        "_assignments_by_principal",
    )

    def __init__(
        self,
        inventory: IdentityInventory,
        *,
        policy: AccessAnalysisPolicy | None = None,
    ) -> None:
        self._inventory = inventory

        self._index = IdentityInventoryIndex(
            inventory
        )

        self._policy = (
            policy
            or AccessAnalysisPolicy()
        )

        self._memberships_by_member: dict[
            str,
            list[
                GroupMembership
            ],
        ] = defaultdict(
            list
        )

        self._attachments_by_target: dict[
            str,
            list[
                PolicyAttachment
            ],
        ] = defaultdict(
            list
        )

        self._assignments_by_principal: dict[
            str,
            list[
                RoleAssignment
            ],
        ] = defaultdict(
            list
        )

        for membership in (
            inventory.memberships
        ):
            self._memberships_by_member[
                membership.member_resource_id
            ].append(
                membership
            )

        for attachment in (
            inventory.policy_attachments
        ):
            self._attachments_by_target[
                attachment.target_resource_id
            ].append(
                attachment
            )

        for assignment in (
            inventory.role_assignments
        ):
            self._assignments_by_principal[
                assignment.principal_resource_id
            ].append(
                assignment
            )

    @property
    def policy(
        self,
    ) -> AccessAnalysisPolicy:
        """Return active analysis policy."""

        return self._policy

    # ------------------------------------------------------------------
    # Group expansion
    # ------------------------------------------------------------------

    def effective_groups(
        self,
        principal_resource_id: str,
        *,
        now: datetime | None = None,
    ) -> tuple[
        IdentityPrincipal,
        ...
    ]:
        """Return direct and nested groups containing a principal."""

        evaluated_at = (
            _as_utc(
                "now",
                now,
            )
            if now is not None
            else utc_now()
        )

        visited = {
            principal_resource_id
        }

        queue: deque[
            tuple[
                str,
                int,
            ]
        ] = deque(
            (
                (
                    principal_resource_id,
                    0,
                ),
            )
        )

        result: list[
            IdentityPrincipal
        ] = []

        while queue:
            current, depth = (
                queue.popleft()
            )

            if (
                depth
                >= self._policy.maximum_group_depth
            ):
                continue

            for membership in (
                self._memberships_by_member.get(
                    current,
                    (),
                )
            ):
                if not self._membership_active(
                    membership,
                    evaluated_at,
                ):
                    continue

                group_id = (
                    membership.group_resource_id
                )

                if group_id in visited:
                    continue

                visited.add(
                    group_id
                )

                group = (
                    self._index.principal(
                        group_id
                    )
                )

                if (
                    group is not None
                    and group.principal_type
                    == IdentityPrincipalType.GROUP
                ):
                    result.append(
                        group
                    )

                    queue.append(
                        (
                            group_id,
                            depth + 1,
                        )
                    )

        return tuple(
            result
        )

    def _membership_active(
        self,
        membership: GroupMembership,
        now: datetime,
    ) -> bool:
        """Return whether membership is effective."""

        if (
            membership.created_at is not None
            and membership.created_at > now
        ):
            return False

        if (
            membership.expires_at is not None
            and membership.expires_at <= now
            and not self._policy.include_expired_assignments
        ):
            return False

        return True

    # ------------------------------------------------------------------
    # Role expansion
    # ------------------------------------------------------------------

    def effective_role_assignments(
        self,
        principal_resource_id: str,
        *,
        now: datetime | None = None,
    ) -> tuple[
        RoleAssignment,
        ...
    ]:
        """Return direct and group-inherited role assignments."""

        evaluated_at = (
            _as_utc(
                "now",
                now,
            )
            if now is not None
            else utc_now()
        )

        subject_ids = [
            principal_resource_id,
            *(
                group.resource.resource_id
                for group
                in self.effective_groups(
                    principal_resource_id,
                    now=evaluated_at,
                )
            ),
        ]

        selected: dict[
            str,
            RoleAssignment,
        ] = {}

        for subject_id in subject_ids:
            for assignment in (
                self._assignments_by_principal.get(
                    subject_id,
                    (),
                )
            ):
                if not self._assignment_active(
                    assignment,
                    evaluated_at,
                ):
                    continue

                selected[
                    assignment.assignment_id
                ] = assignment

        return tuple(
            selected.values()
        )

    def _assignment_active(
        self,
        assignment: RoleAssignment,
        now: datetime,
    ) -> bool:
        """Return whether role assignment is effective."""

        if (
            not assignment.active
            and not self._policy.include_inactive_assignments
        ):
            return False

        if (
            assignment.eligible
            and not self._policy.include_eligible_assignments
        ):
            return False

        if (
            assignment.starts_at is not None
            and assignment.starts_at > now
        ):
            return False

        if (
            assignment.expires_at is not None
            and assignment.expires_at <= now
            and not self._policy.include_expired_assignments
        ):
            return False

        return True

    # ------------------------------------------------------------------
    # Effective policies
    # ------------------------------------------------------------------

    def effective_policies(
        self,
        principal_resource_id: str,
        *,
        now: datetime | None = None,
    ) -> tuple[
        EffectivePolicy,
        ...
    ]:
        """Return direct, group, and role-derived policies."""

        evaluated_at = (
            _as_utc(
                "now",
                now,
            )
            if now is not None
            else utc_now()
        )

        principal = (
            self._index.principal(
                principal_resource_id
            )
        )

        if principal is None:
            raise KeyError(
                principal_resource_id
            )

        results: list[
            EffectivePolicy
        ] = []

        seen: set[
            tuple[
                str,
                str,
                str | None,
            ]
        ] = set()

        principal_step = (
            AccessPathStep(
                step_type=(
                    AccessPathStepType.PRINCIPAL
                ),
                resource_id=(
                    principal.resource.resource_id
                ),
                label=(
                    principal.principal_name
                ),
            )
        )

        # Policy IDs declared directly on the principal.
        for policy_id in (
            principal.policy_resource_ids
        ):
            self._append_policy(
                results,
                seen,
                policy_id=policy_id,
                source=(
                    AccessEvidenceSource.PRINCIPAL_REFERENCE
                ),
                path=(
                    principal_step,
                ),
                assignment_type=(
                    AssignmentType.DIRECT
                ),
            )

        # Explicit policy attachments to principal.
        self._append_attached_policies(
            results,
            seen,
            target_resource_id=(
                principal_resource_id
            ),
            source=(
                AccessEvidenceSource.DIRECT_POLICY
            ),
            path=(
                principal_step,
            ),
        )

        # Group-inherited policies.
        groups = self.effective_groups(
            principal_resource_id,
            now=evaluated_at,
        )

        for group in groups:
            group_step = (
                AccessPathStep(
                    step_type=(
                        AccessPathStepType.GROUP
                    ),
                    resource_id=(
                        group.resource.resource_id
                    ),
                    label=(
                        group.display_name
                        or group.principal_name
                    ),
                    assignment_type=(
                        AssignmentType.GROUP
                    ),
                )
            )

            for policy_id in (
                group.policy_resource_ids
            ):
                self._append_policy(
                    results,
                    seen,
                    policy_id=policy_id,
                    source=(
                        AccessEvidenceSource.GROUP_POLICY
                    ),
                    path=(
                        principal_step,
                        group_step,
                    ),
                    assignment_type=(
                        AssignmentType.GROUP
                    ),
                )

            self._append_attached_policies(
                results,
                seen,
                target_resource_id=(
                    group.resource.resource_id
                ),
                source=(
                    AccessEvidenceSource.GROUP_POLICY
                ),
                path=(
                    principal_step,
                    group_step,
                ),
            )

        # Role-derived policies.
        assignments = (
            self.effective_role_assignments(
                principal_resource_id,
                now=evaluated_at,
            )
        )

        for assignment in assignments:
            role = self._index.principal(
                assignment.role_resource_id
            )

            role_step = (
                AccessPathStep(
                    step_type=(
                        AccessPathStepType.ROLE
                    ),
                    resource_id=(
                        assignment.role_resource_id
                    ),
                    label=(
                        (
                            role.display_name
                            or role.principal_name
                        )
                        if role is not None
                        else assignment.role_resource_id
                    ),
                    assignment_type=(
                        assignment.assignment_type
                    ),
                    attributes={
                        "assignment_id": (
                            assignment.assignment_id
                        ),
                        "scope_resource_id": (
                            assignment.scope_resource_id
                        ),
                    },
                )
            )

            role_path = (
                principal_step,
                role_step,
            )

            if role is not None:
                for policy_id in (
                    role.policy_resource_ids
                ):
                    self._append_policy(
                        results,
                        seen,
                        policy_id=policy_id,
                        source=(
                            AccessEvidenceSource.ROLE_POLICY
                        ),
                        path=role_path,
                        scope_resource_id=(
                            assignment.scope_resource_id
                        ),
                        assignment_type=(
                            assignment.assignment_type
                        ),
                    )

            self._append_attached_policies(
                results,
                seen,
                target_resource_id=(
                    assignment.role_resource_id
                ),
                source=(
                    AccessEvidenceSource.ROLE_POLICY
                ),
                path=role_path,
                scope_resource_id=(
                    assignment.scope_resource_id
                ),
            )

        return tuple(
            results
        )

    def _append_attached_policies(
        self,
        results: list[
            EffectivePolicy
        ],
        seen: set[
            tuple[
                str,
                str,
                str | None,
            ]
        ],
        *,
        target_resource_id: str,
        source: AccessEvidenceSource,
        path: tuple[
            AccessPathStep,
            ...
        ],
        scope_resource_id: str | None = None,
    ) -> None:
        """Append policies attached to a target."""

        for attachment in (
            self._attachments_by_target.get(
                target_resource_id,
                (),
            )
        ):
            self._append_policy(
                results,
                seen,
                policy_id=(
                    attachment.policy_resource_id
                ),
                source=source,
                path=path,
                scope_resource_id=(
                    attachment.scope_resource_id
                    or scope_resource_id
                ),
                assignment_type=(
                    attachment.assignment_type
                ),
            )

    def _append_policy(
        self,
        results: list[
            EffectivePolicy
        ],
        seen: set[
            tuple[
                str,
                str,
                str | None,
            ]
        ],
        *,
        policy_id: str,
        source: AccessEvidenceSource,
        path: tuple[
            AccessPathStep,
            ...
        ],
        assignment_type: AssignmentType,
        scope_resource_id: str | None = None,
    ) -> None:
        """Resolve and append one effective policy."""

        policy = self._index.policy(
            policy_id
        )

        if policy is None:
            return

        key = (
            policy.resource.resource_id,
            source.value,
            scope_resource_id,
        )

        if key in seen:
            return

        seen.add(
            key
        )

        policy_step = (
            AccessPathStep(
                step_type=(
                    AccessPathStepType.POLICY
                ),
                resource_id=(
                    policy.resource.resource_id
                ),
                label=(
                    policy.name
                ),
                assignment_type=(
                    assignment_type
                ),
            )
        )

        full_path = (
            *path,
            policy_step,
        )

        if scope_resource_id is not None:
            full_path = (
                *full_path,
                AccessPathStep(
                    step_type=(
                        AccessPathStepType.SCOPE
                    ),
                    resource_id=(
                        scope_resource_id
                    ),
                    label=(
                        scope_resource_id
                    ),
                ),
            )

        results.append(
            EffectivePolicy(
                policy=policy,
                source=source,
                path=full_path,
                scope_resource_id=(
                    scope_resource_id
                ),
                assignment_type=(
                    assignment_type
                ),
            )
        )

    # ------------------------------------------------------------------
    # Access evaluation
    # ------------------------------------------------------------------

    def evaluate(
        self,
        *,
        principal_resource_id: str,
        action: str,
        resource_id: str,
        condition_context: Mapping[
            str,
            Any
        ] | None = None,
        now: datetime | None = None,
    ) -> AccessEvaluation:
        """Evaluate normalized effective access."""

        action = _require_text(
            "action",
            action,
        )

        resource_id = _require_text(
            "resource_id",
            resource_id,
        )

        evaluated_at = (
            _as_utc(
                "now",
                now,
            )
            if now is not None
            else utc_now()
        )

        principal = (
            self._index.principal(
                principal_resource_id
            )
        )

        if principal is None:
            raise KeyError(
                principal_resource_id
            )

        policies = (
            self.effective_policies(
                principal_resource_id,
                now=evaluated_at,
            )
        )

        allows: list[
            StatementMatch
        ] = []

        denies: list[
            StatementMatch
        ] = []

        conditional: list[
            StatementMatch
        ] = []

        for effective in policies:
            if not self._scope_matches(
                effective.scope_resource_id,
                resource_id,
            ):
                continue

            for statement in (
                effective.policy.statements
            ):
                match = self._match_statement(
                    effective,
                    statement,
                    action=action,
                    resource_id=resource_id,
                    condition_context=(
                        condition_context
                        or {}
                    ),
                )

                if not match.matches:
                    continue

                if match.conditional:
                    conditional.append(
                        match
                    )

                if (
                    match.effect
                    == PermissionEffect.DENY
                ):
                    denies.append(
                        match
                    )

                elif (
                    match.effect
                    == PermissionEffect.ALLOW
                ):
                    allows.append(
                        match
                    )

        reasons: list[str] = []

        if (
            denies
            and self._policy.deny_precedence
        ):
            decision = (
                AccessDecision.DENIED
            )

            reasons.append(
                "one or more matching explicit "
                "deny statements take precedence"
            )

        elif (
            conditional
            and self._policy.unresolved_conditions_are_indeterminate
        ):
            decision = (
                AccessDecision.INDETERMINATE
            )

            reasons.append(
                "matching statements contain "
                "conditions that could not be "
                "fully evaluated"
            )

        elif allows:
            decision = (
                AccessDecision.ALLOWED
            )

            reasons.append(
                "one or more effective allow "
                "statements match the action "
                "and resource"
            )

        else:
            decision = (
                AccessDecision.NOT_ALLOWED
            )

            reasons.append(
                "no effective allow statement "
                "matched the requested action "
                "and resource"
            )

        return AccessEvaluation(
            principal=principal,
            action=action,
            resource_id=resource_id,
            decision=decision,
            allow_matches=tuple(
                allows
            ),
            deny_matches=tuple(
                denies
            ),
            conditional_matches=tuple(
                conditional
            ),
            evaluated_at=(
                evaluated_at
            ),
            reasons=tuple(
                reasons
            ),
            metadata={
                "effective_policy_count": (
                    len(
                        policies
                    )
                ),
            },
        )

    # ------------------------------------------------------------------
    # Statement matching
    # ------------------------------------------------------------------

    def _match_statement(
        self,
        effective: EffectivePolicy,
        statement: PermissionStatement,
        *,
        action: str,
        resource_id: str,
        condition_context: Mapping[
            str,
            Any
        ],
    ) -> StatementMatch:
        """Match one normalized permission statement."""

        action_match = any(
            _matches_pattern(
                action,
                pattern,
            )
            for pattern
            in statement.actions
        )

        if statement.not_actions:
            action_match = not any(
                _matches_pattern(
                    action,
                    pattern,
                )
                for pattern
                in statement.not_actions
            )

        if statement.resources:
            resource_match = any(
                _matches_pattern(
                    resource_id,
                    pattern,
                )
                for pattern
                in statement.resources
            )

        else:
            resource_match = (
                self._policy.empty_resource_list_matches_all
            )

        if statement.not_resources:
            resource_match = not any(
                _matches_pattern(
                    resource_id,
                    pattern,
                )
                for pattern
                in statement.not_resources
            )

        conditions_satisfied = (
            self._evaluate_conditions(
                statement.conditions,
                condition_context,
            )
        )

        path = (
            *effective.path,
            AccessPathStep(
                step_type=(
                    AccessPathStepType.STATEMENT
                ),
                label=(
                    statement.statement_id
                ),
                attributes={
                    "effect": (
                        statement.effect.value
                    ),
                },
            ),
        )

        reasons: list[str] = []

        if action_match:
            reasons.append(
                "action matched statement"
            )

        if resource_match:
            reasons.append(
                "resource matched statement"
            )

        if conditions_satisfied is True:
            reasons.append(
                "statement conditions were "
                "satisfied"
            )

        elif conditions_satisfied is None:
            reasons.append(
                "statement conditions could not "
                "be fully evaluated"
            )

        else:
            reasons.append(
                "statement conditions were not "
                "satisfied"
            )

        return StatementMatch(
            policy=(
                effective.policy
            ),
            statement=statement,
            action=action,
            resource_id=resource_id,
            action_matches=action_match,
            resource_matches=resource_match,
            conditions_satisfied=(
                conditions_satisfied
            ),
            effect=(
                statement.effect
            ),
            evidence_source=(
                effective.source
            ),
            path=path,
            reasons=tuple(
                reasons
            ),
        )

    @staticmethod
    def _evaluate_conditions(
        conditions: Mapping[str, Any],
        context: Mapping[str, Any],
    ) -> bool | None:
        """
        Evaluate simple normalized equality/list conditions.

        More complex provider-native operators are intentionally left
        indeterminate rather than treated as satisfied.
        """

        if not conditions:
            return True

        if not context:
            return None

        unresolved = False

        for key, expected in (
            conditions.items()
        ):
            if key not in context:
                unresolved = True

                continue

            actual = context[
                key
            ]

            if isinstance(
                expected,
                Mapping,
            ):
                # Provider-native nested operators require a dedicated
                # evaluator and cannot be safely generalized here.
                unresolved = True

                continue

            if isinstance(
                expected,
                (
                    list,
                    tuple,
                    set,
                    frozenset,
                ),
            ):
                if actual not in expected:
                    return False

            elif actual != expected:
                return False

        if unresolved:
            return None

        return True

    @staticmethod
    def _scope_matches(
        scope_resource_id: str | None,
        resource_id: str,
    ) -> bool:
        """Conservatively match assignment scope."""

        if scope_resource_id is None:
            return True

        if scope_resource_id == "*":
            return True

        if resource_id == scope_resource_id:
            return True

        normalized_scope = (
            scope_resource_id.rstrip(
                "/"
            )
        )

        normalized_resource = (
            resource_id.rstrip(
                "/"
            )
        )

        return normalized_resource.startswith(
            normalized_scope + "/"
        )

    # ------------------------------------------------------------------
    # Resource access query
    # ------------------------------------------------------------------

    def principals_with_access(
        self,
        *,
        action: str,
        resource_id: str,
        include_indeterminate: bool = False,
        principal_types: set[
            IdentityPrincipalType
        ] | None = None,
        condition_context: Mapping[
            str,
            Any
        ] | None = None,
        now: datetime | None = None,
    ) -> tuple[
        PrincipalAccess,
        ...
    ]:
        """Return principals with normalized access to a resource."""

        results: list[
            PrincipalAccess
        ] = []

        for principal in (
            self._inventory.principals
        ):
            if (
                principal_types is not None
                and principal.principal_type
                not in principal_types
            ):
                continue

            if (
                principal.principal_type
                in {
                    IdentityPrincipalType.GROUP,
                    IdentityPrincipalType.ROLE,
                }
            ):
                continue

            evaluation = self.evaluate(
                principal_resource_id=(
                    principal.resource.resource_id
                ),
                action=action,
                resource_id=resource_id,
                condition_context=(
                    condition_context
                ),
                now=now,
            )

            if (
                evaluation.decision
                == AccessDecision.ALLOWED
                or (
                    include_indeterminate
                    and evaluation.decision
                    == AccessDecision.INDETERMINATE
                )
            ):
                results.append(
                    PrincipalAccess(
                        principal=principal,
                        evaluation=evaluation,
                    )
                )

        return tuple(
            sorted(
                results,
                key=lambda item: (
                    item.evaluation.decision.value,
                    item.principal.principal_type.value,
                    item.principal.principal_name,
                ),
            )
        )

    # ------------------------------------------------------------------
    # Broad access
    # ------------------------------------------------------------------

    def broad_access_policies(
        self,
    ) -> tuple[
        AccessPolicy,
        ...
    ]:
        """Return policies containing broad allow statements."""

        return tuple(
            policy
            for policy
            in self._inventory.policies
            if any(
                (
                    statement.effect
                    == PermissionEffect.ALLOW
                )
                and (
                    statement.wildcard_action
                    or statement.wildcard_resource
                )
                for statement
                in policy.statements
            )
        )

    # ------------------------------------------------------------------
    # Dashboard
    # ------------------------------------------------------------------

    def dashboard_data(
        self,
        *,
        principal_resource_id: str | None = None,
    ) -> dict[str, Any]:
        """Return normalized access analysis for OSHA's API/console."""

        if principal_resource_id is not None:
            principal = self._index.principal(
                principal_resource_id
            )

            if principal is None:
                raise KeyError(
                    principal_resource_id
                )

            groups = self.effective_groups(
                principal_resource_id
            )

            roles = self.effective_role_assignments(
                principal_resource_id
            )

            policies = self.effective_policies(
                principal_resource_id
            )

            return {
                "principal": {
                    "resource_id": (
                        principal.resource.resource_id
                    ),
                    "principal_name": (
                        principal.principal_name
                    ),
                    "principal_type": (
                        principal.principal_type.value
                    ),
                },
                "groups": [
                    {
                        "resource_id": (
                            group.resource.resource_id
                        ),
                        "name": (
                            group.display_name
                            or group.principal_name
                        ),
                    }
                    for group
                    in groups
                ],
                "role_assignments": [
                    {
                        "assignment_id": (
                            assignment.assignment_id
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
                    }
                    for assignment
                    in roles
                ],
                "effective_policies": [
                    {
                        "resource_id": (
                            item.policy.resource.resource_id
                        ),
                        "name": (
                            item.policy.name
                        ),
                        "source": (
                            item.source.value
                        ),
                        "scope_resource_id": (
                            item.scope_resource_id
                        ),
                        "assignment_type": (
                            item.assignment_type.value
                        ),
                        "path": [
                            {
                                "step_type": (
                                    step.step_type.value
                                ),
                                "resource_id": (
                                    step.resource_id
                                ),
                                "label": (
                                    step.label
                                ),
                            }
                            for step
                            in item.path
                        ],
                    }
                    for item
                    in policies
                ],
            }

        broad = self.broad_access_policies()

        assignments = Counter(
            assignment.assignment_type.value
            for assignment
            in self._inventory.role_assignments
        )

        return {
            "summary": {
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
                "broad_access_policy_count": (
                    len(
                        broad
                    )
                ),
                "role_assignment_count": (
                    len(
                        self._inventory.role_assignments
                    )
                ),
                "by_assignment_type": dict(
                    sorted(
                        assignments.items()
                    )
                ),
            },
            "broad_access_policies": [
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
                    "broad_statement_count": sum(
                        1
                        for statement
                        in policy.statements
                        if (
                            statement.effect
                            == PermissionEffect.ALLOW
                            and (
                                statement.wildcard_action
                                or statement.wildcard_resource
                            )
                        )
                    ),
                }
                for policy
                in broad
            ],
        }


# ---------------------------------------------------------------------------
# Evaluation serialization
# ---------------------------------------------------------------------------

def access_evaluation_data(
    evaluation: AccessEvaluation,
) -> dict[str, Any]:
    """Return one access evaluation suitable for API/console output."""

    def serialize_match(
        match: StatementMatch,
    ) -> dict[str, Any]:
        return {
            "policy_resource_id": (
                match.policy.resource.resource_id
            ),
            "policy_name": (
                match.policy.name
            ),
            "statement_id": (
                match.statement.statement_id
            ),
            "effect": (
                match.effect.value
            ),
            "action_matches": (
                match.action_matches
            ),
            "resource_matches": (
                match.resource_matches
            ),
            "conditions_satisfied": (
                match.conditions_satisfied
            ),
            "evidence_source": (
                match.evidence_source.value
            ),
            "reasons": list(
                match.reasons
            ),
            "path": [
                {
                    "step_type": (
                        step.step_type.value
                    ),
                    "resource_id": (
                        step.resource_id
                    ),
                    "label": (
                        step.label
                    ),
                    "assignment_type": (
                        step.assignment_type.value
                        if step.assignment_type
                        else None
                    ),
                }
                for step
                in match.path
            ],
        }

    return {
        "principal_resource_id": (
            evaluation.principal.resource.resource_id
        ),
        "principal_name": (
            evaluation.principal.principal_name
        ),
        "action": (
            evaluation.action
        ),
        "resource_id": (
            evaluation.resource_id
        ),
        "decision": (
            evaluation.decision.value
        ),
        "allowed": (
            evaluation.allowed
        ),
        "reasons": list(
            evaluation.reasons
        ),
        "allow_matches": [
            serialize_match(
                match
            )
            for match
            in evaluation.allow_matches
        ],
        "deny_matches": [
            serialize_match(
                match
            )
            for match
            in evaluation.deny_matches
        ],
        "conditional_matches": [
            serialize_match(
                match
            )
            for match
            in evaluation.conditional_matches
        ],
        "evaluated_at": (
            evaluation.evaluated_at.isoformat()
        ),
        "metadata": dict(
            evaluation.metadata
        ),
    }


# ---------------------------------------------------------------------------
# Public API
# ---------------------------------------------------------------------------

__all__ = [
    "AccessAnalysisPolicy",
    "AccessDecision",
    "AccessEvaluation",
    "AccessEvidenceSource",
    "AccessPathStep",
    "AccessPathStepType",
    "EffectivePolicy",
    "IdentityAccessAnalyzer",
    "PrincipalAccess",
    "StatementMatch",
    "access_evaluation_data",
]
