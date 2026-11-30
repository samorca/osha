"""
Identity posture and activity correlation for the OSHA cloud collector.

This module correlates normalized identity inventory, posture findings, and
activity events to surface evidence-based identity concerns such as:

- stale identities becoming active
- stale credentials being used
- expired credentials appearing in activity
- disabled identities producing successful activity
- privileged activity without confirmed MFA
- privileged activity from unmanaged devices
- activity associated with expired role assignments
- provider-reported high-risk authentication
- repeated authentication failures
- successful authentication following repeated failures
- privileged identities accessing multiple sensitive resources
- external privileged identities producing administrative activity
- broad-access policies attached to active principals
- dormant workload identities becoming active

Important boundary:

Correlation is not proof of compromise, abuse, or malicious intent.

Findings use cautious terms such as:

- correlated activity
- review candidate
- provider-reported risk
- unexpected based on normalized inventory
- potential control gap

This module does not:

- disable identities
- revoke sessions
- rotate credentials
- remove role assignments
- change policies
- block network sources
- declare that an identity is compromised

Passwords, tokens, private keys, client secrets, session cookies, request
bodies, and customer payloads must never be stored here.
"""

from __future__ import annotations

from collections import Counter, defaultdict, deque
from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from enum import StrEnum
from types import MappingProxyType
from typing import Any

from .activity import (
    ActivitySourceType,
    IdentityActivity,
    IdentityActivityBatch,
    IdentityActivityIndex,
    IdentityActivityOutcome,
    IdentityActivityRisk,
    IdentityActivityType,
)
from .inventory import (
    IdentityInventory,
    IdentityInventoryIndex,
    IdentityLifecycleState,
    IdentityPrincipal,
    IdentityPrincipalType,
    MFAState,
)
from .posture import (
    IdentityPostureFinding,
    IdentityPostureFindingType,
    IdentityPostureReport,
    IdentityPostureSeverity,
    SEVERITY_ORDER,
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
# Correlation severity
# ---------------------------------------------------------------------------

class IdentityCorrelationSeverity(StrEnum):
    """Severity of an identity correlation."""

    INFO = "info"

    LOW = "low"

    MEDIUM = "medium"

    HIGH = "high"

    CRITICAL = "critical"


CORRELATION_SEVERITY_ORDER: Mapping[
    IdentityCorrelationSeverity,
    int,
] = MappingProxyType(
    {
        IdentityCorrelationSeverity.INFO: 0,
        IdentityCorrelationSeverity.LOW: 1,
        IdentityCorrelationSeverity.MEDIUM: 2,
        IdentityCorrelationSeverity.HIGH: 3,
        IdentityCorrelationSeverity.CRITICAL: 4,
    }
)


# ---------------------------------------------------------------------------
# Confidence
# ---------------------------------------------------------------------------

class IdentityCorrelationConfidence(StrEnum):
    """Human-readable confidence band."""

    LOW = "low"

    MEDIUM = "medium"

    HIGH = "high"

    VERY_HIGH = "very_high"

    UNKNOWN = "unknown"


# ---------------------------------------------------------------------------
# Correlation type
# ---------------------------------------------------------------------------

class IdentityCorrelationType(StrEnum):
    """Normalized identity correlation type."""

    STALE_IDENTITY_ACTIVITY = (
        "stale_identity_activity"
    )

    STALE_CREDENTIAL_USE = (
        "stale_credential_use"
    )

    EXPIRED_CREDENTIAL_USE = (
        "expired_credential_use"
    )

    DISABLED_IDENTITY_ACTIVITY = (
        "disabled_identity_activity"
    )

    PRIVILEGED_WITHOUT_MFA = (
        "privileged_without_mfa"
    )

    PRIVILEGED_UNMANAGED_DEVICE = (
        "privileged_unmanaged_device"
    )

    EXPIRED_ASSIGNMENT_ACTIVITY = (
        "expired_assignment_activity"
    )

    PROVIDER_HIGH_RISK_ACTIVITY = (
        "provider_high_risk_activity"
    )

    REPEATED_AUTHENTICATION_FAILURE = (
        "repeated_authentication_failure"
    )

    SUCCESS_AFTER_FAILURES = (
        "success_after_failures"
    )

    EXTERNAL_PRIVILEGED_ACTIVITY = (
        "external_privileged_activity"
    )

    BROAD_ACCESS_ACTIVE_PRINCIPAL = (
        "broad_access_active_principal"
    )

    MULTI_RESOURCE_PRIVILEGED_ACTIVITY = (
        "multi_resource_privileged_activity"
    )

    PUBLIC_SOURCE_PRIVILEGED_ACTIVITY = (
        "public_source_privileged_activity"
    )

    MFA_CHALLENGE_NOT_SATISFIED = (
        "mfa_challenge_not_satisfied"
    )

    UNKNOWN = "unknown"


# ---------------------------------------------------------------------------
# Evidence type
# ---------------------------------------------------------------------------

class IdentityCorrelationEvidenceType(StrEnum):
    """Evidence attached to an identity correlation."""

    ACTIVITY = "activity"

    POSTURE = "posture"

    INVENTORY = "inventory"

    ASSIGNMENT = "assignment"

    CREDENTIAL = "credential"

    PROVIDER_RISK = "provider_risk"

    DERIVED = "derived"


# ---------------------------------------------------------------------------
# Evidence
# ---------------------------------------------------------------------------

@dataclass(
    frozen=True,
    slots=True,
    kw_only=True,
)
class IdentityCorrelationEvidence:
    """One evidence item supporting a correlation."""

    evidence_type: IdentityCorrelationEvidenceType

    description: str

    resource_id: str | None = None

    event_id: str | None = None

    finding_id: str | None = None

    observed_at: datetime | None = None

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

        if self.observed_at is not None:
            object.__setattr__(
                self,
                "observed_at",
                _as_utc(
                    "observed_at",
                    self.observed_at,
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
# Correlation result
# ---------------------------------------------------------------------------

@dataclass(
    frozen=True,
    slots=True,
    kw_only=True,
)
class IdentityCorrelation:
    """One identity posture/activity correlation."""

    correlation_id: str

    correlation_type: IdentityCorrelationType

    severity: IdentityCorrelationSeverity

    confidence: float

    confidence_band: IdentityCorrelationConfidence

    principal_resource_id: str

    title: str

    summary: str

    event_ids: tuple[
        str,
        ...
    ] = ()

    posture_finding_ids: tuple[
        str,
        ...
    ] = ()

    related_resource_ids: tuple[
        str,
        ...
    ] = ()

    evidence: tuple[
        IdentityCorrelationEvidence,
        ...
    ] = ()

    first_observed_at: datetime | None = None

    last_observed_at: datetime | None = None

    attributes: Mapping[str, Any] = field(
        default_factory=lambda: MappingProxyType({})
    )

    def __post_init__(self) -> None:
        for name in (
            "correlation_id",
            "principal_resource_id",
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

        if not (
            0.0
            <= self.confidence
            <= 1.0
        ):
            raise ValueError(
                "confidence must be between "
                "0 and 1"
            )

        for name in (
            "event_ids",
            "posture_finding_ids",
            "related_resource_ids",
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

        object.__setattr__(
            self,
            "evidence",
            tuple(
                self.evidence
            ),
        )

        for name in (
            "first_observed_at",
            "last_observed_at",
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

        if (
            self.first_observed_at is not None
            and self.last_observed_at is not None
            and self.last_observed_at
            < self.first_observed_at
        ):
            raise ValueError(
                "last_observed_at must not be "
                "earlier than first_observed_at"
            )

        object.__setattr__(
            self,
            "attributes",
            _freeze_mapping(
                self.attributes
            ),
        )


# ---------------------------------------------------------------------------
# Correlation policy
# ---------------------------------------------------------------------------

@dataclass(
    frozen=True,
    slots=True,
    kw_only=True,
)
class IdentityCorrelationPolicy:
    """Configuration for identity posture/activity correlation."""

    observation_window_hours: int = 24

    authentication_failure_window_minutes: int = 15

    authentication_failure_warning_count: int = 5

    authentication_failure_critical_count: int = 20

    success_after_failure_window_minutes: int = 30

    minimum_failures_before_success: int = 5

    stale_identity_activity_days: int = 90

    stale_credential_days: int = 90

    multi_resource_window_hours: int = 1

    multi_resource_warning_count: int = 5

    multi_resource_critical_count: int = 20

    report_public_source_privileged_activity: bool = True

    report_unmanaged_privileged_activity: bool = True

    report_provider_high_risk: bool = True

    require_confirmed_mfa_for_privileged_activity: bool = True

    include_failed_activity_for_disabled_identities: bool = False

    def __post_init__(self) -> None:
        for name in (
            "observation_window_hours",
            "authentication_failure_window_minutes",
            "authentication_failure_warning_count",
            "authentication_failure_critical_count",
            "success_after_failure_window_minutes",
            "minimum_failures_before_success",
            "stale_identity_activity_days",
            "stale_credential_days",
            "multi_resource_window_hours",
            "multi_resource_warning_count",
            "multi_resource_critical_count",
        ):
            if getattr(
                self,
                name,
            ) <= 0:
                raise ValueError(
                    f"{name} must be greater "
                    "than zero"
                )

        if (
            self.authentication_failure_critical_count
            <= self.authentication_failure_warning_count
        ):
            raise ValueError(
                "critical authentication failure "
                "count must exceed warning count"
            )

        if (
            self.multi_resource_critical_count
            <= self.multi_resource_warning_count
        ):
            raise ValueError(
                "critical multi-resource count "
                "must exceed warning count"
            )


# ---------------------------------------------------------------------------
# Report
# ---------------------------------------------------------------------------

@dataclass(
    frozen=True,
    slots=True,
    kw_only=True,
)
class IdentityCorrelationReport:
    """Complete identity correlation report."""

    correlations: tuple[
        IdentityCorrelation,
        ...
    ]

    evaluated_at: datetime

    metadata: Mapping[str, Any] = field(
        default_factory=lambda: MappingProxyType({})
    )

    def __post_init__(self) -> None:
        object.__setattr__(
            self,
            "correlations",
            tuple(
                self.correlations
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

    def by_principal(
        self,
        resource_id: str,
    ) -> tuple[
        IdentityCorrelation,
        ...
    ]:
        """Return correlations for one principal."""

        return tuple(
            correlation
            for correlation
            in self.correlations
            if (
                correlation.principal_resource_id
                == resource_id
            )
        )

    def summary(
        self,
    ) -> dict[str, Any]:
        """Return report summary."""

        severities = Counter(
            item.severity.value
            for item
            in self.correlations
        )

        types = Counter(
            item.correlation_type.value
            for item
            in self.correlations
        )

        confidence = Counter(
            item.confidence_band.value
            for item
            in self.correlations
        )

        principals = {
            item.principal_resource_id
            for item
            in self.correlations
        }

        return {
            "correlation_count": (
                len(
                    self.correlations
                )
            ),
            "affected_principal_count": (
                len(
                    principals
                )
            ),
            "critical": (
                severities[
                    IdentityCorrelationSeverity.CRITICAL.value
                ]
            ),
            "high": (
                severities[
                    IdentityCorrelationSeverity.HIGH.value
                ]
            ),
            "medium": (
                severities[
                    IdentityCorrelationSeverity.MEDIUM.value
                ]
            ),
            "low": (
                severities[
                    IdentityCorrelationSeverity.LOW.value
                ]
            ),
            "info": (
                severities[
                    IdentityCorrelationSeverity.INFO.value
                ]
            ),
            "by_type": dict(
                sorted(
                    types.items()
                )
            ),
            "by_confidence": dict(
                sorted(
                    confidence.items()
                )
            ),
            "evaluated_at": (
                self.evaluated_at.isoformat()
            ),
        }


# ---------------------------------------------------------------------------
# Correlator
# ---------------------------------------------------------------------------

class IdentityCorrelator:
    """Correlate identity inventory, posture, and activity."""

    __slots__ = (
        "_inventory",
        "_inventory_index",
        "_activity",
        "_activity_index",
        "_posture",
        "_policy",
        "_findings_by_resource",
    )

    def __init__(
        self,
        inventory: IdentityInventory,
        activity: IdentityActivityBatch,
        posture: IdentityPostureReport,
        *,
        policy: IdentityCorrelationPolicy | None = None,
    ) -> None:
        self._inventory = inventory

        self._inventory_index = (
            IdentityInventoryIndex(
                inventory
            )
        )

        self._activity = activity

        self._activity_index = (
            IdentityActivityIndex(
                activity
            )
        )

        self._posture = posture

        self._policy = (
            policy
            or IdentityCorrelationPolicy()
        )

        self._findings_by_resource: dict[
            str,
            list[
                IdentityPostureFinding
            ],
        ] = defaultdict(
            list
        )

        for finding in posture.findings:
            self._findings_by_resource[
                finding.resource_id
            ].append(
                finding
            )

            for resource_id in (
                finding.related_resource_ids
            ):
                self._findings_by_resource[
                    resource_id
                ].append(
                    finding
                )

    @property
    def policy(
        self,
    ) -> IdentityCorrelationPolicy:
        """Return active correlation policy."""

        return self._policy

    # ------------------------------------------------------------------
    # Full report
    # ------------------------------------------------------------------

    def report(
        self,
        *,
        now: datetime | None = None,
    ) -> IdentityCorrelationReport:
        """Build complete identity correlation report."""

        evaluated_at = (
            _as_utc(
                "now",
                now,
            )
            if now is not None
            else utc_now()
        )

        cutoff = (
            evaluated_at
            - timedelta(
                hours=(
                    self._policy.observation_window_hours
                )
            )
        )

        correlations: list[
            IdentityCorrelation
        ] = []

        for principal in (
            self._inventory.principals
        ):
            events = tuple(
                event
                for event
                in self._activity_index.principal(
                    principal.resource.resource_id
                )
                if event.observed_at
                >= cutoff
            )

            if not events:
                continue

            correlations.extend(
                self._correlate_principal(
                    principal,
                    events,
                    evaluated_at,
                )
            )

        correlations.extend(
            self._correlate_unknown_principals(
                cutoff,
                evaluated_at,
            )
        )

        deduplicated: dict[
            str,
            IdentityCorrelation,
        ] = {}

        for correlation in correlations:
            existing = deduplicated.get(
                correlation.correlation_id
            )

            if (
                existing is None
                or CORRELATION_SEVERITY_ORDER[
                    correlation.severity
                ]
                > CORRELATION_SEVERITY_ORDER[
                    existing.severity
                ]
                or correlation.confidence
                > existing.confidence
            ):
                deduplicated[
                    correlation.correlation_id
                ] = correlation

        ordered = tuple(
            sorted(
                deduplicated.values(),
                key=lambda item: (
                    -CORRELATION_SEVERITY_ORDER[
                        item.severity
                    ],
                    -item.confidence,
                    item.correlation_type.value,
                    item.principal_resource_id,
                ),
            )
        )

        return IdentityCorrelationReport(
            correlations=ordered,
            evaluated_at=evaluated_at,
            metadata={
                "principal_count": (
                    len(
                        self._inventory.principals
                    )
                ),
                "activity_event_count": (
                    len(
                        self._activity.events
                    )
                ),
                "posture_finding_count": (
                    len(
                        self._posture.findings
                    )
                ),
                "observation_window_hours": (
                    self._policy.observation_window_hours
                ),
            },
        )

    # ------------------------------------------------------------------
    # Per-principal correlation
    # ------------------------------------------------------------------

    def _correlate_principal(
        self,
        principal: IdentityPrincipal,
        events: Sequence[
            IdentityActivity
        ],
        now: datetime,
    ) -> list[
        IdentityCorrelation
    ]:
        """Correlate all relevant signals for one principal."""

        results: list[
            IdentityCorrelation
        ] = []

        results.extend(
            self._disabled_identity_activity(
                principal,
                events,
            )
        )

        results.extend(
            self._stale_identity_activity(
                principal,
                events,
                now,
            )
        )

        results.extend(
            self._credential_activity(
                principal,
                events,
                now,
            )
        )

        results.extend(
            self._privileged_activity(
                principal,
                events,
            )
        )

        results.extend(
            self._provider_risk_activity(
                principal,
                events,
            )
        )

        results.extend(
            self._authentication_failures(
                principal,
                events,
            )
        )

        results.extend(
            self._success_after_failures(
                principal,
                events,
            )
        )

        results.extend(
            self._expired_assignment_activity(
                principal,
                events,
                now,
            )
        )

        results.extend(
            self._broad_policy_activity(
                principal,
                events,
            )
        )

        results.extend(
            self._multi_resource_activity(
                principal,
                events,
            )
        )

        results.extend(
            self._mfa_unsatisfied(
                principal,
                events,
            )
        )

        return results

    # ------------------------------------------------------------------
    # Disabled identity
    # ------------------------------------------------------------------

    def _disabled_identity_activity(
        self,
        principal: IdentityPrincipal,
        events: Sequence[
            IdentityActivity
        ],
    ) -> list[
        IdentityCorrelation
    ]:
        """Correlate successful activity with inactive lifecycle state."""

        if principal.lifecycle_state not in {
            IdentityLifecycleState.DISABLED,
            IdentityLifecycleState.SUSPENDED,
            IdentityLifecycleState.LOCKED,
            IdentityLifecycleState.EXPIRED,
            IdentityLifecycleState.DELETED,
        }:
            return []

        matching = tuple(
            event
            for event
            in events
            if (
                event.successful
                or (
                    self._policy.include_failed_activity_for_disabled_identities
                    and event.failed
                )
            )
        )

        if not matching:
            return []

        return [
            self._correlation(
                correlation_type=(
                    IdentityCorrelationType.DISABLED_IDENTITY_ACTIVITY
                ),
                severity=(
                    IdentityCorrelationSeverity.CRITICAL
                    if any(
                        event.successful
                        for event
                        in matching
                    )
                    else IdentityCorrelationSeverity.HIGH
                ),
                confidence=0.95,
                principal=principal,
                title=(
                    "Activity observed for inactive identity"
                ),
                summary=(
                    "Identity activity was observed while "
                    "normalized inventory reports the "
                    "principal as inactive."
                ),
                events=matching,
                posture_findings=(
                    self._findings(
                        principal,
                        IdentityPostureFindingType.DISABLED_IDENTITY_ACTIVE_CREDENTIAL,
                    )
                ),
                evidence=(
                    IdentityCorrelationEvidence(
                        evidence_type=(
                            IdentityCorrelationEvidenceType.INVENTORY
                        ),
                        description=(
                            "normalized identity lifecycle state"
                        ),
                        resource_id=(
                            principal.resource.resource_id
                        ),
                        attributes={
                            "lifecycle_state": (
                                principal.lifecycle_state.value
                            ),
                        },
                    ),
                ),
            )
        ]

    # ------------------------------------------------------------------
    # Stale identity
    # ------------------------------------------------------------------

    def _stale_identity_activity(
        self,
        principal: IdentityPrincipal,
        events: Sequence[
            IdentityActivity
        ],
        now: datetime,
    ) -> list[
        IdentityCorrelation
    ]:
        """Correlate recent activity with previously stale identity."""

        stale_findings = (
            *self._findings(
                principal,
                IdentityPostureFindingType.STALE_HUMAN_IDENTITY,
            ),
            *self._findings(
                principal,
                IdentityPostureFindingType.STALE_WORKLOAD_IDENTITY,
            ),
        )

        inactivity_reference = (
            principal.last_activity_at
            or principal.last_sign_in_at
        )

        stale = bool(
            stale_findings
        )

        if (
            not stale
            and inactivity_reference is not None
        ):
            age_days = (
                now
                - inactivity_reference
            ).total_seconds() / 86400.0

            stale = (
                age_days
                >= self._policy.stale_identity_activity_days
            )

        if not stale:
            return []

        successful = tuple(
            event
            for event
            in events
            if event.successful
        )

        if not successful:
            return []

        severity = (
            IdentityCorrelationSeverity.HIGH
            if principal.privileged is True
            else IdentityCorrelationSeverity.MEDIUM
        )

        return [
            self._correlation(
                correlation_type=(
                    IdentityCorrelationType.STALE_IDENTITY_ACTIVITY
                ),
                severity=severity,
                confidence=0.85,
                principal=principal,
                title=(
                    "Previously stale identity became active"
                ),
                summary=(
                    "Recent successful activity correlates "
                    "with an identity previously identified "
                    "as stale or inactive."
                ),
                events=successful,
                posture_findings=(
                    stale_findings
                ),
            )
        ]

    # ------------------------------------------------------------------
    # Credentials
    # ------------------------------------------------------------------

    def _credential_activity(
        self,
        principal: IdentityPrincipal,
        events: Sequence[
            IdentityActivity
        ],
        now: datetime,
    ) -> list[
        IdentityCorrelation
    ]:
        """Correlate credential activity with credential posture."""

        results: list[
            IdentityCorrelation
        ] = []

        credentials = {
            credential.credential_id:
                credential
            for credential
            in principal.credentials
        }

        events_by_credential: dict[
            str,
            list[
                IdentityActivity
            ],
        ] = defaultdict(
            list
        )

        for event in events:
            if event.credential_id:
                events_by_credential[
                    event.credential_id
                ].append(
                    event
                )

        for credential_id, matching in (
            events_by_credential.items()
        ):
            credential = (
                credentials.get(
                    credential_id
                )
            )

            posture = tuple(
                finding
                for finding
                in self._findings_by_resource.get(
                    principal.resource.resource_id,
                    (),
                )
                if finding.evidence.get(
                    "credential_id"
                )
                == credential_id
            )

            expired_findings = tuple(
                finding
                for finding
                in posture
                if (
                    finding.finding_type
                    == IdentityPostureFindingType.EXPIRED_CREDENTIAL
                )
            )

            stale_findings = tuple(
                finding
                for finding
                in posture
                if (
                    finding.finding_type
                    == IdentityPostureFindingType.STALE_CREDENTIAL
                )
            )

            expired = bool(
                expired_findings
            )

            if (
                not expired
                and credential is not None
                and credential.expires_at
                is not None
            ):
                expired = (
                    credential.expires_at
                    <= now
                )

            if expired:
                results.append(
                    self._correlation(
                        correlation_type=(
                            IdentityCorrelationType.EXPIRED_CREDENTIAL_USE
                        ),
                        severity=(
                            IdentityCorrelationSeverity.CRITICAL
                            if any(
                                event.successful
                                for event
                                in matching
                            )
                            else IdentityCorrelationSeverity.HIGH
                        ),
                        confidence=0.95,
                        principal=principal,
                        title=(
                            "Activity references expired credential"
                        ),
                        summary=(
                            "Identity activity references a "
                            "credential whose normalized "
                            "expiration has passed."
                        ),
                        events=tuple(
                            matching
                        ),
                        posture_findings=(
                            expired_findings
                        ),
                        additional_attributes={
                            "credential_id": (
                                credential_id
                            ),
                        },
                    )
                )

                continue

            stale = bool(
                stale_findings
            )

            if (
                not stale
                and credential is not None
            ):
                reference = (
                    credential.last_rotated_at
                    or credential.created_at
                )

                if reference is not None:
                    stale = (
                        (
                            now - reference
                        ).total_seconds()
                        / 86400.0
                        >= self._policy.stale_credential_days
                    )

            if stale:
                results.append(
                    self._correlation(
                        correlation_type=(
                            IdentityCorrelationType.STALE_CREDENTIAL_USE
                        ),
                        severity=(
                            IdentityCorrelationSeverity.HIGH
                            if principal.privileged is True
                            else IdentityCorrelationSeverity.MEDIUM
                        ),
                        confidence=0.85,
                        principal=principal,
                        title=(
                            "Activity references stale credential"
                        ),
                        summary=(
                            "Recent activity references a "
                            "credential whose age exceeds "
                            "configured policy."
                        ),
                        events=tuple(
                            matching
                        ),
                        posture_findings=(
                            stale_findings
                        ),
                        additional_attributes={
                            "credential_id": (
                                credential_id
                            ),
                        },
                    )
                )

        return results

    # ------------------------------------------------------------------
    # Privileged activity
    # ------------------------------------------------------------------

    def _privileged_activity(
        self,
        principal: IdentityPrincipal,
        events: Sequence[
            IdentityActivity
        ],
    ) -> list[
        IdentityCorrelation
    ]:
        """Correlate privileged identity activity with control posture."""

        if principal.privileged is not True:
            return []

        results: list[
            IdentityCorrelation
        ] = []

        successful = tuple(
            event
            for event
            in events
            if event.successful
        )

        if not successful:
            return []

        mfa_state = (
            principal.mfa.state
            if principal.mfa
            else MFAState.UNKNOWN
        )

        if (
            self._policy.require_confirmed_mfa_for_privileged_activity
            and mfa_state
            not in {
                MFAState.ENABLED,
                MFAState.REQUIRED,
            }
        ):
            results.append(
                self._correlation(
                    correlation_type=(
                        IdentityCorrelationType.PRIVILEGED_WITHOUT_MFA
                    ),
                    severity=(
                        IdentityCorrelationSeverity.CRITICAL
                    ),
                    confidence=0.95,
                    principal=principal,
                    title=(
                        "Privileged activity without "
                        "confirmed MFA posture"
                    ),
                    summary=(
                        "Successful privileged identity "
                        "activity correlates with missing, "
                        "partial, or unknown MFA coverage."
                    ),
                    events=successful,
                    posture_findings=(
                        self._findings(
                            principal,
                            IdentityPostureFindingType.PRIVILEGED_WITHOUT_MFA,
                        )
                    ),
                    additional_attributes={
                        "mfa_state": (
                            mfa_state.value
                        ),
                    },
                )
            )

        if (
            self._policy.report_unmanaged_privileged_activity
        ):
            unmanaged = tuple(
                event
                for event
                in successful
                if (
                    event.source is not None
                    and (
                        event.source.managed_device
                        is False
                        or event.source.compliant_device
                        is False
                    )
                )
            )

            if unmanaged:
                results.append(
                    self._correlation(
                        correlation_type=(
                            IdentityCorrelationType.PRIVILEGED_UNMANAGED_DEVICE
                        ),
                        severity=(
                            IdentityCorrelationSeverity.HIGH
                        ),
                        confidence=0.85,
                        principal=principal,
                        title=(
                            "Privileged activity from unmanaged "
                            "or noncompliant device"
                        ),
                        summary=(
                            "Successful privileged activity "
                            "correlates with normalized device "
                            "metadata indicating an unmanaged "
                            "or noncompliant device."
                        ),
                        events=unmanaged,
                    )
                )

        if (
            self._policy.report_public_source_privileged_activity
        ):
            public = tuple(
                event
                for event
                in successful
                if (
                    event.source is not None
                    and event.source.source_type
                    == ActivitySourceType.PUBLIC
                )
            )

            if public:
                results.append(
                    self._correlation(
                        correlation_type=(
                            IdentityCorrelationType.PUBLIC_SOURCE_PRIVILEGED_ACTIVITY
                        ),
                        severity=(
                            IdentityCorrelationSeverity.MEDIUM
                        ),
                        confidence=0.75,
                        principal=principal,
                        title=(
                            "Privileged activity from public "
                            "network source"
                        ),
                        summary=(
                            "Successful privileged activity "
                            "was observed from a public source "
                            "address. Public origin alone does "
                            "not imply misuse."
                        ),
                        events=public,
                    )
                )

        if principal.external:
            results.append(
                self._correlation(
                    correlation_type=(
                        IdentityCorrelationType.EXTERNAL_PRIVILEGED_ACTIVITY
                    ),
                    severity=(
                        IdentityCorrelationSeverity.HIGH
                    ),
                    confidence=0.90,
                    principal=principal,
                    title=(
                        "External privileged identity is active"
                    ),
                    summary=(
                        "Successful activity correlates with "
                        "an identity marked both external and "
                        "privileged."
                    ),
                    events=successful,
                    posture_findings=(
                        self._findings(
                            principal,
                            IdentityPostureFindingType.PRIVILEGED_EXTERNAL_IDENTITY,
                        )
                    ),
                )
            )

        return results

    # ------------------------------------------------------------------
    # Provider risk
    # ------------------------------------------------------------------

    def _provider_risk_activity(
        self,
        principal: IdentityPrincipal,
        events: Sequence[
            IdentityActivity
        ],
    ) -> list[
        IdentityCorrelation
    ]:
        """Surface provider-reported high-risk activity."""

        if not self._policy.report_provider_high_risk:
            return []

        matching = tuple(
            event
            for event
            in events
            if event.risk
            in {
                IdentityActivityRisk.HIGH,
                IdentityActivityRisk.CRITICAL,
            }
        )

        if not matching:
            return []

        severity = (
            IdentityCorrelationSeverity.CRITICAL
            if any(
                event.risk
                == IdentityActivityRisk.CRITICAL
                for event
                in matching
            )
            else IdentityCorrelationSeverity.HIGH
        )

        return [
            self._correlation(
                correlation_type=(
                    IdentityCorrelationType.PROVIDER_HIGH_RISK_ACTIVITY
                ),
                severity=severity,
                confidence=0.95,
                principal=principal,
                title=(
                    "Provider reported high-risk "
                    "identity activity"
                ),
                summary=(
                    "The upstream identity provider "
                    "classified one or more events as "
                    "high or critical risk."
                ),
                events=matching,
                extra_evidence=tuple(
                    IdentityCorrelationEvidence(
                        evidence_type=(
                            IdentityCorrelationEvidenceType.PROVIDER_RISK
                        ),
                        description=(
                            "provider-reported event risk"
                        ),
                        resource_id=(
                            principal.resource.resource_id
                        ),
                        event_id=(
                            event.event_id
                        ),
                        observed_at=(
                            event.observed_at
                        ),
                        attributes={
                            "risk": (
                                event.risk.value
                            ),
                            "provider_risk_reason": (
                                event.provider_risk_reason
                            ),
                        },
                    )
                    for event
                    in matching
                ),
            )
        ]

    # ------------------------------------------------------------------
    # Repeated failures
    # ------------------------------------------------------------------

    def _authentication_failures(
        self,
        principal: IdentityPrincipal,
        events: Sequence[
            IdentityActivity
        ],
    ) -> list[
        IdentityCorrelation
    ]:
        """Detect bounded clusters of authentication failures."""

        failures = tuple(
            sorted(
                (
                    event
                    for event
                    in events
                    if (
                        event.authentication_activity
                        and event.outcome
                        in {
                            IdentityActivityOutcome.FAILURE,
                            IdentityActivityOutcome.DENIED,
                        }
                    )
                ),
                key=lambda event: (
                    event.observed_at
                ),
            )
        )

        if not failures:
            return []

        window = timedelta(
            minutes=(
                self._policy.authentication_failure_window_minutes
            )
        )

        queue: deque[
            IdentityActivity
        ] = deque()

        largest: tuple[
            IdentityActivity,
            ...
        ] = ()

        for event in failures:
            queue.append(
                event
            )

            while (
                queue
                and event.observed_at
                - queue[0].observed_at
                > window
            ):
                queue.popleft()

            if len(queue) > len(largest):
                largest = tuple(
                    queue
                )

        count = len(
            largest
        )

        if (
            count
            < self._policy.authentication_failure_warning_count
        ):
            return []

        severity = (
            IdentityCorrelationSeverity.CRITICAL
            if count
            >= self._policy.authentication_failure_critical_count
            else IdentityCorrelationSeverity.HIGH
        )

        confidence = min(
            0.99,
            0.70
            + (
                count
                / self._policy.authentication_failure_critical_count
                * 0.25
            ),
        )

        return [
            self._correlation(
                correlation_type=(
                    IdentityCorrelationType.REPEATED_AUTHENTICATION_FAILURE
                ),
                severity=severity,
                confidence=confidence,
                principal=principal,
                title=(
                    "Repeated authentication failures"
                ),
                summary=(
                    "Multiple failed or denied "
                    "authentication events occurred "
                    "within the configured time window."
                ),
                events=largest,
                additional_attributes={
                    "failure_count": (
                        count
                    ),
                    "window_minutes": (
                        self._policy.authentication_failure_window_minutes
                    ),
                },
            )
        ]

    # ------------------------------------------------------------------
    # Success after failures
    # ------------------------------------------------------------------

    def _success_after_failures(
        self,
        principal: IdentityPrincipal,
        events: Sequence[
            IdentityActivity
        ],
    ) -> list[
        IdentityCorrelation
    ]:
        """Correlate successful authentication following failures."""

        ordered = tuple(
            sorted(
                (
                    event
                    for event
                    in events
                    if event.authentication_activity
                ),
                key=lambda event: (
                    event.observed_at
                ),
            )
        )

        window = timedelta(
            minutes=(
                self._policy.success_after_failure_window_minutes
            )
        )

        best: tuple[
            IdentityActivity,
            ...
        ] = ()

        for index, event in enumerate(
            ordered
        ):
            if not event.successful:
                continue

            failures = tuple(
                previous
                for previous
                in ordered[:index]
                if (
                    previous.failed
                    and event.observed_at
                    - previous.observed_at
                    <= window
                )
            )

            if (
                len(
                    failures
                )
                >= self._policy.minimum_failures_before_success
            ):
                candidate = (
                    *failures,
                    event,
                )

                if len(candidate) > len(best):
                    best = candidate

        if not best:
            return []

        return [
            self._correlation(
                correlation_type=(
                    IdentityCorrelationType.SUCCESS_AFTER_FAILURES
                ),
                severity=(
                    IdentityCorrelationSeverity.HIGH
                ),
                confidence=0.85,
                principal=principal,
                title=(
                    "Successful authentication followed "
                    "repeated failures"
                ),
                summary=(
                    "A successful authentication occurred "
                    "after multiple failures within the "
                    "configured time window. This pattern "
                    "requires contextual review."
                ),
                events=best,
                additional_attributes={
                    "failure_count": (
                        len(
                            best
                        ) - 1
                    ),
                    "window_minutes": (
                        self._policy.success_after_failure_window_minutes
                    ),
                },
            )
        ]

    # ------------------------------------------------------------------
    # Expired assignments
    # ------------------------------------------------------------------

    def _expired_assignment_activity(
        self,
        principal: IdentityPrincipal,
        events: Sequence[
            IdentityActivity
        ],
        now: datetime,
    ) -> list[
        IdentityCorrelation
    ]:
        """Correlate role activity with expired assignments."""

        results: list[
            IdentityCorrelation
        ] = []

        assignments = tuple(
            assignment
            for assignment
            in self._inventory.role_assignments
            if (
                assignment.principal_resource_id
                == principal.resource.resource_id
                and assignment.expires_at
                is not None
                and assignment.expires_at
                <= now
            )
        )

        for assignment in assignments:
            matching = tuple(
                event
                for event
                in events
                if (
                    event.successful
                    and (
                        event.role_resource_id
                        == assignment.role_resource_id
                        or event.activity_type
                        in {
                            IdentityActivityType.ROLE_ASSUMPTION,
                            IdentityActivityType.PRIVILEGE_ACTIVATION,
                        }
                    )
                    and event.observed_at
                    > assignment.expires_at
                )
            )

            if not matching:
                continue

            posture = tuple(
                finding
                for finding
                in self._findings_by_resource.get(
                    principal.resource.resource_id,
                    (),
                )
                if (
                    finding.finding_type
                    == IdentityPostureFindingType.EXPIRED_ROLE_ASSIGNMENT
                    and finding.evidence.get(
                        "assignment_id"
                    )
                    == assignment.assignment_id
                )
            )

            results.append(
                self._correlation(
                    correlation_type=(
                        IdentityCorrelationType.EXPIRED_ASSIGNMENT_ACTIVITY
                    ),
                    severity=(
                        IdentityCorrelationSeverity.CRITICAL
                    ),
                    confidence=0.95,
                    principal=principal,
                    title=(
                        "Activity references expired "
                        "role assignment"
                    ),
                    summary=(
                        "Successful role-related activity "
                        "occurred after the normalized role "
                        "assignment expiration time."
                    ),
                    events=matching,
                    posture_findings=posture,
                    related_resource_ids=(
                        assignment.role_resource_id,
                    ),
                    additional_attributes={
                        "assignment_id": (
                            assignment.assignment_id
                        ),
                        "expired_at": (
                            assignment.expires_at.isoformat()
                        ),
                    },
                )
            )

        return results

    # ------------------------------------------------------------------
    # Broad policies
    # ------------------------------------------------------------------

    def _broad_policy_activity(
        self,
        principal: IdentityPrincipal,
        events: Sequence[
            IdentityActivity
        ],
    ) -> list[
        IdentityCorrelation
    ]:
        """Correlate active principal with broad policy posture."""

        broad_findings = tuple(
            finding
            for finding
            in self._posture.findings
            if finding.finding_type
            in {
                IdentityPostureFindingType.FULL_WILDCARD_ALLOW,
                IdentityPostureFindingType.WILDCARD_ACTION_POLICY,
                IdentityPostureFindingType.WILDCARD_RESOURCE_POLICY,
            }
            and (
                finding.resource_id
                in principal.policy_resource_ids
                or finding.resource_id
                in {
                    related
                    for item
                    in self._findings_by_resource.get(
                        principal.resource.resource_id,
                        (),
                    )
                    for related
                    in item.related_resource_ids
                }
            )
        )

        if not broad_findings:
            return []

        successful = tuple(
            event
            for event
            in events
            if event.successful
        )

        if not successful:
            return []

        severity = max(
            (
                finding.severity
                for finding
                in broad_findings
            ),
            key=lambda item: (
                SEVERITY_ORDER[
                    item
                ]
            ),
        )

        mapped_severity = {
            IdentityPostureSeverity.CRITICAL:
                IdentityCorrelationSeverity.CRITICAL,
            IdentityPostureSeverity.HIGH:
                IdentityCorrelationSeverity.HIGH,
            IdentityPostureSeverity.MEDIUM:
                IdentityCorrelationSeverity.MEDIUM,
            IdentityPostureSeverity.LOW:
                IdentityCorrelationSeverity.LOW,
            IdentityPostureSeverity.INFO:
                IdentityCorrelationSeverity.INFO,
        }[
            severity
        ]

        return [
            self._correlation(
                correlation_type=(
                    IdentityCorrelationType.BROAD_ACCESS_ACTIVE_PRINCIPAL
                ),
                severity=mapped_severity,
                confidence=0.75,
                principal=principal,
                title=(
                    "Active principal is associated "
                    "with broad access policy"
                ),
                summary=(
                    "Recent successful activity correlates "
                    "with one or more broad normalized "
                    "allow policies."
                ),
                events=successful,
                posture_findings=(
                    broad_findings
                ),
            )
        ]

    # ------------------------------------------------------------------
    # Multiple resource activity
    # ------------------------------------------------------------------

    def _multi_resource_activity(
        self,
        principal: IdentityPrincipal,
        events: Sequence[
            IdentityActivity
        ],
    ) -> list[
        IdentityCorrelation
    ]:
        """Correlate privileged activity across many resources."""

        if principal.privileged is not True:
            return []

        window = timedelta(
            hours=(
                self._policy.multi_resource_window_hours
            )
        )

        ordered = tuple(
            sorted(
                (
                    event
                    for event
                    in events
                    if (
                        event.successful
                        and event.target
                        is not None
                    )
                ),
                key=lambda event: (
                    event.observed_at
                ),
            )
        )

        if not ordered:
            return []

        best_events: tuple[
            IdentityActivity,
            ...
        ] = ()

        best_resources: set[str] = set()

        queue: deque[
            IdentityActivity
        ] = deque()

        for event in ordered:
            queue.append(
                event
            )

            while (
                queue
                and event.observed_at
                - queue[0].observed_at
                > window
            ):
                queue.popleft()

            resources = {
                item.target.resource_id
                for item
                in queue
                if item.target is not None
            }

            if (
                len(
                    resources
                )
                > len(
                    best_resources
                )
            ):
                best_resources = resources

                best_events = tuple(
                    queue
                )

        count = len(
            best_resources
        )

        if (
            count
            < self._policy.multi_resource_warning_count
        ):
            return []

        severity = (
            IdentityCorrelationSeverity.HIGH
            if count
            >= self._policy.multi_resource_critical_count
            else IdentityCorrelationSeverity.MEDIUM
        )

        return [
            self._correlation(
                correlation_type=(
                    IdentityCorrelationType.MULTI_RESOURCE_PRIVILEGED_ACTIVITY
                ),
                severity=severity,
                confidence=0.75,
                principal=principal,
                title=(
                    "Privileged identity accessed "
                    "multiple resources"
                ),
                summary=(
                    "A privileged identity performed "
                    "successful activity against several "
                    "distinct resources within the "
                    "configured time window."
                ),
                events=best_events,
                related_resource_ids=tuple(
                    sorted(
                        best_resources
                    )
                ),
                additional_attributes={
                    "distinct_resource_count": (
                        count
                    ),
                    "window_hours": (
                        self._policy.multi_resource_window_hours
                    ),
                },
            )
        ]

    # ------------------------------------------------------------------
    # MFA challenge
    # ------------------------------------------------------------------

    def _mfa_unsatisfied(
        self,
        principal: IdentityPrincipal,
        events: Sequence[
            IdentityActivity
        ],
    ) -> list[
        IdentityCorrelation
    ]:
        """Correlate activity where required MFA was not satisfied."""

        matching = tuple(
            event
            for event
            in events
            if (
                event.mfa_required is True
                and event.mfa_satisfied is False
            )
        )

        if not matching:
            return []

        successful = any(
            event.successful
            for event
            in matching
        )

        return [
            self._correlation(
                correlation_type=(
                    IdentityCorrelationType.MFA_CHALLENGE_NOT_SATISFIED
                ),
                severity=(
                    IdentityCorrelationSeverity.CRITICAL
                    if successful
                    else IdentityCorrelationSeverity.HIGH
                ),
                confidence=0.95,
                principal=principal,
                title=(
                    "Required MFA was not satisfied"
                ),
                summary=(
                    "Activity metadata reports that MFA "
                    "was required but not satisfied."
                ),
                events=matching,
            )
        ]

    # ------------------------------------------------------------------
    # Unknown principals
    # ------------------------------------------------------------------

    def _correlate_unknown_principals(
        self,
        cutoff: datetime,
        now: datetime,
    ) -> list[
        IdentityCorrelation
    ]:
        """Surface high-risk events for principals absent from inventory."""

        known = {
            principal.resource.resource_id
            for principal
            in self._inventory.principals
        }

        grouped: dict[
            str,
            list[
                IdentityActivity
            ],
        ] = defaultdict(
            list
        )

        for event in self._activity.events:
            if (
                event.observed_at
                >= cutoff
                and event.principal.resource_id
                not in known
                and event.risk
                in {
                    IdentityActivityRisk.HIGH,
                    IdentityActivityRisk.CRITICAL,
                }
            ):
                grouped[
                    event.principal.resource_id
                ].append(
                    event
                )

        results: list[
            IdentityCorrelation
        ] = []

        for resource_id, events in (
            grouped.items()
        ):
            severity = (
                IdentityCorrelationSeverity.CRITICAL
                if any(
                    event.risk
                    == IdentityActivityRisk.CRITICAL
                    for event
                    in events
                )
                else IdentityCorrelationSeverity.HIGH
            )

            results.append(
                IdentityCorrelation(
                    correlation_id=(
                        "identity-correlation:"
                        + IdentityCorrelationType.PROVIDER_HIGH_RISK_ACTIVITY.value
                        + ":"
                        + resource_id
                    ),
                    correlation_type=(
                        IdentityCorrelationType.PROVIDER_HIGH_RISK_ACTIVITY
                    ),
                    severity=severity,
                    confidence=0.85,
                    confidence_band=(
                        self._confidence_band(
                            0.85
                        )
                    ),
                    principal_resource_id=(
                        resource_id
                    ),
                    title=(
                        "Provider-reported high-risk "
                        "activity for unindexed principal"
                    ),
                    summary=(
                        "The activity source reported "
                        "high-risk identity activity for "
                        "a principal absent from the "
                        "current identity inventory."
                    ),
                    event_ids=tuple(
                        event.event_id
                        for event
                        in events
                    ),
                    evidence=tuple(
                        self._event_evidence(
                            event
                        )
                        for event
                        in events
                    ),
                    first_observed_at=min(
                        event.observed_at
                        for event
                        in events
                    ),
                    last_observed_at=max(
                        event.observed_at
                        for event
                        in events
                    ),
                )
            )

        return results

    # ------------------------------------------------------------------
    # Finding lookup
    # ------------------------------------------------------------------

    def _findings(
        self,
        principal: IdentityPrincipal,
        finding_type: IdentityPostureFindingType,
    ) -> tuple[
        IdentityPostureFinding,
        ...
    ]:
        """Return findings of one type for a principal."""

        return tuple(
            finding
            for finding
            in self._findings_by_resource.get(
                principal.resource.resource_id,
                (),
            )
            if (
                finding.finding_type
                == finding_type
            )
        )

    # ------------------------------------------------------------------
    # Correlation construction
    # ------------------------------------------------------------------

    def _correlation(
        self,
        *,
        correlation_type: IdentityCorrelationType,
        severity: IdentityCorrelationSeverity,
        confidence: float,
        principal: IdentityPrincipal,
        title: str,
        summary: str,
        events: Sequence[
            IdentityActivity
        ] = (),
        posture_findings: Sequence[
            IdentityPostureFinding
        ] = (),
        related_resource_ids: tuple[
            str,
            ...
        ] = (),
        extra_evidence: Sequence[
            IdentityCorrelationEvidence
        ] = (),
        additional_attributes: Mapping[
            str,
            Any
        ] | None = None,
    ) -> IdentityCorrelation:
        """Construct one normalized correlation."""

        events = tuple(
            events
        )

        posture_findings = tuple(
            posture_findings
        )

        evidence: list[
            IdentityCorrelationEvidence
        ] = [
            self._event_evidence(
                event
            )
            for event
            in events
        ]

        evidence.extend(
            self._posture_evidence(
                finding
            )
            for finding
            in posture_findings
        )

        evidence.extend(
            extra_evidence
        )

        related = {
            *related_resource_ids,
            *(
                event.target.resource_id
                for event
                in events
                if event.target is not None
            ),
            *(
                resource_id
                for finding
                in posture_findings
                for resource_id
                in finding.related_resource_ids
            ),
        }

        timestamps = [
            event.observed_at
            for event
            in events
        ]

        return IdentityCorrelation(
            correlation_id=(
                "identity-correlation:"
                + correlation_type.value
                + ":"
                + principal.resource.resource_id
            ),
            correlation_type=(
                correlation_type
            ),
            severity=severity,
            confidence=confidence,
            confidence_band=(
                self._confidence_band(
                    confidence
                )
            ),
            principal_resource_id=(
                principal.resource.resource_id
            ),
            title=title,
            summary=summary,
            event_ids=tuple(
                event.event_id
                for event
                in events
            ),
            posture_finding_ids=tuple(
                finding.finding_id
                for finding
                in posture_findings
            ),
            related_resource_ids=tuple(
                sorted(
                    related
                )
            ),
            evidence=tuple(
                evidence
            ),
            first_observed_at=(
                min(
                    timestamps
                )
                if timestamps
                else None
            ),
            last_observed_at=(
                max(
                    timestamps
                )
                if timestamps
                else None
            ),
            attributes={
                "principal_type": (
                    principal.principal_type.value
                ),
                "principal_external": (
                    principal.external
                ),
                "principal_privileged": (
                    principal.privileged
                ),
                **dict(
                    additional_attributes
                    or {}
                ),
            },
        )

    @staticmethod
    def _event_evidence(
        event: IdentityActivity,
    ) -> IdentityCorrelationEvidence:
        """Convert activity event to correlation evidence."""

        return IdentityCorrelationEvidence(
            evidence_type=(
                IdentityCorrelationEvidenceType.ACTIVITY
            ),
            description=(
                "normalized identity activity event"
            ),
            resource_id=(
                event.principal.resource_id
            ),
            event_id=(
                event.event_id
            ),
            observed_at=(
                event.observed_at
            ),
            attributes={
                "activity_type": (
                    event.activity_type.value
                ),
                "outcome": (
                    event.outcome.value
                ),
                "operation": (
                    event.operation
                ),
                "target_resource_id": (
                    event.target.resource_id
                    if event.target
                    else None
                ),
                "credential_id": (
                    event.credential_id
                ),
                "risk": (
                    event.risk.value
                ),
                "source_type": (
                    event.source.source_type.value
                    if event.source
                    else None
                ),
            },
        )

    @staticmethod
    def _posture_evidence(
        finding: IdentityPostureFinding,
    ) -> IdentityCorrelationEvidence:
        """Convert posture finding to correlation evidence."""

        return IdentityCorrelationEvidence(
            evidence_type=(
                IdentityCorrelationEvidenceType.POSTURE
            ),
            description=(
                finding.summary
            ),
            resource_id=(
                finding.resource_id
            ),
            finding_id=(
                finding.finding_id
            ),
            observed_at=(
                finding.observed_at
            ),
            attributes={
                "finding_type": (
                    finding.finding_type.value
                ),
                "severity": (
                    finding.severity.value
                ),
                **dict(
                    finding.evidence
                ),
            },
        )

    @staticmethod
    def _confidence_band(
        confidence: float,
    ) -> IdentityCorrelationConfidence:
        """Convert numeric confidence to display band."""

        if confidence >= 0.90:
            return (
                IdentityCorrelationConfidence.VERY_HIGH
            )

        if confidence >= 0.75:
            return (
                IdentityCorrelationConfidence.HIGH
            )

        if confidence >= 0.50:
            return (
                IdentityCorrelationConfidence.MEDIUM
            )

        if confidence > 0:
            return (
                IdentityCorrelationConfidence.LOW
            )

        return (
            IdentityCorrelationConfidence.UNKNOWN
        )


# ---------------------------------------------------------------------------
# Dashboard representation
# ---------------------------------------------------------------------------

def identity_correlation_dashboard_data(
    report: IdentityCorrelationReport,
) -> dict[str, Any]:
    """Return identity correlations suitable for OSHA's API/console."""

    return {
        "summary": (
            report.summary()
        ),
        "correlations": [
            {
                "correlation_id": (
                    correlation.correlation_id
                ),
                "correlation_type": (
                    correlation.correlation_type.value
                ),
                "severity": (
                    correlation.severity.value
                ),
                "confidence": (
                    correlation.confidence
                ),
                "confidence_band": (
                    correlation.confidence_band.value
                ),
                "principal_resource_id": (
                    correlation.principal_resource_id
                ),
                "title": (
                    correlation.title
                ),
                "summary": (
                    correlation.summary
                ),
                "event_ids": list(
                    correlation.event_ids
                ),
                "posture_finding_ids": list(
                    correlation.posture_finding_ids
                ),
                "related_resource_ids": list(
                    correlation.related_resource_ids
                ),
                "first_observed_at": (
                    correlation.first_observed_at.isoformat()
                    if correlation.first_observed_at
                    else None
                ),
                "last_observed_at": (
                    correlation.last_observed_at.isoformat()
                    if correlation.last_observed_at
                    else None
                ),
                "attributes": dict(
                    correlation.attributes
                ),
                "evidence": [
                    {
                        "evidence_type": (
                            evidence.evidence_type.value
                        ),
                        "description": (
                            evidence.description
                        ),
                        "resource_id": (
                            evidence.resource_id
                        ),
                        "event_id": (
                            evidence.event_id
                        ),
                        "finding_id": (
                            evidence.finding_id
                        ),
                        "observed_at": (
                            evidence.observed_at.isoformat()
                            if evidence.observed_at
                            else None
                        ),
                        "attributes": dict(
                            evidence.attributes
                        ),
                    }
                    for evidence
                    in correlation.evidence
                ],
            }
            for correlation
            in report.correlations
        ],
    }


# ---------------------------------------------------------------------------
# Public API
# ---------------------------------------------------------------------------

__all__ = [
    "CORRELATION_SEVERITY_ORDER",
    "IdentityCorrelation",
    "IdentityCorrelationConfidence",
    "IdentityCorrelationEvidence",
    "IdentityCorrelationEvidenceType",
    "IdentityCorrelationPolicy",
    "IdentityCorrelationReport",
    "IdentityCorrelationSeverity",
    "IdentityCorrelationType",
    "IdentityCorrelator",
    "identity_correlation_dashboard_data",
]
