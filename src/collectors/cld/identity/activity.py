"""
Identity activity modeling and analysis for the OSHA cloud collector.

This module normalizes identity activity such as:

- interactive sign-ins
- non-interactive sign-ins
- workload authentication
- service-account activity
- credential use
- role assumption
- privilege activation
- token issuance metadata
- authentication successes and failures
- MFA challenges
- authorization decisions
- resource access
- policy changes
- identity administration
- last-seen activity
- source network/location metadata

Examples of upstream sources include authorized audit and identity logs from
cloud providers and identity platforms.

Security and privacy boundary:

This module may retain operational metadata such as:

- principal identifier
- credential identifier
- source IP address
- authentication method
- resource identifier
- normalized operation
- outcome
- provider event identifier
- timestamps

It must never retain:

- passwords
- password hashes
- private keys
- access-key secret values
- client secrets
- session tokens
- refresh tokens
- bearer tokens
- JWT contents
- authentication cookies
- MFA seeds
- recovery codes
- raw request bodies
- customer payloads

This module is observational and does not authenticate, revoke sessions,
disable identities, rotate credentials, or modify authorization.
"""

from __future__ import annotations

import ipaddress
from collections import Counter, defaultdict
from collections.abc import Iterable, Mapping
from dataclasses import dataclass, field
from datetime import datetime, timezone
from enum import StrEnum
from types import MappingProxyType
from typing import Any

from ..core.models import (
    ResourceRef,
)
from .inventory import (
    IdentityInventory,
    IdentityPrincipal,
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
# Activity type
# ---------------------------------------------------------------------------

class IdentityActivityType(StrEnum):
    """Normalized identity activity type."""

    INTERACTIVE_SIGN_IN = (
        "interactive_sign_in"
    )

    NON_INTERACTIVE_SIGN_IN = (
        "non_interactive_sign_in"
    )

    WORKLOAD_AUTHENTICATION = (
        "workload_authentication"
    )

    SERVICE_ACCOUNT_AUTHENTICATION = (
        "service_account_authentication"
    )

    CREDENTIAL_USE = (
        "credential_use"
    )

    ROLE_ASSUMPTION = (
        "role_assumption"
    )

    PRIVILEGE_ACTIVATION = (
        "privilege_activation"
    )

    TOKEN_ISSUANCE = (
        "token_issuance"
    )

    MFA_CHALLENGE = (
        "mfa_challenge"
    )

    AUTHORIZATION = (
        "authorization"
    )

    RESOURCE_ACCESS = (
        "resource_access"
    )

    POLICY_CHANGE = (
        "policy_change"
    )

    IDENTITY_CHANGE = (
        "identity_change"
    )

    CREDENTIAL_CHANGE = (
        "credential_change"
    )

    GROUP_CHANGE = (
        "group_change"
    )

    ROLE_CHANGE = (
        "role_change"
    )

    TRUST_CHANGE = (
        "trust_change"
    )

    SIGN_OUT = "sign_out"

    OTHER = "other"

    UNKNOWN = "unknown"


# ---------------------------------------------------------------------------
# Activity outcome
# ---------------------------------------------------------------------------

class IdentityActivityOutcome(StrEnum):
    """Normalized identity activity outcome."""

    SUCCESS = "success"

    FAILURE = "failure"

    DENIED = "denied"

    CHALLENGED = "challenged"

    INTERRUPTED = "interrupted"

    CANCELLED = "cancelled"

    EXPIRED = "expired"

    UNKNOWN = "unknown"


# ---------------------------------------------------------------------------
# Authentication method
# ---------------------------------------------------------------------------

class AuthenticationMethod(StrEnum):
    """Normalized authentication method."""

    PASSWORD = "password"

    MFA = "mfa"

    FIDO2 = "fido2"

    PASSKEY = "passkey"

    SECURITY_KEY = "security_key"

    CERTIFICATE = "certificate"

    ACCESS_KEY = "access_key"

    API_KEY = "api_key"

    CLIENT_SECRET = "client_secret"

    MANAGED_IDENTITY = "managed_identity"

    SERVICE_ACCOUNT = "service_account"

    FEDERATION = "federation"

    SAML = "saml"

    OIDC = "oidc"

    OAUTH2 = "oauth2"

    SESSION = "session"

    PROVIDER = "provider"

    OTHER = "other"

    UNKNOWN = "unknown"


# ---------------------------------------------------------------------------
# Source classification
# ---------------------------------------------------------------------------

class ActivitySourceType(StrEnum):
    """Source network classification."""

    PRIVATE = "private"

    PUBLIC = "public"

    LOOPBACK = "loopback"

    LINK_LOCAL = "link_local"

    MULTICAST = "multicast"

    RESERVED = "reserved"

    UNKNOWN = "unknown"


# ---------------------------------------------------------------------------
# Risk state
# ---------------------------------------------------------------------------

class IdentityActivityRisk(StrEnum):
    """
    Normalized provider-reported activity risk.

    OSHA does not infer malicious intent from this value alone.
    """

    NONE = "none"

    LOW = "low"

    MEDIUM = "medium"

    HIGH = "high"

    CRITICAL = "critical"

    UNKNOWN = "unknown"


# ---------------------------------------------------------------------------
# Source context
# ---------------------------------------------------------------------------

@dataclass(
    frozen=True,
    slots=True,
    kw_only=True,
)
class IdentityActivitySource:
    """Safe source/network metadata for identity activity."""

    ip_address: str | None = None

    source_type: ActivitySourceType = (
        ActivitySourceType.UNKNOWN
    )

    country_code: str | None = None

    region: str | None = None

    city: str | None = None

    network_id: str | None = None

    autonomous_system_number: int | None = None

    user_agent_family: str | None = None

    device_id: str | None = None

    managed_device: bool | None = None

    compliant_device: bool | None = None

    attributes: Mapping[str, Any] = field(
        default_factory=lambda: MappingProxyType({})
    )

    def __post_init__(self) -> None:
        if self.ip_address is not None:
            address = (
                self.ip_address.strip()
            )

            if address:
                try:
                    parsed = (
                        ipaddress.ip_address(
                            address
                        )
                    )

                    object.__setattr__(
                        self,
                        "ip_address",
                        str(
                            parsed
                        ),
                    )

                    if (
                        self.source_type
                        == ActivitySourceType.UNKNOWN
                    ):
                        if parsed.is_loopback:
                            source_type = (
                                ActivitySourceType.LOOPBACK
                            )

                        elif parsed.is_link_local:
                            source_type = (
                                ActivitySourceType.LINK_LOCAL
                            )

                        elif parsed.is_multicast:
                            source_type = (
                                ActivitySourceType.MULTICAST
                            )

                        elif parsed.is_private:
                            source_type = (
                                ActivitySourceType.PRIVATE
                            )

                        elif (
                            parsed.is_reserved
                        ):
                            source_type = (
                                ActivitySourceType.RESERVED
                            )

                        else:
                            source_type = (
                                ActivitySourceType.PUBLIC
                            )

                        object.__setattr__(
                            self,
                            "source_type",
                            source_type,
                        )

                except ValueError:
                    raise ValueError(
                        "ip_address must be a "
                        "valid IPv4 or IPv6 address"
                    )

        if (
            self.country_code is not None
        ):
            object.__setattr__(
                self,
                "country_code",
                self.country_code.strip().upper(),
            )

        if (
            self.autonomous_system_number
            is not None
            and self.autonomous_system_number
            < 0
        ):
            raise ValueError(
                "autonomous_system_number "
                "must not be negative"
            )

        object.__setattr__(
            self,
            "attributes",
            _freeze_mapping(
                self.attributes
            ),
        )


# ---------------------------------------------------------------------------
# Activity event
# ---------------------------------------------------------------------------

@dataclass(
    frozen=True,
    slots=True,
    kw_only=True,
)
class IdentityActivity:
    """One normalized identity activity event."""

    event_id: str

    principal: ResourceRef

    activity_type: IdentityActivityType

    outcome: IdentityActivityOutcome

    observed_at: datetime

    operation: str | None = None

    target: ResourceRef | None = None

    credential_id: str | None = None

    role_resource_id: str | None = None

    policy_resource_id: str | None = None

    authentication_methods: tuple[
        AuthenticationMethod,
        ...
    ] = ()

    mfa_required: bool | None = None

    mfa_satisfied: bool | None = None

    source: IdentityActivitySource | None = None

    provider_event_id: str | None = None

    session_id: str | None = None

    risk: IdentityActivityRisk = (
        IdentityActivityRisk.UNKNOWN
    )

    provider_risk_reason: str | None = None

    failure_code: str | None = None

    failure_reason: str | None = None

    attributes: Mapping[str, Any] = field(
        default_factory=lambda: MappingProxyType({})
    )

    def __post_init__(self) -> None:
        object.__setattr__(
            self,
            "event_id",
            _require_text(
                "event_id",
                self.event_id,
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

        object.__setattr__(
            self,
            "authentication_methods",
            tuple(
                dict.fromkeys(
                    self.authentication_methods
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

    @property
    def successful(
        self,
    ) -> bool:
        """Return whether activity completed successfully."""

        return (
            self.outcome
            == IdentityActivityOutcome.SUCCESS
        )

    @property
    def failed(
        self,
    ) -> bool:
        """Return whether activity represents failure or denial."""

        return self.outcome in {
            IdentityActivityOutcome.FAILURE,
            IdentityActivityOutcome.DENIED,
        }

    @property
    def authentication_activity(
        self,
    ) -> bool:
        """Return whether event represents authentication activity."""

        return self.activity_type in {
            IdentityActivityType.INTERACTIVE_SIGN_IN,
            IdentityActivityType.NON_INTERACTIVE_SIGN_IN,
            IdentityActivityType.WORKLOAD_AUTHENTICATION,
            IdentityActivityType.SERVICE_ACCOUNT_AUTHENTICATION,
            IdentityActivityType.CREDENTIAL_USE,
            IdentityActivityType.ROLE_ASSUMPTION,
            IdentityActivityType.PRIVILEGE_ACTIVATION,
            IdentityActivityType.TOKEN_ISSUANCE,
            IdentityActivityType.MFA_CHALLENGE,
        }


# ---------------------------------------------------------------------------
# Activity batch
# ---------------------------------------------------------------------------

@dataclass(
    frozen=True,
    slots=True,
    kw_only=True,
)
class IdentityActivityBatch:
    """Immutable normalized identity activity collection."""

    events: tuple[
        IdentityActivity,
        ...
    ] = ()

    collected_at: datetime = field(
        default_factory=utc_now
    )

    metadata: Mapping[str, Any] = field(
        default_factory=lambda: MappingProxyType({})
    )

    def __post_init__(self) -> None:
        object.__setattr__(
            self,
            "events",
            tuple(
                self.events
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

        seen: set[str] = set()

        for event in self.events:
            if event.event_id in seen:
                raise ValueError(
                    "duplicate identity activity "
                    f"event: {event.event_id}"
                )

            seen.add(
                event.event_id
            )

    def __len__(
        self,
    ) -> int:
        return len(
            self.events
        )

    def __bool__(
        self,
    ) -> bool:
        return bool(
            self.events
        )

    def for_principal(
        self,
        resource_id: str,
    ) -> tuple[
        IdentityActivity,
        ...
    ]:
        """Return events for one principal."""

        return tuple(
            event
            for event
            in self.events
            if (
                event.principal.resource_id
                == resource_id
            )
        )

    def for_target(
        self,
        resource_id: str,
    ) -> tuple[
        IdentityActivity,
        ...
    ]:
        """Return events targeting one resource."""

        return tuple(
            event
            for event
            in self.events
            if (
                event.target is not None
                and event.target.resource_id
                == resource_id
            )
        )

    def summary(
        self,
    ) -> dict[str, Any]:
        """Return activity summary."""

        types = Counter(
            event.activity_type.value
            for event
            in self.events
        )

        outcomes = Counter(
            event.outcome.value
            for event
            in self.events
        )

        risks = Counter(
            event.risk.value
            for event
            in self.events
        )

        principals = {
            event.principal.resource_id
            for event
            in self.events
        }

        failed = sum(
            1
            for event
            in self.events
            if event.failed
        )

        return {
            "event_count": (
                len(
                    self.events
                )
            ),
            "principal_count": (
                len(
                    principals
                )
            ),
            "failed_event_count": (
                failed
            ),
            "successful_event_count": sum(
                1
                for event
                in self.events
                if event.successful
            ),
            "by_activity_type": dict(
                sorted(
                    types.items()
                )
            ),
            "by_outcome": dict(
                sorted(
                    outcomes.items()
                )
            ),
            "by_provider_risk": dict(
                sorted(
                    risks.items()
                )
            ),
            "collected_at": (
                self.collected_at.isoformat()
            ),
        }


# ---------------------------------------------------------------------------
# Builder
# ---------------------------------------------------------------------------

class IdentityActivityBuilder:
    """Incremental identity activity builder."""

    __slots__ = (
        "_events",
        "_metadata",
    )

    def __init__(
        self,
        *,
        metadata: Mapping[str, Any] | None = None,
    ) -> None:
        self._events: dict[
            str,
            IdentityActivity,
        ] = {}

        self._metadata = dict(
            metadata
            or {}
        )

    def add(
        self,
        event: IdentityActivity,
        *,
        replace: bool = False,
    ) -> IdentityActivityBuilder:
        """Add normalized identity activity."""

        if (
            event.event_id
            in self._events
            and not replace
        ):
            raise ValueError(
                "identity activity already "
                f"registered: {event.event_id}"
            )

        self._events[
            event.event_id
        ] = event

        return self

    def extend(
        self,
        events: Iterable[
            IdentityActivity
        ],
        *,
        replace: bool = False,
    ) -> IdentityActivityBuilder:
        """Add several activity events."""

        for event in events:
            self.add(
                event,
                replace=replace,
            )

        return self

    def build(
        self,
    ) -> IdentityActivityBatch:
        """Build immutable activity batch."""

        return IdentityActivityBatch(
            events=tuple(
                sorted(
                    self._events.values(),
                    key=lambda event: (
                        event.observed_at,
                        event.principal.resource_id,
                        event.event_id,
                    ),
                )
            ),
            metadata=self._metadata,
        )


# ---------------------------------------------------------------------------
# Activity index
# ---------------------------------------------------------------------------

class IdentityActivityIndex:
    """Fast lookup index for identity activity."""

    __slots__ = (
        "_batch",
        "_by_principal",
        "_by_target",
        "_by_credential",
        "_by_type",
        "_by_outcome",
    )

    def __init__(
        self,
        batch: IdentityActivityBatch,
    ) -> None:
        self._batch = batch

        self._by_principal: dict[
            str,
            list[
                IdentityActivity
            ],
        ] = defaultdict(
            list
        )

        self._by_target: dict[
            str,
            list[
                IdentityActivity
            ],
        ] = defaultdict(
            list
        )

        self._by_credential: dict[
            str,
            list[
                IdentityActivity
            ],
        ] = defaultdict(
            list
        )

        self._by_type: dict[
            IdentityActivityType,
            list[
                IdentityActivity
            ],
        ] = defaultdict(
            list
        )

        self._by_outcome: dict[
            IdentityActivityOutcome,
            list[
                IdentityActivity
            ],
        ] = defaultdict(
            list
        )

        for event in batch.events:
            self._by_principal[
                event.principal.resource_id
            ].append(
                event
            )

            if event.target is not None:
                self._by_target[
                    event.target.resource_id
                ].append(
                    event
                )

            if event.credential_id:
                self._by_credential[
                    event.credential_id
                ].append(
                    event
                )

            self._by_type[
                event.activity_type
            ].append(
                event
            )

            self._by_outcome[
                event.outcome
            ].append(
                event
            )

    @property
    def batch(
        self,
    ) -> IdentityActivityBatch:
        """Return indexed activity batch."""

        return self._batch

    def principal(
        self,
        resource_id: str,
    ) -> tuple[
        IdentityActivity,
        ...
    ]:
        """Return principal activity."""

        return tuple(
            self._by_principal.get(
                resource_id,
                (),
            )
        )

    def target(
        self,
        resource_id: str,
    ) -> tuple[
        IdentityActivity,
        ...
    ]:
        """Return activity targeting a resource."""

        return tuple(
            self._by_target.get(
                resource_id,
                (),
            )
        )

    def credential(
        self,
        credential_id: str,
    ) -> tuple[
        IdentityActivity,
        ...
    ]:
        """Return activity using known credential metadata."""

        return tuple(
            self._by_credential.get(
                credential_id,
                (),
            )
        )

    def activity_type(
        self,
        activity_type: IdentityActivityType,
    ) -> tuple[
        IdentityActivity,
        ...
    ]:
        """Return events by activity type."""

        return tuple(
            self._by_type.get(
                activity_type,
                (),
            )
        )

    def outcome(
        self,
        outcome: IdentityActivityOutcome,
    ) -> tuple[
        IdentityActivity,
        ...
    ]:
        """Return events by normalized outcome."""

        return tuple(
            self._by_outcome.get(
                outcome,
                (),
            )
        )

    def latest_for_principal(
        self,
        resource_id: str,
    ) -> IdentityActivity | None:
        """Return latest activity for a principal."""

        events = (
            self._by_principal.get(
                resource_id
            )
        )

        if not events:
            return None

        return max(
            events,
            key=lambda event: (
                event.observed_at
            ),
        )

    def latest_successful_authentication(
        self,
        resource_id: str,
    ) -> IdentityActivity | None:
        """Return latest successful authentication activity."""

        events = [
            event
            for event
            in self._by_principal.get(
                resource_id,
                (),
            )
            if (
                event.authentication_activity
                and event.successful
            )
        ]

        if not events:
            return None

        return max(
            events,
            key=lambda event: (
                event.observed_at
            ),
        )


# ---------------------------------------------------------------------------
# Principal activity summary
# ---------------------------------------------------------------------------

@dataclass(
    frozen=True,
    slots=True,
    kw_only=True,
)
class PrincipalActivitySummary:
    """Summarized activity for one identity principal."""

    principal: ResourceRef

    event_count: int

    successful_events: int

    failed_events: int

    denied_events: int

    authentication_events: int

    latest_activity_at: datetime | None

    latest_successful_authentication_at: datetime | None

    distinct_source_addresses: int

    distinct_target_resources: int

    provider_reported_high_risk_events: int

    event_types: Mapping[str, int]

    def __post_init__(self) -> None:
        for name in (
            "event_count",
            "successful_events",
            "failed_events",
            "denied_events",
            "authentication_events",
            "distinct_source_addresses",
            "distinct_target_resources",
            "provider_reported_high_risk_events",
        ):
            if getattr(
                self,
                name,
            ) < 0:
                raise ValueError(
                    f"{name} must not "
                    "be negative"
                )

        for name in (
            "latest_activity_at",
            "latest_successful_authentication_at",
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
            "event_types",
            MappingProxyType(
                dict(
                    self.event_types
                )
            ),
        )


# ---------------------------------------------------------------------------
# Analyzer
# ---------------------------------------------------------------------------

class IdentityActivityAnalyzer:
    """Analyze normalized identity activity."""

    __slots__ = (
        "_batch",
        "_index",
        "_inventory",
    )

    def __init__(
        self,
        batch: IdentityActivityBatch,
        *,
        inventory: IdentityInventory | None = None,
    ) -> None:
        self._batch = batch

        self._index = (
            IdentityActivityIndex(
                batch
            )
        )

        self._inventory = inventory

    @property
    def batch(
        self,
    ) -> IdentityActivityBatch:
        """Return source activity batch."""

        return self._batch

    # ------------------------------------------------------------------
    # Principal summary
    # ------------------------------------------------------------------

    def summarize_principal(
        self,
        resource_id: str,
    ) -> PrincipalActivitySummary:
        """Summarize normalized activity for one principal."""

        events = (
            self._index.principal(
                resource_id
            )
        )

        if events:
            principal = (
                events[0].principal
            )

        elif self._inventory is not None:
            identity = (
                self._inventory.principal(
                    resource_id
                )
            )

            if identity is None:
                raise KeyError(
                    resource_id
                )

            principal = (
                identity.resource.ref
            )

        else:
            raise KeyError(
                resource_id
            )

        latest = max(
            (
                event.observed_at
                for event
                in events
            ),
            default=None,
        )

        latest_auth = (
            self._index.latest_successful_authentication(
                resource_id
            )
        )

        addresses = {
            event.source.ip_address
            for event
            in events
            if (
                event.source is not None
                and event.source.ip_address
                is not None
            )
        }

        targets = {
            event.target.resource_id
            for event
            in events
            if event.target is not None
        }

        event_types = Counter(
            event.activity_type.value
            for event
            in events
        )

        return PrincipalActivitySummary(
            principal=principal,
            event_count=(
                len(
                    events
                )
            ),
            successful_events=sum(
                1
                for event
                in events
                if event.successful
            ),
            failed_events=sum(
                1
                for event
                in events
                if (
                    event.outcome
                    == IdentityActivityOutcome.FAILURE
                )
            ),
            denied_events=sum(
                1
                for event
                in events
                if (
                    event.outcome
                    == IdentityActivityOutcome.DENIED
                )
            ),
            authentication_events=sum(
                1
                for event
                in events
                if event.authentication_activity
            ),
            latest_activity_at=latest,
            latest_successful_authentication_at=(
                latest_auth.observed_at
                if latest_auth
                else None
            ),
            distinct_source_addresses=(
                len(
                    addresses
                )
            ),
            distinct_target_resources=(
                len(
                    targets
                )
            ),
            provider_reported_high_risk_events=sum(
                1
                for event
                in events
                if event.risk
                in {
                    IdentityActivityRisk.HIGH,
                    IdentityActivityRisk.CRITICAL,
                }
            ),
            event_types=dict(
                sorted(
                    event_types.items()
                )
            ),
        )

    # ------------------------------------------------------------------
    # Staleness
    # ------------------------------------------------------------------

    def inactive_principals(
        self,
        *,
        older_than_days: int = 90,
        now: datetime | None = None,
    ) -> tuple[
        IdentityPrincipal,
        ...
    ]:
        """Return inventory principals without recent normalized activity."""

        if older_than_days < 0:
            raise ValueError(
                "older_than_days must not "
                "be negative"
            )

        if self._inventory is None:
            return ()

        evaluated_at = (
            _as_utc(
                "now",
                now,
            )
            if now is not None
            else utc_now()
        )

        threshold_seconds = (
            older_than_days
            * 86400.0
        )

        result: list[
            IdentityPrincipal
        ] = []

        for principal in (
            self._inventory.principals
        ):
            latest = (
                self._index.latest_for_principal(
                    principal.resource.resource_id
                )
            )

            fallback = (
                principal.last_activity_at
                or principal.last_sign_in_at
            )

            latest_at = (
                latest.observed_at
                if latest is not None
                else fallback
            )

            if latest_at is None:
                continue

            age = (
                evaluated_at
                - latest_at
            ).total_seconds()

            if age >= threshold_seconds:
                result.append(
                    principal
                )

        return tuple(
            result
        )

    # ------------------------------------------------------------------
    # Failed authentication
    # ------------------------------------------------------------------

    def failed_authentication_events(
        self,
        *,
        principal_resource_id: str | None = None,
    ) -> tuple[
        IdentityActivity,
        ...
    ]:
        """Return failed or denied authentication events."""

        events = (
            self._batch.events
            if principal_resource_id
            is None
            else self._index.principal(
                principal_resource_id
            )
        )

        return tuple(
            event
            for event
            in events
            if (
                event.authentication_activity
                and event.failed
            )
        )

    # ------------------------------------------------------------------
    # Provider-risk events
    # ------------------------------------------------------------------

    def provider_high_risk_events(
        self,
    ) -> tuple[
        IdentityActivity,
        ...
    ]:
        """
        Return events the upstream provider explicitly marked high/critical.

        This does not independently classify activity as malicious.
        """

        return tuple(
            event
            for event
            in self._batch.events
            if event.risk
            in {
                IdentityActivityRisk.HIGH,
                IdentityActivityRisk.CRITICAL,
            }
        )

    # ------------------------------------------------------------------
    # Public-source authentication
    # ------------------------------------------------------------------

    def public_source_authentication(
        self,
    ) -> tuple[
        IdentityActivity,
        ...
    ]:
        """
        Return authentication activity observed from public source addresses.

        Public source does not itself imply suspicious behavior.
        """

        return tuple(
            event
            for event
            in self._batch.events
            if (
                event.authentication_activity
                and event.source is not None
                and event.source.source_type
                == ActivitySourceType.PUBLIC
            )
        )

    # ------------------------------------------------------------------
    # Credential-use lookup
    # ------------------------------------------------------------------

    def credential_activity(
        self,
        credential_id: str,
    ) -> tuple[
        IdentityActivity,
        ...
    ]:
        """Return activity associated with safe credential identifier."""

        return self._index.credential(
            credential_id
        )

    # ------------------------------------------------------------------
    # MFA outcomes
    # ------------------------------------------------------------------

    def mfa_unsatisfied_events(
        self,
    ) -> tuple[
        IdentityActivity,
        ...
    ]:
        """Return events where MFA was required but not satisfied."""

        return tuple(
            event
            for event
            in self._batch.events
            if (
                event.mfa_required is True
                and event.mfa_satisfied is False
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
        """Return normalized identity activity for OSHA's console."""

        if principal_resource_id is not None:
            summary = (
                self.summarize_principal(
                    principal_resource_id
                )
            )

            events = (
                self._index.principal(
                    principal_resource_id
                )
            )

            return {
                "principal": {
                    "resource_id": (
                        summary.principal.resource_id
                    ),
                    "event_count": (
                        summary.event_count
                    ),
                    "successful_events": (
                        summary.successful_events
                    ),
                    "failed_events": (
                        summary.failed_events
                    ),
                    "denied_events": (
                        summary.denied_events
                    ),
                    "authentication_events": (
                        summary.authentication_events
                    ),
                    "latest_activity_at": (
                        summary.latest_activity_at.isoformat()
                        if summary.latest_activity_at
                        else None
                    ),
                    "latest_successful_authentication_at": (
                        summary.latest_successful_authentication_at.isoformat()
                        if (
                            summary.latest_successful_authentication_at
                        )
                        else None
                    ),
                    "distinct_source_addresses": (
                        summary.distinct_source_addresses
                    ),
                    "distinct_target_resources": (
                        summary.distinct_target_resources
                    ),
                    "provider_reported_high_risk_events": (
                        summary.provider_reported_high_risk_events
                    ),
                    "event_types": dict(
                        summary.event_types
                    ),
                },
                "events": [
                    _serialize_activity(
                        event
                    )
                    for event
                    in events
                ],
            }

        return {
            "summary": (
                self._batch.summary()
            ),
            "provider_reported_high_risk_count": (
                len(
                    self.provider_high_risk_events()
                )
            ),
            "failed_authentication_count": (
                len(
                    self.failed_authentication_events()
                )
            ),
            "public_source_authentication_count": (
                len(
                    self.public_source_authentication()
                )
            ),
            "mfa_unsatisfied_count": (
                len(
                    self.mfa_unsatisfied_events()
                )
            ),
        }


# ---------------------------------------------------------------------------
# Serialization
# ---------------------------------------------------------------------------

def _serialize_activity(
    event: IdentityActivity,
) -> dict[str, Any]:
    """Serialize identity event without secret or payload contents."""

    return {
        "event_id": (
            event.event_id
        ),
        "provider_event_id": (
            event.provider_event_id
        ),
        "principal_resource_id": (
            event.principal.resource_id
        ),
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
        "role_resource_id": (
            event.role_resource_id
        ),
        "policy_resource_id": (
            event.policy_resource_id
        ),
        "authentication_methods": [
            method.value
            for method
            in event.authentication_methods
        ],
        "mfa_required": (
            event.mfa_required
        ),
        "mfa_satisfied": (
            event.mfa_satisfied
        ),
        "source": (
            {
                "ip_address": (
                    event.source.ip_address
                ),
                "source_type": (
                    event.source.source_type.value
                ),
                "country_code": (
                    event.source.country_code
                ),
                "region": (
                    event.source.region
                ),
                "city": (
                    event.source.city
                ),
                "network_id": (
                    event.source.network_id
                ),
                "autonomous_system_number": (
                    event.source.autonomous_system_number
                ),
                "user_agent_family": (
                    event.source.user_agent_family
                ),
                "device_id": (
                    event.source.device_id
                ),
                "managed_device": (
                    event.source.managed_device
                ),
                "compliant_device": (
                    event.source.compliant_device
                ),
            }
            if event.source
            else None
        ),
        "risk": (
            event.risk.value
        ),
        "provider_risk_reason": (
            event.provider_risk_reason
        ),
        "failure_code": (
            event.failure_code
        ),
        "failure_reason": (
            event.failure_reason
        ),
        "observed_at": (
            event.observed_at.isoformat()
        ),
    }


def identity_activity_dashboard_data(
    batch: IdentityActivityBatch,
    *,
    inventory: IdentityInventory | None = None,
) -> dict[str, Any]:
    """Return identity activity dashboard representation."""

    return IdentityActivityAnalyzer(
        batch,
        inventory=inventory,
    ).dashboard_data()


# ---------------------------------------------------------------------------
# Public API
# ---------------------------------------------------------------------------

__all__ = [
    "ActivitySourceType",
    "AuthenticationMethod",
    "IdentityActivity",
    "IdentityActivityAnalyzer",
    "IdentityActivityBatch",
    "IdentityActivityBuilder",
    "IdentityActivityIndex",
    "IdentityActivityOutcome",
    "IdentityActivityRisk",
    "IdentityActivitySource",
    "IdentityActivityType",
    "PrincipalActivitySummary",
    "identity_activity_dashboard_data",
]
