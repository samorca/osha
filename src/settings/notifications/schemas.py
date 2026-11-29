"""
Pydantic schemas for OSHA Notification Settings.

The notification subsystem has three distinct configuration
layers:

1. Notification defaults
   Organization-wide fallback behavior.

2. Notification channels
   Concrete delivery destinations such as email, Microsoft
   Teams, Slack, PagerDuty, ticketing, or webhook endpoints.

3. Notification routing rules
   Ordered policies that determine which events are sent to
   which channels.

Security boundary:

Browser-facing schemas may contain destination metadata and
credential lifecycle state, but must never expose existing:

- passwords
- SMTP passwords
- OAuth access/refresh tokens
- API keys
- PagerDuty integration keys
- webhook signing secrets
- private keys

New or replacement credential material belongs only in
write-only mutation request fields.
"""

from __future__ import annotations

from datetime import datetime
from datetime import time
from typing import Literal
from uuid import UUID
from zoneinfo import ZoneInfo
from zoneinfo import ZoneInfoNotFoundError

from pydantic import EmailStr
from pydantic import Field
from pydantic import HttpUrl
from pydantic import field_validator
from pydantic import model_validator

from ..schemas import SettingsPagination
from ..schemas import StrictModel


# ============================================================
# Core Types
# ============================================================

NotificationSeverity = Literal[
    "critical",
    "high",
    "medium",
    "low",
    "info",
]


NotificationDeliveryMode = Literal[
    "immediate",
    "digest",
    "both",
    "disabled",
]


NotificationDigestFrequency = Literal[
    "15-minutes",
    "30-minutes",
    "hourly",
    "daily",
    "weekly",
    "none",
]


NotificationChannelType = Literal[
    "email",
    "microsoft-teams",
    "slack",
    "pagerduty",
    "webhook",
    "ticketing",
    "sms",
    "other",
]


NotificationChannelState = Literal[
    "connected",
    "degraded",
    "error",
    "disabled",
    "pending",
    "unknown",
]


NotificationCredentialState = Literal[
    "configured",
    "expiring",
    "expired",
    "revoked",
    "missing",
    "not-required",
    "unknown",
]


NotificationRuleState = Literal[
    "active",
    "disabled",
    "invalid",
    "unknown",
]


NotificationEventType = Literal[
    "security.finding.created",
    "security.finding.updated",
    "security.vulnerability.detected",
    "security.identity.risk",
    "security.secret.exposed",
    "security.policy.violation",
    "incident.created",
    "incident.updated",
    "integration.degraded",
    "integration.failed",
    "system.health",
    "audit.event",
    "other",
]


Weekday = Literal[
    "monday",
    "tuesday",
    "wednesday",
    "thursday",
    "friday",
    "saturday",
    "sunday",
]


# ============================================================
# Credential Metadata
# ============================================================


class NotificationCredentialMetadata(
    StrictModel
):
    """
    Non-secret delivery credential metadata.

    Existing credential values are intentionally absent.
    """

    state: NotificationCredentialState

    version: str | None = Field(
        default=None,
        max_length=100,
    )

    fingerprint: str | None = Field(
        default=None,
        max_length=255,
    )

    created_at: datetime | None = None

    updated_at: datetime | None = None

    expires_at: datetime | None = None

    managed: bool = False


# ============================================================
# Quiet Hours
# ============================================================


class NotificationQuietHours(StrictModel):
    """Quiet-hours schedule for notification delivery."""

    enabled: bool = False

    time_zone: str = Field(
        default="UTC",
        min_length=1,
        max_length=100,
    )

    start_time: time = time(
        hour=18,
        minute=0,
    )

    end_time: time = time(
        hour=8,
        minute=0,
    )

    days: list[Weekday] = Field(
        default_factory=lambda: [
            "monday",
            "tuesday",
            "wednesday",
            "thursday",
            "friday",
            "saturday",
            "sunday",
        ],
        min_length=1,
        max_length=7,
    )

    allow_critical: bool = True


    @field_validator(
        "time_zone",
    )
    @classmethod
    def validate_time_zone(
        cls,
        value: str,
    ) -> str:
        try:
            ZoneInfo(value)

        except ZoneInfoNotFoundError as error:
            raise ValueError(
                "Unknown IANA time zone."
            ) from error

        return value


    @field_validator(
        "days",
    )
    @classmethod
    def validate_unique_days(
        cls,
        value: list[Weekday],
    ) -> list[Weekday]:
        if len(value) != len(
            set(value)
        ):
            raise ValueError(
                "Quiet-hours days must be unique."
            )

        return value


# ============================================================
# Escalation
# ============================================================


class NotificationEscalation(StrictModel):
    """Default or rule-specific escalation configuration."""

    enabled: bool = False

    delay_minutes: int = Field(
        default=10,
        ge=0,
        le=1440,
    )

    repeat_count: int = Field(
        default=0,
        ge=0,
        le=20,
    )

    stop_when_acknowledged: bool = True

    channel_ids: list[UUID] = Field(
        default_factory=list,
        max_length=100,
    )


    @field_validator(
        "channel_ids",
    )
    @classmethod
    def validate_unique_channels(
        cls,
        value: list[UUID],
    ) -> list[UUID]:
        if len(value) != len(
            set(value)
        ):
            raise ValueError(
                "Escalation channel IDs must be unique."
            )

        return value


# ============================================================
# Notification Defaults
# ============================================================


class NotificationDefaults(StrictModel):
    """
    Organization-wide fallback notification policy.

    Routing rules may provide more-specific behavior.
    """

    enabled: bool = True

    minimum_severity: NotificationSeverity = "high"

    default_delivery_mode: NotificationDeliveryMode = "immediate"

    default_digest_frequency: NotificationDigestFrequency = "daily"

    default_time_zone: str = Field(
        default="UTC",
        min_length=1,
        max_length=100,
    )

    quiet_hours: NotificationQuietHours = Field(
        default_factory=NotificationQuietHours,
    )

    suppression_window_minutes: int = Field(
        default=15,
        ge=0,
        le=1440,
    )

    escalation: NotificationEscalation = Field(
        default_factory=NotificationEscalation,
    )

    create_incident_for_critical: bool = True

    create_ticket_for_critical: bool = False

    notify_on_integration_failure: bool = True

    notify_on_system_health: bool = True


    @field_validator(
        "default_time_zone",
    )
    @classmethod
    def validate_default_time_zone(
        cls,
        value: str,
    ) -> str:
        try:
            ZoneInfo(value)

        except ZoneInfoNotFoundError as error:
            raise ValueError(
                "Unknown IANA time zone."
            ) from error

        return value


    @model_validator(mode="after")
    def validate_digest_policy(
        self,
    ) -> "NotificationDefaults":
        if (
            self.default_delivery_mode
            in {
                "digest",
                "both",
            }
            and self.default_digest_frequency
            == "none"
        ):
            raise ValueError(
                "Digest delivery requires a digest frequency."
            )

        return self


# ============================================================
# Versioned Defaults API
# ============================================================


class UpdateNotificationDefaultsRequest(
    StrictModel
):
    expected_version: int = Field(
        ge=1,
    )

    settings: NotificationDefaults


class NotificationDefaultsResponse(
    StrictModel
):
    namespace: Literal[
        "notifications.defaults"
    ] = "notifications.defaults"

    version: int = Field(
        ge=1,
    )

    settings: NotificationDefaults

    updated_at: datetime

    updated_by: UUID


# ============================================================
# Channel Destination
# ============================================================


class NotificationChannelDestination(
    StrictModel
):
    """
    Non-secret destination configuration.

    Fields not relevant to a channel type remain None.
    """

    email: EmailStr | None = None

    url: HttpUrl | None = None

    channel_reference: str | None = Field(
        default=None,
        max_length=500,
    )

    service_reference: str | None = Field(
        default=None,
        max_length=500,
    )


# ============================================================
# Channel
# ============================================================


class NotificationChannel(StrictModel):
    """Browser-facing notification destination."""

    id: UUID

    name: str = Field(
        min_length=1,
        max_length=150,
    )

    description: str | None = Field(
        default=None,
        max_length=2000,
    )

    type: NotificationChannelType

    state: NotificationChannelState

    destination: NotificationChannelDestination

    environment: str | None = Field(
        default=None,
        max_length=100,
    )

    credential: NotificationCredentialMetadata

    deliveries_24h: int = Field(
        default=0,
        ge=0,
    )

    failures_24h: int = Field(
        default=0,
        ge=0,
    )

    last_delivery_at: datetime | None = None

    last_successful_delivery_at: datetime | None = None

    last_failure_at: datetime | None = None

    configured_by: UUID | None = None

    managed: bool = False

    read_only: bool = False

    version: int = Field(
        ge=1,
    )

    created_at: datetime

    created_by: UUID

    updated_at: datetime

    updated_by: UUID


# ============================================================
# Create Channel
# ============================================================


class CreateNotificationChannelRequest(
    StrictModel
):
    """
    Create a notification channel.

    credential is write-only request data.

    OAuth-based channels should normally use an approved
    authorization flow instead of this field.
    """

    name: str = Field(
        min_length=1,
        max_length=150,
    )

    description: str | None = Field(
        default=None,
        max_length=2000,
    )

    type: NotificationChannelType

    destination: NotificationChannelDestination

    environment: str | None = Field(
        default=None,
        max_length=100,
    )

    credential: str | None = Field(
        default=None,
        min_length=1,
        max_length=16_384,
        repr=False,
    )


# ============================================================
# Update Channel
# ============================================================


class UpdateNotificationChannelRequest(
    StrictModel
):
    expected_version: int = Field(
        ge=1,
    )

    name: str | None = Field(
        default=None,
        min_length=1,
        max_length=150,
    )

    description: str | None = Field(
        default=None,
        max_length=2000,
    )

    destination: NotificationChannelDestination | None = None

    environment: str | None = Field(
        default=None,
        max_length=100,
    )

    credential: str | None = Field(
        default=None,
        min_length=1,
        max_length=16_384,
        repr=False,
    )


    @model_validator(mode="after")
    def require_change(
        self,
    ) -> "UpdateNotificationChannelRequest":
        editable = {
            "name",
            "description",
            "destination",
            "environment",
            "credential",
        }

        if not (
            editable
            & self.model_fields_set
        ):
            raise ValueError(
                "Channel update must contain at least "
                "one editable field."
            )

        return self


# ============================================================
# Channel State Request
# ============================================================


class NotificationChannelVersionRequest(
    StrictModel
):
    expected_version: int = Field(
        ge=1,
    )


# ============================================================
# Test Channel
# ============================================================


class TestNotificationChannelRequest(
    StrictModel
):
    """
    Test delivery request.

    message is intentionally bounded and must be treated as
    operator-supplied diagnostic text.
    """

    message: str | None = Field(
        default=None,
        max_length=500,
    )


class TestNotificationChannelResponse(
    StrictModel
):
    channel_id: UUID

    accepted: bool = True

    delivery_id: UUID | None = None

    requested_at: datetime

    correlation_id: str | None = None


# ============================================================
# Routing Rule
# ============================================================


class NotificationRoutingRule(StrictModel):
    """Ordered notification-routing rule."""

    id: UUID

    name: str = Field(
        min_length=1,
        max_length=150,
    )

    description: str | None = Field(
        default=None,
        max_length=2000,
    )

    state: NotificationRuleState = "active"

    enabled: bool = True

    order: int = Field(
        ge=0,
        le=1_000_000,
    )

    minimum_severity: NotificationSeverity

    event_types: list[
        NotificationEventType
    ] = Field(
        min_length=1,
        max_length=100,
    )

    environments: list[str] = Field(
        default_factory=list,
        max_length=500,
    )

    resource_types: list[str] = Field(
        default_factory=list,
        max_length=500,
    )

    owner_teams: list[str] = Field(
        default_factory=list,
        max_length=500,
    )

    channel_ids: list[UUID] = Field(
        min_length=1,
        max_length=100,
    )

    delivery_mode: NotificationDeliveryMode

    digest_frequency: NotificationDigestFrequency = "none"

    suppression_window_minutes: int | None = Field(
        default=None,
        ge=0,
        le=1440,
    )

    quiet_hours: NotificationQuietHours | None = None

    escalation: NotificationEscalation | None = None

    create_incident: bool = False

    create_ticket: bool = False

    version: int = Field(
        ge=1,
    )

    created_at: datetime

    created_by: UUID

    updated_at: datetime

    updated_by: UUID


    @field_validator(
        "event_types",
        "environments",
        "resource_types",
        "owner_teams",
        "channel_ids",
    )
    @classmethod
    def require_unique_values(
        cls,
        value: list,
    ) -> list:
        if len(value) != len(
            set(value)
        ):
            raise ValueError(
                "Routing rule list values must be unique."
            )

        return value


    @model_validator(mode="after")
    def validate_delivery(
        self,
    ) -> "NotificationRoutingRule":
        if (
            self.delivery_mode
            in {
                "digest",
                "both",
            }
            and self.digest_frequency
            == "none"
        ):
            raise ValueError(
                "Digest routing requires a digest frequency."
            )

        return self


# ============================================================
# Rule Mutation Base
# ============================================================


class NotificationRuleFields(StrictModel):
    """Editable fields shared by create/update workflows."""

    name: str = Field(
        min_length=1,
        max_length=150,
    )

    description: str | None = Field(
        default=None,
        max_length=2000,
    )

    enabled: bool = True

    minimum_severity: NotificationSeverity

    event_types: list[
        NotificationEventType
    ] = Field(
        min_length=1,
        max_length=100,
    )

    environments: list[str] = Field(
        default_factory=list,
        max_length=500,
    )

    resource_types: list[str] = Field(
        default_factory=list,
        max_length=500,
    )

    owner_teams: list[str] = Field(
        default_factory=list,
        max_length=500,
    )

    channel_ids: list[UUID] = Field(
        min_length=1,
        max_length=100,
    )

    delivery_mode: NotificationDeliveryMode

    digest_frequency: NotificationDigestFrequency = "none"

    suppression_window_minutes: int | None = Field(
        default=None,
        ge=0,
        le=1440,
    )

    quiet_hours: NotificationQuietHours | None = None

    escalation: NotificationEscalation | None = None

    create_incident: bool = False

    create_ticket: bool = False


    @field_validator(
        "event_types",
        "environments",
        "resource_types",
        "owner_teams",
        "channel_ids",
    )
    @classmethod
    def unique_values(
        cls,
        value: list,
    ) -> list:
        if len(value) != len(
            set(value)
        ):
            raise ValueError(
                "Routing rule list values must be unique."
            )

        return value


    @model_validator(mode="after")
    def validate_delivery_policy(
        self,
    ) -> "NotificationRuleFields":
        if (
            self.delivery_mode
            in {
                "digest",
                "both",
            }
            and self.digest_frequency
            == "none"
        ):
            raise ValueError(
                "Digest routing requires a digest frequency."
            )

        return self


class CreateNotificationRuleRequest(
    NotificationRuleFields
):
    pass


class UpdateNotificationRuleRequest(
    NotificationRuleFields
):
    expected_version: int = Field(
        ge=1,
    )


# ============================================================
# Rule Enable / Disable
# ============================================================


class NotificationRuleStateRequest(
    StrictModel
):
    expected_version: int = Field(
        ge=1,
    )

    enabled: bool


# ============================================================
# Ordered Rule Collection
# ============================================================


class ReorderNotificationRulesRequest(
    StrictModel
):
    """
    Transactional rule-order update.

    collection_version protects the rule collection from
    concurrent reorder operations.
    """

    expected_collection_version: int = Field(
        ge=1,
    )

    ordered_rule_ids: list[
        UUID
    ] = Field(
        min_length=1,
        max_length=10_000,
    )


    @field_validator(
        "ordered_rule_ids",
    )
    @classmethod
    def unique_rule_ids(
        cls,
        value: list[UUID],
    ) -> list[UUID]:
        if len(value) != len(
            set(value)
        ):
            raise ValueError(
                "ordered_rule_ids must be unique."
            )

        return value


class NotificationRuleCollectionResponse(
    StrictModel
):
    collection_version: int = Field(
        ge=1,
    )

    rules: list[
        NotificationRoutingRule
    ] = Field(
        default_factory=list,
    )


# ============================================================
# Channel Lists
# ============================================================


class NotificationChannelListResponse(
    StrictModel
):
    items: list[
        NotificationChannel
    ] = Field(
        default_factory=list,
    )

    pagination: SettingsPagination


class NotificationChannelResponse(
    StrictModel
):
    channel: NotificationChannel


# ============================================================
# Rule Lists
# ============================================================


class NotificationRuleListResponse(
    StrictModel
):
    items: list[
        NotificationRoutingRule
    ] = Field(
        default_factory=list,
    )

    pagination: SettingsPagination

    collection_version: int = Field(
        ge=1,
    )


class NotificationRuleResponse(
    StrictModel
):
    rule: NotificationRoutingRule
