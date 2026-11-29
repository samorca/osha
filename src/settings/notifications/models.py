"""
SQLAlchemy persistence models for OSHA Notification Settings.

Persistence is intentionally split:

1. Notification defaults
   Stored in settings_documents under:
       notifications.defaults

2. Notification channels
   Dedicated relational resources with credential references.

3. Notification routing rules
   Dedicated ordered resources.

4. Notification rule collection
   Maintains a collection-level version so concurrent reorder
   operations cannot silently overwrite one another.

Security boundary:

Notification credential values are never stored here.
Only references and non-secret lifecycle metadata are
persisted.
"""

from __future__ import annotations

import uuid
from datetime import UTC
from datetime import datetime

from sqlalchemy import BigInteger
from sqlalchemy import Boolean
from sqlalchemy import CheckConstraint
from sqlalchemy import DateTime
from sqlalchemy import ForeignKey
from sqlalchemy import Index
from sqlalchemy import Integer
from sqlalchemy import String
from sqlalchemy import Text
from sqlalchemy import UniqueConstraint
from sqlalchemy.dialects.postgresql import ARRAY
from sqlalchemy.dialects.postgresql import JSONB
from sqlalchemy.dialects.postgresql import UUID
from sqlalchemy.orm import Mapped
from sqlalchemy.orm import mapped_column
from sqlalchemy.orm import relationship

from src.database.base import Base


# ============================================================
# Notification Channel
# ============================================================


class NotificationChannelModel(Base):
    """
    Configured delivery destination.

    `destination` contains non-secret destination metadata.

    Examples:

        email address
        webhook URL
        Slack channel reference
        Teams channel reference
        PagerDuty service reference

    Authentication material lives outside PostgreSQL.
    """

    __tablename__ = "notification_channels"

    __table_args__ = (
        UniqueConstraint(
            "tenant_id",
            "id",
            name=(
                "uq_notification_channels_"
                "tenant_id"
            ),
        ),

        CheckConstraint(
            "version > 0",
            name=(
                "ck_notification_channels_"
                "version_positive"
            ),
        ),

        CheckConstraint(
            "deliveries_24h >= 0",
            name=(
                "ck_notification_channels_"
                "deliveries_nonnegative"
            ),
        ),

        CheckConstraint(
            "failures_24h >= 0",
            name=(
                "ck_notification_channels_"
                "failures_nonnegative"
            ),
        ),

        CheckConstraint(
            "jsonb_typeof(destination) = 'object'",
            name=(
                "ck_notification_channels_"
                "destination_object"
            ),
        ),

        Index(
            "ix_notification_channels_tenant",
            "tenant_id",
        ),

        Index(
            "ix_notification_channels_tenant_state",
            "tenant_id",
            "state",
        ),

        Index(
            "ix_notification_channels_tenant_type",
            "tenant_id",
            "type",
        ),
    )


    # --------------------------------------------------------
    # Identity
    # --------------------------------------------------------

    id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True),
        primary_key=True,
        default=uuid.uuid4,
        nullable=False,
    )

    tenant_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True),
        nullable=False,
    )

    name: Mapped[str] = mapped_column(
        String(150),
        nullable=False,
    )

    description: Mapped[
        str | None
    ] = mapped_column(
        Text,
        nullable=True,
    )

    type: Mapped[str] = mapped_column(
        String(50),
        nullable=False,
    )


    # --------------------------------------------------------
    # State / Destination
    # --------------------------------------------------------

    state: Mapped[str] = mapped_column(
        String(30),
        nullable=False,
        default="pending",
    )

    destination: Mapped[
        dict
    ] = mapped_column(
        JSONB,
        nullable=False,
        default=dict,
    )

    environment: Mapped[
        str | None
    ] = mapped_column(
        String(100),
        nullable=True,
    )


    # --------------------------------------------------------
    # Protected Credential Metadata
    # --------------------------------------------------------

    credential_reference: Mapped[
        str | None
    ] = mapped_column(
        String(1024),
        nullable=True,
    )

    credential_state: Mapped[str] = mapped_column(
        String(30),
        nullable=False,
        default="missing",
    )

    credential_version: Mapped[
        str | None
    ] = mapped_column(
        String(100),
        nullable=True,
    )

    credential_fingerprint: Mapped[
        str | None
    ] = mapped_column(
        String(255),
        nullable=True,
    )

    credential_created_at: Mapped[
        datetime | None
    ] = mapped_column(
        DateTime(timezone=True),
        nullable=True,
    )

    credential_updated_at: Mapped[
        datetime | None
    ] = mapped_column(
        DateTime(timezone=True),
        nullable=True,
    )

    credential_expires_at: Mapped[
        datetime | None
    ] = mapped_column(
        DateTime(timezone=True),
        nullable=True,
    )

    credential_managed: Mapped[bool] = mapped_column(
        Boolean,
        nullable=False,
        default=False,
    )


    # --------------------------------------------------------
    # Delivery Evidence Summary
    # --------------------------------------------------------

    deliveries_24h: Mapped[int] = mapped_column(
        BigInteger,
        nullable=False,
        default=0,
    )

    failures_24h: Mapped[int] = mapped_column(
        BigInteger,
        nullable=False,
        default=0,
    )

    last_delivery_at: Mapped[
        datetime | None
    ] = mapped_column(
        DateTime(timezone=True),
        nullable=True,
    )

    last_successful_delivery_at: Mapped[
        datetime | None
    ] = mapped_column(
        DateTime(timezone=True),
        nullable=True,
    )

    last_failure_at: Mapped[
        datetime | None
    ] = mapped_column(
        DateTime(timezone=True),
        nullable=True,
    )


    # --------------------------------------------------------
    # Management State
    # --------------------------------------------------------

    managed: Mapped[bool] = mapped_column(
        Boolean,
        nullable=False,
        default=False,
    )

    read_only: Mapped[bool] = mapped_column(
        Boolean,
        nullable=False,
        default=False,
    )


    # --------------------------------------------------------
    # Optimistic Concurrency
    # --------------------------------------------------------

    version: Mapped[int] = mapped_column(
        BigInteger,
        nullable=False,
        default=1,
    )


    # --------------------------------------------------------
    # Audit Metadata
    # --------------------------------------------------------

    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        nullable=False,
        default=lambda: datetime.now(UTC),
    )

    created_by: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True),
        nullable=False,
    )

    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        nullable=False,
        default=lambda: datetime.now(UTC),
    )

    updated_by: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True),
        nullable=False,
    )


    # --------------------------------------------------------
    # Relationships
    # --------------------------------------------------------

    rule_links: Mapped[
        list[
            "NotificationRuleChannelModel"
        ]
    ] = relationship(
        back_populates="channel",
        cascade="all, delete-orphan",
        passive_deletes=True,
    )


    def __repr__(self) -> str:
        return (
            "<NotificationChannelModel("
            f"id={self.id!s}, "
            f"tenant_id={self.tenant_id!s}, "
            f"type={self.type!r}, "
            f"state={self.state!r}, "
            f"version={self.version}"
            ")>"
        )


# ============================================================
# Notification Routing Rule
# ============================================================


class NotificationRoutingRuleModel(Base):
    """
    Ordered notification routing rule.

    Matching arrays are stored as PostgreSQL arrays because
    they are bounded resource selectors rather than arbitrary
    user data.

    Quiet-hours and escalation structures use JSONB because
    their internal shape is validated through Pydantic and may
    evolve independently.
    """

    __tablename__ = "notification_routing_rules"

    __table_args__ = (
        UniqueConstraint(
            "tenant_id",
            "id",
            name=(
                "uq_notification_routing_rules_"
                "tenant_id"
            ),
        ),

        UniqueConstraint(
            "tenant_id",
            "rule_order",
            name=(
                "uq_notification_routing_rules_"
                "tenant_order"
            ),
        ),

        CheckConstraint(
            "version > 0",
            name=(
                "ck_notification_routing_rules_"
                "version_positive"
            ),
        ),

        CheckConstraint(
            "rule_order >= 0",
            name=(
                "ck_notification_routing_rules_"
                "order_nonnegative"
            ),
        ),

        CheckConstraint(
            (
                "suppression_window_minutes "
                "IS NULL OR "
                "(suppression_window_minutes >= 0 "
                "AND suppression_window_minutes <= 1440)"
            ),
            name=(
                "ck_notification_routing_rules_"
                "suppression_bounds"
            ),
        ),

        Index(
            "ix_notification_routing_rules_tenant",
            "tenant_id",
        ),

        Index(
            "ix_notification_routing_rules_tenant_enabled",
            "tenant_id",
            "enabled",
        ),

        Index(
            "ix_notification_routing_rules_tenant_order",
            "tenant_id",
            "rule_order",
        ),
    )


    # --------------------------------------------------------
    # Identity
    # --------------------------------------------------------

    id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True),
        primary_key=True,
        default=uuid.uuid4,
        nullable=False,
    )

    tenant_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True),
        nullable=False,
    )

    name: Mapped[str] = mapped_column(
        String(150),
        nullable=False,
    )

    description: Mapped[
        str | None
    ] = mapped_column(
        Text,
        nullable=True,
    )


    # --------------------------------------------------------
    # Rule State / Ordering
    # --------------------------------------------------------

    state: Mapped[str] = mapped_column(
        String(30),
        nullable=False,
        default="active",
    )

    enabled: Mapped[bool] = mapped_column(
        Boolean,
        nullable=False,
        default=True,
    )

    rule_order: Mapped[int] = mapped_column(
        Integer,
        nullable=False,
    )


    # --------------------------------------------------------
    # Matching
    # --------------------------------------------------------

    minimum_severity: Mapped[str] = mapped_column(
        String(20),
        nullable=False,
    )

    event_types: Mapped[
        list[str]
    ] = mapped_column(
        ARRAY(
            String(100)
        ),
        nullable=False,
        default=list,
    )

    environments: Mapped[
        list[str]
    ] = mapped_column(
        ARRAY(
            String(100)
        ),
        nullable=False,
        default=list,
    )

    resource_types: Mapped[
        list[str]
    ] = mapped_column(
        ARRAY(
            String(100)
        ),
        nullable=False,
        default=list,
    )

    owner_teams: Mapped[
        list[str]
    ] = mapped_column(
        ARRAY(
            String(100)
        ),
        nullable=False,
        default=list,
    )


    # --------------------------------------------------------
    # Delivery Behavior
    # --------------------------------------------------------

    delivery_mode: Mapped[str] = mapped_column(
        String(30),
        nullable=False,
    )

    digest_frequency: Mapped[str] = mapped_column(
        String(30),
        nullable=False,
        default="none",
    )

    suppression_window_minutes: Mapped[
        int | None
    ] = mapped_column(
        Integer,
        nullable=True,
    )

    quiet_hours: Mapped[
        dict | None
    ] = mapped_column(
        JSONB,
        nullable=True,
    )

    escalation: Mapped[
        dict | None
    ] = mapped_column(
        JSONB,
        nullable=True,
    )

    create_incident: Mapped[bool] = mapped_column(
        Boolean,
        nullable=False,
        default=False,
    )

    create_ticket: Mapped[bool] = mapped_column(
        Boolean,
        nullable=False,
        default=False,
    )


    # --------------------------------------------------------
    # Optimistic Concurrency
    # --------------------------------------------------------

    version: Mapped[int] = mapped_column(
        BigInteger,
        nullable=False,
        default=1,
    )


    # --------------------------------------------------------
    # Audit Metadata
    # --------------------------------------------------------

    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        nullable=False,
        default=lambda: datetime.now(UTC),
    )

    created_by: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True),
        nullable=False,
    )

    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        nullable=False,
        default=lambda: datetime.now(UTC),
    )

    updated_by: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True),
        nullable=False,
    )


    # --------------------------------------------------------
    # Relationships
    # --------------------------------------------------------

    channel_links: Mapped[
        list[
            "NotificationRuleChannelModel"
        ]
    ] = relationship(
        back_populates="rule",
        cascade="all, delete-orphan",
        passive_deletes=True,
        lazy="selectin",
    )


    def __repr__(self) -> str:
        return (
            "<NotificationRoutingRuleModel("
            f"id={self.id!s}, "
            f"tenant_id={self.tenant_id!s}, "
            f"rule_order={self.rule_order}, "
            f"enabled={self.enabled}, "
            f"version={self.version}"
            ")>"
        )


# ============================================================
# Rule -> Channel Join
# ============================================================


class NotificationRuleChannelModel(Base):
    """
    Many-to-many association between routing rules and
    notification channels.

    tenant_id is duplicated intentionally so tenant-scoped
    integrity and queries do not depend solely on foreign-key
    traversal.
    """

    __tablename__ = (
        "notification_rule_channels"
    )

    __table_args__ = (
        UniqueConstraint(
            "rule_id",
            "channel_id",
            name=(
                "uq_notification_rule_channels_"
                "rule_channel"
            ),
        ),

        Index(
            "ix_notification_rule_channels_tenant",
            "tenant_id",
        ),

        Index(
            "ix_notification_rule_channels_rule",
            "rule_id",
        ),

        Index(
            "ix_notification_rule_channels_channel",
            "channel_id",
        ),
    )


    id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True),
        primary_key=True,
        default=uuid.uuid4,
        nullable=False,
    )

    tenant_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True),
        nullable=False,
    )

    rule_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True),
        ForeignKey(
            "notification_routing_rules.id",
            ondelete="CASCADE",
        ),
        nullable=False,
    )

    channel_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True),
        ForeignKey(
            "notification_channels.id",
            ondelete="RESTRICT",
        ),
        nullable=False,
    )

    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        nullable=False,
        default=lambda: datetime.now(UTC),
    )


    rule: Mapped[
        NotificationRoutingRuleModel
    ] = relationship(
        back_populates="channel_links",
    )

    channel: Mapped[
        NotificationChannelModel
    ] = relationship(
        back_populates="rule_links",
    )


# ============================================================
# Routing Rule Collection Version
# ============================================================


class NotificationRuleCollectionModel(Base):
    """
    Collection-level version for routing-rule ordering.

    Individual rule versions protect field edits.

    collection_version protects operations such as:

        [A, B, C] -> [B, A, C]

    from concurrent reordering.
    """

    __tablename__ = (
        "notification_rule_collections"
    )

    __table_args__ = (
        CheckConstraint(
            "version > 0",
            name=(
                "ck_notification_rule_collections_"
                "version_positive"
            ),
        ),

        Index(
            "ix_notification_rule_collections_tenant",
            "tenant_id",
        ),
    )


    tenant_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True),
        primary_key=True,
        nullable=False,
    )

    version: Mapped[int] = mapped_column(
        BigInteger,
        nullable=False,
        default=1,
    )

    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        nullable=False,
        default=lambda: datetime.now(UTC),
    )

    updated_by: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True),
        nullable=False,
    )


# ============================================================
# Delivery Evidence
# ============================================================


class NotificationDeliveryModel(Base):
    """
    Non-secret notification delivery evidence.

    This table records delivery outcome metadata and should not
    contain raw sensitive notification payloads.

    If payload evidence is required, store only redacted,
    policy-approved metadata or a protected reference.
    """

    __tablename__ = "notification_deliveries"

    __table_args__ = (
        CheckConstraint(
            "attempt >= 1",
            name=(
                "ck_notification_deliveries_"
                "attempt_positive"
            ),
        ),

        CheckConstraint(
            (
                "latency_ms IS NULL "
                "OR latency_ms >= 0"
            ),
            name=(
                "ck_notification_deliveries_"
                "latency_nonnegative"
            ),
        ),

        Index(
            "ix_notification_deliveries_tenant",
            "tenant_id",
        ),

        Index(
            "ix_notification_deliveries_channel",
            "tenant_id",
            "channel_id",
        ),

        Index(
            "ix_notification_deliveries_created",
            "tenant_id",
            "created_at",
        ),
    )


    id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True),
        primary_key=True,
        default=uuid.uuid4,
        nullable=False,
    )

    tenant_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True),
        nullable=False,
    )

    channel_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True),
        ForeignKey(
            "notification_channels.id",
            ondelete="CASCADE",
        ),
        nullable=False,
    )

    rule_id: Mapped[
        uuid.UUID | None
    ] = mapped_column(
        UUID(as_uuid=True),
        ForeignKey(
            "notification_routing_rules.id",
            ondelete="SET NULL",
        ),
        nullable=True,
    )

    event_id: Mapped[str | None] = mapped_column(
        String(255),
        nullable=True,
    )

    event_type: Mapped[str] = mapped_column(
        String(100),
        nullable=False,
    )

    state: Mapped[str] = mapped_column(
        String(30),
        nullable=False,
    )

    attempt: Mapped[int] = mapped_column(
        Integer,
        nullable=False,
        default=1,
    )

    response_status: Mapped[
        int | None
    ] = mapped_column(
        Integer,
        nullable=True,
    )

    latency_ms: Mapped[
        int | None
    ] = mapped_column(
        Integer,
        nullable=True,
    )

    error_code: Mapped[
        str | None
    ] = mapped_column(
        String(100),
        nullable=True,
    )

    error_message: Mapped[
        str | None
    ] = mapped_column(
        String(1000),
        nullable=True,
    )

    correlation_id: Mapped[
        str | None
    ] = mapped_column(
        String(255),
        nullable=True,
    )

    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        nullable=False,
        default=lambda: datetime.now(UTC),
    )
