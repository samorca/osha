"""
SQLAlchemy persistence models for OSHA webhooks.

Persistence is divided into:

1. Webhook subscriptions
   Endpoint, event selection, retry/dead-letter policy, state,
   and delivery counters.

2. Webhook signing credentials
   Signing-secret verification material and lifecycle metadata.

3. Webhook deliveries
   Non-secret delivery evidence and retry state.

Security boundaries:

- Raw webhook signing secrets are never persisted.
- Raw event payloads are not stored in delivery evidence.
- Signing secret hashes are internal verification material and
  must never appear in browser-facing schemas.
- Webhook endpoint safety must be enforced by the delivery
  worker on every outbound connection.
"""

from __future__ import annotations

import uuid
from datetime import UTC
from datetime import datetime
from typing import Any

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
# Webhook Subscription
# ============================================================


class WebhookSubscriptionModel(Base):
    """
    Tenant-scoped webhook subscription.

    Endpoint and routing configuration are stored here.
    Signing credentials are stored in the separate
    webhook_signing_credentials table.
    """

    __tablename__ = "webhook_subscriptions"

    __table_args__ = (
        UniqueConstraint(
            "tenant_id",
            "id",
            name=(
                "uq_webhook_subscriptions_"
                "tenant_id"
            ),
        ),

        CheckConstraint(
            "version > 0",
            name=(
                "ck_webhook_subscriptions_"
                "version_positive"
            ),
        ),

        CheckConstraint(
            "deliveries_24h >= 0",
            name=(
                "ck_webhook_subscriptions_"
                "deliveries_nonnegative"
            ),
        ),

        CheckConstraint(
            "failures_24h >= 0",
            name=(
                "ck_webhook_subscriptions_"
                "failures_nonnegative"
            ),
        ),

        CheckConstraint(
            "jsonb_typeof(retry_policy) = 'object'",
            name=(
                "ck_webhook_subscriptions_"
                "retry_policy_object"
            ),
        ),

        CheckConstraint(
            "jsonb_typeof(dead_letter_policy) = 'object'",
            name=(
                "ck_webhook_subscriptions_"
                "dead_letter_policy_object"
            ),
        ),

        Index(
            "ix_webhook_subscriptions_tenant",
            "tenant_id",
        ),

        Index(
            "ix_webhook_subscriptions_tenant_state",
            "tenant_id",
            "state",
        ),

        Index(
            "ix_webhook_subscriptions_updated",
            "tenant_id",
            "updated_at",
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
    # State / Endpoint
    # --------------------------------------------------------

    state: Mapped[str] = mapped_column(
        String(30),
        nullable=False,
        default="pending",
    )

    endpoint_url: Mapped[str] = mapped_column(
        String(2048),
        nullable=False,
    )


    # --------------------------------------------------------
    # Event Selection
    # --------------------------------------------------------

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

    include_audit_metadata: Mapped[
        bool
    ] = mapped_column(
        Boolean,
        nullable=False,
        default=True,
    )


    # --------------------------------------------------------
    # Delivery Policy
    # --------------------------------------------------------

    retry_policy: Mapped[
        dict[str, Any]
    ] = mapped_column(
        JSONB,
        nullable=False,
        default=dict,
    )

    dead_letter_policy: Mapped[
        dict[str, Any]
    ] = mapped_column(
        JSONB,
        nullable=False,
        default=dict,
    )


    # --------------------------------------------------------
    # Delivery Summary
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

    last_error_code: Mapped[
        str | None
    ] = mapped_column(
        String(100),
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
        default=lambda: datetime.now(
            UTC
        ),
    )

    created_by: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True),
        nullable=False,
    )

    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        nullable=False,
        default=lambda: datetime.now(
            UTC
        ),
    )

    updated_by: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True),
        nullable=False,
    )


    # --------------------------------------------------------
    # Relationships
    # --------------------------------------------------------

    signing_credentials: Mapped[
        list[
            "WebhookSigningCredentialModel"
        ]
    ] = relationship(
        back_populates="webhook",
        cascade="all, delete-orphan",
        passive_deletes=True,
        lazy="selectin",
    )

    deliveries: Mapped[
        list[
            "WebhookDeliveryModel"
        ]
    ] = relationship(
        back_populates="webhook",
        cascade="all, delete-orphan",
        passive_deletes=True,
    )


    def __repr__(self) -> str:
        return (
            "<WebhookSubscriptionModel("
            f"id={self.id!s}, "
            f"tenant_id={self.tenant_id!s}, "
            f"name={self.name!r}, "
            f"state={self.state!r}, "
            f"version={self.version}"
            ")>"
        )


# ============================================================
# Webhook Signing Credential
# ============================================================


class WebhookSigningCredentialModel(Base):
    """
    Webhook HMAC signing-secret lifecycle and verifier data.

    secret_hash is an internal one-way verifier or protected
    representation used by the signing subsystem.

    It must not be exposed through browser-facing schemas.

    The raw signing secret is returned only once during
    creation or rotation and is never persisted.
    """

    __tablename__ = (
        "webhook_signing_credentials"
    )

    __table_args__ = (
        UniqueConstraint(
            "tenant_id",
            "id",
            name=(
                "uq_webhook_signing_credentials_"
                "tenant_id"
            ),
        ),

        UniqueConstraint(
            "tenant_id",
            "secret_prefix",
            name=(
                "uq_webhook_signing_credentials_"
                "tenant_prefix"
            ),
        ),

        CheckConstraint(
            "version > 0",
            name=(
                "ck_webhook_signing_credentials_"
                "version_positive"
            ),
        ),

        Index(
            "ix_webhook_signing_credentials_tenant",
            "tenant_id",
        ),

        Index(
            "ix_webhook_signing_credentials_webhook",
            "webhook_id",
        ),

        Index(
            "ix_webhook_signing_credentials_state",
            "tenant_id",
            "state",
        ),

        Index(
            "ix_webhook_signing_credentials_expiry",
            "tenant_id",
            "expires_at",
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

    webhook_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True),
        ForeignKey(
            "webhook_subscriptions.id",
            ondelete="CASCADE",
        ),
        nullable=False,
    )


    # --------------------------------------------------------
    # Signing Configuration
    # --------------------------------------------------------

    algorithm: Mapped[str] = mapped_column(
        String(40),
        nullable=False,
        default="hmac-sha256",
    )

    state: Mapped[str] = mapped_column(
        String(30),
        nullable=False,
        default="current",
    )

    secret_prefix: Mapped[
        str | None
    ] = mapped_column(
        String(100),
        nullable=True,
    )

    secret_hash: Mapped[
        str
    ] = mapped_column(
        String(512),
        nullable=False,
    )

    fingerprint: Mapped[
        str | None
    ] = mapped_column(
        String(255),
        nullable=True,
    )


    # --------------------------------------------------------
    # Version
    # --------------------------------------------------------

    version: Mapped[int] = mapped_column(
        BigInteger,
        nullable=False,
        default=1,
    )


    # --------------------------------------------------------
    # Lifecycle
    # --------------------------------------------------------

    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        nullable=False,
        default=lambda: datetime.now(
            UTC
        ),
    )

    created_by: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True),
        nullable=False,
    )

    expires_at: Mapped[
        datetime | None
    ] = mapped_column(
        DateTime(timezone=True),
        nullable=True,
    )

    revoked_at: Mapped[
        datetime | None
    ] = mapped_column(
        DateTime(timezone=True),
        nullable=True,
    )

    revoked_by: Mapped[
        uuid.UUID | None
    ] = mapped_column(
        UUID(as_uuid=True),
        nullable=True,
    )

    rotation_overlap_ends_at: Mapped[
        datetime | None
    ] = mapped_column(
        DateTime(timezone=True),
        nullable=True,
    )


    # --------------------------------------------------------
    # Relationship
    # --------------------------------------------------------

    webhook: Mapped[
        WebhookSubscriptionModel
    ] = relationship(
        back_populates="signing_credentials",
    )


    def __repr__(self) -> str:
        return (
            "<WebhookSigningCredentialModel("
            f"id={self.id!s}, "
            f"webhook_id={self.webhook_id!s}, "
            f"algorithm={self.algorithm!r}, "
            f"state={self.state!r}, "
            f"version={self.version}"
            ")>"
        )


# ============================================================
# Webhook Delivery
# ============================================================


class WebhookDeliveryModel(Base):
    """
    Non-secret webhook delivery evidence and retry state.

    Raw event bodies are deliberately absent. event_reference
    may point to an authorized event record in another
    subsystem.

    request_body_hash can prove which serialized body was sent
    without storing that body in this table.
    """

    __tablename__ = "webhook_deliveries"

    __table_args__ = (
        CheckConstraint(
            "attempt >= 1",
            name=(
                "ck_webhook_deliveries_"
                "attempt_positive"
            ),
        ),

        CheckConstraint(
            (
                "response_status IS NULL "
                "OR "
                "(response_status >= 100 "
                "AND response_status <= 599)"
            ),
            name=(
                "ck_webhook_deliveries_"
                "response_status_valid"
            ),
        ),

        CheckConstraint(
            (
                "latency_ms IS NULL "
                "OR latency_ms >= 0"
            ),
            name=(
                "ck_webhook_deliveries_"
                "latency_nonnegative"
            ),
        ),

        Index(
            "ix_webhook_deliveries_tenant",
            "tenant_id",
        ),

        Index(
            "ix_webhook_deliveries_webhook",
            "tenant_id",
            "webhook_id",
        ),

        Index(
            "ix_webhook_deliveries_state",
            "tenant_id",
            "state",
        ),

        Index(
            "ix_webhook_deliveries_next_attempt",
            "state",
            "next_attempt_at",
        ),

        Index(
            "ix_webhook_deliveries_created",
            "tenant_id",
            "created_at",
        ),

        Index(
            "ix_webhook_deliveries_event",
            "tenant_id",
            "event_id",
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

    webhook_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True),
        ForeignKey(
            "webhook_subscriptions.id",
            ondelete="CASCADE",
        ),
        nullable=False,
    )


    # --------------------------------------------------------
    # Event Reference
    # --------------------------------------------------------

    event_id: Mapped[
        str | None
    ] = mapped_column(
        String(255),
        nullable=True,
    )

    event_reference: Mapped[
        str | None
    ] = mapped_column(
        String(1024),
        nullable=True,
    )

    event_type: Mapped[str] = mapped_column(
        String(100),
        nullable=False,
    )


    # --------------------------------------------------------
    # Delivery State
    # --------------------------------------------------------

    state: Mapped[str] = mapped_column(
        String(30),
        nullable=False,
        default="pending",
    )

    attempt: Mapped[int] = mapped_column(
        Integer,
        nullable=False,
        default=1,
    )

    request_body_hash: Mapped[
        str | None
    ] = mapped_column(
        String(255),
        nullable=True,
    )

    signing_credential_id: Mapped[
        uuid.UUID | None
    ] = mapped_column(
        UUID(as_uuid=True),
        ForeignKey(
            "webhook_signing_credentials.id",
            ondelete="SET NULL",
        ),
        nullable=True,
    )


    # --------------------------------------------------------
    # Response Evidence
    # --------------------------------------------------------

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

    response_body_hash: Mapped[
        str | None
    ] = mapped_column(
        String(255),
        nullable=True,
    )


    # --------------------------------------------------------
    # Retry / Completion
    # --------------------------------------------------------

    next_attempt_at: Mapped[
        datetime | None
    ] = mapped_column(
        DateTime(timezone=True),
        nullable=True,
    )

    delivered_at: Mapped[
        datetime | None
    ] = mapped_column(
        DateTime(timezone=True),
        nullable=True,
    )

    dead_lettered_at: Mapped[
        datetime | None
    ] = mapped_column(
        DateTime(timezone=True),
        nullable=True,
    )


    # --------------------------------------------------------
    # Error Evidence
    # --------------------------------------------------------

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


    # --------------------------------------------------------
    # Correlation / Audit Metadata
    # --------------------------------------------------------

    correlation_id: Mapped[
        str | None
    ] = mapped_column(
        String(255),
        nullable=True,
    )

    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        nullable=False,
        default=lambda: datetime.now(
            UTC
        ),
    )

    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        nullable=False,
        default=lambda: datetime.now(
            UTC
        ),
    )


    # --------------------------------------------------------
    # Relationship
    # --------------------------------------------------------

    webhook: Mapped[
        WebhookSubscriptionModel
    ] = relationship(
        back_populates="deliveries",
    )


    def __repr__(self) -> str:
        return (
            "<WebhookDeliveryModel("
            f"id={self.id!s}, "
            f"webhook_id={self.webhook_id!s}, "
            f"event_type={self.event_type!r}, "
            f"state={self.state!r}, "
            f"attempt={self.attempt}"
            ")>"
        )
