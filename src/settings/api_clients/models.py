"""
SQLAlchemy persistence models for OSHA API clients.

Persistence is intentionally separated:

1. API defaults
   Stored in settings_documents under:
       api.defaults

2. API clients
   Dedicated machine-identity resources.

3. API client scopes
   Explicit permissions assigned to each client.

4. API client credentials
   Credential lifecycle and verification metadata.

Security boundary:

Reusable plaintext API credentials must never be persisted in
these tables.

For API keys/client secrets the database stores only:

- credential ID
- secret prefix
- one-way secret hash
- fingerprint
- version
- lifecycle timestamps
- revocation state

The raw credential value may be returned once during an
explicit create or rotate operation and must then be discarded.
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
from sqlalchemy.dialects.postgresql import UUID
from sqlalchemy.orm import Mapped
from sqlalchemy.orm import mapped_column
from sqlalchemy.orm import relationship

from src.database.base import Base


# ============================================================
# API Client
# ============================================================


class ApiClientModel(Base):
    """
    API machine identity scoped to one tenant.

    `version` protects administrative updates using optimistic
    concurrency.
    """

    __tablename__ = "api_clients"

    __table_args__ = (
        UniqueConstraint(
            "tenant_id",
            "id",
            name=(
                "uq_api_clients_"
                "tenant_id"
            ),
        ),

        CheckConstraint(
            "version > 0",
            name=(
                "ck_api_clients_"
                "version_positive"
            ),
        ),

        CheckConstraint(
            "requests_per_minute > 0",
            name=(
                "ck_api_clients_"
                "rpm_positive"
            ),
        ),

        CheckConstraint(
            "requests_per_hour > 0",
            name=(
                "ck_api_clients_"
                "rph_positive"
            ),
        ),

        CheckConstraint(
            (
                "requests_per_hour "
                ">= requests_per_minute"
            ),
            name=(
                "ck_api_clients_"
                "rph_at_least_rpm"
            ),
        ),

        CheckConstraint(
            "burst > 0",
            name=(
                "ck_api_clients_"
                "burst_positive"
            ),
        ),

        CheckConstraint(
            (
                "burst "
                "<= requests_per_minute"
            ),
            name=(
                "ck_api_clients_"
                "burst_within_rpm"
            ),
        ),

        CheckConstraint(
            "concurrent_requests > 0",
            name=(
                "ck_api_clients_"
                "concurrency_positive"
            ),
        ),

        CheckConstraint(
            "requests_24h >= 0",
            name=(
                "ck_api_clients_"
                "requests_nonnegative"
            ),
        ),

        CheckConstraint(
            "denied_24h >= 0",
            name=(
                "ck_api_clients_"
                "denied_nonnegative"
            ),
        ),

        Index(
            "ix_api_clients_tenant",
            "tenant_id",
        ),

        Index(
            "ix_api_clients_tenant_state",
            "tenant_id",
            "state",
        ),

        Index(
            "ix_api_clients_tenant_type",
            "tenant_id",
            "type",
        ),

        Index(
            "ix_api_clients_last_used",
            "tenant_id",
            "last_used_at",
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

    state: Mapped[str] = mapped_column(
        String(30),
        nullable=False,
        default="active",
    )


    # --------------------------------------------------------
    # Ownership / Context
    # --------------------------------------------------------

    owner: Mapped[
        str | None
    ] = mapped_column(
        String(255),
        nullable=True,
    )

    owner_team: Mapped[
        str | None
    ] = mapped_column(
        String(255),
        nullable=True,
    )

    environment: Mapped[
        str | None
    ] = mapped_column(
        String(100),
        nullable=True,
    )

    audience: Mapped[
        str | None
    ] = mapped_column(
        String(500),
        nullable=True,
    )


    # --------------------------------------------------------
    # Rate Limits
    # --------------------------------------------------------

    requests_per_minute: Mapped[int] = mapped_column(
        Integer,
        nullable=False,
    )

    requests_per_hour: Mapped[int] = mapped_column(
        Integer,
        nullable=False,
    )

    burst: Mapped[int] = mapped_column(
        Integer,
        nullable=False,
    )

    concurrent_requests: Mapped[int] = mapped_column(
        Integer,
        nullable=False,
    )


    # --------------------------------------------------------
    # Usage Summary
    # --------------------------------------------------------

    requests_24h: Mapped[int] = mapped_column(
        BigInteger,
        nullable=False,
        default=0,
    )

    denied_24h: Mapped[int] = mapped_column(
        BigInteger,
        nullable=False,
        default=0,
    )

    last_used_at: Mapped[
        datetime | None
    ] = mapped_column(
        DateTime(timezone=True),
        nullable=True,
    )

    rotation_required: Mapped[bool] = mapped_column(
        Boolean,
        nullable=False,
        default=False,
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

    scopes: Mapped[
        list[
            "ApiClientScopeModel"
        ]
    ] = relationship(
        back_populates="client",
        cascade="all, delete-orphan",
        passive_deletes=True,
        lazy="selectin",
    )

    credentials: Mapped[
        list[
            "ApiClientCredentialModel"
        ]
    ] = relationship(
        back_populates="client",
        cascade="all, delete-orphan",
        passive_deletes=True,
        lazy="selectin",
    )


    def __repr__(self) -> str:
        return (
            "<ApiClientModel("
            f"id={self.id!s}, "
            f"tenant_id={self.tenant_id!s}, "
            f"name={self.name!r}, "
            f"type={self.type!r}, "
            f"state={self.state!r}, "
            f"version={self.version}"
            ")>"
        )


# ============================================================
# API Client Scope
# ============================================================


class ApiClientScopeModel(Base):
    """
    Scope assigned to one API client.

    Scope definitions are validated against a server-owned
    catalog before persistence.
    """

    __tablename__ = "api_client_scopes"

    __table_args__ = (
        UniqueConstraint(
            "client_id",
            "scope_id",
            name=(
                "uq_api_client_scopes_"
                "client_scope"
            ),
        ),

        Index(
            "ix_api_client_scopes_tenant",
            "tenant_id",
        ),

        Index(
            "ix_api_client_scopes_client",
            "client_id",
        ),

        Index(
            "ix_api_client_scopes_risk",
            "tenant_id",
            "risk",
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

    client_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True),
        ForeignKey(
            "api_clients.id",
            ondelete="CASCADE",
        ),
        nullable=False,
    )

    scope_id: Mapped[str] = mapped_column(
        String(255),
        nullable=False,
    )

    name: Mapped[str] = mapped_column(
        String(255),
        nullable=False,
    )

    description: Mapped[
        str | None
    ] = mapped_column(
        Text,
        nullable=True,
    )

    access: Mapped[str] = mapped_column(
        String(30),
        nullable=False,
    )

    risk: Mapped[str] = mapped_column(
        String(30),
        nullable=False,
    )

    granted: Mapped[bool] = mapped_column(
        Boolean,
        nullable=False,
        default=True,
    )

    required: Mapped[bool] = mapped_column(
        Boolean,
        nullable=False,
        default=False,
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


    client: Mapped[
        ApiClientModel
    ] = relationship(
        back_populates="scopes",
    )


    def __repr__(self) -> str:
        return (
            "<ApiClientScopeModel("
            f"client_id={self.client_id!s}, "
            f"scope_id={self.scope_id!r}, "
            f"risk={self.risk!r}"
            ")>"
        )


# ============================================================
# API Client Credential
# ============================================================


class ApiClientCredentialModel(Base):
    """
    API-client credential verification and lifecycle metadata.

    IMPORTANT:

    secret_hash is the output of a credential-verification
    function. It is not the raw credential.

    secret_prefix is useful for identifying which credential
    an operator is looking at without revealing the secret.

    fingerprint is non-secret diagnostic/lifecycle metadata.

    For managed or federated identities, secret_hash may be
    NULL because there is no reusable local secret.
    """

    __tablename__ = "api_client_credentials"

    __table_args__ = (
        UniqueConstraint(
            "tenant_id",
            "id",
            name=(
                "uq_api_client_credentials_"
                "tenant_id"
            ),
        ),

        CheckConstraint(
            "version > 0",
            name=(
                "ck_api_client_credentials_"
                "version_positive"
            ),
        ),

        Index(
            "ix_api_client_credentials_tenant",
            "tenant_id",
        ),

        Index(
            "ix_api_client_credentials_client",
            "client_id",
        ),

        Index(
            "ix_api_client_credentials_prefix",
            "tenant_id",
            "secret_prefix",
        ),

        Index(
            "ix_api_client_credentials_state",
            "tenant_id",
            "state",
        ),

        Index(
            "ix_api_client_credentials_expiry",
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

    client_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True),
        ForeignKey(
            "api_clients.id",
            ondelete="CASCADE",
        ),
        nullable=False,
    )


    # --------------------------------------------------------
    # Credential Type / State
    # --------------------------------------------------------

    type: Mapped[str] = mapped_column(
        String(40),
        nullable=False,
    )

    state: Mapped[str] = mapped_column(
        String(30),
        nullable=False,
        default="current",
    )


    # --------------------------------------------------------
    # Credential Verification Metadata
    # --------------------------------------------------------

    secret_prefix: Mapped[
        str | None
    ] = mapped_column(
        String(100),
        nullable=True,
    )

    secret_hash: Mapped[
        str | None
    ] = mapped_column(
        String(512),
        nullable=True,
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

    last_used_at: Mapped[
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

    managed: Mapped[bool] = mapped_column(
        Boolean,
        nullable=False,
        default=False,
    )


    # --------------------------------------------------------
    # Relationship
    # --------------------------------------------------------

    client: Mapped[
        ApiClientModel
    ] = relationship(
        back_populates="credentials",
    )


    def __repr__(self) -> str:
        return (
            "<ApiClientCredentialModel("
            f"id={self.id!s}, "
            f"client_id={self.client_id!s}, "
            f"type={self.type!r}, "
            f"state={self.state!r}, "
            f"version={self.version}"
            ")>"
        )
