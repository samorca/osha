"""
SQLAlchemy persistence models for OSHA integrations.

Integration connections are resource-oriented configuration
and therefore use dedicated relational tables instead of the
generic settings_documents table.

Security boundary:

This database stores credential REFERENCES and lifecycle
metadata only. It must never contain a reusable plaintext:

- password
- API key
- OAuth access token
- OAuth refresh token
- client secret
- private key
- certificate private material

Those values belong in the configured credential store.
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
# Integration Connection
# ============================================================


class IntegrationConnectionModel(Base):
    """
    Configured integration instance for one tenant.

    Optimistic concurrency uses version.

    Provider definitions themselves are not stored here.
    Provider metadata comes from the server-controlled
    provider catalog.
    """

    __tablename__ = "integration_connections"

    __table_args__ = (
        UniqueConstraint(
            "tenant_id",
            "id",
            name=(
                "uq_integration_connections_"
                "tenant_id"
            ),
        ),

        CheckConstraint(
            "version > 0",
            name=(
                "ck_integration_connections_"
                "version_positive"
            ),
        ),

        CheckConstraint(
            "resources_discovered >= 0",
            name=(
                "ck_integration_connections_"
                "resources_nonnegative"
            ),
        ),

        CheckConstraint(
            "findings_imported >= 0",
            name=(
                "ck_integration_connections_"
                "findings_nonnegative"
            ),
        ),

        CheckConstraint(
            "events_imported >= 0",
            name=(
                "ck_integration_connections_"
                "events_nonnegative"
            ),
        ),

        Index(
            "ix_integration_connections_tenant",
            "tenant_id",
        ),

        Index(
            "ix_integration_connections_tenant_state",
            "tenant_id",
            "state",
        ),

        Index(
            "ix_integration_connections_tenant_provider",
            "tenant_id",
            "provider_id",
        ),

        Index(
            "ix_integration_connections_sync_state",
            "tenant_id",
            "sync_state",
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

    provider_id: Mapped[str] = mapped_column(
        String(100),
        nullable=False,
    )

    display_name: Mapped[str] = mapped_column(
        String(150),
        nullable=False,
    )

    description: Mapped[str | None] = mapped_column(
        Text,
        nullable=True,
    )

    category: Mapped[str] = mapped_column(
        String(50),
        nullable=False,
    )


    # --------------------------------------------------------
    # Connection State
    # --------------------------------------------------------

    state: Mapped[str] = mapped_column(
        String(30),
        nullable=False,
        default="connecting",
    )

    sync_state: Mapped[str] = mapped_column(
        String(30),
        nullable=False,
        default="never",
    )


    # --------------------------------------------------------
    # Organizational Context
    # --------------------------------------------------------

    environment: Mapped[str | None] = mapped_column(
        String(100),
        nullable=True,
    )

    region: Mapped[str | None] = mapped_column(
        String(100),
        nullable=True,
    )


    # --------------------------------------------------------
    # Provider Resource References
    # --------------------------------------------------------

    account_name: Mapped[str | None] = mapped_column(
        String(255),
        nullable=True,
    )

    account_id: Mapped[str | None] = mapped_column(
        String(255),
        nullable=True,
    )

    tenant_reference: Mapped[str | None] = mapped_column(
        String(255),
        nullable=True,
    )

    organization_reference: Mapped[str | None] = mapped_column(
        String(255),
        nullable=True,
    )

    subscription_id: Mapped[str | None] = mapped_column(
        String(255),
        nullable=True,
    )

    project_id: Mapped[str | None] = mapped_column(
        String(255),
        nullable=True,
    )

