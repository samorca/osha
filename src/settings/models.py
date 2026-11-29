"""
SQLAlchemy models for the OSHA Settings subsystem.

This module contains persistence models shared by simple,
document-backed Settings namespaces such as:

    general
    organization
    notifications.defaults
    data.defaults
    api.defaults
    advanced

Resource-oriented configuration such as integrations,
notification channels, notification rules, API clients,
credentials, and webhooks should use dedicated tables in
their own Settings modules.
"""

from __future__ import annotations

import uuid
from datetime import UTC
from datetime import datetime
from typing import Any

from sqlalchemy import BigInteger
from sqlalchemy import CheckConstraint
from sqlalchemy import DateTime
from sqlalchemy import Index
from sqlalchemy import String
from sqlalchemy import UniqueConstraint
from sqlalchemy.dialects.postgresql import JSONB
from sqlalchemy.dialects.postgresql import UUID
from sqlalchemy.orm import Mapped
from sqlalchemy.orm import mapped_column

from src.database.base import Base


# ============================================================
# Settings Document
# ============================================================


class SettingsDocumentModel(Base):
    """
    Versioned Settings document scoped to one tenant.

    A tenant may have at most one document for each namespace.

    Optimistic concurrency uses the `version` column:

        current version = 7
        client expects   = 7
        update succeeds  -> version 8

    A second client still expecting version 7 must receive a
    conflict instead of silently overwriting version 8.
    """

    __tablename__ = "settings_documents"

    __table_args__ = (
        UniqueConstraint(
            "tenant_id",
            "namespace",
            name=(
                "uq_settings_documents_"
                "tenant_namespace"
            ),
        ),
        CheckConstraint(
            "version > 0",
            name=(
                "ck_settings_documents_"
                "version_positive"
            ),
        ),
        CheckConstraint(
            "jsonb_typeof(document) = 'object'",
            name=(
                "ck_settings_documents_"
                "document_object"
            ),
        ),
        Index(
            "ix_settings_documents_tenant",
            "tenant_id",
        ),
        Index(
            "ix_settings_documents_namespace",
            "namespace",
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

    namespace: Mapped[str] = mapped_column(
        String(100),
        nullable=False,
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
    # Configuration
    # --------------------------------------------------------

    document: Mapped[dict[str, Any]] = mapped_column(
        JSONB,
        nullable=False,
        default=dict,
    )

    # --------------------------------------------------------
    # Audit Metadata
    # --------------------------------------------------------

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
    # Representation
    # --------------------------------------------------------

    def __repr__(self) -> str:
        return (
            "<SettingsDocumentModel("
            f"id={self.id!s}, "
            f"tenant_id={self.tenant_id!s}, "
            f"namespace={self.namespace!r}, "
            f"version={self.version}"
            ")>"
        )


# ============================================================
# Allowed Document Namespaces
# ============================================================

SETTINGS_DOCUMENT_NAMESPACES = frozenset(
    {
        "general",
        "organization",
        "notifications.defaults",
        "data.defaults",
        "api.defaults",
        "advanced",
    }
)
