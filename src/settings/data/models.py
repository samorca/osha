"""
SQLAlchemy persistence models for OSHA Data Settings.

Persistence is intentionally divided:

1. Data policy defaults
   Stored in settings_documents under:
       data.defaults

2. Data handling rules
   Dedicated ordered relational resources.

3. Prohibited-data definitions
   Dedicated server-managed detector metadata.

4. Storage locations
   Operational metadata for persistence, archive, indexing,
   evidence, and analytics locations.

5. Data-rule collection
   Collection-level versioning for transactional reordering.

Security boundary:

These tables store policy definitions and aggregate posture
metadata only. They must never contain raw matched passwords,
tokens, private keys, recovery codes, connection strings, or
regulated field values.
"""

from __future__ import annotations

import uuid
from datetime import UTC
from datetime import datetime

from sqlalchemy import BigInteger
from sqlalchemy import Boolean
from sqlalchemy import CheckConstraint
from sqlalchemy import DateTime
from sqlalchemy import Index
from sqlalchemy import Integer
from sqlalchemy import String
from sqlalchemy import Text
from sqlalchemy import UniqueConstraint
from sqlalchemy.dialects.postgresql import ARRAY
from sqlalchemy.dialects.postgresql import UUID
from sqlalchemy.orm import Mapped
from sqlalchemy.orm import mapped_column

from src.database.base import Base


# ============================================================
# Data Handling Rule
# ============================================================


class DataHandlingRuleModel(Base):
    """
    Ordered field-level data handling rule.

    Rules are evaluated by ascending priority. Priority values
    normally use increments of 10 to leave insertion space
    between neighboring rules.

    Optimistic concurrency uses the version column.
    """

    __tablename__ = "data_handling_rules"

    __table_args__ = (
        UniqueConstraint(
            "tenant_id",
            "id",
            name=(
                "uq_data_handling_rules_"
                "tenant_id"
            ),
        ),

        UniqueConstraint(
            "tenant_id",
            "priority",
            name=(
                "uq_data_handling_rules_"
                "tenant_priority"
            ),
        ),

        CheckConstraint(
            "version > 0",
            name=(
                "ck_data_handling_rules_"
                "version_positive"
            ),
        ),

        CheckConstraint(
            "priority >= 0",
            name=(
                "ck_data_handling_rules_"
                "priority_nonnegative"
            ),
        ),

        CheckConstraint(
            "match_count_24h >= 0",
            name=(
                "ck_data_handling_rules_"
                "matches_nonnegative"
            ),
        ),

        CheckConstraint(
            "blocked_count_24h >= 0",
            name=(
                "ck_data_handling_rules_"
                "blocked_nonnegative"
            ),
        ),

        Index(
            "ix_data_handling_rules_tenant",
            "tenant_id",
        ),

        Index(
            "ix_data_handling_rules_tenant_priority",
            "tenant_id",
            "priority",
        ),

        Index(
            "ix_data_handling_rules_tenant_enabled",
            "tenant_id",
            "enabled",
        ),

        Index(
            "ix_data_handling_rules_classification",
            "tenant_id",
            "classification",
        ),

        Index(
            "ix_data_handling_rules_treatment",
            "tenant_id",
            "treatment",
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
    # State and Ordering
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

    priority: Mapped[int] = mapped_column(
        Integer,
        nullable=False,
    )


    # --------------------------------------------------------
    # Classification and Treatment
    # --------------------------------------------------------

    classification: Mapped[str] = mapped_column(
        String(30),
        nullable=False,
    )

    treatment: Mapped[str] = mapped_column(
        String(30),
        nullable=False,
    )

    scopes: Mapped[
        list[str]
    ] = mapped_column(
        ARRAY(
            String(30)
        ),
        nullable=False,
        default=list,
    )

    effect: Mapped[str] = mapped_column(
        String(30),
        nullable=False,
        default="future-data",
    )


    # --------------------------------------------------------
    # Matching / Detector Metadata
    # --------------------------------------------------------

    field_pattern: Mapped[
        str | None
    ] = mapped_column(
        String(1000),
        nullable=True,
    )

    data_type: Mapped[
        str | None
    ] = mapped_column(
        String(100),
        nullable=True,
    )

    detector_type: Mapped[str] = mapped_column(
        String(50),
        nullable=False,
        default="none",
    )

    detector_expression: Mapped[
        str | None
    ] = mapped_column(
        Text,
        nullable=True,
    )


    # --------------------------------------------------------
    # Aggregate Evidence
    # --------------------------------------------------------

    match_count_24h: Mapped[int] = mapped_column(
        BigInteger,
        nullable=False,
        default=0,
    )

    blocked_count_24h: Mapped[int] = mapped_column(
        BigInteger,
        nullable=False,
        default=0,
    )


    # --------------------------------------------------------
    # Management State
    # --------------------------------------------------------

    mandatory: Mapped[bool] = mapped_column(
        Boolean,
        nullable=False,
        default=False,
    )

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


    def __repr__(self) -> str:
        return (
            "<DataHandlingRuleModel("
            f"id={self.id!s}, "
            f"tenant_id={self.tenant_id!s}, "
            f"priority={self.priority}, "
            f"classification={self.classification!r}, "
            f"treatment={self.treatment!r}, "
            f"version={self.version}"
            ")>"
        )


# ============================================================
# Data Rule Collection
# ============================================================


class DataRuleCollectionModel(Base):
    """
    Collection-level version for data-rule ordering.

    Individual rule versions protect edits to one rule.

    This collection version protects reorder operations that
    update the relative position of multiple rules.
    """

    __tablename__ = "data_rule_collections"

    __table_args__ = (
        CheckConstraint(
            "version > 0",
            name=(
                "ck_data_rule_collections_"
                "version_positive"
            ),
        ),

        Index(
            "ix_data_rule_collections_tenant",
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


    def __repr__(self) -> str:
        return (
            "<DataRuleCollectionModel("
            f"tenant_id={self.tenant_id!s}, "
            f"version={self.version}"
            ")>"
        )


# ============================================================
# Prohibited Data Definition
# ============================================================


class ProhibitedDataDefinitionModel(Base):
    """
    Server-managed prohibited-data detector metadata.

    detector_expression describes the detector configuration.
    It must never contain an actual matched secret value.

    Mandatory definitions cannot be disabled or weakened by an
    ordinary tenant Settings request.
    """

    __tablename__ = (
        "prohibited_data_definitions"
    )

    __table_args__ = (
        UniqueConstraint(
            "tenant_id",
            "id",
            name=(
                "uq_prohibited_data_definitions_"
                "tenant_id"
            ),
        ),

        UniqueConstraint(
            "tenant_id",
            "name",
            name=(
                "uq_prohibited_data_definitions_"
                "tenant_name"
            ),
        ),

        CheckConstraint(
            "version > 0",
            name=(
                "ck_prohibited_data_definitions_"
                "version_positive"
            ),
        ),

        Index(
            "ix_prohibited_data_definitions_tenant",
            "tenant_id",
        ),

        Index(
            "ix_prohibited_data_definitions_type",
            "tenant_id",
            "type",
        ),

        Index(
            "ix_prohibited_data_definitions_enabled",
            "tenant_id",
            "enabled",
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

    type: Mapped[str] = mapped_column(
        String(50),
        nullable=False,
    )

    description: Mapped[
        str | None
    ] = mapped_column(
        Text,
        nullable=True,
    )


    # --------------------------------------------------------
    # Detector
    # --------------------------------------------------------

    detector_type: Mapped[str] = mapped_column(
        String(50),
        nullable=False,
    )

    detector_expression: Mapped[
        str | None
    ] = mapped_column(
        Text,
        nullable=True,
    )

    treatment: Mapped[str] = mapped_column(
        String(30),
        nullable=False,
        default="block",
    )


    # --------------------------------------------------------
    # Protection State
    # --------------------------------------------------------

    enabled: Mapped[bool] = mapped_column(
        Boolean,
        nullable=False,
        default=True,
    )

    mandatory: Mapped[bool] = mapped_column(
        Boolean,
        nullable=False,
        default=False,
    )

    managed: Mapped[bool] = mapped_column(
        Boolean,
        nullable=False,
        default=True,
    )

    read_only: Mapped[bool] = mapped_column(
        Boolean,
        nullable=False,
        default=True,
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


    def __repr__(self) -> str:
        return (
            "<ProhibitedDataDefinitionModel("
            f"id={self.id!s}, "
            f"tenant_id={self.tenant_id!s}, "
            f"type={self.type!r}, "
            f"mandatory={self.mandatory}, "
            f"version={self.version}"
            ")>"
        )


# ============================================================
# Data Storage Location
# ============================================================


class DataStorageLocationModel(Base):
    """
    Operational metadata for an OSHA data location.

    The authoritative storage service remains responsible for
    actual encryption, retention, residency, indexing, and
    immutability enforcement.
    """

    __tablename__ = "data_storage_locations"

    __table_args__ = (
        UniqueConstraint(
            "tenant_id",
            "id",
            name=(
                "uq_data_storage_locations_"
                "tenant_id"
            ),
        ),

        UniqueConstraint(
            "tenant_id",
            "name",
            name=(
                "uq_data_storage_locations_"
                "tenant_name"
            ),
        ),

        CheckConstraint(
            (
                "retention_days IS NULL "
                "OR retention_days > 0"
            ),
            name=(
                "ck_data_storage_locations_"
                "retention_positive"
            ),
        ),

        CheckConstraint(
            "version > 0",
            name=(
                "ck_data_storage_locations_"
                "version_positive"
            ),
        ),

        Index(
            "ix_data_storage_locations_tenant",
            "tenant_id",
        ),

        Index(
            "ix_data_storage_locations_tenant_type",
            "tenant_id",
            "type",
        ),

        Index(
            "ix_data_storage_locations_tenant_state",
            "tenant_id",
            "state",
        ),

        Index(
            "ix_data_storage_locations_region",
            "tenant_id",
            "region",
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

    type: Mapped[str] = mapped_column(
        String(50),
        nullable=False,
    )

    state: Mapped[str] = mapped_column(
        String(30),
        nullable=False,
        default="unknown",
    )


    # --------------------------------------------------------
    # Provider / Residency
    # --------------------------------------------------------

    provider: Mapped[
        str | None
    ] = mapped_column(
        String(150),
        nullable=True,
    )

    region: Mapped[
        str | None
    ] = mapped_column(
        String(100),
        nullable=True,
    )

    jurisdiction: Mapped[
        str | None
    ] = mapped_column(
        String(160),
        nullable=True,
    )

    data_residency: Mapped[
        str | None
    ] = mapped_column(
        String(160),
        nullable=True,
    )


    # --------------------------------------------------------
    # Storage Posture
    # --------------------------------------------------------

    retention_days: Mapped[
        int | None
    ] = mapped_column(
        Integer,
        nullable=True,
    )

    encrypted_at_rest: Mapped[
        bool | None
    ] = mapped_column(
        Boolean,
        nullable=True,
    )

    customer_managed_key: Mapped[
        bool | None
    ] = mapped_column(
        Boolean,
        nullable=True,
    )

    indexed: Mapped[
        bool | None
    ] = mapped_column(
        Boolean,
        nullable=True,
    )

    immutable: Mapped[
        bool | None
    ] = mapped_column(
        Boolean,
        nullable=True,
    )

    managed: Mapped[bool] = mapped_column(
        Boolean,
        nullable=False,
        default=True,
    )

    read_only: Mapped[bool] = mapped_column(
        Boolean,
        nullable=False,
        default=True,
    )

    last_verified_at: Mapped[
        datetime | None
    ] = mapped_column(
        DateTime(timezone=True),
        nullable=True,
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


    def __repr__(self) -> str:
        return (
            "<DataStorageLocationModel("
            f"id={self.id!s}, "
            f"tenant_id={self.tenant_id!s}, "
            f"type={self.type!r}, "
            f"state={self.state!r}, "
            f"version={self.version}"
            ")>"
        )
