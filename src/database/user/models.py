"""
SQLAlchemy models for OSHA users and organization membership.

These tables establish the durable identity boundary used by:

- native authentication
- OAuth / OIDC
- sessions
- JWT principals
- authorization
- Settings
- API audit attribution

Important design rules:

- UUIDs are authoritative identifiers.
- Email is not a primary identity key.
- Users do not directly own one tenant_id.
- Organization membership establishes tenant context.
- Authentication credentials are stored separately.
- Password hashes do NOT belong in the users table.
"""

from __future__ import annotations

import uuid
from datetime import UTC
from datetime import datetime

from sqlalchemy import Boolean
from sqlalchemy import CheckConstraint
from sqlalchemy import DateTime
from sqlalchemy import ForeignKey
from sqlalchemy import Index
from sqlalchemy import Integer
from sqlalchemy import String
from sqlalchemy import UniqueConstraint

from sqlalchemy.dialects.postgresql import UUID

from sqlalchemy.orm import Mapped
from sqlalchemy.orm import mapped_column
from sqlalchemy.orm import relationship

from src.database.base import Base

from .enums import MembershipStatus
from .enums import OrganizationStatus
from .enums import UserStatus


# ============================================================
# User
# ============================================================


class UserModel(Base):
    """
    Internal OSHA user identity.

    A user represents a person/account globally inside OSHA.

    Tenant and organization access is established through
    OrganizationMembershipModel rather than a tenant_id column
    directly on this model.
    """

    __tablename__ = "users"

    __table_args__ = (
        UniqueConstraint(
            "normalized_username",
            name="uq_users_normalized_username",
        ),

        CheckConstraint(
            "failed_login_count >= 0",
            name="failed_login_count_nonnegative",
        ),

        CheckConstraint(
            "version > 0",
            name="version_positive",
        ),

        Index(
            "ix_users_status",
            "status",
        ),

        Index(
            "ix_users_last_authenticated",
            "last_authenticated_at",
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

    username: Mapped[str] = mapped_column(
        String(100),
        nullable=False,
    )

    normalized_username: Mapped[str] = mapped_column(
        String(100),
        nullable=False,
    )

    display_name: Mapped[str] = mapped_column(
        String(200),
        nullable=False,
    )


    # --------------------------------------------------------
    # Account State
    # --------------------------------------------------------

    status: Mapped[str] = mapped_column(
        String(30),
        nullable=False,
        default=UserStatus.PENDING.value,
    )

    email_verified: Mapped[bool] = mapped_column(
        Boolean,
        nullable=False,
        default=False,
    )

    locale: Mapped[str] = mapped_column(
        String(20),
        nullable=False,
        default="en-US",
    )

    time_zone: Mapped[str] = mapped_column(
        String(100),
        nullable=False,
        default="UTC",
    )


    # --------------------------------------------------------
    # Authentication Security State
    # --------------------------------------------------------

    failed_login_count: Mapped[int] = mapped_column(
        Integer,
        nullable=False,
        default=0,
    )

    locked_until: Mapped[
        datetime | None
    ] = mapped_column(
        DateTime(timezone=True),
        nullable=True,
    )

    last_authenticated_at: Mapped[
        datetime | None
    ] = mapped_column(
        DateTime(timezone=True),
        nullable=True,
    )


    # --------------------------------------------------------
    # Concurrency / Audit
    # --------------------------------------------------------

    version: Mapped[int] = mapped_column(
        nullable=False,
        default=1,
    )

    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        nullable=False,
        default=lambda: datetime.now(UTC),
    )

    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        nullable=False,
        default=lambda: datetime.now(UTC),
    )


    # --------------------------------------------------------
    # Relationships
    # --------------------------------------------------------

    emails: Mapped[
        list["UserEmailModel"]
    ] = relationship(
        back_populates="user",
        cascade="all, delete-orphan",
        passive_deletes=True,
        lazy="selectin",
    )

    memberships: Mapped[
        list["OrganizationMembershipModel"]
    ] = relationship(
        back_populates="user",
        cascade="all, delete-orphan",
        passive_deletes=True,
        lazy="selectin",
    )


# ============================================================
# User Email
# ============================================================


class UserEmailModel(Base):
    """
    Email address belonging to an OSHA user.

    normalized_email is used for uniqueness and authentication
    lookup.

    Verification workflow belongs to src/identity/, not here.
    """

    __tablename__ = "user_emails"

    __table_args__ = (
        UniqueConstraint(
            "normalized_email",
            name="uq_user_emails_normalized_email",
        ),

        Index(
            "ix_user_emails_user",
            "user_id",
        ),

        Index(
            "ix_user_emails_primary",
            "user_id",
            "is_primary",
        ),
    )


    id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True),
        primary_key=True,
        default=uuid.uuid4,
        nullable=False,
    )

    user_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True),
        ForeignKey(
            "users.id",
            ondelete="CASCADE",
        ),
        nullable=False,
    )

    email: Mapped[str] = mapped_column(
        String(320),
        nullable=False,
    )

    normalized_email: Mapped[str] = mapped_column(
        String(320),
        nullable=False,
    )

    is_primary: Mapped[bool] = mapped_column(
        Boolean,
        nullable=False,
        default=False,
    )

    verified: Mapped[bool] = mapped_column(
        Boolean,
        nullable=False,
        default=False,
    )

    verified_at: Mapped[
        datetime | None
    ] = mapped_column(
        DateTime(timezone=True),
        nullable=True,
    )

    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        nullable=False,
        default=lambda: datetime.now(UTC),
    )

    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        nullable=False,
        default=lambda: datetime.now(UTC),
    )


    user: Mapped[
        UserModel
    ] = relationship(
        back_populates="emails",
    )


# ============================================================
# Organization
# ============================================================


class OrganizationModel(Base):
    """
    OSHA tenant / organization boundary.

    If your application later distinguishes billing tenant from
    organization, add a separate TenantModel and connect the
    organization to it rather than changing user identity.
    """

    __tablename__ = "organizations"

    __table_args__ = (
        UniqueConstraint(
            "slug",
            name="uq_organizations_slug",
        ),

        CheckConstraint(
            "version > 0",
            name="version_positive",
        ),

        Index(
            "ix_organizations_status",
            "status",
        ),
    )


    id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True),
        primary_key=True,
        default=uuid.uuid4,
        nullable=False,
    )

    name: Mapped[str] = mapped_column(
        String(200),
        nullable=False,
    )

    slug: Mapped[str] = mapped_column(
        String(100),
        nullable=False,
    )

    status: Mapped[str] = mapped_column(
        String(30),
        nullable=False,
        default=OrganizationStatus.ACTIVE.value,
    )

    version: Mapped[int] = mapped_column(
        nullable=False,
        default=1,
    )

    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        nullable=False,
        default=lambda: datetime.now(UTC),
    )

    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        nullable=False,
        default=lambda: datetime.now(UTC),
    )


    memberships: Mapped[
        list["OrganizationMembershipModel"]
    ] = relationship(
        back_populates="organization",
        cascade="all, delete-orphan",
        passive_deletes=True,
        lazy="selectin",
    )


# ============================================================
# Organization Membership
# ============================================================


class OrganizationMembershipModel(Base):
    """
    Connects a user to an organization.

    Authorization roles attach to this membership rather than
    directly to UserModel.

    This allows:

        User Alice
            Organization A -> administrator
            Organization B -> viewer
    """

    __tablename__ = "organization_memberships"

    __table_args__ = (
        UniqueConstraint(
            "organization_id",
            "user_id",
            name=(
                "uq_organization_memberships_org_user"
            ),
        ),

        CheckConstraint(
            "version > 0",
            name="version_positive",
        ),

        Index(
            "ix_organization_memberships_user",
            "user_id",
        ),

        Index(
            "ix_organization_memberships_org",
            "organization_id",
        ),

        Index(
            "ix_organization_memberships_org_status",
            "organization_id",
            "status",
        ),
    )


    id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True),
        primary_key=True,
        default=uuid.uuid4,
        nullable=False,
    )

    organization_id: Mapped[
        uuid.UUID
    ] = mapped_column(
        UUID(as_uuid=True),
        ForeignKey(
            "organizations.id",
            ondelete="CASCADE",
        ),
        nullable=False,
    )

    user_id: Mapped[
        uuid.UUID
    ] = mapped_column(
        UUID(as_uuid=True),
        ForeignKey(
            "users.id",
            ondelete="CASCADE",
        ),
        nullable=False,
    )

    status: Mapped[str] = mapped_column(
        String(30),
        nullable=False,
        default=MembershipStatus.INVITED.value,
    )

    joined_at: Mapped[
        datetime | None
    ] = mapped_column(
        DateTime(timezone=True),
        nullable=True,
    )

    suspended_at: Mapped[
        datetime | None
    ] = mapped_column(
        DateTime(timezone=True),
        nullable=True,
    )

    version: Mapped[int] = mapped_column(
        nullable=False,
        default=1,
    )

    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        nullable=False,
        default=lambda: datetime.now(UTC),
    )

    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        nullable=False,
        default=lambda: datetime.now(UTC),
    )


    user: Mapped[
        UserModel
    ] = relationship(
        back_populates="memberships",
    )

    organization: Mapped[
        OrganizationModel
    ] = relationship(
        back_populates="memberships",
    )
