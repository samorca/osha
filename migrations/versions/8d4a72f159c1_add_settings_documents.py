"""add tenant-scoped Settings documents

Revision ID: 8d4a72f159c1
Revises: 31ab1e104f48
Create Date: 2026-11-28 23:45:00
"""

from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa
from sqlalchemy.dialects import postgresql


revision: str = "8d4a72f159c1"
down_revision: Union[str, Sequence[str], None] = "31ab1e104f48"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    op.create_table(
        "settings_documents",
        sa.Column("id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("tenant_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("namespace", sa.String(length=100), nullable=False),
        sa.Column("version", sa.BigInteger(), nullable=False),
        sa.Column(
            "document",
            postgresql.JSONB(astext_type=sa.Text()),
            nullable=False,
        ),
        sa.Column(
            "updated_at",
            sa.DateTime(timezone=True),
            nullable=False,
        ),
        sa.Column(
            "updated_by",
            postgresql.UUID(as_uuid=True),
            nullable=False,
        ),
        sa.CheckConstraint(
            "version > 0",
            name=op.f("ck_settings_documents_version_positive"),
        ),
        sa.CheckConstraint(
            "jsonb_typeof(document) = 'object'",
            name=op.f("ck_settings_documents_document_object"),
        ),
        sa.PrimaryKeyConstraint(
            "id",
            name=op.f("pk_settings_documents"),
        ),
        sa.UniqueConstraint(
            "tenant_id",
            "namespace",
            name=op.f("uq_settings_documents_tenant_namespace"),
        ),
    )
    op.create_index(
        "ix_settings_documents_tenant",
        "settings_documents",
        ["tenant_id"],
    )
    op.create_index(
        "ix_settings_documents_namespace",
        "settings_documents",
        ["namespace"],
    )


def downgrade() -> None:
    op.drop_index(
        "ix_settings_documents_namespace",
        table_name="settings_documents",
    )
    op.drop_index(
        "ix_settings_documents_tenant",
        table_name="settings_documents",
    )
    op.drop_table("settings_documents")
