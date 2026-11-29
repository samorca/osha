"""
Persistence repository for document-backed OSHA Settings.

Responsibilities:

- tenant-scoped settings lookup
- namespace lookup
- initial document creation
- optimistic-concurrency updates
- current-version lookup

This layer deliberately does NOT:

- perform authorization
- perform Pydantic/domain validation
- write audit events
- commit transactions

The service layer owns the complete transaction so the
settings mutation and its audit/outbox record can commit or
roll back together.
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import UTC
from datetime import datetime
from typing import Any
from uuid import UUID

from sqlalchemy import select
from sqlalchemy import update
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.exc import IntegrityError

from .exceptions import SettingsNotFoundError
from .exceptions import SettingsVersionConflictError
from .models import SettingsDocumentModel


# ============================================================
# Repository Domain Record
# ============================================================


@dataclass(frozen=True, slots=True)
class SettingsDocument:
    """
    Persistence-neutral representation of one versioned
    Settings document.
    """

    id: UUID

    tenant_id: UUID

    namespace: str

    version: int

    document: dict[str, Any]

    updated_at: datetime

    updated_by: UUID


# ============================================================
# Repository
# ============================================================


class SettingsRepository:
    """
    Repository for settings_documents.

    Every query MUST include tenant_id.

    Never provide an unrestricted get-by-id method for this
    table unless it also requires tenant_id. This protects the
    tenant isolation boundary at the persistence layer.
    """

    def __init__(
        self,
        session: AsyncSession,
    ) -> None:
        self._session = session


    # ========================================================
    # Read
    # ========================================================

    async def get(
        self,
        *,
        tenant_id: UUID,
        namespace: str,
    ) -> SettingsDocument | None:
        """
        Return a Settings document for one tenant/namespace.

        Returns None when the document does not yet exist.
        """

        statement = (
            select(
                SettingsDocumentModel
            )
            .where(
                SettingsDocumentModel.tenant_id
                == tenant_id,
                SettingsDocumentModel.namespace
                == namespace,
            )
            .limit(1)
        )


        result = await self._session.execute(
            statement
        )

        model = result.scalar_one_or_none()


        if model is None:
            return None


        return self._to_document(
            model
        )


    async def get_current_version(
        self,
        *,
        tenant_id: UUID,
        namespace: str,
    ) -> int | None:
        """
        Return only the current Settings version.

        This is useful when constructing a conflict response
        after a conditional update affects zero rows.
        """

        statement = (
            select(
                SettingsDocumentModel.version
            )
            .where(
                SettingsDocumentModel.tenant_id
                == tenant_id,
                SettingsDocumentModel.namespace
                == namespace,
            )
            .limit(1)
        )


        result = await self._session.execute(
            statement
        )


        version = result.scalar_one_or_none()


        if version is None:
            return None


        return int(version)


    # ========================================================
    # Create
    # ========================================================

    async def create(
        self,
        *,
        tenant_id: UUID,
        namespace: str,
        document: dict[str, Any],
        actor_id: UUID,
    ) -> SettingsDocument:
        """
        Create version 1 of a Settings document.

        The database unique constraint on:

            tenant_id + namespace

        prevents multiple documents for the same namespace.

        The caller should normally use get_or_create() rather
        than calling create() directly.
        """

        model = SettingsDocumentModel(
            tenant_id=tenant_id,
            namespace=namespace,
            version=1,
            document=dict(document),
            updated_at=datetime.now(
                UTC
            ),
            updated_by=actor_id,
        )


        self._session.add(
            model
        )

        await self._session.flush()


        return self._to_document(
            model
        )


    async def get_or_create(
        self,
        *,
        tenant_id: UUID,
        namespace: str,
        defaults: dict[str, Any],
        actor_id: UUID,
    ) -> SettingsDocument:
        """
        Return an existing document or initialize version 1.

        A PostgreSQL advisory lock or INSERT ... ON CONFLICT
        strategy is preferable under very high initialization
        concurrency. For normal application startup and first
        namespace access, the unique constraint remains the
        final protection against duplicates.

        The service transaction remains responsible for
        commit/rollback.
        """

        existing = await self.get(
            tenant_id=tenant_id,
            namespace=namespace,
        )
        if existing is not None:
            return existing

        model = SettingsDocumentModel(
            tenant_id=tenant_id,
            namespace=namespace,
            version=1,
            document=dict(defaults),
            updated_at=datetime.now(UTC),
            updated_by=actor_id,
        )

        try:
            async with self._session.begin_nested():
                self._session.add(model)
                await self._session.flush()
        except IntegrityError:
            existing = await self.get(
                tenant_id=tenant_id,
                namespace=namespace,
            )
            if existing is None:
                raise
            return existing

        return self._to_document(model)

    async def update(
        self,
        *,
        tenant_id: UUID,
        namespace: str,
        expected_version: int,
        document: dict[str, Any],
        actor_id: UUID,
    ) -> SettingsDocument:
        statement = (
            update(SettingsDocumentModel)
            .where(
                SettingsDocumentModel.tenant_id == tenant_id,
                SettingsDocumentModel.namespace == namespace,
                SettingsDocumentModel.version == expected_version,
            )
            .values(
                version=SettingsDocumentModel.version + 1,
                document=dict(document),
                updated_at=datetime.now(UTC),
                updated_by=actor_id,
            )
            .returning(SettingsDocumentModel)
        )
        result = await self._session.execute(statement)
        model = result.scalar_one_or_none()

        if model is None:
            current_version = await self.get_current_version(
                tenant_id=tenant_id,
                namespace=namespace,
            )
            if current_version is None:
                raise SettingsNotFoundError(namespace)
            raise SettingsVersionConflictError(
                namespace,
                expected_version,
                current_version,
            )

        return self._to_document(model)

    @staticmethod
    def _to_document(model: SettingsDocumentModel) -> SettingsDocument:
        return SettingsDocument(
            id=model.id,
            tenant_id=model.tenant_id,
            namespace=model.namespace,
            version=model.version,
            document=dict(model.document),
            updated_at=model.updated_at,
            updated_by=model.updated_by,
        )
