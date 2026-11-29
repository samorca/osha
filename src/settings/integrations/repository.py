"""
Persistence repository for OSHA integration connections.

Responsibilities:

- tenant-scoped connection lookup
- paginated connection listing
- connection creation
- optimistic-concurrency updates
- synchronization state updates
- credential metadata updates
- permission persistence
- disconnect state persistence

This repository deliberately does NOT:

- perform authorization
- validate provider capabilities
- store plaintext credentials
- resolve credentials from a vault
- initiate provider synchronization
- write audit events
- commit transactions

The IntegrationSettingsService owns transaction boundaries.
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import UTC
from datetime import datetime
from typing import Any
from uuid import UUID

from sqlalchemy import delete
from sqlalchemy import func
from sqlalchemy import select
from sqlalchemy import update
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.orm import selectinload

from ..exceptions import SettingsNotFoundError
from ..exceptions import SettingsVersionConflictError
from .models import IntegrationConnectionModel
from .models import IntegrationPermissionModel


# ============================================================
# Repository Records
# ============================================================


@dataclass(frozen=True, slots=True)
class IntegrationPermissionRecord:
    """Persistence-neutral integration permission record."""

    id: UUID
    tenant_id: UUID
    connection_id: UUID

    permission_id: str
    label: str
    description: str | None
    mode: str

    required: bool
    granted: bool | None

    created_at: datetime
    updated_at: datetime


@dataclass(frozen=True, slots=True)
class IntegrationConnectionRecord:
    """Persistence-neutral configured integration record."""

    id: UUID
    tenant_id: UUID

    provider_id: str
    display_name: str
    description: str | None
    category: str

    state: str
    sync_state: str

    environment: str | None
    region: str | None

    account_name: str | None
    account_id: str | None

    tenant_reference: str | None
    organization_reference: str | None
    subscription_id: str | None
    project_id: str | None

    credential_reference: str | None
    credential_state: str
    credential_version: str | None
    credential_fingerprint: str | None
    credential_created_at: datetime | None
    credential_updated_at: datetime | None
    credential_expires_at: datetime | None
    credential_managed: bool

    resources_discovered: int
    findings_imported: int
    events_imported: int

    last_sync_at: datetime | None
    last_successful_sync_at: datetime | None
    next_sync_at: datetime | None
    last_error: str | None

    managed: bool
    read_only: bool

    version: int

    connected_at: datetime | None

    created_at: datetime
    created_by: UUID

    updated_at: datetime
    updated_by: UUID

    permissions: tuple[
        IntegrationPermissionRecord,
        ...,
    ]


@dataclass(frozen=True, slots=True)
class IntegrationConnectionPage:
    """Paginated integration repository result."""

    items: tuple[
        IntegrationConnectionRecord,
        ...,
    ]

    limit: int
    offset: int
    total: int


# ============================================================
# Repository
# ============================================================


class IntegrationRepository:
    """
    Persistence repository for Integration connections.

    Every public resource operation requires tenant_id.

    There is intentionally no unrestricted:

        get(connection_id)

    method because tenant scoping is part of the persistence
    security boundary.
    """

    def __init__(
        self,
        session: AsyncSession,
    ) -> None:
        self._session = session


    # ========================================================
    # Get
    # ========================================================

    async def get(
        self,
        *,
        tenant_id: UUID,
        connection_id: UUID,
    ) -> IntegrationConnectionRecord | None:
        """Return one tenant-scoped integration connection."""

        statement = (
            select(
                IntegrationConnectionModel
            )
            .options(
                selectinload(
                    IntegrationConnectionModel.permissions
                )
            )
            .where(
                IntegrationConnectionModel.tenant_id
                == tenant_id,

                IntegrationConnectionModel.id
                == connection_id,
            )
            .limit(1)
        )


        result = await self._session.execute(
            statement
        )

        model = result.scalar_one_or_none()


        if model is None:
            return None


        return self._to_connection_record(
            model
        )


    async def require(
        self,
        *,
        tenant_id: UUID,
        connection_id: UUID,
    ) -> IntegrationConnectionRecord:
        """
        Return a connection or raise SettingsNotFoundError.
        """

        connection = await self.get(
            tenant_id=tenant_id,
            connection_id=connection_id,
        )


        if connection is None:
            raise SettingsNotFoundError(
                namespace=(
                    f"integration:{connection_id}"
                )
            )


        return connection


    async def get_for_update(
        self,
        *,
        tenant_id: UUID,
        connection_id: UUID,
    ) -> IntegrationConnectionRecord | None:
        """
        Acquire a row-level lock for multi-step mutations.

        Use this where a stable state is needed before
        interacting with an external credential service or
        preparing a destructive mutation.
        """

        statement = (
            select(
                IntegrationConnectionModel
            )
            .options(
                selectinload(
                    IntegrationConnectionModel.permissions
                )
            )
            .where(
                IntegrationConnectionModel.tenant_id
                == tenant_id,

                IntegrationConnectionModel.id
                == connection_id,
            )
            .with_for_update()
        )


        result = await self._session.execute(
            statement
        )

        model = result.scalar_one_or_none()


        if model is None:
            return None


        return self._to_connection_record(
            model
        )


    # ========================================================
    # List
    # ========================================================

    async def list(
        self,
        *,
        tenant_id: UUID,
        limit: int = 50,
        offset: int = 0,
        provider_id: str | None = None,
        state: str | None = None,
    ) -> IntegrationConnectionPage:
        """List tenant-scoped connections with pagination."""

        predicates = [
            IntegrationConnectionModel.tenant_id
            == tenant_id,
        ]


        if provider_id is not None:
            predicates.append(
                IntegrationConnectionModel.provider_id
                == provider_id
            )


        if state is not None:
            predicates.append(
                IntegrationConnectionModel.state
                == state
            )


        count_statement = (
            select(
                func.count(
                    IntegrationConnectionModel.id
                )
            )
            .where(
                *predicates
            )
        )


        total_result = (
            await self._session.execute(
                count_statement
            )
        )

        total = int(
            total_result.scalar_one()
        )


        statement = (
            select(
                IntegrationConnectionModel
            )
            .options(
                selectinload(
                    IntegrationConnectionModel.permissions
                )
            )
            .where(
                *predicates
            )
            .order_by(
                IntegrationConnectionModel.display_name.asc(),
                IntegrationConnectionModel.id.asc(),
            )
            .limit(limit)
            .offset(offset)
        )


        result = await self._session.execute(
            statement
        )

        models = (
            result.scalars()
            .unique()
            .all()
        )


        return IntegrationConnectionPage(
            items=tuple(
                self._to_connection_record(
                    model
                )
                for model in models
            ),
            limit=limit,
            offset=offset,
            total=total,
        )


    # ========================================================
    # Provider Connection Count
    # ========================================================

    async def count_for_provider(
        self,
        *,
        tenant_id: UUID,
        provider_id: str,
        include_disconnected: bool = False,
    ) -> int:
        """
        Count configured connections for a provider.

        Used to enforce providers that allow only one active
        connection per tenant.
        """

        predicates = [
            IntegrationConnectionModel.tenant_id
            == tenant_id,

            IntegrationConnectionModel.provider_id
            == provider_id,
        ]


        if not include_disconnected:
            predicates.append(
                IntegrationConnectionModel.state
                != "disconnected"
            )


        statement = (
            select(
                func.count(
                    IntegrationConnectionModel.id
                )
            )
            .where(
                *predicates
            )
        )


        result = await self._session.execute(
            statement
        )


        return int(
            result.scalar_one()
        )


    # ========================================================
    # Create
    # ========================================================

    async def create(
        self,
        *,
        tenant_id: UUID,
        actor_id: UUID,
        provider_id: str,
        display_name: str,
        description: str | None,
        category: str,
        state: str,
        sync_state: str,
        environment: str | None = None,
        region: str | None = None,
        account_name: str | None = None,
        account_id: str | None = None,
        tenant_reference: str | None = None,
        organization_reference: str | None = None,
        subscription_id: str | None = None,
        project_id: str | None = None,
        credential_reference: str | None = None,
        credential_state: str = "missing",
        credential_version: str | None = None,
        credential_fingerprint: str | None = None,
        credential_created_at: datetime | None = None,
        credential_updated_at: datetime | None = None,
        credential_expires_at: datetime | None = None,
        credential_managed: bool = False,
        managed: bool = False,
        read_only: bool = False,
        permissions: list[
            dict[str, Any]
        ] | None = None,
    ) -> IntegrationConnectionRecord:
        """
        Create one integration connection.

        credential_reference points to the external credential
        store. It must not contain the secret itself.
        """

        now = datetime.now(
            UTC
        )


        model = IntegrationConnectionModel(
            tenant_id=tenant_id,
            provider_id=provider_id,
            display_name=display_name,
            description=description,
            category=category,
            state=state,
            sync_state=sync_state,
            environment=environment,
            region=region,
            account_name=account_name,
            account_id=account_id,
            tenant_reference=tenant_reference,
            organization_reference=(
                organization_reference
            ),
            subscription_id=subscription_id,
            project_id=project_id,
            credential_reference=(
                credential_reference
            ),
            credential_state=(
                credential_state
            ),
            credential_version=(
                credential_version
            ),
            credential_fingerprint=(
                credential_fingerprint
            ),
            credential_created_at=(
                credential_created_at
            ),
            credential_updated_at=(
                credential_updated_at
            ),
            credential_expires_at=(
                credential_expires_at
            ),
            credential_managed=(
                credential_managed
            ),
            resources_discovered=0,
            findings_imported=0,
            events_imported=0,
            managed=managed,
            read_only=read_only,
            version=1,
            connected_at=now,
            created_at=now,
            created_by=actor_id,
            updated_at=now,
            updated_by=actor_id,
        )


        self._session.add(
            model
        )

        await self._session.flush()


        if permissions:
            await self.replace_permissions(
                tenant_id=tenant_id,
                connection_id=model.id,
                permissions=permissions,
            )


        await self._session.flush()


        record = await self.get(
            tenant_id=tenant_id,
            connection_id=model.id,
        )


        if record is None:
            raise RuntimeError(
                "Integration connection was created but "
                "could not be reloaded."
            )


        return record


    # ========================================================
    # Metadata Update
    # ========================================================

    async def update_metadata(
        self,
        *,
        tenant_id: UUID,
        connection_id: UUID,
        expected_version: int,
        actor_id: UUID,
        values: dict[str, Any],
    ) -> IntegrationConnectionRecord:
        """
        Update editable connection metadata using optimistic
        concurrency.

        The service must whitelist values before calling this
        method. This repository applies its own defensive
        whitelist as a second boundary.
        """

        allowed = {
            "display_name",
            "environment",
            "region",
            "account_name",
            "account_id",
            "tenant_reference",
            "organization_reference",
            "subscription_id",
            "project_id",
        }


        update_values = {
            key: value
            for key, value in values.items()
            if key in allowed
        }


        if not update_values:
            return await self.require(
                tenant_id=tenant_id,
                connection_id=connection_id,
            )


        update_values.update(
            {
                "version":
                    IntegrationConnectionModel.version
                    + 1,

                "updated_at":
                    datetime.now(
                        UTC
                    ),

                "updated_by":
                    actor_id,
            }
        )


        return await self._versioned_update(
            tenant_id=tenant_id,
            connection_id=connection_id,
            expected_version=expected_version,
            values=update_values,
        )


    # ========================================================
    # Credential Metadata
    # ========================================================

    async def update_credential_metadata(
        self,
        *,
        tenant_id: UUID,
        connection_id: UUID,
        expected_version: int,
        actor_id: UUID,
        reference: str | None,
        state: str,
        version: str | None,
        fingerprint: str | None,
        created_at: datetime | None,
        updated_at: datetime | None,
        expires_at: datetime | None,
        managed: bool,
    ) -> IntegrationConnectionRecord:
        """
        Persist credential lifecycle metadata.

        `reference` must be the secure-store reference, never
        the plaintext credential.
        """

        values = {
            "credential_reference":
                reference,

            "credential_state":
                state,

            "credential_version":
                version,

            "credential_fingerprint":
                fingerprint,

            "credential_created_at":
                created_at,

            "credential_updated_at":
                updated_at,

            "credential_expires_at":
                expires_at,

            "credential_managed":
                managed,

            "version":
                IntegrationConnectionModel.version
                + 1,

            "updated_at":
                datetime.now(
                    UTC
                ),

            "updated_by":
                actor_id,
        }


        return await self._versioned_update(
            tenant_id=tenant_id,
            connection_id=connection_id,
            expected_version=expected_version,
            values=values,
        )


    # ========================================================
    # Sync State
    # ========================================================

    async def update_sync_state(
        self,
        *,
        tenant_id: UUID,
        connection_id: UUID,
        actor_id: UUID,
        sync_state: str,
        state: str | None = None,
        last_sync_at: datetime | None = None,
        last_successful_sync_at: datetime | None = None,
        next_sync_at: datetime | None = None,
        last_error: str | None = None,
        resources_discovered: int | None = None,
        findings_imported: int | None = None,
        events_imported: int | None = None,
    ) -> IntegrationConnectionRecord:
        """
        Update connector execution state.

        Worker/system sync updates deliberately do not require
        an operator-provided expected version because they are
        operational telemetry. They still increment version so
        stale administrative updates are detected.
        """

        values: dict[str, Any] = {
            "sync_state":
                sync_state,

            "version":
                IntegrationConnectionModel.version
                + 1,

            "updated_at":
                datetime.now(
                    UTC
                ),

            "updated_by":
                actor_id,
        }


        optional_values = {
            "state":
                state,

            "last_sync_at":
                last_sync_at,

            "last_successful_sync_at":
                last_successful_sync_at,

            "next_sync_at":
                next_sync_at,

            "last_error":
                last_error,

            "resources_discovered":
                resources_discovered,

            "findings_imported":
                findings_imported,

            "events_imported":
                events_imported,
        }


        for key, value in (
            optional_values.items()
        ):
            if value is not None:
                values[key] = value


        statement = (
            update(
                IntegrationConnectionModel
            )
            .where(
                IntegrationConnectionModel.tenant_id
                == tenant_id,

                IntegrationConnectionModel.id
                == connection_id,
            )
            .values(
                **values
            )
            .returning(
                IntegrationConnectionModel.id
            )
        )


        result = await self._session.execute(
            statement
        )

        updated_id = (
            result.scalar_one_or_none()
        )


        if updated_id is None:
            raise SettingsNotFoundError(
                namespace=(
                    f"integration:{connection_id}"
                )
            )


        return await self.require(
            tenant_id=tenant_id,
            connection_id=connection_id,
        )


    # ========================================================
    # Disconnect
    # ========================================================

    async def disconnect(
        self,
        *,
        tenant_id: UUID,
        connection_id: UUID,
        expected_version: int,
        actor_id: UUID,
        credential_state: str,
    ) -> IntegrationConnectionRecord:
        """
        Mark a connection disconnected after the service has
        completed the required credential/session revocation.

        The secure-store operation is handled by the service,
        not this repository.
        """

        now = datetime.now(
            UTC
        )


        values = {
            "state":
                "disconnected",

            "sync_state":
                "idle",

            "credential_state":
                credential_state,

            "next_sync_at":
                None,

            "version":
                IntegrationConnectionModel.version
                + 1,

            "updated_at":
                now,

            "updated_by":
                actor_id,
        }


        return await self._versioned_update(
            tenant_id=tenant_id,
            connection_id=connection_id,
            expected_version=expected_version,
            values=values,
        )


    # ========================================================
    # Permission Persistence
    # ========================================================

    async def replace_permissions(
        self,
        *,
        tenant_id: UUID,
        connection_id: UUID,
        permissions: list[
            dict[str, Any]
        ],
    ) -> None:
        """
        Replace the persisted permission posture atomically
        within the caller's transaction.

        The provider/service layer must validate the
        permission definitions before calling this method.
        """

        delete_statement = (
            delete(
                IntegrationPermissionModel
            )
            .where(
                IntegrationPermissionModel.tenant_id
                == tenant_id,

                IntegrationPermissionModel.connection_id
                == connection_id,
            )
        )


        await self._session.execute(
            delete_statement
        )


        now = datetime.now(
            UTC
        )


        for permission in permissions:
            model = (
                IntegrationPermissionModel(
                    tenant_id=tenant_id,
                    connection_id=(
                        connection_id
                    ),
                    permission_id=(
                        permission[
                            "permission_id"
                        ]
                    ),
                    label=(
                        permission[
                            "label"
                        ]
                    ),
                    description=(
                        permission.get(
                            "description"
                        )
                    ),
                    mode=(
                        permission[
                            "mode"
                        ]
                    ),
                    required=bool(
                        permission.get(
                            "required",
                            False,
                        )
                    ),
                    granted=(
                        permission.get(
                            "granted"
                        )
                    ),
                    created_at=now,
                    updated_at=now,
                )
            )


            self._session.add(
                model
            )


        await self._session.flush()


    # ========================================================
    # Versioned Update Helper
    # ========================================================

    async def _versioned_update(
        self,
        *,
        tenant_id: UUID,
        connection_id: UUID,
        expected_version: int,
        values: dict[str, Any],
    ) -> IntegrationConnectionRecord:
        """Execute an atomic version-constrained update."""

        statement = (
            update(
                IntegrationConnectionModel
            )
            .where(
                IntegrationConnectionModel.tenant_id
                == tenant_id,

                IntegrationConnectionModel.id
                == connection_id,

                IntegrationConnectionModel.version
                == expected_version,
            )
            .values(
                **values
            )
            .returning(
                IntegrationConnectionModel.id
            )
        )


        result = await self._session.execute(
            statement
        )

        updated_id = (
            result.scalar_one_or_none()
        )


        if updated_id is None:
            current = await self.get(
                tenant_id=tenant_id,
                connection_id=connection_id,
            )


            if current is None:
                raise SettingsNotFoundError(
                    namespace=(
                        f"integration:{connection_id}"
                    )
                )


            raise SettingsVersionConflictError(
                namespace=(
                    f"integration:{connection_id}"
                ),
                expected_version=(
                    expected_version
                ),
                current_version=(
                    current.version
                ),
            )


        return await self.require(
            tenant_id=tenant_id,
            connection_id=connection_id,
        )


    # ========================================================
    # Model Mapping
    # ========================================================

    @staticmethod
    def _to_permission_record(
        model: IntegrationPermissionModel,
    ) -> IntegrationPermissionRecord:
        return IntegrationPermissionRecord(
            id=model.id,
            tenant_id=model.tenant_id,
            connection_id=model.connection_id,
            permission_id=model.permission_id,
            label=model.label,
            description=model.description,
            mode=model.mode,
            required=model.required,
            granted=model.granted,
            created_at=model.created_at,
            updated_at=model.updated_at,
        )


    @classmethod
    def _to_connection_record(
        cls,
        model: IntegrationConnectionModel,
    ) -> IntegrationConnectionRecord:
        return IntegrationConnectionRecord(
            id=model.id,
            tenant_id=model.tenant_id,

            provider_id=model.provider_id,
            display_name=model.display_name,
            description=model.description,
            category=model.category,

            state=model.state,
            sync_state=model.sync_state,

            environment=model.environment,
            region=model.region,

            account_name=model.account_name,
            account_id=model.account_id,

            tenant_reference=(
                model.tenant_reference
            ),

            organization_reference=(
                model.organization_reference
            ),

            subscription_id=(
                model.subscription_id
            ),

            project_id=model.project_id,

            credential_reference=(
                model.credential_reference
            ),

            credential_state=(
                model.credential_state
            ),

            credential_version=(
                model.credential_version
            ),

            credential_fingerprint=(
                model.credential_fingerprint
            ),

            credential_created_at=(
                model.credential_created_at
            ),

            credential_updated_at=(
                model.credential_updated_at
            ),

            credential_expires_at=(
                model.credential_expires_at
            ),

            credential_managed=(
                model.credential_managed
            ),

            resources_discovered=int(
                model.resources_discovered
            ),

            findings_imported=int(
                model.findings_imported
            ),

            events_imported=int(
                model.events_imported
            ),

            last_sync_at=model.last_sync_at,

            last_successful_sync_at=(
                model.last_successful_sync_at
            ),

            next_sync_at=model.next_sync_at,
            last_error=model.last_error,

            managed=model.managed,
            read_only=model.read_only,

            version=int(
                model.version
            ),

            connected_at=model.connected_at,

            created_at=model.created_at,
            created_by=model.created_by,

            updated_at=model.updated_at,
            updated_by=model.updated_by,

            permissions=tuple(
                cls._to_permission_record(
                    permission
                )
                for permission
                in model.permissions
            ),
        )
