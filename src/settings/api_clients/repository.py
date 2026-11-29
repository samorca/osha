"""
Persistence repository for OSHA API clients.

Responsibilities:

- tenant-scoped API client lookup
- paginated client listing
- API client creation
- optimistic-concurrency metadata updates
- scope assignment and replacement
- credential metadata creation and lifecycle changes
- client enable, disable, and revocation state
- usage counters and last-used metadata
- aggregate client posture

This repository deliberately does NOT:

- perform authorization
- generate raw credentials
- verify submitted credentials
- return raw credential values
- validate the server-owned scope catalog
- write audit events
- commit transactions

The API Client service owns transaction boundaries.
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
from ..exceptions import SettingsOperationNotAllowedError
from ..exceptions import SettingsVersionConflictError

from .models import ApiClientCredentialModel
from .models import ApiClientModel
from .models import ApiClientScopeModel


# ============================================================
# Repository Records
# ============================================================


@dataclass(frozen=True, slots=True)
class ApiClientScopeRecord:
    """Persistence-neutral API client scope."""

    id: UUID
    tenant_id: UUID
    client_id: UUID

    scope_id: str
    name: str
    description: str | None

    access: str
    risk: str

    granted: bool
    required: bool

    created_at: datetime
    updated_at: datetime


@dataclass(frozen=True, slots=True)
class ApiClientCredentialRecord:
    """
    Persistence-neutral credential metadata.

    secret_hash is retained internally because authentication
    services need it for verification. Browser-facing schema
    conversion must never expose it.
    """

    id: UUID
    tenant_id: UUID
    client_id: UUID

    type: str
    state: str

    secret_prefix: str | None
    secret_hash: str | None
    fingerprint: str | None

    version: int

    created_at: datetime
    created_by: UUID

    expires_at: datetime | None
    last_used_at: datetime | None

    revoked_at: datetime | None
    revoked_by: UUID | None

    rotation_overlap_ends_at: datetime | None

    managed: bool


@dataclass(frozen=True, slots=True)
class ApiClientRecordData:
    """Persistence-neutral API client resource."""

    id: UUID
    tenant_id: UUID

    name: str
    description: str | None

    type: str
    state: str

    owner: str | None
    owner_team: str | None

    environment: str | None
    audience: str | None

    requests_per_minute: int
    requests_per_hour: int
    burst: int
    concurrent_requests: int

    requests_24h: int
    denied_24h: int

    last_used_at: datetime | None

    rotation_required: bool

    managed: bool
    read_only: bool

    version: int

    created_at: datetime
    created_by: UUID

    updated_at: datetime
    updated_by: UUID

    scopes: tuple[
        ApiClientScopeRecord,
        ...,
    ]

    credentials: tuple[
        ApiClientCredentialRecord,
        ...,
    ]


@dataclass(frozen=True, slots=True)
class ApiClientPage:
    """Paginated API client result."""

    items: tuple[
        ApiClientRecordData,
        ...,
    ]

    limit: int
    offset: int
    total: int


@dataclass(frozen=True, slots=True)
class ApiClientPosture:
    """Aggregate API client posture."""

    active_clients: int
    disabled_clients: int
    revoked_clients: int
    rotation_required: int
    requests_24h: int
    denied_24h: int


# ============================================================
# Repository
# ============================================================


class ApiClientRepository:
    """
    Persistence repository for API clients.

    Every public resource operation requires tenant_id.
    """

    def __init__(
        self,
        session: AsyncSession,
    ) -> None:
        self._session = session


    # ========================================================
    # Client Read
    # ========================================================

    async def get_client(
        self,
        *,
        tenant_id: UUID,
        client_id: UUID,
    ) -> ApiClientRecordData | None:
        """Return one tenant-scoped API client."""

        statement = (
            select(
                ApiClientModel
            )
            .options(
                selectinload(
                    ApiClientModel.scopes
                ),
                selectinload(
                    ApiClientModel.credentials
                ),
            )
            .where(
                ApiClientModel.tenant_id
                == tenant_id,

                ApiClientModel.id
                == client_id,
            )
            .limit(1)
        )

        result = await self._session.execute(
            statement
        )

        model = result.scalar_one_or_none()

        if model is None:
            return None

        return self._to_client_record(
            model
        )


    async def require_client(
        self,
        *,
        tenant_id: UUID,
        client_id: UUID,
    ) -> ApiClientRecordData:
        """Return a client or raise a not-found error."""

        client = await self.get_client(
            tenant_id=tenant_id,
            client_id=client_id,
        )

        if client is None:
            raise SettingsNotFoundError(
                namespace=(
                    f"api-client:{client_id}"
                )
            )

        return client


    async def get_client_for_update(
        self,
        *,
        tenant_id: UUID,
        client_id: UUID,
    ) -> ApiClientRecordData | None:
        """
        Return a client while acquiring a row-level lock.

        Use this for credential rotation and revocation where
        several state transitions depend on one stable client
        version.
        """

        statement = (
            select(
                ApiClientModel
            )
            .options(
                selectinload(
                    ApiClientModel.scopes
                ),
                selectinload(
                    ApiClientModel.credentials
                ),
            )
            .where(
                ApiClientModel.tenant_id
                == tenant_id,

                ApiClientModel.id
                == client_id,
            )
            .with_for_update()
        )

        result = await self._session.execute(
            statement
        )

        model = result.scalar_one_or_none()

        if model is None:
            return None

        return self._to_client_record(
            model
        )


    # ========================================================
    # Client List
    # ========================================================

    async def list_clients(
        self,
        *,
        tenant_id: UUID,
        limit: int = 50,
        offset: int = 0,
        state: str | None = None,
        client_type: str | None = None,
        environment: str | None = None,
    ) -> ApiClientPage:
        """List tenant-scoped API clients."""

        predicates = [
            ApiClientModel.tenant_id
            == tenant_id,
        ]

        if state is not None:
            predicates.append(
                ApiClientModel.state
                == state
            )

        if client_type is not None:
            predicates.append(
                ApiClientModel.type
                == client_type
            )

        if environment is not None:
            predicates.append(
                ApiClientModel.environment
                == environment
            )

        count_statement = (
            select(
                func.count(
                    ApiClientModel.id
                )
            )
            .where(
                *predicates
            )
        )

        count_result = (
            await self._session.execute(
                count_statement
            )
        )

        total = int(
            count_result.scalar_one()
        )

        statement = (
            select(
                ApiClientModel
            )
            .options(
                selectinload(
                    ApiClientModel.scopes
                ),
                selectinload(
                    ApiClientModel.credentials
                ),
            )
            .where(
                *predicates
            )
            .order_by(
                ApiClientModel.name.asc(),
                ApiClientModel.id.asc(),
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

        return ApiClientPage(
            items=tuple(
                self._to_client_record(
                    model
                )
                for model in models
            ),
            limit=limit,
            offset=offset,
            total=total,
        )


    # ========================================================
    # Client Create
    # ========================================================

    async def create_client(
        self,
        *,
        client_id: UUID,
        tenant_id: UUID,
        actor_id: UUID,
        name: str,
        description: str | None,
        client_type: str,
        state: str,
        owner: str | None,
        owner_team: str | None,
        environment: str | None,
        audience: str | None,
        requests_per_minute: int,
        requests_per_hour: int,
        burst: int,
        concurrent_requests: int,
        scopes: list[
            dict[str, Any]
        ],
        managed: bool = False,
        read_only: bool = False,
    ) -> ApiClientRecordData:
        """Create an API client and its initial scope set."""

        now = datetime.now(
            UTC
        )

        model = ApiClientModel(
            id=client_id,
            tenant_id=tenant_id,
            name=name,
            description=description,
            type=client_type,
            state=state,
            owner=owner,
            owner_team=owner_team,
            environment=environment,
            audience=audience,
            requests_per_minute=(
                requests_per_minute
            ),
            requests_per_hour=(
                requests_per_hour
            ),
            burst=burst,
            concurrent_requests=(
                concurrent_requests
            ),
            requests_24h=0,
            denied_24h=0,
            rotation_required=False,
            managed=managed,
            read_only=read_only,
            version=1,
            created_at=now,
            created_by=actor_id,
            updated_at=now,
            updated_by=actor_id,
        )

        self._session.add(
            model
        )

        await self._session.flush()

        await self.replace_scopes(
            tenant_id=tenant_id,
            client_id=client_id,
            scopes=scopes,
        )

        return await self.require_client(
            tenant_id=tenant_id,
            client_id=client_id,
        )


    # ========================================================
    # Client Metadata Update
    # ========================================================

    async def update_client(
        self,
        *,
        tenant_id: UUID,
        client_id: UUID,
        expected_version: int,
        actor_id: UUID,
        values: dict[str, Any],
        scopes: list[
            dict[str, Any]
        ] | None = None,
    ) -> ApiClientRecordData:
        """
        Update editable client metadata and optionally replace
        its complete scope set.
        """

        current = await self.require_client(
            tenant_id=tenant_id,
            client_id=client_id,
        )

        self._require_editable(
            current,
            operation="api-client.update",
        )

        allowed = {
            "name",
            "description",
            "owner",
            "owner_team",
            "environment",
            "audience",
            "requests_per_minute",
            "requests_per_hour",
            "burst",
            "concurrent_requests",
        }

        update_values = {
            key: value
            for key, value in values.items()
            if key in allowed
        }

        if scopes is None and not update_values:
            return current

        update_values.update(
            {
                "version":
                    ApiClientModel.version
                    + 1,

                "updated_at":
                    datetime.now(
                        UTC
                    ),

                "updated_by":
                    actor_id,
            }
        )

        await self._versioned_client_update(
            tenant_id=tenant_id,
            client_id=client_id,
            expected_version=expected_version,
            values=update_values,
        )

        if scopes is not None:
            await self.replace_scopes(
                tenant_id=tenant_id,
                client_id=client_id,
                scopes=scopes,
            )

        return await self.require_client(
            tenant_id=tenant_id,
            client_id=client_id,
        )


    # ========================================================
    # Scope Persistence
    # ========================================================

    async def replace_scopes(
        self,
        *,
        tenant_id: UUID,
        client_id: UUID,
        scopes: list[
            dict[str, Any]
        ],
    ) -> None:
        """
        Replace the complete assigned scope set.

        Scope definitions must already have been validated
        against the server-owned scope catalog.
        """

        await self._session.execute(
            delete(
                ApiClientScopeModel
            )
            .where(
                ApiClientScopeModel.tenant_id
                == tenant_id,

                ApiClientScopeModel.client_id
                == client_id,
            )
        )

        now = datetime.now(
            UTC
        )

        for scope in scopes:
            model = ApiClientScopeModel(
                tenant_id=tenant_id,
                client_id=client_id,
                scope_id=scope["scope_id"],
                name=scope["name"],
                description=scope.get(
                    "description"
                ),
                access=scope["access"],
                risk=scope["risk"],
                granted=bool(
                    scope.get(
                        "granted",
                        True,
                    )
                ),
                required=bool(
                    scope.get(
                        "required",
                        False,
                    )
                ),
                created_at=now,
                updated_at=now,
            )

            self._session.add(
                model
            )

        await self._session.flush()


    # ========================================================
    # Credential Read
    # ========================================================

    async def get_credential(
        self,
        *,
        tenant_id: UUID,
        credential_id: UUID,
    ) -> ApiClientCredentialRecord | None:
        """
        Return credential verification metadata.

        This internal repository method includes secret_hash.
        Never serialize its record to an API response.
        """

        statement = (
            select(
                ApiClientCredentialModel
            )
            .where(
                ApiClientCredentialModel.tenant_id
                == tenant_id,

                ApiClientCredentialModel.id
                == credential_id,
            )
            .limit(1)
        )

        result = await self._session.execute(
            statement
        )

        model = result.scalar_one_or_none()

        if model is None:
            return None

        return self._to_credential_record(
            model
        )


    async def get_credential_by_prefix(
        self,
        *,
        tenant_id: UUID,
        prefix: str,
    ) -> ApiClientCredentialRecord | None:
        """
        Find a credential using its public, non-secret prefix.

        The authentication layer then verifies the secret
        portion against secret_hash.
        """

        statement = (
            select(
                ApiClientCredentialModel
            )
            .where(
                ApiClientCredentialModel.tenant_id
                == tenant_id,

                ApiClientCredentialModel.secret_prefix
                == prefix,
            )
            .limit(1)
        )

        result = await self._session.execute(
            statement
        )

        model = result.scalar_one_or_none()

        if model is None:
            return None

        return self._to_credential_record(
            model
        )


    async def list_client_credentials(
        self,
        *,
        tenant_id: UUID,
        client_id: UUID,
    ) -> tuple[
        ApiClientCredentialRecord,
        ...,
    ]:
        """Return credential records for one client."""

        statement = (
            select(
                ApiClientCredentialModel
            )
            .where(
                ApiClientCredentialModel.tenant_id
                == tenant_id,

                ApiClientCredentialModel.client_id
                == client_id,
            )
            .order_by(
                ApiClientCredentialModel.created_at.desc(),
                ApiClientCredentialModel.id.desc(),
            )
        )

        result = await self._session.execute(
            statement
        )

        return tuple(
            self._to_credential_record(
                model
            )
            for model
            in result.scalars().all()
        )


    # ========================================================
    # Credential Create
    # ========================================================

    async def create_credential(
        self,
        *,
        credential_id: UUID,
        tenant_id: UUID,
        client_id: UUID,
        actor_id: UUID,
        credential_type: str,
        state: str,
        secret_prefix: str | None,
        secret_hash: str | None,
        fingerprint: str | None,
        expires_at: datetime | None,
        rotation_overlap_ends_at:
            datetime | None = None,
        managed: bool = False,
    ) -> ApiClientCredentialRecord:
        """
        Persist credential verification and lifecycle metadata.

        secret_hash must be a one-way verifier. Never pass the
        raw credential value to this method.
        """

        await self.require_client(
            tenant_id=tenant_id,
            client_id=client_id,
        )

        now = datetime.now(
            UTC
        )

        model = ApiClientCredentialModel(
            id=credential_id,
            tenant_id=tenant_id,
            client_id=client_id,
            type=credential_type,
            state=state,
            secret_prefix=secret_prefix,
            secret_hash=secret_hash,
            fingerprint=fingerprint,
            version=1,
            created_at=now,
            created_by=actor_id,
            expires_at=expires_at,
            last_used_at=None,
            revoked_at=None,
            revoked_by=None,
            rotation_overlap_ends_at=(
                rotation_overlap_ends_at
            ),
            managed=managed,
        )

        self._session.add(
            model
        )

        await self._session.flush()

        record = await self.get_credential(
            tenant_id=tenant_id,
            credential_id=credential_id,
        )

        if record is None:
            raise RuntimeError(
                "API credential was created but could not "
                "be reloaded."
            )

        return record


    # ========================================================
    # Credential Lifecycle
    # ========================================================

    async def mark_credentials_rotating(
        self,
        *,
        tenant_id: UUID,
        client_id: UUID,
        overlap_ends_at: datetime,
    ) -> int:
        """
        Mark current reusable credentials as rotating.

        Returns the number of affected rows.
        """

        statement = (
            update(
                ApiClientCredentialModel
            )
            .where(
                ApiClientCredentialModel.tenant_id
                == tenant_id,

                ApiClientCredentialModel.client_id
                == client_id,

                ApiClientCredentialModel.state.in_(
                    [
                        "current",
                        "expiring",
                    ]
                ),
            )
            .values(
                state="rotating",
                rotation_overlap_ends_at=(
                    overlap_ends_at
                ),
            )
        )

        result = await self._session.execute(
            statement
        )

        return int(
            result.rowcount or 0
        )


    async def revoke_client_credentials(
        self,
        *,
        tenant_id: UUID,
        client_id: UUID,
        actor_id: UUID,
        revoked_at: datetime | None = None,
    ) -> int:
        """
        Revoke all non-revoked credentials for a client.

        Returns the number of affected credentials.
        """

        timestamp = (
            revoked_at
            or datetime.now(
                UTC
            )
        )

        statement = (
            update(
                ApiClientCredentialModel
            )
            .where(
                ApiClientCredentialModel.tenant_id
                == tenant_id,

                ApiClientCredentialModel.client_id
                == client_id,

                ApiClientCredentialModel.state
                != "revoked",
            )
            .values(
                state="revoked",
                revoked_at=timestamp,
                revoked_by=actor_id,
                rotation_overlap_ends_at=None,
            )
        )

        result = await self._session.execute(
            statement
        )

        return int(
            result.rowcount or 0
        )


    async def revoke_credential(
        self,
        *,
        tenant_id: UUID,
        credential_id: UUID,
        actor_id: UUID,
    ) -> ApiClientCredentialRecord:
        """Revoke one credential."""

        timestamp = datetime.now(
            UTC
        )

        statement = (
            update(
                ApiClientCredentialModel
            )
            .where(
                ApiClientCredentialModel.tenant_id
                == tenant_id,

                ApiClientCredentialModel.id
                == credential_id,

                ApiClientCredentialModel.state
                != "revoked",
            )
            .values(
                state="revoked",
                revoked_at=timestamp,
                revoked_by=actor_id,
                rotation_overlap_ends_at=None,
            )
            .returning(
                ApiClientCredentialModel.id
            )
        )

        result = await self._session.execute(
            statement
        )

        updated_id = result.scalar_one_or_none()

        if updated_id is None:
            existing = await self.get_credential(
                tenant_id=tenant_id,
                credential_id=credential_id,
            )

            if existing is None:
                raise SettingsNotFoundError(
                    namespace=(
                        f"api-client-credential:"
                        f"{credential_id}"
                    )
                )

            raise SettingsOperationNotAllowedError(
                operation=(
                    "api-client.credential.revoke"
                ),
                reason=(
                    "The API client credential is already "
                    "revoked."
                ),
            )

        record = await self.get_credential(
            tenant_id=tenant_id,
            credential_id=credential_id,
        )

        if record is None:
            raise RuntimeError(
                "Revoked credential could not be reloaded."
            )

        return record


    async def mark_credential_used(
        self,
        *,
        tenant_id: UUID,
        credential_id: UUID,
        used_at: datetime | None = None,
    ) -> None:
        """
        Update credential/client last-used metadata.

        Authentication code may call this after successful
        verification. Consider buffering or asynchronously
        aggregating high-volume updates in production.
        """

        timestamp = (
            used_at
            or datetime.now(
                UTC
            )
        )

        credential_statement = (
            update(
                ApiClientCredentialModel
            )
            .where(
                ApiClientCredentialModel.tenant_id
                == tenant_id,

                ApiClientCredentialModel.id
                == credential_id,
            )
            .values(
                last_used_at=timestamp,
            )
            .returning(
                ApiClientCredentialModel.client_id
            )
        )

        result = await self._session.execute(
            credential_statement
        )

        client_id = result.scalar_one_or_none()

        if client_id is None:
            return

        await self._session.execute(
            update(
                ApiClientModel
            )
            .where(
                ApiClientModel.tenant_id
                == tenant_id,

                ApiClientModel.id
                == client_id,
            )
            .values(
                last_used_at=timestamp,
            )
        )


    # ========================================================
    # Client State
    # ========================================================

    async def set_client_state(
        self,
        *,
        tenant_id: UUID,
        client_id: UUID,
        expected_version: int,
        actor_id: UUID,
        state: str,
    ) -> ApiClientRecordData:
        """Set active, disabled, or revoked client state."""

        current = await self.require_client(
            tenant_id=tenant_id,
            client_id=client_id,
        )

        self._require_editable(
            current,
            operation=(
                "api-client.state.update"
            ),
        )

        return await self._versioned_client_update(
            tenant_id=tenant_id,
            client_id=client_id,
            expected_version=expected_version,
            values={
                "state":
                    state,

                "version":
                    ApiClientModel.version
                    + 1,

                "updated_at":
                    datetime.now(
                        UTC
                    ),

                "updated_by":
                    actor_id,
            },
        )


    async def mark_rotation_required(
        self,
        *,
        tenant_id: UUID,
        client_id: UUID,
        required: bool,
        actor_id: UUID,
    ) -> ApiClientRecordData:
        """
        Set the client rotation-required posture.

        This operational mutation increments the client
        version so stale administrative drafts are rejected.
        """

        statement = (
            update(
                ApiClientModel
            )
            .where(
                ApiClientModel.tenant_id
                == tenant_id,

                ApiClientModel.id
                == client_id,
            )
            .values(
                rotation_required=required,
                version=(
                    ApiClientModel.version
                    + 1
                ),
                updated_at=datetime.now(
                    UTC
                ),
                updated_by=actor_id,
            )
            .returning(
                ApiClientModel.id
            )
        )

        result = await self._session.execute(
            statement
        )

        updated_id = result.scalar_one_or_none()

        if updated_id is None:
            raise SettingsNotFoundError(
                namespace=(
                    f"api-client:{client_id}"
                )
            )

        return await self.require_client(
            tenant_id=tenant_id,
            client_id=client_id,
        )


    # ========================================================
    # Usage Counters
    # ========================================================

    async def increment_usage(
        self,
        *,
        tenant_id: UUID,
        client_id: UUID,
        requests: int = 1,
        denied: int = 0,
        used_at: datetime | None = None,
    ) -> None:
        """
        Increment aggregate API usage counters.

        High-volume deployments should move this to buffered
        metrics storage rather than writing every request.
        """

        if requests < 0:
            raise ValueError(
                "requests must not be negative."
            )

        if denied < 0:
            raise ValueError(
                "denied must not be negative."
            )

        if not requests and not denied:
            return

        values: dict[str, Any] = {
            "requests_24h":
                ApiClientModel.requests_24h
                + requests,

            "denied_24h":
                ApiClientModel.denied_24h
                + denied,
        }

        if used_at is not None:
            values["last_used_at"] = (
                used_at
            )

        await self._session.execute(
            update(
                ApiClientModel
            )
            .where(
                ApiClientModel.tenant_id
                == tenant_id,

                ApiClientModel.id
                == client_id,
            )
            .values(
                **values
            )
        )


    # ========================================================
    # Summary
    # ========================================================

    async def get_posture(
        self,
        *,
        tenant_id: UUID,
    ) -> ApiClientPosture:
        """Return aggregate API client posture."""

        active_statement = select(
            func.count(
                ApiClientModel.id
            )
        ).where(
            ApiClientModel.tenant_id
            == tenant_id,

            ApiClientModel.state
            == "active",
        )

        disabled_statement = select(
            func.count(
                ApiClientModel.id
            )
        ).where(
            ApiClientModel.tenant_id
            == tenant_id,

            ApiClientModel.state
            == "disabled",
        )

        revoked_statement = select(
            func.count(
                ApiClientModel.id
            )
        ).where(
            ApiClientModel.tenant_id
            == tenant_id,

            ApiClientModel.state
            == "revoked",
        )

        rotation_statement = select(
            func.count(
                ApiClientModel.id
            )
        ).where(
            ApiClientModel.tenant_id
            == tenant_id,

            ApiClientModel.rotation_required
            .is_(True),
        )

        request_statement = select(
            func.coalesce(
                func.sum(
                    ApiClientModel.requests_24h
                ),
                0,
            )
        ).where(
            ApiClientModel.tenant_id
            == tenant_id
        )

        denied_statement = select(
            func.coalesce(
                func.sum(
                    ApiClientModel.denied_24h
                ),
                0,
            )
        ).where(
            ApiClientModel.tenant_id
            == tenant_id
        )

        active = (
            await self._session.execute(
                active_statement
            )
        ).scalar_one()

        disabled = (
            await self._session.execute(
                disabled_statement
            )
        ).scalar_one()

        revoked = (
            await self._session.execute(
                revoked_statement
            )
        ).scalar_one()

        rotation = (
            await self._session.execute(
                rotation_statement
            )
        ).scalar_one()

        requests = (
            await self._session.execute(
                request_statement
            )
        ).scalar_one()

        denied = (
            await self._session.execute(
                denied_statement
            )
        ).scalar_one()

        return ApiClientPosture(
            active_clients=int(
                active
            ),
            disabled_clients=int(
                disabled
            ),
            revoked_clients=int(
                revoked
            ),
            rotation_required=int(
                rotation
            ),
            requests_24h=int(
                requests
            ),
            denied_24h=int(
                denied
            ),
        )


    # ========================================================
    # Versioned Client Update
    # ========================================================

    async def _versioned_client_update(
        self,
        *,
        tenant_id: UUID,
        client_id: UUID,
        expected_version: int,
        values: dict[str, Any],
    ) -> ApiClientRecordData:
        """Execute one atomic client version update."""

        statement = (
            update(
                ApiClientModel
            )
            .where(
                ApiClientModel.tenant_id
                == tenant_id,

                ApiClientModel.id
                == client_id,

                ApiClientModel.version
                == expected_version,
            )
            .values(
                **values
            )
            .returning(
                ApiClientModel.id
            )
        )

        result = await self._session.execute(
            statement
        )

        updated_id = result.scalar_one_or_none()

        if updated_id is None:
            current = await self.get_client(
                tenant_id=tenant_id,
                client_id=client_id,
            )

            if current is None:
                raise SettingsNotFoundError(
                    namespace=(
                        f"api-client:{client_id}"
                    )
                )

            raise SettingsVersionConflictError(
                namespace=(
                    f"api-client:{client_id}"
                ),
                expected_version=(
                    expected_version
                ),
                current_version=(
                    current.version
                ),
            )

        return await self.require_client(
            tenant_id=tenant_id,
            client_id=client_id,
        )


    # ========================================================
    # Editability
    # ========================================================

    @staticmethod
    def _require_editable(
        client: ApiClientRecordData,
        *,
        operation: str,
    ) -> None:
        if (
            client.read_only
            or client.managed
        ):
            raise SettingsOperationNotAllowedError(
                operation=operation,
                reason=(
                    "The API client is managed or read-only."
                ),
            )

        if client.state == "revoked":
            raise SettingsOperationNotAllowedError(
                operation=operation,
                reason=(
                    "A revoked API client cannot be modified."
                ),
            )


    # ========================================================
    # Mapping
    # ========================================================

    @staticmethod
    def _to_scope_record(
        model: ApiClientScopeModel,
    ) -> ApiClientScopeRecord:
        return ApiClientScopeRecord(
            id=model.id,
            tenant_id=model.tenant_id,
            client_id=model.client_id,
            scope_id=model.scope_id,
            name=model.name,
            description=model.description,
            access=model.access,
            risk=model.risk,
            granted=model.granted,
            required=model.required,
            created_at=model.created_at,
            updated_at=model.updated_at,
        )


    @staticmethod
    def _to_credential_record(
        model: ApiClientCredentialModel,
    ) -> ApiClientCredentialRecord:
        return ApiClientCredentialRecord(
            id=model.id,
            tenant_id=model.tenant_id,
            client_id=model.client_id,
            type=model.type,
            state=model.state,
            secret_prefix=model.secret_prefix,
            secret_hash=model.secret_hash,
            fingerprint=model.fingerprint,
            version=int(
                model.version
            ),
            created_at=model.created_at,
            created_by=model.created_by,
            expires_at=model.expires_at,
            last_used_at=model.last_used_at,
            revoked_at=model.revoked_at,
            revoked_by=model.revoked_by,
            rotation_overlap_ends_at=(
                model.rotation_overlap_ends_at
            ),
            managed=model.managed,
        )


    @classmethod
    def _to_client_record(
        cls,
        model: ApiClientModel,
    ) -> ApiClientRecordData:
        scopes = tuple(
            cls._to_scope_record(
                scope
            )
            for scope in sorted(
                model.scopes,
                key=lambda item: (
                    item.scope_id
                ),
            )
        )

        credentials = tuple(
            cls._to_credential_record(
                credential
            )
            for credential in sorted(
                model.credentials,
                key=lambda item: (
                    item.created_at,
                    str(item.id),
                ),
                reverse=True,
            )
        )

        return ApiClientRecordData(
            id=model.id,
            tenant_id=model.tenant_id,

            name=model.name,
            description=model.description,

            type=model.type,
            state=model.state,

            owner=model.owner,
            owner_team=model.owner_team,

            environment=model.environment,
            audience=model.audience,

            requests_per_minute=(
                model.requests_per_minute
            ),

            requests_per_hour=(
                model.requests_per_hour
            ),

            burst=model.burst,

            concurrent_requests=(
                model.concurrent_requests
            ),

            requests_24h=int(
                model.requests_24h
            ),

            denied_24h=int(
                model.denied_24h
            ),

            last_used_at=model.last_used_at,

            rotation_required=(
                model.rotation_required
            ),

            managed=model.managed,
            read_only=model.read_only,

            version=int(
                model.version
            ),

            created_at=model.created_at,
            created_by=model.created_by,

            updated_at=model.updated_at,
            updated_by=model.updated_by,

            scopes=scopes,
            credentials=credentials,
        )
