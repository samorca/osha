"""
Application service for OSHA integration connections.

Responsibilities:

- list the server-controlled provider catalog
- list and retrieve configured connections
- validate provider availability and connection limits
- store new credential material through a protected store
- persist credential references and metadata only
- update connection metadata with optimistic concurrency
- request synchronization through a job dispatcher
- disconnect integrations safely
- coordinate audit records and database transactions
- perform best-effort compensating credential cleanup

Credential values must never be written to PostgreSQL,
returned in ordinary responses, included in audit payloads,
or emitted through logs and exception messages.
"""

from __future__ import annotations

from collections.abc import Awaitable
from collections.abc import Callable
from dataclasses import dataclass
from datetime import datetime
from typing import Any
from typing import Protocol
from uuid import UUID

from sqlalchemy.ext.asyncio import AsyncSession

from ..exceptions import SettingsOperationNotAllowedError
from ..exceptions import SettingsValidationError
from ..schemas import SettingsPagination
from .providers import DEFAULT_INTEGRATION_PROVIDER_CATALOG
from .providers import IntegrationProviderCatalog
from .providers import ProviderDefinition
from .repository import IntegrationConnectionPage
from .repository import IntegrationConnectionRecord
from .repository import IntegrationRepository
from .schemas import CreateIntegrationConnectionRequest
from .schemas import DisconnectIntegrationResponse
from .schemas import IntegrationConnection
from .schemas import IntegrationConnectionListResponse
from .schemas import IntegrationConnectionResponse
from .schemas import IntegrationCredentialMetadata
from .schemas import IntegrationPermission
from .schemas import IntegrationProviderListResponse
from .schemas import IntegrationSyncRequest
from .schemas import IntegrationSyncResponse
from .schemas import UpdateIntegrationConnectionRequest


# ============================================================
# Credential Store Contracts
# ============================================================


@dataclass(frozen=True, slots=True)
class StoredCredentialMetadata:
    """
    Non-secret metadata returned after storing a credential.

    `reference` identifies protected secret-manager content.
    It must not be a plaintext credential.
    """

    reference: str

    state: str = "configured"

    version: str | None = None

    fingerprint: str | None = None

    created_at: datetime | None = None

    updated_at: datetime | None = None

    expires_at: datetime | None = None

    managed: bool = False


class IntegrationCredentialStore(Protocol):
    """
    Protected credential-store interface.

    Concrete implementations may use:

    - Azure Key Vault
    - AWS Secrets Manager
    - Google Cloud Secret Manager
    - HashiCorp Vault

    Browser-facing routers must never call a credential
    resolution method.
    """

    async def put(
        self,
        *,
        tenant_id: UUID,
        connection_id: UUID,
        provider_id: str,
        value: str,
        actor_id: UUID,
    ) -> StoredCredentialMetadata:
        """Store or replace protected credential material."""
        ...


    async def revoke(
        self,
        *,
        tenant_id: UUID,
        reference: str,
        actor_id: UUID,
    ) -> None:
        """Revoke or deactivate protected credential material."""
        ...


    async def delete(
        self,
        *,
        tenant_id: UUID,
        reference: str,
        actor_id: UUID,
    ) -> None:
        """
        Delete newly created credential material during
        compensating cleanup when persistence fails.
        """
        ...


# ============================================================
# Synchronization Dispatcher Contract
# ============================================================


@dataclass(frozen=True, slots=True)
class IntegrationSyncJob:
    """Metadata returned after queuing integration sync."""

    job_id: UUID | None

    requested_at: datetime


class IntegrationSyncDispatcher(Protocol):
    """Queue integration synchronization outside HTTP work."""

    async def enqueue(
        self,
        *,
        tenant_id: UUID,
        connection_id: UUID,
        provider_id: str,
        force: bool,
        actor_id: UUID,
        correlation_id: str,
    ) -> IntegrationSyncJob:
        """Queue one synchronization job."""
        ...


# ============================================================
# Audit Contract
# ============================================================

AuditWriter = Callable[
    ...,
    Awaitable[None],
]


# ============================================================
# Null Infrastructure Adapters
# ============================================================


class UnconfiguredCredentialStore:
    """
    Fail-closed credential-store adapter.

    This prevents direct-credential providers from appearing
    configured before a real protected store is connected.
    """

    async def put(
        self,
        *,
        tenant_id: UUID,
        connection_id: UUID,
        provider_id: str,
        value: str,
        actor_id: UUID,
    ) -> StoredCredentialMetadata:
        del tenant_id
        del connection_id
        del provider_id
        del value
        del actor_id

        raise SettingsOperationNotAllowedError(
            operation="integration.credential.store",
            reason=(
                "No protected integration credential store "
                "is configured."
            ),
        )


    async def revoke(
        self,
        *,
        tenant_id: UUID,
        reference: str,
        actor_id: UUID,
    ) -> None:
        del tenant_id
        del reference
        del actor_id

        raise SettingsOperationNotAllowedError(
            operation="integration.credential.revoke",
            reason=(
                "No protected integration credential store "
                "is configured."
            ),
        )


    async def delete(
        self,
        *,
        tenant_id: UUID,
        reference: str,
        actor_id: UUID,
    ) -> None:
        del tenant_id
        del reference
        del actor_id

        raise SettingsOperationNotAllowedError(
            operation="integration.credential.delete",
            reason=(
                "No protected integration credential store "
                "is configured."
            ),
        )


class UnconfiguredSyncDispatcher:
    """Fail-closed synchronization dispatcher."""

    async def enqueue(
        self,
        *,
        tenant_id: UUID,
        connection_id: UUID,
        provider_id: str,
        force: bool,
        actor_id: UUID,
        correlation_id: str,
    ) -> IntegrationSyncJob:
        del tenant_id
        del connection_id
        del provider_id
        del force
        del actor_id
        del correlation_id

        raise SettingsOperationNotAllowedError(
            operation="integration.sync",
            reason=(
                "No integration synchronization dispatcher "
                "is configured."
            ),
        )


# ============================================================
# Service
# ============================================================


class IntegrationSettingsService:
    """
    Application service for Integration Settings resources.

    External secret stores and job queues cannot participate
    directly in the PostgreSQL transaction. This service uses
    compensating cleanup where appropriate.
    """

    def __init__(
        self,
        *,
        session: AsyncSession,
        repository: IntegrationRepository,
        provider_catalog: IntegrationProviderCatalog | None = None,
        credential_store: IntegrationCredentialStore | None = None,
        sync_dispatcher: IntegrationSyncDispatcher | None = None,
        audit_writer: AuditWriter | None = None,
    ) -> None:
        self._session = session
        self._repository = repository

        self._provider_catalog = (
            provider_catalog
            or DEFAULT_INTEGRATION_PROVIDER_CATALOG
        )

        self._credential_store = (
            credential_store
            or UnconfiguredCredentialStore()
        )

        self._sync_dispatcher = (
            sync_dispatcher
            or UnconfiguredSyncDispatcher()
        )

        self._audit_writer = audit_writer


    # ========================================================
    # Provider Catalog
    # ========================================================

    async def list_providers(
        self,
        *,
        tenant_id: UUID,
    ) -> IntegrationProviderListResponse:
        """
        Return the server-controlled provider catalog with
        tenant-specific connection counts.
        """

        items = []

        for definition in self._provider_catalog.list_definitions():
            count = await self._repository.count_for_provider(
                tenant_id=tenant_id,
                provider_id=definition.id,
                include_disconnected=False,
            )

            items.append(
                self._provider_catalog.to_schema(
                    definition,
                    connection_count=count,
                )
            )

        return IntegrationProviderListResponse(
            items=items
        )


    # ========================================================
    # Connection Read
    # ========================================================

    async def get_connection(
        self,
        *,
        tenant_id: UUID,
        connection_id: UUID,
    ) -> IntegrationConnectionResponse:
        record = await self._repository.require(
            tenant_id=tenant_id,
            connection_id=connection_id,
        )

        return IntegrationConnectionResponse(
            integration=self._to_schema(record)
        )


    async def list_connections(
        self,
        *,
        tenant_id: UUID,
        limit: int = 50,
        offset: int = 0,
        provider_id: str | None = None,
        state: str | None = None,
    ) -> IntegrationConnectionListResponse:
        """
        Return tenant-scoped configured integrations.
        """

        if limit < 1 or limit > 500:
            raise SettingsValidationError(
                field="limit",
                message="Limit must be between 1 and 500.",
                code="INTEGRATION_LIMIT_INVALID",
            )

        if offset < 0:
            raise SettingsValidationError(
                field="offset",
                message="Offset must not be negative.",
                code="INTEGRATION_OFFSET_INVALID",
            )

        page = await self._repository.list(
            tenant_id=tenant_id,
            limit=limit,
            offset=offset,
            provider_id=provider_id,
            state=state,
        )

        return self._page_to_schema(page)


    # ========================================================
    # Create
    # ========================================================

    async def create_connection(
        self,
        *,
        tenant_id: UUID,
        actor_id: UUID,
        request: CreateIntegrationConnectionRequest,
        correlation_id: str,
    ) -> IntegrationConnectionResponse:
        """
        Create a configured integration.

        Sequence:

            validate provider
            allocate connection ID
            store optional credential
            insert SQL connection and permissions
            write audit/outbox event
            commit

        If SQL persistence fails after credential storage,
        best-effort compensating deletion is attempted.
        """

        provider = self._provider_catalog.require_connectable(
            request.provider_id
        )

        self._provider_catalog.validate_credential_input(
            provider,
            request.credential,
        )

        await self._validate_connection_limit(
            tenant_id=tenant_id,
            provider=provider,
        )

        connection_id = UUID(
            bytes=__import__("os").urandom(16),
            version=4,
        )

        credential_metadata: StoredCredentialMetadata | None = None

        try:
            if request.credential is not None:
                credential_metadata = (
                    await self._credential_store.put(
                        tenant_id=tenant_id,
                        connection_id=connection_id,
                        provider_id=provider.id,
                        value=request.credential,
                        actor_id=actor_id,
                    )
                )

            credential_state = self._initial_credential_state(
                provider=provider,
                metadata=credential_metadata,
            )

            permissions = self._provider_permissions_for_storage(
                provider
            )

            record = await self._repository.create(
                tenant_id=tenant_id,
                actor_id=actor_id,
                provider_id=provider.id,
                display_name=request.display_name,
                description=provider.description,
                category=provider.category,
                state="connecting",
                sync_state="never",
                environment=request.environment,
                region=request.region,
                account_name=request.account_name,
                account_id=request.account_id,
                tenant_reference=request.tenant_reference,
                organization_reference=(
                    request.organization_reference
                ),
                subscription_id=request.subscription_id,
                project_id=request.project_id,
                credential_reference=(
                    credential_metadata.reference
                    if credential_metadata is not None
                    else None
                ),
                credential_state=credential_state,
                credential_version=(
                    credential_metadata.version
                    if credential_metadata is not None
                    else None
                ),
                credential_fingerprint=(
                    credential_metadata.fingerprint
                    if credential_metadata is not None
                    else None
                ),
                credential_created_at=(
                    credential_metadata.created_at
                    if credential_metadata is not None
                    else None
                ),
                credential_updated_at=(
                    credential_metadata.updated_at
                    if credential_metadata is not None
                    else None
                ),
                credential_expires_at=(
                    credential_metadata.expires_at
                    if credential_metadata is not None
                    else None
                ),
                credential_managed=(
                    credential_metadata.managed
                    if credential_metadata is not None
                    else provider.authentication_type
                    in {
                        "managed-identity",
                        "federated-identity",
                    }
                ),
                managed=provider.managed,
                read_only=False,
                permissions=permissions,
            )

            await self._write_audit(
                tenant_id=tenant_id,
                actor_id=actor_id,
                event_type="integration.created",
                resource_id=str(record.id),
                correlation_id=correlation_id,
                payload={
                    "provider_id": provider.id,
                    "connection_id": str(record.id),
                    "environment": request.environment,
                    "region": request.region,
                    "credential_configured": (
                        credential_metadata is not None
                    ),
                },
            )

            await self._session.commit()

            return IntegrationConnectionResponse(
                integration=self._to_schema(record)
            )

        except Exception:
            await self._session.rollback()

            if credential_metadata is not None:
                await self._compensate_credential_delete(
                    tenant_id=tenant_id,
                    reference=credential_metadata.reference,
                    actor_id=actor_id,
                )

            raise


    # ========================================================
    # Update
    # ========================================================

    async def update_connection(
        self,
        *,
        tenant_id: UUID,
        actor_id: UUID,
        connection_id: UUID,
        request: UpdateIntegrationConnectionRequest,
        correlation_id: str,
    ) -> IntegrationConnectionResponse:
        """
        Update connection metadata and optionally replace its
        protected credential.
        """

        existing = await self._repository.require(
            tenant_id=tenant_id,
            connection_id=connection_id,
        )

        self._require_editable(existing)

        provider = self._provider_catalog.require_definition(
            existing.provider_id
        )

        values = self._editable_values(request)

        new_credential: StoredCredentialMetadata | None = None
        old_credential_reference = existing.credential_reference

        try:
            updated = existing

            if values:
                updated = await self._repository.update_metadata(
                    tenant_id=tenant_id,
                    connection_id=connection_id,
                    expected_version=request.expected_version,
                    actor_id=actor_id,
                    values=values,
                )

            if request.credential is not None:
                if not provider.credential_required:
                    raise SettingsValidationError(
                        field="credential",
                        message=(
                            f"Provider '{provider.name}' does not "
                            "accept direct replacement credentials."
                        ),
                        code=(
                            "INTEGRATION_CREDENTIAL_NOT_ACCEPTED"
                        ),
                    )

                new_credential = await self._credential_store.put(
                    tenant_id=tenant_id,
                    connection_id=connection_id,
                    provider_id=provider.id,
                    value=request.credential,
                    actor_id=actor_id,
                )

                updated = (
                    await self._repository.update_credential_metadata(
                        tenant_id=tenant_id,
                        connection_id=connection_id,
                        expected_version=updated.version,
                        actor_id=actor_id,
                        reference=new_credential.reference,
                        state=new_credential.state,
                        version=new_credential.version,
                        fingerprint=new_credential.fingerprint,
                        created_at=new_credential.created_at,
                        updated_at=new_credential.updated_at,
                        expires_at=new_credential.expires_at,
                        managed=new_credential.managed,
                    )
                )

            changed_fields = sorted(
                set(values)
                | (
                    {"credential"}
                    if request.credential is not None
                    else set()
                )
            )

            await self._write_audit(
                tenant_id=tenant_id,
                actor_id=actor_id,
                event_type="integration.updated",
                resource_id=str(connection_id),
                correlation_id=correlation_id,
                payload={
                    "provider_id": existing.provider_id,
                    "previous_version": existing.version,
                    "new_version": updated.version,
                    "changed_fields": changed_fields,
                },
            )

            await self._session.commit()

        except Exception:
            await self._session.rollback()

            if new_credential is not None:
                await self._compensate_credential_delete(
                    tenant_id=tenant_id,
                    reference=new_credential.reference,
                    actor_id=actor_id,
                )

            raise

        if (
            new_credential is not None
            and old_credential_reference is not None
            and old_credential_reference
            != new_credential.reference
        ):
            await self._best_effort_revoke_old_credential(
                tenant_id=tenant_id,
                reference=old_credential_reference,
                actor_id=actor_id,
            )

        return IntegrationConnectionResponse(
            integration=self._to_schema(updated)
        )


    # ========================================================
    # Synchronization
    # ========================================================

    async def request_sync(
        self,
        *,
        tenant_id: UUID,
        actor_id: UUID,
        connection_id: UUID,
        request: IntegrationSyncRequest,
        correlation_id: str,
    ) -> IntegrationSyncResponse:
        """
        Queue one asynchronous integration synchronization.
        """

        existing = await self._repository.require(
            tenant_id=tenant_id,
            connection_id=connection_id,
        )

        if existing.state not in {
            "connected",
            "degraded",
            "error",
        }:
            raise SettingsOperationNotAllowedError(
                operation="integration.sync",
                reason=(
                    "Only connected, degraded, or failed "
                    "connections may be synchronized."
                ),
            )

        if existing.read_only:
            raise SettingsOperationNotAllowedError(
                operation="integration.sync",
                reason="The integration is read-only.",
            )

        job = await self._sync_dispatcher.enqueue(
            tenant_id=tenant_id,
            connection_id=connection_id,
            provider_id=existing.provider_id,
            force=request.force,
            actor_id=actor_id,
            correlation_id=correlation_id,
        )

        try:
            await self._repository.update_sync_state(
                tenant_id=tenant_id,
                connection_id=connection_id,
                actor_id=actor_id,
                sync_state="syncing",
                state=(
                    "connected"
                    if existing.state == "error"
                    else None
                ),
                last_error="",
            )

            await self._write_audit(
                tenant_id=tenant_id,
                actor_id=actor_id,
                event_type="integration.sync.requested",
                resource_id=str(connection_id),
                correlation_id=correlation_id,
                payload={
                    "provider_id": existing.provider_id,
                    "force": request.force,
                    "job_id": (
                        str(job.job_id)
                        if job.job_id is not None
                        else None
                    ),
                },
            )

            await self._session.commit()

        except Exception:
            await self._session.rollback()
            raise

        return IntegrationSyncResponse(
            connection_id=connection_id,
            accepted=True,
            sync_state="syncing",
            job_id=job.job_id,
            requested_at=job.requested_at,
            correlation_id=correlation_id,
        )


    # ========================================================
    # Disconnect
    # ========================================================

    async def disconnect(
        self,
        *,
        tenant_id: UUID,
        actor_id: UUID,
        connection_id: UUID,
        expected_version: int,
        reason: str | None,
        correlation_id: str,
    ) -> DisconnectIntegrationResponse:
        """
        Disconnect an integration and revoke its credential
        reference when one exists.
        """

        existing = await self._repository.require(
            tenant_id=tenant_id,
            connection_id=connection_id,
        )

        self._require_editable(existing)

        if existing.state == "disconnected":
            raise SettingsOperationNotAllowedError(
                operation="integration.disconnect",
                reason="The integration is already disconnected.",
            )

        credentials_revoked: bool | None = None

        if existing.credential_reference is not None:
            await self._credential_store.revoke(
                tenant_id=tenant_id,
                reference=existing.credential_reference,
                actor_id=actor_id,
            )

            credentials_revoked = True

        credential_state = (
            "not-required"
            if existing.credential_state == "not-required"
            else "revoked"
        )

        try:
            disconnected = await self._repository.disconnect(
                tenant_id=tenant_id,
                connection_id=connection_id,
                expected_version=expected_version,
                actor_id=actor_id,
                credential_state=credential_state,
            )

            await self._write_audit(
                tenant_id=tenant_id,
                actor_id=actor_id,
                event_type="integration.disconnected",
                resource_id=str(connection_id),
                correlation_id=correlation_id,
                payload={
                    "provider_id": existing.provider_id,
                    "previous_version": existing.version,
                    "new_version": disconnected.version,
                    "credentials_revoked": credentials_revoked,
                    "reason_provided": bool(reason),
                },
            )

            await self._session.commit()

        except Exception:
            await self._session.rollback()
            raise

        return DisconnectIntegrationResponse(
            integration=self._to_schema(disconnected),
            disconnected=True,
            credentials_revoked=credentials_revoked,
            synchronization_stopped=True,
            correlation_id=correlation_id,
        )


    # ========================================================
    # Validation Helpers
    # ========================================================

    async def _validate_connection_limit(
        self,
        *,
        tenant_id: UUID,
        provider: ProviderDefinition,
    ) -> None:
        if provider.supports_multiple_connections:
            return

        count = await self._repository.count_for_provider(
            tenant_id=tenant_id,
            provider_id=provider.id,
            include_disconnected=False,
        )

        if count > 0:
            raise SettingsOperationNotAllowedError(
                operation="integration.connect",
                reason=(
                    f"Provider '{provider.name}' allows only "
                    "one active connection per tenant."
                ),
            )


    @staticmethod
    def _require_editable(
        connection: IntegrationConnectionRecord,
    ) -> None:
        if connection.read_only:
            raise SettingsOperationNotAllowedError(
                operation="integration.update",
                reason="The integration is read-only.",
            )


    @staticmethod
    def _initial_credential_state(
        *,
        provider: ProviderDefinition,
        metadata: StoredCredentialMetadata | None,
    ) -> str:
        if metadata is not None:
            return metadata.state

        if provider.credential_required:
            return "missing"

        return "not-required"


    @staticmethod
    def _editable_values(
        request: UpdateIntegrationConnectionRequest,
    ) -> dict[str, Any]:
        editable_fields = {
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

        payload = request.model_dump(
            mode="python",
            exclude_unset=True,
            exclude={
                "expected_version",
                "credential",
            },
        )

        return {
            key: value
            for key, value in payload.items()
            if key in editable_fields
        }


    @staticmethod
    def _provider_permissions_for_storage(
        provider: ProviderDefinition,
    ) -> list[dict[str, Any]]:
        return [
            {
                "permission_id": permission.id,
                "label": permission.label,
                "description": permission.description,
                "mode": permission.mode,
                "required": permission.required,
                "granted": None,
            }
            for permission in provider.permissions
        ]


    # ========================================================
    # Schema Conversion
    # ========================================================

    @staticmethod
    def _to_schema(
        record: IntegrationConnectionRecord,
    ) -> IntegrationConnection:
        permissions = [
            IntegrationPermission(
                id=permission.permission_id,
                label=permission.label,
                description=permission.description,
                mode=permission.mode,
                required=permission.required,
                granted=permission.granted,
            )
            for permission in record.permissions
        ]

        credential = IntegrationCredentialMetadata(
            state=record.credential_state,
            version=record.credential_version,
            fingerprint=record.credential_fingerprint,
            created_at=record.credential_created_at,
            updated_at=record.credential_updated_at,
            expires_at=record.credential_expires_at,
            managed=record.credential_managed,
        )

        return IntegrationConnection(
            id=record.id,
            provider_id=record.provider_id,
            provider_name=record.provider_id,
            display_name=record.display_name,
            description=record.description,
            category=record.category,
            state=record.state,
            sync_state=record.sync_state,
            credential=credential,
            environment=record.environment,
            region=record.region,
            account_name=record.account_name,
            account_id=record.account_id,
            tenant_reference=record.tenant_reference,
            organization_reference=(
                record.organization_reference
            ),
            subscription_id=record.subscription_id,
            project_id=record.project_id,
            permissions=permissions,
            resources_discovered=record.resources_discovered,
            findings_imported=record.findings_imported,
            events_imported=record.events_imported,
            last_sync_at=record.last_sync_at,
            last_successful_sync_at=(
                record.last_successful_sync_at
            ),
            next_sync_at=record.next_sync_at,
            last_error=record.last_error,
            managed=record.managed,
            read_only=record.read_only,
            version=record.version,
            connected_at=record.connected_at,
            created_at=record.created_at,
            created_by=record.created_by,
            updated_at=record.updated_at,
            updated_by=record.updated_by,
        )


    @classmethod
    def _page_to_schema(
        cls,
        page: IntegrationConnectionPage,
    ) -> IntegrationConnectionListResponse:
        return IntegrationConnectionListResponse(
            items=[
                cls._to_schema(item)
                for item in page.items
            ],
            pagination=SettingsPagination(
                limit=page.limit,
                offset=page.offset,
                total=page.total,
            ),
        )


    # ========================================================
    # Credential Compensation
    # ========================================================

    async def _compensate_credential_delete(
        self,
        *,
        tenant_id: UUID,
        reference: str,
        actor_id: UUID,
    ) -> None:
        """
        Best-effort cleanup after database persistence fails.

        Do not replace the original exception with a cleanup
        failure.
        """

        try:
            await self._credential_store.delete(
                tenant_id=tenant_id,
                reference=reference,
                actor_id=actor_id,
            )

        except Exception:
            return


    async def _best_effort_revoke_old_credential(
        self,
        *,
        tenant_id: UUID,
        reference: str,
        actor_id: UUID,
    ) -> None:
        """
        Revoke the prior credential after the replacement has
        committed.

        A production implementation should enqueue reliable
        revocation work rather than silently ignoring failure.
        """

        try:
            await self._credential_store.revoke(
                tenant_id=tenant_id,
                reference=reference,
                actor_id=actor_id,
            )

        except Exception:
            return


    # ========================================================
    # Audit
    # ========================================================

    async def _write_audit(
        self,
        *,
        tenant_id: UUID,
        actor_id: UUID,
        event_type: str,
        resource_id: str,
        correlation_id: str,
        payload: dict[str, Any],
    ) -> None:
        """
        Enqueue a non-secret audit event in the active SQL
        transaction.
        """

        if self._audit_writer is None:
            return

        await self._audit_writer(
            session=self._session,
            tenant_id=tenant_id,
            actor_id=actor_id,
            event_type=event_type,
            resource_type="integration",
            resource_id=resource_id,
            correlation_id=correlation_id,
            payload=dict(payload),
        )
