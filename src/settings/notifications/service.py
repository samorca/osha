"""
Application services for OSHA Notification Settings.

This module coordinates three configuration layers:

1. Notification defaults
   Stored as a versioned settings document under:
       notifications.defaults

2. Notification channels
   Stored as dedicated relational resources.

3. Notification routing rules
   Stored as dedicated ordered relational resources with a
   collection-level version for safe reordering.

Security boundaries:

- Credential values are write-only request data.
- PostgreSQL stores credential references and metadata only.
- Existing credentials are never returned.
- Audit payloads contain no secrets.
- Test delivery runs through an asynchronous dispatcher.
"""

from __future__ import annotations

from collections.abc import Awaitable
from collections.abc import Callable
from dataclasses import dataclass
from datetime import datetime
from typing import Any
from typing import Protocol
from uuid import UUID
from uuid import uuid4

from pydantic import ValidationError
from sqlalchemy.ext.asyncio import AsyncSession

from ..exceptions import SettingsOperationNotAllowedError
from ..exceptions import SettingsValidationError
from ..repository import SettingsDocument
from ..schemas import SettingsPagination
from ..service import SettingsService

from .repository import NotificationChannelPage
from .repository import NotificationChannelRecord
from .repository import NotificationRepository
from .repository import NotificationRulePage
from .repository import NotificationRuleRecord

from .schemas import CreateNotificationChannelRequest
from .schemas import CreateNotificationRuleRequest
from .schemas import NotificationChannel
from .schemas import NotificationChannelDestination
from .schemas import NotificationChannelListResponse
from .schemas import NotificationChannelResponse
from .schemas import NotificationCredentialMetadata
from .schemas import NotificationDefaults
from .schemas import NotificationDefaultsResponse
from .schemas import NotificationEscalation
from .schemas import NotificationQuietHours
from .schemas import NotificationRoutingRule
from .schemas import NotificationRuleCollectionResponse
from .schemas import NotificationRuleListResponse
from .schemas import NotificationRuleResponse
from .schemas import ReorderNotificationRulesRequest
from .schemas import TestNotificationChannelRequest
from .schemas import TestNotificationChannelResponse
from .schemas import UpdateNotificationChannelRequest
from .schemas import UpdateNotificationRuleRequest


# ============================================================
# Notification Defaults
# ============================================================

NOTIFICATION_DEFAULTS_NAMESPACE = (
    "notifications.defaults"
)


DEFAULT_NOTIFICATION_DEFAULTS = (
    NotificationDefaults()
)


# ============================================================
# Credential Store Contract
# ============================================================


@dataclass(frozen=True, slots=True)
class StoredNotificationCredential:
    """
    Non-secret metadata returned after securely storing a
    notification-channel credential.
    """

    reference: str

    state: str = "configured"

    version: str | None = None

    fingerprint: str | None = None

    created_at: datetime | None = None

    updated_at: datetime | None = None

    expires_at: datetime | None = None

    managed: bool = False


class NotificationCredentialStore(
    Protocol
):
    """Protected notification credential-store interface."""

    async def put(
        self,
        *,
        tenant_id: UUID,
        channel_id: UUID,
        channel_type: str,
        value: str,
        actor_id: UUID,
    ) -> StoredNotificationCredential:
        """Store or replace protected credential material."""
        ...


    async def revoke(
        self,
        *,
        tenant_id: UUID,
        reference: str,
        actor_id: UUID,
    ) -> None:
        """Revoke protected credential material."""
        ...


    async def delete(
        self,
        *,
        tenant_id: UUID,
        reference: str,
        actor_id: UUID,
    ) -> None:
        """Remove newly stored material during compensation."""
        ...


# ============================================================
# Test Delivery Contract
# ============================================================


@dataclass(frozen=True, slots=True)
class NotificationTestDelivery:
    """Metadata returned after queueing a test delivery."""

    delivery_id: UUID | None

    requested_at: datetime


class NotificationTestDispatcher(
    Protocol
):
    """Asynchronous notification test-delivery interface."""

    async def enqueue(
        self,
        *,
        tenant_id: UUID,
        channel_id: UUID,
        channel_type: str,
        destination: dict[str, Any],
        message: str | None,
        actor_id: UUID,
        correlation_id: str,
    ) -> NotificationTestDelivery:
        """Queue a clearly marked test notification."""
        ...


# ============================================================
# Audit Contract
# ============================================================

AuditWriter = Callable[
    ...,
    Awaitable[None],
]


# ============================================================
# Fail-Closed Adapters
# ============================================================


class UnconfiguredNotificationCredentialStore:
    """Fail closed until a protected store is configured."""

    async def put(
        self,
        *,
        tenant_id: UUID,
        channel_id: UUID,
        channel_type: str,
        value: str,
        actor_id: UUID,
    ) -> StoredNotificationCredential:
        del tenant_id
        del channel_id
        del channel_type
        del value
        del actor_id

        raise SettingsOperationNotAllowedError(
            operation=(
                "notification.credential.store"
            ),
            reason=(
                "No protected notification credential "
                "store is configured."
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
            operation=(
                "notification.credential.revoke"
            ),
            reason=(
                "No protected notification credential "
                "store is configured."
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
            operation=(
                "notification.credential.delete"
            ),
            reason=(
                "No protected notification credential "
                "store is configured."
            ),
        )


class UnconfiguredNotificationTestDispatcher:
    """Fail closed until a delivery worker is configured."""

    async def enqueue(
        self,
        *,
        tenant_id: UUID,
        channel_id: UUID,
        channel_type: str,
        destination: dict[str, Any],
        message: str | None,
        actor_id: UUID,
        correlation_id: str,
    ) -> NotificationTestDelivery:
        del tenant_id
        del channel_id
        del channel_type
        del destination
        del message
        del actor_id
        del correlation_id

        raise SettingsOperationNotAllowedError(
            operation="notification.test",
            reason=(
                "No notification test dispatcher "
                "is configured."
            ),
        )


# ============================================================
# Notification Defaults Service
# ============================================================


class NotificationDefaultsService:
    """
    Domain service for versioned notification defaults.
    """

    def __init__(
        self,
        settings_service: SettingsService,
    ) -> None:
        self._settings_service = settings_service


    async def get(
        self,
        *,
        tenant_id: UUID,
        actor_id: UUID,
        correlation_id: str | None = None,
    ) -> NotificationDefaultsResponse:
        document = (
            await self._settings_service.get_or_create(
                tenant_id=tenant_id,
                actor_id=actor_id,
                namespace=(
                    NOTIFICATION_DEFAULTS_NAMESPACE
                ),
                defaults=(
                    DEFAULT_NOTIFICATION_DEFAULTS
                ),
                correlation_id=correlation_id,
            )
        )

        return self._document_to_response(
            document
        )


    async def update(
        self,
        *,
        tenant_id: UUID,
        actor_id: UUID,
        expected_version: int,
        settings: NotificationDefaults,
        correlation_id: str | None = None,
    ) -> NotificationDefaultsResponse:
        normalized = self._normalize_defaults(
            settings
        )

        document = (
            await self._settings_service.update(
                tenant_id=tenant_id,
                actor_id=actor_id,
                namespace=(
                    NOTIFICATION_DEFAULTS_NAMESPACE
                ),
                expected_version=(
                    expected_version
                ),
                settings=normalized,
                correlation_id=correlation_id,
            )
        )

        return self._document_to_response(
            document
        )


    @staticmethod
    def _normalize_defaults(
        settings: NotificationDefaults,
    ) -> NotificationDefaults:
        payload = settings.model_dump(
            mode="python"
        )

        try:
            return NotificationDefaults.model_validate(
                payload
            )

        except ValidationError as error:
            raise SettingsValidationError(
                field=(
                    "notifications.defaults"
                ),
                message=(
                    "Normalized notification defaults "
                    "failed validation."
                ),
                code=(
                    "NOTIFICATION_DEFAULTS_INVALID"
                ),
            ) from error


    @staticmethod
    def _document_to_response(
        document: SettingsDocument,
    ) -> NotificationDefaultsResponse:
        try:
            settings = (
                NotificationDefaults.model_validate(
                    document.document
                )
            )

        except ValidationError as error:
            raise SettingsValidationError(
                field=(
                    "notifications.defaults"
                ),
                message=(
                    "Stored notification defaults are "
                    "not valid under the current schema."
                ),
                code=(
                    "NOTIFICATION_DEFAULTS_"
                    "STORAGE_INVALID"
                ),
            ) from error

        return NotificationDefaultsResponse(
            namespace=(
                NOTIFICATION_DEFAULTS_NAMESPACE
            ),
            version=document.version,
            settings=settings,
            updated_at=document.updated_at,
            updated_by=document.updated_by,
        )


# ============================================================
# Notification Resource Service
# ============================================================


class NotificationSettingsService:
    """
    Application service for channels and routing rules.
    """

    def __init__(
        self,
        *,
        session: AsyncSession,
        repository: NotificationRepository,
        credential_store:
            NotificationCredentialStore | None = None,
        test_dispatcher:
            NotificationTestDispatcher | None = None,
        audit_writer: AuditWriter | None = None,
    ) -> None:
        self._session = session
        self._repository = repository

        self._credential_store = (
            credential_store
            or UnconfiguredNotificationCredentialStore()
        )

        self._test_dispatcher = (
            test_dispatcher
            or UnconfiguredNotificationTestDispatcher()
        )

        self._audit_writer = audit_writer


    # ========================================================
    # Channel Read
    # ========================================================

    async def get_channel(
        self,
        *,
        tenant_id: UUID,
        channel_id: UUID,
    ) -> NotificationChannelResponse:
        record = await self._repository.require_channel(
            tenant_id=tenant_id,
            channel_id=channel_id,
        )

        return NotificationChannelResponse(
            channel=self._channel_to_schema(
                record
            )
        )


    async def list_channels(
        self,
        *,
        tenant_id: UUID,
        limit: int = 50,
        offset: int = 0,
        channel_type: str | None = None,
        state: str | None = None,
    ) -> NotificationChannelListResponse:
        self._validate_pagination(
            limit=limit,
            offset=offset,
        )

        page = await self._repository.list_channels(
            tenant_id=tenant_id,
            limit=limit,
            offset=offset,
            channel_type=channel_type,
            state=state,
        )

        return self._channel_page_to_schema(
            page
        )


    # ========================================================
    # Channel Create
    # ========================================================

    async def create_channel(
        self,
        *,
        tenant_id: UUID,
        actor_id: UUID,
        request: CreateNotificationChannelRequest,
        correlation_id: str,
    ) -> NotificationChannelResponse:
        self._validate_destination(
            channel_type=request.type,
            destination=request.destination,
        )

        self._validate_credential_requirement(
            channel_type=request.type,
            credential=request.credential,
        )

        channel_id = uuid4()

        credential: StoredNotificationCredential | None = None

        try:
            if request.credential is not None:
                credential = (
                    await self._credential_store.put(
                        tenant_id=tenant_id,
                        channel_id=channel_id,
                        channel_type=request.type,
                        value=request.credential,
                        actor_id=actor_id,
                    )
                )

            credential_state = (
                credential.state
                if credential is not None
                else self._initial_credential_state(
                    request.type
                )
            )

            record = (
                await self._repository.create_channel(
                    channel_id=channel_id,
                    tenant_id=tenant_id,
                    actor_id=actor_id,
                    name=request.name,
                    description=request.description,
                    channel_type=request.type,
                    state="pending",
                    destination=(
                        request.destination.model_dump(
                            mode="json",
                            exclude_none=True,
                        )
                    ),
                    environment=request.environment,
                    credential_reference=(
                        credential.reference
                        if credential is not None
                        else None
                    ),
                    credential_state=(
                        credential_state
                    ),
                    credential_version=(
                        credential.version
                        if credential is not None
                        else None
                    ),
                    credential_fingerprint=(
                        credential.fingerprint
                        if credential is not None
                        else None
                    ),
                    credential_created_at=(
                        credential.created_at
                        if credential is not None
                        else None
                    ),
                    credential_updated_at=(
                        credential.updated_at
                        if credential is not None
                        else None
                    ),
                    credential_expires_at=(
                        credential.expires_at
                        if credential is not None
                        else None
                    ),
                    credential_managed=(
                        credential.managed
                        if credential is not None
                        else self._uses_external_auth(
                            request.type
                        )
                    ),
                )
            )

            await self._write_audit(
                tenant_id=tenant_id,
                actor_id=actor_id,
                event_type=(
                    "notification.channel.created"
                ),
                resource_type=(
                    "notification-channel"
                ),
                resource_id=str(record.id),
                correlation_id=correlation_id,
                payload={
                    "channel_type":
                        record.type,

                    "environment":
                        record.environment,

                    "credential_configured":
                        credential is not None,
                },
            )

            await self._session.commit()

            return NotificationChannelResponse(
                channel=self._channel_to_schema(
                    record
                )
            )

        except Exception:
            await self._session.rollback()

            if credential is not None:
                await self._compensate_credential_delete(
                    tenant_id=tenant_id,
                    reference=credential.reference,
                    actor_id=actor_id,
                )

            raise


    # ========================================================
    # Channel Update
    # ========================================================

    async def update_channel(
        self,
        *,
        tenant_id: UUID,
        actor_id: UUID,
        channel_id: UUID,
        request: UpdateNotificationChannelRequest,
        correlation_id: str,
    ) -> NotificationChannelResponse:
        existing = await self._repository.require_channel(
            tenant_id=tenant_id,
            channel_id=channel_id,
        )

        self._require_channel_editable(
            existing
        )

        values = request.model_dump(
            mode="python",
            exclude_unset=True,
            exclude={
                "expected_version",
                "credential",
            },
        )

        if request.destination is not None:
            self._validate_destination(
                channel_type=existing.type,
                destination=request.destination,
            )

            values["destination"] = (
                request.destination.model_dump(
                    mode="json",
                    exclude_none=True,
                )
            )

        new_credential: StoredNotificationCredential | None = None
        old_reference = existing.credential_reference

        try:
            updated = existing

            if values:
                updated = (
                    await self._repository.update_channel(
                        tenant_id=tenant_id,
                        channel_id=channel_id,
                        expected_version=(
                            request.expected_version
                        ),
                        actor_id=actor_id,
                        values=values,
                    )
                )

            if request.credential is not None:
                self._validate_credential_requirement(
                    channel_type=existing.type,
                    credential=request.credential,
                    replacement=True,
                )

                new_credential = (
                    await self._credential_store.put(
                        tenant_id=tenant_id,
                        channel_id=channel_id,
                        channel_type=existing.type,
                        value=request.credential,
                        actor_id=actor_id,
                    )
                )

                updated = (
                    await self._repository
                    .update_channel_credential(
                        tenant_id=tenant_id,
                        channel_id=channel_id,
                        expected_version=(
                            updated.version
                        ),
                        actor_id=actor_id,
                        reference=(
                            new_credential.reference
                        ),
                        state=(
                            new_credential.state
                        ),
                        version=(
                            new_credential.version
                        ),
                        fingerprint=(
                            new_credential.fingerprint
                        ),
                        created_at=(
                            new_credential.created_at
                        ),
                        updated_at=(
                            new_credential.updated_at
                        ),
                        expires_at=(
                            new_credential.expires_at
                        ),
                        managed=(
                            new_credential.managed
                        ),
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
                event_type=(
                    "notification.channel.updated"
                ),
                resource_type=(
                    "notification-channel"
                ),
                resource_id=str(channel_id),
                correlation_id=correlation_id,
                payload={
                    "channel_type":
                        existing.type,

                    "previous_version":
                        existing.version,

                    "new_version":
                        updated.version,

                    "changed_fields":
                        changed_fields,
                },
            )

            await self._session.commit()

        except Exception:
            await self._session.rollback()

            if new_credential is not None:
                await self._compensate_credential_delete(
                    tenant_id=tenant_id,
                    reference=(
                        new_credential.reference
                    ),
                    actor_id=actor_id,
                )

            raise

        if (
            new_credential is not None
            and old_reference is not None
            and old_reference
            != new_credential.reference
        ):
            await self._best_effort_revoke(
                tenant_id=tenant_id,
                reference=old_reference,
                actor_id=actor_id,
            )

        return NotificationChannelResponse(
            channel=self._channel_to_schema(
                updated
            )
        )


    # ========================================================
    # Channel Enable / Disable
    # ========================================================

    async def set_channel_enabled(
        self,
        *,
        tenant_id: UUID,
        actor_id: UUID,
        channel_id: UUID,
        expected_version: int,
        enabled: bool,
        correlation_id: str,
    ) -> NotificationChannelResponse:
        existing = await self._repository.require_channel(
            tenant_id=tenant_id,
            channel_id=channel_id,
        )

        self._require_channel_editable(
            existing
        )

        next_state = (
            "connected"
            if enabled
            else "disabled"
        )

        try:
            updated = await self._repository.update_channel(
                tenant_id=tenant_id,
                channel_id=channel_id,
                expected_version=expected_version,
                actor_id=actor_id,
                values={
                    "state":
                        next_state,
                },
            )

            await self._write_audit(
                tenant_id=tenant_id,
                actor_id=actor_id,
                event_type=(
                    "notification.channel.enabled"
                    if enabled
                    else "notification.channel.disabled"
                ),
                resource_type=(
                    "notification-channel"
                ),
                resource_id=str(channel_id),
                correlation_id=correlation_id,
                payload={
                    "channel_type":
                        existing.type,

                    "previous_version":
                        existing.version,

                    "new_version":
                        updated.version,
                },
            )

            await self._session.commit()

        except Exception:
            await self._session.rollback()
            raise

        return NotificationChannelResponse(
            channel=self._channel_to_schema(
                updated
            )
        )


    # ========================================================
    # Channel Test
    # ========================================================

    async def test_channel(
        self,
        *,
        tenant_id: UUID,
        actor_id: UUID,
        channel_id: UUID,
        request: TestNotificationChannelRequest,
        correlation_id: str,
    ) -> TestNotificationChannelResponse:
        channel = await self._repository.require_channel(
            tenant_id=tenant_id,
            channel_id=channel_id,
        )

        if channel.state == "disabled":
            raise SettingsOperationNotAllowedError(
                operation=(
                    "notification.channel.test"
                ),
                reason=(
                    "Disabled notification channels "
                    "cannot be tested."
                ),
            )

        delivery = await self._test_dispatcher.enqueue(
            tenant_id=tenant_id,
            channel_id=channel_id,
            channel_type=channel.type,
            destination=dict(
                channel.destination
            ),
            message=request.message,
            actor_id=actor_id,
            correlation_id=correlation_id,
        )

        try:
            await self._write_audit(
                tenant_id=tenant_id,
                actor_id=actor_id,
                event_type=(
                    "notification.channel.test-requested"
                ),
                resource_type=(
                    "notification-channel"
                ),
                resource_id=str(channel_id),
                correlation_id=correlation_id,
                payload={
                    "channel_type":
                        channel.type,

                    "delivery_id":
                        (
                            str(
                                delivery.delivery_id
                            )
                            if delivery.delivery_id
                            is not None
                            else None
                        ),

                    "custom_message":
                        bool(request.message),
                },
            )

            await self._session.commit()

        except Exception:
            await self._session.rollback()
            raise

        return TestNotificationChannelResponse(
            channel_id=channel_id,
            accepted=True,
            delivery_id=delivery.delivery_id,
            requested_at=delivery.requested_at,
            correlation_id=correlation_id,
        )


    # ========================================================
    # Rule Read
    # ========================================================

    async def get_rule(
        self,
        *,
        tenant_id: UUID,
        rule_id: UUID,
    ) -> NotificationRuleResponse:
        record = await self._repository.require_rule(
            tenant_id=tenant_id,
            rule_id=rule_id,
        )

        return NotificationRuleResponse(
            rule=self._rule_to_schema(
                record
            )
        )


    async def list_rules(
        self,
        *,
        tenant_id: UUID,
        limit: int = 100,
        offset: int = 0,
        enabled: bool | None = None,
    ) -> NotificationRuleListResponse:
        self._validate_pagination(
            limit=limit,
            offset=offset,
        )

        page = await self._repository.list_rules(
            tenant_id=tenant_id,
            limit=limit,
            offset=offset,
            enabled=enabled,
        )

        return self._rule_page_to_schema(
            page
        )


    # ========================================================
    # Rule Create
    # ========================================================

    async def create_rule(
        self,
        *,
        tenant_id: UUID,
        actor_id: UUID,
        request: CreateNotificationRuleRequest,
        correlation_id: str,
    ) -> NotificationRuleResponse:
        order = await self._repository.next_rule_order(
            tenant_id=tenant_id
        )

        rule_id = uuid4()

        try:
            record = await self._repository.create_rule(
                rule_id=rule_id,
                tenant_id=tenant_id,
                actor_id=actor_id,
                name=request.name,
                description=request.description,
                enabled=request.enabled,
                order=order,
                minimum_severity=(
                    request.minimum_severity
                ),
                event_types=list(
                    request.event_types
                ),
                environments=list(
                    request.environments
                ),
                resource_types=list(
                    request.resource_types
                ),
                owner_teams=list(
                    request.owner_teams
                ),
                channel_ids=list(
                    request.channel_ids
                ),
                delivery_mode=(
                    request.delivery_mode
                ),
                digest_frequency=(
                    request.digest_frequency
                ),
                suppression_window_minutes=(
                    request.suppression_window_minutes
                ),
                quiet_hours=(
                    request.quiet_hours.model_dump(
                        mode="json"
                    )
                    if request.quiet_hours
                    is not None
                    else None
                ),
                escalation=(
                    request.escalation.model_dump(
                        mode="json"
                    )
                    if request.escalation
                    is not None
                    else None
                ),
                create_incident=(
                    request.create_incident
                ),
                create_ticket=(
                    request.create_ticket
                ),
            )

            await self._write_audit(
                tenant_id=tenant_id,
                actor_id=actor_id,
                event_type=(
                    "notification.rule.created"
                ),
                resource_type=(
                    "notification-rule"
                ),
                resource_id=str(rule_id),
                correlation_id=correlation_id,
                payload={
                    "minimum_severity":
                        record.minimum_severity,

                    "delivery_mode":
                        record.delivery_mode,

                    "channel_count":
                        len(record.channel_ids),
                },
            )

            await self._session.commit()

        except Exception:
            await self._session.rollback()
            raise

        return NotificationRuleResponse(
            rule=self._rule_to_schema(
                record
            )
        )


    # ========================================================
    # Rule Update
    # ========================================================

    async def update_rule(
        self,
        *,
        tenant_id: UUID,
        actor_id: UUID,
        rule_id: UUID,
        request: UpdateNotificationRuleRequest,
        correlation_id: str,
    ) -> NotificationRuleResponse:
        existing = await self._repository.require_rule(
            tenant_id=tenant_id,
            rule_id=rule_id,
        )

        values = request.model_dump(
            mode="python",
            exclude={
                "expected_version",
                "channel_ids",
            },
        )

        if request.quiet_hours is not None:
            values["quiet_hours"] = (
                request.quiet_hours.model_dump(
                    mode="json"
                )
            )

        if request.escalation is not None:
            values["escalation"] = (
                request.escalation.model_dump(
                    mode="json"
                )
            )

        try:
            updated = await self._repository.update_rule(
                tenant_id=tenant_id,
                rule_id=rule_id,
                expected_version=(
                    request.expected_version
                ),
                actor_id=actor_id,
                values=values,
                channel_ids=list(
                    request.channel_ids
                ),
            )

            await self._write_audit(
                tenant_id=tenant_id,
                actor_id=actor_id,
                event_type=(
                    "notification.rule.updated"
                ),
                resource_type=(
                    "notification-rule"
                ),
                resource_id=str(rule_id),
                correlation_id=correlation_id,
                payload={
                    "previous_version":
                        existing.version,

                    "new_version":
                        updated.version,

                    "channel_count":
                        len(updated.channel_ids),

                    "delivery_mode":
                        updated.delivery_mode,
                },
            )

            await self._session.commit()

        except Exception:
            await self._session.rollback()
            raise

        return NotificationRuleResponse(
            rule=self._rule_to_schema(
                updated
            )
        )


    # ========================================================
    # Rule Enable / Disable
    # ========================================================

    async def set_rule_enabled(
        self,
        *,
        tenant_id: UUID,
        actor_id: UUID,
        rule_id: UUID,
        expected_version: int,
        enabled: bool,
        correlation_id: str,
    ) -> NotificationRuleResponse:
        existing = await self._repository.require_rule(
            tenant_id=tenant_id,
            rule_id=rule_id,
        )

        try:
            updated = await self._repository.update_rule(
                tenant_id=tenant_id,
                rule_id=rule_id,
                expected_version=expected_version,
                actor_id=actor_id,
                values={
                    "enabled":
                        enabled,

                    "state":
                        (
                            "active"
                            if enabled
                            else "disabled"
                        ),
                },
            )

            await self._write_audit(
                tenant_id=tenant_id,
                actor_id=actor_id,
                event_type=(
                    "notification.rule.enabled"
                    if enabled
                    else "notification.rule.disabled"
                ),
                resource_type=(
                    "notification-rule"
                ),
                resource_id=str(rule_id),
                correlation_id=correlation_id,
                payload={
                    "previous_version":
                        existing.version,

                    "new_version":
                        updated.version,
                },
            )

            await self._session.commit()

        except Exception:
            await self._session.rollback()
            raise

        return NotificationRuleResponse(
            rule=self._rule_to_schema(
                updated
            )
        )


    # ========================================================
    # Rule Reorder
    # ========================================================

    async def reorder_rules(
        self,
        *,
        tenant_id: UUID,
        actor_id: UUID,
        request: ReorderNotificationRulesRequest,
        correlation_id: str,
    ) -> NotificationRuleCollectionResponse:
        try:
            (
                collection_version,
                records,
            ) = await self._repository.reorder_rules(
                tenant_id=tenant_id,
                actor_id=actor_id,
                expected_collection_version=(
                    request.expected_collection_version
                ),
                ordered_rule_ids=list(
                    request.ordered_rule_ids
                ),
            )

            await self._write_audit(
                tenant_id=tenant_id,
                actor_id=actor_id,
                event_type=(
                    "notification.rules.reordered"
                ),
                resource_type=(
                    "notification-rule-collection"
                ),
                resource_id=str(
                    tenant_id
                ),
                correlation_id=correlation_id,
                payload={
                    "previous_collection_version":
                        (
                            request
                            .expected_collection_version
                        ),

                    "new_collection_version":
                        collection_version,

                    "rule_count":
                        len(records),
                },
            )

            await self._session.commit()

        except Exception:
            await self._session.rollback()
            raise

        return NotificationRuleCollectionResponse(
            collection_version=(
                collection_version
            ),
            rules=[
                self._rule_to_schema(
                    record
                )
                for record in records
            ],
        )


    # ========================================================
    # Validation
    # ========================================================

    @staticmethod
    def _validate_pagination(
        *,
        limit: int,
        offset: int,
    ) -> None:
        if limit < 1 or limit > 500:
            raise SettingsValidationError(
                field="limit",
                message=(
                    "Limit must be between 1 and 500."
                ),
                code=(
                    "NOTIFICATION_LIMIT_INVALID"
                ),
            )

        if offset < 0:
            raise SettingsValidationError(
                field="offset",
                message=(
                    "Offset must not be negative."
                ),
                code=(
                    "NOTIFICATION_OFFSET_INVALID"
                ),
            )


    @staticmethod
    def _validate_destination(
        *,
        channel_type: str,
        destination:
            NotificationChannelDestination,
    ) -> None:
        """
        Validate required destination fields by channel type.

        URL destinations still require server-side SSRF
        protection in the delivery worker.
        """

        if (
            channel_type == "email"
            and destination.email is None
        ):
            raise SettingsValidationError(
                field="destination.email",
                message=(
                    "Email channels require an email "
                    "destination."
                ),
                code=(
                    "NOTIFICATION_EMAIL_REQUIRED"
                ),
            )

        if (
            channel_type == "webhook"
            and destination.url is None
        ):
            raise SettingsValidationError(
                field="destination.url",
                message=(
                    "Webhook channels require a URL."
                ),
                code=(
                    "NOTIFICATION_URL_REQUIRED"
                ),
            )

        if (
            channel_type
            in {
                "slack",
                "microsoft-teams",
            }
            and destination.channel_reference
            is None
        ):
            raise SettingsValidationError(
                field=(
                    "destination.channel_reference"
                ),
                message=(
                    f"{channel_type} channels require "
                    "a channel reference."
                ),
                code=(
                    "NOTIFICATION_CHANNEL_"
                    "REFERENCE_REQUIRED"
                ),
            )

        if (
            channel_type
            in {
                "pagerduty",
                "ticketing",
            }
            and destination.service_reference
            is None
        ):
            raise SettingsValidationError(
                field=(
                    "destination.service_reference"
                ),
                message=(
                    f"{channel_type} channels require "
                    "a service reference."
                ),
                code=(
                    "NOTIFICATION_SERVICE_"
                    "REFERENCE_REQUIRED"
                ),
            )


    @classmethod
    def _validate_credential_requirement(
        cls,
        *,
        channel_type: str,
        credential: str | None,
        replacement: bool = False,
    ) -> None:
        direct_credential_types = {
            "pagerduty",
            "ticketing",
            "other",
        }

        external_auth_types = {
            "slack",
            "microsoft-teams",
        }

        if (
            channel_type
            in direct_credential_types
            and credential is None
            and not replacement
        ):
            raise SettingsValidationError(
                field="credential",
                message=(
                    f"{channel_type} channels require "
                    "credential material."
                ),
                code=(
                    "NOTIFICATION_CREDENTIAL_REQUIRED"
                ),
            )

        if (
            channel_type
            in external_auth_types
            and credential is not None
        ):
            raise SettingsValidationError(
                field="credential",
                message=(
                    f"{channel_type} must use its "
                    "approved authorization flow."
                ),
                code=(
                    "NOTIFICATION_CREDENTIAL_"
                    "NOT_ACCEPTED"
                ),
            )


    @staticmethod
    def _uses_external_auth(
        channel_type: str,
    ) -> bool:
        return channel_type in {
            "slack",
            "microsoft-teams",
        }


    @classmethod
    def _initial_credential_state(
        cls,
        channel_type: str,
    ) -> str:
        if cls._uses_external_auth(
            channel_type
        ):
            return "not-required"

        if channel_type in {
            "email",
            "webhook",
            "sms",
        }:
            return "not-required"

        return "missing"


    @staticmethod
    def _require_channel_editable(
        channel: NotificationChannelRecord,
    ) -> None:
        if channel.read_only:
            raise SettingsOperationNotAllowedError(
                operation=(
                    "notification.channel.update"
                ),
                reason=(
                    "The notification channel is "
                    "read-only."
                ),
            )


    # ========================================================
    # Schema Conversion
    # ========================================================

    @staticmethod
    def _channel_to_schema(
        record: NotificationChannelRecord,
    ) -> NotificationChannel:
        destination = (
            NotificationChannelDestination.model_validate(
                record.destination
            )
        )

        credential = (
            NotificationCredentialMetadata(
                state=record.credential_state,
                version=record.credential_version,
                fingerprint=(
                    record.credential_fingerprint
                ),
                created_at=(
                    record.credential_created_at
                ),
                updated_at=(
                    record.credential_updated_at
                ),
                expires_at=(
                    record.credential_expires_at
                ),
                managed=record.credential_managed,
            )
        )

        return NotificationChannel(
            id=record.id,
            name=record.name,
            description=record.description,
            type=record.type,
            state=record.state,
            destination=destination,
            environment=record.environment,
            credential=credential,
            deliveries_24h=record.deliveries_24h,
            failures_24h=record.failures_24h,
            last_delivery_at=(
                record.last_delivery_at
            ),
            last_successful_delivery_at=(
                record.last_successful_delivery_at
            ),
            last_failure_at=(
                record.last_failure_at
            ),
            configured_by=record.created_by,
            managed=record.managed,
            read_only=record.read_only,
            version=record.version,
            created_at=record.created_at,
            created_by=record.created_by,
            updated_at=record.updated_at,
            updated_by=record.updated_by,
        )


    @classmethod
    def _channel_page_to_schema(
        cls,
        page: NotificationChannelPage,
    ) -> NotificationChannelListResponse:
        return NotificationChannelListResponse(
            items=[
                cls._channel_to_schema(
                    record
                )
                for record in page.items
            ],
            pagination=SettingsPagination(
                limit=page.limit,
                offset=page.offset,
                total=page.total,
            ),
        )


    @staticmethod
    def _rule_to_schema(
        record: NotificationRuleRecord,
    ) -> NotificationRoutingRule:
        quiet_hours = None

        if record.quiet_hours is not None:
            quiet_hours = (
                NotificationQuietHours.model_validate(
                    record.quiet_hours
                )
            )

        escalation = None

        if record.escalation is not None:
            escalation = (
                NotificationEscalation.model_validate(
                    record.escalation
                )
            )

        return NotificationRoutingRule(
            id=record.id,
            name=record.name,
            description=record.description,
            state=record.state,
            enabled=record.enabled,
            order=record.order,
            minimum_severity=(
                record.minimum_severity
            ),
            event_types=list(
                record.event_types
            ),
            environments=list(
                record.environments
            ),
            resource_types=list(
                record.resource_types
            ),
            owner_teams=list(
                record.owner_teams
            ),
            channel_ids=list(
                record.channel_ids
            ),
            delivery_mode=record.delivery_mode,
            digest_frequency=(
                record.digest_frequency
            ),
            suppression_window_minutes=(
                record.suppression_window_minutes
            ),
            quiet_hours=quiet_hours,
            escalation=escalation,
            create_incident=(
                record.create_incident
            ),
            create_ticket=(
                record.create_ticket
            ),
            version=record.version,
            created_at=record.created_at,
            created_by=record.created_by,
            updated_at=record.updated_at,
            updated_by=record.updated_by,
        )


    @classmethod
    def _rule_page_to_schema(
        cls,
        page: NotificationRulePage,
    ) -> NotificationRuleListResponse:
        return NotificationRuleListResponse(
            items=[
                cls._rule_to_schema(
                    record
                )
                for record in page.items
            ],
            pagination=SettingsPagination(
                limit=page.limit,
                offset=page.offset,
                total=page.total,
            ),
            collection_version=(
                page.collection_version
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
        try:
            await self._credential_store.delete(
                tenant_id=tenant_id,
                reference=reference,
                actor_id=actor_id,
            )

        except Exception:
            return


    async def _best_effort_revoke(
        self,
        *,
        tenant_id: UUID,
        reference: str,
        actor_id: UUID,
    ) -> None:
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
        resource_type: str,
        resource_id: str,
        correlation_id: str,
        payload: dict[str, Any],
    ) -> None:
        if self._audit_writer is None:
            return

        await self._audit_writer(
            session=self._session,
            tenant_id=tenant_id,
            actor_id=actor_id,
            event_type=event_type,
            resource_type=resource_type,
            resource_id=resource_id,
            correlation_id=correlation_id,
            payload=dict(payload),
        )
