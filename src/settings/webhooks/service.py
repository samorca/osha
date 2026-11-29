"""
Application service for OSHA Webhook Settings.

Responsibilities:

- create webhook subscriptions
- generate backend-owned HMAC signing secrets
- persist signing secrets in a protected secret store
- persist references and verifier metadata in PostgreSQL
- list and retrieve webhook subscriptions
- update webhook configuration
- enable and disable webhooks
- rotate signing secrets with bounded overlap
- revoke signing material
- queue synthetic test deliveries
- list delivery evidence
- build aggregate webhook posture
- coordinate audit records and transactions

Security boundaries:

- raw signing secrets are returned only once
- raw signing secrets are never persisted in PostgreSQL
- secret hashes and secret references are never returned to
  browser-facing clients
- endpoint validation is performed before persistence and
  again by the delivery worker
- test requests cannot supply arbitrary raw event payloads
- audit payloads contain no signing-secret material
"""

from __future__ import annotations

from collections.abc import Awaitable
from collections.abc import Callable
from dataclasses import dataclass
from datetime import UTC
from datetime import datetime
from datetime import timedelta
from typing import Any
from typing import Protocol
from uuid import UUID
from uuid import uuid4

from sqlalchemy import delete
from sqlalchemy.ext.asyncio import AsyncSession

from ..exceptions import SettingsNotFoundError
from ..exceptions import SettingsOperationNotAllowedError
from ..exceptions import SettingsValidationError
from ..exceptions import SettingsVersionConflictError
from ..schemas import OneTimeSecretMetadata
from ..schemas import SettingsPagination

from .delivery import WebhookDestinationPolicy

from .models import WebhookSubscriptionModel

from .repository import WebhookDeliveryPage
from .repository import WebhookDeliveryRecordData
from .repository import WebhookPage
from .repository import WebhookRecord
from .repository import WebhookRepository
from .repository import WebhookSigningCredentialRecord

from .schemas import CreateWebhookSubscriptionRequest
from .schemas import DeleteWebhookResponse
from .schemas import IssuedWebhookSigningSecret
from .schemas import RotateWebhookSigningSecretRequest
from .schemas import TestWebhookRequest
from .schemas import TestWebhookResponse
from .schemas import UpdateWebhookSubscriptionRequest
from .schemas import WebhookDeadLetterPolicy
from .schemas import WebhookDeliveryListResponse
from .schemas import WebhookDeliveryRecord
from .schemas import WebhookIssuedResponse
from .schemas import WebhookRetryPolicy
from .schemas import WebhookSigningMetadata
from .schemas import WebhookSubscription
from .schemas import WebhookSubscriptionListResponse
from .schemas import WebhookSubscriptionResponse
from .schemas import WebhookSummary
from .schemas import WebhookSummaryResponse

from .signing import GeneratedWebhookSigningSecret
from .signing import StoredWebhookSigningSecret
from .signing import WebhookSigningManager
from .signing import WebhookSigningSecretStore
from .signing import UnconfiguredWebhookSigningSecretStore


# ============================================================
# Audit Contract
# ============================================================

AuditWriter = Callable[
    ...,
    Awaitable[None],
]


# ============================================================
# Test Delivery Dispatcher
# ============================================================


@dataclass(frozen=True, slots=True)
class QueuedWebhookTest:
    """Metadata returned by the webhook-test queue."""

    delivery_id: UUID

    requested_at: datetime


class WebhookTestDispatcher(Protocol):
    """
    Queue a synthetic webhook test.

    The dispatcher should enqueue worker execution rather than
    performing outbound HTTP inside the Settings request.
    """

    async def enqueue(
        self,
        *,
        tenant_id: UUID,
        webhook_id: UUID,
        event_type: str,
        actor_id: UUID,
        correlation_id: str,
    ) -> QueuedWebhookTest:
        ...


class UnconfiguredWebhookTestDispatcher:
    """Fail closed until the worker queue is connected."""

    async def enqueue(
        self,
        *,
        tenant_id: UUID,
        webhook_id: UUID,
        event_type: str,
        actor_id: UUID,
        correlation_id: str,
    ) -> QueuedWebhookTest:
        del tenant_id
        del webhook_id
        del event_type
        del actor_id
        del correlation_id

        raise SettingsOperationNotAllowedError(
            operation="webhook.test",
            reason=(
                "No webhook test-delivery dispatcher "
                "is configured."
            ),
        )


# ============================================================
# Service
# ============================================================


class WebhookSettingsService:
    """Application service for webhook settings resources."""

    def __init__(
        self,
        *,
        session: AsyncSession,
        repository: WebhookRepository,
        signing_secret_store:
            WebhookSigningSecretStore | None = None,
        destination_policy:
            WebhookDestinationPolicy | None = None,
        test_dispatcher:
            WebhookTestDispatcher | None = None,
        audit_writer: AuditWriter | None = None,
    ) -> None:
        self._session = session
        self._repository = repository

        self._signing_secret_store = (
            signing_secret_store
            or UnconfiguredWebhookSigningSecretStore()
        )

        self._destination_policy = (
            destination_policy
            or WebhookDestinationPolicy()
        )

        self._test_dispatcher = (
            test_dispatcher
            or UnconfiguredWebhookTestDispatcher()
        )

        self._audit_writer = audit_writer


    # ========================================================
    # Read
    # ========================================================

    async def get_webhook(
        self,
        *,
        tenant_id: UUID,
        webhook_id: UUID,
    ) -> WebhookSubscriptionResponse:
        record = await self._repository.require_webhook(
            tenant_id=tenant_id,
            webhook_id=webhook_id,
        )

        return WebhookSubscriptionResponse(
            webhook=self._webhook_to_schema(
                record
            )
        )


    async def list_webhooks(
        self,
        *,
        tenant_id: UUID,
        limit: int = 50,
        offset: int = 0,
        state: str | None = None,
    ) -> WebhookSubscriptionListResponse:
        self._validate_pagination(
            limit=limit,
            offset=offset,
        )

        page = await self._repository.list_webhooks(
            tenant_id=tenant_id,
            limit=limit,
            offset=offset,
            state=state,
        )

        return self._webhook_page_to_schema(
            page
        )


    # ========================================================
    # Summary
    # ========================================================

    async def get_summary(
        self,
        *,
        tenant_id: UUID,
        limit: int = 100,
    ) -> WebhookSummaryResponse:
        if limit < 1 or limit > 500:
            raise SettingsValidationError(
                field="limit",
                message=(
                    "Limit must be between 1 and 500."
                ),
                code="WEBHOOK_LIMIT_INVALID",
            )

        posture = await self._repository.get_posture(
            tenant_id=tenant_id
        )

        page = await self._repository.list_webhooks(
            tenant_id=tenant_id,
            limit=limit,
            offset=0,
        )

        return WebhookSummaryResponse(
            webhooks=WebhookSummary(
                active_webhooks=(
                    posture.active_webhooks
                ),
                degraded_webhooks=(
                    posture.degraded_webhooks
                ),
                disabled_webhooks=(
                    posture.disabled_webhooks
                ),
                deliveries_24h=(
                    posture.deliveries_24h
                ),
                failures_24h=(
                    posture.failures_24h
                ),
                webhooks=[
                    self._webhook_to_schema(
                        record
                    )
                    for record in page.items
                ],
            )
        )


    # ========================================================
    # Create
    # ========================================================

    async def create_webhook(
        self,
        *,
        tenant_id: UUID,
        actor_id: UUID,
        request: CreateWebhookSubscriptionRequest,
        correlation_id: str,
    ) -> WebhookIssuedResponse:
        """
        Create a webhook and issue its signing secret once.

        Sequence:

            validate destination
            generate signing secret
            store signing secret securely
            create webhook row
            create signing metadata row
            audit
            commit

        If SQL persistence fails after secret storage,
        best-effort secret deletion is attempted.
        """

        await self._destination_policy.validate(
            str(
                request.endpoint_url
            )
        )

        webhook_id = uuid4()

        generated = (
            WebhookSigningManager.generate_secret(
                lifetime_days=(
                    request
                    .signing_secret_lifetime_days
                )
            )
        )

        stored: StoredWebhookSigningSecret | None = None

        try:
            stored = (
                await self._signing_secret_store.put(
                    tenant_id=tenant_id,
                    webhook_id=webhook_id,
                    credential_id=(
                        generated.credential_id
                    ),
                    value=generated.value,
                    actor_id=actor_id,
                )
            )

            await self._repository.create_webhook(
                webhook_id=webhook_id,
                tenant_id=tenant_id,
                actor_id=actor_id,
                name=request.name,
                description=request.description,
                state="active",
                endpoint_url=str(
                    request.endpoint_url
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
                include_audit_metadata=(
                    request
                    .include_audit_metadata
                ),
                retry_policy=(
                    request.retry_policy
                    .model_dump(
                        mode="json"
                    )
                ),
                dead_letter_policy=(
                    request.dead_letter_policy
                    .model_dump(
                        mode="json"
                    )
                ),
                managed=False,
                read_only=False,
            )

            await self._repository.create_signing_credential(
                credential_id=(
                    generated.credential_id
                ),
                tenant_id=tenant_id,
                webhook_id=webhook_id,
                actor_id=actor_id,
                algorithm=(
                    request.signing_algorithm
                ),
                state="current",
                secret_reference=(
                    stored.reference
                ),
                secret_prefix=(
                    generated.reference_hint
                ),
                secret_hash=(
                    generated.verifier_hash
                ),
                fingerprint=(
                    generated.fingerprint
                ),
                expires_at=(
                    generated.expires_at
                ),
            )

            webhook = await self._repository.require_webhook(
                tenant_id=tenant_id,
                webhook_id=webhook_id,
            )

            await self._write_audit(
                tenant_id=tenant_id,
                actor_id=actor_id,
                event_type="webhook.created",
                resource_id=str(
                    webhook_id
                ),
                correlation_id=correlation_id,
                payload={
                    "event_types":
                        list(
                            request.event_types
                        ),

                    "environment_count":
                        len(
                            request.environments
                        ),

                    "signing_algorithm":
                        request.signing_algorithm,

                    "signing_credential_id":
                        str(
                            generated
                            .credential_id
                        ),
                },
            )

            await self._session.commit()

        except Exception:
            await self._session.rollback()

            if stored is not None:
                await self._compensate_secret_delete(
                    tenant_id=tenant_id,
                    reference=stored.reference,
                    actor_id=actor_id,
                )

            raise

        return WebhookIssuedResponse(
            webhook=self._webhook_to_schema(
                webhook
            ),
            signing_secret=(
                self._issued_secret_schema(
                    generated
                )
            ),
        )


    # ========================================================
    # Update
    # ========================================================

    async def update_webhook(
        self,
        *,
        tenant_id: UUID,
        actor_id: UUID,
        webhook_id: UUID,
        request: UpdateWebhookSubscriptionRequest,
        correlation_id: str,
    ) -> WebhookSubscriptionResponse:
        existing = await self._repository.require_webhook(
            tenant_id=tenant_id,
            webhook_id=webhook_id,
        )

        if (
            request.endpoint_url
            is not None
        ):
            await self._destination_policy.validate(
                str(
                    request.endpoint_url
                )
            )

        values = request.model_dump(
            mode="python",
            exclude_unset=True,
            exclude={
                "expected_version",
                "retry_policy",
                "dead_letter_policy",
            },
        )

        if request.endpoint_url is not None:
            values["endpoint_url"] = str(
                request.endpoint_url
            )

        if request.event_types is not None:
            values["event_types"] = list(
                request.event_types
            )

        if request.environments is not None:
            values["environments"] = list(
                request.environments
            )

        if request.resource_types is not None:
            values["resource_types"] = list(
                request.resource_types
            )

        if request.retry_policy is not None:
            values["retry_policy"] = (
                request.retry_policy.model_dump(
                    mode="json"
                )
            )

        if (
            request.dead_letter_policy
            is not None
        ):
            values[
                "dead_letter_policy"
            ] = (
                request.dead_letter_policy
                .model_dump(
                    mode="json"
                )
            )

        try:
            updated = (
                await self._repository.update_webhook(
                    tenant_id=tenant_id,
                    webhook_id=webhook_id,
                    expected_version=(
                        request.expected_version
                    ),
                    actor_id=actor_id,
                    values=values,
                )
            )

            await self._write_audit(
                tenant_id=tenant_id,
                actor_id=actor_id,
                event_type="webhook.updated",
                resource_id=str(
                    webhook_id
                ),
                correlation_id=correlation_id,
                payload={
                    "previous_version":
                        existing.version,

                    "new_version":
                        updated.version,

                    "changed_fields":
                        sorted(
                            values.keys()
                        ),
                },
            )

            await self._session.commit()

        except Exception:
            await self._session.rollback()
            raise

        return WebhookSubscriptionResponse(
            webhook=self._webhook_to_schema(
                updated
            )
        )


    # ========================================================
    # Enable / Disable
    # ========================================================

    async def set_webhook_enabled(
        self,
        *,
        tenant_id: UUID,
        actor_id: UUID,
        webhook_id: UUID,
        expected_version: int,
        enabled: bool,
        correlation_id: str,
    ) -> WebhookSubscriptionResponse:
        existing = await self._repository.require_webhook(
            tenant_id=tenant_id,
            webhook_id=webhook_id,
        )

        if existing.state == "revoked":
            raise SettingsOperationNotAllowedError(
                operation=(
                    "webhook.state.update"
                ),
                reason=(
                    "A revoked webhook cannot be "
                    "enabled or disabled."
                ),
            )

        next_state = (
            "active"
            if enabled
            else "disabled"
        )

        try:
            updated = (
                await self._repository.set_webhook_state(
                    tenant_id=tenant_id,
                    webhook_id=webhook_id,
                    expected_version=(
                        expected_version
                    ),
                    actor_id=actor_id,
                    state=next_state,
                )
            )

            await self._write_audit(
                tenant_id=tenant_id,
                actor_id=actor_id,
                event_type=(
                    "webhook.enabled"
                    if enabled
                    else "webhook.disabled"
                ),
                resource_id=str(
                    webhook_id
                ),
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

        return WebhookSubscriptionResponse(
            webhook=self._webhook_to_schema(
                updated
            )
        )


    # ========================================================
    # Rotate Signing Secret
    # ========================================================

    async def rotate_signing_secret(
        self,
        *,
        tenant_id: UUID,
        actor_id: UUID,
        webhook_id: UUID,
        request: RotateWebhookSigningSecretRequest,
        correlation_id: str,
    ) -> WebhookIssuedResponse:
        """
        Generate and store a replacement HMAC signing key.

        Existing keys may remain usable for a bounded overlap
        period.
        """

        webhook = (
            await self._repository
            .get_webhook_for_update(
                tenant_id=tenant_id,
                webhook_id=webhook_id,
            )
        )

        if webhook is None:
            raise SettingsNotFoundError(
                namespace=(
                    f"webhook:{webhook_id}"
                )
            )

        if webhook.version != (
            request.expected_webhook_version
        ):
            raise SettingsVersionConflictError(
                namespace=(
                    f"webhook:{webhook_id}"
                ),
                expected_version=(
                    request
                    .expected_webhook_version
                ),
                current_version=(
                    webhook.version
                ),
            )

        if webhook.state == "revoked":
            raise SettingsOperationNotAllowedError(
                operation=(
                    "webhook.signing.rotate"
                ),
                reason=(
                    "A revoked webhook cannot rotate "
                    "its signing key."
                ),
            )

        generated = (
            WebhookSigningManager.generate_secret(
                lifetime_days=(
                    request.lifetime_days
                )
            )
        )

        stored: StoredWebhookSigningSecret | None = None

        old_credentials = tuple(
            credential
            for credential
            in webhook.signing_credentials
            if credential.state
            in {
                "current",
                "expiring",
                "rotating",
            }
        )

        now = datetime.now(
            UTC
        )

        overlap_end = (
            now
            + timedelta(
                minutes=request.overlap_minutes
            )
        )

        try:
            stored = (
                await self._signing_secret_store.put(
                    tenant_id=tenant_id,
                    webhook_id=webhook_id,
                    credential_id=(
                        generated.credential_id
                    ),
                    value=generated.value,
                    actor_id=actor_id,
                )
            )

            if request.overlap_minutes > 0:
                await self._repository.mark_signing_credentials_rotating(
                    tenant_id=tenant_id,
                    webhook_id=webhook_id,
                    overlap_ends_at=(
                        overlap_end
                    ),
                )

            else:
                await self._repository.revoke_signing_credentials(
                    tenant_id=tenant_id,
                    webhook_id=webhook_id,
                    actor_id=actor_id,
                    revoked_at=now,
                )

            await self._repository.create_signing_credential(
                credential_id=(
                    generated.credential_id
                ),
                tenant_id=tenant_id,
                webhook_id=webhook_id,
                actor_id=actor_id,
                algorithm="hmac-sha256",
                state="current",
                secret_reference=(
                    stored.reference
                ),
                secret_prefix=(
                    generated.reference_hint
                ),
                secret_hash=(
                    generated.verifier_hash
                ),
                fingerprint=(
                    generated.fingerprint
                ),
                expires_at=(
                    generated.expires_at
                ),
            )

            #
            # Increment webhook version so an administrator
            # editing an older webhook draft receives a
            # concurrency conflict.
            #
            updated = (
                await self._repository.update_webhook(
                    tenant_id=tenant_id,
                    webhook_id=webhook_id,
                    expected_version=(
                        webhook.version
                    ),
                    actor_id=actor_id,
                    values={},
                )
            )

            #
            # update_webhook() intentionally returns without a
            # version increment for an empty values dict.
            # Therefore rotate by updating state to its current
            # value through the version-constrained state
            # method.
            #
            if updated.version == webhook.version:
                updated = (
                    await self._repository
                    .set_webhook_state(
                        tenant_id=tenant_id,
                        webhook_id=webhook_id,
                        expected_version=(
                            webhook.version
                        ),
                        actor_id=actor_id,
                        state=webhook.state,
                    )
                )

            await self._write_audit(
                tenant_id=tenant_id,
                actor_id=actor_id,
                event_type=(
                    "webhook.signing.rotated"
                ),
                resource_id=str(
                    webhook_id
                ),
                correlation_id=correlation_id,
                payload={
                    "signing_credential_id":
                        str(
                            generated
                            .credential_id
                        ),

                    "overlap_minutes":
                        request.overlap_minutes,

                    "previous_signing_credentials":
                        len(
                            old_credentials
                        ),

                    "expires_at":
                        (
                            generated.expires_at
                            .isoformat()
                            if generated.expires_at
                            is not None
                            else None
                        ),

                    "reason_provided":
                        bool(request.reason),
                },
            )

            await self._session.commit()

        except Exception:
            await self._session.rollback()

            if stored is not None:
                await self._compensate_secret_delete(
                    tenant_id=tenant_id,
                    reference=stored.reference,
                    actor_id=actor_id,
                )

            raise

        if request.overlap_minutes == 0:
            for credential in old_credentials:
                await self._best_effort_secret_revoke(
                    tenant_id=tenant_id,
                    reference=(
                        credential
                        .secret_reference
                    ),
                    actor_id=actor_id,
                )

        return WebhookIssuedResponse(
            webhook=self._webhook_to_schema(
                updated
            ),
            signing_secret=(
                self._issued_secret_schema(
                    generated
                )
            ),
        )


    # ========================================================
    # Test
    # ========================================================

    async def test_webhook(
        self,
        *,
        tenant_id: UUID,
        actor_id: UUID,
        webhook_id: UUID,
        request: TestWebhookRequest,
        correlation_id: str,
    ) -> TestWebhookResponse:
        webhook = await self._repository.require_webhook(
            tenant_id=tenant_id,
            webhook_id=webhook_id,
        )

        if webhook.state != "active":
            raise SettingsOperationNotAllowedError(
                operation="webhook.test",
                reason=(
                    "Only active webhooks can receive "
                    "test deliveries."
                ),
            )

        #
        # Revalidate destination at queue time. The delivery
        # worker must validate again immediately before the
        # outbound connection.
        #
        await self._destination_policy.validate(
            webhook.endpoint_url
        )

        queued = await self._test_dispatcher.enqueue(
            tenant_id=tenant_id,
            webhook_id=webhook_id,
            event_type=request.event_type,
            actor_id=actor_id,
            correlation_id=correlation_id,
        )

        try:
            await self._write_audit(
                tenant_id=tenant_id,
                actor_id=actor_id,
                event_type=(
                    "webhook.test.requested"
                ),
                resource_id=str(
                    webhook_id
                ),
                correlation_id=correlation_id,
                payload={
                    "delivery_id":
                        str(
                            queued.delivery_id
                        ),

                    "event_type":
                        request.event_type,
                },
            )

            await self._session.commit()

        except Exception:
            await self._session.rollback()
            raise

        return TestWebhookResponse(
            webhook_id=webhook_id,
            accepted=True,
            delivery_id=(
                queued.delivery_id
            ),
            requested_at=(
                queued.requested_at
            ),
            correlation_id=correlation_id,
        )


    # ========================================================
    # Delivery Evidence
    # ========================================================

    async def list_deliveries(
        self,
        *,
        tenant_id: UUID,
        webhook_id: UUID,
        limit: int = 50,
        offset: int = 0,
        state: str | None = None,
    ) -> WebhookDeliveryListResponse:
        self._validate_pagination(
            limit=limit,
            offset=offset,
        )

        page = await self._repository.list_deliveries(
            tenant_id=tenant_id,
            webhook_id=webhook_id,
            limit=limit,
            offset=offset,
            state=state,
        )

        return self._delivery_page_to_schema(
            page
        )


    # ========================================================
    # Delete / Revoke
    # ========================================================

    async def delete_webhook(
        self,
        *,
        tenant_id: UUID,
        actor_id: UUID,
        webhook_id: UUID,
        expected_version: int,
        reason: str | None,
        correlation_id: str,
    ) -> DeleteWebhookResponse:
        """
        Permanently remove a tenant-managed webhook.

        Signing credentials are revoked before deletion.

        The database deletion cascades signing metadata and
        delivery evidence according to model configuration.
        """

        webhook = (
            await self._repository
            .get_webhook_for_update(
                tenant_id=tenant_id,
                webhook_id=webhook_id,
            )
        )

        if webhook is None:
            raise SettingsNotFoundError(
                namespace=(
                    f"webhook:{webhook_id}"
                )
            )

        if webhook.version != expected_version:
            raise SettingsVersionConflictError(
                namespace=(
                    f"webhook:{webhook_id}"
                ),
                expected_version=(
                    expected_version
                ),
                current_version=(
                    webhook.version
                ),
            )

        if (
            webhook.managed
            or webhook.read_only
        ):
            raise SettingsOperationNotAllowedError(
                operation="webhook.delete",
                reason=(
                    "Managed or read-only webhooks "
                    "cannot be deleted."
                ),
            )

        active_credentials = tuple(
            credential
            for credential
            in webhook.signing_credentials
            if credential.state != "revoked"
        )

        try:
            revoked_count = (
                await self._repository
                .revoke_signing_credentials(
                    tenant_id=tenant_id,
                    webhook_id=webhook_id,
                    actor_id=actor_id,
                )
            )

            await self._write_audit(
                tenant_id=tenant_id,
                actor_id=actor_id,
                event_type="webhook.deleted",
                resource_id=str(
                    webhook_id
                ),
                correlation_id=correlation_id,
                payload={
                    "signing_credentials_revoked":
                        revoked_count,

                    "reason_provided":
                        bool(reason),
                },
            )

            await self._session.execute(
                delete(
                    WebhookSubscriptionModel
                )
                .where(
                    WebhookSubscriptionModel.tenant_id
                    == tenant_id,

                    WebhookSubscriptionModel.id
                    == webhook_id,

                    WebhookSubscriptionModel.version
                    == expected_version,
                )
            )

            await self._session.commit()

        except Exception:
            await self._session.rollback()
            raise

        #
        # Protected secret-store revocation occurs after the
        # SQL transaction commits. A production system should
        # preferably put these revocations in a durable outbox
        # rather than relying solely on best effort.
        #
        for credential in active_credentials:
            await self._best_effort_secret_revoke(
                tenant_id=tenant_id,
                reference=(
                    credential.secret_reference
                ),
                actor_id=actor_id,
            )

        return DeleteWebhookResponse(
            webhook_id=webhook_id,
            deleted=True,
            signing_credentials_revoked=(
                revoked_count
            ),
            correlation_id=correlation_id,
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
                code="WEBHOOK_LIMIT_INVALID",
            )

        if offset < 0:
            raise SettingsValidationError(
                field="offset",
                message=(
                    "Offset must not be negative."
                ),
                code="WEBHOOK_OFFSET_INVALID",
            )


    # ========================================================
    # Schema Conversion
    # ========================================================

    @staticmethod
    def _usable_signing_credentials(
        record: WebhookRecord,
    ) -> list[
        WebhookSigningCredentialRecord
    ]:
        return [
            credential
            for credential
            in record.signing_credentials
            if (
                WebhookSigningManager.is_usable(
                    state=credential.state,
                    expires_at=(
                        credential.expires_at
                    ),
                    rotation_overlap_ends_at=(
                        credential
                        .rotation_overlap_ends_at
                    ),
                )
            )
        ]


    @classmethod
    def _webhook_to_schema(
        cls,
        record: WebhookRecord,
    ) -> WebhookSubscription:
        usable = (
            cls._usable_signing_credentials(
                record
            )
        )

        if usable:
            credential = usable[0]

        elif record.signing_credentials:
            credential = (
                record.signing_credentials[0]
            )

        else:
            raise SettingsValidationError(
                field="signing",
                message=(
                    "Webhook has no signing credential."
                ),
                code=(
                    "WEBHOOK_SIGNING_CREDENTIAL_MISSING"
                ),
            )

        signing = WebhookSigningMetadata(
            credential_id=credential.id,
            algorithm=credential.algorithm,
            state=credential.state,
            version=credential.version,
            fingerprint=(
                credential.fingerprint
            ),
            created_at=credential.created_at,
            created_by=credential.created_by,
            expires_at=credential.expires_at,
            revoked_at=credential.revoked_at,
            revoked_by=credential.revoked_by,
            rotation_overlap_ends_at=(
                credential
                .rotation_overlap_ends_at
            ),
        )

        return WebhookSubscription(
            id=record.id,
            name=record.name,
            description=record.description,
            state=record.state,
            endpoint_url=record.endpoint_url,
            event_types=list(
                record.event_types
            ),
            environments=list(
                record.environments
            ),
            resource_types=list(
                record.resource_types
            ),
            include_audit_metadata=(
                record.include_audit_metadata
            ),
            retry_policy=(
                WebhookRetryPolicy.model_validate(
                    record.retry_policy
                )
            ),
            dead_letter_policy=(
                WebhookDeadLetterPolicy
                .model_validate(
                    record
                    .dead_letter_policy
                )
            ),
            signing=signing,
            deliveries_24h=(
                record.deliveries_24h
            ),
            failures_24h=(
                record.failures_24h
            ),
            last_delivery_at=(
                record.last_delivery_at
            ),
            last_successful_delivery_at=(
                record
                .last_successful_delivery_at
            ),
            last_failure_at=(
                record.last_failure_at
            ),
            last_error_code=(
                record.last_error_code
            ),
            managed=record.managed,
            read_only=record.read_only,
            version=record.version,
            created_at=record.created_at,
            created_by=record.created_by,
            updated_at=record.updated_at,
            updated_by=record.updated_by,
        )


    @classmethod
    def _webhook_page_to_schema(
        cls,
        page: WebhookPage,
    ) -> WebhookSubscriptionListResponse:
        return WebhookSubscriptionListResponse(
            items=[
                cls._webhook_to_schema(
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
    def _delivery_to_schema(
        record: WebhookDeliveryRecordData,
    ) -> WebhookDeliveryRecord:
        return WebhookDeliveryRecord(
            id=record.id,
            webhook_id=record.webhook_id,
            event_id=record.event_id,
            event_type=record.event_type,
            state=record.state,
            attempt=record.attempt,
            response_status=(
                record.response_status
            ),
            latency_ms=record.latency_ms,
            next_attempt_at=(
                record.next_attempt_at
            ),
            delivered_at=(
                record.delivered_at
            ),
            error_code=record.error_code,
            error_message=(
                record.error_message
            ),
            correlation_id=(
                record.correlation_id
            ),
            created_at=record.created_at,
            updated_at=record.updated_at,
        )


    @classmethod
    def _delivery_page_to_schema(
        cls,
        page: WebhookDeliveryPage,
    ) -> WebhookDeliveryListResponse:
        return WebhookDeliveryListResponse(
            items=[
                cls._delivery_to_schema(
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
    def _issued_secret_schema(
        generated:
            GeneratedWebhookSigningSecret,
    ) -> IssuedWebhookSigningSecret:
        return IssuedWebhookSigningSecret(
            value=generated.value,
            algorithm="hmac-sha256",
            metadata=OneTimeSecretMetadata(
                credential_id=str(
                    generated.credential_id
                ),
                fingerprint=(
                    generated.fingerprint
                ),
                version="1",
                created_at=(
                    generated.created_at
                ),
                expires_at=(
                    generated.expires_at
                ),
                displayed_once=True,
            ),
        )


    # ========================================================
    # Protected Secret Compensation
    # ========================================================

    async def _compensate_secret_delete(
        self,
        *,
        tenant_id: UUID,
        reference: str,
        actor_id: UUID,
    ) -> None:
        try:
            await self._signing_secret_store.delete(
                tenant_id=tenant_id,
                reference=reference,
                actor_id=actor_id,
            )

        except Exception:
            return


    async def _best_effort_secret_revoke(
        self,
        *,
        tenant_id: UUID,
        reference: str,
        actor_id: UUID,
    ) -> None:
        try:
            await self._signing_secret_store.revoke(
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
        Queue a non-secret webhook audit event.

        Never put:

            generated.value
            secret_hash
            secret_reference

        into the payload.
        """

        if self._audit_writer is None:
            return

        await self._audit_writer(
            session=self._session,
            tenant_id=tenant_id,
            actor_id=actor_id,
            event_type=event_type,
            resource_type="webhook",
            resource_id=resource_id,
            correlation_id=correlation_id,
            payload=dict(
                payload
            ),
        )
