"""
Persistence repository for OSHA Webhook Settings.

Responsibilities:

- tenant-scoped webhook lookup and pagination
- webhook creation
- optimistic-concurrency metadata updates
- enable / disable / revoke state transitions
- signing-credential metadata persistence
- signing-credential rotation and revocation state
- delivery evidence creation and updates
- bounded retry/dead-letter state persistence
- aggregate webhook posture

This repository deliberately does NOT:

- perform authorization
- generate signing secrets
- expose signing-secret hashes to API responses
- sign webhook payloads
- perform outbound HTTP requests
- perform DNS or SSRF validation
- write raw webhook request/response bodies
- write audit events
- commit transactions

The webhook service owns transaction boundaries.
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import UTC
from datetime import datetime
from typing import Any
from uuid import UUID

from sqlalchemy import func
from sqlalchemy import select
from sqlalchemy import update
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.orm import selectinload

from ..exceptions import SettingsNotFoundError
from ..exceptions import SettingsOperationNotAllowedError
from ..exceptions import SettingsVersionConflictError

from .models import WebhookDeliveryModel
from .models import WebhookSigningCredentialModel
from .models import WebhookSubscriptionModel


# ============================================================
# Repository Records
# ============================================================


@dataclass(frozen=True, slots=True)
class WebhookSigningCredentialRecord:
    """
    Internal signing-credential persistence record.

    secret_hash is internal cryptographic material and must
    never be passed to browser-facing serialization.
    """

    id: UUID
    tenant_id: UUID
    webhook_id: UUID

    algorithm: str
    state: str

    secret_prefix: str | None
    secret_hash: str
    fingerprint: str | None

    version: int

    created_at: datetime
    created_by: UUID

    expires_at: datetime | None

    revoked_at: datetime | None
    revoked_by: UUID | None

    rotation_overlap_ends_at: datetime | None


@dataclass(frozen=True, slots=True)
class WebhookRecord:
    """Persistence-neutral webhook subscription."""

    id: UUID
    tenant_id: UUID

    name: str
    description: str | None

    state: str
    endpoint_url: str

    event_types: tuple[
        str,
        ...,
    ]

    environments: tuple[
        str,
        ...,
    ]

    resource_types: tuple[
        str,
        ...,
    ]

    include_audit_metadata: bool

    retry_policy: dict[
        str,
        Any,
    ]

    dead_letter_policy: dict[
        str,
        Any,
    ]

    deliveries_24h: int
    failures_24h: int

    last_delivery_at: datetime | None

    last_successful_delivery_at: datetime | None

    last_failure_at: datetime | None

    last_error_code: str | None

    managed: bool
    read_only: bool

    version: int

    created_at: datetime
    created_by: UUID

    updated_at: datetime
    updated_by: UUID

    signing_credentials: tuple[
        WebhookSigningCredentialRecord,
        ...,
    ]


@dataclass(frozen=True, slots=True)
class WebhookPage:
    """Paginated webhook subscription result."""

    items: tuple[
        WebhookRecord,
        ...,
    ]

    limit: int
    offset: int
    total: int


@dataclass(frozen=True, slots=True)
class WebhookDeliveryRecordData:
    """Persistence-neutral webhook delivery evidence."""

    id: UUID
    tenant_id: UUID

    webhook_id: UUID

    event_id: str | None
    event_reference: str | None
    event_type: str

    state: str
    attempt: int

    request_body_hash: str | None

    signing_credential_id: UUID | None

    response_status: int | None
    latency_ms: int | None

    response_body_hash: str | None

    next_attempt_at: datetime | None

    delivered_at: datetime | None

    dead_lettered_at: datetime | None

    error_code: str | None
    error_message: str | None

    correlation_id: str | None

    created_at: datetime
    updated_at: datetime


@dataclass(frozen=True, slots=True)
class WebhookDeliveryPage:
    """Paginated delivery-evidence result."""

    items: tuple[
        WebhookDeliveryRecordData,
        ...,
    ]

    limit: int
    offset: int
    total: int


@dataclass(frozen=True, slots=True)
class WebhookPosture:
    """Aggregate webhook posture."""

    active_webhooks: int
    degraded_webhooks: int
    disabled_webhooks: int

    deliveries_24h: int
    failures_24h: int


# ============================================================
# Repository
# ============================================================


class WebhookRepository:
    """
    Persistence repository for webhook resources.

    Every public resource operation requires tenant_id.
    """

    def __init__(
        self,
        session: AsyncSession,
    ) -> None:
        self._session = session


    # ========================================================
    # Webhook Read
    # ========================================================

    async def get_webhook(
        self,
        *,
        tenant_id: UUID,
        webhook_id: UUID,
    ) -> WebhookRecord | None:
        """Return one tenant-scoped webhook subscription."""

        statement = (
            select(
                WebhookSubscriptionModel
            )
            .options(
                selectinload(
                    WebhookSubscriptionModel
                    .signing_credentials
                )
            )
            .where(
                WebhookSubscriptionModel.tenant_id
                == tenant_id,

                WebhookSubscriptionModel.id
                == webhook_id,
            )
            .limit(1)
        )


        result = await self._session.execute(
            statement
        )

        model = result.scalar_one_or_none()


        if model is None:
            return None


        return self._to_webhook_record(
            model
        )


    async def require_webhook(
        self,
        *,
        tenant_id: UUID,
        webhook_id: UUID,
    ) -> WebhookRecord:
        """Return one webhook or raise not-found."""

        webhook = await self.get_webhook(
            tenant_id=tenant_id,
            webhook_id=webhook_id,
        )


        if webhook is None:
            raise SettingsNotFoundError(
                namespace=(
                    f"webhook:{webhook_id}"
                )
            )


        return webhook


    async def get_webhook_for_update(
        self,
        *,
        tenant_id: UUID,
        webhook_id: UUID,
    ) -> WebhookRecord | None:
        """
        Return one webhook while holding a row-level lock.

        Use for signing-secret rotation and destructive
        lifecycle operations.
        """

        statement = (
            select(
                WebhookSubscriptionModel
            )
            .options(
                selectinload(
                    WebhookSubscriptionModel
                    .signing_credentials
                )
            )
            .where(
                WebhookSubscriptionModel.tenant_id
                == tenant_id,

                WebhookSubscriptionModel.id
                == webhook_id,
            )
            .with_for_update()
        )


        result = await self._session.execute(
            statement
        )

        model = result.scalar_one_or_none()


        if model is None:
            return None


        return self._to_webhook_record(
            model
        )


    # ========================================================
    # Webhook List
    # ========================================================

    async def list_webhooks(
        self,
        *,
        tenant_id: UUID,
        limit: int = 50,
        offset: int = 0,
        state: str | None = None,
    ) -> WebhookPage:
        """List tenant-scoped webhook subscriptions."""

        predicates = [
            WebhookSubscriptionModel.tenant_id
            == tenant_id,
        ]


        if state is not None:
            predicates.append(
                WebhookSubscriptionModel.state
                == state
            )


        count_statement = (
            select(
                func.count(
                    WebhookSubscriptionModel.id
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
                WebhookSubscriptionModel
            )
            .options(
                selectinload(
                    WebhookSubscriptionModel
                    .signing_credentials
                )
            )
            .where(
                *predicates
            )
            .order_by(
                WebhookSubscriptionModel.name.asc(),
                WebhookSubscriptionModel.id.asc(),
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


        return WebhookPage(
            items=tuple(
                self._to_webhook_record(
                    model
                )
                for model in models
            ),
            limit=limit,
            offset=offset,
            total=total,
        )


    # ========================================================
    # Webhook Create
    # ========================================================

    async def create_webhook(
        self,
        *,
        webhook_id: UUID,
        tenant_id: UUID,
        actor_id: UUID,
        name: str,
        description: str | None,
        state: str,
        endpoint_url: str,
        event_types: list[str],
        environments: list[str],
        resource_types: list[str],
        include_audit_metadata: bool,
        retry_policy: dict[str, Any],
        dead_letter_policy: dict[str, Any],
        managed: bool = False,
        read_only: bool = False,
    ) -> WebhookRecord:
        """Create one webhook subscription."""

        now = datetime.now(
            UTC
        )


        model = WebhookSubscriptionModel(
            id=webhook_id,
            tenant_id=tenant_id,
            name=name,
            description=description,
            state=state,
            endpoint_url=endpoint_url,
            event_types=list(
                event_types
            ),
            environments=list(
                environments
            ),
            resource_types=list(
                resource_types
            ),
            include_audit_metadata=(
                include_audit_metadata
            ),
            retry_policy=dict(
                retry_policy
            ),
            dead_letter_policy=dict(
                dead_letter_policy
            ),
            deliveries_24h=0,
            failures_24h=0,
            last_delivery_at=None,
            last_successful_delivery_at=None,
            last_failure_at=None,
            last_error_code=None,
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


        return await self.require_webhook(
            tenant_id=tenant_id,
            webhook_id=webhook_id,
        )


    # ========================================================
    # Webhook Update
    # ========================================================

    async def update_webhook(
        self,
        *,
        tenant_id: UUID,
        webhook_id: UUID,
        expected_version: int,
        actor_id: UUID,
        values: dict[str, Any],
    ) -> WebhookRecord:
        """Update editable webhook metadata."""

        current = await self.require_webhook(
            tenant_id=tenant_id,
            webhook_id=webhook_id,
        )


        self._require_editable(
            current,
            operation="webhook.update",
        )


        allowed = {
            "name",
            "description",
            "endpoint_url",
            "event_types",
            "environments",
            "resource_types",
            "include_audit_metadata",
            "retry_policy",
            "dead_letter_policy",
        }


        update_values = {
            key: value
            for key, value in values.items()
            if key in allowed
        }


        if not update_values:
            return current


        update_values.update(
            {
                "version":
                    WebhookSubscriptionModel.version
                    + 1,

                "updated_at":
                    datetime.now(
                        UTC
                    ),

                "updated_by":
                    actor_id,
            }
        )


        return await self._versioned_webhook_update(
            tenant_id=tenant_id,
            webhook_id=webhook_id,
            expected_version=expected_version,
            values=update_values,
        )


    # ========================================================
    # Webhook State
    # ========================================================

    async def set_webhook_state(
        self,
        *,
        tenant_id: UUID,
        webhook_id: UUID,
        expected_version: int,
        actor_id: UUID,
        state: str,
    ) -> WebhookRecord:
        """Update webhook lifecycle state."""

        current = await self.require_webhook(
            tenant_id=tenant_id,
            webhook_id=webhook_id,
        )


        self._require_editable(
            current,
            operation="webhook.state.update",
        )


        if current.state == "revoked":
            raise SettingsOperationNotAllowedError(
                operation=(
                    "webhook.state.update"
                ),
                reason=(
                    "A revoked webhook cannot be "
                    "reactivated."
                ),
            )


        return await self._versioned_webhook_update(
            tenant_id=tenant_id,
            webhook_id=webhook_id,
            expected_version=expected_version,
            values={
                "state":
                    state,

                "version":
                    WebhookSubscriptionModel.version
                    + 1,

                "updated_at":
                    datetime.now(
                        UTC
                    ),

                "updated_by":
                    actor_id,
            },
        )


    # ========================================================
    # Signing Credential Read
    # ========================================================

    async def get_signing_credential(
        self,
        *,
        tenant_id: UUID,
        credential_id: UUID,
    ) -> WebhookSigningCredentialRecord | None:
        """
        Return signing verifier metadata.

        This is internal. secret_hash must never be serialized
        to external API responses.
        """

        statement = (
            select(
                WebhookSigningCredentialModel
            )
            .where(
                WebhookSigningCredentialModel.tenant_id
                == tenant_id,

                WebhookSigningCredentialModel.id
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


        return self._to_signing_record(
            model
        )


    async def get_current_signing_credentials(
        self,
        *,
        tenant_id: UUID,
        webhook_id: UUID,
    ) -> tuple[
        WebhookSigningCredentialRecord,
        ...,
    ]:
        """
        Return current/rotating credentials for signing.

        The delivery layer must apply expiration and overlap
        checks before selecting a credential.
        """

        statement = (
            select(
                WebhookSigningCredentialModel
            )
            .where(
                WebhookSigningCredentialModel.tenant_id
                == tenant_id,

                WebhookSigningCredentialModel.webhook_id
                == webhook_id,

                WebhookSigningCredentialModel.state.in_(
                    [
                        "current",
                        "rotating",
                        "expiring",
                    ]
                ),
            )
            .order_by(
                WebhookSigningCredentialModel.created_at.desc(),
                WebhookSigningCredentialModel.id.desc(),
            )
        )


        result = await self._session.execute(
            statement
        )


        return tuple(
            self._to_signing_record(
                model
            )
            for model
            in result.scalars().all()
        )


    # ========================================================
    # Signing Credential Create
    # ========================================================

    async def create_signing_credential(
        self,
        *,
        credential_id: UUID,
        tenant_id: UUID,
        webhook_id: UUID,
        actor_id: UUID,
        algorithm: str,
        state: str,
        secret_prefix: str | None,
        secret_hash: str,
        fingerprint: str | None,
        expires_at: datetime | None,
        rotation_overlap_ends_at:
            datetime | None = None,
    ) -> WebhookSigningCredentialRecord:
        """
        Persist webhook signing verifier metadata.

        secret_hash must not be the plaintext signing secret.
        """

        await self.require_webhook(
            tenant_id=tenant_id,
            webhook_id=webhook_id,
        )


        now = datetime.now(
            UTC
        )


        model = WebhookSigningCredentialModel(
            id=credential_id,
            tenant_id=tenant_id,
            webhook_id=webhook_id,
            algorithm=algorithm,
            state=state,
            secret_prefix=secret_prefix,
            secret_hash=secret_hash,
            fingerprint=fingerprint,
            version=1,
            created_at=now,
            created_by=actor_id,
            expires_at=expires_at,
            revoked_at=None,
            revoked_by=None,
            rotation_overlap_ends_at=(
                rotation_overlap_ends_at
            ),
        )


        self._session.add(
            model
        )

        await self._session.flush()


        record = await self.get_signing_credential(
            tenant_id=tenant_id,
            credential_id=credential_id,
        )


        if record is None:
            raise RuntimeError(
                "Webhook signing credential was created "
                "but could not be reloaded."
            )


        return record


    # ========================================================
    # Signing Rotation
    # ========================================================

    async def mark_signing_credentials_rotating(
        self,
        *,
        tenant_id: UUID,
        webhook_id: UUID,
        overlap_ends_at: datetime,
    ) -> int:
        """Mark existing signing credentials as rotating."""

        statement = (
            update(
                WebhookSigningCredentialModel
            )
            .where(
                WebhookSigningCredentialModel.tenant_id
                == tenant_id,

                WebhookSigningCredentialModel.webhook_id
                == webhook_id,

                WebhookSigningCredentialModel.state.in_(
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
            result.rowcount
            or 0
        )


    async def revoke_signing_credentials(
        self,
        *,
        tenant_id: UUID,
        webhook_id: UUID,
        actor_id: UUID,
        revoked_at: datetime | None = None,
    ) -> int:
        """Revoke all active webhook signing credentials."""

        timestamp = (
            revoked_at
            or datetime.now(
                UTC
            )
        )


        statement = (
            update(
                WebhookSigningCredentialModel
            )
            .where(
                WebhookSigningCredentialModel.tenant_id
                == tenant_id,

                WebhookSigningCredentialModel.webhook_id
                == webhook_id,

                WebhookSigningCredentialModel.state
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
            result.rowcount
            or 0
        )


    # ========================================================
    # Delivery Create
    # ========================================================

    async def create_delivery(
        self,
        *,
        delivery_id: UUID,
        tenant_id: UUID,
        webhook_id: UUID,
        event_type: str,
        state: str,
        attempt: int,
        event_id: str | None = None,
        event_reference: str | None = None,
        request_body_hash: str | None = None,
        signing_credential_id:
            UUID | None = None,
        correlation_id: str | None = None,
    ) -> WebhookDeliveryRecordData:
        """Create non-secret webhook delivery evidence."""

        await self.require_webhook(
            tenant_id=tenant_id,
            webhook_id=webhook_id,
        )


        now = datetime.now(
            UTC
        )


        model = WebhookDeliveryModel(
            id=delivery_id,
            tenant_id=tenant_id,
            webhook_id=webhook_id,
            event_id=event_id,
            event_reference=event_reference,
            event_type=event_type,
            state=state,
            attempt=attempt,
            request_body_hash=request_body_hash,
            signing_credential_id=(
                signing_credential_id
            ),
            response_status=None,
            latency_ms=None,
            response_body_hash=None,
            next_attempt_at=None,
            delivered_at=None,
            dead_lettered_at=None,
            error_code=None,
            error_message=None,
            correlation_id=correlation_id,
            created_at=now,
            updated_at=now,
        )


        self._session.add(
            model
        )

        await self._session.flush()


        return self._to_delivery_record(
            model
        )


    # ========================================================
    # Delivery Read
    # ========================================================

    async def get_delivery(
        self,
        *,
        tenant_id: UUID,
        delivery_id: UUID,
    ) -> WebhookDeliveryRecordData | None:
        statement = (
            select(
                WebhookDeliveryModel
            )
            .where(
                WebhookDeliveryModel.tenant_id
                == tenant_id,

                WebhookDeliveryModel.id
                == delivery_id,
            )
            .limit(1)
        )


        result = await self._session.execute(
            statement
        )

        model = result.scalar_one_or_none()


        if model is None:
            return None


        return self._to_delivery_record(
            model
        )


    async def list_deliveries(
        self,
        *,
        tenant_id: UUID,
        webhook_id: UUID,
        limit: int = 50,
        offset: int = 0,
        state: str | None = None,
    ) -> WebhookDeliveryPage:
        """List non-secret delivery evidence."""

        await self.require_webhook(
            tenant_id=tenant_id,
            webhook_id=webhook_id,
        )


        predicates = [
            WebhookDeliveryModel.tenant_id
            == tenant_id,

            WebhookDeliveryModel.webhook_id
            == webhook_id,
        ]


        if state is not None:
            predicates.append(
                WebhookDeliveryModel.state
                == state
            )


        count_statement = (
            select(
                func.count(
                    WebhookDeliveryModel.id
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
                WebhookDeliveryModel
            )
            .where(
                *predicates
            )
            .order_by(
                WebhookDeliveryModel.created_at.desc(),
                WebhookDeliveryModel.id.desc(),
            )
            .limit(limit)
            .offset(offset)
        )


        result = await self._session.execute(
            statement
        )


        return WebhookDeliveryPage(
            items=tuple(
                self._to_delivery_record(
                    model
                )
                for model
                in result.scalars().all()
            ),
            limit=limit,
            offset=offset,
            total=total,
        )


    # ========================================================
    # Delivery Result
    # ========================================================

    async def update_delivery_result(
        self,
        *,
        tenant_id: UUID,
        delivery_id: UUID,
        state: str,
        response_status: int | None,
        latency_ms: int | None,
        response_body_hash: str | None,
        next_attempt_at: datetime | None,
        delivered_at: datetime | None,
        dead_lettered_at: datetime | None,
        error_code: str | None,
        error_message: str | None,
        attempt: int | None = None,
    ) -> WebhookDeliveryRecordData:
        """Persist delivery result and retry metadata."""

        values: dict[
            str,
            Any,
        ] = {
            "state":
                state,

            "response_status":
                response_status,

            "latency_ms":
                latency_ms,

            "response_body_hash":
                response_body_hash,

            "next_attempt_at":
                next_attempt_at,

            "delivered_at":
                delivered_at,

            "dead_lettered_at":
                dead_lettered_at,

            "error_code":
                error_code,

            "error_message":
                error_message,

            "updated_at":
                datetime.now(
                    UTC
                ),
        }


        if attempt is not None:
            values["attempt"] = (
                attempt
            )


        statement = (
            update(
                WebhookDeliveryModel
            )
            .where(
                WebhookDeliveryModel.tenant_id
                == tenant_id,

                WebhookDeliveryModel.id
                == delivery_id,
            )
            .values(
                **values
            )
            .returning(
                WebhookDeliveryModel.id
            )
        )


        result = await self._session.execute(
            statement
        )

        updated_id = result.scalar_one_or_none()


        if updated_id is None:
            raise SettingsNotFoundError(
                namespace=(
                    f"webhook-delivery:"
                    f"{delivery_id}"
                )
            )


        record = await self.get_delivery(
            tenant_id=tenant_id,
            delivery_id=delivery_id,
        )


        if record is None:
            raise RuntimeError(
                "Webhook delivery was updated but could "
                "not be reloaded."
            )


        return record


    # ========================================================
    # Webhook Delivery Summary
    # ========================================================

    async def record_webhook_delivery_result(
        self,
        *,
        tenant_id: UUID,
        webhook_id: UUID,
        successful: bool,
        occurred_at: datetime,
        error_code: str | None = None,
    ) -> None:
        """Update lightweight webhook delivery posture."""

        values: dict[
            str,
            Any,
        ] = {
            "deliveries_24h":
                WebhookSubscriptionModel.deliveries_24h
                + 1,

            "last_delivery_at":
                occurred_at,

            "updated_at":
                datetime.now(
                    UTC
                ),
        }


        if successful:
            values[
                "last_successful_delivery_at"
            ] = occurred_at

            values[
                "last_error_code"
            ] = None

        else:
            values[
                "failures_24h"
            ] = (
                WebhookSubscriptionModel.failures_24h
                + 1
            )

            values[
                "last_failure_at"
            ] = occurred_at

            values[
                "last_error_code"
            ] = error_code


        await self._session.execute(
            update(
                WebhookSubscriptionModel
            )
            .where(
                WebhookSubscriptionModel.tenant_id
                == tenant_id,

                WebhookSubscriptionModel.id
                == webhook_id,
            )
            .values(
                **values
            )
        )


    # ========================================================
    # Aggregate Posture
    # ========================================================

    async def get_posture(
        self,
        *,
        tenant_id: UUID,
    ) -> WebhookPosture:
        """Return aggregate webhook posture."""

        active_statement = select(
            func.count(
                WebhookSubscriptionModel.id
            )
        ).where(
            WebhookSubscriptionModel.tenant_id
            == tenant_id,

            WebhookSubscriptionModel.state
            == "active",
        )


        degraded_statement = select(
            func.count(
                WebhookSubscriptionModel.id
            )
        ).where(
            WebhookSubscriptionModel.tenant_id
            == tenant_id,

            WebhookSubscriptionModel.state
            .in_(
                [
                    "degraded",
                    "error",
                ]
            ),
        )


        disabled_statement = select(
            func.count(
                WebhookSubscriptionModel.id
            )
        ).where(
            WebhookSubscriptionModel.tenant_id
            == tenant_id,

            WebhookSubscriptionModel.state
            == "disabled",
        )


        deliveries_statement = select(
            func.coalesce(
                func.sum(
                    WebhookSubscriptionModel
                    .deliveries_24h
                ),
                0,
            )
        ).where(
            WebhookSubscriptionModel.tenant_id
            == tenant_id
        )


        failures_statement = select(
            func.coalesce(
                func.sum(
                    WebhookSubscriptionModel
                    .failures_24h
                ),
                0,
            )
        ).where(
            WebhookSubscriptionModel.tenant_id
            == tenant_id
        )


        active = (
            await self._session.execute(
                active_statement
            )
        ).scalar_one()


        degraded = (
            await self._session.execute(
                degraded_statement
            )
        ).scalar_one()


        disabled = (
            await self._session.execute(
                disabled_statement
            )
        ).scalar_one()


        deliveries = (
            await self._session.execute(
                deliveries_statement
            )
        ).scalar_one()


        failures = (
            await self._session.execute(
                failures_statement
            )
        ).scalar_one()


        return WebhookPosture(
            active_webhooks=int(
                active
            ),
            degraded_webhooks=int(
                degraded
            ),
            disabled_webhooks=int(
                disabled
            ),
            deliveries_24h=int(
                deliveries
            ),
            failures_24h=int(
                failures
            ),
        )


    # ========================================================
    # Versioned Webhook Update
    # ========================================================

    async def _versioned_webhook_update(
        self,
        *,
        tenant_id: UUID,
        webhook_id: UUID,
        expected_version: int,
        values: dict[str, Any],
    ) -> WebhookRecord:
        """Perform an atomic version-constrained update."""

        statement = (
            update(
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
            .values(
                **values
            )
            .returning(
                WebhookSubscriptionModel.id
            )
        )


        result = await self._session.execute(
            statement
        )

        updated_id = result.scalar_one_or_none()


        if updated_id is None:
            current = await self.get_webhook(
                tenant_id=tenant_id,
                webhook_id=webhook_id,
            )


            if current is None:
                raise SettingsNotFoundError(
                    namespace=(
                        f"webhook:{webhook_id}"
                    )
                )


            raise SettingsVersionConflictError(
                namespace=(
                    f"webhook:{webhook_id}"
                ),
                expected_version=(
                    expected_version
                ),
                current_version=(
                    current.version
                ),
            )


        return await self.require_webhook(
            tenant_id=tenant_id,
            webhook_id=webhook_id,
        )


    # ========================================================
    # Editability
    # ========================================================

    @staticmethod
    def _require_editable(
        webhook: WebhookRecord,
        *,
        operation: str,
    ) -> None:
        if (
            webhook.managed
            or webhook.read_only
        ):
            raise SettingsOperationNotAllowedError(
                operation=operation,
                reason=(
                    "The webhook is managed or read-only."
                ),
            )


    # ========================================================
    # Mapping
    # ========================================================

    @staticmethod
    def _to_signing_record(
        model: WebhookSigningCredentialModel,
    ) -> WebhookSigningCredentialRecord:
        return WebhookSigningCredentialRecord(
            id=model.id,
            tenant_id=model.tenant_id,
            webhook_id=model.webhook_id,

            algorithm=model.algorithm,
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

            revoked_at=model.revoked_at,
            revoked_by=model.revoked_by,

            rotation_overlap_ends_at=(
                model
                .rotation_overlap_ends_at
            ),
        )


    @classmethod
    def _to_webhook_record(
        cls,
        model: WebhookSubscriptionModel,
    ) -> WebhookRecord:
        signing_credentials = tuple(
            cls._to_signing_record(
                credential
            )
            for credential in sorted(
                model.signing_credentials,
                key=lambda item: (
                    item.created_at,
                    str(item.id),
                ),
                reverse=True,
            )
        )


        return WebhookRecord(
            id=model.id,
            tenant_id=model.tenant_id,

            name=model.name,
            description=model.description,

            state=model.state,
            endpoint_url=model.endpoint_url,

            event_types=tuple(
                model.event_types
            ),

            environments=tuple(
                model.environments
            ),

            resource_types=tuple(
                model.resource_types
            ),

            include_audit_metadata=(
                model.include_audit_metadata
            ),

            retry_policy=dict(
                model.retry_policy
            ),

            dead_letter_policy=dict(
                model.dead_letter_policy
            ),

            deliveries_24h=int(
                model.deliveries_24h
            ),

            failures_24h=int(
                model.failures_24h
            ),

            last_delivery_at=(
                model.last_delivery_at
            ),

            last_successful_delivery_at=(
                model
                .last_successful_delivery_at
            ),

            last_failure_at=(
                model.last_failure_at
            ),

            last_error_code=(
                model.last_error_code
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

            signing_credentials=(
                signing_credentials
            ),
        )


    @staticmethod
    def _to_delivery_record(
        model: WebhookDeliveryModel,
    ) -> WebhookDeliveryRecordData:
        return WebhookDeliveryRecordData(
            id=model.id,
            tenant_id=model.tenant_id,

            webhook_id=model.webhook_id,

            event_id=model.event_id,

            event_reference=(
                model.event_reference
            ),

            event_type=model.event_type,

            state=model.state,
            attempt=model.attempt,

            request_body_hash=(
                model.request_body_hash
            ),

            signing_credential_id=(
                model.signing_credential_id
            ),

            response_status=(
                model.response_status
            ),

            latency_ms=model.latency_ms,

            response_body_hash=(
                model.response_body_hash
            ),

            next_attempt_at=(
                model.next_attempt_at
            ),

            delivered_at=(
                model.delivered_at
            ),

            dead_lettered_at=(
                model.dead_lettered_at
            ),

            error_code=model.error_code,
            error_message=model.error_message,

            correlation_id=(
                model.correlation_id
            ),

            created_at=model.created_at,
            updated_at=model.updated_at,
        )
