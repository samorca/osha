"""
Persistence repository for OSHA Notification Settings.

Responsibilities:

- tenant-scoped notification-channel reads and pagination
- channel creation and optimistic-concurrency updates
- credential metadata persistence
- channel delivery-health metadata
- routing-rule reads and pagination
- routing-rule creation and versioned updates
- rule-to-channel relationship persistence
- collection-level versioning for transactional reordering
- notification delivery evidence persistence

This repository deliberately does NOT:

- perform authorization
- store plaintext credentials
- send notifications
- evaluate routing policy
- create incidents or tickets
- write audit events
- commit transactions

The notification service owns transaction boundaries.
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

from .models import NotificationChannelModel
from .models import NotificationDeliveryModel
from .models import NotificationRoutingRuleModel
from .models import NotificationRuleChannelModel
from .models import NotificationRuleCollectionModel


# ============================================================
# Repository Records
# ============================================================


@dataclass(frozen=True, slots=True)
class NotificationChannelRecord:
    id: UUID
    tenant_id: UUID

    name: str
    description: str | None
    type: str

    state: str
    destination: dict[str, Any]
    environment: str | None

    credential_reference: str | None
    credential_state: str
    credential_version: str | None
    credential_fingerprint: str | None
    credential_created_at: datetime | None
    credential_updated_at: datetime | None
    credential_expires_at: datetime | None
    credential_managed: bool

    deliveries_24h: int
    failures_24h: int

    last_delivery_at: datetime | None
    last_successful_delivery_at: datetime | None
    last_failure_at: datetime | None

    managed: bool
    read_only: bool

    version: int

    created_at: datetime
    created_by: UUID

    updated_at: datetime
    updated_by: UUID


@dataclass(frozen=True, slots=True)
class NotificationChannelPage:
    items: tuple[
        NotificationChannelRecord,
        ...,
    ]

    limit: int
    offset: int
    total: int


@dataclass(frozen=True, slots=True)
class NotificationRuleRecord:
    id: UUID
    tenant_id: UUID

    name: str
    description: str | None

    state: str
    enabled: bool
    order: int

    minimum_severity: str

    event_types: tuple[str, ...]
    environments: tuple[str, ...]
    resource_types: tuple[str, ...]
    owner_teams: tuple[str, ...]

    channel_ids: tuple[UUID, ...]

    delivery_mode: str
    digest_frequency: str

    suppression_window_minutes: int | None

    quiet_hours: dict[str, Any] | None

    escalation: dict[str, Any] | None

    create_incident: bool
    create_ticket: bool

    version: int

    created_at: datetime
    created_by: UUID

    updated_at: datetime
    updated_by: UUID


@dataclass(frozen=True, slots=True)
class NotificationRulePage:
    items: tuple[
        NotificationRuleRecord,
        ...,
    ]

    limit: int
    offset: int
    total: int

    collection_version: int


@dataclass(frozen=True, slots=True)
class NotificationDeliveryRecord:
    id: UUID
    tenant_id: UUID

    channel_id: UUID
    rule_id: UUID | None

    event_id: str | None
    event_type: str

    state: str

    attempt: int

    response_status: int | None
    latency_ms: int | None

    error_code: str | None
    error_message: str | None

    correlation_id: str | None

    created_at: datetime


# ============================================================
# Repository
# ============================================================


class NotificationRepository:
    """
    Persistence repository for notification resources.

    Every public resource operation requires tenant_id.
    """

    def __init__(
        self,
        session: AsyncSession,
    ) -> None:
        self._session = session


    # ========================================================
    # Channel Read
    # ========================================================

    async def get_channel(
        self,
        *,
        tenant_id: UUID,
        channel_id: UUID,
    ) -> NotificationChannelRecord | None:
        statement = (
            select(
                NotificationChannelModel
            )
            .where(
                NotificationChannelModel.tenant_id
                == tenant_id,

                NotificationChannelModel.id
                == channel_id,
            )
            .limit(1)
        )


        result = await self._session.execute(
            statement
        )

        model = result.scalar_one_or_none()


        if model is None:
            return None


        return self._to_channel_record(
            model
        )


    async def require_channel(
        self,
        *,
        tenant_id: UUID,
        channel_id: UUID,
    ) -> NotificationChannelRecord:
        channel = await self.get_channel(
            tenant_id=tenant_id,
            channel_id=channel_id,
        )


        if channel is None:
            raise SettingsNotFoundError(
                namespace=(
                    f"notification-channel:"
                    f"{channel_id}"
                )
            )


        return channel


    # ========================================================
    # Channel List
    # ========================================================

    async def list_channels(
        self,
        *,
        tenant_id: UUID,
        limit: int = 50,
        offset: int = 0,
        channel_type: str | None = None,
        state: str | None = None,
    ) -> NotificationChannelPage:
        predicates = [
            NotificationChannelModel.tenant_id
            == tenant_id,
        ]


        if channel_type is not None:
            predicates.append(
                NotificationChannelModel.type
                == channel_type
            )


        if state is not None:
            predicates.append(
                NotificationChannelModel.state
                == state
            )


        count_statement = (
            select(
                func.count(
                    NotificationChannelModel.id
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
                NotificationChannelModel
            )
            .where(
                *predicates
            )
            .order_by(
                NotificationChannelModel.name.asc(),
                NotificationChannelModel.id.asc(),
            )
            .limit(limit)
            .offset(offset)
        )


        result = await self._session.execute(
            statement
        )

        models = result.scalars().all()


        return NotificationChannelPage(
            items=tuple(
                self._to_channel_record(
                    model
                )
                for model in models
            ),
            limit=limit,
            offset=offset,
            total=total,
        )


    # ========================================================
    # Channel Create
    # ========================================================

    async def create_channel(
        self,
        *,
        channel_id: UUID,
        tenant_id: UUID,
        actor_id: UUID,
        name: str,
        description: str | None,
        channel_type: str,
        state: str,
        destination: dict[str, Any],
        environment: str | None,
        credential_reference: str | None,
        credential_state: str,
        credential_version: str | None,
        credential_fingerprint: str | None,
        credential_created_at: datetime | None,
        credential_updated_at: datetime | None,
        credential_expires_at: datetime | None,
        credential_managed: bool,
        managed: bool = False,
        read_only: bool = False,
    ) -> NotificationChannelRecord:
        now = datetime.now(
            UTC
        )


        model = NotificationChannelModel(
            id=channel_id,
            tenant_id=tenant_id,
            name=name,
            description=description,
            type=channel_type,
            state=state,
            destination=dict(
                destination
            ),
            environment=environment,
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
            deliveries_24h=0,
            failures_24h=0,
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


        return self._to_channel_record(
            model
        )


    # ========================================================
    # Channel Metadata Update
    # ========================================================

    async def update_channel(
        self,
        *,
        tenant_id: UUID,
        channel_id: UUID,
        expected_version: int,
        actor_id: UUID,
        values: dict[str, Any],
    ) -> NotificationChannelRecord:
        allowed = {
            "name",
            "description",
            "destination",
            "environment",
            "state",
        }


        update_values = {
            key: value
            for key, value in values.items()
            if key in allowed
        }


        if not update_values:
            return await self.require_channel(
                tenant_id=tenant_id,
                channel_id=channel_id,
            )


        update_values.update(
            {
                "version":
                    NotificationChannelModel.version
                    + 1,

                "updated_at":
                    datetime.now(
                        UTC
                    ),

                "updated_by":
                    actor_id,
            }
        )


        return await self._versioned_channel_update(
            tenant_id=tenant_id,
            channel_id=channel_id,
            expected_version=expected_version,
            values=update_values,
        )


    # ========================================================
    # Channel Credential Metadata
    # ========================================================

    async def update_channel_credential(
        self,
        *,
        tenant_id: UUID,
        channel_id: UUID,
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
    ) -> NotificationChannelRecord:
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
                NotificationChannelModel.version
                + 1,

            "updated_at":
                datetime.now(
                    UTC
                ),

            "updated_by":
                actor_id,
        }


        return await self._versioned_channel_update(
            tenant_id=tenant_id,
            channel_id=channel_id,
            expected_version=expected_version,
            values=values,
        )


    # ========================================================
    # Channel Delivery Health
    # ========================================================

    async def record_channel_delivery_result(
        self,
        *,
        tenant_id: UUID,
        channel_id: UUID,
        successful: bool,
        occurred_at: datetime,
    ) -> None:
        """
        Update lightweight channel delivery summary.

        Detailed evidence belongs in notification_deliveries.
        """

        values: dict[str, Any] = {
            "deliveries_24h":
                NotificationChannelModel.deliveries_24h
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

        else:
            values[
                "failures_24h"
            ] = (
                NotificationChannelModel.failures_24h
                + 1
            )

            values[
                "last_failure_at"
            ] = occurred_at


        statement = (
            update(
                NotificationChannelModel
            )
            .where(
                NotificationChannelModel.tenant_id
                == tenant_id,

                NotificationChannelModel.id
                == channel_id,
            )
            .values(
                **values
            )
        )


        await self._session.execute(
            statement
        )


    # ========================================================
    # Rule Read
    # ========================================================

    async def get_rule(
        self,
        *,
        tenant_id: UUID,
        rule_id: UUID,
    ) -> NotificationRuleRecord | None:
        statement = (
            select(
                NotificationRoutingRuleModel
            )
            .options(
                selectinload(
                    NotificationRoutingRuleModel.channel_links
                )
            )
            .where(
                NotificationRoutingRuleModel.tenant_id
                == tenant_id,

                NotificationRoutingRuleModel.id
                == rule_id,
            )
            .limit(1)
        )


        result = await self._session.execute(
            statement
        )

        model = result.scalar_one_or_none()


        if model is None:
            return None


        return self._to_rule_record(
            model
        )


    async def require_rule(
        self,
        *,
        tenant_id: UUID,
        rule_id: UUID,
    ) -> NotificationRuleRecord:
        rule = await self.get_rule(
            tenant_id=tenant_id,
            rule_id=rule_id,
        )


        if rule is None:
            raise SettingsNotFoundError(
                namespace=(
                    f"notification-rule:"
                    f"{rule_id}"
                )
            )


        return rule


    # ========================================================
    # Rule List
    # ========================================================

    async def list_rules(
        self,
        *,
        tenant_id: UUID,
        limit: int = 100,
        offset: int = 0,
        enabled: bool | None = None,
    ) -> NotificationRulePage:
        predicates = [
            NotificationRoutingRuleModel.tenant_id
            == tenant_id,
        ]


        if enabled is not None:
            predicates.append(
                NotificationRoutingRuleModel.enabled
                == enabled
            )


        count_statement = (
            select(
                func.count(
                    NotificationRoutingRuleModel.id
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


        collection_version = (
            await self.get_or_create_collection_version(
                tenant_id=tenant_id,
            )
        )


        statement = (
            select(
                NotificationRoutingRuleModel
            )
            .options(
                selectinload(
                    NotificationRoutingRuleModel.channel_links
                )
            )
            .where(
                *predicates
            )
            .order_by(
                NotificationRoutingRuleModel.rule_order.asc(),
                NotificationRoutingRuleModel.id.asc(),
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


        return NotificationRulePage(
            items=tuple(
                self._to_rule_record(
                    model
                )
                for model in models
            ),
            limit=limit,
            offset=offset,
            total=total,
            collection_version=(
                collection_version
            ),
        )


    # ========================================================
    # Next Rule Order
    # ========================================================

    async def next_rule_order(
        self,
        *,
        tenant_id: UUID,
    ) -> int:
        statement = select(
            func.max(
                NotificationRoutingRuleModel.rule_order
            )
        ).where(
            NotificationRoutingRuleModel.tenant_id
            == tenant_id,
        )


        result = await self._session.execute(
            statement
        )

        current = result.scalar_one()


        if current is None:
            return 10


        return int(current) + 10


    # ========================================================
    # Rule Create
    # ========================================================

    async def create_rule(
        self,
        *,
        rule_id: UUID,
        tenant_id: UUID,
        actor_id: UUID,
        name: str,
        description: str | None,
        enabled: bool,
        order: int,
        minimum_severity: str,
        event_types: list[str],
        environments: list[str],
        resource_types: list[str],
        owner_teams: list[str],
        channel_ids: list[UUID],
        delivery_mode: str,
        digest_frequency: str,
        suppression_window_minutes:
            int | None,
        quiet_hours:
            dict[str, Any] | None,
        escalation:
            dict[str, Any] | None,
        create_incident: bool,
        create_ticket: bool,
    ) -> NotificationRuleRecord:
        await self.require_channels_exist(
            tenant_id=tenant_id,
            channel_ids=channel_ids,
        )


        now = datetime.now(
            UTC
        )


        model = NotificationRoutingRuleModel(
            id=rule_id,
            tenant_id=tenant_id,
            name=name,
            description=description,
            state="active",
            enabled=enabled,
            rule_order=order,
            minimum_severity=minimum_severity,
            event_types=list(
                event_types
            ),
            environments=list(
                environments
            ),
            resource_types=list(
                resource_types
            ),
            owner_teams=list(
                owner_teams
            ),
            delivery_mode=delivery_mode,
            digest_frequency=(
                digest_frequency
            ),
            suppression_window_minutes=(
                suppression_window_minutes
            ),
            quiet_hours=(
                dict(quiet_hours)
                if quiet_hours is not None
                else None
            ),
            escalation=(
                dict(escalation)
                if escalation is not None
                else None
            ),
            create_incident=create_incident,
            create_ticket=create_ticket,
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


        await self.replace_rule_channels(
            tenant_id=tenant_id,
            rule_id=rule_id,
            channel_ids=channel_ids,
        )


        await self.increment_collection_version(
            tenant_id=tenant_id,
            actor_id=actor_id,
        )


        return await self.require_rule(
            tenant_id=tenant_id,
            rule_id=rule_id,
        )


    # ========================================================
    # Rule Update
    # ========================================================

    async def update_rule(
        self,
        *,
        tenant_id: UUID,
        rule_id: UUID,
        expected_version: int,
        actor_id: UUID,
        values: dict[str, Any],
        channel_ids:
            list[UUID] | None = None,
    ) -> NotificationRuleRecord:
        allowed = {
            "name",
            "description",
            "state",
            "enabled",
            "minimum_severity",
            "event_types",
            "environments",
            "resource_types",
            "owner_teams",
            "delivery_mode",
            "digest_frequency",
            "suppression_window_minutes",
            "quiet_hours",
            "escalation",
            "create_incident",
            "create_ticket",
        }


        update_values = {
            key: value
            for key, value in values.items()
            if key in allowed
        }


        if channel_ids is not None:
            await self.require_channels_exist(
                tenant_id=tenant_id,
                channel_ids=channel_ids,
            )


        update_values.update(
            {
                "version":
                    NotificationRoutingRuleModel.version
                    + 1,

                "updated_at":
                    datetime.now(
                        UTC
                    ),

                "updated_by":
                    actor_id,
            }
        )


        statement = (
            update(
                NotificationRoutingRuleModel
            )
            .where(
                NotificationRoutingRuleModel.tenant_id
                == tenant_id,

                NotificationRoutingRuleModel.id
                == rule_id,

                NotificationRoutingRuleModel.version
                == expected_version,
            )
            .values(
                **update_values
            )
            .returning(
                NotificationRoutingRuleModel.id
            )
        )


        result = await self._session.execute(
            statement
        )

        updated_id = (
            result.scalar_one_or_none()
        )


        if updated_id is None:
            current = await self.get_rule(
                tenant_id=tenant_id,
                rule_id=rule_id,
            )


            if current is None:
                raise SettingsNotFoundError(
                    namespace=(
                        f"notification-rule:"
                        f"{rule_id}"
                    )
                )


            raise SettingsVersionConflictError(
                namespace=(
                    f"notification-rule:"
                    f"{rule_id}"
                ),
                expected_version=(
                    expected_version
                ),
                current_version=(
                    current.version
                ),
            )


        if channel_ids is not None:
            await self.replace_rule_channels(
                tenant_id=tenant_id,
                rule_id=rule_id,
                channel_ids=channel_ids,
            )


        return await self.require_rule(
            tenant_id=tenant_id,
            rule_id=rule_id,
        )


    # ========================================================
    # Channel Reference Validation
    # ========================================================

    async def require_channels_exist(
        self,
        *,
        tenant_id: UUID,
        channel_ids: list[UUID],
    ) -> None:
        if not channel_ids:
            return


        statement = (
            select(
                NotificationChannelModel.id
            )
            .where(
                NotificationChannelModel.tenant_id
                == tenant_id,

                NotificationChannelModel.id.in_(
                    channel_ids
                ),
            )
        )


        result = await self._session.execute(
            statement
        )


        existing = set(
            result.scalars().all()
        )

        requested = set(
            channel_ids
        )

        missing = requested - existing


        if missing:
            raise SettingsNotFoundError(
                namespace=(
                    "notification-channel:"
                    + ",".join(
                        str(item)
                        for item
                        in sorted(
                            missing,
                            key=str,
                        )
                    )
                )
            )


    # ========================================================
    # Rule -> Channel Replacement
    # ========================================================

    async def replace_rule_channels(
        self,
        *,
        tenant_id: UUID,
        rule_id: UUID,
        channel_ids: list[UUID],
    ) -> None:
        await self.require_channels_exist(
            tenant_id=tenant_id,
            channel_ids=channel_ids,
        )


        await self._session.execute(
            delete(
                NotificationRuleChannelModel
            )
            .where(
                NotificationRuleChannelModel.tenant_id
                == tenant_id,

                NotificationRuleChannelModel.rule_id
                == rule_id,
            )
        )


        now = datetime.now(
            UTC
        )


        for channel_id in channel_ids:
            self._session.add(
                NotificationRuleChannelModel(
                    tenant_id=tenant_id,
                    rule_id=rule_id,
                    channel_id=channel_id,
                    created_at=now,
                )
            )


        await self._session.flush()


    # ========================================================
    # Collection Version
    # ========================================================

    async def get_or_create_collection_version(
        self,
        *,
        tenant_id: UUID,
        actor_id: UUID | None = None,
    ) -> int:
        statement = select(
            NotificationRuleCollectionModel
        ).where(
            NotificationRuleCollectionModel.tenant_id
            == tenant_id,
        )


        result = await self._session.execute(
            statement
        )

        model = result.scalar_one_or_none()


        if model is not None:
            return int(
                model.version
            )


        if actor_id is None:
            #
            # List operations should not invent an actor.
            # Collection creation will occur on first mutation.
            #
            return 1


        model = NotificationRuleCollectionModel(
            tenant_id=tenant_id,
            version=1,
            updated_at=datetime.now(
                UTC
            ),
            updated_by=actor_id,
        )


        self._session.add(
            model
        )

        await self._session.flush()


        return int(
            model.version
        )


    async def increment_collection_version(
        self,
        *,
        tenant_id: UUID,
        actor_id: UUID,
    ) -> int:
        current = (
            await self.get_or_create_collection_version(
                tenant_id=tenant_id,
                actor_id=actor_id,
            )
        )


        statement = (
            update(
                NotificationRuleCollectionModel
            )
            .where(
                NotificationRuleCollectionModel.tenant_id
                == tenant_id,

                NotificationRuleCollectionModel.version
                == current,
            )
            .values(
                version=(
                    NotificationRuleCollectionModel.version
                    + 1
                ),
                updated_at=datetime.now(
                    UTC
                ),
                updated_by=actor_id,
            )
            .returning(
                NotificationRuleCollectionModel.version
            )
        )


        result = await self._session.execute(
            statement
        )

        version = result.scalar_one_or_none()


        if version is None:
            latest = (
                await self.get_or_create_collection_version(
                    tenant_id=tenant_id,
                )
            )


            raise SettingsVersionConflictError(
                namespace=(
                    "notification-rules"
                ),
                expected_version=current,
                current_version=latest,
            )


        return int(
            version
        )


    # ========================================================
    # Transactional Rule Reorder
    # ========================================================

    async def reorder_rules(
        self,
        *,
        tenant_id: UUID,
        actor_id: UUID,
        expected_collection_version: int,
        ordered_rule_ids: list[UUID],
    ) -> tuple[
        int,
        tuple[
            NotificationRuleRecord,
            ...,
        ],
    ]:
        """
        Reorder the complete tenant routing-rule collection.

        The supplied ID set must match the tenant's complete
        current rule set.
        """

        collection = (
            await self._get_collection_for_update(
                tenant_id=tenant_id,
                actor_id=actor_id,
            )
        )


        if (
            int(collection.version)
            != expected_collection_version
        ):
            raise SettingsVersionConflictError(
                namespace=(
                    "notification-rules"
                ),
                expected_version=(
                    expected_collection_version
                ),
                current_version=int(
                    collection.version
                ),
            )


        statement = (
            select(
                NotificationRoutingRuleModel.id
            )
            .where(
                NotificationRoutingRuleModel.tenant_id
                == tenant_id
            )
        )


        result = await self._session.execute(
            statement
        )

        existing_ids = set(
            result.scalars().all()
        )

        requested_ids = set(
            ordered_rule_ids
        )


        if existing_ids != requested_ids:
            raise SettingsNotFoundError(
                namespace=(
                    "notification-rules:"
                    "reorder-set-mismatch"
                )
            )


        #
        # First assign negative temporary values. This avoids
        # violating the unique (tenant_id, rule_order)
        # constraint while positions are exchanged.
        #
        for index, rule_id in enumerate(
            ordered_rule_ids,
            start=1,
        ):
            await self._session.execute(
                update(
                    NotificationRoutingRuleModel
                )
                .where(
                    NotificationRoutingRuleModel.tenant_id
                    == tenant_id,

                    NotificationRoutingRuleModel.id
                    == rule_id,
                )
                .values(
                    rule_order=(
                        -index
                    )
                )
            )


        #
        # Final order uses spacing of 10 so future insertion
        # operations have room before a full reorder.
        #
        now = datetime.now(
            UTC
        )


        for index, rule_id in enumerate(
            ordered_rule_ids,
            start=1,
        ):
            await self._session.execute(
                update(
                    NotificationRoutingRuleModel
                )
                .where(
                    NotificationRoutingRuleModel.tenant_id
                    == tenant_id,

                    NotificationRoutingRuleModel.id
                    == rule_id,
                )
                .values(
                    rule_order=(
                        index * 10
                    ),
                    version=(
                        NotificationRoutingRuleModel.version
                        + 1
                    ),
                    updated_at=now,
                    updated_by=actor_id,
                )
            )


        collection.version = (
            int(collection.version)
            + 1
        )

        collection.updated_at = now
        collection.updated_by = actor_id


        await self._session.flush()


        rules = await self._load_all_rules(
            tenant_id=tenant_id
        )


        return (
            int(collection.version),
            rules,
        )


    async def _get_collection_for_update(
        self,
        *,
        tenant_id: UUID,
        actor_id: UUID,
    ) -> NotificationRuleCollectionModel:
        statement = (
            select(
                NotificationRuleCollectionModel
            )
            .where(
                NotificationRuleCollectionModel.tenant_id
                == tenant_id
            )
            .with_for_update()
        )


        result = await self._session.execute(
            statement
        )

        model = result.scalar_one_or_none()


        if model is not None:
            return model


        model = NotificationRuleCollectionModel(
            tenant_id=tenant_id,
            version=1,
            updated_at=datetime.now(
                UTC
            ),
            updated_by=actor_id,
        )


        self._session.add(
            model
        )

        await self._session.flush()


        return model


    async def _load_all_rules(
        self,
        *,
        tenant_id: UUID,
    ) -> tuple[
        NotificationRuleRecord,
        ...,
    ]:
        statement = (
            select(
                NotificationRoutingRuleModel
            )
            .options(
                selectinload(
                    NotificationRoutingRuleModel.channel_links
                )
            )
            .where(
                NotificationRoutingRuleModel.tenant_id
                == tenant_id
            )
            .order_by(
                NotificationRoutingRuleModel.rule_order.asc(),
                NotificationRoutingRuleModel.id.asc(),
            )
        )


        result = await self._session.execute(
            statement
        )

        models = (
            result.scalars()
            .unique()
            .all()
        )


        return tuple(
            self._to_rule_record(
                model
            )
            for model in models
        )


    # ========================================================
    # Delivery Evidence
    # ========================================================

    async def create_delivery(
        self,
        *,
        tenant_id: UUID,
        channel_id: UUID,
        event_type: str,
        state: str,
        attempt: int,
        rule_id: UUID | None = None,
        event_id: str | None = None,
        response_status: int | None = None,
        latency_ms: int | None = None,
        error_code: str | None = None,
        error_message: str | None = None,
        correlation_id: str | None = None,
    ) -> NotificationDeliveryRecord:
        """
        Persist non-secret delivery evidence.

        Raw event payloads are intentionally absent.
        """

        await self.require_channel(
            tenant_id=tenant_id,
            channel_id=channel_id,
        )


        if rule_id is not None:
            await self.require_rule(
                tenant_id=tenant_id,
                rule_id=rule_id,
            )


        model = NotificationDeliveryModel(
            tenant_id=tenant_id,
            channel_id=channel_id,
            rule_id=rule_id,
            event_id=event_id,
            event_type=event_type,
            state=state,
            attempt=attempt,
            response_status=response_status,
            latency_ms=latency_ms,
            error_code=error_code,
            error_message=error_message,
            correlation_id=correlation_id,
            created_at=datetime.now(
                UTC
            ),
        )


        self._session.add(
            model
        )

        await self._session.flush()


        return self._to_delivery_record(
            model
        )


    # ========================================================
    # Channel Versioned Update
    # ========================================================

    async def _versioned_channel_update(
        self,
        *,
        tenant_id: UUID,
        channel_id: UUID,
        expected_version: int,
        values: dict[str, Any],
    ) -> NotificationChannelRecord:
        statement = (
            update(
                NotificationChannelModel
            )
            .where(
                NotificationChannelModel.tenant_id
                == tenant_id,

                NotificationChannelModel.id
                == channel_id,

                NotificationChannelModel.version
                == expected_version,
            )
            .values(
                **values
            )
            .returning(
                NotificationChannelModel.id
            )
        )


        result = await self._session.execute(
            statement
        )

        updated_id = (
            result.scalar_one_or_none()
        )


        if updated_id is None:
            current = await self.get_channel(
                tenant_id=tenant_id,
                channel_id=channel_id,
            )


            if current is None:
                raise SettingsNotFoundError(
                    namespace=(
                        f"notification-channel:"
                        f"{channel_id}"
                    )
                )


            raise SettingsVersionConflictError(
                namespace=(
                    f"notification-channel:"
                    f"{channel_id}"
                ),
                expected_version=(
                    expected_version
                ),
                current_version=(
                    current.version
                ),
            )


        return await self.require_channel(
            tenant_id=tenant_id,
            channel_id=channel_id,
        )


    # ========================================================
    # Mapping
    # ========================================================

    @staticmethod
    def _to_channel_record(
        model: NotificationChannelModel,
    ) -> NotificationChannelRecord:
        return NotificationChannelRecord(
            id=model.id,
            tenant_id=model.tenant_id,
            name=model.name,
            description=model.description,
            type=model.type,
            state=model.state,
            destination=dict(
                model.destination
            ),
            environment=model.environment,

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
                model.last_successful_delivery_at
            ),
            last_failure_at=(
                model.last_failure_at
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
        )


    @staticmethod
    def _to_rule_record(
        model: NotificationRoutingRuleModel,
    ) -> NotificationRuleRecord:
        channel_ids = tuple(
            link.channel_id
            for link
            in model.channel_links
        )


        return NotificationRuleRecord(
            id=model.id,
            tenant_id=model.tenant_id,

            name=model.name,
            description=model.description,

            state=model.state,
            enabled=model.enabled,
            order=model.rule_order,

            minimum_severity=(
                model.minimum_severity
            ),

            event_types=tuple(
                model.event_types
            ),

            environments=tuple(
                model.environments
            ),

            resource_types=tuple(
                model.resource_types
            ),

            owner_teams=tuple(
                model.owner_teams
            ),

            channel_ids=channel_ids,

            delivery_mode=(
                model.delivery_mode
            ),

            digest_frequency=(
                model.digest_frequency
            ),

            suppression_window_minutes=(
                model.suppression_window_minutes
            ),

            quiet_hours=(
                dict(model.quiet_hours)
                if model.quiet_hours
                is not None
                else None
            ),

            escalation=(
                dict(model.escalation)
                if model.escalation
                is not None
                else None
            ),

            create_incident=(
                model.create_incident
            ),

            create_ticket=(
                model.create_ticket
            ),

            version=int(
                model.version
            ),

            created_at=model.created_at,
            created_by=model.created_by,
            updated_at=model.updated_at,
            updated_by=model.updated_by,
        )


    @staticmethod
    def _to_delivery_record(
        model: NotificationDeliveryModel,
    ) -> NotificationDeliveryRecord:
        return NotificationDeliveryRecord(
            id=model.id,
            tenant_id=model.tenant_id,
            channel_id=model.channel_id,
            rule_id=model.rule_id,
            event_id=model.event_id,
            event_type=model.event_type,
            state=model.state,
            attempt=model.attempt,
            response_status=(
                model.response_status
            ),
            latency_ms=model.latency_ms,
            error_code=model.error_code,
            error_message=model.error_message,
            correlation_id=(
                model.correlation_id
            ),
            created_at=model.created_at,
        )
