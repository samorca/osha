"""
Persistence repository for OSHA Data Settings.

Responsibilities:

- tenant-scoped data-handling rule reads and pagination
- data-rule creation and optimistic-concurrency updates
- rule enable/disable state persistence
- collection-level versioning
- transactional rule reordering
- prohibited-data definition reads
- storage-location reads
- aggregate rule counters

This repository deliberately does NOT:

- perform authorization
- execute data detectors
- persist matched sensitive values
- weaken mandatory prohibited-data controls
- apply classification or redaction to application data
- generate exports
- write audit events
- commit transactions

The Data Settings service owns transaction boundaries.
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

from ..exceptions import SettingsNotFoundError
from ..exceptions import SettingsOperationNotAllowedError
from ..exceptions import SettingsVersionConflictError

from .models import DataHandlingRuleModel
from .models import DataRuleCollectionModel
from .models import DataStorageLocationModel
from .models import ProhibitedDataDefinitionModel


# ============================================================
# Repository Records
# ============================================================


@dataclass(frozen=True, slots=True)
class DataHandlingRuleRecord:
    """Persistence-neutral data-handling rule."""

    id: UUID
    tenant_id: UUID

    name: str
    description: str | None

    state: str
    enabled: bool

    priority: int

    classification: str
    treatment: str

    scopes: tuple[
        str,
        ...,
    ]

    effect: str

    field_pattern: str | None
    data_type: str | None

    detector_type: str
    detector_expression: str | None

    match_count_24h: int
    blocked_count_24h: int

    mandatory: bool
    managed: bool
    read_only: bool

    version: int

    created_at: datetime
    created_by: UUID

    updated_at: datetime
    updated_by: UUID


@dataclass(frozen=True, slots=True)
class DataHandlingRulePage:
    """Paginated data-rule result."""

    items: tuple[
        DataHandlingRuleRecord,
        ...,
    ]

    limit: int
    offset: int
    total: int

    collection_version: int


@dataclass(frozen=True, slots=True)
class ProhibitedDataDefinitionRecord:
    """Persistence-neutral prohibited-data definition."""

    id: UUID
    tenant_id: UUID

    name: str
    type: str

    description: str | None

    detector_type: str
    detector_expression: str | None

    treatment: str

    enabled: bool
    mandatory: bool
    managed: bool
    read_only: bool

    version: int

    created_at: datetime
    created_by: UUID

    updated_at: datetime
    updated_by: UUID


@dataclass(frozen=True, slots=True)
class DataStorageLocationRecord:
    """Persistence-neutral storage-location posture."""

    id: UUID
    tenant_id: UUID

    name: str

    type: str
    state: str

    provider: str | None

    region: str | None
    jurisdiction: str | None
    data_residency: str | None

    retention_days: int | None

    encrypted_at_rest: bool | None
    customer_managed_key: bool | None
    indexed: bool | None
    immutable: bool | None

    managed: bool
    read_only: bool

    last_verified_at: datetime | None

    version: int

    created_at: datetime
    created_by: UUID

    updated_at: datetime
    updated_by: UUID


@dataclass(frozen=True, slots=True)
class DataStorageLocationPage:
    """Paginated storage-location result."""

    items: tuple[
        DataStorageLocationRecord,
        ...,
    ]

    limit: int
    offset: int
    total: int


@dataclass(frozen=True, slots=True)
class DataRuleSummary:
    """Aggregate data-rule counters."""

    active_rules: int

    redaction_rules: int

    invalid_rules: int

    blocked_24h: int


# ============================================================
# Repository
# ============================================================


class DataSettingsRepository:
    """
    Persistence repository for Data Settings resources.

    Every public resource query requires tenant_id.
    """

    def __init__(
        self,
        session: AsyncSession,
    ) -> None:
        self._session = session


    # ========================================================
    # Rule Read
    # ========================================================

    async def get_rule(
        self,
        *,
        tenant_id: UUID,
        rule_id: UUID,
    ) -> DataHandlingRuleRecord | None:
        """Return one tenant-scoped data rule."""

        statement = (
            select(
                DataHandlingRuleModel
            )
            .where(
                DataHandlingRuleModel.tenant_id
                == tenant_id,

                DataHandlingRuleModel.id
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
    ) -> DataHandlingRuleRecord:
        """Return a data rule or raise a not-found error."""

        rule = await self.get_rule(
            tenant_id=tenant_id,
            rule_id=rule_id,
        )


        if rule is None:
            raise SettingsNotFoundError(
                namespace=(
                    f"data-rule:{rule_id}"
                )
            )


        return rule


    async def get_rule_for_update(
        self,
        *,
        tenant_id: UUID,
        rule_id: UUID,
    ) -> DataHandlingRuleRecord | None:
        """
        Return one rule while acquiring a row-level lock.

        Useful for destructive or multi-step rule operations.
        """

        statement = (
            select(
                DataHandlingRuleModel
            )
            .where(
                DataHandlingRuleModel.tenant_id
                == tenant_id,

                DataHandlingRuleModel.id
                == rule_id,
            )
            .with_for_update()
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
        classification: str | None = None,
        treatment: str | None = None,
    ) -> DataHandlingRulePage:
        """List ordered tenant-scoped data-handling rules."""

        predicates = [
            DataHandlingRuleModel.tenant_id
            == tenant_id,
        ]


        if enabled is not None:
            predicates.append(
                DataHandlingRuleModel.enabled
                == enabled
            )


        if classification is not None:
            predicates.append(
                DataHandlingRuleModel.classification
                == classification
            )


        if treatment is not None:
            predicates.append(
                DataHandlingRuleModel.treatment
                == treatment
            )


        count_statement = (
            select(
                func.count(
                    DataHandlingRuleModel.id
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
                DataHandlingRuleModel
            )
            .where(
                *predicates
            )
            .order_by(
                DataHandlingRuleModel.priority.asc(),
                DataHandlingRuleModel.id.asc(),
            )
            .limit(limit)
            .offset(offset)
        )


        result = await self._session.execute(
            statement
        )

        models = result.scalars().all()


        return DataHandlingRulePage(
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
    # Next Rule Priority
    # ========================================================

    async def next_rule_priority(
        self,
        *,
        tenant_id: UUID,
    ) -> int:
        """Return the next normal priority using gaps of 10."""

        statement = (
            select(
                func.max(
                    DataHandlingRuleModel.priority
                )
            )
            .where(
                DataHandlingRuleModel.tenant_id
                == tenant_id
            )
        )


        result = await self._session.execute(
            statement
        )

        value = result.scalar_one()


        if value is None:
            return 10


        return int(value) + 10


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
        priority: int,
        classification: str,
        treatment: str,
        scopes: list[str],
        effect: str,
        field_pattern: str | None,
        data_type: str | None,
        detector_type: str,
        detector_expression: str | None,
        mandatory: bool = False,
        managed: bool = False,
        read_only: bool = False,
    ) -> DataHandlingRuleRecord:
        """Create a new ordered data-handling rule."""

        now = datetime.now(
            UTC
        )


        model = DataHandlingRuleModel(
            id=rule_id,
            tenant_id=tenant_id,
            name=name,
            description=description,
            state=(
                "active"
                if enabled
                else "disabled"
            ),
            enabled=enabled,
            priority=priority,
            classification=classification,
            treatment=treatment,
            scopes=list(
                scopes
            ),
            effect=effect,
            field_pattern=field_pattern,
            data_type=data_type,
            detector_type=detector_type,
            detector_expression=(
                detector_expression
            ),
            match_count_24h=0,
            blocked_count_24h=0,
            mandatory=mandatory,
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


        await self.increment_collection_version(
            tenant_id=tenant_id,
            actor_id=actor_id,
        )


        return self._to_rule_record(
            model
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
    ) -> DataHandlingRuleRecord:
        """
        Update editable data-rule fields with optimistic
        concurrency.
        """

        current = await self.require_rule(
            tenant_id=tenant_id,
            rule_id=rule_id,
        )


        if (
            current.read_only
            or current.managed
        ):
            raise SettingsOperationNotAllowedError(
                operation="data.rule.update",
                reason=(
                    "The data-handling rule is managed "
                    "or read-only."
                ),
            )


        allowed = {
            "name",
            "description",
            "state",
            "enabled",
            "classification",
            "treatment",
            "scopes",
            "effect",
            "field_pattern",
            "data_type",
            "detector_type",
            "detector_expression",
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
                    DataHandlingRuleModel.version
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
                DataHandlingRuleModel
            )
            .where(
                DataHandlingRuleModel.tenant_id
                == tenant_id,

                DataHandlingRuleModel.id
                == rule_id,

                DataHandlingRuleModel.version
                == expected_version,
            )
            .values(
                **update_values
            )
            .returning(
                DataHandlingRuleModel.id
            )
        )


        result = await self._session.execute(
            statement
        )

        updated_id = result.scalar_one_or_none()


        if updated_id is None:
            latest = await self.get_rule(
                tenant_id=tenant_id,
                rule_id=rule_id,
            )


            if latest is None:
                raise SettingsNotFoundError(
                    namespace=(
                        f"data-rule:{rule_id}"
                    )
                )


            raise SettingsVersionConflictError(
                namespace=(
                    f"data-rule:{rule_id}"
                ),
                expected_version=(
                    expected_version
                ),
                current_version=(
                    latest.version
                ),
            )


        return await self.require_rule(
            tenant_id=tenant_id,
            rule_id=rule_id,
        )


    # ========================================================
    # Aggregate Counters
    # ========================================================

    async def get_rule_summary(
        self,
        *,
        tenant_id: UUID,
    ) -> DataRuleSummary:
        """
        Return aggregate rule posture.

        No matched values are returned.
        """

        active_statement = select(
            func.count(
                DataHandlingRuleModel.id
            )
        ).where(
            DataHandlingRuleModel.tenant_id
            == tenant_id,

            DataHandlingRuleModel.enabled
            .is_(True),

            DataHandlingRuleModel.state
            == "active",
        )


        redaction_statement = select(
            func.count(
                DataHandlingRuleModel.id
            )
        ).where(
            DataHandlingRuleModel.tenant_id
            == tenant_id,

            DataHandlingRuleModel.enabled
            .is_(True),

            DataHandlingRuleModel.treatment.in_(
                [
                    "redact",
                    "mask",
                ]
            ),
        )


        invalid_statement = select(
            func.count(
                DataHandlingRuleModel.id
            )
        ).where(
            DataHandlingRuleModel.tenant_id
            == tenant_id,

            DataHandlingRuleModel.state
            == "invalid",
        )


        blocked_statement = select(
            func.coalesce(
                func.sum(
                    DataHandlingRuleModel
                    .blocked_count_24h
                ),
                0,
            )
        ).where(
            DataHandlingRuleModel.tenant_id
            == tenant_id
        )


        active = (
            await self._session.execute(
                active_statement
            )
        ).scalar_one()


        redaction = (
            await self._session.execute(
                redaction_statement
            )
        ).scalar_one()


        invalid = (
            await self._session.execute(
                invalid_statement
            )
        ).scalar_one()


        blocked = (
            await self._session.execute(
                blocked_statement
            )
        ).scalar_one()


        return DataRuleSummary(
            active_rules=int(
                active
            ),
            redaction_rules=int(
                redaction
            ),
            invalid_rules=int(
                invalid
            ),
            blocked_24h=int(
                blocked
            ),
        )


    # ========================================================
    # Rule Evidence Counters
    # ========================================================

    async def increment_rule_counters(
        self,
        *,
        tenant_id: UUID,
        rule_id: UUID,
        matches: int = 0,
        blocked: int = 0,
    ) -> None:
        """
        Increment aggregate counters.

        Never pass matched field values to this method.
        """

        if matches < 0:
            raise ValueError(
                "matches must not be negative."
            )


        if blocked < 0:
            raise ValueError(
                "blocked must not be negative."
            )


        if not matches and not blocked:
            return


        statement = (
            update(
                DataHandlingRuleModel
            )
            .where(
                DataHandlingRuleModel.tenant_id
                == tenant_id,

                DataHandlingRuleModel.id
                == rule_id,
            )
            .values(
                match_count_24h=(
                    DataHandlingRuleModel.match_count_24h
                    + matches
                ),
                blocked_count_24h=(
                    DataHandlingRuleModel.blocked_count_24h
                    + blocked
                ),
            )
        )


        await self._session.execute(
            statement
        )


    # ========================================================
    # Collection Version
    # ========================================================

    async def get_or_create_collection_version(
        self,
        *,
        tenant_id: UUID,
        actor_id: UUID | None = None,
    ) -> int:
        """
        Return the rule collection version.

        Reads logically return version 1 before the bookkeeping
        row exists. The row is created on first mutation.
        """

        statement = (
            select(
                DataRuleCollectionModel
            )
            .where(
                DataRuleCollectionModel.tenant_id
                == tenant_id
            )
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
            return 1


        model = DataRuleCollectionModel(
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
        """Increment the rule collection version."""

        current = (
            await self.get_or_create_collection_version(
                tenant_id=tenant_id,
                actor_id=actor_id,
            )
        )


        statement = (
            update(
                DataRuleCollectionModel
            )
            .where(
                DataRuleCollectionModel.tenant_id
                == tenant_id,

                DataRuleCollectionModel.version
                == current,
            )
            .values(
                version=(
                    DataRuleCollectionModel.version
                    + 1
                ),
                updated_at=datetime.now(
                    UTC
                ),
                updated_by=actor_id,
            )
            .returning(
                DataRuleCollectionModel.version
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
                namespace="data-rules",
                expected_version=current,
                current_version=latest,
            )


        return int(
            version
        )


    # ========================================================
    # Rule Reorder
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
            DataHandlingRuleRecord,
            ...,
        ],
    ]:
        """
        Reorder the complete tenant rule set.

        Managed and mandatory rules remain reorderable only if
        they participate in the exact complete set. Whether the
        service permits moving them relative to protected rules
        can be enforced above this repository.
        """

        collection = (
            await self._get_collection_for_update(
                tenant_id=tenant_id,
                actor_id=actor_id,
            )
        )


        current_version = int(
            collection.version
        )


        if (
            current_version
            != expected_collection_version
        ):
            raise SettingsVersionConflictError(
                namespace="data-rules",
                expected_version=(
                    expected_collection_version
                ),
                current_version=(
                    current_version
                ),
            )


        statement = (
            select(
                DataHandlingRuleModel.id
            )
            .where(
                DataHandlingRuleModel.tenant_id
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
                    "data-rules:"
                    "reorder-set-mismatch"
                )
            )


        # ----------------------------------------------------
        # Temporary priorities
        # ----------------------------------------------------

        for index, rule_id in enumerate(
            ordered_rule_ids,
            start=1,
        ):
            await self._session.execute(
                update(
                    DataHandlingRuleModel
                )
                .where(
                    DataHandlingRuleModel.tenant_id
                    == tenant_id,

                    DataHandlingRuleModel.id
                    == rule_id,
                )
                .values(
                    priority=-index,
                )
            )


        # ----------------------------------------------------
        # Final priorities
        # ----------------------------------------------------

        now = datetime.now(
            UTC
        )


        for index, rule_id in enumerate(
            ordered_rule_ids,
            start=1,
        ):
            await self._session.execute(
                update(
                    DataHandlingRuleModel
                )
                .where(
                    DataHandlingRuleModel.tenant_id
                    == tenant_id,

                    DataHandlingRuleModel.id
                    == rule_id,
                )
                .values(
                    priority=(
                        index * 10
                    ),
                    version=(
                        DataHandlingRuleModel.version
                        + 1
                    ),
                    updated_at=now,
                    updated_by=actor_id,
                )
            )


        collection.version = (
            current_version + 1
        )

        collection.updated_at = now
        collection.updated_by = actor_id


        await self._session.flush()


        rules = await self._load_all_rules(
            tenant_id=tenant_id
        )


        return (
            int(
                collection.version
            ),
            rules,
        )


    async def _get_collection_for_update(
        self,
        *,
        tenant_id: UUID,
        actor_id: UUID,
    ) -> DataRuleCollectionModel:
        statement = (
            select(
                DataRuleCollectionModel
            )
            .where(
                DataRuleCollectionModel.tenant_id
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


        model = DataRuleCollectionModel(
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
        DataHandlingRuleRecord,
        ...,
    ]:
        statement = (
            select(
                DataHandlingRuleModel
            )
            .where(
                DataHandlingRuleModel.tenant_id
                == tenant_id
            )
            .order_by(
                DataHandlingRuleModel.priority.asc(),
                DataHandlingRuleModel.id.asc(),
            )
        )


        result = await self._session.execute(
            statement
        )

        return tuple(
            self._to_rule_record(
                model
            )
            for model
            in result.scalars().all()
        )


    # ========================================================
    # Prohibited Data Definitions
    # ========================================================

    async def list_prohibited_definitions(
        self,
        *,
        tenant_id: UUID,
        enabled: bool | None = None,
    ) -> tuple[
        ProhibitedDataDefinitionRecord,
        ...,
    ]:
        predicates = [
            ProhibitedDataDefinitionModel.tenant_id
            == tenant_id,
        ]


        if enabled is not None:
            predicates.append(
                ProhibitedDataDefinitionModel.enabled
                == enabled
            )


        statement = (
            select(
                ProhibitedDataDefinitionModel
            )
            .where(
                *predicates
            )
            .order_by(
                ProhibitedDataDefinitionModel.mandatory.desc(),
                ProhibitedDataDefinitionModel.name.asc(),
                ProhibitedDataDefinitionModel.id.asc(),
            )
        )


        result = await self._session.execute(
            statement
        )


        return tuple(
            self._to_prohibited_record(
                model
            )
            for model
            in result.scalars().all()
        )


    # ========================================================
    # Storage Locations
    # ========================================================

    async def get_storage_location(
        self,
        *,
        tenant_id: UUID,
        location_id: UUID,
    ) -> DataStorageLocationRecord | None:
        statement = (
            select(
                DataStorageLocationModel
            )
            .where(
                DataStorageLocationModel.tenant_id
                == tenant_id,

                DataStorageLocationModel.id
                == location_id,
            )
            .limit(1)
        )


        result = await self._session.execute(
            statement
        )

        model = result.scalar_one_or_none()


        if model is None:
            return None


        return self._to_storage_record(
            model
        )


    async def require_storage_location(
        self,
        *,
        tenant_id: UUID,
        location_id: UUID,
    ) -> DataStorageLocationRecord:
        location = await self.get_storage_location(
            tenant_id=tenant_id,
            location_id=location_id,
        )


        if location is None:
            raise SettingsNotFoundError(
                namespace=(
                    f"data-storage:{location_id}"
                )
            )


        return location


    async def list_storage_locations(
        self,
        *,
        tenant_id: UUID,
        limit: int = 100,
        offset: int = 0,
        location_type: str | None = None,
        state: str | None = None,
    ) -> DataStorageLocationPage:
        predicates = [
            DataStorageLocationModel.tenant_id
            == tenant_id,
        ]


        if location_type is not None:
            predicates.append(
                DataStorageLocationModel.type
                == location_type
            )


        if state is not None:
            predicates.append(
                DataStorageLocationModel.state
                == state
            )


        count_statement = (
            select(
                func.count(
                    DataStorageLocationModel.id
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
                DataStorageLocationModel
            )
            .where(
                *predicates
            )
            .order_by(
                DataStorageLocationModel.name.asc(),
                DataStorageLocationModel.id.asc(),
            )
            .limit(limit)
            .offset(offset)
        )


        result = await self._session.execute(
            statement
        )


        return DataStorageLocationPage(
            items=tuple(
                self._to_storage_record(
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
    # Mapping
    # ========================================================

    @staticmethod
    def _to_rule_record(
        model: DataHandlingRuleModel,
    ) -> DataHandlingRuleRecord:
        return DataHandlingRuleRecord(
            id=model.id,
            tenant_id=model.tenant_id,

            name=model.name,
            description=model.description,

            state=model.state,
            enabled=model.enabled,

            priority=model.priority,

            classification=model.classification,
            treatment=model.treatment,

            scopes=tuple(
                model.scopes
            ),

            effect=model.effect,

            field_pattern=model.field_pattern,
            data_type=model.data_type,

            detector_type=model.detector_type,
            detector_expression=(
                model.detector_expression
            ),

            match_count_24h=int(
                model.match_count_24h
            ),

            blocked_count_24h=int(
                model.blocked_count_24h
            ),

            mandatory=model.mandatory,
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
    def _to_prohibited_record(
        model: ProhibitedDataDefinitionModel,
    ) -> ProhibitedDataDefinitionRecord:
        return ProhibitedDataDefinitionRecord(
            id=model.id,
            tenant_id=model.tenant_id,

            name=model.name,
            type=model.type,

            description=model.description,

            detector_type=model.detector_type,
            detector_expression=(
                model.detector_expression
            ),

            treatment=model.treatment,

            enabled=model.enabled,
            mandatory=model.mandatory,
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
    def _to_storage_record(
        model: DataStorageLocationModel,
    ) -> DataStorageLocationRecord:
        return DataStorageLocationRecord(
            id=model.id,
            tenant_id=model.tenant_id,

            name=model.name,

            type=model.type,
            state=model.state,

            provider=model.provider,

            region=model.region,
            jurisdiction=model.jurisdiction,
            data_residency=model.data_residency,

            retention_days=model.retention_days,

            encrypted_at_rest=(
                model.encrypted_at_rest
            ),

            customer_managed_key=(
                model.customer_managed_key
            ),

            indexed=model.indexed,
            immutable=model.immutable,

            managed=model.managed,
            read_only=model.read_only,

            last_verified_at=(
                model.last_verified_at
            ),

            version=int(
                model.version
            ),

            created_at=model.created_at,
            created_by=model.created_by,

            updated_at=model.updated_at,
            updated_by=model.updated_by,
        )
