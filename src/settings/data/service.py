"""
Application services for OSHA Data Settings.

This module coordinates:

1. Data policy defaults
   Stored as a versioned Settings document under:
       data.defaults

2. Data handling rules
   Dedicated ordered relational resources.

3. Prohibited-data definitions
   Server-managed security controls.

4. Storage locations
   Operational storage, archive, indexing, and evidence
   posture metadata.

5. Export controls
   Derived from the authoritative data-policy defaults.

Security boundaries:

- Raw matched sensitive values are never returned.
- Raw matched values are never written to audit payloads.
- Mandatory or managed rules cannot be weakened through the
  ordinary Settings API.
- Browser-supplied policy is not an enforcement boundary.
- Ingestion, logging, indexing, display, and export services
  must evaluate authoritative policy server-side.
"""

from __future__ import annotations

from collections.abc import Awaitable
from collections.abc import Callable
from typing import Any
from uuid import UUID
from uuid import uuid4

from pydantic import ValidationError
from sqlalchemy.ext.asyncio import AsyncSession

from ..exceptions import SettingsOperationNotAllowedError
from ..exceptions import SettingsValidationError
from ..repository import SettingsDocument
from ..schemas import SettingsPagination
from ..service import SettingsService

from .repository import DataHandlingRulePage
from .repository import DataHandlingRuleRecord
from .repository import DataRuleSummary
from .repository import DataSettingsRepository
from .repository import DataStorageLocationPage
from .repository import DataStorageLocationRecord
from .repository import ProhibitedDataDefinitionRecord

from .schemas import CreateDataHandlingRuleRequest
from .schemas import DataExportControl
from .schemas import DataExportControlResponse
from .schemas import DataHandlingRule
from .schemas import DataHandlingRuleListResponse
from .schemas import DataHandlingRuleResponse
from .schemas import DataHandlingSummary
from .schemas import DataHandlingSummaryResponse
from .schemas import DataPolicyDefaults
from .schemas import DataPolicyDefaultsResponse
from .schemas import DataRuleCollectionResponse
from .schemas import DataStorageLocation
from .schemas import DataStorageLocationListResponse
from .schemas import DataStorageLocationResponse
from .schemas import ProhibitedDataDefinition
from .schemas import ReorderDataRulesRequest
from .schemas import UpdateDataHandlingRuleRequest


# ============================================================
# Data Defaults
# ============================================================

DATA_DEFAULTS_NAMESPACE = "data.defaults"


DEFAULT_DATA_POLICY_DEFAULTS = DataPolicyDefaults()


# ============================================================
# Audit Contract
# ============================================================

AuditWriter = Callable[
    ...,
    Awaitable[None],
]


# ============================================================
# Data Defaults Service
# ============================================================


class DataPolicyDefaultsService:
    """
    Domain service for versioned Data Policy defaults.

    This service wraps the shared SettingsService and provides
    Data-specific normalization and safety validation.
    """

    def __init__(
        self,
        settings_service: SettingsService,
    ) -> None:
        self._settings_service = settings_service


    # ========================================================
    # Read / Initialize
    # ========================================================

    async def get(
        self,
        *,
        tenant_id: UUID,
        actor_id: UUID,
        correlation_id: str | None = None,
    ) -> DataPolicyDefaultsResponse:
        """
        Return authoritative Data Policy defaults.

        The namespace is initialized from server-approved
        defaults when it does not yet exist.
        """

        document = (
            await self._settings_service.get_or_create(
                tenant_id=tenant_id,
                actor_id=actor_id,
                namespace=DATA_DEFAULTS_NAMESPACE,
                defaults=DEFAULT_DATA_POLICY_DEFAULTS,
                correlation_id=correlation_id,
            )
        )

        return self._document_to_response(
            document
        )


    # ========================================================
    # Update
    # ========================================================

    async def update(
        self,
        *,
        tenant_id: UUID,
        actor_id: UUID,
        expected_version: int,
        settings: DataPolicyDefaults,
        correlation_id: str | None = None,
    ) -> DataPolicyDefaultsResponse:
        """
        Normalize, validate, and persist Data Policy defaults.
        """

        normalized = self._normalize(
            settings
        )

        self._validate_safety_rules(
            normalized
        )

        document = (
            await self._settings_service.update(
                tenant_id=tenant_id,
                actor_id=actor_id,
                namespace=DATA_DEFAULTS_NAMESPACE,
                expected_version=expected_version,
                settings=normalized,
                correlation_id=correlation_id,
            )
        )

        return self._document_to_response(
            document
        )


    # ========================================================
    # Preview
    # ========================================================

    def preview(
        self,
        settings: DataPolicyDefaults,
    ) -> DataPolicyDefaults:
        """
        Normalize and validate defaults without persistence.
        """

        normalized = self._normalize(
            settings
        )

        self._validate_safety_rules(
            normalized
        )

        return normalized


    # ========================================================
    # Export Controls
    # ========================================================

    @staticmethod
    def to_export_control(
        settings: DataPolicyDefaults,
    ) -> DataExportControl:
        """
        Derive the effective export-control model from Data
        Policy defaults.
        """

        return DataExportControl(
            enabled=(
                settings.export_policy
                != "disabled"
            ),
            policy=settings.export_policy,
            allowed_formats=[
                "csv",
                "json",
            ],
            maximum_rows=(
                settings.maximum_export_rows
            ),
            maximum_size_mb=(
                settings.maximum_export_size_mb
            ),
            expiration_hours=(
                settings.export_expiration_hours
            ),
            require_reason=(
                settings.export_reason_required
            ),
            require_approval=(
                settings.export_approval_required
            ),
            redact_before_export=(
                settings.redact_before_export
            ),
            include_audit_manifest=(
                settings.include_audit_manifest
            ),
        )


    # ========================================================
    # Normalization
    # ========================================================

    @staticmethod
    def _normalize(
        settings: DataPolicyDefaults,
    ) -> DataPolicyDefaults:
        """
        Revalidate a JSON-compatible normalized copy.
        """

        payload = settings.model_dump(
            mode="json"
        )

        try:
            return DataPolicyDefaults.model_validate(
                payload
            )

        except ValidationError as error:
            raise SettingsValidationError(
                field="data.defaults",
                message=(
                    "Normalized Data Policy defaults "
                    "failed validation."
                ),
                code=(
                    "DATA_DEFAULTS_INVALID"
                ),
            ) from error


    # ========================================================
    # Safety Validation
    # ========================================================

    @staticmethod
    def _validate_safety_rules(
        settings: DataPolicyDefaults,
    ) -> None:
        """
        Enforce high-level safety rules beyond basic Pydantic
        field validation.

        Mandatory deployment controls may impose stricter
        requirements than these baseline rules.
        """

        if (
            not settings
            .prohibited_material_blocking
        ):
            raise SettingsOperationNotAllowedError(
                operation=(
                    "data.defaults.update"
                ),
                reason=(
                    "Prohibited-material blocking is "
                    "a mandatory server safety control."
                ),
            )

        if not settings.redact_before_logging:
            raise SettingsOperationNotAllowedError(
                operation=(
                    "data.defaults.update"
                ),
                reason=(
                    "Redaction before logging is a "
                    "mandatory server safety control."
                ),
            )

        if (
            settings.index_restricted_data
            and settings.indexing_mode
            != "explicit-only"
        ):
            raise SettingsValidationError(
                field=(
                    "index_restricted_data"
                ),
                message=(
                    "Restricted data may only be "
                    "considered for indexing when the "
                    "indexing mode is explicit-only."
                ),
                code=(
                    "DATA_RESTRICTED_INDEXING_INVALID"
                ),
            )

        if (
            settings.export_policy
            != "disabled"
            and not settings
            .redact_before_export
        ):
            raise SettingsOperationNotAllowedError(
                operation=(
                    "data.defaults.update"
                ),
                reason=(
                    "Enabled exports require server-side "
                    "redaction before export."
                ),
            )


    # ========================================================
    # Persistence Conversion
    # ========================================================

    @staticmethod
    def _document_to_response(
        document: SettingsDocument,
    ) -> DataPolicyDefaultsResponse:
        """
        Validate persisted JSON before returning it.
        """

        try:
            settings = DataPolicyDefaults.model_validate(
                document.document
            )

        except ValidationError as error:
            raise SettingsValidationError(
                field="data.defaults",
                message=(
                    "Stored Data Policy defaults are "
                    "not valid under the current schema."
                ),
                code=(
                    "DATA_DEFAULTS_STORAGE_INVALID"
                ),
            ) from error

        return DataPolicyDefaultsResponse(
            namespace=DATA_DEFAULTS_NAMESPACE,
            version=document.version,
            settings=settings,
            updated_at=document.updated_at,
            updated_by=document.updated_by,
        )


# ============================================================
# Data Resource Service
# ============================================================


class DataSettingsService:
    """
    Application service for data rules, prohibited-data
    definitions, storage locations, and aggregate posture.
    """

    def __init__(
        self,
        *,
        session: AsyncSession,
        repository: DataSettingsRepository,
        settings_service: SettingsService,
        audit_writer: AuditWriter | None = None,
    ) -> None:
        self._session = session
        self._repository = repository

        self._defaults_service = (
            DataPolicyDefaultsService(
                settings_service
            )
        )

        self._audit_writer = audit_writer


    # ========================================================
    # Rules: Read
    # ========================================================

    async def get_rule(
        self,
        *,
        tenant_id: UUID,
        rule_id: UUID,
    ) -> DataHandlingRuleResponse:
        """Return one tenant-scoped data-handling rule."""

        record = await self._repository.require_rule(
            tenant_id=tenant_id,
            rule_id=rule_id,
        )

        return DataHandlingRuleResponse(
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
        classification: str | None = None,
        treatment: str | None = None,
    ) -> DataHandlingRuleListResponse:
        """List ordered data-handling rules."""

        self._validate_pagination(
            limit=limit,
            offset=offset,
        )

        page = await self._repository.list_rules(
            tenant_id=tenant_id,
            limit=limit,
            offset=offset,
            enabled=enabled,
            classification=classification,
            treatment=treatment,
        )

        return self._rule_page_to_schema(
            page
        )


    # ========================================================
    # Rules: Create
    # ========================================================

    async def create_rule(
        self,
        *,
        tenant_id: UUID,
        actor_id: UUID,
        request: CreateDataHandlingRuleRequest,
        correlation_id: str,
    ) -> DataHandlingRuleResponse:
        """
        Create a tenant-managed data-handling rule.

        Mandatory and managed rules must be provisioned by
        trusted server workflows, not ordinary tenant input.
        """

        self._validate_rule_safety(
            treatment=request.treatment,
            scopes=request.scopes,
            detector_type=(
                request.detector_type
            ),
            effect=request.effect,
        )

        priority = (
            await self._repository
            .next_rule_priority(
                tenant_id=tenant_id
            )
        )

        rule_id = uuid4()

        try:
            record = (
                await self._repository.create_rule(
                    rule_id=rule_id,
                    tenant_id=tenant_id,
                    actor_id=actor_id,
                    name=request.name,
                    description=(
                        request.description
                    ),
                    enabled=request.enabled,
                    priority=priority,
                    classification=(
                        request.classification
                    ),
                    treatment=(
                        request.treatment
                    ),
                    scopes=list(
                        request.scopes
                    ),
                    effect=request.effect,
                    field_pattern=(
                        request.field_pattern
                    ),
                    data_type=request.data_type,
                    detector_type=(
                        request.detector_type
                    ),
                    detector_expression=(
                        request.detector_expression
                    ),
                    mandatory=False,
                    managed=False,
                    read_only=False,
                )
            )

            await self._write_audit(
                tenant_id=tenant_id,
                actor_id=actor_id,
                event_type="data.rule.created",
                resource_type="data-rule",
                resource_id=str(rule_id),
                correlation_id=correlation_id,
                payload={
                    "classification":
                        record.classification,

                    "treatment":
                        record.treatment,

                    "scopes":
                        list(record.scopes),

                    "priority":
                        record.priority,
                },
            )

            await self._session.commit()

        except Exception:
            await self._session.rollback()
            raise

        return DataHandlingRuleResponse(
            rule=self._rule_to_schema(
                record
            )
        )


    # ========================================================
    # Rules: Update
    # ========================================================

    async def update_rule(
        self,
        *,
        tenant_id: UUID,
        actor_id: UUID,
        rule_id: UUID,
        request: UpdateDataHandlingRuleRequest,
        correlation_id: str,
    ) -> DataHandlingRuleResponse:
        """
        Replace editable fields on one data-handling rule.
        """

        existing = await self._repository.require_rule(
            tenant_id=tenant_id,
            rule_id=rule_id,
        )

        self._require_editable_rule(
            existing
        )

        self._validate_rule_safety(
            treatment=request.treatment,
            scopes=request.scopes,
            detector_type=(
                request.detector_type
            ),
            effect=request.effect,
        )

        values = request.model_dump(
            mode="python",
            exclude={
                "expected_version",
            },
        )

        values["state"] = (
            "active"
            if request.enabled
            else "disabled"
        )

        values["scopes"] = list(
            request.scopes
        )

        try:
            updated = (
                await self._repository.update_rule(
                    tenant_id=tenant_id,
                    rule_id=rule_id,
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
                event_type="data.rule.updated",
                resource_type="data-rule",
                resource_id=str(rule_id),
                correlation_id=correlation_id,
                payload={
                    "previous_version":
                        existing.version,

                    "new_version":
                        updated.version,

                    "classification":
                        updated.classification,

                    "treatment":
                        updated.treatment,

                    "scopes":
                        list(updated.scopes),
                },
            )

            await self._session.commit()

        except Exception:
            await self._session.rollback()
            raise

        return DataHandlingRuleResponse(
            rule=self._rule_to_schema(
                updated
            )
        )


    # ========================================================
    # Rules: Enable / Disable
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
    ) -> DataHandlingRuleResponse:
        """
        Enable or disable a tenant-managed data rule.

        Mandatory rules cannot be disabled.
        """

        existing = await self._repository.require_rule(
            tenant_id=tenant_id,
            rule_id=rule_id,
        )

        self._require_editable_rule(
            existing
        )

        if (
            existing.mandatory
            and not enabled
        ):
            raise SettingsOperationNotAllowedError(
                operation="data.rule.disable",
                reason=(
                    "Mandatory data-handling rules "
                    "cannot be disabled."
                ),
            )

        try:
            updated = (
                await self._repository.update_rule(
                    tenant_id=tenant_id,
                    rule_id=rule_id,
                    expected_version=(
                        expected_version
                    ),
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
            )

            await self._write_audit(
                tenant_id=tenant_id,
                actor_id=actor_id,
                event_type=(
                    "data.rule.enabled"
                    if enabled
                    else "data.rule.disabled"
                ),
                resource_type="data-rule",
                resource_id=str(rule_id),
                correlation_id=correlation_id,
                payload={
                    "previous_version":
                        existing.version,

                    "new_version":
                        updated.version,

                    "mandatory":
                        existing.mandatory,
                },
            )

            await self._session.commit()

        except Exception:
            await self._session.rollback()
            raise

        return DataHandlingRuleResponse(
            rule=self._rule_to_schema(
                updated
            )
        )


    # ========================================================
    # Rules: Reorder
    # ========================================================

    async def reorder_rules(
        self,
        *,
        tenant_id: UUID,
        actor_id: UUID,
        request: ReorderDataRulesRequest,
        correlation_id: str,
    ) -> DataRuleCollectionResponse:
        """
        Reorder the complete data-rule collection.

        Mandatory/managed rule relative ordering is protected
        so tenant-managed rules cannot be moved ahead of
        mandatory controls.
        """

        current_page = (
            await self._repository.list_rules(
                tenant_id=tenant_id,
                limit=10_000,
                offset=0,
            )
        )

        self._validate_protected_rule_order(
            current_rules=current_page.items,
            ordered_rule_ids=(
                request.ordered_rule_ids
            ),
        )

        try:
            (
                collection_version,
                records,
            ) = await self._repository.reorder_rules(
                tenant_id=tenant_id,
                actor_id=actor_id,
                expected_collection_version=(
                    request
                    .expected_collection_version
                ),
                ordered_rule_ids=list(
                    request.ordered_rule_ids
                ),
            )

            await self._write_audit(
                tenant_id=tenant_id,
                actor_id=actor_id,
                event_type="data.rules.reordered",
                resource_type=(
                    "data-rule-collection"
                ),
                resource_id=str(tenant_id),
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

        return DataRuleCollectionResponse(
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
    # Prohibited Definitions
    # ========================================================

    async def list_prohibited_definitions(
        self,
        *,
        tenant_id: UUID,
        enabled: bool | None = None,
    ) -> list[ProhibitedDataDefinition]:
        """
        Return prohibited-data detector metadata.

        Raw matches are never included.
        """

        records = (
            await self._repository
            .list_prohibited_definitions(
                tenant_id=tenant_id,
                enabled=enabled,
            )
        )

        return [
            self._prohibited_to_schema(
                record
            )
            for record in records
        ]


    # ========================================================
    # Storage Locations
    # ========================================================

    async def get_storage_location(
        self,
        *,
        tenant_id: UUID,
        location_id: UUID,
    ) -> DataStorageLocationResponse:
        record = (
            await self._repository
            .require_storage_location(
                tenant_id=tenant_id,
                location_id=location_id,
            )
        )

        return DataStorageLocationResponse(
            location=self._storage_to_schema(
                record
            )
        )


    async def list_storage_locations(
        self,
        *,
        tenant_id: UUID,
        limit: int = 100,
        offset: int = 0,
        location_type: str | None = None,
        state: str | None = None,
    ) -> DataStorageLocationListResponse:
        self._validate_pagination(
            limit=limit,
            offset=offset,
        )

        page = (
            await self._repository
            .list_storage_locations(
                tenant_id=tenant_id,
                limit=limit,
                offset=offset,
                location_type=location_type,
                state=state,
            )
        )

        return self._storage_page_to_schema(
            page
        )


    # ========================================================
    # Export Controls
    # ========================================================

    async def get_export_controls(
        self,
        *,
        tenant_id: UUID,
        actor_id: UUID,
        correlation_id: str | None = None,
    ) -> DataExportControlResponse:
        defaults = await self._defaults_service.get(
            tenant_id=tenant_id,
            actor_id=actor_id,
            correlation_id=correlation_id,
        )

        controls = (
            self._defaults_service
            .to_export_control(
                defaults.settings
            )
        )

        return DataExportControlResponse(
            controls=controls
        )


    # ========================================================
    # Aggregate Summary
    # ========================================================

    async def get_summary(
        self,
        *,
        tenant_id: UUID,
        actor_id: UUID,
        correlation_id: str | None = None,
    ) -> DataHandlingSummaryResponse:
        """
        Build the aggregate Data Settings page response.

        The response contains metadata and counts only.
        """

        rule_page = await self._repository.list_rules(
            tenant_id=tenant_id,
            limit=500,
            offset=0,
        )

        storage_page = (
            await self._repository
            .list_storage_locations(
                tenant_id=tenant_id,
                limit=500,
                offset=0,
            )
        )

        rule_summary = (
            await self._repository
            .get_rule_summary(
                tenant_id=tenant_id
            )
        )

        export_response = (
            await self.get_export_controls(
                tenant_id=tenant_id,
                actor_id=actor_id,
                correlation_id=correlation_id,
            )
        )

        summary = DataHandlingSummary(
            active_rules=(
                rule_summary.active_rules
            ),
            redaction_rules=(
                rule_summary.redaction_rules
            ),
            invalid_rules=(
                rule_summary.invalid_rules
            ),
            blocked_24h=(
                rule_summary.blocked_24h
            ),
            rules=[
                self._rule_to_schema(
                    record
                )
                for record
                in rule_page.items
            ],
            storage_locations=[
                self._storage_to_schema(
                    record
                )
                for record
                in storage_page.items
            ],
            export_control=(
                export_response.controls
            ),
            collection_version=(
                rule_page.collection_version
            ),
        )

        return DataHandlingSummaryResponse(
            data=summary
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
                code="DATA_LIMIT_INVALID",
            )

        if offset < 0:
            raise SettingsValidationError(
                field="offset",
                message=(
                    "Offset must not be negative."
                ),
                code="DATA_OFFSET_INVALID",
            )


    @staticmethod
    def _require_editable_rule(
        rule: DataHandlingRuleRecord,
    ) -> None:
        if (
            rule.read_only
            or rule.managed
        ):
            raise SettingsOperationNotAllowedError(
                operation="data.rule.update",
                reason=(
                    "The data-handling rule is managed "
                    "or read-only."
                ),
            )


    @staticmethod
    def _validate_rule_safety(
        *,
        treatment: str,
        scopes: list[str],
        detector_type: str,
        effect: str,
    ) -> None:
        """
        Apply baseline safety validation to tenant-managed
        rules.
        """

        if (
            detector_type == "credential"
            and treatment
            not in {
                "redact",
                "drop",
                "block",
                "review",
            }
        ):
            raise SettingsValidationError(
                field="treatment",
                message=(
                    "Credential detectors require "
                    "redact, drop, block, or review "
                    "treatment."
                ),
                code=(
                    "DATA_CREDENTIAL_TREATMENT_INVALID"
                ),
            )

        if (
            "logging" in scopes
            and treatment == "allow"
        ):
            raise SettingsOperationNotAllowedError(
                operation="data.rule.create",
                reason=(
                    "Logging-scope rules cannot use "
                    "allow treatment through the "
                    "ordinary Settings API."
                ),
            )

        if (
            treatment in {
                "block",
                "drop",
            }
            and effect == "restart-required"
        ):
            raise SettingsValidationError(
                field="effect",
                message=(
                    "Blocking and drop rules must become "
                    "effective through a data-processing "
                    "policy cycle, not only after a "
                    "service restart."
                ),
                code=(
                    "DATA_RULE_EFFECT_INVALID"
                ),
            )


    @staticmethod
    def _validate_protected_rule_order(
        *,
        current_rules: tuple[
            DataHandlingRuleRecord,
            ...,
        ],
        ordered_rule_ids: list[UUID],
    ) -> None:
        """
        Preserve the relative order and leading position of
        mandatory/managed rules.

        Tenant-managed rules may be reordered among themselves,
        but cannot be moved before protected rules.
        """

        protected_ids = [
            rule.id
            for rule in current_rules
            if (
                rule.mandatory
                or rule.managed
                or rule.read_only
            )
        ]

        if not protected_ids:
            return

        submitted_protected_ids = [
            rule_id
            for rule_id in ordered_rule_ids
            if rule_id in set(
                protected_ids
            )
        ]

        if (
            submitted_protected_ids
            != protected_ids
        ):
            raise SettingsOperationNotAllowedError(
                operation="data.rules.reorder",
                reason=(
                    "The relative order of mandatory or "
                    "managed data rules cannot be changed."
                ),
            )

        protected_count = len(
            protected_ids
        )

        if (
            ordered_rule_ids[
                :protected_count
            ]
            != protected_ids
        ):
            raise SettingsOperationNotAllowedError(
                operation="data.rules.reorder",
                reason=(
                    "Tenant-managed rules cannot be moved "
                    "ahead of mandatory data controls."
                ),
            )


    # ========================================================
    # Schema Conversion
    # ========================================================

    @staticmethod
    def _rule_to_schema(
        record: DataHandlingRuleRecord,
    ) -> DataHandlingRule:
        return DataHandlingRule(
            id=record.id,
            name=record.name,
            description=record.description,
            state=record.state,
            enabled=record.enabled,
            priority=record.priority,
            classification=(
                record.classification
            ),
            treatment=record.treatment,
            scopes=list(
                record.scopes
            ),
            field_pattern=(
                record.field_pattern
            ),
            data_type=record.data_type,
            detector_type=(
                record.detector_type
            ),
            detector_expression=(
                record.detector_expression
            ),
            effect=record.effect,
            match_count_24h=(
                record.match_count_24h
            ),
            blocked_count_24h=(
                record.blocked_count_24h
            ),
            mandatory=record.mandatory,
            managed=record.managed,
            read_only=record.read_only,
            version=record.version,
            created_at=record.created_at,
            created_by=record.created_by,
            updated_at=record.updated_at,
            updated_by=record.updated_by,
        )


    @classmethod
    def _rule_page_to_schema(
        cls,
        page: DataHandlingRulePage,
    ) -> DataHandlingRuleListResponse:
        return DataHandlingRuleListResponse(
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


    @staticmethod
    def _prohibited_to_schema(
        record: ProhibitedDataDefinitionRecord,
    ) -> ProhibitedDataDefinition:
        return ProhibitedDataDefinition(
            id=record.id,
            name=record.name,
            type=record.type,
            description=record.description,
            detector_type=(
                record.detector_type
            ),
            detector_expression=(
                record.detector_expression
            ),
            treatment=record.treatment,
            enabled=record.enabled,
            mandatory=record.mandatory,
            version=record.version,
            created_at=record.created_at,
            created_by=record.created_by,
            updated_at=record.updated_at,
            updated_by=record.updated_by,
        )


    @staticmethod
    def _storage_to_schema(
        record: DataStorageLocationRecord,
    ) -> DataStorageLocation:
        return DataStorageLocation(
            id=record.id,
            name=record.name,
            type=record.type,
            state=record.state,
            provider=record.provider,
            region=record.region,
            jurisdiction=record.jurisdiction,
            data_residency=(
                record.data_residency
            ),
            retention_days=(
                record.retention_days
            ),
            encrypted_at_rest=(
                record.encrypted_at_rest
            ),
            customer_managed_key=(
                record.customer_managed_key
            ),
            indexed=record.indexed,
            immutable=record.immutable,
            managed=record.managed,
            last_verified_at=(
                record.last_verified_at
            ),
            created_at=record.created_at,
            updated_at=record.updated_at,
        )


    @classmethod
    def _storage_page_to_schema(
        cls,
        page: DataStorageLocationPage,
    ) -> DataStorageLocationListResponse:
        return DataStorageLocationListResponse(
            items=[
                cls._storage_to_schema(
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
        """
        Enqueue a non-sensitive audit event in the active SQL
        transaction.

        Payloads must describe policy metadata only and must
        never include detector matches or sensitive values.
        """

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
            payload=dict(
                payload
            ),
        )
