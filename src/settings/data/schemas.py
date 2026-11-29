"""
Pydantic schemas for OSHA Data Settings.

The Data Settings subsystem has several distinct concerns:

1. Data defaults
   Versioned organization-wide fallback behavior.

2. Data handling rules
   Ordered policies controlling classification, masking,
   redaction, blocking, hashing, tokenization, and indexing.

3. Storage locations
   Operational metadata describing authoritative persistence,
   archive, search, and evidence locations.

4. Export controls
   Limits and authorization requirements applied when data
   leaves the OSHA application boundary.

Security boundary:

These schemas contain policy definitions and aggregate
metadata only. They must never contain examples of matched
passwords, access tokens, private keys, recovery codes,
connection strings, or regulated field values.
"""

from __future__ import annotations

from datetime import datetime
from typing import Literal
from uuid import UUID

from pydantic import Field
from pydantic import field_validator
from pydantic import model_validator

from ..schemas import SettingsPagination
from ..schemas import StrictModel


# ============================================================
# Core Types
# ============================================================

DataClassification = Literal[
    "public",
    "internal",
    "confidential",
    "restricted",
    "regulated",
    "unknown",
]


DataTreatment = Literal[
    "allow",
    "mask",
    "redact",
    "hash",
    "tokenize",
    "drop",
    "block",
    "review",
]


DataPolicyEffect = Literal[
    "immediate",
    "future-data",
    "next-ingestion",
    "next-index",
    "restart-required",
]


DataRuleState = Literal[
    "active",
    "disabled",
    "invalid",
    "draft",
    "unknown",
]


DataRuleScope = Literal[
    "ingestion",
    "persistence",
    "logging",
    "indexing",
    "display",
    "export",
    "audit",
]


DataDetectorType = Literal[
    "field-name",
    "schema",
    "data-type",
    "pattern",
    "classifier",
    "credential",
    "regulated-data",
    "custom",
    "none",
]


DataLocationType = Literal[
    "primary",
    "archive",
    "search-index",
    "analytics",
    "audit",
    "object-storage",
    "database",
    "other",
]


DataLocationState = Literal[
    "active",
    "read-only",
    "degraded",
    "unavailable",
    "disabled",
    "unknown",
]


DataExportFormat = Literal[
    "csv",
    "json",
    "jsonl",
    "parquet",
    "xlsx",
]


DefaultIndexingMode = Literal[
    "allow",
    "exclude-restricted",
    "explicit-only",
]


DefaultExportPolicy = Literal[
    "disabled",
    "controlled",
    "approved-only",
]


ProhibitedDataType = Literal[
    "password",
    "api-key",
    "access-token",
    "refresh-token",
    "client-secret",
    "private-key",
    "connection-string",
    "recovery-code",
    "mfa-seed",
    "session-secret",
    "custom",
]


# ============================================================
# Data Defaults
# ============================================================


class DataPolicyDefaults(StrictModel):
    """
    Organization-wide fallback data-handling policy.

    More-specific handling rules may impose stricter
    treatment, but must not weaken mandatory server-owned
    protection.
    """

    ingestion_enabled: bool = True

    default_classification: DataClassification = "internal"

    unknown_field_treatment: DataTreatment = "review"

    prohibited_material_blocking: bool = True

    redact_before_persistence: bool = True

    redact_before_logging: bool = True

    redact_before_export: bool = True

    indexing_mode: DefaultIndexingMode = (
        "exclude-restricted"
    )

    index_confidential_data: bool = True

    index_restricted_data: bool = False

    default_retention_days: int = Field(
        default=365,
        ge=1,
        le=3650,
    )

    archive_after_days: int = Field(
        default=90,
        ge=0,
        le=3650,
    )

    export_policy: DefaultExportPolicy = "controlled"

    export_reason_required: bool = True

    export_approval_required: bool = False

    export_expiration_hours: int = Field(
        default=24,
        ge=1,
        le=720,
    )

    maximum_export_rows: int = Field(
        default=100_000,
        ge=1,
        le=10_000_000,
    )

    maximum_export_size_mb: int = Field(
        default=250,
        ge=1,
        le=10_240,
    )

    include_audit_manifest: bool = True

    effect: DataPolicyEffect = "future-data"


    @model_validator(mode="after")
    def validate_relationships(
        self,
    ) -> "DataPolicyDefaults":
        if (
            self.archive_after_days
            > self.default_retention_days
        ):
            raise ValueError(
                "archive_after_days cannot exceed "
                "default_retention_days."
            )

        if (
            self.indexing_mode
            == "exclude-restricted"
            and self.index_restricted_data
        ):
            raise ValueError(
                "Restricted data cannot be indexed while "
                "indexing_mode is exclude-restricted."
            )

        if (
            self.export_policy
            == "approved-only"
            and not self.export_approval_required
        ):
            raise ValueError(
                "approved-only export policy requires "
                "export approval."
            )

        return self


# ============================================================
# Versioned Defaults API
# ============================================================


class UpdateDataPolicyDefaultsRequest(
    StrictModel
):
    expected_version: int = Field(
        ge=1,
    )

    settings: DataPolicyDefaults


class DataPolicyDefaultsResponse(
    StrictModel
):
    namespace: Literal[
        "data.defaults"
    ] = "data.defaults"

    version: int = Field(
        ge=1,
    )

    settings: DataPolicyDefaults

    updated_at: datetime

    updated_by: UUID


# ============================================================
# Prohibited Data Definition
# ============================================================


class ProhibitedDataDefinition(
    StrictModel
):
    """
    Server-visible metadata defining a prohibited-data class.

    detector_expression must describe the detector itself, not
    contain a matched sensitive value.
    """

    id: UUID

    name: str = Field(
        min_length=1,
        max_length=150,
    )

    type: ProhibitedDataType

    description: str | None = Field(
        default=None,
        max_length=2000,
    )

    detector_type: DataDetectorType

    detector_expression: str | None = Field(
        default=None,
        max_length=2000,
    )

    treatment: DataTreatment = "block"

    enabled: bool = True

    mandatory: bool = False

    version: int = Field(
        ge=1,
    )

    created_at: datetime

    created_by: UUID

    updated_at: datetime

    updated_by: UUID


# ============================================================
# Data Handling Rule
# ============================================================


class DataHandlingRule(StrictModel):
    """Browser-facing ordered data-handling rule."""

    id: UUID

    name: str = Field(
        min_length=1,
        max_length=150,
    )

    description: str | None = Field(
        default=None,
        max_length=2000,
    )

    state: DataRuleState = "active"

    enabled: bool = True

    priority: int = Field(
        ge=0,
        le=1_000_000,
    )

    classification: DataClassification

    treatment: DataTreatment

    scopes: list[
        DataRuleScope
    ] = Field(
        min_length=1,
        max_length=20,
    )

    field_pattern: str | None = Field(
        default=None,
        max_length=1000,
    )

    data_type: str | None = Field(
        default=None,
        max_length=100,
    )

    detector_type: DataDetectorType = "none"

    detector_expression: str | None = Field(
        default=None,
        max_length=2000,
    )

    effect: DataPolicyEffect = "future-data"

    match_count_24h: int = Field(
        default=0,
        ge=0,
    )

    blocked_count_24h: int = Field(
        default=0,
        ge=0,
    )

    mandatory: bool = False

    managed: bool = False

    read_only: bool = False

    version: int = Field(
        ge=1,
    )

    created_at: datetime

    created_by: UUID

    updated_at: datetime

    updated_by: UUID


    @field_validator("scopes")
    @classmethod
    def validate_unique_scopes(
        cls,
        value: list[DataRuleScope],
    ) -> list[DataRuleScope]:
        if len(value) != len(
            set(value)
        ):
            raise ValueError(
                "Data rule scopes must be unique."
            )

        return value


    @model_validator(mode="after")
    def validate_detector(
        self,
    ) -> "DataHandlingRule":
        if (
            self.detector_type
            in {
                "pattern",
                "custom",
            }
            and not self.detector_expression
        ):
            raise ValueError(
                "Selected detector type requires "
                "detector_expression."
            )

        return self


# ============================================================
# Rule Mutation Fields
# ============================================================


class DataHandlingRuleFields(StrictModel):
    """Editable data-handling rule fields."""

    name: str = Field(
        min_length=1,
        max_length=150,
    )

    description: str | None = Field(
        default=None,
        max_length=2000,
    )

    enabled: bool = True

    classification: DataClassification

    treatment: DataTreatment

    scopes: list[
        DataRuleScope
    ] = Field(
        min_length=1,
        max_length=20,
    )

    field_pattern: str | None = Field(
        default=None,
        max_length=1000,
    )

    data_type: str | None = Field(
        default=None,
        max_length=100,
    )

    detector_type: DataDetectorType = "none"

    detector_expression: str | None = Field(
        default=None,
        max_length=2000,
    )

    effect: DataPolicyEffect = "future-data"


    @field_validator("scopes")
    @classmethod
    def validate_unique_scopes(
        cls,
        value: list[DataRuleScope],
    ) -> list[DataRuleScope]:
        if len(value) != len(
            set(value)
        ):
            raise ValueError(
                "Data rule scopes must be unique."
            )

        return value


    @model_validator(mode="after")
    def validate_detector(
        self,
    ) -> "DataHandlingRuleFields":
        if (
            self.detector_type
            in {
                "pattern",
                "custom",
            }
            and not self.detector_expression
        ):
            raise ValueError(
                "Selected detector type requires "
                "detector_expression."
            )

        return self


class CreateDataHandlingRuleRequest(
    DataHandlingRuleFields
):
    pass


class UpdateDataHandlingRuleRequest(
    DataHandlingRuleFields
):
    """
    PUT-style full editable-rule update.
    """

    expected_version: int = Field(
        ge=1,
    )


class DataRuleStateRequest(
    StrictModel
):
    expected_version: int = Field(
        ge=1,
    )

    enabled: bool


# ============================================================
# Rule Reordering
# ============================================================


class ReorderDataRulesRequest(
    StrictModel
):
    expected_collection_version: int = Field(
        ge=1,
    )

    ordered_rule_ids: list[
        UUID
    ] = Field(
        min_length=1,
        max_length=10_000,
    )


    @field_validator(
        "ordered_rule_ids",
    )
    @classmethod
    def validate_rule_ids(
        cls,
        value: list[UUID],
    ) -> list[UUID]:
        if len(value) != len(
            set(value)
        ):
            raise ValueError(
                "ordered_rule_ids must be unique."
            )

        return value


class DataRuleCollectionResponse(
    StrictModel
):
    collection_version: int = Field(
        ge=1,
    )

    rules: list[
        DataHandlingRule
    ] = Field(
        default_factory=list,
    )


# ============================================================
# Rule List
# ============================================================


class DataHandlingRuleListResponse(
    StrictModel
):
    items: list[
        DataHandlingRule
    ] = Field(
        default_factory=list,
    )

    pagination: SettingsPagination

    collection_version: int = Field(
        ge=1,
    )


class DataHandlingRuleResponse(
    StrictModel
):
    rule: DataHandlingRule


# ============================================================
# Storage Location
# ============================================================


class DataStorageLocation(StrictModel):
    """
    Operational metadata for a data persistence/index/archive
    location.

    This describes observed/configured posture. Backend
    storage services remain authoritative for actual state.
    """

    id: UUID

    name: str = Field(
        min_length=1,
        max_length=150,
    )

    type: DataLocationType

    state: DataLocationState

    provider: str | None = Field(
        default=None,
        max_length=150,
    )

    region: str | None = Field(
        default=None,
        max_length=100,
    )

    jurisdiction: str | None = Field(
        default=None,
        max_length=160,
    )

    data_residency: str | None = Field(
        default=None,
        max_length=160,
    )

    retention_days: int | None = Field(
        default=None,
        ge=1,
        le=36500,
    )

    encrypted_at_rest: bool | None = None

    customer_managed_key: bool | None = None

    indexed: bool | None = None

    immutable: bool | None = None

    managed: bool = True

    last_verified_at: datetime | None = None

    created_at: datetime

    updated_at: datetime


# ============================================================
# Storage Location List
# ============================================================


class DataStorageLocationListResponse(
    StrictModel
):
    items: list[
        DataStorageLocation
    ] = Field(
        default_factory=list,
    )

    pagination: SettingsPagination


class DataStorageLocationResponse(
    StrictModel
):
    location: DataStorageLocation


# ============================================================
# Export Controls
# ============================================================


class DataExportControl(StrictModel):
    """
    Effective export control metadata.

    Every export request must still be authorized and evaluated
    when it is created.
    """

    enabled: bool = True

    policy: DefaultExportPolicy = "controlled"

    allowed_formats: list[
        DataExportFormat
    ] = Field(
        default_factory=lambda: [
            "csv",
            "json",
        ],
        max_length=10,
    )

    maximum_rows: int = Field(
        default=100_000,
        ge=1,
        le=10_000_000,
    )

    maximum_size_mb: int = Field(
        default=250,
        ge=1,
        le=10_240,
    )

    expiration_hours: int = Field(
        default=24,
        ge=1,
        le=720,
    )

    require_reason: bool = True

    require_approval: bool = False

    redact_before_export: bool = True

    include_audit_manifest: bool = True


    @field_validator(
        "allowed_formats",
    )
    @classmethod
    def validate_formats(
        cls,
        value: list[
            DataExportFormat
        ],
    ) -> list[DataExportFormat]:
        if len(value) != len(
            set(value)
        ):
            raise ValueError(
                "Export formats must be unique."
            )

        return value


    @model_validator(mode="after")
    def validate_policy(
        self,
    ) -> "DataExportControl":
        if (
            self.enabled
            and not self.allowed_formats
        ):
            raise ValueError(
                "Enabled exports require at least "
                "one allowed format."
            )

        if (
            self.policy == "approved-only"
            and not self.require_approval
        ):
            raise ValueError(
                "approved-only exports require approval."
            )

        return self


class DataExportControlResponse(
    StrictModel
):
    controls: DataExportControl


# ============================================================
# Aggregate Data Handling Summary
# ============================================================


class DataHandlingSummary(StrictModel):
    """
    Aggregate view consumed by the Data Settings page.

    Counts are metadata only and do not contain matched
    sensitive values.
    """

    active_rules: int = Field(
        default=0,
        ge=0,
    )

    redaction_rules: int = Field(
        default=0,
        ge=0,
    )

    invalid_rules: int = Field(
        default=0,
        ge=0,
    )

    blocked_24h: int = Field(
        default=0,
        ge=0,
    )

    rules: list[
        DataHandlingRule
    ] = Field(
        default_factory=list,
    )

    storage_locations: list[
        DataStorageLocation
    ] = Field(
        default_factory=list,
    )

    export_control: DataExportControl

    collection_version: int = Field(
        ge=1,
    )


class DataHandlingSummaryResponse(
    StrictModel
):
    data: DataHandlingSummary
