"""
OSHA Data Settings package.

Public exports for the Data Settings domain.

The Data Settings subsystem is divided into:

1. Versioned data-policy defaults
2. Ordered data-handling rules
3. Prohibited-data definitions
4. Storage-location posture
5. Effective export controls

Matched sensitive values are intentionally excluded from
these public contracts.
"""

from __future__ import annotations


# ============================================================
# FastAPI Router
# ============================================================

from .router import router


# ============================================================
# Schemas - Core Types
# ============================================================

from .schemas import DataClassification
from .schemas import DataDetectorType
from .schemas import DataExportFormat
from .schemas import DataLocationState
from .schemas import DataLocationType
from .schemas import DataPolicyEffect
from .schemas import DataRuleScope
from .schemas import DataRuleState
from .schemas import DataTreatment
from .schemas import DefaultExportPolicy
from .schemas import DefaultIndexingMode
from .schemas import ProhibitedDataType


# ============================================================
# Schemas - Policy Defaults
# ============================================================

from .schemas import DataPolicyDefaults
from .schemas import DataPolicyDefaultsResponse
from .schemas import UpdateDataPolicyDefaultsRequest


# ============================================================
# Schemas - Data Handling Rules
# ============================================================

from .schemas import CreateDataHandlingRuleRequest
from .schemas import DataHandlingRule
from .schemas import DataHandlingRuleFields
from .schemas import DataHandlingRuleListResponse
from .schemas import DataHandlingRuleResponse
from .schemas import DataRuleCollectionResponse
from .schemas import DataRuleStateRequest
from .schemas import ReorderDataRulesRequest
from .schemas import UpdateDataHandlingRuleRequest


# ============================================================
# Schemas - Prohibited Data
# ============================================================

from .schemas import ProhibitedDataDefinition


# ============================================================
# Schemas - Storage
# ============================================================

from .schemas import DataStorageLocation
from .schemas import DataStorageLocationListResponse
from .schemas import DataStorageLocationResponse


# ============================================================
# Schemas - Export
# ============================================================

from .schemas import DataExportControl
from .schemas import DataExportControlResponse


# ============================================================
# Schemas - Aggregate Summary
# ============================================================

from .schemas import DataHandlingSummary
from .schemas import DataHandlingSummaryResponse


# ============================================================
# Persistence Models
# ============================================================

from .models import DataHandlingRuleModel
from .models import DataRuleCollectionModel
from .models import DataStorageLocationModel
from .models import ProhibitedDataDefinitionModel


# ============================================================
# Repository
# ============================================================

from .repository import DataHandlingRulePage
from .repository import DataHandlingRuleRecord
from .repository import DataRuleSummary
from .repository import DataSettingsRepository
from .repository import DataStorageLocationPage
from .repository import DataStorageLocationRecord
from .repository import ProhibitedDataDefinitionRecord


# ============================================================
# Services
# ============================================================

from .service import DATA_DEFAULTS_NAMESPACE
from .service import DEFAULT_DATA_POLICY_DEFAULTS
from .service import DataPolicyDefaultsService
from .service import DataSettingsService


# ============================================================
# Public API
# ============================================================

__all__ = [
    # Router
    "router",

    # Namespace / server defaults
    "DATA_DEFAULTS_NAMESPACE",
    "DEFAULT_DATA_POLICY_DEFAULTS",

    # Core types
    "DataClassification",
    "DataTreatment",
    "DataPolicyEffect",
    "DataRuleState",
    "DataRuleScope",
    "DataDetectorType",
    "DataLocationType",
    "DataLocationState",
    "DataExportFormat",
    "DefaultIndexingMode",
    "DefaultExportPolicy",
    "ProhibitedDataType",

    # Policy defaults
    "DataPolicyDefaults",
    "UpdateDataPolicyDefaultsRequest",
    "DataPolicyDefaultsResponse",

    # Data handling rules
    "DataHandlingRule",
    "DataHandlingRuleFields",
    "CreateDataHandlingRuleRequest",
    "UpdateDataHandlingRuleRequest",
    "DataRuleStateRequest",
    "ReorderDataRulesRequest",
    "DataRuleCollectionResponse",
    "DataHandlingRuleListResponse",
    "DataHandlingRuleResponse",

    # Prohibited data
    "ProhibitedDataDefinition",

    # Storage
    "DataStorageLocation",
    "DataStorageLocationListResponse",
    "DataStorageLocationResponse",

    # Export
    "DataExportControl",
    "DataExportControlResponse",

    # Aggregate summary
    "DataHandlingSummary",
    "DataHandlingSummaryResponse",

    # SQLAlchemy models
    "DataHandlingRuleModel",
    "DataRuleCollectionModel",
    "ProhibitedDataDefinitionModel",
    "DataStorageLocationModel",

    # Repository records
    "DataHandlingRuleRecord",
    "DataHandlingRulePage",
    "DataRuleSummary",
    "ProhibitedDataDefinitionRecord",
    "DataStorageLocationRecord",
    "DataStorageLocationPage",

    # Repository
    "DataSettingsRepository",

    # Services
    "DataPolicyDefaultsService",
    "DataSettingsService",
]
