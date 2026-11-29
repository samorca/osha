"""
OSHA API Client Settings package.

Public exports for the API Client Settings domain.

The package contains:

1. Versioned API policy defaults
2. Server-authoritative API scope definitions
3. API machine identities
4. API credential generation and verification
5. Credential rotation and revocation
6. API client rate-limit and usage posture

Raw reusable credential values are intentionally excluded from
ordinary client schemas and persistence models.
"""

from __future__ import annotations


# ============================================================
# FastAPI Router
# ============================================================

from .router import router


# ============================================================
# Schemas - Core Types
# ============================================================

from .schemas import ApiAuthenticationMode
from .schemas import ApiClientState
from .schemas import ApiClientType
from .schemas import ApiCredentialState
from .schemas import ApiCredentialType
from .schemas import ApiScopeAccess
from .schemas import ApiScopeRisk


# ============================================================
# Schemas - Defaults
# ============================================================

from .schemas import ApiDefaults
from .schemas import ApiDefaultsResponse
from .schemas import UpdateApiDefaultsRequest


# ============================================================
# Schemas - Scopes / Rate Limits
# ============================================================

from .schemas import ApiClientRateLimit
from .schemas import ApiClientScope


# ============================================================
# Schemas - Credential Metadata
# ============================================================

from .schemas import ApiClientCredential
from .schemas import IssuedApiCredential


# ============================================================
# Schemas - Clients
# ============================================================

from .schemas import ApiClientIssuedResponse
from .schemas import ApiClientListResponse
from .schemas import ApiClientRecord
from .schemas import ApiClientResponse
from .schemas import ApiClientSummary
from .schemas import ApiClientSummaryResponse
from .schemas import ApiClientVersionRequest
from .schemas import CreateApiClientRequest
from .schemas import RevokeApiClientRequest
from .schemas import RevokeApiClientResponse
from .schemas import RotateApiClientCredentialRequest
from .schemas import UpdateApiClientRequest


# ============================================================
# Persistence Models
# ============================================================

from .models import ApiClientCredentialModel
from .models import ApiClientModel
from .models import ApiClientScopeModel


# ============================================================
# Repository
# ============================================================

from .repository import ApiClientCredentialRecord
from .repository import ApiClientPage
from .repository import ApiClientPosture
from .repository import ApiClientRecordData
from .repository import ApiClientRepository
from .repository import ApiClientScopeRecord


# ============================================================
# Credential Infrastructure
# ============================================================

from .credentials import ApiCredentialManager
from .credentials import GeneratedApiCredential
from .credentials import ParsedApiCredential
from .credentials import credential_manager_from_environment


# ============================================================
# Scope Catalog
# ============================================================

from .service import ApiScopeCatalog
from .service import ApiScopeDefinition
from .service import DEFAULT_API_SCOPE_CATALOG
from .service import DEFAULT_API_SCOPE_DEFINITIONS


# ============================================================
# Services / Defaults
# ============================================================

from .service import API_DEFAULTS_NAMESPACE
from .service import DEFAULT_API_DEFAULTS
from .service import ApiClientSettingsService
from .service import ApiDefaultsService


# ============================================================
# Public API
# ============================================================

__all__ = [
    # Router
    "router",

    # Namespace / defaults
    "API_DEFAULTS_NAMESPACE",
    "DEFAULT_API_DEFAULTS",

    # Core types
    "ApiAuthenticationMode",
    "ApiClientType",
    "ApiClientState",
    "ApiCredentialType",
    "ApiCredentialState",
    "ApiScopeRisk",
    "ApiScopeAccess",

    # API defaults
    "ApiDefaults",
    "UpdateApiDefaultsRequest",
    "ApiDefaultsResponse",

    # Scopes / rate limits
    "ApiClientScope",
    "ApiClientRateLimit",

    # Credential metadata
    "ApiClientCredential",

    # Client request schemas
    "CreateApiClientRequest",
    "UpdateApiClientRequest",
    "ApiClientVersionRequest",
    "RotateApiClientCredentialRequest",
    "RevokeApiClientRequest",

    # Client response schemas
    "ApiClientRecord",
    "ApiClientResponse",
    "ApiClientListResponse",
    "ApiClientSummary",
    "ApiClientSummaryResponse",
    "IssuedApiCredential",
    "ApiClientIssuedResponse",
    "RevokeApiClientResponse",

    # SQLAlchemy models
    "ApiClientModel",
    "ApiClientScopeModel",
    "ApiClientCredentialModel",

    # Repository records
    "ApiClientScopeRecord",
    "ApiClientCredentialRecord",
    "ApiClientRecordData",
    "ApiClientPage",
    "ApiClientPosture",

    # Repository
    "ApiClientRepository",

    # Credential generation / verification
    "GeneratedApiCredential",
    "ParsedApiCredential",
    "ApiCredentialManager",
    "credential_manager_from_environment",

    # Scope catalog
    "ApiScopeDefinition",
    "ApiScopeCatalog",
    "DEFAULT_API_SCOPE_DEFINITIONS",
    "DEFAULT_API_SCOPE_CATALOG",

    # Services
    "ApiDefaultsService",
    "ApiClientSettingsService",
]
