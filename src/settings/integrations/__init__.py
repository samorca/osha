"""
OSHA Integration Settings package.

Public exports for the Integration Settings domain.

Integration credential values are intentionally absent from
browser-facing connection models. Credential material enters
only through write-only create/update requests and is passed
to the configured protected credential store.
"""

from __future__ import annotations

# ============================================================
# FastAPI Router
# ============================================================

from .router import router


# ============================================================
# Schemas
# ============================================================

from .schemas import CreateIntegrationConnectionRequest
from .schemas import DisconnectIntegrationRequest
from .schemas import DisconnectIntegrationResponse
from .schemas import IntegrationAuthenticationType
from .schemas import IntegrationAvailability
from .schemas import IntegrationCategory
from .schemas import IntegrationConnection
from .schemas import IntegrationConnectionListResponse
from .schemas import IntegrationConnectionResponse
from .schemas import IntegrationCredentialMetadata
from .schemas import IntegrationCredentialState
from .schemas import IntegrationPermission
from .schemas import IntegrationPermissionMode
from .schemas import IntegrationProvider
from .schemas import IntegrationProviderListResponse
from .schemas import IntegrationProviderPermission
from .schemas import IntegrationState
from .schemas import IntegrationSyncRequest
from .schemas import IntegrationSyncResponse
from .schemas import IntegrationSyncState
from .schemas import UpdateIntegrationConnectionRequest


# ============================================================
# Provider Catalog
# ============================================================

from .providers import DEFAULT_INTEGRATION_PROVIDER_CATALOG
from .providers import IntegrationProviderCatalog
from .providers import ProviderDefinition
from .providers import ProviderPermissionDefinition


# ============================================================
# Persistence Models
# ============================================================

from .models import IntegrationConnectionModel
from .models import IntegrationPermissionModel


# ============================================================
# Repository
# ============================================================

from .repository import IntegrationConnectionPage
from .repository import IntegrationConnectionRecord
from .repository import IntegrationPermissionRecord
from .repository import IntegrationRepository


# ============================================================
# Service / Infrastructure Contracts
# ============================================================

from .service import IntegrationCredentialStore
from .service import IntegrationSettingsService
from .service import IntegrationSyncDispatcher
from .service import IntegrationSyncJob
from .service import StoredCredentialMetadata
from .service import UnconfiguredCredentialStore
from .service import UnconfiguredSyncDispatcher


# ============================================================
# Public API
# ============================================================

__all__ = [
    # Router
    "router",

    # Categories / states
    "IntegrationAuthenticationType",
    "IntegrationAvailability",
    "IntegrationCategory",
    "IntegrationCredentialState",
    "IntegrationPermissionMode",
    "IntegrationState",
    "IntegrationSyncState",

    # Browser-facing schemas
    "IntegrationConnection",
    "IntegrationCredentialMetadata",
    "IntegrationPermission",
    "IntegrationProvider",
    "IntegrationProviderPermission",

    # Request schemas
    "CreateIntegrationConnectionRequest",
    "UpdateIntegrationConnectionRequest",
    "DisconnectIntegrationRequest",
    "IntegrationSyncRequest",

    # Response schemas
    "IntegrationConnectionResponse",
    "IntegrationConnectionListResponse",
    "IntegrationProviderListResponse",
    "IntegrationSyncResponse",
    "DisconnectIntegrationResponse",

    # Provider catalog
    "ProviderDefinition",
    "ProviderPermissionDefinition",
    "IntegrationProviderCatalog",
    "DEFAULT_INTEGRATION_PROVIDER_CATALOG",

    # Database models
    "IntegrationConnectionModel",
    "IntegrationPermissionModel",

    # Repository
    "IntegrationPermissionRecord",
    "IntegrationConnectionRecord",
    "IntegrationConnectionPage",
    "IntegrationRepository",

    # Service
    "IntegrationSettingsService",

    # Infrastructure contracts
    "IntegrationCredentialStore",
    "IntegrationSyncDispatcher",
    "IntegrationSyncJob",
    "StoredCredentialMetadata",

    # Fail-closed adapters
    "UnconfiguredCredentialStore",
    "UnconfiguredSyncDispatcher",
]
