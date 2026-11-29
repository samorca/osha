"""
OSHA Notification Settings package.

Public exports for the Notification Settings domain.

The notification subsystem contains three configuration
layers:

1. Notification defaults
2. Delivery channels
3. Ordered routing rules

Credential values remain write-only and are never exported
through browser-facing resource models.
"""

from __future__ import annotations


# ============================================================
# FastAPI Router
# ============================================================

from .router import router


# ============================================================
# Schemas - Core Types
# ============================================================

from .schemas import NotificationChannelState
from .schemas import NotificationChannelType
from .schemas import NotificationCredentialState
from .schemas import NotificationDeliveryMode
from .schemas import NotificationDigestFrequency
from .schemas import NotificationEventType
from .schemas import NotificationRuleState
from .schemas import NotificationSeverity
from .schemas import Weekday


# ============================================================
# Schemas - Defaults
# ============================================================

from .schemas import NotificationDefaults
from .schemas import NotificationDefaultsResponse
from .schemas import UpdateNotificationDefaultsRequest


# ============================================================
# Schemas - Quiet Hours / Escalation
# ============================================================

from .schemas import NotificationEscalation
from .schemas import NotificationQuietHours


# ============================================================
# Schemas - Credentials
# ============================================================

from .schemas import NotificationCredentialMetadata


# ============================================================
# Schemas - Channels
# ============================================================

from .schemas import CreateNotificationChannelRequest
from .schemas import NotificationChannel
from .schemas import NotificationChannelDestination
from .schemas import NotificationChannelListResponse
from .schemas import NotificationChannelResponse
from .schemas import NotificationChannelVersionRequest
from .schemas import TestNotificationChannelRequest
from .schemas import TestNotificationChannelResponse
from .schemas import UpdateNotificationChannelRequest


# ============================================================
# Schemas - Routing Rules
# ============================================================

from .schemas import CreateNotificationRuleRequest
from .schemas import NotificationRoutingRule
from .schemas import NotificationRuleCollectionResponse
from .schemas import NotificationRuleFields
from .schemas import NotificationRuleListResponse
from .schemas import NotificationRuleResponse
from .schemas import NotificationRuleStateRequest
from .schemas import ReorderNotificationRulesRequest
from .schemas import UpdateNotificationRuleRequest


# ============================================================
# Persistence Models
# ============================================================

from .models import NotificationChannelModel
from .models import NotificationDeliveryModel
from .models import NotificationRoutingRuleModel
from .models import NotificationRuleChannelModel
from .models import NotificationRuleCollectionModel


# ============================================================
# Repository
# ============================================================

from .repository import NotificationChannelPage
from .repository import NotificationChannelRecord
from .repository import NotificationDeliveryRecord
from .repository import NotificationRepository
from .repository import NotificationRulePage
from .repository import NotificationRuleRecord


# ============================================================
# Services
# ============================================================

from .service import DEFAULT_NOTIFICATION_DEFAULTS
from .service import NOTIFICATION_DEFAULTS_NAMESPACE
from .service import NotificationDefaultsService
from .service import NotificationSettingsService


# ============================================================
# Infrastructure Contracts
# ============================================================

from .service import NotificationCredentialStore
from .service import NotificationTestDelivery
from .service import NotificationTestDispatcher
from .service import StoredNotificationCredential


# ============================================================
# Fail-Closed Infrastructure
# ============================================================

from .service import UnconfiguredNotificationCredentialStore
from .service import UnconfiguredNotificationTestDispatcher


# ============================================================
# Public API
# ============================================================

__all__ = [
    # Router
    "router",

    # Namespace / defaults
    "NOTIFICATION_DEFAULTS_NAMESPACE",
    "DEFAULT_NOTIFICATION_DEFAULTS",

    # Core types
    "NotificationSeverity",
    "NotificationDeliveryMode",
    "NotificationDigestFrequency",
    "NotificationChannelType",
    "NotificationChannelState",
    "NotificationCredentialState",
    "NotificationRuleState",
    "NotificationEventType",
    "Weekday",

    # Defaults
    "NotificationDefaults",
    "UpdateNotificationDefaultsRequest",
    "NotificationDefaultsResponse",

    # Quiet hours / escalation
    "NotificationQuietHours",
    "NotificationEscalation",

    # Credential metadata
    "NotificationCredentialMetadata",

    # Channels
    "NotificationChannelDestination",
    "NotificationChannel",
    "CreateNotificationChannelRequest",
    "UpdateNotificationChannelRequest",
    "NotificationChannelVersionRequest",
    "TestNotificationChannelRequest",
    "TestNotificationChannelResponse",
    "NotificationChannelListResponse",
    "NotificationChannelResponse",

    # Rules
    "NotificationRuleFields",
    "NotificationRoutingRule",
    "CreateNotificationRuleRequest",
    "UpdateNotificationRuleRequest",
    "NotificationRuleStateRequest",
    "ReorderNotificationRulesRequest",
    "NotificationRuleCollectionResponse",
    "NotificationRuleListResponse",
    "NotificationRuleResponse",

    # SQLAlchemy models
    "NotificationChannelModel",
    "NotificationRoutingRuleModel",
    "NotificationRuleChannelModel",
    "NotificationRuleCollectionModel",
    "NotificationDeliveryModel",

    # Repository
    "NotificationChannelRecord",
    "NotificationChannelPage",
    "NotificationRuleRecord",
    "NotificationRulePage",
    "NotificationDeliveryRecord",
    "NotificationRepository",

    # Services
    "NotificationDefaultsService",
    "NotificationSettingsService",

    # Credential infrastructure
    "StoredNotificationCredential",
    "NotificationCredentialStore",

    # Test-delivery infrastructure
    "NotificationTestDelivery",
    "NotificationTestDispatcher",

    # Fail-closed adapters
    "UnconfiguredNotificationCredentialStore",
    "UnconfiguredNotificationTestDispatcher",
]
