"""
OSHA Webhook Settings package.

Public exports for the Webhook Settings domain.

The package contains:

1. Webhook subscriptions
2. HMAC signing-secret lifecycle
3. Protected signing-secret storage contracts
4. Secure outbound webhook delivery
5. Retry and dead-letter policy
6. Delivery evidence
7. Webhook administration services

Raw signing secrets are returned only once during explicit
creation or rotation and are never exposed by ordinary read
models.
"""

from __future__ import annotations


# ============================================================
# FastAPI Router
# ============================================================

from .router import router


# ============================================================
# Schemas - Core Types
# ============================================================

from .schemas import WebhookDeadLetterMode
from .schemas import WebhookDeliveryState
from .schemas import WebhookEventType
from .schemas import WebhookSigningAlgorithm
from .schemas import WebhookSigningState
from .schemas import WebhookState


# ============================================================
# Schemas - Policies
# ============================================================

from .schemas import WebhookDeadLetterPolicy
from .schemas import WebhookRetryPolicy


# ============================================================
# Schemas - Signing
# ============================================================

from .schemas import IssuedWebhookSigningSecret
from .schemas import WebhookSigningMetadata


# ============================================================
# Schemas - Webhooks
# ============================================================

from .schemas import CreateWebhookSubscriptionRequest
from .schemas import DeleteWebhookRequest
from .schemas import DeleteWebhookResponse
from .schemas import RotateWebhookSigningSecretRequest
from .schemas import UpdateWebhookSubscriptionRequest
from .schemas import WebhookIssuedResponse
from .schemas import WebhookSubscription
from .schemas import WebhookSubscriptionListResponse
from .schemas import WebhookSubscriptionResponse
from .schemas import WebhookVersionRequest


# ============================================================
# Schemas - Testing / Delivery
# ============================================================

from .schemas import TestWebhookRequest
from .schemas import TestWebhookResponse
from .schemas import WebhookDeliveryListResponse
from .schemas import WebhookDeliveryRecord


# ============================================================
# Schemas - Summary
# ============================================================

from .schemas import WebhookSummary
from .schemas import WebhookSummaryResponse


# ============================================================
# Persistence Models
# ============================================================

from .models import WebhookDeliveryModel
from .models import WebhookSigningCredentialModel
from .models import WebhookSubscriptionModel


# ============================================================
# Repository
# ============================================================

from .repository import WebhookDeliveryPage
from .repository import WebhookDeliveryRecordData
from .repository import WebhookPage
from .repository import WebhookPosture
from .repository import WebhookRecord
from .repository import WebhookRepository
from .repository import WebhookSigningCredentialRecord


# ============================================================
# Signing Infrastructure
# ============================================================

from .signing import GeneratedWebhookSigningSecret
from .signing import StoredWebhookSigningSecret
from .signing import UnconfiguredWebhookSigningSecretStore
from .signing import WebhookSignature
from .signing import WebhookSigningManager
from .signing import WebhookSigningSecretStore
from .signing import build_webhook_signature_headers


# ============================================================
# Delivery Infrastructure
# ============================================================

from .delivery import ResolvedWebhookDestination
from .delivery import SystemWebhookDnsResolver
from .delivery import WebhookDeliveryRequest
from .delivery import WebhookDeliveryResult
from .delivery import WebhookDeliveryWorker
from .delivery import WebhookDestinationPolicy
from .delivery import WebhookDnsResolver
from .delivery import calculate_next_attempt_at
from .delivery import calculate_retry_delay_seconds
from .delivery import hash_body
from .delivery import serialize_webhook_payload


# ============================================================
# Services
# ============================================================

from .service import QueuedWebhookTest
from .service import UnconfiguredWebhookTestDispatcher
from .service import WebhookSettingsService
from .service import WebhookTestDispatcher


# ============================================================
# Public API
# ============================================================

__all__ = [
    # Router
    "router",

    # Core types
    "WebhookState",
    "WebhookSigningAlgorithm",
    "WebhookSigningState",
    "WebhookDeliveryState",
    "WebhookEventType",
    "WebhookDeadLetterMode",

    # Delivery policies
    "WebhookRetryPolicy",
    "WebhookDeadLetterPolicy",

    # Signing schemas
    "WebhookSigningMetadata",
    "IssuedWebhookSigningSecret",

    # Webhook request schemas
    "CreateWebhookSubscriptionRequest",
    "UpdateWebhookSubscriptionRequest",
    "WebhookVersionRequest",
    "RotateWebhookSigningSecretRequest",
    "DeleteWebhookRequest",

    # Webhook response schemas
    "WebhookSubscription",
    "WebhookSubscriptionResponse",
    "WebhookSubscriptionListResponse",
    "WebhookIssuedResponse",
    "DeleteWebhookResponse",

    # Testing
    "TestWebhookRequest",
    "TestWebhookResponse",

    # Delivery evidence
    "WebhookDeliveryRecord",
    "WebhookDeliveryListResponse",

    # Summary
    "WebhookSummary",
    "WebhookSummaryResponse",

    # SQLAlchemy models
    "WebhookSubscriptionModel",
    "WebhookSigningCredentialModel",
    "WebhookDeliveryModel",

    # Repository records
    "WebhookSigningCredentialRecord",
    "WebhookRecord",
    "WebhookPage",
    "WebhookDeliveryRecordData",
    "WebhookDeliveryPage",
    "WebhookPosture",

    # Repository
    "WebhookRepository",

    # Signing
    "GeneratedWebhookSigningSecret",
    "StoredWebhookSigningSecret",
    "WebhookSignature",
    "WebhookSigningManager",
    "WebhookSigningSecretStore",
    "UnconfiguredWebhookSigningSecretStore",
    "build_webhook_signature_headers",

    # Destination security
    "WebhookDnsResolver",
    "SystemWebhookDnsResolver",
    "ResolvedWebhookDestination",
    "WebhookDestinationPolicy",

    # Delivery
    "WebhookDeliveryRequest",
    "WebhookDeliveryResult",
    "WebhookDeliveryWorker",
    "serialize_webhook_payload",
    "hash_body",
    "calculate_retry_delay_seconds",
    "calculate_next_attempt_at",

    # Service
    "QueuedWebhookTest",
    "WebhookTestDispatcher",
    "UnconfiguredWebhookTestDispatcher",
    "WebhookSettingsService",
]
