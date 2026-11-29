"""
Permission definitions for the OSHA Settings subsystem.

These permission names are shared by Settings routers and
services. They describe authorization requirements only.

The backend authorization layer remains responsible for
deciding whether the authenticated principal actually holds
a permission.
"""

from __future__ import annotations

from typing import Final


class SettingsPermissions:
    """Canonical permission names for Settings operations."""

    # ======================================================
    # General Settings
    # ======================================================

    GENERAL_READ: Final[str] = "settings:read"
    GENERAL_WRITE: Final[str] = "settings:write"

    # ======================================================
    # Organization
    # ======================================================

    ORGANIZATION_READ: Final[str] = (
        "settings.organization:read"
    )

    ORGANIZATION_WRITE: Final[str] = (
        "settings.organization:write"
    )

    # ======================================================
    # Integrations
    # ======================================================

    INTEGRATIONS_READ: Final[str] = (
        "settings.integrations:read"
    )

    INTEGRATIONS_WRITE: Final[str] = (
        "settings.integrations:write"
    )

    INTEGRATIONS_SYNC: Final[str] = (
        "settings.integrations:sync"
    )

    INTEGRATIONS_DISCONNECT: Final[str] = (
        "settings.integrations:disconnect"
    )

    # ======================================================
    # Notifications
    # ======================================================

    NOTIFICATIONS_READ: Final[str] = (
        "settings.notifications:read"
    )

    NOTIFICATIONS_WRITE: Final[str] = (
        "settings.notifications:write"
    )

    NOTIFICATIONS_TEST: Final[str] = (
        "settings.notifications:test"
    )

    # ======================================================
    # Data Handling
    # ======================================================

    DATA_READ: Final[str] = (
        "settings.data:read"
    )

    DATA_WRITE: Final[str] = (
        "settings.data:write"
    )

    DATA_EXPORT_POLICY_WRITE: Final[str] = (
        "settings.data.export-policy:write"
    )

    # ======================================================
    # API Clients
    # ======================================================

    API_READ: Final[str] = (
        "settings.api:read"
    )

    API_WRITE: Final[str] = (
        "settings.api:write"
    )

    API_CLIENT_CREATE: Final[str] = (
        "settings.api.clients:create"
    )

    API_CLIENT_ROTATE: Final[str] = (
        "settings.api.clients:rotate"
    )

    API_CLIENT_ENABLE: Final[str] = (
        "settings.api.clients:enable"
    )

    API_CLIENT_DISABLE: Final[str] = (
        "settings.api.clients:disable"
    )

    API_CLIENT_REVOKE: Final[str] = (
        "settings.api.clients:revoke"
    )

    # ======================================================
    # Webhooks
    # ======================================================

    WEBHOOK_READ: Final[str] = (
        "settings.api.webhooks:read"
    )

    WEBHOOK_WRITE: Final[str] = (
        "settings.api.webhooks:write"
    )

    WEBHOOK_CREATE: Final[str] = (
        "settings.api.webhooks:create"
    )

    WEBHOOK_CREATE: Final[str] = (
        "settings.api.webhooks:create"
    )

    WEBHOOK_TEST: Final[str] = (
        "settings.api.webhooks:test"
    )

    WEBHOOK_ROTATE: Final[str] = (
        "settings.api.webhooks:rotate"
    )

    WEBHOOK_ENABLE: Final[str] = (
        "settings.api.webhooks:enable"
    )

    WEBHOOK_DISABLE: Final[str] = (
        "settings.api.webhooks:disable"
    )

    WEBHOOK_DELETE: Final[str] = (
        "settings.api.webhooks:delete"
    )

    # ======================================================
    # Advanced Settings
    # ======================================================

    ADVANCED_READ: Final[str] = (
        "settings.advanced:read"
    )

    ADVANCED_WRITE: Final[str] = (
        "settings.advanced:write"
    )
