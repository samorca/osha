"""
FastAPI dependencies for the OSHA Settings subsystem.

This module wires request-scoped infrastructure into the
Settings application layer:

    AsyncSession
        ↓
    SettingsRepository
        ↓
    SettingsService

Authentication and permission checks remain in routers or
authorization dependencies. Persistence classes must not
trust browser-supplied tenant or actor identifiers.
"""

from __future__ import annotations

from typing import Annotated
from typing import Any

from fastapi import Depends
from sqlalchemy.ext.asyncio import AsyncSession

from src.database.dependencies import get_session

from .repository import SettingsRepository
from .service import AuditWriter
from .service import SettingsService


# ============================================================
# Database Session
# ============================================================

SettingsSessionDependency = Annotated[
    AsyncSession,
    Depends(get_session),
]


# ============================================================
# Repository
# ============================================================


def get_settings_repository(
    session: SettingsSessionDependency,
) -> SettingsRepository:
    """
    Construct the Settings repository using the request-scoped
    SQLAlchemy AsyncSession.
    """

    return SettingsRepository(
        session=session,
    )


SettingsRepositoryDependency = Annotated[
    SettingsRepository,
    Depends(get_settings_repository),
]


# ============================================================
# Audit Adapter
# ============================================================


def get_settings_audit_writer() -> AuditWriter | None:
    """
    Return the async audit/outbox writer used by Settings.

    This intentionally returns None until the application's
    audit subsystem is connected.

    Production deployments should replace this dependency or
    its implementation with an adapter that inserts an audit
    outbox record using the SAME AsyncSession provided by the
    Settings service.

    Expected callable contract:

        await writer(
            session=session,
            tenant_id=tenant_id,
            actor_id=actor_id,
            event_type="settings.updated",
            resource_type="settings",
            resource_id="general",
            correlation_id="...",
            payload={...},
        )

    The writer MUST NOT commit independently. SettingsService
    owns the transaction.
    """

    return None


SettingsAuditWriterDependency = Annotated[
    AuditWriter | None,
    Depends(get_settings_audit_writer),
]


# ============================================================
# Service
# ============================================================


def get_settings_service(
    session: SettingsSessionDependency,
    repository: SettingsRepositoryDependency,
    audit_writer: SettingsAuditWriterDependency,
) -> SettingsService:
    """
    Construct a request-scoped SettingsService.

    One service, repository, and audit writer share the same
    SQLAlchemy AsyncSession so Settings persistence and audit
    outbox writes can participate in one transaction.
    """

    return SettingsService(
        session=session,
        repository=repository,
        audit_writer=audit_writer,
    )


SettingsServiceDependency = Annotated[
    SettingsService,
    Depends(get_settings_service),
]


# ============================================================
# Optional Authorization Integration Contract
# ============================================================


class SettingsPrincipalProtocol:
    """
    Documentation-only shape expected from the application's
    authenticated principal.

    Do not instantiate this class.

    Your real auth model should provide equivalent data:

        subject_id
        tenant_id
        permissions

    and ideally:

        require_permission(permission)

    We avoid importing a concrete auth implementation here so
    the Settings package does not create a dependency cycle
    with the application's authentication subsystem.
    """

    subject_id: Any
    tenant_id: Any
    permissions: set[str]

    def require_permission(
        self,
        permission: str,
    ) -> None:
        raise NotImplementedError
