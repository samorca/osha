"""
FastAPI routes for OSHA Notification Settings.

Endpoints:

Notification defaults:
    GET  /settings/notifications/defaults
    PUT  /settings/notifications/defaults

Notification channels:
    GET  /settings/notifications/channels
    POST /settings/notifications/channels
    GET  /settings/notifications/channels/{channel_id}
    PUT  /settings/notifications/channels/{channel_id}
    POST /settings/notifications/channels/{channel_id}/enable
    POST /settings/notifications/channels/{channel_id}/disable
    POST /settings/notifications/channels/{channel_id}/test

Notification routing rules:
    GET  /settings/notifications/rules
    POST /settings/notifications/rules
    GET  /settings/notifications/rules/{rule_id}
    PUT  /settings/notifications/rules/{rule_id}
    POST /settings/notifications/rules/{rule_id}/state
    POST /settings/notifications/rules/reorder

Security boundaries:

- tenant identity comes from authentication
- actor identity comes from authentication
- permissions are enforced server-side
- channel credentials are write-only
- stored credentials are never returned
- tests are dispatched asynchronously
- stale versions are rejected
- rule reordering uses collection-level concurrency
"""

from __future__ import annotations

from typing import Annotated
from typing import Any
from uuid import UUID

from fastapi import APIRouter
from fastapi import Depends
from fastapi import Header
from fastapi import Query
from fastapi import Request
from fastapi import Response
from fastapi import status

from ..dependencies import SettingsAuditWriterDependency
from ..dependencies import SettingsServiceDependency
from ..dependencies import SettingsSessionDependency
from ..exceptions import SettingsValidationError
from ..permissions import SettingsPermissions

from .repository import NotificationRepository

from .schemas import CreateNotificationChannelRequest
from .schemas import CreateNotificationRuleRequest
from .schemas import NotificationChannelListResponse
from .schemas import NotificationChannelResponse
from .schemas import NotificationChannelVersionRequest
from .schemas import NotificationDefaultsResponse
from .schemas import NotificationRuleCollectionResponse
from .schemas import NotificationRuleListResponse
from .schemas import NotificationRuleResponse
from .schemas import NotificationRuleStateRequest
from .schemas import ReorderNotificationRulesRequest
from .schemas import TestNotificationChannelRequest
from .schemas import TestNotificationChannelResponse
from .schemas import UpdateNotificationChannelRequest
from .schemas import UpdateNotificationDefaultsRequest
from .schemas import UpdateNotificationRuleRequest

from .service import NotificationCredentialStore
from .service import NotificationDefaultsService
from .service import NotificationSettingsService
from .service import NotificationTestDispatcher
from .service import UnconfiguredNotificationCredentialStore
from .service import UnconfiguredNotificationTestDispatcher


# ============================================================
# Authentication
# ============================================================

from src.auth.dependencies import get_current_principal

PrincipalDependency = Annotated[
    Any,
    Depends(get_current_principal),
]


# ============================================================
# Infrastructure Dependencies
# ============================================================


def get_notification_repository(
    session: SettingsSessionDependency,
) -> NotificationRepository:
    """Construct the request-scoped notification repository."""

    return NotificationRepository(
        session=session
    )


NotificationRepositoryDependency = Annotated[
    NotificationRepository,
    Depends(
        get_notification_repository
    ),
]


def get_notification_credential_store(
) -> NotificationCredentialStore:
    """
    Return the protected channel credential store.

    Replace with the real secret-store adapter. The default
    implementation fails closed.
    """

    return UnconfiguredNotificationCredentialStore()


NotificationCredentialStoreDependency = Annotated[
    NotificationCredentialStore,
    Depends(
        get_notification_credential_store
    ),
]


def get_notification_test_dispatcher(
) -> NotificationTestDispatcher:
    """
    Return the asynchronous test-delivery dispatcher.

    Replace with the real queue/worker adapter. The default
    implementation fails closed.
    """

    return UnconfiguredNotificationTestDispatcher()


NotificationTestDispatcherDependency = Annotated[
    NotificationTestDispatcher,
    Depends(
        get_notification_test_dispatcher
    ),
]


def get_notification_resource_service(
    session: SettingsSessionDependency,
    repository: NotificationRepositoryDependency,
    credential_store:
        NotificationCredentialStoreDependency,
    test_dispatcher:
        NotificationTestDispatcherDependency,
    audit_writer:
        SettingsAuditWriterDependency,
) -> NotificationSettingsService:
    """Construct the request-scoped notification service."""

    return NotificationSettingsService(
        session=session,
        repository=repository,
        credential_store=credential_store,
        test_dispatcher=test_dispatcher,
        audit_writer=audit_writer,
    )


NotificationResourceServiceDependency = Annotated[
    NotificationSettingsService,
    Depends(
        get_notification_resource_service
    ),
]


# ============================================================
# Router
# ============================================================

router = APIRouter(
    prefix="/notifications",
    tags=[
        "Settings - Notifications",
    ],
)


# ============================================================
# Principal and Request Helpers
# ============================================================


def require_permission(
    principal: Any,
    permission: str,
) -> None:
    """Require one permission from the authenticated actor."""

    checker = getattr(
        principal,
        "require_permission",
        None,
    )

    if checker is None:
        raise RuntimeError(
            "Authenticated principal does not provide "
            "require_permission()."
        )

    checker(
        permission
    )


def get_tenant_id(
    principal: Any,
) -> UUID:
    """Resolve the authoritative tenant UUID."""

    value = getattr(
        principal,
        "tenant_id",
        None,
    )

    if value is None:
        raise RuntimeError(
            "Authenticated principal does not contain "
            "tenant_id."
        )

    if isinstance(
        value,
        UUID,
    ):
        return value

    try:
        return UUID(
            str(value)
        )

    except ValueError as error:
        raise RuntimeError(
            "Authenticated principal tenant_id is not "
            "a valid UUID."
        ) from error


def get_actor_id(
    principal: Any,
) -> UUID:
    """Resolve the authenticated actor UUID."""

    value = getattr(
        principal,
        "subject_id",
        None,
    )

    if value is None:
        value = getattr(
            principal,
            "user_id",
            None,
        )

    if value is None:
        raise RuntimeError(
            "Authenticated principal does not contain "
            "subject_id or user_id."
        )

    if isinstance(
        value,
        UUID,
    ):
        return value

    try:
        return UUID(
            str(value)
        )

    except ValueError as error:
        raise RuntimeError(
            "Authenticated principal actor ID is not "
            "a valid UUID."
        ) from error


def get_correlation_id(
    request: Request,
) -> str:
    """Resolve request correlation metadata."""

    state_value = getattr(
        request.state,
        "correlation_id",
        None,
    )

    if state_value:
        return str(
            state_value
        )

    header_value = request.headers.get(
        "X-Correlation-ID"
    )

    if header_value:
        return header_value

    return "unknown"


# ============================================================
# Optimistic-Concurrency Helpers
# ============================================================


def parse_if_match(
    value: str | None,
) -> int | None:
    """
    Parse a positive version from:

        7
        "7"
        W/"7"
    """

    if value is None:
        return None

    normalized = value.strip()

    if normalized.startswith(
        "W/"
    ):
        normalized = (
            normalized[2:]
            .strip()
        )

    if (
        len(normalized) >= 2
        and normalized[0] == '"'
        and normalized[-1] == '"'
    ):
        normalized = (
            normalized[1:-1]
        )

    try:
        version = int(
            normalized
        )

    except ValueError as error:
        raise SettingsValidationError(
            field="If-Match",
            message=(
                "If-Match must contain a positive "
                "notification configuration version."
            ),
            code=(
                "NOTIFICATION_IF_MATCH_INVALID"
            ),
        ) from error

    if version < 1:
        raise SettingsValidationError(
            field="If-Match",
            message=(
                "If-Match must contain a positive "
                "notification configuration version."
            ),
            code=(
                "NOTIFICATION_IF_MATCH_INVALID"
            ),
        )

    return version


def resolve_expected_version(
    *,
    body_version: int,
    if_match: str | None,
) -> int:
    """
    Resolve a version supplied by the body and optionally by
    If-Match. Both forms must agree.
    """

    header_version = parse_if_match(
        if_match
    )

    if header_version is None:
        return body_version

    if (
        header_version
        != body_version
    ):
        raise SettingsValidationError(
            field="expected_version",
            message=(
                "expected_version and If-Match must "
                "reference the same notification "
                "configuration version."
            ),
            code=(
                "NOTIFICATION_VERSION_MISMATCH"
            ),
        )

    return header_version


# ============================================================
# Defaults
# ============================================================


@router.get(
    "/defaults",
    response_model=NotificationDefaultsResponse,
    status_code=status.HTTP_200_OK,
    summary="Get Notification Defaults",
)
async def get_notification_defaults(
    request: Request,
    response: Response,
    principal: PrincipalDependency,
    settings_service: SettingsServiceDependency,
) -> NotificationDefaultsResponse:
    """Return tenant-specific notification defaults."""

    require_permission(
        principal,
        SettingsPermissions.NOTIFICATIONS_READ,
    )

    service = NotificationDefaultsService(
        settings_service
    )

    result = await service.get(
        tenant_id=get_tenant_id(
            principal
        ),
        actor_id=get_actor_id(
            principal
        ),
        correlation_id=get_correlation_id(
            request
        ),
    )

    response.headers["ETag"] = (
        f'"{result.version}"'
    )

    return result


@router.put(
    "/defaults",
    response_model=NotificationDefaultsResponse,
    status_code=status.HTTP_200_OK,
    summary="Update Notification Defaults",
)
async def update_notification_defaults(
    body: UpdateNotificationDefaultsRequest,
    request: Request,
    response: Response,
    principal: PrincipalDependency,
    settings_service: SettingsServiceDependency,
    if_match: Annotated[
        str | None,
        Header(
            alias="If-Match",
        ),
    ] = None,
) -> NotificationDefaultsResponse:
    """Update notification defaults with concurrency checks."""

    require_permission(
        principal,
        SettingsPermissions.NOTIFICATIONS_WRITE,
    )

    expected_version = resolve_expected_version(
        body_version=body.expected_version,
        if_match=if_match,
    )

    service = NotificationDefaultsService(
        settings_service
    )

    result = await service.update(
        tenant_id=get_tenant_id(
            principal
        ),
        actor_id=get_actor_id(
            principal
        ),
        expected_version=expected_version,
        settings=body.settings,
        correlation_id=get_correlation_id(
            request
        ),
    )

    response.headers["ETag"] = (
        f'"{result.version}"'
    )

    return result


# ============================================================
# Channels
# ============================================================


@router.get(
    "/channels",
    response_model=NotificationChannelListResponse,
    status_code=status.HTTP_200_OK,
    summary="List Notification Channels",
)
async def list_notification_channels(
    principal: PrincipalDependency,
    service: NotificationResourceServiceDependency,
    limit: Annotated[
        int,
        Query(
            ge=1,
            le=500,
        ),
    ] = 50,
    offset: Annotated[
        int,
        Query(
            ge=0,
        ),
    ] = 0,
    channel_type: Annotated[
        str | None,
        Query(
            min_length=1,
            max_length=50,
        ),
    ] = None,
    state: Annotated[
        str | None,
        Query(
            min_length=1,
            max_length=30,
        ),
    ] = None,
) -> NotificationChannelListResponse:
    """List tenant-scoped notification channels."""

    require_permission(
        principal,
        SettingsPermissions.NOTIFICATIONS_READ,
    )

    return await service.list_channels(
        tenant_id=get_tenant_id(
            principal
        ),
        limit=limit,
        offset=offset,
        channel_type=channel_type,
        state=state,
    )


@router.post(
    "/channels",
    response_model=NotificationChannelResponse,
    status_code=status.HTTP_201_CREATED,
    summary="Create Notification Channel",
)
async def create_notification_channel(
    body: CreateNotificationChannelRequest,
    request: Request,
    response: Response,
    principal: PrincipalDependency,
    service: NotificationResourceServiceDependency,
) -> NotificationChannelResponse:
    """
    Create a notification channel.

    body.credential is write-only and cannot appear in the
    response schema.
    """

    require_permission(
        principal,
        SettingsPermissions.NOTIFICATIONS_WRITE,
    )

    result = await service.create_channel(
        tenant_id=get_tenant_id(
            principal
        ),
        actor_id=get_actor_id(
            principal
        ),
        request=body,
        correlation_id=get_correlation_id(
            request
        ),
    )

    response.headers["ETag"] = (
        f'"{result.channel.version}"'
    )

    return result


@router.get(
    "/channels/{channel_id}",
    response_model=NotificationChannelResponse,
    status_code=status.HTTP_200_OK,
    summary="Get Notification Channel",
)
async def get_notification_channel(
    channel_id: UUID,
    response: Response,
    principal: PrincipalDependency,
    service: NotificationResourceServiceDependency,
) -> NotificationChannelResponse:
    """Return one tenant-scoped notification channel."""

    require_permission(
        principal,
        SettingsPermissions.NOTIFICATIONS_READ,
    )

    result = await service.get_channel(
        tenant_id=get_tenant_id(
            principal
        ),
        channel_id=channel_id,
    )

    response.headers["ETag"] = (
        f'"{result.channel.version}"'
    )

    return result


@router.put(
    "/channels/{channel_id}",
    response_model=NotificationChannelResponse,
    status_code=status.HTTP_200_OK,
    summary="Update Notification Channel",
)
async def update_notification_channel(
    channel_id: UUID,
    body: UpdateNotificationChannelRequest,
    request: Request,
    response: Response,
    principal: PrincipalDependency,
    service: NotificationResourceServiceDependency,
    if_match: Annotated[
        str | None,
        Header(
            alias="If-Match",
        ),
    ] = None,
) -> NotificationChannelResponse:
    """Update channel metadata or replace its credential."""

    require_permission(
        principal,
        SettingsPermissions.NOTIFICATIONS_WRITE,
    )

    expected_version = resolve_expected_version(
        body_version=body.expected_version,
        if_match=if_match,
    )

    normalized_body = body.model_copy(
        update={
            "expected_version":
                expected_version,
        }
    )

    result = await service.update_channel(
        tenant_id=get_tenant_id(
            principal
        ),
        actor_id=get_actor_id(
            principal
        ),
        channel_id=channel_id,
        request=normalized_body,
        correlation_id=get_correlation_id(
            request
        ),
    )

    response.headers["ETag"] = (
        f'"{result.channel.version}"'
    )

    return result


@router.post(
    "/channels/{channel_id}/enable",
    response_model=NotificationChannelResponse,
    status_code=status.HTTP_200_OK,
    summary="Enable Notification Channel",
)
async def enable_notification_channel(
    channel_id: UUID,
    body: NotificationChannelVersionRequest,
    request: Request,
    response: Response,
    principal: PrincipalDependency,
    service: NotificationResourceServiceDependency,
    if_match: Annotated[
        str | None,
        Header(
            alias="If-Match",
        ),
    ] = None,
) -> NotificationChannelResponse:
    """Enable a notification channel."""

    require_permission(
        principal,
        SettingsPermissions.NOTIFICATIONS_WRITE,
    )

    expected_version = resolve_expected_version(
        body_version=body.expected_version,
        if_match=if_match,
    )

    result = await service.set_channel_enabled(
        tenant_id=get_tenant_id(
            principal
        ),
        actor_id=get_actor_id(
            principal
        ),
        channel_id=channel_id,
        expected_version=expected_version,
        enabled=True,
        correlation_id=get_correlation_id(
            request
        ),
    )

    response.headers["ETag"] = (
        f'"{result.channel.version}"'
    )

    return result


@router.post(
    "/channels/{channel_id}/disable",
    response_model=NotificationChannelResponse,
    status_code=status.HTTP_200_OK,
    summary="Disable Notification Channel",
)
async def disable_notification_channel(
    channel_id: UUID,
    body: NotificationChannelVersionRequest,
    request: Request,
    response: Response,
    principal: PrincipalDependency,
    service: NotificationResourceServiceDependency,
    if_match: Annotated[
        str | None,
        Header(
            alias="If-Match",
        ),
    ] = None,
) -> NotificationChannelResponse:
    """Disable a notification channel."""

    require_permission(
        principal,
        SettingsPermissions.NOTIFICATIONS_WRITE,
    )

    expected_version = resolve_expected_version(
        body_version=body.expected_version,
        if_match=if_match,
    )

    result = await service.set_channel_enabled(
        tenant_id=get_tenant_id(
            principal
        ),
        actor_id=get_actor_id(
            principal
        ),
        channel_id=channel_id,
        expected_version=expected_version,
        enabled=False,
        correlation_id=get_correlation_id(
            request
        ),
    )

    response.headers["ETag"] = (
        f'"{result.channel.version}"'
    )

    return result


@router.post(
    "/channels/{channel_id}/test",
    response_model=TestNotificationChannelResponse,
    status_code=status.HTTP_202_ACCEPTED,
    summary="Test Notification Channel",
)
async def test_notification_channel(
    channel_id: UUID,
    body: TestNotificationChannelRequest,
    request: Request,
    principal: PrincipalDependency,
    service: NotificationResourceServiceDependency,
) -> TestNotificationChannelResponse:
    """Queue a clearly marked channel test delivery."""

    require_permission(
        principal,
        SettingsPermissions.NOTIFICATIONS_TEST,
    )

    return await service.test_channel(
        tenant_id=get_tenant_id(
            principal
        ),
        actor_id=get_actor_id(
            principal
        ),
        channel_id=channel_id,
        request=body,
        correlation_id=get_correlation_id(
            request
        ),
    )


# ============================================================
# Rules
# ============================================================


@router.get(
    "/rules",
    response_model=NotificationRuleListResponse,
    status_code=status.HTTP_200_OK,
    summary="List Notification Rules",
)
async def list_notification_rules(
    response: Response,
    principal: PrincipalDependency,
    service: NotificationResourceServiceDependency,
    limit: Annotated[
        int,
        Query(
            ge=1,
            le=500,
        ),
    ] = 100,
    offset: Annotated[
        int,
        Query(
            ge=0,
        ),
    ] = 0,
    enabled: Annotated[
        bool | None,
        Query(),
    ] = None,
) -> NotificationRuleListResponse:
    """List ordered routing rules."""

    require_permission(
        principal,
        SettingsPermissions.NOTIFICATIONS_READ,
    )

    result = await service.list_rules(
        tenant_id=get_tenant_id(
            principal
        ),
        limit=limit,
        offset=offset,
        enabled=enabled,
    )

    response.headers[
        "X-Collection-Version"
    ] = str(
        result.collection_version
    )

    return result


@router.post(
    "/rules",
    response_model=NotificationRuleResponse,
    status_code=status.HTTP_201_CREATED,
    summary="Create Notification Rule",
)
async def create_notification_rule(
    body: CreateNotificationRuleRequest,
    request: Request,
    response: Response,
    principal: PrincipalDependency,
    service: NotificationResourceServiceDependency,
) -> NotificationRuleResponse:
    """Create an ordered notification-routing rule."""

    require_permission(
        principal,
        SettingsPermissions.NOTIFICATIONS_WRITE,
    )

    result = await service.create_rule(
        tenant_id=get_tenant_id(
            principal
        ),
        actor_id=get_actor_id(
            principal
        ),
        request=body,
        correlation_id=get_correlation_id(
            request
        ),
    )

    response.headers["ETag"] = (
        f'"{result.rule.version}"'
    )

    return result


@router.post(
    "/rules/reorder",
    response_model=NotificationRuleCollectionResponse,
    status_code=status.HTTP_200_OK,
    summary="Reorder Notification Rules",
)
async def reorder_notification_rules(
    body: ReorderNotificationRulesRequest,
    request: Request,
    response: Response,
    principal: PrincipalDependency,
    service: NotificationResourceServiceDependency,
) -> NotificationRuleCollectionResponse:
    """
    Reorder the complete rule collection transactionally.
    """

    require_permission(
        principal,
        SettingsPermissions.NOTIFICATIONS_WRITE,
    )

    result = await service.reorder_rules(
        tenant_id=get_tenant_id(
            principal
        ),
        actor_id=get_actor_id(
            principal
        ),
        request=body,
        correlation_id=get_correlation_id(
            request
        ),
    )

    response.headers[
        "X-Collection-Version"
    ] = str(
        result.collection_version
    )

    return result


@router.get(
    "/rules/{rule_id}",
    response_model=NotificationRuleResponse,
    status_code=status.HTTP_200_OK,
    summary="Get Notification Rule",
)
async def get_notification_rule(
    rule_id: UUID,
    response: Response,
    principal: PrincipalDependency,
    service: NotificationResourceServiceDependency,
) -> NotificationRuleResponse:
    """Return one routing rule."""

    require_permission(
        principal,
        SettingsPermissions.NOTIFICATIONS_READ,
    )

    result = await service.get_rule(
        tenant_id=get_tenant_id(
            principal
        ),
        rule_id=rule_id,
    )

    response.headers["ETag"] = (
        f'"{result.rule.version}"'
    )

    return result


@router.put(
    "/rules/{rule_id}",
    response_model=NotificationRuleResponse,
    status_code=status.HTTP_200_OK,
    summary="Update Notification Rule",
)
async def update_notification_rule(
    rule_id: UUID,
    body: UpdateNotificationRuleRequest,
    request: Request,
    response: Response,
    principal: PrincipalDependency,
    service: NotificationResourceServiceDependency,
    if_match: Annotated[
        str | None,
        Header(
            alias="If-Match",
        ),
    ] = None,
) -> NotificationRuleResponse:
    """
    Replace editable fields on one routing rule.

    This is a PUT-style full editable rule update.
    """

    require_permission(
        principal,
        SettingsPermissions.NOTIFICATIONS_WRITE,
    )

    expected_version = resolve_expected_version(
        body_version=body.expected_version,
        if_match=if_match,
    )

    normalized_body = body.model_copy(
        update={
            "expected_version":
                expected_version,
        }
    )

    result = await service.update_rule(
        tenant_id=get_tenant_id(
            principal
        ),
        actor_id=get_actor_id(
            principal
        ),
        rule_id=rule_id,
        request=normalized_body,
        correlation_id=get_correlation_id(
            request
        ),
    )

    response.headers["ETag"] = (
        f'"{result.rule.version}"'
    )

    return result


@router.post(
    "/rules/{rule_id}/state",
    response_model=NotificationRuleResponse,
    status_code=status.HTTP_200_OK,
    summary="Enable or Disable Notification Rule",
)
async def set_notification_rule_state(
    rule_id: UUID,
    body: NotificationRuleStateRequest,
    request: Request,
    response: Response,
    principal: PrincipalDependency,
    service: NotificationResourceServiceDependency,
    if_match: Annotated[
        str | None,
        Header(
            alias="If-Match",
        ),
    ] = None,
) -> NotificationRuleResponse:
    """Enable or disable one routing rule."""

    require_permission(
        principal,
        SettingsPermissions.NOTIFICATIONS_WRITE,
    )

    expected_version = resolve_expected_version(
        body_version=body.expected_version,
        if_match=if_match,
    )

    result = await service.set_rule_enabled(
        tenant_id=get_tenant_id(
            principal
        ),
        actor_id=get_actor_id(
            principal
        ),
        rule_id=rule_id,
        expected_version=expected_version,
        enabled=body.enabled,
        correlation_id=get_correlation_id(
            request
        ),
    )

    response.headers["ETag"] = (
        f'"{result.rule.version}"'
    )

    return result
