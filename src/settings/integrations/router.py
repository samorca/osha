"""
FastAPI routes for OSHA Integration Settings.

Endpoints:

    GET  /settings/integrations/providers
    GET  /settings/integrations
    GET  /settings/integrations/{connection_id}
    POST /settings/integrations
    PUT  /settings/integrations/{connection_id}
    POST /settings/integrations/{connection_id}/sync
    POST /settings/integrations/{connection_id}/disconnect

Security boundaries:

- tenant_id comes from the authenticated principal
- actor_id comes from the authenticated principal
- provider metadata remains server-authoritative
- stored credential values are never returned
- create/update credential fields are write-only
- permissions are enforced server-side
- destructive disconnect requires its own permission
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
from sqlalchemy.ext.asyncio import AsyncSession

from ..dependencies import SettingsAuditWriterDependency
from ..dependencies import SettingsSessionDependency
from ..exceptions import SettingsValidationError
from ..permissions import SettingsPermissions

from .repository import IntegrationRepository

from .schemas import CreateIntegrationConnectionRequest
from .schemas import DisconnectIntegrationRequest
from .schemas import DisconnectIntegrationResponse
from .schemas import IntegrationConnectionListResponse
from .schemas import IntegrationConnectionResponse
from .schemas import IntegrationProviderListResponse
from .schemas import IntegrationSyncRequest
from .schemas import IntegrationSyncResponse
from .schemas import UpdateIntegrationConnectionRequest

from .service import IntegrationCredentialStore
from .service import IntegrationSettingsService
from .service import IntegrationSyncDispatcher
from .service import UnconfiguredCredentialStore
from .service import UnconfiguredSyncDispatcher


# ============================================================
# Authentication
# ============================================================

#
# Replace this import with OSHA's actual authentication
# dependency if the path differs.
#
try:
    from src.auth.dependencies import get_current_principal

except ImportError:
    get_current_principal = None


async def require_principal() -> Any:
    """
    Resolve the authenticated principal.

    The principal is expected to expose:

        tenant_id
        subject_id or user_id
        require_permission(permission)

    This fallback fails closed when authentication has not
    been connected.
    """

    if get_current_principal is None:
        raise RuntimeError(
            "Integration Settings authentication "
            "dependency is not configured."
        )


    result = get_current_principal()


    if hasattr(
        result,
        "__await__",
    ):
        result = await result


    return result


PrincipalDependency = Annotated[
    Any,
    Depends(require_principal),
]


# ============================================================
# Infrastructure Dependencies
# ============================================================


def get_integration_repository(
    session: SettingsSessionDependency,
) -> IntegrationRepository:
    return IntegrationRepository(
        session=session
    )


IntegrationRepositoryDependency = Annotated[
    IntegrationRepository,
    Depends(
        get_integration_repository
    ),
]


def get_integration_credential_store(
) -> IntegrationCredentialStore:
    """
    Return the protected Integration credential store.

    Replace this dependency with the real implementation once
    Azure Key Vault, HashiCorp Vault, AWS Secrets Manager, or
    another approved credential store is connected.

    This default fails closed.
    """

    return UnconfiguredCredentialStore()


IntegrationCredentialStoreDependency = Annotated[
    IntegrationCredentialStore,
    Depends(
        get_integration_credential_store
    ),
]


def get_integration_sync_dispatcher(
) -> IntegrationSyncDispatcher:
    """
    Return the asynchronous integration-sync dispatcher.

    Replace this dependency with the application's actual
    worker/queue adapter.

    This default fails closed.
    """

    return UnconfiguredSyncDispatcher()


IntegrationSyncDispatcherDependency = Annotated[
    IntegrationSyncDispatcher,
    Depends(
        get_integration_sync_dispatcher
    ),
]


def get_integration_service(
    session: SettingsSessionDependency,
    repository: IntegrationRepositoryDependency,
    credential_store:
        IntegrationCredentialStoreDependency,
    sync_dispatcher:
        IntegrationSyncDispatcherDependency,
    audit_writer:
        SettingsAuditWriterDependency,
) -> IntegrationSettingsService:
    """
    Construct the request-scoped Integration service.

    The repository and audit writer share the same SQLAlchemy
    AsyncSession.
    """

    return IntegrationSettingsService(
        session=session,
        repository=repository,
        credential_store=credential_store,
        sync_dispatcher=sync_dispatcher,
        audit_writer=audit_writer,
    )


IntegrationServiceDependency = Annotated[
    IntegrationSettingsService,
    Depends(
        get_integration_service
    ),
]


# ============================================================
# Router
# ============================================================

router = APIRouter(
    prefix="/integrations",
    tags=[
        "Settings - Integrations",
    ],
)


# ============================================================
# Request Helpers
# ============================================================


def get_correlation_id(
    request: Request,
) -> str:
    value = getattr(
        request.state,
        "correlation_id",
        None,
    )


    if value:
        return str(value)


    value = request.headers.get(
        "X-Correlation-ID"
    )


    if value:
        return value


    return "unknown"


def require_permission(
    principal: Any,
    permission: str,
) -> None:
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


# ============================================================
# If-Match
# ============================================================


def parse_if_match(
    value: str | None,
) -> int | None:
    """
    Parse:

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
                "integration version."
            ),
            code=(
                "INTEGRATION_IF_MATCH_INVALID"
            ),
        ) from error


    if version < 1:
        raise SettingsValidationError(
            field="If-Match",
            message=(
                "If-Match must contain a positive "
                "integration version."
            ),
            code=(
                "INTEGRATION_IF_MATCH_INVALID"
            ),
        )


    return version


def resolve_expected_version(
    *,
    body_version: int,
    if_match: str | None,
) -> int:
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
                "reference the same integration "
                "version."
            ),
            code=(
                "INTEGRATION_VERSION_MISMATCH"
            ),
        )


    return header_version


# ============================================================
# GET /settings/integrations/providers
# ============================================================


@router.get(
    "/providers",
    response_model=(
        IntegrationProviderListResponse
    ),
    status_code=status.HTTP_200_OK,
    summary="List Integration Providers",
)
async def list_integration_providers(
    principal: PrincipalDependency,
    service: IntegrationServiceDependency,
) -> IntegrationProviderListResponse:
    """
    Return the server-authoritative integration catalog.

    Provider definitions cannot be supplied or modified by the
    browser through this endpoint.
    """

    require_permission(
        principal,
        SettingsPermissions.INTEGRATIONS_READ,
    )


    return await service.list_providers(
        tenant_id=get_tenant_id(
            principal
        ),
    )


# ============================================================
# GET /settings/integrations
# ============================================================


@router.get(
    "",
    response_model=(
        IntegrationConnectionListResponse
    ),
    status_code=status.HTTP_200_OK,
    summary="List Integration Connections",
)
async def list_integration_connections(
    principal: PrincipalDependency,
    service: IntegrationServiceDependency,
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
    provider_id: Annotated[
        str | None,
        Query(
            min_length=1,
            max_length=100,
        ),
    ] = None,
    state: Annotated[
        str | None,
        Query(
            min_length=1,
            max_length=30,
        ),
    ] = None,
) -> IntegrationConnectionListResponse:
    """List configured connections for the current tenant."""

    require_permission(
        principal,
        SettingsPermissions.INTEGRATIONS_READ,
    )


    return await service.list_connections(
        tenant_id=get_tenant_id(
            principal
        ),
        limit=limit,
        offset=offset,
        provider_id=provider_id,
        state=state,
    )


# ============================================================
# GET /settings/integrations/{connection_id}
# ============================================================


@router.get(
    "/{connection_id}",
    response_model=IntegrationConnectionResponse,
    status_code=status.HTTP_200_OK,
    summary="Get Integration Connection",
)
async def get_integration_connection(
    connection_id: UUID,
    response: Response,
    principal: PrincipalDependency,
    service: IntegrationServiceDependency,
) -> IntegrationConnectionResponse:
    """Return one tenant-scoped integration connection."""

    require_permission(
        principal,
        SettingsPermissions.INTEGRATIONS_READ,
    )


    result = await service.get_connection(
        tenant_id=get_tenant_id(
            principal
        ),
        connection_id=connection_id,
    )


    response.headers["ETag"] = (
        f'"{result.integration.version}"'
    )


    return result


# ============================================================
# POST /settings/integrations
# ============================================================


@router.post(
    "",
    response_model=IntegrationConnectionResponse,
    status_code=status.HTTP_201_CREATED,
    summary="Create Integration Connection",
)
async def create_integration_connection(
    body: CreateIntegrationConnectionRequest,
    request: Request,
    response: Response,
    principal: PrincipalDependency,
    service: IntegrationServiceDependency,
) -> IntegrationConnectionResponse:
    """
    Create a configured integration.

    `credential` is write-only request data and must never be
    returned by the response model.
    """

    require_permission(
        principal,
        SettingsPermissions.INTEGRATIONS_WRITE,
    )


    result = await service.create_connection(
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
        f'"{result.integration.version}"'
    )


    return result


# ============================================================
# PUT /settings/integrations/{connection_id}
# ============================================================


@router.put(
    "/{connection_id}",
    response_model=IntegrationConnectionResponse,
    status_code=status.HTTP_200_OK,
    summary="Update Integration Connection",
)
async def update_integration_connection(
    connection_id: UUID,
    body: UpdateIntegrationConnectionRequest,
    request: Request,
    response: Response,
    principal: PrincipalDependency,
    service: IntegrationServiceDependency,
    if_match: Annotated[
        str | None,
        Header(
            alias="If-Match",
        ),
    ] = None,
) -> IntegrationConnectionResponse:
    """
    Update non-secret connection metadata and optionally
    replace the protected credential.

    credential=None or an omitted credential preserves the
    current credential.
    """

    require_permission(
        principal,
        SettingsPermissions.INTEGRATIONS_WRITE,
    )


    expected_version = (
        resolve_expected_version(
            body_version=body.expected_version,
            if_match=if_match,
        )
    )


    #
    # Produce a normalized request using the resolved version
    # in case optimistic concurrency came from If-Match.
    #
    normalized_body = (
        body.model_copy(
            update={
                "expected_version":
                    expected_version,
            }
        )
    )


    result = await service.update_connection(
        tenant_id=get_tenant_id(
            principal
        ),
        actor_id=get_actor_id(
            principal
        ),
        connection_id=connection_id,
        request=normalized_body,
        correlation_id=get_correlation_id(
            request
        ),
    )


    response.headers["ETag"] = (
        f'"{result.integration.version}"'
    )


    return result


# ============================================================
# POST /settings/integrations/{connection_id}/sync
# ============================================================


@router.post(
    "/{connection_id}/sync",
    response_model=IntegrationSyncResponse,
    status_code=status.HTTP_202_ACCEPTED,
    summary="Synchronize Integration",
)
async def synchronize_integration(
    connection_id: UUID,
    body: IntegrationSyncRequest,
    request: Request,
    principal: PrincipalDependency,
    service: IntegrationServiceDependency,
) -> IntegrationSyncResponse:
    """
    Queue asynchronous provider synchronization.

    Provider API calls should not execute synchronously inside
    this HTTP request.
    """

    require_permission(
        principal,
        SettingsPermissions.INTEGRATIONS_SYNC,
    )


    return await service.request_sync(
        tenant_id=get_tenant_id(
            principal
        ),
        actor_id=get_actor_id(
            principal
        ),
        connection_id=connection_id,
        request=body,
        correlation_id=get_correlation_id(
            request
        ),
    )


# ============================================================
# POST /settings/integrations/{connection_id}/disconnect
# ============================================================


@router.post(
    "/{connection_id}/disconnect",
    response_model=DisconnectIntegrationResponse,
    status_code=status.HTTP_200_OK,
    summary="Disconnect Integration",
)
async def disconnect_integration(
    connection_id: UUID,
    body: DisconnectIntegrationRequest,
    request: Request,
    response: Response,
    principal: PrincipalDependency,
    service: IntegrationServiceDependency,
    if_match: Annotated[
        str | None,
        Header(
            alias="If-Match",
        ),
    ] = None,
) -> DisconnectIntegrationResponse:
    """
    Disconnect an integration.

    This is intentionally a dedicated destructive operation,
    not an ordinary metadata update.
    """

    require_permission(
        principal,
        SettingsPermissions.INTEGRATIONS_DISCONNECT,
    )


    expected_version = (
        resolve_expected_version(
            body_version=body.expected_version,
            if_match=if_match,
        )
    )


    result = await service.disconnect(
        tenant_id=get_tenant_id(
            principal
        ),
        actor_id=get_actor_id(
            principal
        ),
        connection_id=connection_id,
        expected_version=expected_version,
        reason=body.reason,
        correlation_id=get_correlation_id(
            request
        ),
    )


    response.headers["ETag"] = (
        f'"{result.integration.version}"'
    )


    return result
