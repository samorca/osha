"""
FastAPI routes for OSHA Organization Settings.

Endpoints:

    GET /settings/organization
    PUT /settings/organization

Responsibilities:

- require an authenticated principal
- enforce Organization Settings permissions
- derive tenant identity from authentication
- derive organization identity from authoritative server state
- enforce optimistic concurrency
- delegate domain validation to OrganizationSettingsService
- return authoritative normalized configuration
- expose ETag version metadata

The browser must never be allowed to choose tenant_id or
organization_id in an Organization Settings update.
"""

from __future__ import annotations

from typing import Annotated
from typing import Any
from uuid import UUID

from fastapi import APIRouter
from fastapi import Depends
from fastapi import Header
from fastapi import Request
from fastapi import Response
from fastapi import status

from ..dependencies import SettingsServiceDependency
from ..exceptions import SettingsValidationError
from ..permissions import SettingsPermissions
from .schemas import OrganizationSettingsResponse
from .schemas import UpdateOrganizationSettingsRequest
from .service import OrganizationSettingsService


# ============================================================
# Authentication Dependency
# ============================================================

from src.auth.dependencies import get_current_principal

PrincipalDependency = Annotated[
    Any,
    Depends(get_current_principal),
]


# ============================================================
# Router
# ============================================================

router = APIRouter(
    prefix="/organization",
    tags=[
        "Settings - Organization",
    ],
)


# ============================================================
# Correlation ID
# ============================================================


def get_correlation_id(
    request: Request,
) -> str:
    """
    Resolve the request correlation identifier.

    Middleware should preferably populate:

        request.state.correlation_id
    """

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


# ============================================================
# Principal Helpers
# ============================================================


def require_permission(
    principal: Any,
    permission: str,
) -> None:
    """
    Enforce a Settings permission through the application's
    authenticated principal.

    This fails closed when the principal does not provide the
    expected authorization method.
    """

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
    """
    Get the authoritative tenant ID from authentication.

    Never accept tenant_id from the request body.
    """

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
    """
    Resolve the authenticated actor ID.

    subject_id is preferred.

    user_id is accepted as a compatibility fallback.
    """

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


def get_organization_id(
    principal: Any,
) -> UUID:
    """
    Resolve the authoritative organization ID.

    If your application stores organization identity in a
    tenant service rather than the authentication principal,
    replace this helper with a dependency that queries that
    authoritative service.
    """

    value = getattr(
        principal,
        "organization_id",
        None,
    )


    if value is None:
        #
        # Some systems use tenant and organization as the same
        # boundary. If OSHA does not, remove this fallback and
        # require organization_id explicitly.
        #
        value = getattr(
            principal,
            "tenant_id",
            None,
        )


    if value is None:
        raise RuntimeError(
            "Authoritative organization ID is unavailable."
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
            "Organization ID is not a valid UUID."
        ) from error


# ============================================================
# If-Match
# ============================================================


def parse_if_match(
    value: str | None,
) -> int | None:
    """
    Parse an optimistic-concurrency version from If-Match.

    Supported:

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
                "Organization Settings version."
            ),
            code=(
                "SETTINGS_IF_MATCH_INVALID"
            ),
        ) from error


    if version < 1:
        raise SettingsValidationError(
            field="If-Match",
            message=(
                "If-Match must contain a positive "
                "Organization Settings version."
            ),
            code=(
                "SETTINGS_IF_MATCH_INVALID"
            ),
        )


    return version


def resolve_expected_version(
    *,
    body_version: int,
    if_match: str | None,
) -> int:
    """
    Resolve the expected Organization Settings version.

    If both representations were supplied they must match.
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
                "reference the same Organization "
                "Settings version."
            ),
            code=(
                "SETTINGS_VERSION_MISMATCH"
            ),
        )


    return header_version


# ============================================================
# Response Builder
# ============================================================


def build_response(
    *,
    result: Any,
    principal: Any,
) -> OrganizationSettingsResponse:
    """
    Construct the browser-facing Organization response.

    tenant_id and organization_id come from server-owned
    state, not from result.settings.
    """

    return OrganizationSettingsResponse(
        namespace="organization",
        version=result.version,
        tenant_id=get_tenant_id(
            principal
        ),
        organization_id=(
            get_organization_id(
                principal
            )
        ),
        settings=result.settings,
        updated_at=result.updated_at,
        updated_by=result.updated_by,
    )


# ============================================================
# GET /settings/organization
# ============================================================


@router.get(
    "",
    response_model=OrganizationSettingsResponse,
    status_code=status.HTTP_200_OK,
    summary="Get Organization Settings",
)
async def get_organization_settings(
    request: Request,
    response: Response,
    principal: PrincipalDependency,
    settings_service: SettingsServiceDependency,
) -> OrganizationSettingsResponse:
    """
    Return authoritative Organization Settings for the
    authenticated tenant.

    The namespace is initialized with approved defaults on
    first access.
    """

    require_permission(
        principal,
        SettingsPermissions.ORGANIZATION_READ,
    )


    service = (
        OrganizationSettingsService(
            settings_service
        )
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


    return build_response(
        result=result,
        principal=principal,
    )


# ============================================================
# PUT /settings/organization
# ============================================================


@router.put(
    "",
    response_model=OrganizationSettingsResponse,
    status_code=status.HTTP_200_OK,
    summary="Update Organization Settings",
)
async def update_organization_settings(
    body: UpdateOrganizationSettingsRequest,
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
) -> OrganizationSettingsResponse:
    """
    Update Organization Settings using optimistic concurrency.

    The request body cannot modify:

        tenant_id
        organization_id

    because those fields are absent from
    UpdateOrganizationSettingsRequest.
    """

    require_permission(
        principal,
        SettingsPermissions.ORGANIZATION_WRITE,
    )


    expected_version = (
        resolve_expected_version(
            body_version=body.expected_version,
            if_match=if_match,
        )
    )


    service = (
        OrganizationSettingsService(
            settings_service
        )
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


    return build_response(
        result=result,
        principal=principal,
    )
