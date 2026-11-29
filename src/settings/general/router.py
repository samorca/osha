"""
FastAPI routes for OSHA General Settings.

Endpoints:

    GET /settings/general
    PUT /settings/general

Responsibilities:

- require authenticated principal
- enforce General Settings permissions
- extract tenant and actor identity from authentication
- parse optimistic-concurrency version
- call GeneralSettingsService
- return authoritative normalized settings
- emit ETag headers

The router never accepts tenant_id or actor_id from the
request body.
"""

from __future__ import annotations

from typing import Annotated
from typing import Any

from fastapi import APIRouter
from fastapi import Depends
from fastapi import Header
from fastapi import Request
from fastapi import Response
from fastapi import status

from ..dependencies import SettingsServiceDependency
from ..exceptions import SettingsValidationError
from ..permissions import SettingsPermissions
from .schemas import GeneralSettingsResponse
from .schemas import UpdateGeneralSettingsRequest
from .service import GeneralSettingsService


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
    prefix="/general",
    tags=[
        "Settings - General",
    ],
)


# ============================================================
# Helpers
# ============================================================


def get_correlation_id(
    request: Request,
) -> str:
    """
    Return the request correlation identifier.

    Middleware should normally populate:

        request.state.correlation_id

    Fall back to the inbound header when middleware has not
    yet been connected.
    """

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


def parse_if_match(
    value: str | None,
) -> int | None:
    """
    Parse an HTTP If-Match version.

    Accepted:

        7
        "7"
        W/"7"

    Returns None when the header was omitted.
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
                "Settings version."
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
                "Settings version."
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
    Resolve the optimistic-concurrency version.

    When both the request body and If-Match contain versions,
    they must agree.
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
                "expected_version and If-Match "
                "must reference the same Settings "
                "version."
            ),
            code=(
                "SETTINGS_VERSION_MISMATCH"
            ),
        )


    return header_version


def require_permission(
    principal: Any,
    permission: str,
) -> None:
    """
    Invoke the application's permission check.

    A configured principal should expose require_permission().
    Fail closed if it does not.
    """

    checker = getattr(
        principal,
        "require_permission",
        None,
    )


    if checker is None:
        raise RuntimeError(
            "Authenticated principal does not provide "
            "require_permission(). Connect this router to "
            "the OSHA authorization layer."
        )


    checker(
        permission
    )


def get_principal_tenant_id(
    principal: Any,
) -> Any:
    tenant_id = getattr(
        principal,
        "tenant_id",
        None,
    )


    if tenant_id is None:
        raise RuntimeError(
            "Authenticated principal does not contain "
            "tenant_id."
        )


    return tenant_id


def get_principal_actor_id(
    principal: Any,
) -> Any:
    actor_id = getattr(
        principal,
        "subject_id",
        None,
    )


    if actor_id is None:
        actor_id = getattr(
            principal,
            "user_id",
            None,
        )


    if actor_id is None:
        raise RuntimeError(
            "Authenticated principal does not contain "
            "subject_id or user_id."
        )


    return actor_id


# ============================================================
# GET /settings/general
# ============================================================


@router.get(
    "",
    response_model=GeneralSettingsResponse,
    status_code=status.HTTP_200_OK,
    summary="Get General Settings",
)
async def get_general_settings(
    request: Request,
    response: Response,
    principal: PrincipalDependency,
    settings_service: SettingsServiceDependency,
) -> GeneralSettingsResponse:
    """
    Return authoritative General Settings for the current
    authenticated tenant.

    On first access, the General Settings namespace is
    initialized from server-approved defaults.
    """

    require_permission(
        principal,
        SettingsPermissions.GENERAL_READ,
    )


    service = GeneralSettingsService(
        settings_service
    )


    result = await service.get(
        tenant_id=get_principal_tenant_id(
            principal
        ),
        actor_id=get_principal_actor_id(
            principal
        ),
        correlation_id=get_correlation_id(
            request
        ),
    )


    response.headers["ETag"] = (
        f'"{result.version}"'
    )


    return GeneralSettingsResponse(
        namespace="general",
        version=result.version,
        settings=result.settings,
        updated_at=result.updated_at,
        updated_by=result.updated_by,
    )


# ============================================================
# PUT /settings/general
# ============================================================


@router.put(
    "",
    response_model=GeneralSettingsResponse,
    status_code=status.HTTP_200_OK,
    summary="Update General Settings",
)
async def update_general_settings(
    body: UpdateGeneralSettingsRequest,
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
) -> GeneralSettingsResponse:
    """
    Update authoritative General Settings.

    Optimistic concurrency is enforced using:

        body.expected_version

    and optionally:

        If-Match: "<version>"

    If both are supplied, they must agree.

    Stale updates are rejected by SettingsRepository rather
    than silently overwriting another administrator's change.
    """

    require_permission(
        principal,
        SettingsPermissions.GENERAL_WRITE,
    )


    expected_version = (
        resolve_expected_version(
            body_version=body.expected_version,
            if_match=if_match,
        )
    )


    service = GeneralSettingsService(
        settings_service
    )


    result = await service.update(
        tenant_id=get_principal_tenant_id(
            principal
        ),
        actor_id=get_principal_actor_id(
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


    return GeneralSettingsResponse(
        namespace="general",
        version=result.version,
        settings=result.settings,
        updated_at=result.updated_at,
        updated_by=result.updated_by,
    )
