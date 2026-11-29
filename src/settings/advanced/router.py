"""
FastAPI routes for OSHA Advanced Settings.

Endpoints:

    GET  /settings/advanced
    PUT  /settings/advanced

    POST /settings/advanced/preview
    GET  /settings/advanced/runtime
    GET  /settings/advanced/features

    POST /settings/advanced/reset

Security boundaries:

- tenant identity comes from authentication
- actor identity comes from authentication
- normal Advanced Settings writes require ADVANCED_WRITE
- fail-open additionally requires ADVANCED_FAIL_OPEN
- diagnostic body capture additionally requires
  ADVANCED_BODY_CAPTURE
- elevated features additionally require
  ADVANCED_ELEVATED_FEATURES
- reset requires ADVANCED_RESET
- arbitrary feature keys remain server-invalid
- deployment secrets are never exposed here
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

from .schemas import AdvancedFeatureFlag
from .schemas import AdvancedRuntimePostureResponse
from .schemas import AdvancedSettings
from .schemas import AdvancedSettingsPreview
from .schemas import AdvancedSettingsResponse
from .schemas import ResetAdvancedSettingsRequest
from .schemas import ResetAdvancedSettingsResponse
from .schemas import UpdateAdvancedSettingsRequest

from .service import AdvancedSettingsService


# ============================================================
# Authentication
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
    prefix="/advanced",
    tags=[
        "Settings - Advanced",
    ],
)


# ============================================================
# Principal Helpers
# ============================================================


def require_permission(
    principal: Any,
    permission: str,
) -> None:
    """
    Require one server-side Settings permission.

    Fail closed if the authenticated principal does not expose
    the expected authorization interface.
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


def has_permission(
    principal: Any,
    permission: str,
) -> bool:
    """
    Determine whether a principal has an elevated capability.

    Preferred principal interfaces:

        has_permission(permission)

    or:

        permissions: Collection[str]

    This helper deliberately does not call require_permission,
    because sensitive Advanced Settings changes need to pass a
    boolean capability into the service while allowing ordinary
    edits that do not use the elevated capability.
    """

    checker = getattr(
        principal,
        "has_permission",
        None,
    )


    if checker is not None:
        result = checker(
            permission
        )


        if isinstance(
            result,
            bool,
        ):
            return result


    permissions = getattr(
        principal,
        "permissions",
        None,
    )


    if permissions is not None:
        try:
            return permission in permissions

        except TypeError:
            pass


    return False


def get_tenant_id(
    principal: Any,
) -> UUID:
    """Resolve authoritative tenant identity."""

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
    """Resolve authoritative actor identity."""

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
# Permission Constants
# ============================================================

#
# Keep these helpers isolated because permissions.py may use
# slightly different naming in an existing application.
#
# If these constants already exist, they are used directly.
#
# Otherwise the fallback strings document the required RBAC
# contract without weakening server-side enforcement.
#


def advanced_read_permission() -> str:
    return getattr(
        SettingsPermissions,
        "ADVANCED_READ",
        "settings.advanced:read",
    )


def advanced_write_permission() -> str:
    return getattr(
        SettingsPermissions,
        "ADVANCED_WRITE",
        "settings.advanced:write",
    )


def advanced_reset_permission() -> str:
    return getattr(
        SettingsPermissions,
        "ADVANCED_RESET",
        "settings.advanced:reset",
    )


def advanced_fail_open_permission() -> str:
    return getattr(
        SettingsPermissions,
        "ADVANCED_FAIL_OPEN",
        "settings.advanced:fail-open",
    )


def advanced_body_capture_permission() -> str:
    return getattr(
        SettingsPermissions,
        "ADVANCED_BODY_CAPTURE",
        "settings.advanced:body-capture",
    )


def advanced_elevated_features_permission() -> str:
    return getattr(
        SettingsPermissions,
        "ADVANCED_ELEVATED_FEATURES",
        "settings.advanced:elevated-features",
    )


# ============================================================
# Optimistic Concurrency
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
                "Advanced Settings version."
            ),
            code=(
                "ADVANCED_IF_MATCH_INVALID"
            ),
        ) from error


    if version < 1:
        raise SettingsValidationError(
            field="If-Match",
            message=(
                "If-Match must contain a positive "
                "Advanced Settings version."
            ),
            code=(
                "ADVANCED_IF_MATCH_INVALID"
            ),
        )


    return version


def resolve_expected_version(
    *,
    body_version: int,
    if_match: str | None,
) -> int:
    """
    Resolve body and If-Match versions.

    If both are supplied, they must agree.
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
                "reference the same Advanced Settings "
                "version."
            ),
            code=(
                "ADVANCED_VERSION_MISMATCH"
            ),
        )


    return header_version


# ============================================================
# Sensitive Capability Resolution
# ============================================================


def advanced_capabilities(
    principal: Any,
) -> dict[str, bool]:
    """
    Resolve elevated Advanced Settings capabilities.

    These booleans are passed into the domain service, which
    independently rejects sensitive configuration when the
    required capability is absent.
    """

    return {
        "allow_fail_open":
            has_permission(
                principal,
                advanced_fail_open_permission(),
            ),

        "allow_body_capture":
            has_permission(
                principal,
                advanced_body_capture_permission(),
            ),

        "allow_elevated_features":
            has_permission(
                principal,
                advanced_elevated_features_permission(),
            ),
    }


# ============================================================
# GET /settings/advanced
# ============================================================


@router.get(
    "",
    response_model=AdvancedSettingsResponse,
    status_code=status.HTTP_200_OK,
    summary="Get Advanced Settings",
)
async def get_advanced_settings(
    request: Request,
    response: Response,
    principal: PrincipalDependency,
    settings_service: SettingsServiceDependency,
) -> AdvancedSettingsResponse:
    """
    Return authoritative Advanced Settings for the current
    tenant.

    First access initializes the namespace with server-approved
    defaults.
    """

    require_permission(
        principal,
        advanced_read_permission(),
    )


    service = AdvancedSettingsService(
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


# ============================================================
# PUT /settings/advanced
# ============================================================


@router.put(
    "",
    response_model=AdvancedSettingsResponse,
    status_code=status.HTTP_200_OK,
    summary="Update Advanced Settings",
)
async def update_advanced_settings(
    body: UpdateAdvancedSettingsRequest,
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
) -> AdvancedSettingsResponse:
    """
    Update Advanced Settings.

    Normal changes require ADVANCED_WRITE.

    Sensitive settings are additionally evaluated against:

        ADVANCED_FAIL_OPEN
        ADVANCED_BODY_CAPTURE
        ADVANCED_ELEVATED_FEATURES
    """

    require_permission(
        principal,
        advanced_write_permission(),
    )


    expected_version = (
        resolve_expected_version(
            body_version=body.expected_version,
            if_match=if_match,
        )
    )


    capabilities = advanced_capabilities(
        principal
    )


    service = AdvancedSettingsService(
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
        allow_fail_open=(
            capabilities[
                "allow_fail_open"
            ]
        ),
        allow_body_capture=(
            capabilities[
                "allow_body_capture"
            ]
        ),
        allow_elevated_features=(
            capabilities[
                "allow_elevated_features"
            ]
        ),
        correlation_id=get_correlation_id(
            request
        ),
    )


    response.headers["ETag"] = (
        f'"{result.version}"'
    )


    if result.restart_required:
        response.headers[
            "X-Restart-Required"
        ] = "true"


    return result


# ============================================================
# POST /settings/advanced/preview
# ============================================================


@router.post(
    "/preview",
    response_model=AdvancedSettingsPreview,
    status_code=status.HTTP_200_OK,
    summary="Preview Advanced Settings",
)
async def preview_advanced_settings(
    body: AdvancedSettings,
    principal: PrincipalDependency,
    settings_service: SettingsServiceDependency,
) -> AdvancedSettingsPreview:
    """
    Validate and normalize Advanced Settings without
    persistence.

    Permission checks are identical to an update so preview
    cannot be used to probe otherwise forbidden configuration.
    """

    require_permission(
        principal,
        advanced_write_permission(),
    )


    capabilities = advanced_capabilities(
        principal
    )


    service = AdvancedSettingsService(
        settings_service
    )


    return await service.preview(
        tenant_id=get_tenant_id(
            principal
        ),
        settings=body,
        allow_fail_open=(
            capabilities[
                "allow_fail_open"
            ]
        ),
        allow_body_capture=(
            capabilities[
                "allow_body_capture"
            ]
        ),
        allow_elevated_features=(
            capabilities[
                "allow_elevated_features"
            ]
        ),
    )


# ============================================================
# GET /settings/advanced/runtime
# ============================================================


@router.get(
    "/runtime",
    response_model=AdvancedRuntimePostureResponse,
    status_code=status.HTTP_200_OK,
    summary="Get Advanced Runtime Posture",
)
async def get_advanced_runtime_posture(
    request: Request,
    principal: PrincipalDependency,
    settings_service: SettingsServiceDependency,
) -> AdvancedRuntimePostureResponse:
    """
    Return safe effective runtime posture metadata.

    This endpoint never exposes process environment variables,
    connection strings, database URLs, secret-store references,
    tokens, or credentials.
    """

    require_permission(
        principal,
        advanced_read_permission(),
    )


    service = AdvancedSettingsService(
        settings_service
    )


    return await service.get_runtime_posture(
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


# ============================================================
# GET /settings/advanced/features
# ============================================================


@router.get(
    "/features",
    response_model=list[
        AdvancedFeatureFlag
    ],
    status_code=status.HTTP_200_OK,
    summary="List Advanced Feature Catalog",
)
async def list_advanced_features(
    principal: PrincipalDependency,
    settings_service: SettingsServiceDependency,
) -> list[
    AdvancedFeatureFlag
]:
    """
    Return the server-authoritative Advanced feature catalog.

    The returned state is the catalog default, not necessarily
    the tenant's effective state. GET /advanced returns tenant
    configuration.
    """

    require_permission(
        principal,
        advanced_read_permission(),
    )


    service = AdvancedSettingsService(
        settings_service
    )


    return service.list_available_features()


# ============================================================
# POST /settings/advanced/reset
# ============================================================


@router.post(
    "/reset",
    response_model=ResetAdvancedSettingsResponse,
    status_code=status.HTTP_200_OK,
    summary="Reset Advanced Settings",
)
async def reset_advanced_settings(
    body: ResetAdvancedSettingsRequest,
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
) -> ResetAdvancedSettingsResponse:
    """
    Reset the Advanced Settings namespace to server-approved
    defaults.

    This is intentionally a dedicated destructive operation.
    """

    require_permission(
        principal,
        advanced_reset_permission(),
    )


    expected_version = (
        resolve_expected_version(
            body_version=body.expected_version,
            if_match=if_match,
        )
    )


    service = AdvancedSettingsService(
        settings_service
    )


    result = await service.reset(
        tenant_id=get_tenant_id(
            principal
        ),
        actor_id=get_actor_id(
            principal
        ),
        expected_version=expected_version,
        reason=body.reason,
        correlation_id=get_correlation_id(
            request
        ),
    )


    response.headers["ETag"] = (
        f'"{result.settings.version}"'
    )


    if result.settings.restart_required:
        response.headers[
            "X-Restart-Required"
        ] = "true"


    return result
