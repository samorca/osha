"""
FastAPI routes for OSHA Data Settings.

Endpoints:

Data policy defaults:
    GET  /settings/data/defaults
    PUT  /settings/data/defaults

Aggregate policy:
    GET  /settings/data/summary

Data handling rules:
    GET  /settings/data/rules
    POST /settings/data/rules
    POST /settings/data/rules/reorder
    GET  /settings/data/rules/{rule_id}
    PUT  /settings/data/rules/{rule_id}
    POST /settings/data/rules/{rule_id}/state

Prohibited-data controls:
    GET  /settings/data/prohibited

Storage locations:
    GET  /settings/data/storage
    GET  /settings/data/storage/{location_id}

Export controls:
    GET  /settings/data/export

Security boundaries:

- tenant identity comes from authentication
- actor identity comes from authentication
- permissions are enforced server-side
- mandatory data controls cannot be weakened by ordinary
  settings mutations
- detector matches and sensitive values are never returned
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

from .repository import DataSettingsRepository

from .schemas import CreateDataHandlingRuleRequest
from .schemas import DataExportControlResponse
from .schemas import DataHandlingRuleListResponse
from .schemas import DataHandlingRuleResponse
from .schemas import DataHandlingSummaryResponse
from .schemas import DataPolicyDefaultsResponse
from .schemas import DataRuleCollectionResponse
from .schemas import DataRuleStateRequest
from .schemas import DataStorageLocationListResponse
from .schemas import DataStorageLocationResponse
from .schemas import ProhibitedDataDefinition
from .schemas import ReorderDataRulesRequest
from .schemas import UpdateDataHandlingRuleRequest
from .schemas import UpdateDataPolicyDefaultsRequest

from .service import DataPolicyDefaultsService
from .service import DataSettingsService


# ============================================================
# Authentication
# ============================================================

from src.auth.dependencies import get_current_principal

PrincipalDependency = Annotated[
    Any,
    Depends(get_current_principal),
]


# ============================================================
# Data Resource Dependencies
# ============================================================


def get_data_settings_repository(
    session: SettingsSessionDependency,
) -> DataSettingsRepository:
    """Construct the request-scoped Data repository."""

    return DataSettingsRepository(
        session=session
    )


DataSettingsRepositoryDependency = Annotated[
    DataSettingsRepository,
    Depends(
        get_data_settings_repository
    ),
]


def get_data_settings_service(
    session: SettingsSessionDependency,
    repository:
        DataSettingsRepositoryDependency,
    settings_service:
        SettingsServiceDependency,
    audit_writer:
        SettingsAuditWriterDependency,
) -> DataSettingsService:
    """
    Construct the request-scoped Data resource service.

    The generic Settings service handles versioned data
    defaults; DataSettingsService handles relational resources.
    """

    return DataSettingsService(
        session=session,
        repository=repository,
        settings_service=settings_service,
        audit_writer=audit_writer,
    )


DataSettingsServiceDependency = Annotated[
    DataSettingsService,
    Depends(
        get_data_settings_service
    ),
]


# ============================================================
# Router
# ============================================================

router = APIRouter(
    prefix="/data",
    tags=[
        "Settings - Data",
    ],
)


# ============================================================
# Principal Helpers
# ============================================================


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


# ============================================================
# If-Match
# ============================================================


def parse_if_match(
    value: str | None,
) -> int | None:
    """
    Parse a positive ETag-style version:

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
                "Data Settings version."
            ),
            code=(
                "DATA_IF_MATCH_INVALID"
            ),
        ) from error


    if version < 1:
        raise SettingsValidationError(
            field="If-Match",
            message=(
                "If-Match must contain a positive "
                "Data Settings version."
            ),
            code=(
                "DATA_IF_MATCH_INVALID"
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
                "reference the same Data Settings "
                "version."
            ),
            code=(
                "DATA_VERSION_MISMATCH"
            ),
        )


    return header_version


# ============================================================
# GET /settings/data/defaults
# ============================================================


@router.get(
    "/defaults",
    response_model=DataPolicyDefaultsResponse,
    status_code=status.HTTP_200_OK,
    summary="Get Data Policy Defaults",
)
async def get_data_policy_defaults(
    request: Request,
    response: Response,
    principal: PrincipalDependency,
    settings_service: SettingsServiceDependency,
) -> DataPolicyDefaultsResponse:
    """
    Return authoritative data-policy defaults for the current
    tenant.
    """

    require_permission(
        principal,
        SettingsPermissions.DATA_READ,
    )


    service = DataPolicyDefaultsService(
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
# PUT /settings/data/defaults
# ============================================================


@router.put(
    "/defaults",
    response_model=DataPolicyDefaultsResponse,
    status_code=status.HTTP_200_OK,
    summary="Update Data Policy Defaults",
)
async def update_data_policy_defaults(
    body: UpdateDataPolicyDefaultsRequest,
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
) -> DataPolicyDefaultsResponse:
    """
    Update versioned Data Policy defaults.

    Server safety rules may reject otherwise structurally
    valid requests.
    """

    require_permission(
        principal,
        SettingsPermissions.DATA_WRITE,
    )


    expected_version = (
        resolve_expected_version(
            body_version=body.expected_version,
            if_match=if_match,
        )
    )


    service = DataPolicyDefaultsService(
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
# Aggregate Summary
# ============================================================


@router.get(
    "/summary",
    response_model=DataHandlingSummaryResponse,
    status_code=status.HTTP_200_OK,
    summary="Get Data Handling Summary",
)
async def get_data_handling_summary(
    request: Request,
    principal: PrincipalDependency,
    service: DataSettingsServiceDependency,
) -> DataHandlingSummaryResponse:
    """
    Return aggregate policy posture for the Data Settings UI.

    No detector matches or sensitive field values are
    included.
    """

    require_permission(
        principal,
        SettingsPermissions.DATA_READ,
    )


    return await service.get_summary(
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
# Export Controls
# ============================================================


@router.get(
    "/export",
    response_model=DataExportControlResponse,
    status_code=status.HTTP_200_OK,
    summary="Get Effective Data Export Controls",
)
async def get_data_export_controls(
    request: Request,
    principal: PrincipalDependency,
    service: DataSettingsServiceDependency,
) -> DataExportControlResponse:
    """
    Return effective export controls derived from authoritative
    Data Policy defaults.

    Export generation must still authorize each request at
    execution time.
    """

    require_permission(
        principal,
        SettingsPermissions.DATA_READ,
    )


    return await service.get_export_controls(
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
# Prohibited Data Definitions
# ============================================================


@router.get(
    "/prohibited",
    response_model=list[
        ProhibitedDataDefinition
    ],
    status_code=status.HTTP_200_OK,
    summary="List Prohibited Data Definitions",
)
async def list_prohibited_data_definitions(
    principal: PrincipalDependency,
    service: DataSettingsServiceDependency,
    enabled: Annotated[
        bool | None,
        Query(),
    ] = None,
) -> list[
    ProhibitedDataDefinition
]:
    """
    Return detector metadata only.

    Raw detector matches are never returned.
    """

    require_permission(
        principal,
        SettingsPermissions.DATA_READ,
    )


    return await service.list_prohibited_definitions(
        tenant_id=get_tenant_id(
            principal
        ),
        enabled=enabled,
    )


# ============================================================
# Storage Locations
# ============================================================


@router.get(
    "/storage",
    response_model=DataStorageLocationListResponse,
    status_code=status.HTTP_200_OK,
    summary="List Data Storage Locations",
)
async def list_data_storage_locations(
    principal: PrincipalDependency,
    service: DataSettingsServiceDependency,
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
    location_type: Annotated[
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
) -> DataStorageLocationListResponse:
    """List authoritative storage-location posture metadata."""

    require_permission(
        principal,
        SettingsPermissions.DATA_READ,
    )


    return await service.list_storage_locations(
        tenant_id=get_tenant_id(
            principal
        ),
        limit=limit,
        offset=offset,
        location_type=location_type,
        state=state,
    )


@router.get(
    "/storage/{location_id}",
    response_model=DataStorageLocationResponse,
    status_code=status.HTTP_200_OK,
    summary="Get Data Storage Location",
)
async def get_data_storage_location(
    location_id: UUID,
    principal: PrincipalDependency,
    service: DataSettingsServiceDependency,
) -> DataStorageLocationResponse:
    """Return one tenant-scoped data storage location."""

    require_permission(
        principal,
        SettingsPermissions.DATA_READ,
    )


    return await service.get_storage_location(
        tenant_id=get_tenant_id(
            principal
        ),
        location_id=location_id,
    )


# ============================================================
# Data Handling Rules
# ============================================================


@router.get(
    "/rules",
    response_model=DataHandlingRuleListResponse,
    status_code=status.HTTP_200_OK,
    summary="List Data Handling Rules",
)
async def list_data_handling_rules(
    response: Response,
    principal: PrincipalDependency,
    service: DataSettingsServiceDependency,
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
    classification: Annotated[
        str | None,
        Query(
            min_length=1,
            max_length=30,
        ),
    ] = None,
    treatment: Annotated[
        str | None,
        Query(
            min_length=1,
            max_length=30,
        ),
    ] = None,
) -> DataHandlingRuleListResponse:
    """List ordered data-handling rules."""

    require_permission(
        principal,
        SettingsPermissions.DATA_READ,
    )


    result = await service.list_rules(
        tenant_id=get_tenant_id(
            principal
        ),
        limit=limit,
        offset=offset,
        enabled=enabled,
        classification=classification,
        treatment=treatment,
    )


    response.headers[
        "X-Collection-Version"
    ] = str(
        result.collection_version
    )


    return result


@router.post(
    "/rules",
    response_model=DataHandlingRuleResponse,
    status_code=status.HTTP_201_CREATED,
    summary="Create Data Handling Rule",
)
async def create_data_handling_rule(
    body: CreateDataHandlingRuleRequest,
    request: Request,
    response: Response,
    principal: PrincipalDependency,
    service: DataSettingsServiceDependency,
) -> DataHandlingRuleResponse:
    """Create one tenant-managed data-handling rule."""

    require_permission(
        principal,
        SettingsPermissions.DATA_WRITE,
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


# ============================================================
# Static reorder route before dynamic rule route
# ============================================================


@router.post(
    "/rules/reorder",
    response_model=DataRuleCollectionResponse,
    status_code=status.HTTP_200_OK,
    summary="Reorder Data Handling Rules",
)
async def reorder_data_handling_rules(
    body: ReorderDataRulesRequest,
    request: Request,
    response: Response,
    principal: PrincipalDependency,
    service: DataSettingsServiceDependency,
) -> DataRuleCollectionResponse:
    """
    Reorder the complete rule collection transactionally.

    Protected mandatory/managed rule ordering is enforced by
    the service.
    """

    require_permission(
        principal,
        SettingsPermissions.DATA_WRITE,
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


# ============================================================
# GET /rules/{rule_id}
# ============================================================


@router.get(
    "/rules/{rule_id}",
    response_model=DataHandlingRuleResponse,
    status_code=status.HTTP_200_OK,
    summary="Get Data Handling Rule",
)
async def get_data_handling_rule(
    rule_id: UUID,
    response: Response,
    principal: PrincipalDependency,
    service: DataSettingsServiceDependency,
) -> DataHandlingRuleResponse:
    """Return one tenant-scoped data-handling rule."""

    require_permission(
        principal,
        SettingsPermissions.DATA_READ,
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


# ============================================================
# PUT /rules/{rule_id}
# ============================================================


@router.put(
    "/rules/{rule_id}",
    response_model=DataHandlingRuleResponse,
    status_code=status.HTTP_200_OK,
    summary="Update Data Handling Rule",
)
async def update_data_handling_rule(
    rule_id: UUID,
    body: UpdateDataHandlingRuleRequest,
    request: Request,
    response: Response,
    principal: PrincipalDependency,
    service: DataSettingsServiceDependency,
    if_match: Annotated[
        str | None,
        Header(
            alias="If-Match",
        ),
    ] = None,
) -> DataHandlingRuleResponse:
    """
    Replace editable fields on a tenant-managed data rule.

    Managed/read-only rules are rejected by the service.
    """

    require_permission(
        principal,
        SettingsPermissions.DATA_WRITE,
    )


    expected_version = (
        resolve_expected_version(
            body_version=body.expected_version,
            if_match=if_match,
        )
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


# ============================================================
# POST /rules/{rule_id}/state
# ============================================================


@router.post(
    "/rules/{rule_id}/state",
    response_model=DataHandlingRuleResponse,
    status_code=status.HTTP_200_OK,
    summary="Enable or Disable Data Handling Rule",
)
async def set_data_handling_rule_state(
    rule_id: UUID,
    body: DataRuleStateRequest,
    request: Request,
    response: Response,
    principal: PrincipalDependency,
    service: DataSettingsServiceDependency,
    if_match: Annotated[
        str | None,
        Header(
            alias="If-Match",
        ),
    ] = None,
) -> DataHandlingRuleResponse:
    """
    Enable or disable a data rule.

    Mandatory rules cannot be disabled through this endpoint.
    """

    require_permission(
        principal,
        SettingsPermissions.DATA_WRITE,
    )


    expected_version = (
        resolve_expected_version(
            body_version=body.expected_version,
            if_match=if_match,
        )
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
