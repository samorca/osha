from __future__ import annotations

from typing import Annotated, Literal, Optional

from fastapi import APIRouter, Depends, Query, Request

from src.api.errors import BadRequestError
from src.api.routes import typed_service
from src.api.schema import TelemetryMetricsResponse, TelemetryRecordsResponse
from src.api.services.telemetry import (
    MAX_TELEMETRY_LIMIT,
    TELEMETRY_SERVICE_NAME,
    TelemetryQueryService,
)


router = APIRouter(prefix="/telemetry", tags=["Telemetry"])


def get_telemetry_service(request: Request) -> TelemetryQueryService:
    return typed_service(request, TELEMETRY_SERVICE_NAME)


TelemetryServiceDependency = Annotated[
    TelemetryQueryService,
    Depends(get_telemetry_service),
]


@router.get(
    "/records",
    response_model=TelemetryRecordsResponse,
    summary="Query recent, environment-scoped collector records",
    operation_id="get_telemetry_records",
)
def get_telemetry_records(
    service: TelemetryServiceDependency,
    range_minutes: Annotated[int, Query(ge=1, le=43_200)] = 1_440,
    source: Annotated[Optional[Literal["linux", "kubernetes"]], Query()] = None,
    signal_types: Annotated[Optional[list[str]], Query(max_length=8)] = None,
    resource_kinds: Annotated[Optional[list[str]], Query(max_length=8)] = None,
    metric_names: Annotated[Optional[list[str]], Query(max_length=8)] = None,
    limit: Annotated[int, Query(ge=1, le=MAX_TELEMETRY_LIMIT)] = 500,
    offset: Annotated[int, Query(ge=0, le=1_000_000)] = 0,
) -> TelemetryRecordsResponse:
    normalized_signal_types = tuple(
        signal_type.strip()
        for signal_type in (signal_types or ())
        if signal_type.strip()
    )
    normalized_resource_kinds = tuple(
        resource_kind.strip()
        for resource_kind in (resource_kinds or ())
        if resource_kind.strip()
    )
    normalized_metric_names = tuple(
        metric_name.strip()
        for metric_name in (metric_names or ())
        if metric_name.strip()
    )
    if any(
        len(value) > 64
        for value in (
            *normalized_signal_types,
            *normalized_resource_kinds,
            *normalized_metric_names,
        )
    ):
        raise BadRequestError("Telemetry filters must be 64 characters or fewer.")
    return service.list_records(
        range_minutes=range_minutes,
        source=source,
        signal_types=normalized_signal_types,
        resource_kinds=normalized_resource_kinds,
        metric_names=normalized_metric_names,
        limit=limit,
        offset=offset,
    )


@router.get(
    "/metrics",
    response_model=TelemetryMetricsResponse,
    summary="Query available metric series and recent samples",
    operation_id="get_telemetry_metrics",
)
def get_telemetry_metrics(
    service: TelemetryServiceDependency,
    range_minutes: Annotated[int, Query(ge=1, le=43_200)] = 60,
    source: Annotated[Optional[Literal["linux", "kubernetes"]], Query()] = None,
    metric_name: Annotated[Optional[str], Query(max_length=256)] = None,
    resource_id: Annotated[Optional[str], Query(max_length=512)] = None,
    limit: Annotated[int, Query(ge=1, le=2_000)] = 1_000,
) -> TelemetryMetricsResponse:
    return service.list_metrics(
        range_minutes=range_minutes,
        source=source,
        metric_name=metric_name,
        resource_id=resource_id,
        limit=limit,
    )


__all__ = [
    "router",
    "get_telemetry_service",
    "get_telemetry_records",
    "get_telemetry_metrics",
]
