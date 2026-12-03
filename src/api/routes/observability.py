from __future__ import annotations

from typing import Annotated, Literal

from fastapi import APIRouter, Query, Request

from src.api.routes import typed_service
from src.api.services.observability import ObservabilityFeedResponse, ObservabilityService


router = APIRouter(prefix="/observability", tags=["Observability"])


@router.get(
    "/{signal}",
    response_model=ObservabilityFeedResponse,
    response_model_exclude_none=True,
    summary="Read genuine, environment-scoped logs, events, or execution traces",
    operation_id="get_observability_feed",
)
def get_observability_feed(
    request: Request,
    signal: Literal["logs", "events", "traces"],
    range_minutes: Annotated[int, Query(ge=1, le=10_080)] = 1_440,
    limit: Annotated[int, Query(ge=1, le=1_000)] = 500,
    offset: Annotated[int, Query(ge=0, le=100_000)] = 0,
) -> ObservabilityFeedResponse:
    service: ObservabilityService = typed_service(request, "observability")
    return service.list_records(
        signal, range_minutes=range_minutes, limit=limit, offset=offset,
    )
