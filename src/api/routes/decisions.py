from __future__ import annotations

from typing import Annotated, Optional

from fastapi import APIRouter, Depends, Query, Request
from pydantic import Field

from src.api.routes import (
    actor_id,
    correlation_id,
    idempotency_key,
    request_id,
    tenant_id,
    typed_service,
)
from src.api.schema import (
    APIOutputModel,
    APIResponseMetadata,
    DecisionEvaluateRequest,
    DecisionResponse,
    PaginationMetadata,
)
from src.api.services.decisions import (
    DECISION_SERVICE_NAME,
    DecisionOperationContext,
    DecisionService,
)


class DecisionListResponse(APIOutputModel):
    decisions: list[DecisionResponse] = Field(default_factory=list)
    pagination: PaginationMetadata
    metadata: APIResponseMetadata = Field(default_factory=APIResponseMetadata)


router = APIRouter(prefix="/decisions", tags=["Decisions"])


def get_decision_service(request: Request) -> DecisionService:
    return typed_service(request, DECISION_SERVICE_NAME)


DecisionServiceDependency = Annotated[
    DecisionService,
    Depends(get_decision_service),
]


def operation_context(request: Request) -> DecisionOperationContext:
    return DecisionOperationContext(
        request_id=request_id(request),
        actor_id=actor_id(request),
        tenant_id=tenant_id(request),
        correlation_id=correlation_id(request),
        idempotency_key=idempotency_key(request),
    )


@router.get(
    "",
    response_model=DecisionListResponse,
    summary="List evaluated decisions",
    operation_id="list_decisions",
)
async def list_decisions(
    request: Request,
    service: DecisionServiceDependency,
    incident_id: Optional[str] = None,
    limit: Annotated[int, Query(ge=1, le=1000)] = 100,
    offset: Annotated[int, Query(ge=0)] = 0,
) -> DecisionListResponse:
    decisions, total = await service.list_decisions(
        incident_id=incident_id,
        limit=limit,
        offset=offset,
        context=operation_context(request),
    )
    return DecisionListResponse(
        decisions=list(decisions),
        pagination=PaginationMetadata(
            limit=limit,
            offset=offset,
            returned=len(decisions),
            total=total,
            has_more=(offset + len(decisions) < total),
        ),
        metadata=APIResponseMetadata(request_id=request_id(request)),
    )


@router.post(
    "/evaluate",
    response_model=DecisionResponse,
    status_code=201,
    summary="Evaluate an operational decision",
    operation_id="evaluate_decision",
)
async def evaluate_decision(
    payload: DecisionEvaluateRequest,
    request: Request,
    service: DecisionServiceDependency,
) -> DecisionResponse:
    return await service.evaluate(payload, context=operation_context(request))


@router.get(
    "/{decision_id}",
    response_model=DecisionResponse,
    summary="Get an evaluated decision",
    operation_id="get_decision",
)
async def get_decision(
    decision_id: str,
    request: Request,
    service: DecisionServiceDependency,
) -> DecisionResponse:
    return await service.get_decision(
        decision_id,
        context=operation_context(request),
    )


__all__ = [
    "DecisionListResponse",
    "get_decision_service",
    "operation_context",
    "router",
]