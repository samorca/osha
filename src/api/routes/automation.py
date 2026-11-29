from __future__ import annotations

from typing import Annotated

from fastapi import APIRouter, Depends, Query, Request

from src.api.routes import (
    actor_id,
    correlation_id,
    request_id,
    tenant_id,
    typed_service,
)
from src.api.schema import (
    AutomationEvaluationResponse,
    AutomationRuleCreateRequest,
    AutomationRuleListResponse,
    AutomationRulePatchRequest,
    AutomationRuleResponse,
    OperationResponse,
)
from src.api.services.automation import (
    AUTOMATION_SERVICE_NAME,
    AutomationOperationContext,
    AutomationRuleService,
)


router = APIRouter(prefix="/automation", tags=["Automation"])


def get_automation_service(request: Request) -> AutomationRuleService:
    return typed_service(request, AUTOMATION_SERVICE_NAME)


AutomationServiceDependency = Annotated[
    AutomationRuleService,
    Depends(get_automation_service),
]


def operation_context(request: Request) -> AutomationOperationContext:
    return AutomationOperationContext(
        request_id=request_id(request),
        actor_id=actor_id(request),
        tenant_id=tenant_id(request),
        correlation_id=correlation_id(request),
    )


@router.get(
    "/rules",
    response_model=AutomationRuleListResponse,
    summary="List automation rules",
    operation_id="list_automation_rules",
)
async def list_automation_rules(
    service: AutomationServiceDependency,
    context: AutomationOperationContext = Depends(operation_context),
    limit: Annotated[int, Query(ge=1, le=1000)] = 100,
    offset: Annotated[int, Query(ge=0)] = 0,
) -> AutomationRuleListResponse:
    return await service.list_rules(
        limit=limit,
        offset=offset,
        context=context,
    )


@router.post(
    "/rules",
    response_model=AutomationRuleResponse,
    status_code=201,
    summary="Create an approval-gated automation rule",
    operation_id="create_automation_rule",
)
async def create_automation_rule(
    payload: AutomationRuleCreateRequest,
    service: AutomationServiceDependency,
    context: AutomationOperationContext = Depends(operation_context),
) -> AutomationRuleResponse:
    return await service.create_rule(payload, context=context)


@router.get(
    "/rules/{rule_id}",
    response_model=AutomationRuleResponse,
    summary="Get an automation rule",
    operation_id="get_automation_rule",
)
async def get_automation_rule(
    rule_id: str,
    service: AutomationServiceDependency,
    context: AutomationOperationContext = Depends(operation_context),
) -> AutomationRuleResponse:
    return await service.get_rule(rule_id, context=context)


@router.patch(
    "/rules/{rule_id}",
    response_model=AutomationRuleResponse,
    summary="Enable or disable an automation rule",
    operation_id="update_automation_rule",
)
async def update_automation_rule(
    rule_id: str,
    payload: AutomationRulePatchRequest,
    service: AutomationServiceDependency,
    context: AutomationOperationContext = Depends(operation_context),
) -> AutomationRuleResponse:
    return await service.set_enabled(rule_id, payload, context=context)


@router.delete(
    "/rules/{rule_id}",
    response_model=OperationResponse,
    summary="Delete an automation rule",
    operation_id="delete_automation_rule",
)
async def delete_automation_rule(
    rule_id: str,
    expected_version: Annotated[int, Query(ge=1)],
    service: AutomationServiceDependency,
    context: AutomationOperationContext = Depends(operation_context),
) -> OperationResponse:
    await service.delete_rule(
        rule_id,
        expected_version=expected_version,
        context=context,
    )
    return OperationResponse(
        message="Automation rule deleted.",
        result={"rule_id": rule_id, "deleted": True},
    )


@router.post(
    "/rules/{rule_id}/evaluate",
    response_model=AutomationEvaluationResponse,
    summary="Evaluate a rule against live accelerator telemetry",
    operation_id="evaluate_automation_rule",
)
async def evaluate_automation_rule(
    rule_id: str,
    request: Request,
    service: AutomationServiceDependency,
    context: AutomationOperationContext = Depends(operation_context),
) -> AutomationEvaluationResponse:
    return await service.evaluate_rule(
        rule_id,
        context=context,
        accelerator_service=typed_service(request, "accelerators"),
        decision_service=typed_service(request, "decisions"),
        remediation_service=typed_service(request, "remediation"),
    )


__all__ = [
    "AutomationServiceDependency",
    "get_automation_service",
    "operation_context",
    "router",
]
