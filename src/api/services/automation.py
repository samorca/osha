from __future__ import annotations

import math

from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from typing import Any, Optional
from uuid import uuid4

from src.api.errors import (
    ResourceConflictError,
    ResourceNotFoundError,
    ServiceUnavailableAPIError,
)
from src.api.schema import (
    AutomationEvaluationResponse,
    AutomationMetricAPI,
    AutomationOperatorAPI,
    AutomationRuleCreateRequest,
    AutomationRuleListResponse,
    AutomationRulePatchRequest,
    AutomationRuleResponse,
    APIResponseMetadata,
    DecisionEvaluateRequest,
    RemediationPlanCreateRequest,
    RemediationRiskAPI,
)
from src.api.services.accelerators import AcceleratorOperationContext
from src.api.services.decisions import DecisionOperationContext
from src.api.services.remediation import RemediationOperationContext


AUTOMATION_SERVICE_NAME = "automation"
AUTOMATION_COOLDOWN = timedelta(minutes=5)


def utc_now() -> datetime:
    return datetime.now(timezone.utc)


def _timestamp(value: datetime | str | None) -> datetime | None:
    if value is None or isinstance(value, datetime):
        return value
    return datetime.fromisoformat(value.replace("Z", "+00:00"))


@dataclass(frozen=True)
class AutomationOperationContext:
    request_id: Optional[str] = None
    actor_id: Optional[str] = None
    tenant_id: Optional[str] = None
    correlation_id: Optional[str] = None


class AutomationRuleService:
    def __init__(self, repository: Any) -> None:
        self.repository = repository

    @staticmethod
    def _response(rule: dict[str, Any]) -> AutomationRuleResponse:
        return AutomationRuleResponse.model_validate(rule)

    async def create_rule(
        self,
        payload: AutomationRuleCreateRequest,
        *,
        context: AutomationOperationContext,
    ) -> AutomationRuleResponse:
        now = utc_now().isoformat()
        rule = payload.model_dump(mode="json")
        rule.update(
            rule_id=f"rule-{uuid4().hex}",
            version=1,
            created_at=now,
            updated_at=now,
            last_evaluated_at=None,
            last_evaluated_value=None,
            last_triggered_at=None,
            last_plan_id=None,
        )
        stored = await self.repository.create(
            rule,
            tenant_id=context.tenant_id,
            actor_id=context.actor_id,
            request_id=context.request_id,
            correlation_id=context.correlation_id,
        )
        return self._response(stored)

    async def list_rules(
        self,
        *,
        limit: int,
        offset: int,
        context: AutomationOperationContext,
    ) -> AutomationRuleListResponse:
        rules = await self.repository.list(tenant_id=context.tenant_id)
        total = len(rules)
        page = rules[offset : offset + limit]
        from src.api.schema import PaginationMetadata

        return AutomationRuleListResponse(
            rules=[self._response(rule) for rule in page],
            pagination=PaginationMetadata(
                limit=limit,
                offset=offset,
                returned=len(page),
                total=total,
                has_more=(offset + len(page) < total),
            ),
            metadata=APIResponseMetadata(request_id=context.request_id),
        )

    async def get_rule(
        self,
        rule_id: str,
        *,
        context: AutomationOperationContext,
    ) -> AutomationRuleResponse:
        rule = await self.repository.get(rule_id, tenant_id=context.tenant_id)
        if rule is None:
            raise ResourceNotFoundError(
                "The automation rule was not found.",
                details={"resource": "automation_rule"},
            )
        return self._response(rule)

    async def set_enabled(
        self,
        rule_id: str,
        payload: AutomationRulePatchRequest,
        *,
        context: AutomationOperationContext,
    ) -> AutomationRuleResponse:
        rule = await self.repository.get(rule_id, tenant_id=context.tenant_id)
        if rule is None:
            raise ResourceNotFoundError(
                "The automation rule was not found.",
                details={"resource": "automation_rule"},
            )
        if int(rule["version"]) != payload.expected_version:
            raise ResourceConflictError(
                "The automation rule changed; refresh it and try again."
            )
        updated = {
            **rule,
            "enabled": payload.enabled,
            "version": payload.expected_version + 1,
            "updated_at": utc_now().isoformat(),
        }
        stored = await self.repository.update(
            updated,
            expected_version=payload.expected_version,
            tenant_id=context.tenant_id,
            actor_id=context.actor_id,
            request_id=context.request_id,
            correlation_id=context.correlation_id,
        )
        return self._response(stored)

    async def delete_rule(
        self,
        rule_id: str,
        *,
        expected_version: int,
        context: AutomationOperationContext,
    ) -> None:
        await self.repository.delete(
            rule_id,
            expected_version=expected_version,
            tenant_id=context.tenant_id,
            actor_id=context.actor_id,
            request_id=context.request_id,
            correlation_id=context.correlation_id,
        )

    async def evaluate_rule(
        self,
        rule_id: str,
        *,
        context: AutomationOperationContext,
        accelerator_service: Any,
        decision_service: Any,
        remediation_service: Any,
    ) -> AutomationEvaluationResponse:
        rule = await self.repository.get(rule_id, tenant_id=context.tenant_id)
        if rule is None:
            raise ResourceNotFoundError(
                "The automation rule was not found.",
                details={"resource": "automation_rule"},
            )
        if not rule["enabled"]:
            raise ResourceConflictError(
                "Disabled automation rules cannot be evaluated."
            )

        metrics = accelerator_service.metrics(
            rule["device_id"],
            context=AcceleratorOperationContext(
                request_id=context.request_id,
                actor_id=context.actor_id,
                tenant_id=context.tenant_id,
                correlation_id=context.correlation_id,
            ),
        )
        if rule["metric"] == AutomationMetricAPI.CPU.value:
            raw_value = metrics.metrics.get("cpu_percent")
        else:
            memory = metrics.metrics.get("memory")
            raw_value = (
                memory.get("utilization_percent")
                if isinstance(memory, dict)
                else None
            )
        if (
            isinstance(raw_value, bool)
            or not isinstance(raw_value, (int, float))
            or not math.isfinite(float(raw_value))
        ):
            raise ServiceUnavailableAPIError(
                "The selected live metric is unavailable."
            )

        value = float(raw_value)
        sampled_at = metrics.sampled_at or metrics.metadata.generated_at
        triggered = (
            value > float(rule["threshold"])
            if rule["operator"] == AutomationOperatorAPI.GREATER_THAN.value
            else value >= float(rule["threshold"])
        )
        now = utc_now()
        updated = {
            **rule,
            "version": int(rule["version"]) + 1,
            "updated_at": now.isoformat(),
            "last_evaluated_at": sampled_at.isoformat(),
            "last_evaluated_value": value,
        }
        plan = None
        message = None

        last_triggered = _timestamp(rule.get("last_triggered_at"))
        cooldown_active = (
            triggered
            and last_triggered is not None
            and now - last_triggered < AUTOMATION_COOLDOWN
        )
        if cooldown_active:
            message = "Condition matched, but the five-minute trigger cooldown is active."
        elif triggered:
            time_bucket = int(sampled_at.timestamp() // AUTOMATION_COOLDOWN.total_seconds())
            idempotency_key = f"automation-{rule_id}-{time_bucket}"
            decision = await decision_service.evaluate(
                DecisionEvaluateRequest(
                    incident_id=rule["incident_id"],
                    candidate_action=rule["candidate_action"],
                    target=rule["target"],
                    context=rule["context"],
                    dry_run=True,
                ),
                context=DecisionOperationContext(
                    request_id=context.request_id,
                    actor_id=context.actor_id,
                    tenant_id=context.tenant_id,
                    correlation_id=context.correlation_id,
                    idempotency_key=idempotency_key,
                ),
            )
            plan = await remediation_service.create_plan(
                RemediationPlanCreateRequest(
                    incident_id=rule["incident_id"],
                    decision_id=decision.decision_id,
                    title=rule["plan_title"],
                    description=rule.get("plan_description"),
                    risk=RemediationRiskAPI(rule["risk"]),
                    steps=rule["steps"],
                    dry_run=True,
                    idempotency_key=idempotency_key,
                ),
                context=RemediationOperationContext(
                    request_id=context.request_id,
                    actor_id=context.actor_id,
                    tenant_id=context.tenant_id,
                    correlation_id=context.correlation_id,
                    approval_identity=context.actor_id,
                ),
            )
            updated["last_triggered_at"] = now.isoformat()
            updated["last_plan_id"] = plan.plan_id

        stored = await self.repository.update(
            updated,
            expected_version=int(rule["version"]),
            tenant_id=context.tenant_id,
            actor_id=context.actor_id,
            request_id=context.request_id,
            correlation_id=context.correlation_id,
        )
        return AutomationEvaluationResponse(
            rule=self._response(stored),
            triggered=triggered,
            value=value,
            sampled_at=sampled_at,
            plan=plan,
            message=message,
            metadata=APIResponseMetadata(request_id=context.request_id),
        )

    async def close(self) -> None:
        await self.repository.close()


__all__ = [
    "AUTOMATION_SERVICE_NAME",
    "AutomationOperationContext",
    "AutomationRuleService",
]
