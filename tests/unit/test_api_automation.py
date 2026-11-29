from __future__ import annotations

import asyncio
from datetime import datetime, timedelta, timezone
from types import SimpleNamespace

import pytest
from pydantic import ValidationError
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

from src.api.persistence import SQLAlchemyAutomationRuleRepository
from src.api.schema import (
    AutomationMetricAPI,
    AutomationOperatorAPI,
    AutomationRuleCreateRequest,
    RemediationPlanResponse,
    RemediationRiskAPI,
    RemediationStepRequest,
)
from src.api.services.automation import (
    AutomationOperationContext,
    AutomationRuleService,
)
from src.database.base import Base


@pytest.fixture
def sessions() -> sessionmaker:
    engine = create_engine(
        "sqlite+pysqlite:///:memory:",
        connect_args={"check_same_thread": False},
        poolclass=StaticPool,
    )
    Base.metadata.create_all(engine)
    factory = sessionmaker(bind=engine, expire_on_commit=False)
    yield factory
    Base.metadata.drop_all(engine)
    engine.dispose()


class FakeAcceleratorService:
    def __init__(self, value: float, sampled_at: datetime) -> None:
        self.value = value
        self.sampled_at = sampled_at

    def metrics(self, device_id: str, *, context):
        assert device_id == "cpu"
        return SimpleNamespace(
            metrics={"cpu_percent": self.value},
            sampled_at=self.sampled_at,
            metadata=SimpleNamespace(generated_at=self.sampled_at),
        )


class FakeDecisionService:
    def __init__(self) -> None:
        self.calls = 0

    async def evaluate(self, request, *, context):
        self.calls += 1
        assert request.dry_run is True
        return SimpleNamespace(decision_id="dec-automation-test")


class FakeRemediationService:
    def __init__(self) -> None:
        self.calls = 0

    async def create_plan(self, request, *, context):
        self.calls += 1
        assert request.dry_run is True
        assert request.risk == RemediationRiskAPI.HIGH.value
        return RemediationPlanResponse(
            plan_id="rem-automation-test",
            version=1,
            incident_id=request.incident_id,
            decision_id=request.decision_id,
            title=request.title,
            risk=str(request.risk),
            status="pending_approval",
            dry_run=True,
            approval_required=True,
            steps=[],
            created_at=datetime.now(timezone.utc),
            updated_at=datetime.now(timezone.utc),
        )


def _rule_request() -> AutomationRuleCreateRequest:
    return AutomationRuleCreateRequest(
        name="High CPU threshold",
        device_id="cpu",
        metric=AutomationMetricAPI.CPU,
        operator=AutomationOperatorAPI.GREATER_THAN,
        threshold=80,
        incident_id="inc-automation-test",
        candidate_action="restart",
        plan_title="Review high CPU",
        risk=RemediationRiskAPI.HIGH,
        steps=[
            RemediationStepRequest(
                step_id="step-1",
                action="restart",
                provider="kubernetes",
            )
        ],
    )


def test_automation_match_creates_only_approval_gated_dry_run(sessions) -> None:
    service = AutomationRuleService(SQLAlchemyAutomationRuleRepository(sessions))
    context = AutomationOperationContext(
        actor_id="operator",
        tenant_id="tenant-test",
    )
    rule = asyncio.run(service.create_rule(_rule_request(), context=context))
    decision_service = FakeDecisionService()
    remediation_service = FakeRemediationService()
    now = datetime.now(timezone.utc)

    result = asyncio.run(
        service.evaluate_rule(
            rule.rule_id,
            context=context,
            accelerator_service=FakeAcceleratorService(90, now),
            decision_service=decision_service,
            remediation_service=remediation_service,
        )
    )

    assert result.triggered is True
    assert result.plan is not None
    assert result.plan.dry_run is True
    assert result.plan.approval_required is True
    assert decision_service.calls == 1
    assert remediation_service.calls == 1

    cooldown_result = asyncio.run(
        service.evaluate_rule(
            rule.rule_id,
            context=context,
            accelerator_service=FakeAcceleratorService(
                95,
                now + timedelta(seconds=30),
            ),
            decision_service=decision_service,
            remediation_service=remediation_service,
        )
    )
    assert cooldown_result.triggered is True
    assert cooldown_result.plan is None
    assert "cooldown" in (cooldown_result.message or "")
    assert decision_service.calls == 1
    assert remediation_service.calls == 1


def test_automation_rules_reject_non_approval_risks() -> None:
    with pytest.raises(ValidationError):
        AutomationRuleCreateRequest(
            name="Low risk rule",
            device_id="cpu",
            metric=AutomationMetricAPI.CPU,
            operator=AutomationOperatorAPI.GREATER_THAN,
            threshold=80,
            incident_id="inc-automation-test",
            candidate_action="restart",
            plan_title="Review high CPU",
            risk=RemediationRiskAPI.LOW,
            steps=[
                RemediationStepRequest(
                    step_id="step-1",
                    action="restart",
                    provider="kubernetes",
                )
            ],
        )
