from __future__ import annotations

import asyncio
import json
import subprocess
from dataclasses import replace
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

from src.api.errors import (
    RemediationVersionConflictAPIError,
    ResourceConflictError,
)
from src.api.persistence import (
    SQLAlchemyAutomationRuleRepository,
    SQLAlchemyDecisionRepository,
    SQLAlchemyIncidentRepository,
    SQLAlchemyRemediationRepository,
)
from src.api.services.decisions import DecisionRecord, PolicyResult
from src.api.services.incidents import (
    IncidentQuery,
    IncidentRecord,
    IncidentSignalRecord,
    IncidentService,
)
from src.api.config import APIConfig
from src.api.routes.incidents import get_incident_service, router as incident_router
from src.api.services.remediation import (
    RemediationPlanRecord,
    RemediationStepRecord,
)
from src.database.base import Base
from src.database.models import AuditEvent, Decision, Incident, Remediation
from src.frameworks import FrameworkApplication
from src.memory.schema import IncidentMemory
from src.memory.store import create_memory_store
from src.workers import main as telemetry_worker
from src.workers.incidents import publish_incident_memories


@pytest.fixture
def sessions() -> sessionmaker:
    engine = create_engine(
        "sqlite+pysqlite:///:memory:",
        connect_args={"check_same_thread": False},
        poolclass=StaticPool,
    )
    tables = [model.__table__ for model in (Incident, Decision, Remediation, AuditEvent)]
    Base.metadata.create_all(engine, tables=tables)
    factory = sessionmaker(bind=engine, expire_on_commit=False)
    yield factory
    Base.metadata.drop_all(engine, tables=tables)
    engine.dispose()


def _incident(now: datetime, *, incident_id: str = "inc-test") -> IncidentRecord:
    return IncidentRecord(
        incident_id=incident_id,
        title="API latency elevated",
        summary="Latency exceeded the service threshold.",
        severity="high",
        status="open",
        service="api",
        environment="test",
        signals=(
            IncidentSignalRecord(
                signal_id="signal-1",
                source="collector",
                signal_type="latency",
                observed_at=now,
                severity="high",
                payload={"value_ms": 450},
                attributes={"region": "west"},
            ),
        ),
        attributes={"owner": "platform"},
        created_at=now,
        updated_at=now,
        tenant_id="tenant-test",
        idempotency_key="incident-key-1",
    )


def test_incident_repository_round_trips_records_and_filters(sessions) -> None:
    now = datetime.now(timezone.utc)
    repository = SQLAlchemyIncidentRepository(sessions)
    incident = _incident(now)

    stored = asyncio.run(repository.create(incident))
    loaded = asyncio.run(repository.get(incident.incident_id))
    records, total = asyncio.run(
        repository.list(
            IncidentQuery(
                tenant_id="tenant-test",
                service="api",
                environment="test",
            )
        )
    )

    assert stored == incident
    assert loaded == incident
    assert records == (incident,)
    assert total == 1


def test_incident_repository_enforces_idempotency_and_versions(sessions) -> None:
    now = datetime.now(timezone.utc)
    repository = SQLAlchemyIncidentRepository(sessions)
    incident = _incident(now)
    asyncio_run = asyncio.run

    asyncio_run(repository.create(incident))
    duplicate = _incident(now, incident_id="inc-retry")
    assert asyncio_run(repository.create(duplicate)) == incident

    updated = IncidentRecord(
        **{
            **incident.__dict__,
            "status": "investigating",
            "updated_at": now + timedelta(seconds=1),
            "version": 2,
        }
    )
    assert asyncio_run(repository.update(updated, expected_version=1)) == updated

    with pytest.raises(ResourceConflictError):
        asyncio_run(repository.update(updated, expected_version=1))


@pytest.mark.parametrize("detector", ["rules", "live_model"])
def test_collected_events_reach_the_incident_http_queue(
    sessions, monkeypatch, tmp_path, detector,
) -> None:
    records = [
        {
            "record_type": "linux_telemetry",
            "provider": "linux",
            "signal_type": "log",
            "timestamp": f"2026-12-03T08:00:0{index}Z",
            "environment_id": "test",
            "host_name": "test-node",
            "payload": {
                "message": "Test database service failed critically",
                "severity": "critical",
                "state": "failed",
                "service_name": "test-db",
                "priority": "0",
            },
        }
        for index in range(6)
    ]
    if detector == "live_model":
        import hashlib
        import torch
        from src.telemetry.normalize import normalize_records
        from src.training.live_anomaly import fit_model

        now = datetime.now(timezone.utc)
        records = [{
            "record_type": "linux_telemetry", "provider": "linux", "signal_type": "metric",
            "timestamp": now.isoformat(), "environment_id": "test", "host_name": "test-node",
            "payload": {"name": "cpu.utilization", "value": 95.0, "unit": "percent", "metric_type": "gauge"},
        }]
        training = [
            {**records[0], "timestamp": (now - timedelta(seconds=60 - i)).isoformat(),
             "payload": {**records[0]["payload"], "value": 20 + i % 5}}
            for i in range(50)
        ]
        checkpoint, _ = fit_model([
            item.telemetry for item in normalize_records(training, environment_id="test")
        ])
        directory = tmp_path / "models" / "anomaly" / "live-test" / "v1"
        directory.mkdir(parents=True)
        path = directory / "model.pt"
        torch.save(checkpoint, path)
        (directory / "artifact.json").write_text(json.dumps({
            "model_name": "live-test", "task": "anomaly", "version": "v1", "state": "promoted",
            "checksum": hashlib.sha256(path.read_bytes()).hexdigest(),
        }))
        monkeypatch.setenv("OSHA_LIVE_DETECTION_MODEL", str(path))

    def collect(command, **kwargs):
        output = Path(command[command.index("--output") + 1])
        output.parent.mkdir(parents=True, exist_ok=True)
        output.write_text("".join(json.dumps(record) + "\n" for record in records))
        return subprocess.CompletedProcess(command, 0, stdout="", stderr="")

    monkeypatch.setattr(telemetry_worker.subprocess, "run", collect)
    store = create_memory_store(backend="json", path=tmp_path / "memory.json")
    application = FrameworkApplication(
        process_role="worker" if detector == "live_model" else "test", memory_store=store,
    )
    assert application.memory_store is store
    repository = SQLAlchemyIncidentRepository(sessions)
    try:
        result = telemetry_worker.collect_cycle(
            ("linux",),
            output_directory=tmp_path,
            worker_id="test-worker",
            timeout_seconds=5,
            emit_output=False,
            environment_id="test",
            framework_application=application,
            incident_repository=repository,
        )
    finally:
        application.close()
    assert result["framework_processing"]["summary"]["incident_count"] == 1
    assert result["incident_publication"] == {"status": "completed", "published_count": 1}

    service = IncidentService(config=APIConfig(), repository=repository)
    app = FastAPI()
    app.include_router(incident_router, prefix="/api/v1")
    app.dependency_overrides[get_incident_service] = lambda: service
    with TestClient(app) as client:
        response = client.get("/api/v1/incidents")
        assert response.status_code == 200
        body = response.json()
        assert body["pagination"]["total"] == 1
        incident = body["incidents"][0]
        assert incident["status"] == "open"
        assert incident["attributes"]["qualification"] == "unconfirmed_detector_candidate"
        assert incident["attributes"]["verification_status"] == "unverified"
        assert incident["attributes"]["anomaly_ids"]
        assert incident["attributes"]["resource_ids"]
        if detector == "live_model":
            stats = result["framework_processing"]["summary"]["live_detection"]
            assert stats["scored"] == stats["anomalous"] == 1
            assert incident["attributes"]["live_model_alert"] is True
            assert incident["attributes"]["model"]["model_name"] == "live-test"
            assert incident["severity"] != "critical"
        assert client.get(f"/api/v1/incidents/{incident['incident_id']}").status_code == 200
    if detector == "live_model":
        from src.telemetry.normalize import normalize_records

        records[0]["timestamp"] = (datetime.now(timezone.utc) - timedelta(minutes=10)).isoformat()
        stale = normalize_records(records, environment_id="test")[0].telemetry
        assert application.live_detector(stale) is None
        assert application.live_detector.summary()["stale"] == 1


def test_incident_publication_retries_pending_memory_without_new_telemetry(
    sessions, monkeypatch, tmp_path,
) -> None:
    path = tmp_path / "pending.json"
    store = create_memory_store(backend="json", path=path)
    memory = store.put(IncidentMemory(
        incident_id="detected-1",
        environment_id="test",
        title="Detected test failure",
        severity="high",
    ))
    application = FrameworkApplication(process_role="test", memory_store=store)
    repository = SQLAlchemyIncidentRepository(sessions)

    async def unavailable(_record):
        raise RuntimeError("SQL unavailable")

    arguments = dict(
        output_directory=tmp_path,
        worker_id="test-worker",
        timeout_seconds=5,
        emit_output=False,
        framework_application=application,
        incident_repository=repository,
    )
    with monkeypatch.context() as patch:
        patch.setattr(repository, "create", unavailable)
        failed = telemetry_worker.collect_cycle((), **arguments)
    assert failed["status"] == "degraded"
    assert failed["incident_publication"] == {"status": "failed", "error_type": "RuntimeError"}
    restored = create_memory_store(backend="json", path=path)
    assert "api_incident_id" not in restored.get(memory.memory_id).attributes

    recovered = telemetry_worker.collect_cycle((), **arguments)
    assert recovered["status"] == "success"
    assert recovered["incident_publication"]["published_count"] == 1
    assert telemetry_worker.collect_cycle((), **arguments)["incident_publication"]["published_count"] == 0

    existing = asyncio.run(repository.get(memory.incident_id))
    closed = replace(existing, status="closed", version=2)
    asyncio.run(repository.update(closed, expected_version=1))
    assert asyncio.run(publish_incident_memories(restored, repository))["published_count"] == 1
    assert asyncio.run(repository.get(memory.incident_id)).status == "closed"
    assert asyncio.run(repository.list(IncidentQuery()))[1] == 1


def test_remediation_repository_round_trips_plan_steps(sessions) -> None:
    now = datetime.now(timezone.utc)
    plan = RemediationPlanRecord(
        plan_id="rem-test",
        incident_id="inc-test",
        decision_id="dec-test",
        title="Restart the affected service",
        description="Dry-run recovery plan.",
        risk="medium",
        status="pending_approval",
        dry_run=True,
        approval_required=True,
        steps=(
            RemediationStepRecord(
                step_id="step-1",
                action="restart",
                provider="kubernetes",
                target={"namespace": "test", "name": "api"},
                parameters={"grace_period": 30},
                timeout_seconds=60,
                reversible=False,
                rollback_action=None,
            ),
        ),
        created_at=now,
        updated_at=now,
        tenant_id="tenant-test",
        idempotency_key="remediation-key-1",
    )
    repository = SQLAlchemyRemediationRepository(sessions)
    asyncio_run = asyncio.run

    assert asyncio_run(repository.create(plan)) == plan
    assert asyncio_run(repository.get(plan.plan_id)) == plan
    records, total = asyncio_run(
        repository.list(
            incident_id=plan.incident_id,
            decision_id=plan.decision_id,
            tenant_id=plan.tenant_id,
        )
    )

    assert records == (plan,)
    assert total == 1
    assert asyncio_run(
        repository.find_by_idempotency_key("remediation-key-1")
    ) == plan


def test_decision_repository_round_trips_policy_results_and_idempotency(sessions) -> None:
    now = datetime.now(timezone.utc)
    decision = DecisionRecord(
        decision_id="dec-test",
        incident_id="inc-test",
        candidate_action="restart",
        target={"service": "api"},
        status="allowed",
        reason="Policy checks passed.",
        risk="low",
        approval_required=False,
        policy_results=(
            PolicyResult(
                policy="maintenance-window",
                allowed=True,
                reason="Within the approved window.",
            ),
        ),
        created_at=now,
        expires_at=now + timedelta(minutes=5),
        tenant_id="tenant-test",
        actor_id="operator-1",
        idempotency_key="decision-key-1",
        attributes={"source": "test"},
    )
    repository = SQLAlchemyDecisionRepository(sessions)
    asyncio_run = asyncio.run

    assert asyncio_run(repository.create(decision)) == decision
    loaded = asyncio_run(repository.get(decision.decision_id))
    assert loaded is not None
    assert loaded.decision_id == decision.decision_id
    assert loaded.policy_results == decision.policy_results
    assert loaded.target == decision.target
    assert loaded.idempotency_key == decision.idempotency_key

    records, total = asyncio_run(
        repository.list(incident_id="inc-test", tenant_id="tenant-test")
    )
    assert len(records) == 1
    assert total == 1
    assert asyncio_run(
        repository.find_by_idempotency_key("decision-key-1")
    ) == loaded


def test_automation_rule_repository_persists_versions_and_tombstones(sessions) -> None:
    repository = SQLAlchemyAutomationRuleRepository(sessions)
    tenant_id = "tenant-test"
    now = datetime.now(timezone.utc).isoformat()
    rule = {
        "rule_id": "rule-test",
        "version": 1,
        "name": "High CPU",
        "description": None,
        "device_id": "cpu",
        "metric": "cpu",
        "operator": "gt",
        "threshold": 80.0,
        "incident_id": "inc-test",
        "candidate_action": "restart",
        "target": {},
        "context": {},
        "plan_title": "Review high CPU",
        "plan_description": None,
        "risk": "high",
        "steps": [{
            "step_id": "step-1",
            "action": "restart",
            "provider": "kubernetes",
            "target": {},
            "parameters": {},
            "timeout_seconds": 300,
            "reversible": False,
            "rollback_action": None,
        }],
        "enabled": True,
        "created_at": now,
        "updated_at": now,
        "last_evaluated_at": None,
        "last_evaluated_value": None,
        "last_triggered_at": None,
        "last_plan_id": None,
    }

    asyncio.run(
        repository.create(
            rule,
            tenant_id=tenant_id,
            actor_id="operator",
            request_id="request-1",
            correlation_id=None,
        )
    )
    assert asyncio.run(repository.get("rule-test", tenant_id=tenant_id)) == rule
    assert len(asyncio.run(repository.list(tenant_id=tenant_id))) == 1
    assert asyncio.run(repository.list(tenant_id="other-tenant")) == []

    updated = {
        **rule,
        "version": 2,
        "enabled": False,
        "updated_at": datetime.now(timezone.utc).isoformat(),
    }
    asyncio.run(
        repository.update(
            updated,
            expected_version=1,
            tenant_id=tenant_id,
            actor_id="operator",
            request_id="request-2",
            correlation_id=None,
        )
    )
    with pytest.raises(RemediationVersionConflictAPIError):
        asyncio.run(
            repository.update(
                updated,
                expected_version=1,
                tenant_id=tenant_id,
                actor_id="operator",
                request_id="request-3",
                correlation_id=None,
            )
        )

    asyncio.run(
        repository.delete(
            "rule-test",
            expected_version=2,
            tenant_id=tenant_id,
            actor_id="operator",
            request_id="request-4",
            correlation_id=None,
        )
    )
    assert asyncio.run(repository.get("rule-test", tenant_id=tenant_id)) is None
    assert asyncio.run(repository.list(tenant_id=tenant_id)) == []