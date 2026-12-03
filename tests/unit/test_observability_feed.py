from __future__ import annotations

import json
from datetime import datetime, timedelta, timezone
from types import SimpleNamespace

import pytest
from fastapi import FastAPI, Response
from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.pool import StaticPool

from src.api.middleware import AccessLogMiddleware
from src.api.errors import ServiceUnavailableAPIError
from src.api.routes.observability import router
from src.api.services.observability import ObservabilityService
from src.database.observability import ObservabilityRepository
from src.observability.feed import collector_record, request_records
from src.observability.pipeline import ObservabilityPipeline
from src.observability.schema import ObservabilityContext
from src.workers.main import collect_cycle


@pytest.fixture
def repository():
    engine = create_engine(
        "sqlite://",
        connect_args={"check_same_thread": False},
        poolclass=StaticPool,
    )
    repository = ObservabilityRepository("test", engine=engine)
    repository.ensure_schema()
    yield repository
    engine.dispose()


def client_for(service, monkeypatch):
    app = FastAPI()
    app.state.osha_dependencies = SimpleNamespace(
        ready=True, services={"observability": service},
    )
    monkeypatch.setattr(
        "src.api.routes.observability.typed_service",
        lambda request, name: service,
    )
    app.include_router(router, prefix="/api/v1")
    app.add_middleware(AccessLogMiddleware)

    @app.get("/api/v1/resources/{resource_id}")
    def resource(resource_id: str):
        return Response(status_code=500 if resource_id == "failure" else 200)

    return TestClient(app)


def test_actual_requests_persist_linked_logs_and_measured_spans_without_poll_recursion(
    repository, monkeypatch,
):
    service = ObservabilityService(repository)
    with client_for(service, monkeypatch) as client:
        assert client.get(
            "/api/v1/resources/private-resource?token=private-query",
            headers={"Authorization": "Bearer private-header"},
        ).status_code == 200
        assert client.get("/api/v1/resources/failure").status_code == 500
        for _ in range(3):
            logs = client.get("/api/v1/observability/logs").json()
            traces = client.get("/api/v1/observability/traces").json()
            assert len(logs["items"]) == len(traces["items"]) == 2
        serialized = json.dumps([logs, traces])
        assert "private-resource" not in serialized
        assert "private-query" not in serialized
        assert "private-header" not in serialized
        assert {log["traceId"] for log in logs["items"]} == {
            trace["id"] for trace in traces["items"]
        }
        assert {trace["status"] for trace in traces["items"]} == {"ok", "error"}
        for trace in traces["items"]:
            assert trace["operation"] == "GET /api/v1/resources/{resource_id}"
            assert trace["durationMs"] >= 0
            assert trace["spanCount"] == len(trace["spans"]) == 1
            assert trace["spans"][0]["durationMs"] == trace["durationMs"]
        assert client.get("/api/v1/observability/logs?limit=1001").status_code == 422
        assert client.get("/api/v1/observability/logs?range_minutes=0").status_code == 422


def test_environment_pagination_idempotency_and_retention(repository):
    now = datetime.now(timezone.utc)
    items = request_records(
        environment="test", method="GET", route="/api/v1/models",
        started_at=now, duration_ms=0, status_code=200,
    )
    older = items[0].model_copy(update={
        "id": "older", "timestamp": now - timedelta(minutes=5),
    })
    expired = items[0].model_copy(update={
        "id": "expired", "timestamp": now - timedelta(days=8),
    })
    repository.append([*items, older, expired])
    repository.append(items)
    service = ObservabilityService(repository)
    first = service.list_records("logs", range_minutes=60, limit=1, offset=0)
    second = service.list_records("logs", range_minutes=60, limit=1, offset=1)
    assert first.pagination.has_more is True
    assert first.items[0].id == items[0].id
    assert second.pagination.has_more is False
    assert second.items[0].id == "older"
    assert len(repository.list_records(
        "log", since=now - timedelta(days=9), limit=10,
    )) == 2
    assert ObservabilityRepository("other", engine=repository.engine).list_records(
        "log", since=now - timedelta(days=1), limit=10,
    ) == []
    with pytest.raises(ValueError, match="configured environment"):
        repository.append([items[0].model_copy(update={"environment": "other"})])


def test_collector_messages_are_real_redacted_and_not_inferred_from_metrics():
    timestamp = datetime.now(timezone.utc).isoformat()
    raw = {
        "provider": "linux",
        "signal_type": "log",
        "timestamp": timestamp,
        "host_name": "host-a",
        "payload": {"message": "failed password=private-secret", "severity": "error"},
    }
    log = collector_record(raw, "test")
    assert log.kind == "log"
    assert log.level == "error"
    assert log.resource == "host-a"
    assert log.timestamp.isoformat() == timestamp
    assert "private-secret" not in log.message
    assert "[REDACTED]" in log.message
    assert collector_record({**raw, "signal_type": "metric"}, "test") is None
    event = collector_record({**raw, "signal_type": "collector_issue"}, "test")
    assert event.kind == "event"
    assert event.type == "collector"
    assert event.severity == "warning"


def test_worker_stage_events_are_retained_on_failure_and_drained_after_commit(
    repository, tmp_path, monkeypatch,
):
    pipeline = ObservabilityPipeline()
    pipeline.events.emit(
        name="framework.stage.completed",
        context=ObservabilityContext(
            environment_id="test", service="osha", component="intelligence",
            orchestration_run_id="run-1",
        ),
        attributes={"status": "succeeded"},
    )
    framework = SimpleNamespace(enabled=False, observability=pipeline)
    parameters = {
        "output_directory": tmp_path, "worker_id": "worker-a",
        "timeout_seconds": 1, "environment_id": "test",
        "framework_application": framework, "observability_repository": repository,
    }

    def unavailable(items):
        raise SQLAlchemyError("storage unavailable")

    with monkeypatch.context() as patch:
        patch.setattr(repository, "append", unavailable)
        failed = collect_cycle([], **parameters)
    assert failed["observability_publication"]["status"] == "failed"
    assert len(pipeline.events.list()) == 1
    result = collect_cycle([], **parameters)
    assert result["observability_publication"] == {"status": "success", "records": 1}
    assert pipeline.events.list() == []
    events = ObservabilityService(repository).list_records(
        "events", range_minutes=60, limit=10, offset=0,
    ).items
    assert len(events) == 1
    assert events[0].metadata["orchestration_run_id"] == "run-1"


def test_storage_failure_is_reported_without_breaking_the_observed_request(
    repository, monkeypatch, caplog,
):
    service = ObservabilityService(repository)

    def unavailable(*args, **kwargs):
        raise SQLAlchemyError("storage unavailable")

    monkeypatch.setattr(repository, "append", unavailable)
    with client_for(service, monkeypatch) as client:
        assert client.get("/api/v1/resources/ok").status_code == 200
        assert "API request observability could not be persisted" in caplog.text
        monkeypatch.setattr(repository, "list_records", unavailable)
        with pytest.raises(ServiceUnavailableAPIError, match="Live observability storage is unavailable"):
            service.list_records("logs", range_minutes=60, limit=10, offset=0)
