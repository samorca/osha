from __future__ import annotations

from datetime import datetime, timezone
from types import SimpleNamespace

from fastapi import FastAPI

from src.api.app import install_routers
from src.api.config import APIConfig
from src.api.services.telemetry import TelemetryQueryService


class FakeTelemetryRepository:
    def __init__(self) -> None:
        self.record_query = None

    def list_records(self, **parameters):
        self.record_query = parameters
        return [
            {
                "record_id": "record-1",
                "environment_id": "test",
                "source": "linux",
                "worker_id": "worker-1",
                "collected_at": datetime(2026, 1, 1, tzinfo=timezone.utc),
                "signal_type": "event",
                "record": {
                    "payload": {
                        "reason": "service_restart",
                        "message": "sensitive event text",
                        "access_token": "must-not-leak",
                    },
                },
            },
            {
                "record_id": "record-2",
                "environment_id": "test",
                "source": "linux",
                "worker_id": "worker-1",
                "collected_at": datetime(2026, 1, 1, tzinfo=timezone.utc),
                "signal_type": "metric",
                "record": {
                    "payload": {
                        "name": "cpu.usage",
                        "value": 20,
                    },
                },
            },
        ]

    def list_metric_catalog(self, **parameters):
        return [{"name": "cpu.usage", "unit": "%"}]

    def list_metric_resources(self, **parameters):
        return [
            {
                "source": "linux",
                "resource_id": "host-1",
                "resource_name": "node-1",
            },
        ]

    def list_metric_samples(self, **parameters):
        return [
            {
                "collected_at": datetime(2026, 1, 1, tzinfo=timezone.utc),
                "source": "linux",
                "resource_id": "host-1",
                "resource_name": "node-1",
                "payload": {"value": 20, "unit": "%"},
            },
            {
                "collected_at": datetime(2026, 1, 2, tzinfo=timezone.utc),
                "source": "linux",
                "resource_id": "host-1",
                "resource_name": "node-1",
                "payload": {"value": float("nan"), "unit": "%"},
            },
        ]


def test_telemetry_router_is_mounted_by_api_composition() -> None:
    app = FastAPI()

    installed = install_routers(app, APIConfig())

    assert "src.api.routes.telemetry" in installed
    assert "/api/v1/telemetry/metrics" in {
        route.path for route in app.routes
    }


def test_telemetry_records_are_bounded_and_sensitive_event_content_is_omitted(
    monkeypatch,
):
    repository = FakeTelemetryRepository()
    monkeypatch.setattr(
        "src.api.services.telemetry.get_database_config",
        lambda: SimpleNamespace(environment_id="test"),
    )
    service = TelemetryQueryService(repository=repository)

    response = service.list_records(
        range_minutes=60,
        source="linux",
        signal_types=("event",),
        resource_kinds=(),
        metric_names=("system.cpu.utilization",),
        limit=1,
        offset=0,
    )

    assert repository.record_query["limit"] == 2
    assert repository.record_query["source"] == "linux"
    assert repository.record_query["metric_names"] == (
        "system.cpu.utilization",
    )
    assert response.pagination.returned == 1
    assert response.pagination.has_more is True
    assert response.records[0].record["payload"] == {
        "reason": "service_restart",
    }


def test_metric_query_returns_catalog_resources_and_finite_samples(monkeypatch):
    repository = FakeTelemetryRepository()
    monkeypatch.setattr(
        "src.api.services.telemetry.get_database_config",
        lambda: SimpleNamespace(environment_id="test"),
    )
    service = TelemetryQueryService(repository=repository)

    response = service.list_metrics(
        range_minutes=60,
        source="linux",
        metric_name="cpu.usage",
        resource_id="host-1",
        limit=100,
    )

    assert response.environment_id == "test"
    assert [metric.name for metric in response.metrics] == ["cpu.usage"]
    assert [resource.resource_id for resource in response.resources] == ["host-1"]
    assert [sample.value for sample in response.samples] == [20]
