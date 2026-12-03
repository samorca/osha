from __future__ import annotations

import pytest
import os
from unittest.mock import patch
from pydantic import ValidationError

from src.api.app import app
from src.api.routes.frameworks import FrameworkAnalysisRequest
from src.api.schema import MAX_CONTENT_LENGTH, MAX_BATCH_SIZE
from src.frameworks import FrameworkApplication
from src.memory.schema import EpisodeMemory
from src.memory.baselines import remember_metric, remember_metrics
from src.memory.store import MemoryStoreError, create_memory_store
from src.telemetry.normalize import normalize_records


def _record() -> dict:
    return {
        "record_type": "linux_telemetry",
        "provider": "linux",
        "signal_type": "metric",
        "timestamp": "2026-11-26T00:00:00Z",
        "environment_id": "test",
        "host_name": "node-1",
        "payload": {
            "name": "cpu_usage",
            "value": 92.0,
            "unit": "percent",
        },
    }


def test_framework_application_processes_a_record_through_all_stages(
    tmp_path,
) -> None:
    application = FrameworkApplication(
        process_role="test",
        memory_store=create_memory_store(
            backend="json",
            path=tmp_path / "memory.json",
        ),
    )
    try:
        with patch("src.memory.store.os.replace", wraps=os.replace) as replace:
            result = application.process_records(
                [_record()],
                environment_id="test",
                correlation_id="test-run",
            )
        assert replace.call_count == 1
    finally:
        application.close()

    assert result["status"] == "completed"
    assert result["summary"]["normalized_record_count"] == 1
    assert result["summary"]["orchestration_state"] == "completed"
    run = result["orchestration"]["coordination"]["run"]
    assert run["stop_reason"] == "completed"
    assert result["integrations"]["registry"]["adapter_count"] == 0
    assert run["context"]["dry_run"] is True


def test_framework_application_enforces_record_limit(tmp_path) -> None:
    application = FrameworkApplication(
        process_role="test",
        memory_store=create_memory_store(
            backend="json",
            path=tmp_path / "memory.json",
        ),
        maximum_records=1,
    )
    try:
        with pytest.raises(ValueError, match="1-record limit"):
            application.process_records([_record(), _record()])
    finally:
        application.close()


def test_json_memory_batches_nested_writes_and_access_updates(tmp_path) -> None:
    path = tmp_path / "memory.json"
    store = create_memory_store(backend="json", path=path)
    with patch("src.memory.store.os.replace", wraps=os.replace) as replace:
        with store.batch():
            first = store.put(EpisodeMemory(environment_id="test"))
            with store.batch():
                second = store.put(EpisodeMemory(environment_id="other"))
                assert store.get(first.memory_id) is not None
            assert not path.exists()
        assert replace.call_count == 1
        store.delete(second.memory_id)
        assert replace.call_count == 2
    restored = create_memory_store(backend="json", path=path)
    assert restored.get(first.memory_id) is not None
    assert restored.get(second.memory_id) is None


def test_json_memory_batch_preserves_completed_writes_on_exception(tmp_path) -> None:
    path = tmp_path / "memory.json"
    store = create_memory_store(backend="json", path=path)
    with pytest.raises(ValueError, match="processing failed"):
        with store.batch():
            memory = store.put(EpisodeMemory(environment_id="test"))
            raise ValueError("processing failed")
    assert create_memory_store(backend="json", path=path).get(memory.memory_id) is not None


def test_json_memory_batch_surfaces_persistence_failure(tmp_path) -> None:
    store = create_memory_store(backend="json", path=tmp_path / "memory.json")
    with patch("src.memory.store.os.replace", side_effect=OSError("disk unavailable")):
        with pytest.raises(MemoryStoreError, match="disk unavailable"):
            with store.batch():
                store.put(EpisodeMemory(environment_id="test"))


def test_baseline_batch_looks_up_existing_streams_once() -> None:
    store = create_memory_store()
    records = []
    for value in (10, 20, 30):
        record = _record()
        record["payload"]["value"] = value
        records.append(normalize_records([record])[0].telemetry)
    remember_metric(store, records[0])
    with patch.object(store, "query", wraps=store.query) as query:
        baselines = remember_metrics(store, records[1:])
    assert query.call_count == 1
    assert len(baselines) == 1
    assert baselines[0].sample_count == 3
    assert baselines[0].mean == 20


def test_framework_analysis_request_enforces_batch_and_payload_limits() -> None:
    with pytest.raises(ValidationError):
        FrameworkAnalysisRequest.model_validate(
            {"records": [{}] * (MAX_BATCH_SIZE + 1)}
        )

    with pytest.raises(ValidationError):
        FrameworkAnalysisRequest.model_validate(
            {"records": [{"payload": "x" * MAX_CONTENT_LENGTH}]}
        )


def test_framework_api_routes_are_registered() -> None:
    paths = app.openapi()["paths"]

    assert "get" in paths["/api/v1/frameworks/status"]
    assert "post" in paths["/api/v1/frameworks/analyze"]
