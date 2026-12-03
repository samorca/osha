from __future__ import annotations

from datetime import datetime, timedelta, timezone

import pytest
import torch

from src.intelligence.anomaly import AnomalyConfig, record_anomaly
from src.telemetry.normalize import normalize_records
from src.training.live_anomaly import TelemetryNoveltyModel, fit_model, observation


def metric(value, timestamp, *, unit="percent", metric_type="gauge"):
    result = normalize_records([{
        "record_type": "linux_telemetry",
        "provider": "linux",
        "environment_id": "test",
        "host_name": "test-node",
        "signal_type": "metric",
        "timestamp": timestamp.isoformat(),
        "payload": {
            "name": "system.cpu.utilization",
            "value": value,
            "unit": unit,
            "metric_type": metric_type,
        },
    }], environment_id="test")[0]
    assert result.valid
    return result.telemetry


def test_unsupervised_contract_separates_novel_values_without_temporal_leakage(tmp_path):
    now = datetime.now(timezone.utc)
    records = [metric(20 + index % 5, now - timedelta(seconds=60 - index)) for index in range(50)]
    checkpoint, report = fit_model(records)
    model = TelemetryNoveltyModel(checkpoint["model_config"])
    model.load_state_dict(checkpoint["model_state_dict"], strict=True)
    normal = metric(22, now)
    unusual = metric(95, now)
    features = torch.tensor([model.features(normal), model.features(unusual)], dtype=torch.float64)
    with torch.inference_mode():
        scores = model(features)["anomaly_probability"].tolist()
    assert scores[0] < 0.5 < scores[1]
    cohort = report["cohorts"][0]
    assert cohort["training_last_timestamp"] < cohort["calibration_first_timestamp"]
    assert report["independent_accuracy_verified"] is False
    assert model.features(metric(22, now, unit="By")) is None
    assert observation(metric(22, now, metric_type="counter")) is None
    with pytest.raises(ValueError, match="cohort index"):
        model(torch.tensor([[0.5, 22.0, 0.1, 0.0]]))
    with pytest.raises(ValueError, match="finite"):
        model(torch.tensor([[0.0, float("nan"), 0.1, 0.0]]))
    from src.ai.config import AIConfig, AIDeviceConfig
    from src.ai.models import InfrastructureAnomalyModelAdapter
    from src.ai.schema import AIModelDescriptor, AIModelIdentity, InferenceRequest
    from src.ai.errors import AIAnomalyFeatureError

    path = tmp_path / "model.pt"
    torch.save(checkpoint, path)
    adapter = InfrastructureAnomalyModelAdapter(
        descriptor=AIModelDescriptor(
            identity=AIModelIdentity(model_name="live-test", family="anomaly", version="v1"),
            path=str(path),
        ),
        config=AIConfig(device=AIDeviceConfig(preferred="cpu")),
    )
    adapter.load()
    try:
        request = InferenceRequest(family="anomaly", payload={"features": model.features(unusual)})
        response = adapter.infer(request)
        assert response.anomaly.anomalous
        assert response.anomaly.attributes["score_semantics"] == "relative_novelty_not_incident_probability"
        with pytest.raises(AIAnomalyFeatureError, match="cohort index"):
            adapter.infer(InferenceRequest(family="anomaly", payload={"features": [-1, 22, 0.1, 0]}))
    finally:
        adapter.unload()


def test_model_failures_are_not_silently_reported_as_normal():
    record = metric(22, datetime.now(timezone.utc))

    def failed(_record):
        raise RuntimeError("model unavailable")

    with pytest.raises(RuntimeError, match="model unavailable"):
        record_anomaly(
            record,
            pattern_index={},
            group_index={},
            config=AnomalyConfig(),
            model_score_provider=failed,
        )


def test_remote_kubernetes_states_reject_stale_and_truncated_snapshots(monkeypatch):
    from src.api.schema import KubernetesTopologyResponse
    from src.api.services.kubernetes_topology import KubernetesTopologyService
    from src.collectors.telemetry_cli import collect_remote_kubernetes

    snapshot = KubernetesTopologyResponse(
        cluster_name="test",
        nodes=[{"id": "pod:test/pod", "label": "pod", "resource_type": "pod", "status": "healthy"}],
        summary={"namespaces": 1, "nodes": 1, "pods": 1, "deployments": 0, "services": 0, "ingresses": 0},
    )
    monkeypatch.setattr(KubernetesTopologyService, "get_topology", lambda self, **kwargs: snapshot)
    records = collect_remote_kubernetes("test")
    normalized = normalize_records(records, environment_id="test")
    assert len(normalized) == 1 and normalized[0].valid
    assert normalized[0].telemetry.resource.provider == "kubernetes"
    assert normalized[0].telemetry.signal.value == "healthy"
    from src.correlation.pipeline import run_pipeline

    correlated = run_pipeline([item.telemetry for item in normalized])
    assert correlated.valid_record_count == 1
    snapshot.truncated = True
    with pytest.raises(ValueError, match="truncated"):
        collect_remote_kubernetes("test")
    snapshot.truncated = False
    snapshot.metadata.generated_at -= timedelta(minutes=3)
    with pytest.raises(ValueError, match="stale"):
        collect_remote_kubernetes("test")
