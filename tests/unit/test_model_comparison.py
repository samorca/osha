import json
from pathlib import Path

import pytest

from src.ai.schema import (
    AIModelIdentity,
    AnomalyInference,
    EventInference,
    InferenceResult,
    Prediction,
)
from src.data.checksums import sha256_file
from src.training.compare_models import (
    CLASSIFICATION_HEADS,
    FAMILIES,
    ComparisonDataset,
    _evaluate,
    _values,
    compare_predictions,
    load_comparison_manifest,
    validate_training_separation,
    verify_serving_report,
)


def dataset(family: str, targets: list[dict]) -> ComparisonDataset:
    return ComparisonDataset(
        family=family,
        settings={
            "minimum_samples": 2,
            "minimum_sources": 2,
            "minimum_improvement": 0.0,
            "incumbent": {"model_id": "anomaly:test:1", "sha256": "expected"},
        },
        path=Path("holdout.jsonl"),
        incumbent_path=Path("incumbent"),
        records=tuple(
            {
                "id": str(index),
                "source_id": f"independent-source-{index}",
                "payload": {"metric": "cpu"},
                "expected": target,
            }
            for index, target in enumerate(targets)
        ),
    )


@pytest.mark.parametrize(
    ("family", "targets", "candidate", "incumbent"),
    [
        ("anomaly", [{"anomalous": "0"}, {"anomalous": "1"}],
         [{"anomalous": "0"}, {"anomalous": "1"}],
         [{"anomalous": "1"}, {"anomalous": "0"}]),
        ("decision_policy_risk", [{"risk": "low"}, {"risk": "high"}],
         [{"risk": "low"}, {"risk": "high"}],
         [{"risk": "high"}, {"risk": "low"}]),
        ("event", [dict(source="s", component="c", event=label) for label in ("a", "b")],
         [dict(source="s", component="c", event=label) for label in ("a", "b")],
         [dict(source="s", component="c", event=label) for label in ("b", "a")]),
        ("incident_root_cause", [dict(severity="high", root_cause=label) for label in ("a", "b")],
         [dict(severity="high", root_cause=label) for label in ("a", "b")],
         [dict(severity="high", root_cause=label) for label in ("b", "a")]),
        ("remediation_recommendation", [{"outcome": "0"}, {"outcome": "1"}],
         [{"outcome": 0.1}, {"outcome": 0.9}],
         [{"outcome": 0.9}, {"outcome": 0.1}]),
        ("capacity_forecasting", [{"cpu:t": 25}, {"cpu:t": 30}],
         [{"cpu:t": 26}, {"cpu:t": 31}],
         [{"cpu:t": 30}, {"cpu:t": 35}]),
    ],
)
def test_paired_comparison_accepts_improvement_and_rejects_ties_and_regression(
    family, targets, candidate, incumbent
):
    holdout = dataset(family, targets)
    assert compare_predictions(holdout, candidate, incumbent)["passed"]
    assert not compare_predictions(holdout, candidate, candidate)["passed"]
    assert not compare_predictions(holdout, incumbent, candidate)["passed"]


def test_primary_improvement_does_not_hide_secondary_head_regression():
    holdout = dataset(
        "event", [dict(source="s", component="c", event="a")] * 2
    )
    new = [dict(source="wrong", component="c", event="a")] * 2
    old = [dict(source="s", component="c", event="wrong")] * 2
    assert not compare_predictions(holdout, new, old)["passed"]


def test_repeated_source_and_missing_forecast_points_cannot_pass():
    holdout = dataset("capacity_forecasting", [{"cpu:t": 25}] * 2)
    with pytest.raises(ValueError, match="targets differ"):
        compare_predictions(holdout, [{}, {}], [{"cpu:t": 30}] * 2)
    for record in holdout.records:
        record["source_id"] = "same-source"
    with pytest.raises(ValueError, match="source support"):
        compare_predictions(
            holdout, [{"cpu:t": 25}] * 2, [{"cpu:t": 30}] * 2
        )


def manifest(tmp_path: Path) -> Path:
    families = {}
    for family in FAMILIES:
        heads = CLASSIFICATION_HEADS.get(family, ())
        targets = {head: "0" for head in heads} or {"cpu:t": 20}
        records = [
            {"id": str(index), "source_id": str(index),
             "payload": (
                 {"content": f"test event {index}"} if family == "event"
                 else {"features": [index]}
             ), "expected": targets}
            for index in range(2)
        ]
        if family in ("anomaly", "remediation_recommendation"):
            records[1]["expected"] = {heads[0]: "1"}
        path = tmp_path / f"{family}.jsonl"
        path.write_text("\n".join(json.dumps(record) for record in records))
        families[family] = {
            "data": path.name, "sha256": sha256_file(path),
            "reviewed_by": "test reviewer", "independence_review": "test-only fixture",
            "redaction_review": "no sensitive data",
            "minimum_samples": 2, "minimum_sources": 2,
            "minimum_per_class": 1, "minimum_improvement": 0,
            "classes": {
                head: ["0", "1"] if head in ("anomalous", "outcome") else ["0"]
                for head in heads
            },
            "incumbent": {"artifact": "incumbent", "model_id": "model", "sha256": "hash"},
        }
    path = tmp_path / "manifest.json"
    path.write_text(json.dumps({"schema_version": "1", "families": families}))
    return path


@pytest.mark.parametrize("failure", ["checksum", "review", "missing-class", "missing-family", "duplicate"])
def test_manifest_rejects_unverifiable_or_insufficient_data(tmp_path, failure):
    path = manifest(tmp_path)
    assert len(load_comparison_manifest(path)) == 6
    value = json.loads(path.read_text())
    settings = value["families"]["anomaly"]
    if failure == "checksum":
        settings["sha256"] = "wrong"
    elif failure == "review":
        settings["independence_review"] = ""
    elif failure == "missing-class":
        settings["minimum_per_class"] = 2
    elif failure == "missing-family":
        del value["families"]["event"]
    else:
        data = tmp_path / settings["data"]
        rows = data.read_text().splitlines()
        data.write_text("\n".join([rows[0], rows[0]]))
        settings["sha256"] = sha256_file(data)
    path.write_text(json.dumps(value))
    with pytest.raises(ValueError):
        load_comparison_manifest(path)


def test_actual_incumbent_identity_is_checked_before_inference(tmp_path, monkeypatch):
    from src.ai.schema import AIModelDescriptor

    descriptor = AIModelDescriptor(
        identity=AIModelIdentity(model_name="test", family="anomaly", version="1"),
        path="model.pt", checksum="changed",
    )
    monkeypatch.setattr("src.training.compare_models.descriptor_from_artifact", lambda *a, **k: descriptor)
    with pytest.raises(ValueError, match="incumbent identity/checksum changed"):
        _evaluate(tmp_path, dataset("anomaly", [{"anomalous": "0"}] * 2), candidate=False)


def test_comparison_extracts_real_serving_results_and_rejects_fallback():
    def result(family, **kwargs):
        return InferenceResult(
            request_id="test",
            model=AIModelIdentity(model_name="test", family=family, version="1"),
            state="completed", **kwargs,
        )

    event = result("event", event=EventInference(
        source=Prediction(label="s"), component=Prediction(label="c"),
        event=Prediction(label="e"),
    ))
    assert _values("event", event) == dict(source="s", component="c", event="e")
    anomaly = result("anomaly", anomaly=AnomalyInference(
        probability=0.8, threshold=0.5, anomalous=True,
    ))
    assert _values("anomaly", anomaly) == {"anomalous": "1"}
    forecast = result(
        "capacity_forecasting", predictions=[Prediction(label="cpu:t", score=25)],
        attributes={"diagnostics": {"trained_model": True}},
    )
    assert _values("capacity_forecasting", forecast) == {"cpu:t": 25.0}
    forecast.attributes["diagnostics"]["trained_model"] = False
    with pytest.raises(ValueError, match="fallback"):
        _values("capacity_forecasting", forecast)


@pytest.mark.parametrize("overlap", ["event", "anomaly", "incident_root_cause", "capacity_forecasting", "path"])
def test_training_separation_rejects_known_overlap(tmp_path, monkeypatch, overlap):
    root = tmp_path / "training"
    root.mkdir()
    capacity = root / "capacity.jsonl"
    capacity.write_text('{"source_dataset":"training-source"}\n')
    inputs = {
        "data_root": root, "event_data": root / "event.jsonl",
        "anomaly_data": root / "anomaly.jsonl", "capacity_data": capacity,
    }
    monkeypatch.setattr("src.training.compare_models.load_event_records", lambda *args: [{"content": "training event"}])
    monkeypatch.setattr("src.training.compare_models.load_anomaly_records", lambda *args: [{"features": [1.0]}])
    from src.training.operational_models import OperationalSample

    for builder in ("build_incident_samples", "build_decision_samples", "build_remediation_samples"):
        monkeypatch.setattr(f"src.training.compare_models.{builder}", lambda *args: [OperationalSample([1.0], 0)])
    datasets = load_comparison_manifest(manifest(tmp_path))
    for family, holdout in datasets.items():
        for index, record in enumerate(holdout.records):
            record["payload"] = (
                {"content": f"new event {index}"} if family == "event"
                else {"features": [99.0 + index]}
            )
    validate_training_separation(datasets, inputs)
    if overlap == "event":
        datasets[overlap].records[0]["payload"] = {"content": "training  event"}
    elif overlap in ("anomaly", "incident_root_cause"):
        datasets[overlap].records[0]["payload"] = {"features": [1.0]}
    elif overlap == "capacity_forecasting":
        datasets[overlap].records[0]["source_id"] = "training-source"
    else:
        from dataclasses import replace

        datasets["event"] = replace(datasets["event"], path=root / "holdout.jsonl")
    with pytest.raises(ValueError, match="overlap|outside"):
        validate_training_separation(datasets, inputs)


def test_cutover_requires_all_families_to_match_the_selected_serving_models(tmp_path, monkeypatch):
    from types import SimpleNamespace

    families = {
        family: {"passed": True, "candidate": {
            "model_id": f"{family}:test:1", "sha256": family,
        }}
        for family in FAMILIES
    }
    path = tmp_path / "report.json"
    path.write_text(json.dumps({"schema_version": "1", "passed": True, "families": families}))
    loaded = []

    class Loader:
        def __init__(self, **kwargs):
            self.registry = SimpleNamespace(load=loaded.append)

        def discover_and_register(self, **kwargs):
            return SimpleNamespace(successful=True), []

    class Router:
        def __init__(self, **kwargs):
            pass

        def route(self, request):
            return SimpleNamespace(descriptor=SimpleNamespace(
                identity=SimpleNamespace(model_id=f"{request.family}:test:1"),
                checksum=request.family,
            ))

    monkeypatch.setattr("src.ai.loader.AIModelLoader", Loader)
    monkeypatch.setattr("src.ai.routing.AIModelRouter", Router)
    verify_serving_report(path)
    assert len(loaded) == 6
    families["event"]["candidate"]["sha256"] = "different-bytes"
    path.write_text(json.dumps({"schema_version": "1", "passed": True, "families": families}))
    with pytest.raises(ValueError, match="differs from the accepted candidate"):
        verify_serving_report(path)
