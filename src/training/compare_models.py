from __future__ import annotations

import argparse
from collections import Counter, defaultdict
from dataclasses import dataclass
import json
import math
from pathlib import Path
from typing import Any, Mapping

import numpy as np

from src.ai.config import AIConfig, AIDeviceConfig, AIModelLoadingConfig
from src.ai.loader import descriptor_from_artifact
from src.ai.models import create_model_adapter
from src.ai.schema import InferenceRequest, InferenceResult
from src.data.checksums import sha256_file
from src.training.anomaly_dataset import extract_legacy_features, load_anomaly_records
from src.training.event_dataset import load_event_records
from src.training.operational_models import (
    build_decision_samples,
    build_incident_samples,
    build_remediation_samples,
)


CLASSIFICATION_HEADS = {
    "event": ("source", "component", "event"),
    "anomaly": ("anomalous",),
    "incident_root_cause": ("severity", "root_cause"),
    "decision_policy_risk": ("risk",),
    "remediation_recommendation": ("outcome",),
}
PRIMARY_HEADS = {
    "event": "event",
    "anomaly": "anomalous",
    "incident_root_cause": "root_cause",
    "decision_policy_risk": "risk",
    "remediation_recommendation": "outcome",
}
FAMILIES = (*CLASSIFICATION_HEADS, "capacity_forecasting")


@dataclass(frozen=True)
class ComparisonDataset:
    family: str
    settings: Mapping[str, Any]
    path: Path
    records: tuple[dict[str, Any], ...]
    incumbent_path: Path


def _object(path: Path) -> dict[str, Any]:
    value = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(value, dict):
        raise ValueError(f"Expected a JSON object: {path}")
    return value


def _positive_integer(settings: Mapping[str, Any], name: str, minimum: int) -> int:
    value = settings.get(name)
    if isinstance(value, bool) or not isinstance(value, int) or value < minimum:
        raise ValueError(f"{name} must be an integer >= {minimum}.")
    return value


def _finite_number(value: Any) -> float:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise ValueError("Expected a finite numeric value.")
    if not math.isfinite(value):
        raise ValueError("Expected a finite numeric value.")
    return float(value)


def _input_key(family: str, payload: Mapping[str, Any]) -> str:
    if family == "event":
        content = payload.get("content")
        if set(payload) != {"content"} or not isinstance(content, str) or not content.strip():
            raise ValueError("Comparison event payloads require only nonempty content.")
        return " ".join(content.split())
    if family != "capacity_forecasting":
        features = payload.get("features")
        if set(payload) != {"features"} or not isinstance(features, list) or not features:
            raise ValueError("Comparison payloads require only explicit numeric features.")
        return json.dumps([_finite_number(value) for value in features])
    return json.dumps(payload, sort_keys=True, allow_nan=False)


def validate_training_separation(
    datasets: Mapping[str, ComparisonDataset], inputs: Mapping[str, Path]
) -> None:
    for dataset in datasets.values():
        if dataset.path.is_relative_to(inputs["data_root"]) or dataset.path in inputs.values():
            raise ValueError("Comparison holdouts must be outside all training input paths.")
    event_inputs = {
        " ".join(str(record["content"]).split())
        for record in load_event_records(inputs["event_data"])
    }
    anomaly_inputs = {
        tuple(extract_legacy_features(record) or ())
        for record in load_anomaly_records(inputs["anomaly_data"])
    }
    operational_builders = {
        "incident_root_cause": build_incident_samples,
        "decision_policy_risk": build_decision_samples,
        "remediation_recommendation": build_remediation_samples,
    }
    for family, dataset in datasets.items():
        if family in operational_builders:
            training_features = {
                tuple(sample.features)
                for sample in operational_builders[family](inputs["data_root"])
            }
        elif family == "anomaly":
            training_features = anomaly_inputs
        else:
            training_features = set()
        for record in dataset.records:
            payload = record["payload"]
            if family == "event":
                if _input_key(family, payload) in event_inputs:
                    raise ValueError("Event holdout input overlaps training data.")
            elif training_features:
                features = payload.get("features")
                if not isinstance(features, list):
                    raise ValueError("Comparison payloads require explicit numeric features.")
                if tuple(_finite_number(value) for value in features) in training_features:
                    raise ValueError(f"{family} holdout input overlaps training data.")
    capacity_sources = set()
    with inputs["capacity_data"].open(encoding="utf-8") as stream:
        for line in stream:
            capacity_sources.add(json.loads(line).get("source_dataset"))
    for record in datasets["capacity_forecasting"].records:
        if record["source_id"] in capacity_sources:
            raise ValueError("Capacity holdout source overlaps training data.")


def load_comparison_manifest(path: Path) -> dict[str, ComparisonDataset]:
    manifest = _object(path)
    if manifest.get("schema_version") != "1":
        raise ValueError("Unsupported comparison manifest schema_version.")
    families = manifest.get("families")
    if not isinstance(families, dict) or set(families) != set(FAMILIES):
        raise ValueError("Comparison manifest must cover exactly all six families.")
    datasets = {}
    for family, settings in families.items():
        if not isinstance(settings, dict):
            raise ValueError(f"Invalid comparison settings for {family}.")
        for field in ("reviewed_by", "independence_review", "redaction_review"):
            if not isinstance(settings.get(field), str) or not settings[field].strip():
                raise ValueError(f"{family} requires {field}.")
        minimum_samples = _positive_integer(settings, "minimum_samples", 2)
        minimum_sources = _positive_integer(settings, "minimum_sources", 2)
        minimum_per_class = _positive_integer(settings, "minimum_per_class", 1)
        if _finite_number(settings.get("minimum_improvement")) < 0:
            raise ValueError("minimum_improvement cannot be negative.")
        data_path = (path.parent / settings["data"]).resolve()
        if sha256_file(data_path) != settings.get("sha256"):
            raise ValueError(f"Holdout checksum mismatch for {family}.")
        records = []
        ids: set[str] = set()
        payloads: set[str] = set()
        sources: set[str] = set()
        for line in data_path.read_text(encoding="utf-8").splitlines():
            record = json.loads(line)
            if not isinstance(record, dict):
                raise ValueError(f"Invalid {family} holdout record.")
            for field in ("id", "source_id"):
                if not isinstance(record.get(field), str) or not record[field].strip():
                    raise ValueError(f"{family} records require {field}.")
            if not isinstance(record.get("payload"), dict):
                raise ValueError(f"{family} records require payload objects.")
            expected = record.get("expected")
            if not isinstance(expected, dict) or not expected:
                raise ValueError(f"{family} records require explicit expected targets.")
            payload_key = _input_key(family, record["payload"])
            if record["id"] in ids or payload_key in payloads:
                raise ValueError(f"Duplicate holdout identity or input for {family}.")
            ids.add(record["id"])
            payloads.add(payload_key)
            sources.add(record["source_id"])
            records.append(record)
        if len(records) < minimum_samples or len(sources) < minimum_sources:
            raise ValueError(f"Insufficient independent holdout support for {family}.")
        heads = CLASSIFICATION_HEADS.get(family)
        if heads is not None:
            classes = settings.get("classes")
            if not isinstance(classes, dict) or set(classes) != set(heads):
                raise ValueError(f"Declare the complete class universe for {family}.")
            for head in heads:
                labels = classes[head]
                if (
                    not isinstance(labels, list)
                    or not labels
                    or not all(isinstance(label, str) and label for label in labels)
                    or len(set(labels)) != len(labels)
                ):
                    raise ValueError(f"Invalid classes for {family}/{head}.")
                if head in ("anomalous", "outcome") and set(labels) != {"0", "1"}:
                    raise ValueError(f"{family}/{head} requires classes 0 and 1.")
                counts: Counter[str] = Counter()
                for record in records:
                    if set(record["expected"]) != set(heads):
                        raise ValueError(f"Incorrect target heads for {family}.")
                    label = record["expected"][head]
                    if not isinstance(label, str) or label not in labels:
                        raise ValueError(f"Unknown target class for {family}/{head}.")
                    counts[label] += 1
                if any(counts[label] < minimum_per_class for label in labels):
                    raise ValueError(f"Insufficient class support for {family}/{head}.")
        else:
            for record in records:
                for target in record["expected"].values():
                    if not 0 <= _finite_number(target) <= 100:
                        raise ValueError("Capacity targets must be percentages.")
        incumbent = settings.get("incumbent")
        if not isinstance(incumbent, dict):
            raise ValueError(f"Missing explicit deployed incumbent for {family}.")
        incumbent_path = (path.parent / incumbent["artifact"]).resolve()
        datasets[family] = ComparisonDataset(
            family, settings, data_path, tuple(records), incumbent_path
        )
    return datasets


def _values(family: str, result: InferenceResult) -> dict[str, str | float]:
    if family == "event":
        if result.event is None:
            raise ValueError("Missing event predictions.")
        values = {}
        for head in CLASSIFICATION_HEADS[family]:
            prediction = getattr(result.event, head)
            if prediction is None:
                raise ValueError(f"Missing event head: {head}.")
            values[head] = prediction.label
        return values
    if family == "anomaly":
        if result.anomaly is None:
            raise ValueError("Missing anomaly prediction.")
        return {"anomalous": str(int(result.anomaly.anomalous))}
    if family == "capacity_forecasting":
        if result.attributes.get("diagnostics", {}).get("trained_model") is not True:
            raise ValueError("Forecast fallback cannot count as model evaluation.")
        values = {}
        for prediction in result.predictions:
            if prediction.label in values:
                raise ValueError("Duplicate forecast target.")
            value = _finite_number(prediction.score)
            if not 0 <= value <= 100:
                raise ValueError("Forecast predictions must be percentages.")
            values[prediction.label] = value
        return values
    if family == "remediation_recommendation":
        if (
            len(result.predictions) != 1
            or result.predictions[0].label != "recommendation_score"
        ):
            raise ValueError("Expected exactly one remediation outcome score.")
        score = _finite_number(result.predictions[0].score)
        if not 0 <= score <= 1:
            raise ValueError("Remediation outcome score must be between 0 and 1.")
        return {"outcome": score}
    values = {}
    for prediction in result.predictions:
        head = prediction.attributes.get("head")
        if head in values:
            raise ValueError("Expected top-one operational predictions.")
        values[head] = prediction.label
    if set(values) != set(CLASSIFICATION_HEADS[family]):
        raise ValueError("Missing operational prediction heads.")
    return values


def _evaluate(
    artifact: Path, dataset: ComparisonDataset, *, candidate: bool
) -> tuple[dict[str, Any], list[dict[str, str | float]]]:
    config = AIConfig(
        device=AIDeviceConfig(preferred="cpu"),
        loading=AIModelLoadingConfig(require_promoted_state=not candidate),
    )
    directory = artifact if artifact.is_dir() else artifact.parent
    descriptor = descriptor_from_artifact(
        artifact, models_root=directory, config=config
    )
    if descriptor.identity.family != dataset.family:
        raise ValueError("Comparison artifact family mismatch.")
    if not candidate:
        expected = dataset.settings["incumbent"]
        if (
            descriptor.checksum != expected.get("sha256")
            or descriptor.identity.model_id != expected.get("model_id")
        ):
            raise ValueError(f"Deployed incumbent identity/checksum changed: {dataset.family}.")
    adapter = create_model_adapter(descriptor, config=config)
    try:
        adapter.load()
        predictions = [
            _values(
                dataset.family,
                adapter.infer(
                    InferenceRequest(
                        family=dataset.family,
                        payload=record["payload"],
                        options={"top_k": 1},
                    )
                ),
            )
            for record in dataset.records
        ]
    finally:
        adapter.unload()
    return {
        "model_id": descriptor.identity.model_id,
        "sha256": descriptor.checksum,
    }, predictions


def compare_predictions(
    dataset: ComparisonDataset,
    candidate: list[dict[str, str | float]],
    incumbent: list[dict[str, str | float]],
) -> dict[str, Any]:
    if len(candidate) != len(dataset.records) or len(incumbent) != len(dataset.records):
        raise ValueError("Prediction count differs from the holdout count.")
    cells: dict[str, list[tuple[str, str, float, float]]] = defaultdict(list)
    record_ids: dict[str, set[str]] = defaultdict(set)
    for record, new, old in zip(dataset.records, candidate, incumbent, strict=True):
        expected = record["expected"]
        if set(new) != set(expected) or set(old) != set(expected):
            raise ValueError("Prediction targets differ from the expected targets.")
        for head, target in expected.items():
            if dataset.family == "capacity_forecasting":
                name = str(record["payload"]["metric"])
                new_loss = abs(_finite_number(new[head]) - target)
                old_loss = abs(_finite_number(old[head]) - target)
                label = "continuous"
            elif dataset.family == "remediation_recommendation":
                name = head
                label = target
                new_loss = (_finite_number(new[head]) - int(target)) ** 2
                old_loss = (_finite_number(old[head]) - int(target)) ** 2
            else:
                name = head
                label = target
                new_loss = float(new[head] != target)
                old_loss = float(old[head] != target)
            cells[name].append((record["source_id"], label, new_loss, old_loss))
            record_ids[name].add(record["id"])
            if dataset.family == "remediation_recommendation":
                cells["outcome_accuracy"].append((
                    record["source_id"], label,
                    float((_finite_number(new[head]) >= 0.5) != bool(int(target))),
                    float((_finite_number(old[head]) >= 0.5) != bool(int(target))),
                ))
                record_ids["outcome_accuracy"].add(record["id"])
    metrics = {}
    for name, rows in cells.items():
        counts = Counter(row[1] for row in rows)
        groups: dict[str, list[float]] = defaultdict(lambda: [0.0, 0.0])
        new_mean = old_mean = 0.0
        class_regression = False
        for label, count in counts.items():
            matching = [row for row in rows if row[1] == label]
            new_class = sum(row[2] for row in matching) / count
            old_class = sum(row[3] for row in matching) / count
            class_regression |= new_class > old_class
            new_mean += new_class / len(counts)
            old_mean += old_class / len(counts)
        for source, label, new_loss, old_loss in rows:
            weight = 1.0 / counts[label]
            groups[source][0] += (old_loss - new_loss) * weight
            groups[source][1] += weight
        if len(groups) < dataset.settings["minimum_sources"]:
            raise ValueError(f"Insufficient source support for {dataset.family}/{name}.")
        if len(record_ids[name]) < dataset.settings["minimum_samples"]:
            raise ValueError(f"Insufficient sample support for {dataset.family}/{name}.")
        group_values = np.asarray(list(groups.values()))
        rng = np.random.default_rng(42)
        improvements = []
        for _ in range(2000):
            selected = group_values[rng.integers(0, len(groups), size=len(groups))]
            improvements.append(float(selected[:, 0].sum() / selected[:, 1].sum()))
        lower = float(np.quantile(improvements, 0.025))
        primary = (
            dataset.family == "capacity_forecasting"
            or name == PRIMARY_HEADS[dataset.family]
        )
        passed = not class_regression and (
            not primary or lower > dataset.settings["minimum_improvement"]
        )
        metrics[name] = {
            "loss_kind": (
                "mae_percentage_points" if dataset.family == "capacity_forecasting"
                else "balanced_brier" if dataset.family == "remediation_recommendation" and name == "outcome"
                else "balanced_classification_error"
            ),
            "candidate_loss": new_mean,
            "incumbent_loss": old_mean,
            "improvement": old_mean - new_mean,
            "paired_source_bootstrap_95pct_lower": lower,
            "class_support": dict(counts),
            "samples": len(record_ids[name]),
            "predictions": len(rows),
            "sources": len(groups),
            "primary": primary,
            "passed": passed,
        }
    return {"passed": all(item["passed"] for item in metrics.values()), "metrics": metrics}


def compare_suite(
    datasets: Mapping[str, ComparisonDataset],
    candidates: Mapping[str, Path],
) -> dict[str, Any]:
    if set(candidates) != set(FAMILIES) or set(datasets) != set(FAMILIES):
        raise ValueError("Comparison requires exactly all six candidate families.")
    reports = {}
    for family, dataset in datasets.items():
        if sha256_file(dataset.path) != dataset.settings["sha256"]:
            raise ValueError(f"Holdout changed during training: {family}.")
        new_identity, new = _evaluate(candidates[family], dataset, candidate=True)
        old_identity, old = _evaluate(dataset.incumbent_path, dataset, candidate=False)
        reports[family] = {
            **compare_predictions(dataset, new, old),
            "candidate": new_identity,
            "incumbent": old_identity,
            "holdout_sha256": dataset.settings["sha256"],
            "reviewed_by": dataset.settings["reviewed_by"],
            "independence_review": dataset.settings["independence_review"],
            "redaction_review": dataset.settings["redaction_review"],
            "minimum_improvement": dataset.settings["minimum_improvement"],
        }
    return {
        "schema_version": "1",
        "passed": all(report["passed"] for report in reports.values()),
        "method": "paired_source_bootstrap_2000_seed42_no_class_regression",
        "families": reports,
    }


def verify_serving_report(path: Path) -> None:
    from src.ai.config import from_environment
    from src.ai.loader import AIModelLoader
    from src.ai.routing import AIModelRouter

    report = _object(path)
    if report.get("schema_version") != "1" or report.get("passed") is not True:
        raise ValueError("A passing comparison report is required for traffic cutover.")
    families = report.get("families")
    if not isinstance(families, dict) or set(families) != set(FAMILIES):
        raise ValueError("Traffic cutover requires evidence for all six families.")
    config = from_environment()
    loader = AIModelLoader(config=config)
    discovery, _ = loader.discover_and_register(fail_fast=True)
    if not discovery.successful:
        raise ValueError("Serving model discovery failed.")
    router = AIModelRouter(config=config, registry=loader.registry)
    for family, evidence in families.items():
        if evidence.get("passed") is not True:
            raise ValueError(f"Comparison did not pass for {family}.")
        route = router.route(InferenceRequest(family=family, payload={}))
        descriptor = route.descriptor
        if (
            descriptor.identity.model_id != evidence["candidate"]["model_id"]
            or descriptor.checksum != evidence["candidate"]["sha256"]
        ):
            raise ValueError(f"Serving model differs from the accepted candidate: {family}.")
        loader.registry.load(descriptor.identity.model_id)


def main() -> None:
    parser = argparse.ArgumentParser(description="Compare all six candidates with deployed artifacts.")
    commands = parser.add_subparsers(dest="command", required=True)
    evaluate = commands.add_parser("evaluate")
    evaluate.add_argument("--manifest", type=Path, required=True)
    evaluate.add_argument("--candidates", type=Path, required=True, help="JSON mapping family to artifact path.")
    evaluate.add_argument("--report", type=Path, required=True)
    verify = commands.add_parser("verify-serving")
    verify.add_argument("--report", type=Path, required=True)
    args = parser.parse_args()
    if args.command == "verify-serving":
        verify_serving_report(args.report)
        print("Serving identities, checksums, and model loading match the accepted suite.")
        return
    candidates = _object(args.candidates)
    report = compare_suite(
        load_comparison_manifest(args.manifest.resolve()),
        {family: (args.candidates.parent / path).resolve() for family, path in candidates.items()},
    )
    args.report.parent.mkdir(parents=True, exist_ok=True)
    args.report.write_text(json.dumps(report, indent=2, allow_nan=False) + "\n", encoding="utf-8")
    if not report["passed"]:
        raise SystemExit("Comparison failed; candidates must not be promoted.")


if __name__ == "__main__":
    main()
