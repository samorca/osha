from __future__ import annotations

import json
import math
from collections import defaultdict
from typing import Any, Iterable, Mapping

import torch
from torch import nn

from src.intelligence.anomaly import severity_score, state_anomaly_score
from src.telemetry.schema import SignalType, TelemetryRecord


ARCHITECTURE = "telemetry_one_class_svm_v1"
FEATURE_NAMES = ("cohort_index", "value", "severity_score", "state_score")


def observation(record: TelemetryRecord) -> tuple[str, list[float]] | None:
    signal = record.signal
    payload = record.native.get("payload", {})
    if isinstance(payload, Mapping) and payload.get("metric_type") == "counter":
        return None
    numeric = isinstance(signal.value, (int, float)) and not isinstance(signal.value, bool)
    if signal.signal_type == SignalType.METRIC.value:
        if not numeric or not math.isfinite(float(signal.value)):
            raise ValueError("Live anomaly metrics must contain finite numeric values.")
        value = float(signal.value)
    elif signal.signal_type in {
        SignalType.RESOURCE_STATE.value,
        SignalType.STATE_CHANGE.value,
        SignalType.HEALTH.value,
        SignalType.EVENT.value,
        SignalType.LOG.value,
    }:
        value = 0.0
    else:
        return None
    metric_name = payload.get("name") if isinstance(payload, Mapping) else None
    name = metric_name if signal.signal_type == SignalType.METRIC.value else signal.signal_name
    key = json.dumps(
        [
            record.resource.environment_id,
            record.resource.provider,
            record.resource.resource_type,
            signal.signal_type,
            name,
            signal.unit,
        ],
        separators=(",", ":"),
    )
    return key, [value, severity_score(signal.severity), state_anomaly_score(record)]


class _Cohort(nn.Module):
    def __init__(self, support_count: int) -> None:
        super().__init__()
        for name, value in {
            "support": torch.zeros(support_count, 3, dtype=torch.float64),
            "dual": torch.zeros(support_count, dtype=torch.float64),
            "intercept": torch.zeros((), dtype=torch.float64),
            "center": torch.zeros(3, dtype=torch.float64),
            "scale": torch.ones(3, dtype=torch.float64),
            "cutoff": torch.zeros((), dtype=torch.float64),
            "score_scale": torch.ones((), dtype=torch.float64),
        }.items():
            self.register_buffer(name, value)

    def forward(self, values: torch.Tensor) -> tuple[torch.Tensor, torch.Tensor]:
        normalized = (values.to(torch.float64) - self.center) / self.scale
        distances = (normalized[:, None, :] - self.support[None, :, :]).square().sum(-1)
        raw = -(torch.exp(-distances / 3.0) @ self.dual + self.intercept)
        return (raw - self.cutoff) / self.score_scale, normalized


class TelemetryNoveltyModel(nn.Module):
    def __init__(self, config: Mapping[str, Any]) -> None:
        super().__init__()
        if config.get("architecture") != ARCHITECTURE or config.get("input_dim") != 4:
            raise ValueError("Unsupported live anomaly model contract.")
        specs = config.get("cohorts")
        if not isinstance(specs, list) or not specs:
            raise ValueError("Live anomaly model has no trained cohorts.")
        keys = [spec["key"] for spec in specs]
        if len(set(keys)) != len(keys):
            raise ValueError("Live anomaly cohort keys must be unique.")
        self.input_dim = 4
        self.cohort_indices = {key: index for index, key in enumerate(keys)}
        self.cohorts = nn.ModuleList([_Cohort(int(spec["support_count"])) for spec in specs])

    def features(self, record: TelemetryRecord) -> list[float] | None:
        extracted = observation(record)
        if extracted is None:
            return None
        key, values = extracted
        index = self.cohort_indices.get(key)
        return None if index is None else [float(index), *values]

    def forward(self, features: torch.Tensor) -> dict[str, torch.Tensor]:
        if features.ndim != 2 or features.shape[1] != self.input_dim:
            raise ValueError("Live anomaly features must have shape [batch, 4].")
        if not torch.isfinite(features).all():
            raise ValueError("Live anomaly features must be finite.")
        indices = features[:, 0]
        if ((indices != indices.trunc()) | (indices < 0) | (indices >= len(self.cohorts))).any():
            raise ValueError("Live anomaly cohort index is not trained.")
        logits = torch.empty(features.shape[0], dtype=torch.float64, device=features.device)
        representation = torch.empty((features.shape[0], 3), dtype=torch.float64, device=features.device)
        for index in indices.unique().tolist():
            selected = indices == index
            logits[selected], representation[selected] = self.cohorts[int(index)](features[selected, 1:])
        return {
            "anomaly_logits": logits,
            "anomaly_probability": torch.sigmoid(logits),
            "representation": representation,
        }


def fit_model(records: Iterable[TelemetryRecord]) -> tuple[dict[str, Any], dict[str, Any]]:
    import numpy as np
    from sklearn.svm import OneClassSVM

    grouped: dict[str, list[tuple[str, list[float]]]] = defaultdict(list)
    for record in records:
        extracted = observation(record)
        if extracted is not None:
            key, values = extracted
            grouped[key].append((record.signal.timestamp, values))
    specs = []
    states = []
    report: dict[str, Any] = {
        "algorithm": ARCHITECTURE,
        "training_device": "cpu",
        "calibration_quantile": 0.995,
        "independent_accuracy_verified": False,
        "labels_used": False,
        "cohorts": [],
        "skipped_cohorts": [],
    }
    for key, rows in sorted(grouped.items()):
        rows.sort(key=lambda row: row[0])
        times = sorted({row[0] for row in rows})
        if len(times) < 3 or len(rows) < 12:
            report["skipped_cohorts"].append({"key": key, "reason": "insufficient_history"})
            continue
        boundary = times[min(len(times) - 1, max(1, int(len(times) * 0.8)))]
        train_rows = [row for row in rows if row[0] < boundary]
        calibration_rows = [row for row in rows if row[0] >= boundary]
        if len(train_rows) < 8 or len(calibration_rows) < 2:
            report["skipped_cohorts"].append({"key": key, "reason": "insufficient_temporal_split"})
            continue
        train = np.asarray([row[1] for row in train_rows], dtype=np.float64)
        calibration = np.asarray([row[1] for row in calibration_rows], dtype=np.float64)
        train = train[np.linspace(0, len(train) - 1, min(1000, len(train)), dtype=int)]
        center = np.mean(train, axis=0)
        scale = np.maximum(np.std(train, axis=0), [max(abs(center[0]) * 0.01, 0.01), 0.1, 0.1])
        classifier = OneClassSVM(kernel="rbf", gamma=1.0 / 3.0, nu=0.01)
        classifier.fit((train - center) / scale)
        raw = -classifier.decision_function((calibration - center) / scale)
        cutoff = float(np.quantile(raw, 0.995)) + max(1e-5, abs(float(classifier.intercept_[0])) * 1e-4)
        if cutoff >= -float(classifier.intercept_[0]):
            report["skipped_cohorts"].append({"key": key, "reason": "calibration_outside_reference"})
            continue
        state = {
            "support": torch.tensor(classifier.support_vectors_, dtype=torch.float64),
            "dual": torch.tensor(classifier.dual_coef_[0], dtype=torch.float64),
            "intercept": torch.tensor(classifier.intercept_[0], dtype=torch.float64),
            "center": torch.tensor(center, dtype=torch.float64),
            "scale": torch.tensor(scale, dtype=torch.float64),
            "cutoff": torch.tensor(cutoff, dtype=torch.float64),
            "score_scale": torch.tensor(max(float(np.std(raw)), 0.01), dtype=torch.float64),
        }
        specs.append({"key": key, "support_count": len(classifier.support_vectors_)})
        states.append(state)
        report["cohorts"].append({
            "key": key,
            "training_count": len(train),
            "calibration_count": len(calibration),
            "training_last_timestamp": train_rows[-1][0],
            "calibration_first_timestamp": calibration_rows[0][0],
            "calibration_alert_fraction": float(np.mean(raw >= cutoff)),
        })
    if not specs:
        raise ValueError("No telemetry cohort has sufficient temporal training and calibration history.")
    config = {
        "architecture": ARCHITECTURE,
        "input_dim": 4,
        "cohorts": specs,
        "threshold": 0.5,
        "scores_calibrated_as_incident_probabilities": False,
    }
    model = TelemetryNoveltyModel(config)
    model.load_state_dict({
        f"cohorts.{index}.{name}": tensor
        for index, state in enumerate(states)
        for name, tensor in state.items()
    })
    return {
        "model_config": config,
        "model_state_dict": model.state_dict(),
        "feature_schema": {"version": "1", "feature_names": list(FEATURE_NAMES)},
        "threshold": 0.5,
    }, report
