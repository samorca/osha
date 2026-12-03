from __future__ import annotations

from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import torch

from src.ai.loader import descriptor_from_artifact
from src.core.time import parse_timestamp
from src.intelligence.anomaly import ModelScore
from src.telemetry.schema import TelemetryRecord
from src.training.live_anomaly import TelemetryNoveltyModel


class LiveAnomalyDetector:
    def __init__(self, path: str | Path) -> None:
        path = Path(path).resolve()
        descriptor = descriptor_from_artifact(path.parent, models_root=path.parents[3])
        payload = torch.load(path, map_location="cpu", weights_only=True)
        self.model = TelemetryNoveltyModel(payload["model_config"])
        self.model.load_state_dict(payload["model_state_dict"], strict=True)
        self.model.eval()
        self.identity = descriptor.identity.to_dict()
        self.begin_cycle()

    def begin_cycle(self) -> None:
        self.counts = {"scored": 0, "anomalous": 0, "unsupported": 0, "stale": 0}
        self.providers: dict[str, dict[str, int]] = {}
        self.last_scored_at: str | None = None

    def __call__(self, record: TelemetryRecord) -> ModelScore | None:
        age = (datetime.now(timezone.utc) - parse_timestamp(record.signal.timestamp)).total_seconds()
        if age < -10 or age > 300:
            self.counts["stale"] += 1
            return None
        features = self.model.features(record)
        if features is None:
            self.counts["unsupported"] += 1
            return None
        with torch.inference_mode():
            result = self.model(torch.tensor([features], dtype=torch.float64))
        novelty = float(result["anomaly_probability"][0])
        anomalous = novelty >= 0.5
        self.counts["scored"] += 1
        self.counts["anomalous"] += int(anomalous)
        provider = self.providers.setdefault(record.resource.provider, {"scored": 0, "anomalous": 0})
        provider["scored"] += 1
        provider["anomalous"] += int(anomalous)
        self.last_scored_at = datetime.now(timezone.utc).isoformat()
        return ModelScore(
            score=0.6 + 0.25 * (novelty - 0.5) * 2 if anomalous else 0.0,
            anomalous=anomalous,
            attributes={
                **self.identity,
                "novelty_score": novelty,
                "threshold": 0.5,
                "scores_calibrated_as_incident_probabilities": False,
                "qualification": "unconfirmed_unsupervised",
            },
        )

    def summary(self) -> dict[str, Any]:
        return {
            "enabled": True,
            "model": self.identity,
            **self.counts,
            "providers": self.providers,
            "last_scored_at": self.last_scored_at,
            "independent_accuracy_verified": False,
        }
