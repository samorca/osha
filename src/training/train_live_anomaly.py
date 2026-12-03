from __future__ import annotations

import argparse
import hashlib
import json
from datetime import datetime, timezone
from itertools import islice
from pathlib import Path
from typing import Iterable

import torch

from src.telemetry.normalize import normalize_records
from src.telemetry.schema import TelemetryRecord
from src.training.live_anomaly import fit_model


def load_records(paths: list[Path], environment_id: str) -> Iterable[TelemetryRecord]:
    for path in paths:
        with path.open() as source:
            while lines := list(islice(source, 32)):
                normalized = normalize_records(
                    [json.loads(line) for line in lines],
                    environment_id=environment_id,
                )
                for result in normalized:
                    if not result.valid or result.telemetry is None:
                        raise ValueError(f"Training input normalization failed: {result.error}")
                    yield result.telemetry


def main() -> None:
    parser = argparse.ArgumentParser(description="Train an explicitly unverified telemetry novelty model.")
    parser.add_argument("--input", type=Path, nargs="+", required=True)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--environment-id", default="kubernetes")
    parser.add_argument("--authorize-unverified-deployment", action="store_true")
    args = parser.parse_args()
    if args.output.exists():
        raise FileExistsError(f"Refusing to overwrite an existing model: {args.output}")
    checkpoint, report = fit_model(load_records(args.input, args.environment_id))
    report["sources"] = []
    for path in args.input:
        with path.open("rb") as source:
            report["sources"].append({
                "path": str(path.resolve()),
                "sha256": hashlib.file_digest(source, "sha256").hexdigest(),
            })
    args.output.mkdir(parents=True)
    model_path = args.output / "model.pt"
    torch.save(checkpoint, model_path)
    metadata = {
        "schema_version": "1",
        "model_name": args.output.parent.name,
        "task": "anomaly",
        "version": args.output.name,
        "state": "promoted" if args.authorize_unverified_deployment else "candidate",
        "path": str(model_path.resolve()),
        "created_at": datetime.now(timezone.utc).isoformat(),
        "checksum": hashlib.sha256(model_path.read_bytes()).hexdigest(),
        "metrics": {},
        "attributes": {
            "evaluation_passed": False,
            "independent_accuracy_verified": False,
            "qualification_status": "unconfirmed_unsupervised",
            "manual_install_authorization": args.authorize_unverified_deployment,
            "training_device": "cpu",
            "training_report": "training-report.json",
        },
    }
    for name, value in (("artifact.json", metadata), ("training-report.json", report)):
        (args.output / name).write_text(json.dumps(value, indent=2) + "\n")
    print(json.dumps({"trained_cohorts": len(report["cohorts"]), "model": str(model_path)}))


if __name__ == "__main__":
    main()
