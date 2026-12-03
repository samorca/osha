from __future__ import annotations

from argparse import Namespace
from pathlib import Path
import json
import os
import subprocess

from collections.abc import Callable

import pytest

from src.training.checkpoints import CheckpointManager
from src.training.config import TrainingConfig, TrainingPathConfig
from src.training.errors import CheckpointLoadError, EmptyTrainingDatasetError
from src.training.operational_models import (
    build_decision_samples,
    build_incident_samples,
    build_remediation_samples,
    split_samples,
)
from src.training.train_all import (
    MODEL_SPECS,
    PromotionInput,
    _prepare_inputs,
    _promotion_input,
    _training_environment,
    train_all,
)
from src.training.schema import TrainingTask
from src.training.operational_models import OperationalSample
from src.data.checksums import sha256_file


def test_training_suite_cannot_promote_without_reviewed_incumbent_comparison(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr("src.training.train_all._prepare_inputs", lambda args: {})
    with pytest.raises(ValueError, match="requires --comparison-manifest"):
        train_all(Namespace(promote=True, comparison_manifest=None))


@pytest.mark.parametrize("count", [0, 1, 2])
def test_operational_split_rejects_data_that_cannot_form_independent_partitions(count):
    with pytest.raises(ValueError, match="At least three independent samples"):
        split_samples([OperationalSample(features=[0.0], target=0)] * count)


@pytest.mark.parametrize(
    ("promote", "passed", "expected_status", "promoted_count"),
    [(False, None, "candidates", 0), (True, False, "comparison_failed", 0),
     (True, True, "promoted", 6), (True, "tampered", "blocked", 0)],
)
def test_suite_publishes_only_after_every_comparison_passes(
    tmp_path, monkeypatch, promote, passed, expected_status, promoted_count
):
    root = tmp_path / "data"
    root.mkdir()
    for relative in (
        "processed/logs/events.jsonl", "processed/anomalies/records.jsonl",
        "processed/metrics/snapshots.jsonl",
    ):
        path = root / relative
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text("{}\n")

    def run_module(module, arguments, **kwargs):
        output_flag = "--output-root" if module.endswith("operational_models") else "--output"
        output = Path(arguments[arguments.index(output_flag) + 1])
        directories = (
            ["incident-root-cause-v1", "decision-risk-v1", "remediation-ranking-v1"]
            if module.endswith("operational_models") else [""]
        )
        for directory in directories:
            destination = output / directory
            destination.mkdir(parents=True)
            (destination / "best.pt").write_bytes(b"test checkpoint")
            (destination / "training_report.json").write_text(json.dumps({
                "test": {"accuracy": 0.9}, "records": {"test": 10},
                "evaluation": {"accuracy": 0.9}, "test_samples": 10,
            }))

    def capacity_input(**kwargs):
        path = tmp_path / "capacity.json"
        path.write_text("{}")
        return PromotionInput(
            task="capacity_forecasting", model_name=MODEL_SPECS["capacity_forecasting"],
            checkpoint_path=path, run_id="capacity", dataset_id="test",
            metrics={"mae": 1.0}, test_samples=10, score_name="mae", score=1.0,
            report_path=str(path),
        )

    def compare(datasets, candidates):
        assert not list((tmp_path / "models").rglob("model.pt"))
        return {
            "passed": bool(passed), "method": "test-only-comparison",
            "families": {
                family: {
                    "passed": bool(passed) if family == "remediation_recommendation" else True,
                    "candidate": {"sha256": (
                        "changed" if passed == "tampered" and family == "remediation_recommendation"
                        else sha256_file(path / "model.pt")
                    )},
                }
                for family, path in candidates.items()
            },
        }

    monkeypatch.setattr("src.training.train_all._run_module", run_module)
    monkeypatch.setattr(
        "src.training.train_all.build_remediation_samples",
        lambda root: [OperationalSample([float(index)], index % 2) for index in range(3)],
    )
    monkeypatch.setattr("src.training.train_all._capacity_promotion_input", capacity_input)
    monkeypatch.setattr("src.training.train_all.load_comparison_manifest", lambda path: {})
    monkeypatch.setattr("src.training.train_all.validate_training_separation", lambda *args: None)
    monkeypatch.setattr("src.training.train_all.compare_suite", compare)
    args = Namespace(
        data_root=str(root), event_data=None, anomaly_data=None, capacity_data=None,
        promote=promote, comparison_manifest="reviewed.json" if promote else None,
        checkpoints=str(tmp_path / "checkpoints"), artifacts=str(tmp_path / "artifacts"),
        models=str(tmp_path / "models"), logs=str(tmp_path / "logs"),
        version="test-version", epochs=1, batch_size=2, seed=42, accelerator="cpu",
        num_workers=0,
    )
    if passed == "tampered":
        with pytest.raises(ValueError, match="Candidate changed after comparison"):
            train_all(args)
        assert not list((tmp_path / "models").rglob("model.pt"))
        return
    summary = train_all(args)

    assert summary["status"] == expected_status
    assert len(list((tmp_path / "models").rglob("model.pt"))) == promoted_count
    assert Path(summary["candidate_manifest"]).is_file()
    assert Path(summary["report_path"]).is_file()


def test_legacy_capacity_state_does_not_break_checkpoint_discovery(
    tmp_path: Path,
) -> None:
    metadata = (
        tmp_path
        / "capacity_forecasting"
        / "osha-capacity-autoregressive"
        / "legacy"
        / "checkpoint.json"
    )
    metadata.parent.mkdir(parents=True)
    metadata.write_text(
        '{"model_type":"osha.capacity.autoregressive-ridge","schema_version":"1"}',
        encoding="utf-8",
    )
    manager = CheckpointManager(
        config=TrainingConfig(
            paths=TrainingPathConfig(checkpoint_directory=str(tmp_path))
        )
    )

    assert manager.discover() == []


def test_checkpoint_discovery_still_rejects_malformed_checkpoint_metadata(
    tmp_path: Path,
) -> None:
    metadata = tmp_path / "event" / "broken" / "checkpoint.json"
    metadata.parent.mkdir(parents=True)
    metadata.write_text('{"not_a_checkpoint":true}', encoding="utf-8")
    manager = CheckpointManager(
        config=TrainingConfig(
            paths=TrainingPathConfig(checkpoint_directory=str(tmp_path))
        )
    )

    with pytest.raises(CheckpointLoadError):
        manager.discover()


def test_model_seed_is_atomic_and_idempotent(tmp_path: Path) -> None:
    source = tmp_path / "image-models"
    destination = tmp_path / "volume-models"
    version_directory = source / "capacity_forecasting" / "model" / "1.0.0"
    version_directory.mkdir(parents=True)
    (version_directory / "model.pt").write_bytes(b"model")
    (version_directory / "artifact.json").write_text(
        '{"state":"promoted"}',
        encoding="utf-8",
    )
    script = Path("scripts/models/seed_models.sh").resolve()
    environment = {
        **os.environ,
        "OSHA_MODEL_SEED_DIRECTORY": str(source),
        "OSHA_AI_MODELS_DIRECTORY": str(destination),
    }

    subprocess.run(["bash", str(script)], check=True, env=environment)
    (destination / "capacity_forecasting/model/1.0.0/model.pt").write_bytes(
        b"volume-version"
    )
    subprocess.run(["bash", str(script)], check=True, env=environment)

    assert (
        destination / "capacity_forecasting/model/1.0.0/model.pt"
    ).read_bytes() == b"volume-version"


def test_training_suite_checks_every_input_before_starting(tmp_path: Path) -> None:
    with pytest.raises(FileNotFoundError, match="event_data"):
        _prepare_inputs(
            Namespace(
                data_root=str(tmp_path),
                event_data=None,
                anomaly_data=None,
                capacity_data=None,
            )
        )


def test_training_suite_checks_real_outcome_support_before_starting_trainers(
    tmp_path, monkeypatch
):
    monkeypatch.setattr(
        "src.training.train_all._prepare_inputs", lambda args: {"data_root": tmp_path}
    )
    with pytest.raises(EmptyTrainingDatasetError, match="conclusive executed outcomes"):
        train_all(Namespace(promote=False, comparison_manifest=None))


def test_training_environment_sets_deterministic_cuda_workspace(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.delenv("CUBLAS_WORKSPACE_CONFIG", raising=False)

    environment = _training_environment(
        Namespace(
            data_root=str(tmp_path / "data"),
            checkpoints=str(tmp_path / "checkpoints"),
            artifacts=str(tmp_path / "artifacts"),
            models=str(tmp_path / "models"),
            logs=str(tmp_path / "logs"),
        )
    )

    assert environment["CUBLAS_WORKSPACE_CONFIG"] == ":4096:8"


def test_training_environment_preserves_cuda_workspace_override(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("CUBLAS_WORKSPACE_CONFIG", ":16:8")

    environment = _training_environment(
        Namespace(
            data_root=str(tmp_path / "data"),
            checkpoints=str(tmp_path / "checkpoints"),
            artifacts=str(tmp_path / "artifacts"),
            models=str(tmp_path / "models"),
            logs=str(tmp_path / "logs"),
        )
    )

    assert environment["CUBLAS_WORKSPACE_CONFIG"] == ":16:8"


@pytest.mark.parametrize(
    "builder",
    (
        build_incident_samples,
        build_decision_samples,
        build_remediation_samples,
    ),
)
def test_operational_training_rejects_empty_real_data(
    tmp_path: Path,
    builder: Callable[[Path], list[OperationalSample]],
) -> None:
    with pytest.raises(EmptyTrainingDatasetError):
        builder(tmp_path)


def test_promotion_requires_finite_test_metrics_and_nonempty_holdout(
    tmp_path: Path,
) -> None:
    checkpoint = tmp_path / "best.pt"
    checkpoint.write_bytes(b"checkpoint")
    report = tmp_path / "training_report.json"
    report.write_text("{}", encoding="utf-8")

    with pytest.raises(ValueError, match="at least one test sample"):
        _promotion_input(
            task=TrainingTask.EVENT.value,
            checkpoint_path=checkpoint,
            report_path=report,
            run_id="run-1",
            dataset_id="dataset-1",
            test_values={"loss": 0.1},
            test_sample_count=0,
            preferred_score="loss",
        )

    with pytest.raises(ValueError, match="non-finite"):
        _promotion_input(
            task=TrainingTask.EVENT.value,
            checkpoint_path=checkpoint,
            report_path=report,
            run_id="run-1",
            dataset_id="dataset-1",
            test_values={"loss": float("nan")},
            test_sample_count=1,
            preferred_score="loss",
        )
