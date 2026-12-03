import json

import pytest
import torch

from src.training.operational_models import (
    OperationalSample,
    build_remediation_samples,
    checkpoint_manager,
    save_operational_checkpoint,
    select_training_device,
    split_training_validation,
    remediation_outcome_target,
    feature_vector,
)
from src.training.errors import EmptyTrainingDatasetError
from src.training.schema import TrainingTask


@pytest.mark.parametrize(
    "task",
    [
        TrainingTask.INCIDENT_ROOT_CAUSE.value,
        TrainingTask.DECISION_POLICY_RISK.value,
        TrainingTask.REMEDIATION_RECOMMENDATION.value,
    ],
)
def test_operational_checkpoint_is_discoverable(tmp_path, task):
    manager = checkpoint_manager(tmp_path)
    model = torch.nn.Linear(16, 2)

    saved_path = save_operational_checkpoint(
        manager,
        task=task,
        model_name=task,
        model=model,
        score=0.75,
        model_config={"input_dim": 16},
        labels={},
        extra={"test": True},
    )

    discovered = manager.discover()

    assert len(discovered) == 1
    assert discovered[0].path == saved_path
    assert discovered[0].state == "saved"
    assert task in saved_path


def test_training_validation_split_is_disjoint_and_deterministic():
    samples = [
        OperationalSample(
            features=[float(index)] * 16,
            target=index,
        )
        for index in range(20)
    ]

    training, validation = split_training_validation(
        samples,
        seed=17,
    )
    repeated_training, repeated_validation = split_training_validation(
        samples,
        seed=17,
    )

    training_targets = {sample.target for sample in training}
    validation_targets = {sample.target for sample in validation}
    sample_targets = {sample.target for sample in samples}

    assert training_targets.isdisjoint(validation_targets)
    assert training_targets | validation_targets == sample_targets
    assert training == repeated_training
    assert validation == repeated_validation


def test_cuda_selection_fails_instead_of_falling_back(monkeypatch):
    monkeypatch.setattr(torch.cuda, "is_available", lambda: False)

    with pytest.raises(RuntimeError, match="CUDA was requested"):
        select_training_device("cuda")

    assert select_training_device("cpu") == torch.device("cpu")


def outcome(**updates):
    return {
        "remediation_id": "remediation-1",
        "status": "completed",
        "request": {"request_id": "request-1", "risk_score": 0.3, "mode": "execute"},
        "execution": {"status": "succeeded"},
        "verification": {"status": "passed", "passed": True},
        **updates,
    }


@pytest.mark.parametrize("record", [
    {"status": "approved"},
    {"event": {"event_type": "remediation.completed"}},
    outcome(execution={"status": "dry_run"}),
    outcome(request={"request_id": "request-1", "mode": "dry_run"}),
    outcome(verification={"status": "inconclusive", "passed": False}),
    outcome(status="blocked"),
])
def test_unexecuted_or_unverified_remediation_is_not_a_label(record):
    assert remediation_outcome_target(record) is None


def test_remediation_success_requires_recovery_not_just_execution():
    assert remediation_outcome_target(outcome()) == 1
    assert remediation_outcome_target(outcome(
        status="verification_failed",
        verification={"status": "failed", "passed": False},
    )) == 0
    assert remediation_outcome_target(outcome(
        status="failed", execution={"status": "timed_out"},
        verification={"status": "not_run", "passed": False},
    )) == 0
    assert remediation_outcome_target(outcome(rollback={"status": "succeeded"})) == 0


def test_remediation_uses_pre_action_features_and_deduplicates_results(tmp_path):
    root = tmp_path / "remediation"
    root.mkdir()
    record = outcome()
    (root / "result.json").write_text(json.dumps(record))
    (root / "outcomes.jsonl").write_text(json.dumps({
        **record, "completed_at": "later", "evidence": ["post-action-only"],
    }) + "\n")

    samples = build_remediation_samples(tmp_path)

    assert len(samples) == 1
    assert samples[0].target == 1
    assert samples[0].features == feature_vector(record["request"])


def test_conflicting_outcomes_for_one_request_require_review(tmp_path):
    root = tmp_path / "remediation"
    root.mkdir()
    (root / "result.json").write_text(json.dumps(outcome()))
    (root / "outcomes.jsonl").write_text(json.dumps(outcome(
        status="verification_failed",
        verification={"status": "failed", "passed": False},
    )) + "\n")
    with pytest.raises(ValueError, match="Conflicting outcomes"):
        build_remediation_samples(tmp_path)


def test_decisions_and_audit_events_cannot_manufacture_negative_examples(tmp_path):
    for folder, filename, content in (
        ("decision", "result.json", '{"decision":{"plans":[]}}'),
        ("audit", "remediation.jsonl", '{"event":{"event_type":"remediation.completed"}}\n'),
        ("remediation", "result.json", json.dumps(outcome(execution={"status": "dry_run"}))),
    ):
        (tmp_path / folder).mkdir()
        (tmp_path / folder / filename).write_text(content)
    with pytest.raises(EmptyTrainingDatasetError, match="conclusive executed outcomes"):
        build_remediation_samples(tmp_path)


@pytest.mark.parametrize("filename", ["outcomes.jsonl", "result.json"])
def test_malformed_outcome_data_fails_instead_of_disappearing(tmp_path, filename):
    (tmp_path / "remediation").mkdir()
    (tmp_path / "remediation" / filename).write_text("not json\n")
    with pytest.raises(ValueError, match="training JSON"):
        build_remediation_samples(tmp_path)
