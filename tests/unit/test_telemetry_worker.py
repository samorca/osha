from __future__ import annotations

import json
import subprocess

from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from types import SimpleNamespace

import pytest

from src.collectors import telemetry_cli
from src.collectors.lin.schema import (
    LinuxMetric,
    LinuxResource,
    LinuxResourceKind,
)
from src.collectors.lin import collector as linux_collector
from src.collectors.kub import collector as kubernetes_collector
from src.database.config import DatabaseConfig
from src.database.pipeline import DatabasePipeline
from src.frameworks import FrameworkApplication
from src.memory.store import create_memory_store
from src.workers import main as telemetry_worker


def test_default_sources_detects_in_cluster_kubernetes(monkeypatch, tmp_path):
    token = tmp_path / "serviceaccount-token"
    token.write_text("test-token", encoding="utf-8")
    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.delenv("OSHA_COLLECTOR_SOURCES", raising=False)
    monkeypatch.setenv("KUBERNETES_SERVICE_HOST", "10.0.0.1")
    monkeypatch.delenv("KUBECONFIG", raising=False)
    monkeypatch.setattr(
        telemetry_worker,
        "KUBERNETES_SERVICE_ACCOUNT_TOKEN",
        token,
    )

    assert telemetry_worker.default_sources() == ("linux", "kubernetes")


def test_default_sources_uses_linux_only_without_kubernetes_config(
    monkeypatch, tmp_path
):
    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.delenv("OSHA_COLLECTOR_SOURCES", raising=False)
    monkeypatch.delenv("KUBERNETES_SERVICE_HOST", raising=False)
    monkeypatch.delenv("KUBECONFIG", raising=False)
    monkeypatch.setattr(
        telemetry_worker,
        "KUBERNETES_SERVICE_ACCOUNT_TOKEN",
        tmp_path / "missing-token",
    )

    assert telemetry_worker.default_sources() == ("linux",)


def test_default_sources_ignores_invalid_kubeconfig(monkeypatch, tmp_path):
    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.delenv("OSHA_COLLECTOR_SOURCES", raising=False)
    monkeypatch.delenv("KUBERNETES_SERVICE_HOST", raising=False)
    monkeypatch.setenv("KUBECONFIG", str(tmp_path / "missing-kubeconfig"))
    monkeypatch.setattr(
        telemetry_worker,
        "KUBERNETES_SERVICE_ACCOUNT_TOKEN",
        tmp_path / "missing-token",
    )

    assert telemetry_worker.default_sources() == ("linux",)


def test_build_kubernetes_command_uses_available_telemetry_cli(tmp_path):
    command = telemetry_worker.build_command(
        "kubernetes",
        output_directory=tmp_path,
        worker_id="worker-1",
        environment_id="test",
    )

    assert command[command.index("-m") + 1] == "src.collectors.telemetry_cli"
    assert command[command.index("--source") + 1] == "kubernetes"
    assert command[command.index("--environment-id") + 1] == "test"
    assert command[command.index("--output") + 1] == str(
        tmp_path / "live" / "kubernetes" / "worker-1.jsonl"
    )


def test_collect_cycle_reports_failure_and_continues(monkeypatch, tmp_path):
    commands = []

    def fake_run(command, **kwargs):
        commands.append(command)
        exit_code = 1 if command[command.index("--source") + 1] == "linux" else 0
        if exit_code == 0:
            output_path = Path(command[command.index("--output") + 1])
            output_path.parent.mkdir(parents=True, exist_ok=True)
            output_path.write_text("{}\n", encoding="utf-8")
        return subprocess.CompletedProcess(
            args=command,
            returncode=exit_code,
            stdout="",
            stderr="",
        )

    monkeypatch.setattr(telemetry_worker.subprocess, "run", fake_run)

    result = telemetry_worker.collect_cycle(
        ("linux", "kubernetes"),
        output_directory=Path(tmp_path),
        worker_id="worker-1",
        timeout_seconds=5,
        emit_output=False,
    )

    assert result["status"] == "degraded"
    assert [item["status"] for item in result["sources"]] == ["failed", "success"]
    assert len(commands) == 2


def test_collect_cycle_reports_collector_errors_as_degraded(monkeypatch, tmp_path):
    def fake_run(command, **kwargs):
        output_path = Path(command[command.index("--output") + 1])
        output_path.parent.mkdir(parents=True, exist_ok=True)
        output_path.write_text(
            json.dumps(
                {
                    "signal_type": "collector_error",
                    "payload": {
                        "collector": "linux_services",
                        "error": "systemctl_not_found",
                    },
                }
            )
            + "\n",
            encoding="utf-8",
        )
        return subprocess.CompletedProcess(
            args=command,
            returncode=0,
            stdout="",
            stderr="",
        )

    monkeypatch.setattr(telemetry_worker.subprocess, "run", fake_run)

    result = telemetry_worker.collect_cycle(
        ("linux",),
        output_directory=Path(tmp_path),
        worker_id="worker-1",
        timeout_seconds=5,
        emit_output=False,
    )

    assert result["status"] == "degraded"
    assert result["sources"][0]["status"] == "degraded"
    assert result["sources"][0]["collector_errors"] == [
        {
            "collector": "linux_services",
            "error": "systemctl_not_found",
        }
    ]


def test_collect_cycle_persists_new_records(monkeypatch, tmp_path):
    class Repository:
        def __init__(self):
            self.batches = []

        def store_batch(self, records, **kwargs):
            self.batches.append((records, kwargs))
            return len(records)

    repository = Repository()

    def fake_run(command, **kwargs):
        output_path = Path(command[command.index("--output") + 1])
        output_path.parent.mkdir(parents=True, exist_ok=True)
        output_path.write_text(
            json.dumps(
                {
                    "signal_type": "resource_state",
                    "timestamp": "2026-01-01T00:00:00+00:00",
                    "payload": {"cpu_percent": 12.5},
                }
            )
            + "\n",
            encoding="utf-8",
        )
        return subprocess.CompletedProcess(
            args=command,
            returncode=0,
            stdout="",
            stderr="",
        )

    monkeypatch.setattr(telemetry_worker.subprocess, "run", fake_run)

    result = telemetry_worker.collect_cycle(
        ("linux",),
        output_directory=Path(tmp_path),
        worker_id="worker-1",
        timeout_seconds=5,
        emit_output=False,
        telemetry_repository=repository,
        environment_id="test",
    )

    assert result["status"] == "success"
    assert result["sources"][0]["records_persisted"] == 1
    assert repository.batches[0][1] == {
        "source": "linux",
        "worker_id": "worker-1",
        "environment_id": "test",
    }


def test_collect_cycle_reports_persistence_failure(monkeypatch, tmp_path):
    persisted_offsets = {}

    class Repository:
        def store_batch(self, records, **kwargs):
            raise RuntimeError("database unavailable")

    def fake_run(command, **kwargs):
        output_path = Path(command[command.index("--output") + 1])
        output_path.parent.mkdir(parents=True, exist_ok=True)
        output_path.write_text('{"signal_type":"metric"}\n', encoding="utf-8")
        return subprocess.CompletedProcess(
            args=command,
            returncode=0,
            stdout="",
            stderr="",
        )

    monkeypatch.setattr(telemetry_worker.subprocess, "run", fake_run)
    result = telemetry_worker.collect_cycle(
        ("linux",),
        output_directory=Path(tmp_path),
        worker_id="worker-1",
        timeout_seconds=5,
        emit_output=False,
        telemetry_repository=Repository(),
        persisted_offsets=persisted_offsets,
    )

    assert result["status"] == "degraded"
    assert result["sources"][0]["status"] == "failed"
    assert result["sources"][0]["persistence_error"] == "RuntimeError"
    assert persisted_offsets == {}


def test_collect_cycle_processes_collected_records_with_frameworks(
    monkeypatch, tmp_path
):
    def fake_run(command, **kwargs):
        output_path = Path(command[command.index("--output") + 1])
        output_path.parent.mkdir(parents=True, exist_ok=True)
        output_path.write_text(
            json.dumps(
                {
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
            )
            + "\n",
            encoding="utf-8",
        )
        return subprocess.CompletedProcess(
            args=command,
            returncode=0,
            stdout="",
            stderr="",
        )

    monkeypatch.setattr(telemetry_worker.subprocess, "run", fake_run)
    application = FrameworkApplication(
        process_role="test",
        memory_store=create_memory_store(
            backend="json",
            path=tmp_path / "memory.json",
        ),
    )
    try:
        result = telemetry_worker.collect_cycle(
            ("linux",),
            output_directory=tmp_path,
            worker_id="worker-1",
            timeout_seconds=5,
            emit_output=False,
            environment_id="test",
            framework_application=application,
        )
    finally:
        application.close()

    assert result["status"] == "success"
    assert result["framework_processing"]["status"] == "completed"
    assert result["framework_processing"]["summary"]["input_record_count"] == 1


def test_linux_collection_becomes_json_compatible_telemetry_records(monkeypatch):
    observed_at = datetime(2026, 1, 1, tzinfo=timezone.utc)
    collection = SimpleNamespace(
        identity=SimpleNamespace(host_id="host-1", hostname="node-1"),
        resources=(
            LinuxResource(
                resource_id="host:host-1",
                kind=LinuxResourceKind.HOST,
                name="node-1",
                observed_at=observed_at,
            ),
        ),
        relationships=(),
        metrics=(
            LinuxMetric(
                resource_id="host:host-1",
                name="cpu_usage",
                value=12.5,
                unit="percent",
                timestamp=observed_at,
            ),
        ),
        logs=(),
        security=(),
        issues=(),
        executions=(),
        finished_at=observed_at,
        duration_seconds=0.25,
    )

    observed_config = {}

    def collect_linux_with_config(*, config=None):
        observed_config["config"] = config
        return collection

    monkeypatch.setattr(
        linux_collector,
        "collect_linux",
        collect_linux_with_config,
    )
    records = telemetry_cli.collect_records("linux", "test")

    assert [record["signal_type"] for record in records] == [
        "resource_state",
        "metric",
        "collector_status",
    ]
    assert records[1]["payload"]["name"] == "cpu_usage"
    assert records[1]["host_name"] == "node-1"
    assert observed_config["config"].journal_max_records == 5_000
    assert observed_config["config"].retain_domain_results is False
    json.dumps(records, allow_nan=False)

    pipeline = DatabasePipeline(config=DatabaseConfig())
    pipeline.start()
    repository = pipeline.telemetry_repository()
    repository.ensure_schema()
    try:
        assert repository.store_batch(
            records,
            source="linux",
            worker_id="worker-1",
            environment_id="test",
        ) == len(records)
        assert repository.store_batch(
            records,
            source="linux",
            worker_id="worker-1",
            environment_id="test",
        ) == 0
    finally:
        pipeline.stop()


def test_collector_issues_keep_severity_mapping_per_record():
    @dataclass
    class Issue:
        severity: str
        domain: str
        code: str
        message: str

    collection = SimpleNamespace(
        identity=SimpleNamespace(host_id="host-1", hostname="node-1"),
        resources=(),
        relationships=(),
        metrics=(),
        logs=(),
        security=(),
        issues=(
            Issue("error", "processes", "read_failed", "Unable to read process data."),
            Issue("warning", "packages", "not_found", "Package database unavailable."),
        ),
        executions=(),
        finished_at=datetime(2026, 1, 1, tzinfo=timezone.utc),
        duration_seconds=0.25,
    )

    records = telemetry_cli._collection_records("linux", collection, "test")

    assert [record["signal_type"] for record in records] == [
        "collector_error",
        "collector_issue",
        "collector_status",
    ]


def test_kubernetes_collection_dispatches_to_kub_package(monkeypatch):
    observed_at = datetime(2026, 1, 1, tzinfo=timezone.utc)
    collection = SimpleNamespace(
        cluster=SimpleNamespace(cluster_id="cluster-1", name="test-cluster"),
        resources=(),
        relationships=(),
        metrics=(),
        events=(),
        security=(),
        issues=(),
        complete=True,
        finished_at=observed_at,
        duration_seconds=0.25,
    )
    monkeypatch.setattr(
        kubernetes_collector,
        "collect_kubernetes",
        lambda: collection,
    )

    records = telemetry_cli.collect_records("kubernetes", "test")

    assert records[-1]["signal_type"] == "collector_status"
    assert records[-1]["cluster_id"] == "cluster-1"
    assert records[-1]["environment_id"] == "test"


def test_telemetry_cli_appends_records(monkeypatch, tmp_path):
    output = tmp_path / "live" / "linux.jsonl"
    monkeypatch.setattr(
        telemetry_cli,
        "collect_records",
        lambda source, environment_id: [
            {
                "provider": source,
                "environment_id": environment_id,
                "signal_type": "collector_status",
            }
        ],
    )

    assert telemetry_cli.main(
        [
            "--source",
            "linux",
            "--output",
            str(output),
            "--environment-id",
            "test",
        ]
    ) == 0
    assert json.loads(output.read_text(encoding="utf-8")) == {
        "provider": "linux",
        "environment_id": "test",
        "signal_type": "collector_status",
    }


def test_parse_sources_rejects_unknown_sources():
    with pytest.raises(ValueError, match="unknown"):
        telemetry_worker.parse_sources("linux,unknown")
