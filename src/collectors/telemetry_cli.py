from __future__ import annotations

import argparse
import json
import os
import sys

from dataclasses import fields, is_dataclass
from datetime import datetime, timezone
from enum import Enum
from pathlib import Path
from typing import Any, Mapping


def _json_value(value: Any) -> Any:
    if isinstance(value, Enum):
        return value.value
    if isinstance(value, datetime):
        return value.isoformat()
    if is_dataclass(value) and not isinstance(value, type):
        return {
            item.name: _json_value(getattr(value, item.name))
            for item in fields(value)
        }
    if isinstance(value, Mapping):
        return {
            str(key): _json_value(item)
            for key, item in value.items()
        }
    if isinstance(value, (tuple, list)):
        return [_json_value(item) for item in value]
    if isinstance(value, (set, frozenset)):
        return sorted(_json_value(item) for item in value)
    if value is None or isinstance(value, (str, int, float, bool)):
        return value
    raise TypeError(f"Unsupported collector value: {type(value).__name__}")


def _record(
    source: str,
    environment_id: str,
    identity: Mapping[str, Any],
    signal_type: str,
    payload: Any,
    timestamp: datetime | str | None,
) -> dict[str, Any]:
    observed_at = timestamp or datetime.now(timezone.utc)
    return {
        "record_type": f"{source}_telemetry",
        "provider": source,
        "environment_id": environment_id,
        **identity,
        "signal_type": signal_type,
        "timestamp": _json_value(observed_at),
        "payload": _json_value(payload),
    }


def _collection_records(
    source: str,
    collection: Any,
    environment_id: str,
) -> list[dict[str, Any]]:
    if source == "linux":
        identity = {
            "host_id": collection.identity.host_id,
            "host_name": collection.identity.hostname,
        }
        groups = (
            ("resource_state", collection.resources),
            ("relationship", collection.relationships),
            ("metric", collection.metrics),
            ("log", collection.logs),
            ("security_observation", collection.security),
            ("collector_issue", collection.issues),
        )
        finished_at = collection.finished_at
        complete = not any(
            not execution.succeeded and not execution.skipped
            for execution in collection.executions
        )
    elif source == "kubernetes":
        identity = {
            "cluster_id": collection.cluster.cluster_id,
            "cluster_name": collection.cluster.name,
        }
        groups = (
            ("resource_state", collection.resources),
            ("relationship", collection.relationships),
            ("metric", collection.metrics),
            ("event", collection.events),
            ("security_observation", collection.security),
            ("collector_issue", collection.issues),
        )
        finished_at = collection.finished_at
        complete = collection.complete
    else:
        raise ValueError(f"Unsupported telemetry source: {source}")

    records: list[dict[str, Any]] = []
    for group_signal_type, items in groups:
        for item in items:
            signal_type = group_signal_type
            issue_severity = getattr(item, "severity", None)
            severity = getattr(issue_severity, "value", issue_severity)
            if signal_type == "collector_issue":
                signal_type = (
                    "collector_error"
                    if str(severity).lower() in {"error", "critical"}
                    else "collector_issue"
                )
                payload = {
                    "collector": f"{source}_{getattr(item, 'domain', 'unknown')}",
                    "error": getattr(item, "code", "collection_issue"),
                    "message": getattr(item, "message", "Collector reported an issue."),
                    "issue": item,
                }
            else:
                payload = item
            records.append(
                _record(
                    source,
                    environment_id,
                    identity,
                    signal_type,
                    payload,
                    getattr(item, "timestamp", None)
                    or getattr(item, "observed_at", None),
                )
            )

    records.append(
        _record(
            source,
            environment_id,
            identity,
            "collector_status",
            {
                "complete": complete,
                "duration_seconds": collection.duration_seconds,
                "resource_count": len(collection.resources),
                "relationship_count": len(collection.relationships),
                "metric_count": len(collection.metrics),
                "log_count": len(getattr(collection, "logs", ())),
                "event_count": len(getattr(collection, "events", ())),
                "security_count": len(collection.security),
                "issue_count": len(collection.issues),
            },
            finished_at,
        )
    )
    if not complete:
        records.append(
            _record(
                source,
                environment_id,
                identity,
                "collector_error",
                {
                    "collector": source,
                    "error": "partial_collection",
                    "message": f"{source.capitalize()} collection was incomplete.",
                },
                finished_at,
            )
        )
    return records


def collect_remote_kubernetes(environment_id: str) -> list[dict[str, Any]]:
    from src.api.services.kubernetes_topology import KubernetesTopologyService

    snapshot = KubernetesTopologyService().get_topology(limit=1000)
    if snapshot.truncated:
        raise ValueError("Kubernetes collector inventory is truncated.")
    observed_at = snapshot.metadata.generated_at
    age = (datetime.now(timezone.utc) - observed_at).total_seconds()
    if age < -10 or age > 120:
        raise ValueError("Kubernetes collector inventory timestamp is stale or in the future.")
    return [
        _record(
            "kubernetes",
            environment_id,
            {"cluster_name": snapshot.cluster_name},
            "resource_state",
            {
                "resource_id": node.id,
                "resource_type": node.resource_type,
                "name": node.label,
                "namespace": node.namespace,
                "state": node.status,
                "signal_name": "inventory_health",
                "collection_source": "kubernetes_topology_collector",
            },
            observed_at,
        )
        for node in snapshot.nodes
    ]


def collect_records(source: str, environment_id: str) -> list[dict[str, Any]]:
    if source == "linux":
        from src.collectors.lin.collector import (
            LinuxCollectorConfig,
            collect_linux,
        )

        collection = collect_linux(
            config=LinuxCollectorConfig(
                journal_max_records=5_000,
                retain_domain_results=False,
            )
        )
    elif source == "kubernetes":
        if os.getenv("OSHA_KUBERNETES_COLLECTOR_URL", "").strip():
            return collect_remote_kubernetes(environment_id)
        from src.collectors.kub.collector import collect_kubernetes

        collection = collect_kubernetes()
    else:
        raise ValueError(f"Unsupported telemetry source: {source}")
    return _collection_records(source, collection, environment_id)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Collect OSHA Linux or Kubernetes telemetry as JSONL."
    )
    parser.add_argument("--source", choices=("linux", "kubernetes"), required=True)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument(
        "--environment-id",
        default="local-dev",
    )
    arguments = parser.parse_args(argv)

    try:
        records = collect_records(arguments.source, arguments.environment_id)
        arguments.output.parent.mkdir(parents=True, exist_ok=True)
        with arguments.output.open("a", encoding="utf-8") as output:
            for record in records:
                output.write(
                    json.dumps(
                        record,
                        ensure_ascii=False,
                        allow_nan=False,
                        separators=(",", ":"),
                    )
                    + "\n"
                )
    except Exception as exc:
        print(
            f"OSHA {arguments.source} collection failed: {type(exc).__name__}",
            file=sys.stderr,
            flush=True,
        )
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
