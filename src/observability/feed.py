from __future__ import annotations

import hashlib
import json
from datetime import datetime, timezone
from typing import Annotated, Any, Literal, Mapping, Union
from uuid import uuid4

from pydantic import BaseModel, Field, TypeAdapter

from src.telemetry.redaction import redact_text


Scalar = Union[str, int, float, bool, None]


class FeedRecord(BaseModel):
    id: str
    timestamp: datetime
    environment: str
    resource: str | None = None


class LogRecord(FeedRecord):
    kind: Literal["log"] = "log"
    message: str
    level: Literal["trace", "debug", "info", "warning", "error", "critical", "unknown"]
    source: str
    service: str | None = None
    namespace: str | None = None
    traceId: str | None = None
    metadata: dict[str, Scalar] = Field(default_factory=dict)


class EventRecord(FeedRecord):
    kind: Literal["event"] = "event"
    title: str
    description: str | None = None
    type: Literal["collector", "security", "system", "other"] = "system"
    severity: Literal["info", "warning", "critical", "unknown"] = "info"
    source: str
    namespace: str | None = None
    reason: str | None = None
    metadata: dict[str, Scalar] = Field(default_factory=dict)


class SpanRecord(BaseModel):
    id: str
    parentId: str | None = None
    service: str
    operation: str
    durationMs: float = Field(ge=0, allow_inf_nan=False)
    status: Literal["ok", "error", "unset", "unknown"]
    startedAt: datetime


class TraceRecord(FeedRecord):
    kind: Literal["trace"] = "trace"
    rootService: str
    operation: str
    durationMs: float = Field(ge=0, allow_inf_nan=False)
    status: Literal["ok", "error", "unset", "unknown"]
    spanCount: int
    errorCount: int
    spans: list[SpanRecord]
    attributes: dict[str, Scalar] = Field(default_factory=dict)


FeedItem = Annotated[
    Union[LogRecord, EventRecord, TraceRecord],
    Field(discriminator="kind"),
]
FEED_ITEM_ADAPTER = TypeAdapter(FeedItem)


def request_records(
    *,
    environment: str,
    method: str,
    route: str,
    started_at: datetime,
    duration_ms: float,
    status_code: int,
) -> list[FeedItem]:
    """Instrument one actual HTTP execution without retaining request content."""
    trace_id = uuid4().hex
    span_id = uuid4().hex[:16]
    operation = f"{method} {route}"
    status = "error" if status_code >= 500 else "ok"
    common = {
        "environment": environment,
        "resource": "osha-api",
    }
    attributes: dict[str, Scalar] = {
        "http.method": method,
        "http.route": route,
        "http.status_code": status_code,
        "instrumentation.scope": "OSHA API server request only",
    }
    return [
        LogRecord(
            **common,
            id=uuid4().hex,
            timestamp=datetime.now(timezone.utc),
            source="osha-api",
            service="osha-api",
            level="error" if status_code >= 500 else "warning" if status_code >= 400 else "info",
            message=f"{operation} completed with HTTP {status_code}",
            traceId=trace_id,
            metadata={**attributes, "duration_ms": round(duration_ms, 3)},
        ),
        TraceRecord(
            **common,
            id=trace_id,
            timestamp=started_at,
            rootService="osha-api",
            operation=operation,
            durationMs=duration_ms,
            status=status,
            spanCount=1,
            errorCount=int(status == "error"),
            spans=[
                SpanRecord(
                    id=span_id,
                    service="osha-api",
                    operation=operation,
                    durationMs=duration_ms,
                    status=status,
                    startedAt=started_at,
                )
            ],
            attributes=attributes,
        ),
    ]


def collector_record(record: Mapping[str, Any], environment: str) -> FeedItem | None:
    signal_type = record.get("signal_type")
    if signal_type not in {
        "log", "event", "collector_issue", "collector_error", "security_observation",
    }:
        return None
    payload = record.get("payload") or {}
    resource = record.get("resource") or {}
    if not isinstance(payload, Mapping) or not isinstance(resource, Mapping):
        raise ValueError("Observability collector payload and resource must be objects.")
    source = str(record.get("source") or record.get("provider") or "collector")
    timestamp = record.get("collected_at") or record.get("timestamp")
    if not timestamp:
        raise ValueError("Observability collector records require an actual timestamp.")
    identity = hashlib.sha256(
        json.dumps([environment, record], sort_keys=True).encode()
    ).hexdigest()
    resource_name = (
        resource.get("name") or resource.get("id") or resource.get("resource_id")
        or record.get("host_name") or record.get("host_id")
    )
    message = redact_text(str(
        payload.get("message") or payload.get("reason") or payload.get("name")
        or payload.get("error") or signal_type
    ))[:8_192]
    raw_level = str(payload.get("level") or payload.get("severity") or "info").lower()
    level = {"warn": "warning", "fatal": "critical", "err": "error"}.get(raw_level, raw_level)
    common = {
        "id": identity,
        "timestamp": timestamp,
        "environment": environment,
        "source": source,
        "resource": str(resource_name) if resource_name else None,
    }
    if signal_type == "log":
        return LogRecord(
            **common,
            message=message,
            level=level if level in {"trace", "debug", "info", "warning", "error", "critical"} else "unknown",
        )
    return EventRecord(
        **common,
        title=redact_text(str(payload.get("name") or payload.get("reason") or signal_type))[:256],
        description=message,
        type="security" if signal_type == "security_observation" else "collector",
        severity=(
            "critical" if level == "critical"
            else "warning" if level in {"warning", "error"} or signal_type in {"collector_issue", "collector_error"}
            else "info"
        ),
    )
