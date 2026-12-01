from __future__ import annotations

import logging
import math
import re

from datetime import datetime, timedelta, timezone
from typing import Any, Mapping, Optional, Sequence

from sqlalchemy import text
from sqlalchemy.exc import SQLAlchemyError

from src.api.errors import ServiceUnavailableAPIError
from src.api.schema import (
    APIResponseMetadata,
    PaginationMetadata,
    TelemetryMetricDefinitionResponse,
    TelemetryMetricResourceResponse,
    TelemetryMetricSampleResponse,
    TelemetryMetricsResponse,
    TelemetryRecordResponse,
    TelemetryRecordsResponse,
)
from src.database.config import get_database_config
from src.database.connection import get_engine
from src.database.errors import DatabaseConnectionError


logger = logging.getLogger(__name__)

TELEMETRY_SERVICE_NAME = "telemetry"
MAX_TELEMETRY_LIMIT = 1_000
MAX_METRIC_SAMPLES = 2_000
MAX_METRIC_CATALOG = 2_000
MAX_METRIC_RESOURCES = 2_000

_SENSITIVE_FIELDS = {
    "access_key",
    "api_key",
    "args",
    "authorization",
    "command",
    "command_line",
    "credentials",
    "environment",
    "environment_variables",
    "password",
    "passwd",
    "private_key",
    "secret",
    "token",
}
_SENSITIVE_FIELD_SUFFIXES = tuple(sorted(
    f"_{name}"
    for name in _SENSITIVE_FIELDS
))
_SENSITIVE_FIELD_PATTERN = re.compile(r"[^a-z0-9]+")
_SENSITIVE_CONTENT_FIELDS = {
    "body",
    "message",
    "output",
    "stderr",
    "stdout",
}


def _safe_record_value(
    value: Any,
    *,
    omit_content: bool,
) -> Any:
    if isinstance(value, Mapping):
        sanitized: dict[str, Any] = {}
        for key, item in value.items():
            field_name = _SENSITIVE_FIELD_PATTERN.sub(
                "_",
                str(key).strip().lower(),
            ).strip("_")
            if (
                field_name in _SENSITIVE_FIELDS
                or field_name.endswith(_SENSITIVE_FIELD_SUFFIXES)
                or (omit_content and field_name in _SENSITIVE_CONTENT_FIELDS)
            ):
                continue
            sanitized[str(key)] = _safe_record_value(
                item,
                omit_content=omit_content,
            )
        return sanitized

    if isinstance(value, (tuple, list)):
        return [
            _safe_record_value(item, omit_content=omit_content)
            for item in value
        ]

    return value


class SQLAlchemyTelemetryRepository:
    """Read bounded, environment-scoped collector records from PostgreSQL."""

    def __init__(self, environment_id: str) -> None:
        self.environment_id = environment_id

    def list_records(
        self,
        *,
        since: datetime,
        source: Optional[str],
        signal_types: Sequence[str],
        resource_kinds: Sequence[str],
        metric_names: Sequence[str],
        limit: int,
        offset: int,
    ) -> list[Mapping[str, Any]]:
        clauses = [
            "environment_id = :environment_id",
            "collected_at >= :since",
        ]
        parameters: dict[str, Any] = {
            "environment_id": self.environment_id,
            "since": since,
            "limit": limit,
            "offset": offset,
        }
        if source:
            clauses.append("source = :source")
            parameters["source"] = source
        if signal_types:
            names = []
            for index, signal_type in enumerate(signal_types):
                parameter_name = f"signal_type_{index}"
                names.append(f":{parameter_name}")
                parameters[parameter_name] = signal_type
            clauses.append(f"signal_type IN ({', '.join(names)})")
        if resource_kinds:
            names = []
            for index, resource_kind in enumerate(resource_kinds):
                parameter_name = f"resource_kind_{index}"
                names.append(f":{parameter_name}")
                parameters[parameter_name] = resource_kind
            clauses.append(
                f"record->'payload'->>'kind' IN ({', '.join(names)})"
            )
        if metric_names:
            names = []
            for index, metric_name in enumerate(metric_names):
                parameter_name = f"metric_name_{index}"
                names.append(f":{parameter_name}")
                parameters[parameter_name] = metric_name
            clauses.append(
                f"record->'payload'->>'name' IN ({', '.join(names)})"
            )

        statement = text(
            """
            SELECT record_id, environment_id, source, worker_id,
                   collected_at, signal_type, record
            FROM osha_telemetry_records
            WHERE """
            + " AND ".join(clauses)
            + """
            ORDER BY collected_at DESC, record_id
            LIMIT :limit OFFSET :offset
            """
        )
        return self._fetch(statement, parameters, "records")

    def list_metric_catalog(
        self,
        *,
        since: datetime,
        source: Optional[str],
    ) -> list[Mapping[str, Any]]:
        clauses = [
            "environment_id = :environment_id",
            "signal_type = 'metric'",
            "collected_at >= :since",
            "record->'payload'->>'name' IS NOT NULL",
        ]
        parameters: dict[str, Any] = {
            "environment_id": self.environment_id,
            "since": since,
            "limit": MAX_METRIC_CATALOG,
        }
        if source:
            clauses.append("source = :source")
            parameters["source"] = source
        statement = text(
            """
            SELECT DISTINCT
                   record->'payload'->>'name' AS name,
                   record->'payload'->>'unit' AS unit
            FROM osha_telemetry_records
            WHERE """
            + " AND ".join(clauses)
            + """
            ORDER BY name, unit
            LIMIT :limit
            """
        )
        return self._fetch(statement, parameters, "metric_catalog")

    def list_metric_resources(
        self,
        *,
        since: datetime,
        source: Optional[str],
    ) -> list[Mapping[str, Any]]:
        clauses = [
            "environment_id = :environment_id",
            "signal_type = 'metric'",
            "collected_at >= :since",
        ]
        parameters: dict[str, Any] = {
            "environment_id": self.environment_id,
            "since": since,
            "limit": MAX_METRIC_RESOURCES,
        }
        if source:
            clauses.append("source = :source")
            parameters["source"] = source
        statement = text(
            """
            SELECT DISTINCT
                   source,
                   COALESCE(record->>'host_id', record->>'cluster_id') AS resource_id,
                   COALESCE(record->>'host_name', record->>'cluster_name') AS resource_name
            FROM osha_telemetry_records
            WHERE """
            + " AND ".join(clauses)
            + """
              AND COALESCE(record->>'host_id', record->>'cluster_id') IS NOT NULL
            ORDER BY source, resource_name, resource_id
            LIMIT :limit
            """
        )
        return self._fetch(statement, parameters, "metric_resources")

    def list_metric_samples(
        self,
        *,
        since: datetime,
        metric_name: str,
        source: Optional[str],
        resource_id: Optional[str],
        limit: int,
    ) -> list[Mapping[str, Any]]:
        clauses = [
            "environment_id = :environment_id",
            "signal_type = 'metric'",
            "collected_at >= :since",
            "record->'payload'->>'name' = :metric_name",
        ]
        parameters: dict[str, Any] = {
            "environment_id": self.environment_id,
            "since": since,
            "metric_name": metric_name,
            "limit": limit,
        }
        if source:
            clauses.append("source = :source")
            parameters["source"] = source
        if resource_id:
            clauses.append(
                "COALESCE(record->>'host_id', record->>'cluster_id') = :resource_id"
            )
            parameters["resource_id"] = resource_id
        statement = text(
            """
            SELECT collected_at, source,
                   COALESCE(record->>'host_id', record->>'cluster_id') AS resource_id,
                   COALESCE(record->>'host_name', record->>'cluster_name') AS resource_name,
                   record->'payload' AS payload
            FROM osha_telemetry_records
            WHERE """
            + " AND ".join(clauses)
            + """
            ORDER BY collected_at DESC
            LIMIT :limit
            """
        )
        return self._fetch(statement, parameters, "metric_samples")

    @staticmethod
    def _fetch(
        statement: Any,
        parameters: Mapping[str, Any],
        operation: str,
    ) -> list[Mapping[str, Any]]:
        try:
            with get_engine().connect() as connection:
                return list(connection.execute(statement, parameters).mappings())
        except (DatabaseConnectionError, SQLAlchemyError) as exc:
            logger.exception(
                "Telemetry database query failed",
                extra={"telemetry_query": {"operation": operation}},
            )
            raise ServiceUnavailableAPIError(
                "Telemetry data is temporarily unavailable."
            ) from exc


class TelemetryQueryService:
    def __init__(
        self,
        repository: Optional[SQLAlchemyTelemetryRepository] = None,
    ) -> None:
        environment_id = get_database_config().environment_id
        self.repository = repository or SQLAlchemyTelemetryRepository(environment_id)
        self.environment_id = environment_id

    def list_records(
        self,
        *,
        range_minutes: int,
        source: Optional[str],
        signal_types: Sequence[str],
        resource_kinds: Sequence[str],
        metric_names: Sequence[str],
        limit: int,
        offset: int,
    ) -> TelemetryRecordsResponse:
        rows = self.repository.list_records(
            since=datetime.now(timezone.utc) - timedelta(minutes=range_minutes),
            source=source,
            signal_types=signal_types,
            resource_kinds=resource_kinds,
            metric_names=metric_names,
            limit=limit + 1,
            offset=offset,
        )
        has_more = len(rows) > limit
        records = [
            TelemetryRecordResponse(
                record_id=str(row["record_id"]),
                environment_id=str(row["environment_id"]),
                source=str(row["source"]),
                worker_id=str(row["worker_id"]),
                collected_at=row["collected_at"],
                signal_type=str(row["signal_type"]),
                record=_safe_record_value(
                    row["record"],
                    omit_content=str(row["signal_type"]) in {
                        "event",
                        "log",
                        "security_observation",
                        "collector_error",
                        "collector_issue",
                    },
                ),
            )
            for row in rows[:limit]
        ]
        return TelemetryRecordsResponse(
            records=records,
            pagination=PaginationMetadata(
                limit=limit,
                offset=offset,
                returned=len(records),
                has_more=has_more,
            ),
            metadata=APIResponseMetadata(),
        )

    def list_metrics(
        self,
        *,
        range_minutes: int,
        source: Optional[str],
        metric_name: Optional[str],
        resource_id: Optional[str],
        limit: int,
    ) -> TelemetryMetricsResponse:
        since = datetime.now(timezone.utc) - timedelta(minutes=range_minutes)
        catalog_rows = self.repository.list_metric_catalog(since=since, source=source)
        resource_rows = self.repository.list_metric_resources(since=since, source=source)
        metrics_by_name: dict[str, TelemetryMetricDefinitionResponse] = {}
        for row in catalog_rows:
            name = row.get("name")
            if isinstance(name, str) and name:
                metrics_by_name.setdefault(
                    name,
                    TelemetryMetricDefinitionResponse(
                        name=name,
                        unit=row.get("unit"),
                    ),
                )

        resources = [
            TelemetryMetricResourceResponse(
                source=str(row["source"]),
                resource_id=str(row["resource_id"]),
                resource_name=row.get("resource_name"),
            )
            for row in resource_rows
            if row.get("resource_id")
        ]
        samples: list[TelemetryMetricSampleResponse] = []
        if metric_name:
            sample_rows = self.repository.list_metric_samples(
                since=since,
                metric_name=metric_name,
                source=source,
                resource_id=resource_id,
                limit=min(limit, MAX_METRIC_SAMPLES),
            )
            for row in reversed(sample_rows):
                payload = row.get("payload")
                if not isinstance(payload, Mapping):
                    continue
                value = payload.get("value")
                if isinstance(value, bool):
                    continue
                try:
                    numeric_value = float(value)
                except (TypeError, ValueError):
                    continue
                if not math.isfinite(numeric_value):
                    continue
                samples.append(
                    TelemetryMetricSampleResponse(
                        timestamp=row["collected_at"],
                        value=numeric_value,
                        unit=payload.get("unit"),
                        source=str(row["source"]),
                        resource_id=row.get("resource_id"),
                        resource_name=row.get("resource_name"),
                    )
                )

        return TelemetryMetricsResponse(
            environment_id=self.environment_id,
            metrics=list(metrics_by_name.values()),
            resources=resources,
            samples=samples,
            metadata=APIResponseMetadata(),
        )


def register_telemetry_service(dependencies: Any) -> None:
    dependencies.register_service(
        TELEMETRY_SERVICE_NAME,
        TelemetryQueryService(),
    )


__all__ = [
    "MAX_TELEMETRY_LIMIT",
    "TELEMETRY_SERVICE_NAME",
    "SQLAlchemyTelemetryRepository",
    "TelemetryQueryService",
    "register_telemetry_service",
]
