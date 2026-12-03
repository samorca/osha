from __future__ import annotations

from datetime import datetime, timedelta, timezone
from threading import RLock
from time import monotonic
from typing import Literal, Sequence

from sqlalchemy import JSON, Column, DateTime, Index, MetaData, String, Table, delete, select
from sqlalchemy.dialects.postgresql import insert as postgres_insert
from sqlalchemy.dialects.sqlite import insert as sqlite_insert
from sqlalchemy.engine import Engine

from src.database.connection import get_engine
from src.observability.feed import FEED_ITEM_ADAPTER, FeedItem


_metadata = MetaData()
_records = Table(
    "osha_observability_records",
    _metadata,
    Column("record_id", String(64), primary_key=True),
    Column("environment_id", String(256), nullable=False),
    Column("signal_type", String(16), nullable=False),
    Column("collected_at", DateTime(timezone=True), nullable=False),
    Column("record", JSON, nullable=False),
    Index("osha_observability_lookup_idx", "environment_id", "signal_type", "collected_at"),
)


class ObservabilityRepository:
    """Separate application feeds from the collector/model telemetry input."""

    def __init__(self, environment_id: str, *, engine: Engine | None = None) -> None:
        self.environment_id = environment_id
        self._engine = engine
        self._lock = RLock()
        self._next_prune = 0.0

    @property
    def engine(self) -> Engine:
        return self._engine if self._engine is not None else get_engine()

    def ensure_schema(self) -> None:
        with self.engine.begin() as connection:
            if connection.dialect.name == "postgresql":
                from sqlalchemy import text

                connection.execute(text(
                    "SELECT pg_advisory_xact_lock(hashtext('osha_observability_schema_v1'))"
                ))
            _metadata.create_all(connection)

    def append(self, items: Sequence[FeedItem]) -> None:
        if not items:
            return
        if any(item.environment != self.environment_id for item in items):
            raise ValueError("Observability records must belong to the configured environment.")
        values = [
            {
                "record_id": item.id,
                "environment_id": item.environment,
                "signal_type": item.kind,
                "collected_at": item.timestamp,
                "record": item.model_dump(mode="json", exclude_none=True),
            }
            for item in items
        ]
        with self._lock, self.engine.begin() as connection:
            dialect = connection.dialect.name
            if dialect not in {"postgresql", "sqlite"}:
                raise ValueError(f"Unsupported observability database dialect: {dialect}")
            insert = postgres_insert if dialect == "postgresql" else sqlite_insert
            connection.execute(insert(_records).on_conflict_do_nothing(), values)
            if monotonic() >= self._next_prune:
                connection.execute(delete(_records).where(
                    _records.c.environment_id == self.environment_id,
                    _records.c.collected_at < datetime.now(timezone.utc) - timedelta(days=7),
                ))
                self._next_prune = monotonic() + 3_600

    def list_records(
        self,
        kind: Literal["log", "event", "trace"],
        *,
        since: datetime,
        limit: int,
        offset: int = 0,
    ) -> list[FeedItem]:
        statement = (
            select(_records.c.record)
            .where(
                _records.c.environment_id == self.environment_id,
                _records.c.signal_type == kind,
                _records.c.collected_at >= since,
            )
            .order_by(_records.c.collected_at.desc(), _records.c.record_id)
            .limit(limit)
            .offset(offset)
        )
        with self.engine.connect() as connection:
            return [
                FEED_ITEM_ADAPTER.validate_python(value)
                for value in connection.execute(statement).scalars()
            ]
