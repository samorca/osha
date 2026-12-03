from __future__ import annotations

import logging
from datetime import datetime, timedelta, timezone
from typing import Literal

from pydantic import BaseModel, Field
from sqlalchemy.exc import SQLAlchemyError

from src.api.errors import ServiceUnavailableAPIError
from src.api.schema import APIResponseMetadata, PaginationMetadata
from src.database.config import get_database_config
from src.database.errors import DatabaseConnectionError
from src.database.observability import ObservabilityRepository
from src.observability.feed import FeedItem, request_records


logger = logging.getLogger(__name__)


class ObservabilityFeedResponse(BaseModel):
    items: list[FeedItem]
    pagination: PaginationMetadata
    metadata: APIResponseMetadata = Field(default_factory=APIResponseMetadata)


class ObservabilityService:
    def __init__(self, repository: ObservabilityRepository | None = None) -> None:
        self.repository = (
            repository if repository is not None
            else ObservabilityRepository(get_database_config().environment_id)
        )

    def start(self) -> None:
        self.repository.ensure_schema()

    def record_request(
        self,
        *,
        method: str,
        route: str,
        started_at: datetime,
        duration_ms: float,
        status_code: int,
    ) -> None:
        self.repository.append(request_records(
            environment=self.repository.environment_id,
            method=method,
            route=route,
            started_at=started_at,
            duration_ms=duration_ms,
            status_code=status_code,
        ))

    def list_records(
        self,
        signal: Literal["logs", "events", "traces"],
        *,
        range_minutes: int,
        limit: int,
        offset: int,
    ) -> ObservabilityFeedResponse:
        kind: Literal["log", "event", "trace"]
        if signal == "logs":
            kind = "log"
        elif signal == "events":
            kind = "event"
        else:
            kind = "trace"
        try:
            items = self.repository.list_records(
                kind,
                since=datetime.now(timezone.utc) - timedelta(minutes=range_minutes),
                limit=limit + 1,
                offset=offset,
            )
        except (SQLAlchemyError, DatabaseConnectionError) as exc:
            logger.exception("Live observability query failed", extra={"signal": signal})
            raise ServiceUnavailableAPIError("Live observability storage is unavailable.") from exc
        return ObservabilityFeedResponse(
            items=items[:limit],
            pagination=PaginationMetadata(
                limit=limit,
                offset=offset,
                returned=min(len(items), limit),
                has_more=len(items) > limit,
            ),
        )
