"""
Checkpoint management for the OSHA cloud collector.

Cloud collection is often incremental. Logs, events, metrics, audit records,
inventory pages, and other provider APIs may return cursors, continuation
tokens, timestamps, or other progress markers.

This module provides provider-neutral checkpoint abstractions so collectors
can:

- resume collection after restart
- avoid unnecessarily rescanning old data
- preserve provider pagination cursors
- maintain event/telemetry watermarks
- isolate checkpoints by provider/account/region/collector/stream
- prevent stale checkpoint writers from overwriting newer progress
- support durable checkpoint backends later

The core module includes an asynchronous in-memory implementation useful for
runtime operation and testing. Durable implementations can later use OSHA's
database, object storage, or another persistence layer while implementing the
same CheckpointStore interface.

Checkpoint metadata must not contain provider credentials, passwords,
tokens, private keys, or secret values.
"""

from __future__ import annotations

import asyncio
from abc import ABC, abstractmethod
from collections.abc import Mapping
from dataclasses import dataclass, field, fields, is_dataclass
from datetime import datetime, timezone
from enum import StrEnum
from types import MappingProxyType
from typing import Any
from uuid import UUID

from .models import CloudProvider


# ---------------------------------------------------------------------------
# Generic helpers
# ---------------------------------------------------------------------------

def utc_now() -> datetime:
    """Return the current timezone-aware UTC timestamp."""

    return datetime.now(timezone.utc)


def _require_text(
    name: str,
    value: str,
) -> str:
    """Validate and normalize required text."""

    value = value.strip()

    if not value:
        raise ValueError(
            f"{name} must not be empty"
        )

    return value


def _as_utc(
    name: str,
    value: datetime,
) -> datetime:
    """Normalize a timezone-aware datetime to UTC."""

    if (
        value.tzinfo is None
        or value.utcoffset() is None
    ):
        raise ValueError(
            f"{name} must be timezone-aware"
        )

    return value.astimezone(
        timezone.utc
    )


def _freeze_mapping(
    values: Mapping[str, Any] | None,
) -> Mapping[str, Any]:
    """
    Return an immutable shallow copy of the provided mapping.
    """

    if not values:
        return MappingProxyType({})

    normalized: dict[str, Any] = {}

    for key, value in values.items():
        normalized[
            _require_text(
                "metadata key",
                str(key),
            )
        ] = value

    return MappingProxyType(
        normalized
    )


def _json_value(
    value: Any,
) -> Any:
    """Convert checkpoint structures into JSON-compatible data."""

    if isinstance(value, datetime):
        return value.astimezone(
            timezone.utc
        ).isoformat()

    if isinstance(value, UUID):
        return str(value)

    if isinstance(value, StrEnum):
        return value.value

    if isinstance(value, Mapping):
        return {
            str(key): _json_value(item)
            for key, item in value.items()
        }

    if isinstance(
        value,
        (
            list,
            tuple,
            set,
            frozenset,
        ),
    ):
        return [
            _json_value(item)
            for item in value
        ]

    if is_dataclass(value):
        return {
            item.name: _json_value(
                getattr(
                    value,
                    item.name,
                )
            )
            for item in fields(value)
        }

    return value


# ---------------------------------------------------------------------------
# Exceptions
# ---------------------------------------------------------------------------

class CheckpointError(RuntimeError):
    """Base checkpoint error."""


class CheckpointConflictError(
    CheckpointError
):
    """
    Raised when a stale writer attempts to replace a newer checkpoint.
    """


class CheckpointNotFoundError(
    CheckpointError
):
    """Raised when a required checkpoint does not exist."""


class InvalidCheckpointError(
    CheckpointError
):
    """Raised when checkpoint state is invalid."""


# ---------------------------------------------------------------------------
# Checkpoint kinds
# ---------------------------------------------------------------------------

class CheckpointKind(StrEnum):
    """
    Type of progress represented by a checkpoint.
    """

    CURSOR = "cursor"

    WATERMARK = "watermark"

    CURSOR_AND_WATERMARK = (
        "cursor_and_watermark"
    )

    SEQUENCE = "sequence"

    OFFSET = "offset"

    SNAPSHOT = "snapshot"

    CUSTOM = "custom"


# ---------------------------------------------------------------------------
# Checkpoint lifecycle
# ---------------------------------------------------------------------------

class CheckpointState(StrEnum):
    """Lifecycle state of a checkpoint."""

    ACTIVE = "active"

    COMPLETED = "completed"

    STALE = "stale"

    RESET = "reset"


# ---------------------------------------------------------------------------
# Checkpoint key
# ---------------------------------------------------------------------------

@dataclass(
    frozen=True,
    slots=True,
    kw_only=True,
)
class CheckpointKey:
    """
    Stable identity for one collector checkpoint.

    A checkpoint is scoped by:

        provider
        collector
        stream
        account
        region
        optional partition

    Examples of streams:

        metrics
        logs
        events
        audit
        resources
        network
        storage
        database
    """

    provider: CloudProvider

    collector: str

    stream: str

    account_id: str | None = None

    region: str | None = None

    partition: str | None = None

    def __post_init__(self) -> None:
        object.__setattr__(
            self,
            "collector",
            _require_text(
                "collector",
                self.collector,
            ),
        )

        object.__setattr__(
            self,
            "stream",
            _require_text(
                "stream",
                self.stream,
            ),
        )

        if self.account_id is not None:
            object.__setattr__(
                self,
                "account_id",
                _require_text(
                    "account_id",
                    self.account_id,
                ),
            )

        if self.region is not None:
            object.__setattr__(
                self,
                "region",
                _require_text(
                    "region",
                    self.region,
                ),
            )

        if self.partition is not None:
            object.__setattr__(
                self,
                "partition",
                _require_text(
                    "partition",
                    self.partition,
                ),
            )

    @property
    def canonical(
        self,
    ) -> str:
        """
        Return a deterministic human-readable checkpoint key.
        """

        return "/".join(
            (
                self.provider.value,
                self.account_id
                or "_",
                self.region
                or "_",
                self.collector,
                self.stream,
                self.partition
                or "_",
            )
        )

    def __str__(
        self,
    ) -> str:
        return self.canonical


# ---------------------------------------------------------------------------
# Checkpoint value
# ---------------------------------------------------------------------------

@dataclass(
    frozen=True,
    slots=True,
    kw_only=True,
)
class Checkpoint:
    """
    Immutable collector checkpoint.

    revision is monotonically increased by the checkpoint store.

    cursor is an opaque value supplied by a provider API or collector.

    watermark represents the latest safely committed observation time.

    sequence can represent monotonically increasing event or message
    sequence numbers.

    offset can represent stream positions.

    metadata may contain non-secret provider/collector state.
    """

    key: CheckpointKey

    kind: CheckpointKind

    revision: int = 0

    state: CheckpointState = (
        CheckpointState.ACTIVE
    )

    cursor: str | None = None

    watermark: datetime | None = None

    sequence: int | None = None

    offset: int | None = None

    updated_at: datetime = field(
        default_factory=utc_now
    )

    metadata: Mapping[str, Any] = field(
        default_factory=lambda: MappingProxyType({})
    )

    def __post_init__(self) -> None:
        if self.revision < 0:
            raise ValueError(
                "revision must not be negative"
            )

        if self.cursor is not None:
            object.__setattr__(
                self,
                "cursor",
                _require_text(
                    "cursor",
                    self.cursor,
                ),
            )

        if self.watermark is not None:
            object.__setattr__(
                self,
                "watermark",
                _as_utc(
                    "watermark",
                    self.watermark,
                ),
            )

        if (
            self.sequence is not None
            and self.sequence < 0
        ):
            raise ValueError(
                "sequence must not be negative"
            )

        if (
            self.offset is not None
            and self.offset < 0
        ):
            raise ValueError(
                "offset must not be negative"
            )

        object.__setattr__(
            self,
            "updated_at",
            _as_utc(
                "updated_at",
                self.updated_at,
            ),
        )

        object.__setattr__(
            self,
            "metadata",
            _freeze_mapping(
                self.metadata
            ),
        )

        self._validate_kind()

    def _validate_kind(
        self,
    ) -> None:
        """
        Validate that required state exists for the checkpoint kind.
        """

        if (
            self.kind
            == CheckpointKind.CURSOR
            and self.cursor is None
        ):
            raise InvalidCheckpointError(
                "cursor checkpoint requires "
                "a cursor"
            )

        if (
            self.kind
            == CheckpointKind.WATERMARK
            and self.watermark is None
        ):
            raise InvalidCheckpointError(
                "watermark checkpoint requires "
                "a watermark"
            )

        if (
            self.kind
            == CheckpointKind.CURSOR_AND_WATERMARK
            and (
                self.cursor is None
                or self.watermark is None
            )
        ):
            raise InvalidCheckpointError(
                "cursor_and_watermark checkpoint "
                "requires both cursor and watermark"
            )

        if (
            self.kind
            == CheckpointKind.SEQUENCE
            and self.sequence is None
        ):
            raise InvalidCheckpointError(
                "sequence checkpoint requires "
                "a sequence"
            )

        if (
            self.kind
            == CheckpointKind.OFFSET
            and self.offset is None
        ):
            raise InvalidCheckpointError(
                "offset checkpoint requires "
                "an offset"
            )

    def to_dict(
        self,
    ) -> dict[str, Any]:
        """Return JSON-compatible checkpoint data."""

        return _json_value(
            self
        )


# ---------------------------------------------------------------------------
# Checkpoint update
# ---------------------------------------------------------------------------

@dataclass(
    frozen=True,
    slots=True,
    kw_only=True,
)
class CheckpointUpdate:
    """
    Proposed checkpoint state.

    expected_revision enables optimistic concurrency control.

    When expected_revision is provided, the store must reject the update if
    the persisted revision has changed.
    """

    key: CheckpointKey

    kind: CheckpointKind

    expected_revision: int | None = None

    state: CheckpointState = (
        CheckpointState.ACTIVE
    )

    cursor: str | None = None

    watermark: datetime | None = None

    sequence: int | None = None

    offset: int | None = None

    metadata: Mapping[str, Any] = field(
        default_factory=lambda: MappingProxyType({})
    )

    def __post_init__(self) -> None:
        if (
            self.expected_revision is not None
            and self.expected_revision < 0
        ):
            raise ValueError(
                "expected_revision must not "
                "be negative"
            )

        if self.cursor is not None:
            object.__setattr__(
                self,
                "cursor",
                _require_text(
                    "cursor",
                    self.cursor,
                ),
            )

        if self.watermark is not None:
            object.__setattr__(
                self,
                "watermark",
                _as_utc(
                    "watermark",
                    self.watermark,
                ),
            )

        if (
            self.sequence is not None
            and self.sequence < 0
        ):
            raise ValueError(
                "sequence must not be negative"
            )

        if (
            self.offset is not None
            and self.offset < 0
        ):
            raise ValueError(
                "offset must not be negative"
            )

        object.__setattr__(
            self,
            "metadata",
            _freeze_mapping(
                self.metadata
            ),
        )

        self._validate_kind()

    def _validate_kind(
        self,
    ) -> None:
        if (
            self.kind
            == CheckpointKind.CURSOR
            and self.cursor is None
        ):
            raise InvalidCheckpointError(
                "cursor checkpoint requires cursor"
            )

        if (
            self.kind
            == CheckpointKind.WATERMARK
            and self.watermark is None
        ):
            raise InvalidCheckpointError(
                "watermark checkpoint requires "
                "watermark"
            )

        if (
            self.kind
            == CheckpointKind.CURSOR_AND_WATERMARK
            and (
                self.cursor is None
                or self.watermark is None
            )
        ):
            raise InvalidCheckpointError(
                "cursor_and_watermark checkpoint "
                "requires cursor and watermark"
            )

        if (
            self.kind
            == CheckpointKind.SEQUENCE
            and self.sequence is None
        ):
            raise InvalidCheckpointError(
                "sequence checkpoint requires "
                "sequence"
            )

        if (
            self.kind
            == CheckpointKind.OFFSET
            and self.offset is None
        ):
            raise InvalidCheckpointError(
                "offset checkpoint requires offset"
            )


# ---------------------------------------------------------------------------
# Store interface
# ---------------------------------------------------------------------------

class CheckpointStore(ABC):
    """
    Persistent checkpoint storage abstraction.

    Implementations must provide atomic save semantics for each key.
    """

    @abstractmethod
    async def load(
        self,
        key: CheckpointKey,
    ) -> Checkpoint | None:
        """Load checkpoint or return None."""

        raise NotImplementedError

    @abstractmethod
    async def save(
        self,
        update: CheckpointUpdate,
    ) -> Checkpoint:
        """
        Atomically persist an update and return the resulting checkpoint.
        """

        raise NotImplementedError

    @abstractmethod
    async def delete(
        self,
        key: CheckpointKey,
        *,
        expected_revision: int | None = None,
    ) -> bool:
        """
        Delete a checkpoint.

        Returns True if a checkpoint was deleted.
        """

        raise NotImplementedError

    @abstractmethod
    async def list(
        self,
        *,
        provider: CloudProvider | None = None,
        collector: str | None = None,
        stream: str | None = None,
        account_id: str | None = None,
        region: str | None = None,
    ) -> tuple[Checkpoint, ...]:
        """List checkpoints matching optional filters."""

        raise NotImplementedError

    async def require(
        self,
        key: CheckpointKey,
    ) -> Checkpoint:
        """Load a required checkpoint."""

        checkpoint = await self.load(
            key
        )

        if checkpoint is None:
            raise CheckpointNotFoundError(
                key.canonical
            )

        return checkpoint


# ---------------------------------------------------------------------------
# In-memory checkpoint store
# ---------------------------------------------------------------------------

class InMemoryCheckpointStore(
    CheckpointStore
):
    """
    Concurrent asynchronous in-memory checkpoint store.

    This implementation is useful for:

    - development
    - tests
    - ephemeral collectors
    - runtime scenarios where restart persistence is not required

    It also acts as a reference implementation for future durable stores.
    """

    __slots__ = (
        "_items",
        "_lock",
    )

    def __init__(
        self,
    ) -> None:
        self._items: dict[
            CheckpointKey,
            Checkpoint,
        ] = {}

        self._lock = (
            asyncio.Lock()
        )

    async def load(
        self,
        key: CheckpointKey,
    ) -> Checkpoint | None:
        async with self._lock:
            return self._items.get(
                key
            )

    async def save(
        self,
        update: CheckpointUpdate,
    ) -> Checkpoint:
        async with self._lock:
            existing = self._items.get(
                update.key
            )

            current_revision = (
                existing.revision
                if existing is not None
                else 0
            )

            if (
                update.expected_revision
                is not None
                and update.expected_revision
                != current_revision
            ):
                raise CheckpointConflictError(
                    "checkpoint revision conflict "
                    f"for {update.key.canonical}: "
                    "expected "
                    f"{update.expected_revision}, "
                    "current "
                    f"{current_revision}"
                )

            revision = (
                current_revision + 1
            )

            checkpoint = Checkpoint(
                key=update.key,
                kind=update.kind,
                revision=revision,
                state=update.state,
                cursor=update.cursor,
                watermark=update.watermark,
                sequence=update.sequence,
                offset=update.offset,
                metadata=update.metadata,
                updated_at=utc_now(),
            )

            self._items[
                update.key
            ] = checkpoint

            return checkpoint

    async def delete(
        self,
        key: CheckpointKey,
        *,
        expected_revision: int | None = None,
    ) -> bool:
        async with self._lock:
            existing = self._items.get(
                key
            )

            if existing is None:
                return False

            if (
                expected_revision is not None
                and expected_revision
                != existing.revision
            ):
                raise CheckpointConflictError(
                    "checkpoint revision conflict "
                    f"for {key.canonical}: "
                    "expected "
                    f"{expected_revision}, "
                    "current "
                    f"{existing.revision}"
                )

            del self._items[
                key
            ]

            return True

    async def list(
        self,
        *,
        provider: CloudProvider | None = None,
        collector: str | None = None,
        stream: str | None = None,
        account_id: str | None = None,
        region: str | None = None,
    ) -> tuple[Checkpoint, ...]:
        async with self._lock:
            values = tuple(
                self._items.values()
            )

        return tuple(
            sorted(
                (
                    checkpoint
                    for checkpoint in values
                    if (
                        provider is None
                        or checkpoint.key.provider
                        == provider
                    )
                    and (
                        collector is None
                        or checkpoint.key.collector
                        == collector
                    )
                    and (
                        stream is None
                        or checkpoint.key.stream
                        == stream
                    )
                    and (
                        account_id is None
                        or checkpoint.key.account_id
                        == account_id
                    )
                    and (
                        region is None
                        or checkpoint.key.region
                        == region
                    )
                ),
                key=lambda item: (
                    item.key.canonical
                ),
            )
        )

    async def clear(
        self,
    ) -> int:
        """
        Remove all checkpoints and return how many were removed.
        """

        async with self._lock:
            count = len(
                self._items
            )

            self._items.clear()

            return count


# ---------------------------------------------------------------------------
# Checkpoint manager
# ---------------------------------------------------------------------------

class CheckpointManager:
    """
    High-level checkpoint operations used by collectors.

    The manager reduces repeated store logic inside cloud provider adapters.
    """

    __slots__ = (
        "_store",
    )

    def __init__(
        self,
        store: CheckpointStore,
    ) -> None:
        self._store = store

    @property
    def store(
        self,
    ) -> CheckpointStore:
        """Return the underlying checkpoint store."""

        return self._store

    async def get(
        self,
        key: CheckpointKey,
    ) -> Checkpoint | None:
        """Load current checkpoint."""

        return await self._store.load(
            key
        )

    async def commit_cursor(
        self,
        key: CheckpointKey,
        cursor: str,
        *,
        expected_revision: int | None = None,
        metadata: Mapping[str, Any] | None = None,
    ) -> Checkpoint:
        """Commit an opaque pagination/stream cursor."""

        return await self._store.save(
            CheckpointUpdate(
                key=key,
                kind=CheckpointKind.CURSOR,
                expected_revision=(
                    expected_revision
                ),
                cursor=cursor,
                metadata=(
                    metadata
                    or {}
                ),
            )
        )

    async def commit_watermark(
        self,
        key: CheckpointKey,
        watermark: datetime,
        *,
        expected_revision: int | None = None,
        metadata: Mapping[str, Any] | None = None,
        allow_regression: bool = False,
    ) -> Checkpoint:
        """
        Commit a telemetry/event watermark.

        By default the watermark cannot move backwards.
        """

        existing = await self._store.load(
            key
        )

        normalized = _as_utc(
            "watermark",
            watermark,
        )

        if (
            existing is not None
            and existing.watermark is not None
            and normalized
            < existing.watermark
            and not allow_regression
        ):
            raise CheckpointConflictError(
                "watermark regression rejected "
                f"for {key.canonical}: "
                f"{normalized.isoformat()} < "
                f"{existing.watermark.isoformat()}"
            )

        revision = (
            expected_revision
        )

        if (
            revision is None
            and existing is not None
        ):
            revision = (
                existing.revision
            )

        return await self._store.save(
            CheckpointUpdate(
                key=key,
                kind=CheckpointKind.WATERMARK,
                expected_revision=revision,
                watermark=normalized,
                metadata=(
                    metadata
                    or {}
                ),
            )
        )

    async def commit_cursor_and_watermark(
        self,
        key: CheckpointKey,
        *,
        cursor: str,
        watermark: datetime,
        expected_revision: int | None = None,
        metadata: Mapping[str, Any] | None = None,
        allow_regression: bool = False,
    ) -> Checkpoint:
        """
        Atomically commit cursor and watermark progress.
        """

        existing = await self._store.load(
            key
        )

        normalized = _as_utc(
            "watermark",
            watermark,
        )

        if (
            existing is not None
            and existing.watermark is not None
            and normalized
            < existing.watermark
            and not allow_regression
        ):
            raise CheckpointConflictError(
                "watermark regression rejected "
                f"for {key.canonical}"
            )

        revision = (
            expected_revision
        )

        if (
            revision is None
            and existing is not None
        ):
            revision = (
                existing.revision
            )

        return await self._store.save(
            CheckpointUpdate(
                key=key,
                kind=(
                    CheckpointKind.CURSOR_AND_WATERMARK
                ),
                expected_revision=revision,
                cursor=cursor,
                watermark=normalized,
                metadata=(
                    metadata
                    or {}
                ),
            )
        )

    async def commit_sequence(
        self,
        key: CheckpointKey,
        sequence: int,
        *,
        expected_revision: int | None = None,
        metadata: Mapping[str, Any] | None = None,
        allow_regression: bool = False,
    ) -> Checkpoint:
        """
        Commit an event/message sequence number.
        """

        if sequence < 0:
            raise ValueError(
                "sequence must not be negative"
            )

        existing = await self._store.load(
            key
        )

        if (
            existing is not None
            and existing.sequence is not None
            and sequence
            < existing.sequence
            and not allow_regression
        ):
            raise CheckpointConflictError(
                "sequence regression rejected "
                f"for {key.canonical}: "
                f"{sequence} < "
                f"{existing.sequence}"
            )

        revision = (
            expected_revision
        )

        if (
            revision is None
            and existing is not None
        ):
            revision = (
                existing.revision
            )

        return await self._store.save(
            CheckpointUpdate(
                key=key,
                kind=CheckpointKind.SEQUENCE,
                expected_revision=revision,
                sequence=sequence,
                metadata=(
                    metadata
                    or {}
                ),
            )
        )

    async def commit_offset(
        self,
        key: CheckpointKey,
        offset: int,
        *,
        expected_revision: int | None = None,
        metadata: Mapping[str, Any] | None = None,
        allow_regression: bool = False,
    ) -> Checkpoint:
        """
        Commit a stream offset.
        """

        if offset < 0:
            raise ValueError(
                "offset must not be negative"
            )

        existing = await self._store.load(
            key
        )

        if (
            existing is not None
            and existing.offset is not None
            and offset
            < existing.offset
            and not allow_regression
        ):
            raise CheckpointConflictError(
                "offset regression rejected "
                f"for {key.canonical}: "
                f"{offset} < "
                f"{existing.offset}"
            )

        revision = (
            expected_revision
        )

        if (
            revision is None
            and existing is not None
        ):
            revision = (
                existing.revision
            )

        return await self._store.save(
            CheckpointUpdate(
                key=key,
                kind=CheckpointKind.OFFSET,
                expected_revision=revision,
                offset=offset,
                metadata=(
                    metadata
                    or {}
                ),
            )
        )

    async def complete(
        self,
        key: CheckpointKey,
        *,
        expected_revision: int | None = None,
    ) -> Checkpoint:
        """
        Mark an existing checkpoint as completed without discarding progress.
        """

        existing = await self._store.require(
            key
        )

        revision = (
            expected_revision
            if expected_revision is not None
            else existing.revision
        )

        return await self._store.save(
            CheckpointUpdate(
                key=key,
                kind=existing.kind,
                expected_revision=revision,
                state=CheckpointState.COMPLETED,
                cursor=existing.cursor,
                watermark=existing.watermark,
                sequence=existing.sequence,
                offset=existing.offset,
                metadata=existing.metadata,
            )
        )

    async def reset(
        self,
        key: CheckpointKey,
        *,
        expected_revision: int | None = None,
    ) -> bool:
        """
        Remove checkpoint progress.

        This should be used intentionally because a reset may cause a
        collector to replay historical data.
        """

        return await self._store.delete(
            key,
            expected_revision=(
                expected_revision
            ),
        )


# ---------------------------------------------------------------------------
# Public API
# ---------------------------------------------------------------------------

__all__ = [
    "Checkpoint",
    "CheckpointConflictError",
    "CheckpointError",
    "CheckpointKey",
    "CheckpointKind",
    "CheckpointManager",
    "CheckpointNotFoundError",
    "CheckpointState",
    "CheckpointStore",
    "CheckpointUpdate",
    "InMemoryCheckpointStore",
    "InvalidCheckpointError",
    "utc_now",
]
