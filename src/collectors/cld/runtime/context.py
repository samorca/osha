"""
Execution context for the OSHA multi-cloud runtime.

RuntimeContext carries execution-level state shared by scheduling,
collection, normalization, and telemetry stages.

Responsibilities:

- identify the runtime execution
- record the runtime start time
- enforce an optional absolute deadline
- provide cooperative cancellation
- calculate remaining execution budget
- cap child operation timeouts against the overall deadline
- expose immutable execution attributes

Cancellation is cooperative.

Long-running runtime stages should call:

    context.check()

before beginning expensive work and between bounded operations.

The executor additionally converts remaining_seconds into asyncio timeout
budgets so provider operations cannot continue beyond the overall runtime
deadline.
"""

from __future__ import annotations

import asyncio
from collections.abc import Mapping
from dataclasses import dataclass, field
from datetime import (
    datetime,
    timedelta,
    timezone,
)
from types import MappingProxyType
from typing import Any

from .errors import (
    RuntimeCancelled,
    RuntimeDeadlineExceeded,
)


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def utc_now() -> datetime:
    """Return timezone-aware current UTC time."""

    return datetime.now(
        timezone.utc
    )


def _as_utc(
    name: str,
    value: datetime,
) -> datetime:
    """Validate and normalize a datetime to UTC."""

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
    """Return immutable shallow mapping."""

    return MappingProxyType(
        dict(
            values
            or {}
        )
    )


# ---------------------------------------------------------------------------
# Runtime context
# ---------------------------------------------------------------------------

@dataclass(
    slots=True,
    kw_only=True,
)
class RuntimeContext:
    """
    Mutable lifecycle context shared by runtime stages.

    The context itself is intentionally small. Provider credentials, SDK
    clients, raw provider responses, and provider-specific state do not
    belong here.
    """

    run_id: str

    started_at: datetime = field(
        default_factory=utc_now
    )

    deadline: datetime | None = None

    attributes: Mapping[str, Any] = field(
        default_factory=lambda: MappingProxyType({})
    )

    _cancelled: asyncio.Event = field(
        default_factory=asyncio.Event,
        init=False,
        repr=False,
    )

    _cancel_reason: str | None = field(
        default=None,
        init=False,
        repr=False,
    )

    def __post_init__(self) -> None:
        run_id = self.run_id.strip()

        if not run_id:
            raise ValueError(
                "run_id must not be empty"
            )

        self.run_id = run_id

        self.started_at = _as_utc(
            "started_at",
            self.started_at,
        )

        if self.deadline is not None:
            self.deadline = _as_utc(
                "deadline",
                self.deadline,
            )

            if (
                self.deadline
                < self.started_at
            ):
                raise ValueError(
                    "deadline must not precede started_at"
                )

        self.attributes = (
            _freeze_mapping(
                self.attributes
            )
        )

    # ------------------------------------------------------------------
    # Construction
    # ------------------------------------------------------------------

    @classmethod
    def with_timeout(
        cls,
        run_id: str,
        timeout_seconds: float,
        *,
        attributes: Mapping[
            str,
            Any
        ] | None = None,
    ) -> "RuntimeContext":
        """Create context with an overall execution deadline."""

        if timeout_seconds <= 0:
            raise ValueError(
                "timeout_seconds must be positive"
            )

        started_at = utc_now()

        return cls(
            run_id=run_id,
            started_at=started_at,
            deadline=(
                started_at
                + timedelta(
                    seconds=float(
                        timeout_seconds
                    )
                )
            ),
            attributes=(
                attributes
                or {}
            ),
        )

    # ------------------------------------------------------------------
    # Cancellation
    # ------------------------------------------------------------------

    @property
    def cancelled(
        self,
    ) -> bool:
        """Return whether cancellation has been requested."""

        return self._cancelled.is_set()

    @property
    def cancel_reason(
        self,
    ) -> str | None:
        """Return safe cancellation reason."""

        return self._cancel_reason

    def cancel(
        self,
        reason: str | None = None,
    ) -> None:
        """Request cooperative cancellation."""

        if reason is not None:
            normalized = " ".join(
                reason.split()
            ).strip()

            if normalized:
                self._cancel_reason = (
                    normalized[
                        :1024
                    ]
                )

        self._cancelled.set()

    async def wait_cancelled(
        self,
    ) -> None:
        """Wait until cancellation is requested."""

        await self._cancelled.wait()

    # ------------------------------------------------------------------
    # Deadline
    # ------------------------------------------------------------------

    @property
    def has_deadline(
        self,
    ) -> bool:
        """Return whether an overall deadline is configured."""

        return (
            self.deadline is not None
        )

    @property
    def remaining_seconds(
        self,
    ) -> float | None:
        """Return remaining runtime budget."""

        if self.deadline is None:
            return None

        return max(
            0.0,
            (
                self.deadline
                - utc_now()
            ).total_seconds(),
        )

    @property
    def elapsed_seconds(
        self,
    ) -> float:
        """Return runtime elapsed time."""

        return max(
            0.0,
            (
                utc_now()
                - self.started_at
            ).total_seconds(),
        )

    @property
    def deadline_exceeded(
        self,
    ) -> bool:
        """Return whether overall deadline has expired."""

        remaining = (
            self.remaining_seconds
        )

        return (
            remaining is not None
            and remaining <= 0
        )

    def timeout_for(
        self,
        requested_seconds: float | None,
        *,
        minimum_seconds: float = 0.001,
    ) -> float | None:
        """
        Limit a child timeout to remaining runtime budget.

        Examples:

            no runtime deadline + requested 30s
                -> 30s

            12s runtime remaining + requested 30s
                -> 12s

            12s runtime remaining + no child timeout
                -> 12s

            no runtime deadline + no child timeout
                -> None
        """

        if (
            requested_seconds is not None
            and requested_seconds <= 0
        ):
            raise ValueError(
                "requested_seconds must be positive"
            )

        if minimum_seconds <= 0:
            raise ValueError(
                "minimum_seconds must be positive"
            )

        remaining = (
            self.remaining_seconds
        )

        if remaining is None:
            return requested_seconds

        if remaining <= 0:
            raise RuntimeDeadlineExceeded(
                f"runtime {self.run_id!r} "
                "deadline exceeded"
            )

        timeout = (
            min(
                requested_seconds,
                remaining,
            )
            if requested_seconds
            is not None
            else remaining
        )

        if timeout < minimum_seconds:
            raise RuntimeDeadlineExceeded(
                f"runtime {self.run_id!r} "
                "has insufficient remaining execution time"
            )

        return timeout

    # ------------------------------------------------------------------
    # Enforcement
    # ------------------------------------------------------------------

    def check(
        self,
    ) -> None:
        """Raise when runtime was cancelled or deadline expired."""

        if self.cancelled:
            message = (
                f"runtime {self.run_id!r} cancelled"
            )

            if self._cancel_reason:
                message += (
                    ": "
                    + self._cancel_reason
                )

            raise RuntimeCancelled(
                message
            )

        if self.deadline_exceeded:
            raise RuntimeDeadlineExceeded(
                f"runtime {self.run_id!r} "
                "deadline exceeded"
            )

    async def checkpoint(
        self,
    ) -> None:
        """
        Cooperative async checkpoint.

        The zero-duration sleep gives the event loop a chance to process
        cancellation and other scheduled tasks.
        """

        self.check()

        await asyncio.sleep(
            0
        )

        self.check()

    # ------------------------------------------------------------------
    # Inspection
    # ------------------------------------------------------------------

    def summary(
        self,
    ) -> dict[str, Any]:
        """Return safe runtime-context summary."""

        return {
            "run_id": self.run_id,
            "started_at": (
                self.started_at.isoformat()
            ),
            "deadline": (
                self.deadline.isoformat()
                if self.deadline
                else None
            ),
            "elapsed_seconds": (
                self.elapsed_seconds
            ),
            "remaining_seconds": (
                self.remaining_seconds
            ),
            "cancelled": (
                self.cancelled
            ),
            "cancel_reason": (
                self.cancel_reason
            ),
            "deadline_exceeded": (
                self.deadline_exceeded
            ),
        }


# ---------------------------------------------------------------------------
# Public API
# ---------------------------------------------------------------------------

__all__ = [
    "RuntimeContext",
    "utc_now",
]
