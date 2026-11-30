"""
Rate limiting and throttling primitives for the OSHA cloud collector.

Cloud providers expose API limits that vary by provider, service, account,
region, endpoint, and operation.

This module provides provider-neutral asynchronous rate control for collector
and provider implementations.

Features:

- asynchronous token-bucket rate limiting
- burst allowance
- weighted operations
- per-provider/per-service limiter registry
- concurrency limiting
- provider Retry-After handling
- adaptive penalty/backoff after throttling
- jittered waiting
- configurable acquisition timeouts
- runtime statistics
- safe dynamic rate updates
- cancellation-safe waiting

The module intentionally contains no cloud-provider-specific SDK logic.
Provider adapters interpret provider responses and report throttling to these
rate-control objects.
"""

from __future__ import annotations

import asyncio
import random
import time
from collections.abc import Mapping
from contextlib import asynccontextmanager
from dataclasses import dataclass, field
from datetime import datetime, timezone
from enum import StrEnum
from types import MappingProxyType
from typing import Any, AsyncIterator

from .models import CloudProvider


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def utc_now() -> datetime:
    """Return timezone-aware UTC time."""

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


def _require_positive(
    name: str,
    value: float,
) -> float:
    """Require a positive numeric value."""

    if value <= 0:
        raise ValueError(
            f"{name} must be greater than zero"
        )

    return value


def _freeze_mapping(
    values: Mapping[str, Any] | None,
) -> Mapping[str, Any]:
    """Create an immutable shallow metadata mapping."""

    if not values:
        return MappingProxyType({})

    return MappingProxyType(
        dict(values)
    )


# ---------------------------------------------------------------------------
# Exceptions
# ---------------------------------------------------------------------------

class RateLimitError(RuntimeError):
    """Base exception for rate-control failures."""


class RateLimitTimeoutError(
    RateLimitError
):
    """
    Raised when permission cannot be acquired before the caller's timeout.
    """


class RateLimitConfigurationError(
    RateLimitError
):
    """Raised for invalid limiter configuration."""


class DuplicateRateLimiterError(
    RateLimitError
):
    """Raised when a limiter key is already registered."""


class RateLimiterNotFoundError(
    RateLimitError
):
    """Raised when a requested limiter does not exist."""


# ---------------------------------------------------------------------------
# Limiter operating state
# ---------------------------------------------------------------------------

class RateLimiterState(StrEnum):
    """Current operational state of a rate limiter."""

    NORMAL = "normal"

    CONSTRAINED = "constrained"

    THROTTLED = "throttled"

    DISABLED = "disabled"


# ---------------------------------------------------------------------------
# Rate limiter identity
# ---------------------------------------------------------------------------

@dataclass(
    frozen=True,
    slots=True,
    kw_only=True,
)
class RateLimitKey:
    """
    Identity of one rate-control domain.

    This allows OSHA to maintain independent limits for cases such as:

        OpenStack / Nova / RegionOne
        OpenStack / Neutron / RegionOne
        AWS / EC2 / us-east-1
        AWS / CloudWatch / us-east-1
        Azure / Monitor / subscription-x
    """

    provider: CloudProvider

    service: str

    account_id: str | None = None

    region: str | None = None

    operation: str | None = None

    def __post_init__(self) -> None:
        object.__setattr__(
            self,
            "service",
            _require_text(
                "service",
                self.service,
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

        if self.operation is not None:
            object.__setattr__(
                self,
                "operation",
                _require_text(
                    "operation",
                    self.operation,
                ),
            )

    @property
    def canonical(
        self,
    ) -> str:
        """Return deterministic limiter identity."""

        return "/".join(
            (
                self.provider.value,
                self.account_id or "_",
                self.region or "_",
                self.service,
                self.operation or "_",
            )
        )

    def __str__(
        self,
    ) -> str:
        return self.canonical


# ---------------------------------------------------------------------------
# Rate configuration
# ---------------------------------------------------------------------------

@dataclass(
    frozen=True,
    slots=True,
    kw_only=True,
)
class RateLimitConfig:
    """
    Token-bucket and concurrency configuration.

    rate_per_second:
        Number of tokens generated each second.

    burst:
        Maximum tokens that can accumulate.

    max_concurrency:
        Maximum number of operations concurrently using the limiter.

    acquire_timeout_seconds:
        Default maximum wait for rate/concurrency permission.

    jitter_ratio:
        Random variation applied to calculated waits to avoid many workers
        waking at exactly the same instant.

    throttle_backoff_seconds:
        Initial adaptive backoff after a provider reports throttling.

    maximum_throttle_backoff_seconds:
        Upper bound on internally generated throttle backoff.

    throttle_multiplier:
        Multiplier applied for consecutive throttle reports.
    """

    rate_per_second: float

    burst: float = 1.0

    max_concurrency: int = 8

    acquire_timeout_seconds: float = 60.0

    jitter_ratio: float = 0.10

    throttle_backoff_seconds: float = 1.0

    maximum_throttle_backoff_seconds: float = 60.0

    throttle_multiplier: float = 2.0

    def __post_init__(self) -> None:
        _require_positive(
            "rate_per_second",
            self.rate_per_second,
        )

        _require_positive(
            "burst",
            self.burst,
        )

        if self.max_concurrency <= 0:
            raise ValueError(
                "max_concurrency must be greater "
                "than zero"
            )

        _require_positive(
            "acquire_timeout_seconds",
            self.acquire_timeout_seconds,
        )

        if not 0.0 <= self.jitter_ratio <= 1.0:
            raise ValueError(
                "jitter_ratio must be between "
                "0.0 and 1.0"
            )

        if self.throttle_backoff_seconds < 0:
            raise ValueError(
                "throttle_backoff_seconds must not "
                "be negative"
            )

        _require_positive(
            "maximum_throttle_backoff_seconds",
            self.maximum_throttle_backoff_seconds,
        )

        if (
            self.maximum_throttle_backoff_seconds
            < self.throttle_backoff_seconds
        ):
            raise ValueError(
                "maximum_throttle_backoff_seconds "
                "must not be less than "
                "throttle_backoff_seconds"
            )

        if self.throttle_multiplier < 1.0:
            raise ValueError(
                "throttle_multiplier must be "
                "at least 1.0"
            )


# ---------------------------------------------------------------------------
# Permit
# ---------------------------------------------------------------------------

@dataclass(
    frozen=True,
    slots=True,
    kw_only=True,
)
class RateLimitPermit:
    """
    Information about an acquired rate-limit permit.
    """

    key: RateLimitKey

    cost: float

    acquired_at: datetime

    waited_seconds: float


# ---------------------------------------------------------------------------
# Statistics
# ---------------------------------------------------------------------------

@dataclass(
    slots=True,
)
class RateLimitStatistics:
    """Mutable runtime statistics for a limiter."""

    acquisitions: int = 0

    total_tokens_acquired: float = 0.0

    total_wait_seconds: float = 0.0

    maximum_wait_seconds: float = 0.0

    timeouts: int = 0

    throttle_events: int = 0

    successful_operations: int = 0

    failed_operations: int = 0

    last_acquired_at: datetime | None = None

    last_throttled_at: datetime | None = None

    last_wait_seconds: float = 0.0

    def snapshot(
        self,
    ) -> dict[str, Any]:
        """Return JSON-friendly limiter statistics."""

        average_wait = 0.0

        if self.acquisitions:
            average_wait = (
                self.total_wait_seconds
                / self.acquisitions
            )

        return {
            "acquisitions": (
                self.acquisitions
            ),
            "total_tokens_acquired": (
                self.total_tokens_acquired
            ),
            "total_wait_seconds": (
                self.total_wait_seconds
            ),
            "average_wait_seconds": (
                average_wait
            ),
            "maximum_wait_seconds": (
                self.maximum_wait_seconds
            ),
            "last_wait_seconds": (
                self.last_wait_seconds
            ),
            "timeouts": (
                self.timeouts
            ),
            "throttle_events": (
                self.throttle_events
            ),
            "successful_operations": (
                self.successful_operations
            ),
            "failed_operations": (
                self.failed_operations
            ),
            "last_acquired_at": (
                self.last_acquired_at.isoformat()
                if self.last_acquired_at
                else None
            ),
            "last_throttled_at": (
                self.last_throttled_at.isoformat()
                if self.last_throttled_at
                else None
            ),
        }


# ---------------------------------------------------------------------------
# Token bucket limiter
# ---------------------------------------------------------------------------

class AsyncRateLimiter:
    """
    Asynchronous token-bucket rate limiter with concurrency control.

    Tokens refill continuously according to rate_per_second.

    A provider adapter typically uses:

        async with limiter.limit():
            await provider_api_call()

    Weighted calls may request more than one token:

        async with limiter.limit(cost=5):
            await expensive_provider_operation()
    """

    __slots__ = (
        "_key",
        "_config",
        "_tokens",
        "_last_refill",
        "_lock",
        "_concurrency",
        "_state",
        "_disabled",
        "_throttle_until",
        "_consecutive_throttles",
        "_statistics",
        "_metadata",
    )

    def __init__(
        self,
        key: RateLimitKey,
        config: RateLimitConfig,
        *,
        metadata: Mapping[str, Any] | None = None,
    ) -> None:
        self._key = key

        self._config = config

        self._tokens = (
            config.burst
        )

        self._last_refill = (
            time.monotonic()
        )

        self._lock = (
            asyncio.Lock()
        )

        self._concurrency = (
            asyncio.Semaphore(
                config.max_concurrency
            )
        )

        self._state = (
            RateLimiterState.NORMAL
        )

        self._disabled = False

        self._throttle_until = 0.0

        self._consecutive_throttles = 0

        self._statistics = (
            RateLimitStatistics()
        )

        self._metadata = (
            _freeze_mapping(
                metadata
            )
        )

    @property
    def key(
        self,
    ) -> RateLimitKey:
        """Return limiter identity."""

        return self._key

    @property
    def config(
        self,
    ) -> RateLimitConfig:
        """Return current configuration."""

        return self._config

    @property
    def state(
        self,
    ) -> RateLimiterState:
        """Return current limiter state."""

        if self._disabled:
            return RateLimiterState.DISABLED

        if (
            time.monotonic()
            < self._throttle_until
        ):
            return RateLimiterState.THROTTLED

        return self._state

    @property
    def metadata(
        self,
    ) -> Mapping[str, Any]:
        """Return limiter metadata."""

        return self._metadata

    @property
    def statistics(
        self,
    ) -> dict[str, Any]:
        """Return a statistics snapshot."""

        return self._statistics.snapshot()

    # ------------------------------------------------------------------
    # Enable / disable
    # ------------------------------------------------------------------

    def disable(
        self,
    ) -> None:
        """
        Disable rate waiting.

        A disabled limiter allows callers through immediately except for
        concurrency control.
        """

        self._disabled = True

        self._state = (
            RateLimiterState.DISABLED
        )

    def enable(
        self,
    ) -> None:
        """Re-enable rate limiting."""

        self._disabled = False

        self._state = (
            RateLimiterState.NORMAL
        )

    # ------------------------------------------------------------------
    # Acquire
    # ------------------------------------------------------------------

    async def acquire(
        self,
        *,
        cost: float = 1.0,
        timeout_seconds: float | None = None,
    ) -> RateLimitPermit:
        """
        Wait until the operation is permitted.

        cost represents the number of tokens consumed.
        """

        _require_positive(
            "cost",
            cost,
        )

        if (
            cost
            > self._config.burst
        ):
            raise RateLimitConfigurationError(
                f"requested cost {cost} exceeds "
                f"limiter burst capacity "
                f"{self._config.burst}"
            )

        timeout = (
            timeout_seconds
            if timeout_seconds is not None
            else (
                self._config.acquire_timeout_seconds
            )
        )

        _require_positive(
            "timeout_seconds",
            timeout,
        )

        started = (
            time.monotonic()
        )

        try:
            async with asyncio.timeout(
                timeout
            ):
                await self._wait_for_tokens(
                    cost
                )

        except TimeoutError as exc:
            self._statistics.timeouts += 1

            raise RateLimitTimeoutError(
                "rate-limit acquisition timed "
                f"out for {self._key.canonical}"
            ) from exc

        finished = (
            time.monotonic()
        )

        waited = max(
            0.0,
            finished - started,
        )

        now = utc_now()

        stats = self._statistics

        stats.acquisitions += 1

        stats.total_tokens_acquired += (
            cost
        )

        stats.total_wait_seconds += (
            waited
        )

        stats.last_wait_seconds = (
            waited
        )

        stats.maximum_wait_seconds = max(
            stats.maximum_wait_seconds,
            waited,
        )

        stats.last_acquired_at = now

        return RateLimitPermit(
            key=self._key,
            cost=cost,
            acquired_at=now,
            waited_seconds=waited,
        )

    async def _wait_for_tokens(
        self,
        cost: float,
    ) -> None:
        """Wait until sufficient tokens are available."""

        while True:
            if self._disabled:
                return

            wait_seconds = 0.0

            async with self._lock:
                now = (
                    time.monotonic()
                )

                self._refill_locked(
                    now
                )

                throttle_wait = max(
                    0.0,
                    self._throttle_until
                    - now,
                )

                if throttle_wait > 0:
                    self._state = (
                        RateLimiterState.THROTTLED
                    )

                    wait_seconds = (
                        throttle_wait
                    )

                elif (
                    self._tokens
                    >= cost
                ):
                    self._tokens -= (
                        cost
                    )

                    self._state = (
                        RateLimiterState.NORMAL
                    )

                    return

                else:
                    self._state = (
                        RateLimiterState.CONSTRAINED
                    )

                    missing = (
                        cost
                        - self._tokens
                    )

                    wait_seconds = (
                        missing
                        / self._config.rate_per_second
                    )

            await asyncio.sleep(
                self._apply_jitter(
                    wait_seconds
                )
            )

    def _refill_locked(
        self,
        now: float,
    ) -> None:
        """
        Refill available tokens.

        Caller must hold _lock.
        """

        elapsed = max(
            0.0,
            now - self._last_refill,
        )

        if elapsed <= 0:
            return

        self._tokens = min(
            self._config.burst,
            (
                self._tokens
                + (
                    elapsed
                    * self._config.rate_per_second
                )
            ),
        )

        self._last_refill = now

    def _apply_jitter(
        self,
        delay: float,
    ) -> float:
        """Apply positive/negative jitter to a wait."""

        if (
            delay <= 0
            or self._config.jitter_ratio <= 0
        ):
            return max(
                0.0,
                delay,
            )

        variation = (
            delay
            * self._config.jitter_ratio
        )

        return max(
            0.0,
            random.uniform(
                max(
                    0.0,
                    delay - variation,
                ),
                delay + variation,
            ),
        )

    # ------------------------------------------------------------------
    # Provider throttling
    # ------------------------------------------------------------------

    async def report_throttled(
        self,
        *,
        retry_after_seconds: float | None = None,
    ) -> float:
        """
        Report that a provider rejected an operation due to throttling.

        If retry_after_seconds is supplied by the provider adapter, that
        delay is honored.

        Otherwise adaptive exponential backoff is calculated.

        Returns the delay that was applied.
        """

        if (
            retry_after_seconds is not None
            and retry_after_seconds < 0
        ):
            raise ValueError(
                "retry_after_seconds must not "
                "be negative"
            )

        async with self._lock:
            self._consecutive_throttles += 1

            if retry_after_seconds is None:
                delay = (
                    self._config.throttle_backoff_seconds
                    * (
                        self._config.throttle_multiplier
                        ** (
                            self._consecutive_throttles
                            - 1
                        )
                    )
                )

                delay = min(
                    delay,
                    self._config.maximum_throttle_backoff_seconds,
                )

            else:
                delay = min(
                    retry_after_seconds,
                    self._config.maximum_throttle_backoff_seconds,
                )

            now = time.monotonic()

            self._throttle_until = max(
                self._throttle_until,
                now + delay,
            )

            self._state = (
                RateLimiterState.THROTTLED
            )

            # Empty the current bucket so a large accumulated burst doesn't
            # immediately hit a provider again when the penalty expires.
            self._tokens = 0.0

            self._last_refill = now

        stats = self._statistics

        stats.throttle_events += 1

        stats.last_throttled_at = (
            utc_now()
        )

        return delay

    async def report_success(
        self,
    ) -> None:
        """
        Report a successful provider request.

        This clears consecutive throttle escalation once the server is
        responding normally again.
        """

        async with self._lock:
            self._consecutive_throttles = 0

            if (
                time.monotonic()
                >= self._throttle_until
                and not self._disabled
            ):
                self._state = (
                    RateLimiterState.NORMAL
                )

        self._statistics.successful_operations += 1

    def report_failure(
        self,
    ) -> None:
        """
        Record a non-throttling provider failure.

        Ordinary provider failures do not automatically alter the token rate.
        """

        self._statistics.failed_operations += 1

    # ------------------------------------------------------------------
    # Dynamic configuration
    # ------------------------------------------------------------------

    async def update_rate(
        self,
        *,
        rate_per_second: float | None = None,
        burst: float | None = None,
    ) -> None:
        """
        Dynamically update token-bucket rate settings.

        Concurrency configuration is intentionally not modified here because
        asyncio.Semaphore replacement while requests are active can produce
        surprising behavior.
        """

        new_rate = (
            rate_per_second
            if rate_per_second is not None
            else self._config.rate_per_second
        )

        new_burst = (
            burst
            if burst is not None
            else self._config.burst
        )

        _require_positive(
            "rate_per_second",
            new_rate,
        )

        _require_positive(
            "burst",
            new_burst,
        )

        async with self._lock:
            now = (
                time.monotonic()
            )

            self._refill_locked(
                now
            )

            self._config = (
                RateLimitConfig(
                    rate_per_second=new_rate,
                    burst=new_burst,
                    max_concurrency=(
                        self._config.max_concurrency
                    ),
                    acquire_timeout_seconds=(
                        self._config.acquire_timeout_seconds
                    ),
                    jitter_ratio=(
                        self._config.jitter_ratio
                    ),
                    throttle_backoff_seconds=(
                        self._config.throttle_backoff_seconds
                    ),
                    maximum_throttle_backoff_seconds=(
                        self._config.maximum_throttle_backoff_seconds
                    ),
                    throttle_multiplier=(
                        self._config.throttle_multiplier
                    ),
                )
            )

            self._tokens = min(
                self._tokens,
                new_burst,
            )

    # ------------------------------------------------------------------
    # Context manager
    # ------------------------------------------------------------------

    @asynccontextmanager
    async def limit(
        self,
        *,
        cost: float = 1.0,
        timeout_seconds: float | None = None,
    ) -> AsyncIterator"""
        Acquire rate and concurrency permission for an operation.

        Example:

            async with limiter.limit():
                await api_call()

        The concurrency permit is always released even when the provider
        operation raises an exception.
        """

        timeout = (
            timeout_seconds
            if timeout_seconds is not None
            else (
                self._config.acquire_timeout_seconds
            )
        )

        _require_positive(
            "timeout_seconds",
            timeout,
        )

        concurrency_acquired = False

        started = (
            time.monotonic()
        )

        try:
            async with asyncio.timeout(
                timeout
            ):
                await self._concurrency.acquire()

            concurrency_acquired = True

        except TimeoutError as exc:
            self._statistics.timeouts += 1

            raise RateLimitTimeoutError(
                "concurrency acquisition timed "
                f"out for {self._key.canonical}"
            ) from exc

        try:
            elapsed = (
                time.monotonic()
                - started
            )

            remaining = max(
                0.001,
                timeout - elapsed,
            )

            permit = await self.acquire(
                cost=cost,
                timeout_seconds=remaining,
            )

            yield permit

        finally:
            if concurrency_acquired:
                self._concurrency.release()

    # ------------------------------------------------------------------
    # Diagnostics
    # ------------------------------------------------------------------

    async def describe(
        self,
    ) -> dict[str, Any]:
        """Return diagnostic state."""

        async with self._lock:
            now = time.monotonic()

            self._refill_locked(
                now
            )

            throttle_remaining = max(
                0.0,
                self._throttle_until
                - now,
            )

            tokens = self._tokens

        return {
            "key": self._key.canonical,
            "provider": self._key.provider.value,
            "service": self._key.service,
            "account_id": (
                self._key.account_id
            ),
            "region": (
                self._key.region
            ),
            "operation": (
                self._key.operation
            ),
            "state": self.state.value,
            "rate_per_second": (
                self._config.rate_per_second
            ),
            "burst": (
                self._config.burst
            ),
            "available_tokens": tokens,
            "max_concurrency": (
                self._config.max_concurrency
            ),
            "throttle_remaining_seconds": (
                throttle_remaining
            ),
            "consecutive_throttles": (
                self._consecutive_throttles
            ),
            "metadata": dict(
                self._metadata
            ),
            "statistics": (
                self._statistics.snapshot()
            ),
        }


# ---------------------------------------------------------------------------
# Limiter registry
# ---------------------------------------------------------------------------

class RateLimiterRegistry:
    """
    Registry of rate limiters used by cloud provider adapters.

    Providers can maintain independent limiter domains for individual APIs,
    services, regions, accounts, or operations.
    """

    __slots__ = (
        "_limiters",
        "_lock",
    )

    def __init__(
        self,
    ) -> None:
        self._limiters: dict[
            RateLimitKey,
            AsyncRateLimiter,
        ] = {}

        self._lock = (
            asyncio.Lock()
        )

    async def register(
        self,
        key: RateLimitKey,
        config: RateLimitConfig,
        *,
        metadata: Mapping[str, Any] | None = None,
        replace: bool = False,
    ) -> AsyncRateLimiter:
        """Register a rate limiter."""

        async with self._lock:
            if (
                key in self._limiters
                and not replace
            ):
                raise DuplicateRateLimiterError(
                    f"rate limiter already "
                    f"registered: {key.canonical}"
                )

            limiter = AsyncRateLimiter(
                key,
                config,
                metadata=metadata,
            )

            self._limiters[
                key
            ] = limiter

            return limiter

    async def get(
        self,
        key: RateLimitKey,
    ) -> AsyncRateLimiter | None:
        """Return limiter or None."""

        async with self._lock:
            return self._limiters.get(
                key
            )

    async def require(
        self,
        key: RateLimitKey,
    ) -> AsyncRateLimiter:
        """Return a required limiter."""

        limiter = await self.get(
            key
        )

        if limiter is None:
            raise RateLimiterNotFoundError(
                key.canonical
            )

        return limiter

    async def get_or_create(
        self,
        key: RateLimitKey,
        config: RateLimitConfig,
        *,
        metadata: Mapping[str, Any] | None = None,
    ) -> AsyncRateLimiter:
        """
        Return an existing limiter or atomically create it.
        """

        async with self._lock:
            limiter = self._limiters.get(
                key
            )

            if limiter is not None:
                return limiter

            limiter = AsyncRateLimiter(
                key,
                config,
                metadata=metadata,
            )

            self._limiters[
                key
            ] = limiter

            return limiter

    async def unregister(
        self,
        key: RateLimitKey,
    ) -> bool:
        """Remove a limiter."""

        async with self._lock:
            return (
                self._limiters.pop(
                    key,
                    None,
                )
                is not None
            )

    async def list(
        self,
        *,
        provider: CloudProvider | None = None,
        service: str | None = None,
        account_id: str | None = None,
        region: str | None = None,
    ) -> tuple[AsyncRateLimiter, ...]:
        """List limiters matching optional filters."""

        async with self._lock:
            limiters = tuple(
                self._limiters.values()
            )

        return tuple(
            sorted(
                (
                    limiter
                    for limiter in limiters
                    if (
                        provider is None
                        or limiter.key.provider
                        == provider
                    )
                    and (
                        service is None
                        or limiter.key.service
                        == service
                    )
                    and (
                        account_id is None
                        or limiter.key.account_id
                        == account_id
                    )
                    and (
                        region is None
                        or limiter.key.region
                        == region
                    )
                ),
                key=lambda item: (
                    item.key.canonical
                ),
            )
        )

    async def describe(
        self,
    ) -> dict[str, Any]:
        """Return diagnostics for every registered limiter."""

        async with self._lock:
            limiters = tuple(
                self._limiters.values()
            )

        descriptions = (
            await asyncio.gather(
                *(
                    limiter.describe()
                    for limiter
                    in limiters
                )
            )
        )

        return {
            description["key"]: description
            for description
            in descriptions
        }


# ---------------------------------------------------------------------------
# Convenience configuration
# ---------------------------------------------------------------------------

DEFAULT_RATE_LIMIT_CONFIG = (
    RateLimitConfig(
        rate_per_second=10.0,
        burst=20.0,
        max_concurrency=8,
        acquire_timeout_seconds=60.0,
        jitter_ratio=0.10,
        throttle_backoff_seconds=1.0,
        maximum_throttle_backoff_seconds=60.0,
        throttle_multiplier=2.0,
    )
)


# ---------------------------------------------------------------------------
# Public API
# ---------------------------------------------------------------------------

__all__ = [
    "AsyncRateLimiter",
    "DEFAULT_RATE_LIMIT_CONFIG",
    "DuplicateRateLimiterError",
    "RateLimitConfig",
    "RateLimitConfigurationError",
    "RateLimitError",
    "RateLimitKey",
    "RateLimitPermit",
    "RateLimitStatistics",
    "RateLimitTimeoutError",
    "RateLimiterNotFoundError",
    "RateLimiterRegistry",
    "RateLimiterState",
    "utc_now",
]
