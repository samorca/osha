"""
Asynchronous scheduler for the OSHA cloud collector.

The scheduler coordinates periodic cloud collection work while remaining
independent of provider-specific implementations.

Responsibilities:

- periodic collector execution
- per-job execution timeouts
- configurable retry policies
- exponential retry backoff
- optional scheduling jitter
- global concurrency control
- per-job overlap prevention
- cooperative cancellation
- graceful startup and shutdown
- runtime statistics
- dynamic enable/disable
- manual job triggering
- failure isolation between jobs

Provider adapters and collectors supply the actual collection callbacks.
"""

from __future__ import annotations

import asyncio
import inspect
import logging
import random
from collections.abc import Awaitable, Callable, Mapping
from dataclasses import dataclass, field
from datetime import datetime, timezone
from enum import StrEnum
from types import MappingProxyType
from typing import Any


logger = logging.getLogger(__name__)


# ---------------------------------------------------------------------------
# Types
# ---------------------------------------------------------------------------

JobCallback = Callable[[], Awaitable[Any] | Any]


# ---------------------------------------------------------------------------
# Time
# ---------------------------------------------------------------------------

def utc_now() -> datetime:
    """Return timezone-aware UTC time."""

    return datetime.now(timezone.utc)


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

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
    """Require a value greater than zero."""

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
# Job status
# ---------------------------------------------------------------------------

class JobState(StrEnum):
    """Current scheduler job state."""

    IDLE = "idle"

    WAITING = "waiting"

    RUNNING = "running"

    RETRYING = "retrying"

    SUCCEEDED = "succeeded"

    FAILED = "failed"

    TIMED_OUT = "timed_out"

    DISABLED = "disabled"

    CANCELLED = "cancelled"


# ---------------------------------------------------------------------------
# Scheduler lifecycle
# ---------------------------------------------------------------------------

class SchedulerState(StrEnum):
    """Scheduler runtime lifecycle."""

    CREATED = "created"

    RUNNING = "running"

    STOPPING = "stopping"

    STOPPED = "stopped"


# ---------------------------------------------------------------------------
# Retry policy
# ---------------------------------------------------------------------------

@dataclass(
    frozen=True,
    slots=True,
    kw_only=True,
)
class RetryPolicy:
    """
    Retry behavior for scheduler jobs.

    max_attempts includes the initial attempt.

    Example:

        max_attempts=3

    means:

        attempt 1
        retry 1
        retry 2
    """

    max_attempts: int = 3

    initial_delay_seconds: float = 1.0

    maximum_delay_seconds: float = 30.0

    multiplier: float = 2.0

    jitter_ratio: float = 0.20

    def __post_init__(self) -> None:
        if self.max_attempts <= 0:
            raise ValueError(
                "max_attempts must be greater "
                "than zero"
            )

        if self.initial_delay_seconds < 0:
            raise ValueError(
                "initial_delay_seconds must not "
                "be negative"
            )

        if self.maximum_delay_seconds <= 0:
            raise ValueError(
                "maximum_delay_seconds must be "
                "greater than zero"
            )

        if (
            self.maximum_delay_seconds
            < self.initial_delay_seconds
        ):
            raise ValueError(
                "maximum_delay_seconds must not "
                "be less than initial_delay_seconds"
            )

        if self.multiplier < 1.0:
            raise ValueError(
                "multiplier must be at least 1.0"
            )

        if not 0.0 <= self.jitter_ratio <= 1.0:
            raise ValueError(
                "jitter_ratio must be between "
                "0.0 and 1.0"
            )

    def delay_for_attempt(
        self,
        attempt: int,
    ) -> float:
        """
        Calculate retry delay before the supplied attempt.

        attempt is one-based.
        """

        if attempt <= 1:
            return 0.0

        exponent = (
            attempt - 2
        )

        delay = (
            self.initial_delay_seconds
            * (
                self.multiplier
                ** exponent
            )
        )

        delay = min(
            delay,
            self.maximum_delay_seconds,
        )

        if (
            delay > 0
            and self.jitter_ratio > 0
        ):
            variation = (
                delay
                * self.jitter_ratio
            )

            delay = random.uniform(
                max(
                    0.0,
                    delay - variation,
                ),
                delay + variation,
            )

        return delay


# ---------------------------------------------------------------------------
# Schedule configuration
# ---------------------------------------------------------------------------

@dataclass(
    frozen=True,
    slots=True,
    kw_only=True,
)
class Schedule:
    """
    Periodic schedule configuration.

    interval_seconds controls how often a job is scheduled.

    jitter_seconds spreads collector executions so many cloud API calls do
    not begin at exactly the same instant.

    run_immediately determines whether the first run happens immediately
    after scheduler startup.
    """

    interval_seconds: float

    jitter_seconds: float = 0.0

    run_immediately: bool = True

    def __post_init__(self) -> None:
        _require_positive(
            "interval_seconds",
            self.interval_seconds,
        )

        if self.jitter_seconds < 0:
            raise ValueError(
                "jitter_seconds must not be negative"
            )

        if (
            self.jitter_seconds
            > self.interval_seconds
        ):
            raise ValueError(
                "jitter_seconds should not exceed "
                "interval_seconds"
            )

    def next_delay(
        self,
    ) -> float:
        """Calculate the next scheduling delay."""

        if self.jitter_seconds == 0:
            return self.interval_seconds

        jitter = random.uniform(
            -self.jitter_seconds,
            self.jitter_seconds,
        )

        return max(
            0.0,
            self.interval_seconds
            + jitter,
        )


# ---------------------------------------------------------------------------
# Job definition
# ---------------------------------------------------------------------------

@dataclass(
    frozen=True,
    slots=True,
    kw_only=True,
)
class ScheduledJob:
    """Immutable scheduler job definition."""

    name: str

    callback: JobCallback

    schedule: Schedule

    timeout_seconds: float = 60.0

    retry_policy: RetryPolicy = field(
        default_factory=RetryPolicy
    )

    enabled: bool = True

    allow_overlap: bool = False

    metadata: Mapping[str, Any] = field(
        default_factory=lambda: MappingProxyType({})
    )

    def __post_init__(self) -> None:
        object.__setattr__(
            self,
            "name",
            _require_text(
                "name",
                self.name,
            ),
        )

        if not callable(
            self.callback
        ):
            raise TypeError(
                "callback must be callable"
            )

        _require_positive(
            "timeout_seconds",
            self.timeout_seconds,
        )

        object.__setattr__(
            self,
            "metadata",
            _freeze_mapping(
                self.metadata
            ),
        )


# ---------------------------------------------------------------------------
# Execution result
# ---------------------------------------------------------------------------

@dataclass(
    frozen=True,
    slots=True,
    kw_only=True,
)
class JobExecution:
    """Result of one scheduled job execution."""

    name: str

    state: JobState

    started_at: datetime

    finished_at: datetime

    attempt_count: int

    result: Any = None

    error_type: str | None = None

    error_message: str | None = None

    @property
    def duration_seconds(
        self,
    ) -> float:
        """Return execution duration."""

        return (
            self.finished_at
            - self.started_at
        ).total_seconds()

    @property
    def succeeded(
        self,
    ) -> bool:
        """Return whether execution succeeded."""

        return (
            self.state
            == JobState.SUCCEEDED
        )


# ---------------------------------------------------------------------------
# Runtime statistics
# ---------------------------------------------------------------------------

@dataclass(
    slots=True,
)
class JobStatistics:
    """Mutable runtime statistics for one scheduler job."""

    state: JobState = JobState.IDLE

    total_runs: int = 0

    successful_runs: int = 0

    failed_runs: int = 0

    timeout_runs: int = 0

    skipped_overlaps: int = 0

    last_started_at: datetime | None = None

    last_finished_at: datetime | None = None

    last_success_at: datetime | None = None

    last_failure_at: datetime | None = None

    next_run_at: datetime | None = None

    last_duration_seconds: float | None = None

    last_error_type: str | None = None

    last_error_message: str | None = None

    def snapshot(
        self,
    ) -> dict[str, Any]:
        """Return JSON-friendly runtime statistics."""

        return {
            "state": self.state.value,
            "total_runs": self.total_runs,
            "successful_runs": (
                self.successful_runs
            ),
            "failed_runs": self.failed_runs,
            "timeout_runs": self.timeout_runs,
            "skipped_overlaps": (
                self.skipped_overlaps
            ),
            "last_started_at": (
                self.last_started_at.isoformat()
                if self.last_started_at
                else None
            ),
            "last_finished_at": (
                self.last_finished_at.isoformat()
                if self.last_finished_at
                else None
            ),
            "last_success_at": (
                self.last_success_at.isoformat()
                if self.last_success_at
                else None
            ),
            "last_failure_at": (
                self.last_failure_at.isoformat()
                if self.last_failure_at
                else None
            ),
            "next_run_at": (
                self.next_run_at.isoformat()
                if self.next_run_at
                else None
            ),
            "last_duration_seconds": (
                self.last_duration_seconds
            ),
            "last_error_type": (
                self.last_error_type
            ),
            "last_error_message": (
                self.last_error_message
            ),
        }


# ---------------------------------------------------------------------------
# Internal job runtime
# ---------------------------------------------------------------------------

@dataclass(
    slots=True,
)
class _JobRuntime:
    """Internal mutable state for one scheduled job."""

    job: ScheduledJob

    statistics: JobStatistics = field(
        default_factory=JobStatistics
    )

    runner_task: asyncio.Task[Any] | None = None

    active_tasks: set[
        asyncio.Task[Any]
    ] = field(
        default_factory=set
    )

    execution_lock: asyncio.Lock = field(
        default_factory=asyncio.Lock
    )

    enabled: bool = True

    def __post_init__(self) -> None:
        self.enabled = (
            self.job.enabled
        )


# ---------------------------------------------------------------------------
# Exceptions
# ---------------------------------------------------------------------------

class SchedulerError(RuntimeError):
    """Base scheduler exception."""


class DuplicateJobError(SchedulerError):
    """Raised when a job name is already registered."""


class JobNotFoundError(SchedulerError):
    """Raised when a requested job does not exist."""


class SchedulerAlreadyRunningError(
    SchedulerError
):
    """Raised when attempting to start an active scheduler."""


# ---------------------------------------------------------------------------
# Scheduler
# ---------------------------------------------------------------------------

class CollectorScheduler:
    """
    Production-oriented asynchronous collector scheduler.

    One scheduler can coordinate many collection jobs while limiting the
    total number of operations executing simultaneously.
    """

    __slots__ = (
        "_jobs",
        "_state",
        "_concurrency",
        "_semaphore",
        "_stop_event",
    )

    def __init__(
        self,
        *,
        max_concurrency: int = 8,
    ) -> None:
        if max_concurrency <= 0:
            raise ValueError(
                "max_concurrency must be greater "
                "than zero"
            )

        self._jobs: dict[
            str,
            _JobRuntime,
        ] = {}

        self._state = (
            SchedulerState.CREATED
        )

        self._concurrency = (
            max_concurrency
        )

        self._semaphore = (
            asyncio.Semaphore(
                max_concurrency
            )
        )

        self._stop_event = (
            asyncio.Event()
        )

    @property
    def state(
        self,
    ) -> SchedulerState:
        """Return scheduler lifecycle state."""

        return self._state

    @property
    def running(
        self,
    ) -> bool:
        """Return whether the scheduler is running."""

        return (
            self._state
            == SchedulerState.RUNNING
        )

    @property
    def max_concurrency(
        self,
    ) -> int:
        """Return global concurrency limit."""

        return self._concurrency

    @property
    def job_names(
        self,
    ) -> tuple[str, ...]:
        """Return registered job names."""

        return tuple(
            self._jobs.keys()
        )

    # ------------------------------------------------------------------
    # Registration
    # ------------------------------------------------------------------

    def register(
        self,
        job: ScheduledJob,
    ) -> None:
        """Register a new scheduled job."""

        if job.name in self._jobs:
            raise DuplicateJobError(
                f"scheduler job already "
                f"registered: {job.name}"
            )

        runtime = _JobRuntime(
            job=job
        )

        if not job.enabled:
            runtime.statistics.state = (
                JobState.DISABLED
            )

        self._jobs[
            job.name
        ] = runtime

        if self.running:
            self._start_job_runner(
                runtime
            )

    def unregister(
        self,
        name: str,
    ) -> None:
        """Unregister a scheduler job."""

        runtime = self._jobs.pop(
            name,
            None,
        )

        if runtime is None:
            raise JobNotFoundError(
                name
            )

        if runtime.runner_task:
            runtime.runner_task.cancel()

        for task in tuple(
            runtime.active_tasks
        ):
            task.cancel()

    # ------------------------------------------------------------------
    # Enable / disable
    # ------------------------------------------------------------------

    def enable(
        self,
        name: str,
    ) -> None:
        """Enable a registered job."""

        runtime = self._runtime(
            name
        )

        runtime.enabled = True

        if (
            runtime.statistics.state
            == JobState.DISABLED
        ):
            runtime.statistics.state = (
                JobState.IDLE
            )

    def disable(
        self,
        name: str,
    ) -> None:
        """
        Disable future scheduled executions.

        A currently running execution is not forcibly terminated.
        """

        runtime = self._runtime(
            name
        )

        runtime.enabled = False

        if not runtime.active_tasks:
            runtime.statistics.state = (
                JobState.DISABLED
            )

    # ------------------------------------------------------------------
    # Start
    # ------------------------------------------------------------------

    async def start(
        self,
    ) -> None:
        """Start periodic scheduling."""

        if self.running:
            raise SchedulerAlreadyRunningError(
                "collector scheduler is already running"
            )

        self._stop_event.clear()

        self._state = (
            SchedulerState.RUNNING
        )

        logger.info(
            "cloud collector scheduler started "
            "with %d jobs and concurrency=%d",
            len(self._jobs),
            self._concurrency,
        )

        for runtime in self._jobs.values():
            self._start_job_runner(
                runtime
            )

    # ------------------------------------------------------------------
    # Wait
    # ------------------------------------------------------------------

    async def wait(
        self,
    ) -> None:
        """Wait until the scheduler is stopped."""

        await self._stop_event.wait()

    # ------------------------------------------------------------------
    # Shutdown
    # ------------------------------------------------------------------

    async def stop(
        self,
        *,
        cancel_running: bool = False,
        shutdown_timeout_seconds: float = 30.0,
    ) -> None:
        """
        Gracefully stop scheduling.

        Periodic runner tasks are always cancelled because no new executions
        should be scheduled.

        Active collection executions are allowed to finish unless
        cancel_running is True.
        """

        if self._state in {
            SchedulerState.CREATED,
            SchedulerState.STOPPED,
        }:
            self._state = (
                SchedulerState.STOPPED
            )

            self._stop_event.set()

            return

        self._state = (
            SchedulerState.STOPPING
        )

        runner_tasks: list[
            asyncio.Task[Any]
        ] = []

        active_tasks: list[
            asyncio.Task[Any]
        ] = []

        for runtime in self._jobs.values():
            if runtime.runner_task:
                runtime.runner_task.cancel()
                runner_tasks.append(
                    runtime.runner_task
                )

            active_tasks.extend(
                runtime.active_tasks
            )

        if runner_tasks:
            await asyncio.gather(
                *runner_tasks,
                return_exceptions=True,
            )

        if active_tasks:
            if cancel_running:
                for task in active_tasks:
                    task.cancel()

                await asyncio.gather(
                    *active_tasks,
                    return_exceptions=True,
                )

            else:
                try:
                    async with asyncio.timeout(
                        shutdown_timeout_seconds
                    ):
                        await asyncio.gather(
                            *active_tasks,
                            return_exceptions=True,
                        )

                except TimeoutError:
                    logger.warning(
                        "collector scheduler shutdown "
                        "timeout reached; cancelling "
                        "%d active jobs",
                        len(active_tasks),
                    )

                    for task in active_tasks:
                        if not task.done():
                            task.cancel()

                    await asyncio.gather(
                        *active_tasks,
                        return_exceptions=True,
                    )

        for runtime in self._jobs.values():
            runtime.runner_task = None

            if runtime.enabled:
                runtime.statistics.state = (
                    JobState.IDLE
                )
            else:
                runtime.statistics.state = (
                    JobState.DISABLED
                )

        self._state = (
            SchedulerState.STOPPED
        )

        self._stop_event.set()

        logger.info(
            "cloud collector scheduler stopped"
        )

    # ------------------------------------------------------------------
    # Manual execution
    # ------------------------------------------------------------------

    async def trigger(
        self,
        name: str,
        *,
        force: bool = False,
    ) -> JobExecution | None:
        """
        Execute a job immediately.

        force allows execution even when the job has been administratively
        disabled.

        Overlap protection remains active unless the job configuration
        explicitly permits overlapping executions.
        """

        runtime = self._runtime(
            name
        )

        if (
            not runtime.enabled
            and not force
        ):
            return None

        return await self._execute(
            runtime
        )

    # ------------------------------------------------------------------
    # Diagnostics
    # ------------------------------------------------------------------

    def statistics(
        self,
        name: str | None = None,
    ) -> dict[str, Any]:
        """Return scheduler runtime statistics."""

        if name is not None:
            runtime = self._runtime(
                name
            )

            return {
                name: (
                    runtime.statistics.snapshot()
                )
            }

        return {
            job_name: (
                runtime.statistics.snapshot()
            )
            for job_name, runtime
            in self._jobs.items()
        }

    def describe(
        self,
    ) -> dict[str, Any]:
        """Return scheduler configuration and runtime state."""

        return {
            "state": self._state.value,
            "max_concurrency": (
                self._concurrency
            ),
            "jobs": {
                name: {
                    "enabled": (
                        runtime.enabled
                    ),
                    "interval_seconds": (
                        runtime.job.schedule.interval_seconds
                    ),
                    "jitter_seconds": (
                        runtime.job.schedule.jitter_seconds
                    ),
                    "timeout_seconds": (
                        runtime.job.timeout_seconds
                    ),
                    "allow_overlap": (
                        runtime.job.allow_overlap
                    ),
                    "metadata": dict(
                        runtime.job.metadata
                    ),
                    "statistics": (
                        runtime.statistics.snapshot()
                    ),
                }
                for name, runtime
                in self._jobs.items()
            },
        }

    # ------------------------------------------------------------------
    # Job runner
    # ------------------------------------------------------------------

    def _start_job_runner(
        self,
        runtime: _JobRuntime,
    ) -> None:
        """Start one job's periodic scheduling loop."""

        if (
            runtime.runner_task
            and not runtime.runner_task.done()
        ):
            return

        runtime.runner_task = (
            asyncio.create_task(
                self._job_loop(
                    runtime
                ),
                name=(
                    "osha-cld-scheduler:"
                    f"{runtime.job.name}"
                ),
            )
        )

    async def _job_loop(
        self,
        runtime: _JobRuntime,
    ) -> None:
        """Periodic execution loop for one job."""

        job = runtime.job

        try:
            if (
                not job.schedule.run_immediately
            ):
                await self._sleep_until_next(
                    runtime,
                    job.schedule.next_delay(),
                )

            while (
                self._state
                == SchedulerState.RUNNING
            ):
                if runtime.enabled:
                    await self._schedule_execution(
                        runtime
                    )

                else:
                    runtime.statistics.state = (
                        JobState.DISABLED
                    )

                delay = (
                    job.schedule.next_delay()
                )

                await self._sleep_until_next(
                    runtime,
                    delay,
                )

        except asyncio.CancelledError:
            raise

        except Exception:
            logger.exception(
                "scheduler runner crashed: %s",
                job.name,
            )

            runtime.statistics.state = (
                JobState.FAILED
            )

            raise

    async def _sleep_until_next(
        self,
        runtime: _JobRuntime,
        delay: float,
    ) -> None:
        """Sleep while recording approximate next execution time."""

        runtime.statistics.state = (
            JobState.WAITING
            if runtime.enabled
            else JobState.DISABLED
        )

        runtime.statistics.next_run_at = (
            utc_now()
            + __import__(
                "datetime"
            ).timedelta(
                seconds=delay
            )
        )

        await asyncio.sleep(
            delay
        )

    async def _schedule_execution(
        self,
        runtime: _JobRuntime,
    ) -> None:
        """
        Schedule an execution.

        Non-overlapping jobs execute inline with the job runner so their
        interval starts after completion.

        Overlapping jobs are launched as independent tasks.
        """

        if runtime.job.allow_overlap:
            task = asyncio.create_task(
                self._execute(
                    runtime
                ),
                name=(
                    "osha-cld-job:"
                    f"{runtime.job.name}"
                ),
            )

            runtime.active_tasks.add(
                task
            )

            task.add_done_callback(
                lambda completed, rt=runtime: (
                    rt.active_tasks.discard(
                        completed
                    )
                )
            )

            return

        if runtime.execution_lock.locked():
            runtime.statistics.skipped_overlaps += 1

            logger.warning(
                "skipping overlapping cloud "
                "collector job: %s",
                runtime.job.name,
            )

            return

        current_task = (
            asyncio.current_task()
        )

        added = False

        if current_task is not None:
            runtime.active_tasks.add(
                current_task
            )

            added = True

        try:
            await self._execute(
                runtime
            )

        finally:
            if (
                added
                and current_task is not None
            ):
                runtime.active_tasks.discard(
                    current_task
                )

    # ------------------------------------------------------------------
    # Execution
    # ------------------------------------------------------------------

    async def _execute(
        self,
        runtime: _JobRuntime,
    ) -> JobExecution | None:
        """Execute one scheduler job."""

        job = runtime.job

        if (
            not job.allow_overlap
            and runtime.execution_lock.locked()
        ):
            runtime.statistics.skipped_overlaps += 1

            logger.debug(
                "cloud collector overlap prevented: %s",
                job.name,
            )

            return None

        if job.allow_overlap:
            return await self._execute_locked(
                runtime,
                use_lock=False,
            )

        async with runtime.execution_lock:
            return await self._execute_locked(
                runtime,
                use_lock=True,
            )

    async def _execute_locked(
        self,
        runtime: _JobRuntime,
        *,
        use_lock: bool,
    ) -> JobExecution:
        """
        Execute callback while global concurrency limits are enforced.

        use_lock documents whether per-job overlap protection was established
        by the caller.
        """

        del use_lock

        job = runtime.job

        stats = runtime.statistics

        started_at = utc_now()

        stats.state = (
            JobState.RUNNING
        )

        stats.total_runs += 1

        stats.last_started_at = (
            started_at
        )

        stats.next_run_at = None

        attempt_count = 0

        result: Any = None

        final_state = (
            JobState.FAILED
        )

        error_type: str | None = None

        error_message: str | None = None

        async with self._semaphore:
            for attempt in range(
                1,
                job.retry_policy.max_attempts + 1,
            ):
                attempt_count = attempt

                if (
                    self._state
                    == SchedulerState.STOPPING
                ):
                    final_state = (
                        JobState.CANCELLED
                    )

                    error_type = (
                        "SchedulerStopping"
                    )

                    error_message = (
                        "scheduler is stopping"
                    )

                    break

                if attempt > 1:
                    stats.state = (
                        JobState.RETRYING
                    )

                    delay = (
                        job.retry_policy.delay_for_attempt(
                            attempt
                        )
                    )

                    if delay > 0:
                        await asyncio.sleep(
                            delay
                        )

                try:
                    stats.state = (
                        JobState.RUNNING
                    )

                    async with asyncio.timeout(
                        job.timeout_seconds
                    ):
                        result = (
                            job.callback()
                        )

                        if inspect.isawaitable(
                            result
                        ):
                            result = await result

                    final_state = (
                        JobState.SUCCEEDED
                    )

                    error_type = None
                    error_message = None

                    break

                except asyncio.CancelledError:
                    final_state = (
                        JobState.CANCELLED
                    )

                    error_type = (
                        "CancelledError"
                    )

                    error_message = (
                        "job execution cancelled"
                    )

                    raise

                except TimeoutError as exc:
                    final_state = (
                        JobState.TIMED_OUT
                    )

                    error_type = (
                        type(exc).__name__
                    )

                    error_message = (
                        f"job exceeded timeout of "
                        f"{job.timeout_seconds} seconds"
                    )

                    logger.warning(
                        "cloud collector job timed "
                        "out: %s attempt=%d/%d",
                        job.name,
                        attempt,
                        job.retry_policy.max_attempts,
                    )

                except Exception as exc:
                    final_state = (
                        JobState.FAILED
                    )

                    error_type = (
                        type(exc).__name__
                    )

                    error_message = str(
                        exc
                    )

                    logger.warning(
                        "cloud collector job failed: "
                        "%s attempt=%d/%d error=%s",
                        job.name,
                        attempt,
                        job.retry_policy.max_attempts,
                        exc,
                        exc_info=True,
                    )

        finished_at = utc_now()

        duration = (
            finished_at
            - started_at
        ).total_seconds()

        stats.last_finished_at = (
            finished_at
        )

        stats.last_duration_seconds = (
            duration
        )

        stats.state = (
            final_state
        )

        if (
            final_state
            == JobState.SUCCEEDED
        ):
            stats.successful_runs += 1

            stats.last_success_at = (
                finished_at
            )

            stats.last_error_type = None
            stats.last_error_message = None

        else:
            stats.failed_runs += 1

            stats.last_failure_at = (
                finished_at
            )

            stats.last_error_type = (
                error_type
            )

            stats.last_error_message = (
                error_message
            )

            if (
                final_state
                == JobState.TIMED_OUT
            ):
                stats.timeout_runs += 1

        execution = JobExecution(
            name=job.name,
            state=final_state,
            started_at=started_at,
            finished_at=finished_at,
            attempt_count=attempt_count,
            result=result,
            error_type=error_type,
            error_message=error_message,
        )

        logger.debug(
            "cloud collector job completed: "
            "%s state=%s duration=%.3fs "
            "attempts=%d",
            job.name,
            final_state.value,
            duration,
            attempt_count,
        )

        return execution

    # ------------------------------------------------------------------
    # Lookup
    # ------------------------------------------------------------------

    def _runtime(
        self,
        name: str,
    ) -> _JobRuntime:
        """Return runtime for a registered job."""

        runtime = self._jobs.get(
            name
        )

        if runtime is None:
            raise JobNotFoundError(
                name
            )

        return runtime


# ---------------------------------------------------------------------------
# Public API
# ---------------------------------------------------------------------------

__all__ = [
    "CollectorScheduler",
    "DuplicateJobError",
    "JobExecution",
    "JobNotFoundError",
    "JobState",
    "RetryPolicy",
    "Schedule",
    "ScheduledJob",
    "SchedulerAlreadyRunningError",
    "SchedulerError",
    "SchedulerState",
]
