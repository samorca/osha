"""
Bounded asynchronous executor for OSHA multi-cloud collection jobs.

The executor consumes RuntimeCollectionPlan jobs and produces independent
RuntimeJobResult values.

Responsibilities:

- create or acquire the correct provider adapter
- reuse adapters for jobs targeting the same account/region
- open and close adapters safely
- convert runtime jobs into provider collection requests
- enforce global and per-provider concurrency
- enforce per-job and overall deadlines
- classify retryable provider failures
- apply bounded exponential backoff with jitter
- preserve successful records when other jobs fail
- isolate provider/account/region failures
- return deterministic results in plan order
- avoid leaking credential or provider-response details into issues

The executor does not:

- discover accounts or regions
- build collection plans
- normalize provider records
- run telemetry analysis
- mutate RuntimeCollectionPlan

Partial success is a core runtime behavior. One failing account, project,
subscription, region, or telemetry signal must not discard successful
collection from unrelated jobs.

Expected provider adapter behavior:

    adapter.open()
    adapter.collect(request)
    adapter.close()

or asynchronous context-manager equivalents.

The default request builder uses the provider-neutral fields defined by
providers/base.py. Custom providers may provide another request builder
without changing this executor.
"""

from __future__ import annotations

import asyncio
import inspect
import random
from collections import Counter, defaultdict
from collections.abc import (
    Awaitable,
    Callable,
    Mapping,
    Sequence,
)
from dataclasses import dataclass, field
from datetime import datetime, timezone
from types import MappingProxyType
from typing import Any, Protocol, runtime_checkable

from ..providers.base import (
    ProviderCollectionPhase,
    ProviderCollectionRequest,
    ProviderCollectionWindow,
    ProviderScope,
)
from .context import (
    RuntimeContext,
)
from .errors import (
    RuntimeCancelled,
    RuntimeDeadlineExceeded,
)
from .models import (
    RuntimeCollectionJob,
    RuntimeCollectionPlan,
    RuntimeIssue,
    RuntimeIssueSeverity,
    RuntimeJobResult,
    RuntimeJobState,
    RuntimeStage,
)


# ---------------------------------------------------------------------------
# Types
# ---------------------------------------------------------------------------

ProviderAdapterFactory = Callable[
    [RuntimeCollectionJob],
    Any | Awaitable[Any],
]

ProviderRequestBuilder = Callable[
    [
        RuntimeCollectionJob,
        ProviderCollectionWindow | None,
    ],
    Any,
]


@runtime_checkable
class ProviderRuntimeAdapter(
    Protocol,
):
    """Minimum provider adapter behavior expected by the executor."""

    async def open(
        self,
    ) -> Any:
        """Open provider resources."""

    async def close(
        self,
    ) -> Any:
        """Close provider resources."""

    async def collect(
        self,
        request: Any,
    ) -> Any:
        """Execute one provider collection request."""


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def utc_now() -> datetime:
    """Return timezone-aware UTC time."""

    return datetime.now(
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


def _optional_text(
    value: Any,
) -> str | None:
    """Normalize optional enum or text."""

    if value is None:
        return None

    raw = getattr(
        value,
        "value",
        value,
    )

    text = str(
        raw
    ).strip()

    return text if text else None


async def _maybe_await(
    value: Any,
) -> Any:
    """Await value when necessary."""

    if inspect.isawaitable(
        value
    ):
        return await value

    return value


def _safe_exception_message(
    exc: BaseException,
    *,
    maximum_length: int = 1024,
) -> str:
    """
    Return bounded exception text.

    Provider exceptions should already avoid exposing credentials. This
    function adds a final runtime boundary by removing control characters
    and bounding the stored message.
    """

    text = " ".join(
        str(
            exc
        ).split()
    )

    if not text:
        text = type(
            exc
        ).__name__

    return text[
        :maximum_length
    ]


def _adapter_key(
    job: RuntimeCollectionJob,
) -> tuple[
    str,
    str,
    str,
    str,
    str,
]:
    """Return adapter reuse key."""

    target = job.target

    return (
        target.provider.lower(),
        target.platform.lower(),
        target.account_id.lower(),
        (
            target.region.lower()
            if target.region
            else "global"
        ),
        (
            target.partition.lower()
            if target.partition
            else ""
        ),
    )


def _phase_values(
    job: RuntimeCollectionJob,
) -> tuple[
    ProviderCollectionPhase,
    ...
]:
    """Convert runtime phase names to provider phases."""

    output: list[
        ProviderCollectionPhase
    ] = []

    for phase in job.phases:
        try:
            output.append(
                ProviderCollectionPhase(
                    phase
                )
            )

        except ValueError as exc:
            raise ValueError(
                f"unsupported provider collection phase "
                f"{phase!r} in runtime job {job.job_id!r}"
            ) from exc

    return tuple(
        output
    )


# ---------------------------------------------------------------------------
# Default request builder
# ---------------------------------------------------------------------------

def build_provider_request(
    job: RuntimeCollectionJob,
    window: ProviderCollectionWindow | None,
) -> ProviderCollectionRequest:
    """Build the default provider-neutral collection request."""

    target = job.target

    scope = ProviderScope(
        provider=target.provider,
        platform=target.platform,
        account_id=target.account_id,
        region=target.region,
        partition=target.partition,
        organisation_id=target.organisation_id,
    )

    phases = _phase_values(
        job
    )

    # ProviderCollectionRequest contracts can differ slightly across project
    # versions. Keep this builder centralized so only one function must change
    # if fields move from plural collections to an executor-side phase loop.
    return ProviderCollectionRequest(
        scope=scope,
        phases=frozenset(
            phases
        ),
        domains=frozenset(
            job.domains
        ),
        service_filters=tuple(
            job.services
        ),
        window=window,
        metadata={
            "runtime.job_id": (
                job.job_id
            ),
            "runtime.priority": (
                job.priority
            ),
        },
    )


# ---------------------------------------------------------------------------
# Retry classification
# ---------------------------------------------------------------------------

@dataclass(
    frozen=True,
    slots=True,
    kw_only=True,
)
class RuntimeRetryPolicy:
    """Bounded retry policy for individual runtime jobs."""

    maximum_attempts: int = 3

    initial_delay_seconds: float = 0.5

    maximum_delay_seconds: float = 20.0

    multiplier: float = 2.0

    jitter_ratio: float = 0.20

    retry_timeout_errors: bool = False

    retryable_categories: frozenset[str] = field(
        default_factory=lambda: frozenset(
            {
                "throttling",
                "rate_limit",
                "timeout",
                "temporarily_unavailable",
                "service_unavailable",
                "network",
                "internal",
            }
        )
    )

    def __post_init__(self) -> None:
        if self.maximum_attempts <= 0:
            raise ValueError(
                "maximum_attempts must be positive"
            )

        if self.initial_delay_seconds < 0:
            raise ValueError(
                "initial_delay_seconds must not be negative"
            )

        if self.maximum_delay_seconds < 0:
            raise ValueError(
                "maximum_delay_seconds must not be negative"
            )

        if self.multiplier < 1:
            raise ValueError(
                "multiplier must be at least 1"
            )

        if not (
            0.0
            <= self.jitter_ratio
            <= 1.0
        ):
            raise ValueError(
                "jitter_ratio must be between 0 and 1"
            )

        object.__setattr__(
            self,
            "retryable_categories",
            frozenset(
                value.lower()
                for value
                in self.retryable_categories
            ),
        )

    def delay(
        self,
        attempt: int,
    ) -> float:
        """Return jittered delay before the next attempt."""

        base = min(
            self.maximum_delay_seconds,
            self.initial_delay_seconds
            * (
                self.multiplier
                ** max(
                    0,
                    attempt - 1,
                )
            ),
        )

        if (
            base == 0
            or self.jitter_ratio == 0
        ):
            return base

        jitter = (
            base
            * self.jitter_ratio
        )

        return max(
            0.0,
            random.uniform(
                base - jitter,
                base + jitter,
            ),
        )


def _provider_error_info(
    exc: BaseException,
) -> Any | None:
    """Return provider error-info object when present."""

    return getattr(
        exc,
        "info",
        None,
    )


def _error_category(
    exc: BaseException,
) -> str | None:
    """Resolve provider/runtime failure category."""

    info = _provider_error_info(
        exc
    )

    category = getattr(
        info,
        "category",
        None,
    )

    return (
        _optional_text(
            category
        ).lower()
        if category is not None
        else None
    )


def _explicit_retryable(
    exc: BaseException,
) -> bool | None:
    """Resolve explicit provider retryability."""

    info = _provider_error_info(
        exc
    )

    for owner in (
        info,
        exc,
    ):
        retryable = getattr(
            owner,
            "retryable",
            None,
        )

        if isinstance(
            retryable,
            bool,
        ):
            return retryable

    return None


def is_retryable_failure(
    exc: BaseException,
    *,
    policy: RuntimeRetryPolicy,
) -> bool:
    """Return whether runtime may retry the failure."""

    explicit = _explicit_retryable(
        exc
    )

    if explicit is not None:
        return explicit

    if isinstance(
        exc,
        asyncio.TimeoutError,
    ):
        return (
            policy.retry_timeout_errors
        )

    category = _error_category(
        exc
    )

    if category is not None:
        return (
            category
            in policy.retryable_categories
        )

    return isinstance(
        exc,
        (
            ConnectionError,
            TimeoutError,
        ),
    )


# ---------------------------------------------------------------------------
# Collected result extraction
# ---------------------------------------------------------------------------

@dataclass(
    frozen=True,
    slots=True,
    kw_only=True,
)
class ProviderCollectedInputs:
    """Runtime-neutral extraction of provider collection output."""

    resources: tuple[Any, ...] = ()

    relationships: tuple[Any, ...] = ()

    metrics: tuple[Any, ...] = ()

    logs: tuple[Any, ...] = ()

    spans: tuple[Any, ...] = ()

    events: tuple[Any, ...] = ()

    issues: tuple[Any, ...] = ()

    attributes: Mapping[str, Any] = field(
        default_factory=lambda: MappingProxyType({})
    )

    def __post_init__(self) -> None:
        for name in (
            "resources",
            "relationships",
            "metrics",
            "logs",
            "spans",
            "events",
            "issues",
        ):
            object.__setattr__(
                self,
                name,
                tuple(
                    getattr(
                        self,
                        name,
                    )
                ),
            )

        object.__setattr__(
            self,
            "attributes",
            _freeze_mapping(
                self.attributes
            ),
        )


def _sequence_field(
    value: Any,
    *names: str,
) -> tuple[Any, ...]:
    """Read the first available sequence field."""

    for name in names:
        if isinstance(
            value,
            Mapping,
        ):
            item = value.get(
                name
            )

        else:
            item = getattr(
                value,
                name,
                None,
            )

        if item is None:
            continue

        if isinstance(
            item,
            tuple,
        ):
            return item

        if isinstance(
            item,
            (
                list,
                set,
                frozenset,
            ),
        ):
            return tuple(
                item
            )

        # A provider may return one record rather than a collection.
        return (
            item,
        )

    return ()


def extract_collected_inputs(
    value: Any,
) -> ProviderCollectedInputs:
    """
    Extract provider records from a provider collection result.

    Accepted forms include:

    - an object with resources/relationships/metrics/logs/spans/events
    - a mapping with those fields
    - a phase-specific sequence
    - None

    For phase-specific sequences, the executor classifies values based on the
    runtime job phase before calling this function through
    classify_phase_result().
    """

    if value is None:
        return ProviderCollectedInputs()

    return ProviderCollectedInputs(
        resources=_sequence_field(
            value,
            "resources",
            "resource_inputs",
        ),
        relationships=_sequence_field(
            value,
            "relationships",
            "relationship_inputs",
        ),
        metrics=_sequence_field(
            value,
            "metrics",
            "metric_inputs",
        ),
        logs=_sequence_field(
            value,
            "logs",
            "log_inputs",
        ),
        spans=_sequence_field(
            value,
            "spans",
            "span_inputs",
            "traces",
            "trace_inputs",
        ),
        events=_sequence_field(
            value,
            "events",
            "event_inputs",
        ),
        issues=_sequence_field(
            value,
            "issues",
            "warnings",
            "errors",
        ),
        attributes=(
            value.get(
                "metadata",
                {},
            )
            if isinstance(
                value,
                Mapping,
            )
            else getattr(
                value,
                "metadata",
                {},
            )
        ),
    )


def classify_phase_result(
    value: Any,
    phases: Sequence[str],
) -> ProviderCollectedInputs:
    """Classify a phase-specific sequence when no envelope is returned."""

    extracted = extract_collected_inputs(
        value
    )

    if any(
        (
            extracted.resources,
            extracted.relationships,
            extracted.metrics,
            extracted.logs,
            extracted.spans,
            extracted.events,
            extracted.issues,
        )
    ):
        return extracted

    if value is None:
        sequence: tuple[Any, ...] = ()

    elif isinstance(
        value,
        tuple,
    ):
        sequence = value

    elif isinstance(
        value,
        (
            list,
            set,
            frozenset,
        ),
    ):
        sequence = tuple(
            value
        )

    else:
        sequence = (
            value,
        )

    if len(
        phases
    ) != 1:
        # A multi-phase adapter should return an envelope so records cannot be
        # misclassified.
        if sequence:
            raise TypeError(
                "multi-phase provider collection returned "
                "a bare sequence instead of a result envelope"
            )

        return ProviderCollectedInputs()

    phase = phases[0]

    fields = {
        "resources": {
            "resources": sequence,
        },
        "relationships": {
            "relationships": sequence,
        },
        "metrics": {
            "metrics": sequence,
        },
        "logs": {
            "logs": sequence,
        },
        "traces": {
            "spans": sequence,
        },
        "events": {
            "events": sequence,
        },
    }

    selected = fields.get(
        phase
    )

    if selected is None:
        raise TypeError(
            f"unsupported runtime collection phase {phase!r}"
        )

    return ProviderCollectedInputs(
        **selected
    )


# ---------------------------------------------------------------------------
# Executor configuration
# ---------------------------------------------------------------------------

@dataclass(
    frozen=True,
    slots=True,
    kw_only=True,
)
class RuntimeExecutorConfig:
    """Bounded runtime execution configuration."""

    maximum_concurrency: int = 20

    per_provider_concurrency: Mapping[
        str,
        int,
    ] = field(
        default_factory=lambda: MappingProxyType(
            {
                "aws": 10,
                "azure": 8,
                "gcp": 8,
                "google": 8,
                "ibm": 6,
                "openstack": 6,
            }
        )
    )

    retry_policy: RuntimeRetryPolicy = field(
        default_factory=RuntimeRetryPolicy
    )

    reuse_adapters: bool = True

    close_adapters: bool = True

    stop_on_critical_failure: bool = False

    cancellation_poll_seconds: float = 0.25

    attributes: Mapping[str, Any] = field(
        default_factory=lambda: MappingProxyType({})
    )

    def __post_init__(self) -> None:
        if self.maximum_concurrency <= 0:
            raise ValueError(
                "maximum_concurrency must be positive"
            )

        if self.cancellation_poll_seconds <= 0:
            raise ValueError(
                "cancellation_poll_seconds must be positive"
            )

        object.__setattr__(
            self,
            "per_provider_concurrency",
            MappingProxyType(
                {
                    str(
                        key
                    ).strip().lower():
                        int(
                            value
                        )
                    for key, value
                    in self.per_provider_concurrency.items()
                    if (
                        str(
                            key
                        ).strip()
                        and int(
                            value
                        )
                        > 0
                    )
                }
            ),
        )

        object.__setattr__(
            self,
            "attributes",
            _freeze_mapping(
                self.attributes
            ),
        )


# ---------------------------------------------------------------------------
# Adapter lease
# ---------------------------------------------------------------------------

@dataclass(
    slots=True,
    kw_only=True,
)
class _AdapterLease:
    """Shared opened provider adapter."""

    adapter: Any

    key: tuple[str, str, str, str, str]

    open_lock: asyncio.Lock = field(
        default_factory=asyncio.Lock
    )

    collect_lock: asyncio.Lock = field(
        default_factory=asyncio.Lock
    )

    opened: bool = False

    closed: bool = False

    reference_count: int = 0


# ---------------------------------------------------------------------------
# Execution summary
# ---------------------------------------------------------------------------

@dataclass(
    frozen=True,
    slots=True,
    kw_only=True,
)
class RuntimeExecutionResult:
    """Result of executing a runtime collection plan."""

    plan: RuntimeCollectionPlan

    jobs: tuple[
        RuntimeJobResult,
        ...
    ]

    issues: tuple[
        RuntimeIssue,
        ...
    ] = ()

    started_at: datetime = field(
        default_factory=utc_now
    )

    completed_at: datetime = field(
        default_factory=utc_now
    )

    attributes: Mapping[str, Any] = field(
        default_factory=lambda: MappingProxyType({})
    )

    def __post_init__(self) -> None:
        object.__setattr__(
            self,
            "jobs",
            tuple(
                self.jobs
            ),
        )

        object.__setattr__(
            self,
            "issues",
            tuple(
                self.issues
            ),
        )

        object.__setattr__(
            self,
            "attributes",
            _freeze_mapping(
                self.attributes
            ),
        )

    @property
    def duration_seconds(
        self,
    ) -> float:
        """Return execution duration."""

        return (
            self.completed_at
            - self.started_at
        ).total_seconds()

    @property
    def succeeded_jobs(
        self,
    ) -> int:
        """Return successful job count."""

        return sum(
            1
            for job in self.jobs
            if job.state
            == RuntimeJobState.SUCCEEDED
        )

    @property
    def failed_jobs(
        self,
    ) -> int:
        """Return failed and timed-out job count."""

        return sum(
            1
            for job in self.jobs
            if job.state
            in {
                RuntimeJobState.FAILED,
                RuntimeJobState.TIMED_OUT,
            }
        )

    def summary(
        self,
    ) -> dict[str, Any]:
        """Return safe execution summary."""

        states = Counter(
            job.state.value
            for job
            in self.jobs
        )

        return {
            "job_count": len(
                self.jobs
            ),
            "jobs_by_state": dict(
                sorted(
                    states.items()
                )
            ),
            "record_count": sum(
                job.record_count
                for job
                in self.jobs
            ),
            "issue_count": len(
                self.issues
            ),
            "duration_seconds": (
                self.duration_seconds
            ),
            "started_at": (
                self.started_at.isoformat()
            ),
            "completed_at": (
                self.completed_at.isoformat()
            ),
        }


# ---------------------------------------------------------------------------
# Executor
# ---------------------------------------------------------------------------

class RuntimeExecutor:
    """Bounded asynchronous runtime collection executor."""

    __slots__ = (
        "_factory",
        "_request_builder",
        "_window",
        "_config",
        "_global_semaphore",
        "_provider_semaphores",
        "_leases",
        "_lease_lock",
    )

    def __init__(
        self,
        *,
        adapter_factory: ProviderAdapterFactory,
        request_builder: ProviderRequestBuilder = (
            build_provider_request
        ),
        window: ProviderCollectionWindow | None = None,
        config: RuntimeExecutorConfig | None = None,
    ) -> None:
        self._factory = adapter_factory

        self._request_builder = (
            request_builder
        )

        self._window = window

        self._config = (
            config
            or RuntimeExecutorConfig()
        )

        self._global_semaphore = (
            asyncio.Semaphore(
                self._config.maximum_concurrency
            )
        )

        self._provider_semaphores: dict[
            str,
            asyncio.Semaphore,
        ] = {}

        self._leases: dict[
            tuple[str, str, str, str, str],
            _AdapterLease,
        ] = {}

        self._lease_lock = asyncio.Lock()

    @property
    def config(
        self,
    ) -> RuntimeExecutorConfig:
        """Return executor configuration."""

        return self._config

    def _provider_semaphore(
        self,
        provider: str,
    ) -> asyncio.Semaphore:
        """Return provider-specific semaphore."""

        normalized = provider.lower()

        semaphore = (
            self._provider_semaphores.get(
                normalized
            )
        )

        if semaphore is None:
            limit = (
                self._config.per_provider_concurrency.get(
                    normalized,
                    self._config.maximum_concurrency,
                )
            )

            semaphore = asyncio.Semaphore(
                limit
            )

            self._provider_semaphores[
                normalized
            ] = semaphore

        return semaphore

    async def _new_adapter(
        self,
        job: RuntimeCollectionJob,
    ) -> Any:
        """Construct one provider adapter."""

        return await _maybe_await(
            self._factory(
                job
            )
        )

    async def _lease(
        self,
        job: RuntimeCollectionJob,
    ) -> _AdapterLease:
        """Acquire or create provider adapter lease."""

        key = _adapter_key(
            job
        )

        if not self._config.reuse_adapters:
            adapter = await self._new_adapter(
                job
            )

            return _AdapterLease(
                adapter=adapter,
                key=key,
                reference_count=1,
            )

        async with self._lease_lock:
            lease = self._leases.get(
                key
            )

            if lease is None:
                adapter = await self._new_adapter(
                    job
                )

                lease = _AdapterLease(
                    adapter=adapter,
                    key=key,
                )

                self._leases[
                    key
                ] = lease

            lease.reference_count += 1

            return lease

    async def _open(
        self,
        lease: _AdapterLease,
    ) -> None:
        """Open adapter exactly once."""

        if lease.opened:
            return

        async with lease.open_lock:
            if lease.opened:
                return

            adapter = lease.adapter

            open_method = getattr(
                adapter,
                "open",
                None,
            )

            if open_method is not None:
                await _maybe_await(
                    open_method()
                )

            elif hasattr(
                adapter,
                "__aenter__",
            ):
                await _maybe_await(
                    adapter.__aenter__()
                )

            lease.opened = True

    async def _close(
        self,
        lease: _AdapterLease,
    ) -> None:
        """Close adapter exactly once."""

        if lease.closed:
            return

        adapter = lease.adapter

        close_method = getattr(
            adapter,
            "close",
            None,
        )

        if close_method is not None:
            await _maybe_await(
                close_method()
            )

        elif hasattr(
            adapter,
            "__aexit__",
        ):
            await _maybe_await(
                adapter.__aexit__(
                    None,
                    None,
                    None,
                )
            )

        lease.closed = True

    async def close(
        self,
    ) -> tuple[
        RuntimeIssue,
        ...
    ]:
        """Close all reusable adapters."""

        if not self._config.close_adapters:
            return ()

        issues: list[
            RuntimeIssue
        ] = []

        leases = tuple(
            self._leases.values()
        )

        for lease in leases:
            try:
                await self._close(
                    lease
                )

            except BaseException as exc:
                (
                    provider,
                    platform,
                    account_id,
                    region,
                    _partition,
                ) = lease.key

                issues.append(
                    RuntimeIssue(
                        code=(
                            "provider_close_failed"
                        ),
                        message=(
                            _safe_exception_message(
                                exc
                            )
                        ),
                        severity=(
                            RuntimeIssueSeverity.WARNING
                        ),
                        stage=(
                            RuntimeStage.PROVIDER_CLOSE
                        ),
                        provider=provider,
                        platform=platform,
                        account_id=account_id,
                        region=region,
                        retryable=False,
                    )
                )

        return tuple(
            issues
        )

    async def _collect_once(
        self,
        lease: _AdapterLease,
        job: RuntimeCollectionJob,
    ) -> ProviderCollectedInputs:
        """Execute one provider collection attempt."""

        request = self._request_builder(
            job,
            self._window,
        )

        adapter = lease.adapter

        collect_method = getattr(
            adapter,
            "collect",
            None,
        )

        if collect_method is None:
            raise TypeError(
                f"provider adapter "
                f"{type(adapter).__name__!r} "
                "does not define collect(request)"
            )

        # Adapter implementations may maintain a request-scoped cache or
        # clients that are not safe for concurrent calls on the same target.
        # Serialize collection per adapter while retaining concurrency across
        # unrelated accounts/regions.
        async with lease.collect_lock:
            value = await _maybe_await(
                collect_method(
                    request
                )
            )

        return classify_phase_result(
            value,
            job.phases,
        )

    async def _collect_with_retry(
        self,
        lease: _AdapterLease,
        job: RuntimeCollectionJob,
        context: RuntimeContext,
    ) -> tuple[
        ProviderCollectedInputs,
        int,
    ]:
        """Execute bounded retry loop."""

        policy = (
            self._config.retry_policy
        )

        last_error: (
            BaseException
            | None
        ) = None

        for attempt in range(
            1,
            policy.maximum_attempts
            + 1,
        ):
            context.check()

            try:
                collected = await self._collect_once(
                    lease,
                    job,
                )

                return (
                    collected,
                    attempt,
                )

            except (
                RuntimeCancelled,
                RuntimeDeadlineExceeded,
                asyncio.CancelledError,
            ):
                raise

            except BaseException as exc:
                last_error = exc

                if (
                    attempt
                    >= policy.maximum_attempts
                    or not is_retryable_failure(
                        exc,
                        policy=policy,
                    )
                ):
                    raise

                delay = policy.delay(
                    attempt
                )

                remaining = (
                    context.remaining_seconds
                )

                if (
                    remaining is not None
                    and delay >= remaining
                ):
                    raise RuntimeDeadlineExceeded(
                        f"runtime {context.run_id!r} "
                        "deadline would expire before retry"
                    ) from exc

                if delay > 0:
                    await asyncio.sleep(
                        delay
                    )

        assert last_error is not None

        raise last_error

    async def _run_job(
        self,
        job: RuntimeCollectionJob,
        context: RuntimeContext,
    ) -> RuntimeJobResult:
        """Execute one isolated runtime job."""

        started_at = utc_now()

        try:
            context.check()

        except RuntimeCancelled:
            return RuntimeJobResult(
                job=job,
                state=(
                    RuntimeJobState.CANCELLED
                ),
                started_at=started_at,
                completed_at=utc_now(),
            )

        except RuntimeDeadlineExceeded as exc:
            return RuntimeJobResult(
                job=job,
                state=(
                    RuntimeJobState.TIMED_OUT
                ),
                started_at=started_at,
                completed_at=utc_now(),
                issues=(
                    self._issue(
                        job,
                        exc,
                        code=(
                            "runtime_deadline_exceeded"
                        ),
                        severity=(
                            RuntimeIssueSeverity.ERROR
                        ),
                        retryable=False,
                    ),
                ),
            )

        provider_semaphore = (
            self._provider_semaphore(
                job.target.provider
            )
        )

        try:
            async with self._global_semaphore:
                async with provider_semaphore:
                    context.check()

                    lease = await self._lease(
                        job
                    )

                    await self._open(
                        lease
                    )

                    timeout = (
                        job.timeout_seconds
                    )

                    remaining = (
                        context.remaining_seconds
                    )

                    if remaining is not None:
                        timeout = (
                            min(
                                timeout,
                                remaining,
                            )
                            if timeout is not None
                            else remaining
                        )

                    if (
                        timeout is not None
                        and timeout <= 0
                    ):
                        raise RuntimeDeadlineExceeded(
                            f"runtime {context.run_id!r} "
                            "deadline exceeded"
                        )

                    if timeout is None:
                        (
                            collected,
                            attempts,
                        ) = await self._collect_with_retry(
                            lease,
                            job,
                            context,
                        )

                    else:
                        async with asyncio.timeout(
                            timeout
                        ):
                            (
                                collected,
                                attempts,
                            ) = await self._collect_with_retry(
                                lease,
                                job,
                                context,
                            )

            issues = self._provider_issues(
                job,
                collected.issues,
            )

            state = (
                RuntimeJobState.PARTIAL
                if issues
                else RuntimeJobState.SUCCEEDED
            )

            return RuntimeJobResult(
                job=job,
                state=state,
                started_at=started_at,
                completed_at=utc_now(),
                resource_inputs=(
                    collected.resources
                ),
                relationship_inputs=(
                    collected.relationships
                ),
                metric_inputs=(
                    collected.metrics
                ),
                log_inputs=(
                    collected.logs
                ),
                span_inputs=(
                    collected.spans
                ),
                event_inputs=(
                    collected.events
                ),
                issues=issues,
                attributes={
                    "runtime.attempts": (
                        attempts
                    ),
                    **dict(
                        collected.attributes
                    ),
                },
            )

        except asyncio.TimeoutError as exc:
            return RuntimeJobResult(
                job=job,
                state=(
                    RuntimeJobState.TIMED_OUT
                ),
                started_at=started_at,
                completed_at=utc_now(),
                issues=(
                    self._issue(
                        job,
                        exc,
                        code="job_timed_out",
                        message=(
                            f"Collection job timed out after "
                            f"{job.timeout_seconds:g} seconds."
                            if job.timeout_seconds
                            is not None
                            else "Collection job timed out."
                        ),
                        severity=(
                            RuntimeIssueSeverity.ERROR
                        ),
                        retryable=(
                            self._config.retry_policy.retry_timeout_errors
                        ),
                    ),
                ),
            )

        except RuntimeDeadlineExceeded as exc:
            return RuntimeJobResult(
                job=job,
                state=(
                    RuntimeJobState.TIMED_OUT
                ),
                started_at=started_at,
                completed_at=utc_now(),
                issues=(
                    self._issue(
                        job,
                        exc,
                        code=(
                            "runtime_deadline_exceeded"
                        ),
                        severity=(
                            RuntimeIssueSeverity.ERROR
                        ),
                        retryable=False,
                    ),
                ),
            )

        except RuntimeCancelled as exc:
            return RuntimeJobResult(
                job=job,
                state=(
                    RuntimeJobState.CANCELLED
                ),
                started_at=started_at,
                completed_at=utc_now(),
                issues=(
                    self._issue(
                        job,
                        exc,
                        code=(
                            "runtime_cancelled"
                        ),
                        severity=(
                            RuntimeIssueSeverity.WARNING
                        ),
                        retryable=False,
                    ),
                ),
            )

        except asyncio.CancelledError:
            raise

        except BaseException as exc:
            retryable = is_retryable_failure(
                exc,
                policy=(
                    self._config.retry_policy
                ),
            )

            severity = (
                RuntimeIssueSeverity.CRITICAL
                if isinstance(
                    exc,
                    (
                        MemoryError,
                        SystemError,
                    ),
                )
                else RuntimeIssueSeverity.ERROR
            )

            if (
                severity
                == RuntimeIssueSeverity.CRITICAL
                and self._config.stop_on_critical_failure
            ):
                context.cancel()

            return RuntimeJobResult(
                job=job,
                state=(
                    RuntimeJobState.FAILED
                ),
                started_at=started_at,
                completed_at=utc_now(),
                issues=(
                    self._issue(
                        job,
                        exc,
                        code=(
                            _error_category(
                                exc
                            )
                            or "collection_failed"
                        ),
                        severity=severity,
                        retryable=retryable,
                    ),
                ),
            )

    def _issue(
        self,
        job: RuntimeCollectionJob,
        exc: BaseException,
        *,
        code: str,
        severity: RuntimeIssueSeverity,
        retryable: bool | None,
        message: str | None = None,
    ) -> RuntimeIssue:
        """Build one safe job issue."""

        target = job.target

        return RuntimeIssue(
            code=code,
            message=(
                message
                or _safe_exception_message(
                    exc
                )
            ),
            severity=severity,
            stage=(
                RuntimeStage.COLLECTION
            ),
            provider=target.provider,
            platform=target.platform,
            account_id=target.account_id,
            region=target.region,
            job_id=job.job_id,
            retryable=retryable,
            attributes={
                "exception.type": (
                    type(
                        exc
                    ).__name__
                ),
                "runtime.phases": (
                    job.phases
                ),
            },
        )

    def _provider_issues(
        self,
        job: RuntimeCollectionJob,
        issues: Sequence[Any],
    ) -> tuple[
        RuntimeIssue,
        ...
    ]:
        """Convert provider result issues into safe runtime issues."""

        output: list[
            RuntimeIssue
        ] = []

        target = job.target

        for raw in issues:
            if isinstance(
                raw,
                RuntimeIssue,
            ):
                output.append(
                    raw
                )

                continue

            code = (
                _optional_text(
                    getattr(
                        raw,
                        "code",
                        None,
                    )
                )
                or "provider_collection_issue"
            )

            message = (
                _optional_text(
                    getattr(
                        raw,
                        "message",
                        None,
                    )
                )
                or _safe_exception_message(
                    raw
                    if isinstance(
                        raw,
                        BaseException,
                    )
                    else Exception(
                        str(
                            raw
                        )
                    )
                )
            )

            output.append(
                RuntimeIssue(
                    code=code,
                    message=message,
                    severity=(
                        RuntimeIssueSeverity.WARNING
                    ),
                    stage=(
                        RuntimeStage.COLLECTION
                    ),
                    provider=target.provider,
                    platform=target.platform,
                    account_id=target.account_id,
                    region=target.region,
                    job_id=job.job_id,
                    retryable=(
                        getattr(
                            raw,
                            "retryable",
                            None,
                        )
                    ),
                )
            )

        return tuple(
            output
        )

    async def execute(
        self,
        plan: RuntimeCollectionPlan,
        *,
        context: RuntimeContext | None = None,
    ) -> RuntimeExecutionResult:
        """Execute all collection-plan jobs with partial-success semantics."""

        context = (
            context
            or RuntimeContext(
                run_id=plan.run_id
            )
        )

        if (
            context.run_id
            != plan.run_id
        ):
            raise ValueError(
                "runtime context run_id does not "
                "match collection plan run_id"
            )

        started_at = utc_now()

        tasks = [
            asyncio.create_task(
                self._run_job(
                    job,
                    context,
                ),
                name=(
                    "cld-runtime-"
                    + job.job_id
                ),
            )
            for job in plan.jobs
        ]

        job_results: list[
            RuntimeJobResult
        ] = []

        close_issues: tuple[
            RuntimeIssue,
            ...
        ] = ()

        try:
            # gather preserves the plan's task order, making executor output
            # deterministic despite concurrent execution.
            job_results = list(
                await asyncio.gather(
                    *tasks
                )
            )

        except asyncio.CancelledError:
            context.cancel()

            for task in tasks:
                task.cancel()

            await asyncio.gather(
                *tasks,
                return_exceptions=True,
            )

            raise

        finally:
            close_issues = await self.close()

        issues = tuple(
            issue
            for result
            in job_results
            for issue
            in result.issues
        ) + close_issues

        return RuntimeExecutionResult(
            plan=plan,
            jobs=tuple(
                job_results
            ),
            issues=issues,
            started_at=started_at,
            completed_at=utc_now(),
            attributes={
                "executor.maximum_concurrency": (
                    self._config.maximum_concurrency
                ),
                "executor.adapter_count": len(
                    self._leases
                ),
                "executor.reuse_adapters": (
                    self._config.reuse_adapters
                ),
                **dict(
                    self._config.attributes
                ),
            },
        )


# ---------------------------------------------------------------------------
# Convenience function
# ---------------------------------------------------------------------------

async def execute_collection_plan(
    plan: RuntimeCollectionPlan,
    *,
    adapter_factory: ProviderAdapterFactory,
    request_builder: ProviderRequestBuilder = (
        build_provider_request
    ),
    window: ProviderCollectionWindow | None = None,
    config: RuntimeExecutorConfig | None = None,
    context: RuntimeContext | None = None,
) -> RuntimeExecutionResult:
    """Execute a runtime collection plan."""

    executor = RuntimeExecutor(
        adapter_factory=adapter_factory,
        request_builder=request_builder,
        window=window,
        config=config,
    )

    return await executor.execute(
        plan,
        context=context,
    )


# ---------------------------------------------------------------------------
# Public API
# ---------------------------------------------------------------------------

__all__ = [
    "ProviderAdapterFactory",
    "ProviderCollectedInputs",
    "ProviderRequestBuilder",
    "ProviderRuntimeAdapter",
    "RuntimeExecutionResult",
    "RuntimeExecutor",
    "RuntimeExecutorConfig",
    "RuntimeRetryPolicy",
    "build_provider_request",
    "classify_phase_result",
    "execute_collection_plan",
    "extract_collected_inputs",
    "is_retryable_failure",
    "utc_now",
]
