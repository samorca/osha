"""
End-to-end runtime pipeline for OSHA multi-cloud collection.

The runtime pipeline coordinates:

    discovered RuntimeTarget values
                |
                v
       RuntimeCollectionPlan
                |
                v
        RuntimeExecutor
                |
                v
      provider input records
                |
                v
     NormalizationPipeline
                |
                v
       TelemetryPipeline
                |
                v
          RuntimeResult

Responsibilities:

- create a collection plan
- execute jobs with bounded concurrency
- preserve partial provider success
- merge provider normalization inputs
- invoke the canonical normalization layer
- invoke the telemetry intelligence layer
- determine the overall runtime state
- record safe issues and stage timing
- expose one complete RuntimeResult

The runtime pipeline is provider-neutral.

Provider-specific adapter construction remains injectable through
adapter_factory.

Normalization remains injectable through normalization_runner because the
exact NormalizationPipeline input contract may evolve independently from the
runtime layer.

Telemetry remains injectable through telemetry_runner, although the default
implementation uses telemetry.TelemetryPipeline.

Partial-success principle:

If one account, project, subscription, region, or telemetry signal fails,
successful records from unrelated jobs remain available for normalization
and telemetry analysis.
"""

from __future__ import annotations

import asyncio
import inspect
import uuid
from collections import Counter
from collections.abc import (
    Awaitable,
    Callable,
    Iterable,
    Mapping,
    Sequence,
)
from dataclasses import dataclass, field
from datetime import datetime, timezone
from types import MappingProxyType
from typing import Any

from ..providers.base import (
    ProviderCollectionWindow,
)
from ..telemetry.pipeline import (
    TelemetryPipeline,
    TelemetryPipelineConfig,
    TelemetryPipelineResult,
)
from .context import (
    RuntimeContext,
)
from .errors import (
    RuntimeCancelled,
    RuntimeConfigurationError,
    RuntimeDeadlineExceeded,
    RuntimeExecutionError,
    RuntimePlanningError,
)
from .executor import (
    ProviderAdapterFactory,
    ProviderRequestBuilder,
    RuntimeExecutionResult,
    RuntimeExecutor,
    RuntimeExecutorConfig,
    build_provider_request,
)
from .models import (
    RuntimeCollectionPlan,
    RuntimeIssue,
    RuntimeIssueSeverity,
    RuntimeJobResult,
    RuntimeJobState,
    RuntimeResult,
    RuntimeStage,
    RuntimeStageRecord,
    RuntimeState,
    RuntimeTarget,
)
from .scheduler import (
    RuntimeScheduler,
    RuntimeSchedulerConfig,
)


# ---------------------------------------------------------------------------
# Callable contracts
# ---------------------------------------------------------------------------

NormalizationRunner = Callable[
    [
        "RuntimeCollectedInputs",
    ],
    Any | Awaitable[Any],
]

TelemetryRunner = Callable[
    [
        Any,
    ],
    Any | Awaitable[Any],
]


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def utc_now() -> datetime:
    """Return timezone-aware UTC time."""

    return datetime.now(
        timezone.utc
    )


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
    """Await a value when necessary."""

    if inspect.isawaitable(
        value
    ):
        return await value

    return value


def new_run_id(
    *,
    prefix: str = "run",
) -> str:
    """Create an opaque runtime identifier."""

    selected_prefix = (
        prefix.strip()
        or "run"
    )

    return (
        selected_prefix
        + "-"
        + uuid.uuid4().hex
    )


def _safe_exception_message(
    exc: BaseException,
    *,
    maximum_length: int = 1024,
) -> str:
    """Return bounded exception text for runtime issues."""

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


def _result_sequence(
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

        return (
            item,
        )

    return ()


# ---------------------------------------------------------------------------
# Merged provider inputs
# ---------------------------------------------------------------------------

@dataclass(
    frozen=True,
    slots=True,
    kw_only=True,
)
class RuntimeCollectedInputs:
    """
    Merged provider normalization inputs.

    This object is the stable boundary between runtime execution and the
    normalization layer.
    """

    resources: tuple[Any, ...] = ()

    relationships: tuple[Any, ...] = ()

    metrics: tuple[Any, ...] = ()

    logs: tuple[Any, ...] = ()

    spans: tuple[Any, ...] = ()

    events: tuple[Any, ...] = ()

    source_jobs: tuple[str, ...] = ()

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
            "source_jobs",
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

    @property
    def record_count(
        self,
    ) -> int:
        """Return merged provider-record count."""

        return sum(
            len(
                collection
            )
            for collection
            in (
                self.resources,
                self.relationships,
                self.metrics,
                self.logs,
                self.spans,
                self.events,
            )
        )

    def summary(
        self,
    ) -> dict[str, Any]:
        """Return safe merged-input summary."""

        return {
            "resource_count": len(
                self.resources
            ),
            "relationship_count": len(
                self.relationships
            ),
            "metric_count": len(
                self.metrics
            ),
            "log_count": len(
                self.logs
            ),
            "span_count": len(
                self.spans
            ),
            "event_count": len(
                self.events
            ),
            "record_count": (
                self.record_count
            ),
            "source_job_count": len(
                self.source_jobs
            ),
        }


def merge_job_inputs(
    jobs: Sequence[
        RuntimeJobResult
    ],
    *,
    include_partial: bool = True,
) -> RuntimeCollectedInputs:
    """Merge useful provider inputs from completed jobs."""

    accepted_states = {
        RuntimeJobState.SUCCEEDED,
    }

    if include_partial:
        accepted_states.add(
            RuntimeJobState.PARTIAL
        )

    selected = tuple(
        job
        for job
        in jobs
        if job.state
        in accepted_states
    )

    return RuntimeCollectedInputs(
        resources=tuple(
            record
            for job in selected
            for record
            in job.resource_inputs
        ),
        relationships=tuple(
            record
            for job in selected
            for record
            in job.relationship_inputs
        ),
        metrics=tuple(
            record
            for job in selected
            for record
            in job.metric_inputs
        ),
        logs=tuple(
            record
            for job in selected
            for record
            in job.log_inputs
        ),
        spans=tuple(
            record
            for job in selected
            for record
            in job.span_inputs
        ),
        events=tuple(
            record
            for job in selected
            for record
            in job.event_inputs
        ),
        source_jobs=tuple(
            job.job.job_id
            for job
            in selected
        ),
        attributes={
            "runtime.accepted_job_count": len(
                selected
            ),
            "runtime.total_job_count": len(
                jobs
            ),
        },
    )


# ---------------------------------------------------------------------------
# Default normalization bridge
# ---------------------------------------------------------------------------

async def default_normalization_runner(
    collected: RuntimeCollectedInputs,
) -> Any:
    """
    Invoke the project normalization pipeline.

    This bridge intentionally uses local imports to keep runtime package
    imports lightweight and reduce circular-import risk.

    If the project's normalization API differs, replace this one function or
    inject normalization_runner into RuntimePipeline.
    """

    from ..normalization.pipeline import (
        NormalizationPipeline,
    )

    pipeline = NormalizationPipeline()

    # Preferred contract: normalize one input envelope.
    run_method = getattr(
        pipeline,
        "run",
        None,
    )

    if run_method is None:
        raise RuntimeConfigurationError(
            "NormalizationPipeline does not define run()"
        )

    try:
        result = run_method(
            collected
        )

    except TypeError as envelope_error:
        # Compatibility contract: separate keyword collections.
        try:
            result = run_method(
                resources=collected.resources,
                relationships=(
                    collected.relationships
                ),
                metrics=collected.metrics,
                logs=collected.logs,
                spans=collected.spans,
                events=collected.events,
            )

        except TypeError:
            raise RuntimeConfigurationError(
                "NormalizationPipeline.run() accepts neither "
                "RuntimeCollectedInputs nor separate canonical "
                "input collections. Inject a normalization_runner "
                "matching the project normalization contract."
            ) from envelope_error

    return await _maybe_await(
        result
    )


# ---------------------------------------------------------------------------
# Default telemetry bridge
# ---------------------------------------------------------------------------

def build_telemetry_runner(
    config: TelemetryPipelineConfig | None,
) -> TelemetryRunner:
    """Build the default telemetry runner."""

    pipeline = TelemetryPipeline(
        config=config,
    )

    async def run(
        normalization_result: Any,
    ) -> TelemetryPipelineResult:
        return await pipeline.run_async(
            normalization_result
        )

    return run


# ---------------------------------------------------------------------------
# Runtime configuration
# ---------------------------------------------------------------------------

@dataclass(
    frozen=True,
    slots=True,
    kw_only=True,
)
class RuntimePipelineConfig:
    """End-to-end runtime configuration."""

    scheduler: RuntimeSchedulerConfig = field(
        default_factory=RuntimeSchedulerConfig
    )

    executor: RuntimeExecutorConfig = field(
        default_factory=RuntimeExecutorConfig
    )

    telemetry: (
        TelemetryPipelineConfig
        | None
    ) = field(
        default_factory=TelemetryPipelineConfig
    )

    run_normalization: bool = True

    run_telemetry: bool = True

    normalize_partial_results: bool = True

    analyze_partial_results: bool = True

    fail_if_no_targets: bool = False

    fail_if_no_records: bool = False

    overall_timeout_seconds: float | None = None

    collection_window: (
        ProviderCollectionWindow
        | None
    ) = None

    attributes: Mapping[str, Any] = field(
        default_factory=lambda: MappingProxyType({})
    )

    def __post_init__(self) -> None:
        if (
            self.run_telemetry
            and not self.run_normalization
        ):
            raise ValueError(
                "telemetry requires normalization"
            )

        if (
            self.overall_timeout_seconds
            is not None
            and self.overall_timeout_seconds <= 0
        ):
            raise ValueError(
                "overall_timeout_seconds must be positive"
            )

        object.__setattr__(
            self,
            "attributes",
            _freeze_mapping(
                self.attributes
            ),
        )


# ---------------------------------------------------------------------------
# Runtime pipeline
# ---------------------------------------------------------------------------

class RuntimePipeline:
    """Coordinates scheduling, execution, normalization, and telemetry."""

    __slots__ = (
        "_adapter_factory",
        "_request_builder",
        "_normalization_runner",
        "_telemetry_runner",
        "_config",
    )

    def __init__(
        self,
        *,
        adapter_factory: ProviderAdapterFactory,
        config: RuntimePipelineConfig | None = None,
        request_builder: ProviderRequestBuilder = (
            build_provider_request
        ),
        normalization_runner: (
            NormalizationRunner
            | None
        ) = None,
        telemetry_runner: (
            TelemetryRunner
            | None
        ) = None,
    ) -> None:
        self._adapter_factory = (
            adapter_factory
        )

        self._request_builder = (
            request_builder
        )

        self._config = (
            config
            or RuntimePipelineConfig()
        )

        self._normalization_runner = (
            normalization_runner
            or default_normalization_runner
        )

        self._telemetry_runner = (
            telemetry_runner
            or build_telemetry_runner(
                self._config.telemetry
            )
        )

    @property
    def config(
        self,
    ) -> RuntimePipelineConfig:
        """Return pipeline configuration."""

        return self._config

    async def run(
        self,
        targets: Iterable[
            RuntimeTarget
        ],
        *,
        run_id: str | None = None,
        context: RuntimeContext | None = None,
    ) -> RuntimeResult:
        """Run one complete multi-cloud collection cycle."""

        selected_run_id = (
            run_id
            or (
                context.run_id
                if context is not None
                else new_run_id()
            )
        )

        if context is None:
            if (
                self._config.overall_timeout_seconds
                is not None
            ):
                context = RuntimeContext.with_timeout(
                    selected_run_id,
                    timeout_seconds=(
                        self._config.overall_timeout_seconds
                    ),
                    attributes={
                        "runtime.created_by_pipeline": True,
                    },
                )

            else:
                context = RuntimeContext(
                    run_id=selected_run_id,
                    attributes={
                        "runtime.created_by_pipeline": True,
                    },
                )

        elif (
            context.run_id
            != selected_run_id
        ):
            raise RuntimeConfigurationError(
                "context run_id does not match "
                "requested runtime run_id"
            )

        started_at = utc_now()

        stages: list[
            RuntimeStageRecord
        ] = []

        issues: list[
            RuntimeIssue
        ] = []

        plan: RuntimeCollectionPlan | None = None

        execution: RuntimeExecutionResult | None = None

        normalization_result: Any | None = None

        telemetry_result: Any | None = None

        collected = RuntimeCollectedInputs()

        # ---------------------------------------------------------------
        # Planning
        # ---------------------------------------------------------------

        planning_started = utc_now()

        try:
            context.check()

            scheduler = RuntimeScheduler(
                config=(
                    self._config.scheduler
                )
            )

            plan = scheduler.build(
                selected_run_id,
                targets,
            )

            if (
                self._config.fail_if_no_targets
                and not plan.targets
            ):
                raise RuntimePlanningError(
                    "runtime plan contains no targets"
                )

            planning_completed = utc_now()

            stages.append(
                RuntimeStageRecord(
                    stage=RuntimeStage.PLANNING,
                    started_at=planning_started,
                    completed_at=planning_completed,
                    completed_count=len(
                        plan.jobs
                    ),
                    failed_count=0,
                    attributes={
                        "target_count": len(
                            plan.targets
                        ),
                        "job_count": len(
                            plan.jobs
                        ),
                    },
                )
            )

        except BaseException as exc:
            planning_completed = utc_now()

            stages.append(
                RuntimeStageRecord(
                    stage=RuntimeStage.PLANNING,
                    started_at=planning_started,
                    completed_at=planning_completed,
                    completed_count=0,
                    failed_count=1,
                )
            )

            issues.append(
                _pipeline_issue(
                    exc,
                    code="runtime_planning_failed",
                    stage=RuntimeStage.PLANNING,
                    severity=(
                        RuntimeIssueSeverity.ERROR
                    ),
                )
            )

            empty_plan = RuntimeCollectionPlan(
                run_id=selected_run_id,
                targets=(),
                jobs=(),
            )

            return RuntimeResult(
                run_id=selected_run_id,
                state=(
                    RuntimeState.CANCELLED
                    if isinstance(
                        exc,
                        RuntimeCancelled,
                    )
                    else RuntimeState.FAILED
                ),
                plan=empty_plan,
                jobs=(),
                issues=tuple(
                    issues
                ),
                stages=tuple(
                    stages
                ),
                started_at=started_at,
                completed_at=utc_now(),
                attributes={
                    "runtime.failed_stage": (
                        RuntimeStage.PLANNING.value
                    ),
                },
            )

        assert plan is not None

        # ---------------------------------------------------------------
        # Collection
        # ---------------------------------------------------------------

        collection_started = utc_now()

        try:
            context.check()

            executor = RuntimeExecutor(
                adapter_factory=(
                    self._adapter_factory
                ),
                request_builder=(
                    self._request_builder
                ),
                window=(
                    self._config.collection_window
                ),
                config=(
                    self._config.executor
                ),
            )

            execution = await executor.execute(
                plan,
                context=context,
            )

            issues.extend(
                execution.issues
            )

            collected = merge_job_inputs(
                execution.jobs,
                include_partial=(
                    self._config.normalize_partial_results
                ),
            )

            collection_completed = utc_now()

            failed_jobs = sum(
                1
                for item
                in execution.jobs
                if item.state
                in {
                    RuntimeJobState.FAILED,
                    RuntimeJobState.TIMED_OUT,
                    RuntimeJobState.CANCELLED,
                }
            )

            stages.append(
                RuntimeStageRecord(
                    stage=(
                        RuntimeStage.COLLECTION
                    ),
                    started_at=(
                        collection_started
                    ),
                    completed_at=(
                        collection_completed
                    ),
                    completed_count=sum(
                        1
                        for item
                        in execution.jobs
                        if item.state
                        in {
                            RuntimeJobState.SUCCEEDED,
                            RuntimeJobState.PARTIAL,
                        }
                    ),
                    failed_count=(
                        failed_jobs
                    ),
                    attributes={
                        "record_count": (
                            collected.record_count
                        ),
                        "partial_job_count": sum(
                            1
                            for item
                            in execution.jobs
                            if item.state
                            == RuntimeJobState.PARTIAL
                        ),
                    },
                )
            )

            if (
                self._config.fail_if_no_records
                and collected.record_count == 0
            ):
                raise RuntimeExecutionError(
                    "provider collection produced no records"
                )

        except (
            RuntimeCancelled,
            RuntimeDeadlineExceeded,
        ) as exc:
            collection_completed = utc_now()

            issues.append(
                _pipeline_issue(
                    exc,
                    code=(
                        "runtime_cancelled"
                        if isinstance(
                            exc,
                            RuntimeCancelled
                        )
                        else "runtime_deadline_exceeded"
                    ),
                    stage=(
                        RuntimeStage.COLLECTION
                    ),
                    severity=(
                        RuntimeIssueSeverity.ERROR
                    ),
                )
            )

            stages.append(
                RuntimeStageRecord(
                    stage=(
                        RuntimeStage.COLLECTION
                    ),
                    started_at=(
                        collection_started
                    ),
                    completed_at=(
                        collection_completed
                    ),
                    completed_count=0,
                    failed_count=len(
                        plan.jobs
                    ),
                )
            )

            return RuntimeResult(
                run_id=selected_run_id,
                state=(
                    RuntimeState.CANCELLED
                    if isinstance(
                        exc,
                        RuntimeCancelled
                    )
                    else RuntimeState.FAILED
                ),
                plan=plan,
                jobs=(
                    execution.jobs
                    if execution
                    else ()
                ),
                issues=tuple(
                    issues
                ),
                stages=tuple(
                    stages
                ),
                started_at=started_at,
                completed_at=utc_now(),
                attributes={
                    "runtime.failed_stage": (
                        RuntimeStage.COLLECTION.value
                    ),
                },
            )

        except BaseException as exc:
            collection_completed = utc_now()

            issues.append(
                _pipeline_issue(
                    exc,
                    code=(
                        "runtime_collection_failed"
                    ),
                    stage=(
                        RuntimeStage.COLLECTION
                    ),
                    severity=(
                        RuntimeIssueSeverity.ERROR
                    ),
                )
            )

            if not any(
                item.stage
                == RuntimeStage.COLLECTION
                and item.started_at
                == collection_started
                for item
                in stages
            ):
                stages.append(
                    RuntimeStageRecord(
                        stage=(
                            RuntimeStage.COLLECTION
                        ),
                        started_at=(
                            collection_started
                        ),
                        completed_at=(
                            collection_completed
                        ),
                        completed_count=(
                            len(
                                execution.jobs
                            )
                            if execution
                            else 0
                        ),
                        failed_count=1,
                    )
                )

        jobs = (
            execution.jobs
            if execution
            else ()
        )

        # ---------------------------------------------------------------
        # Normalization
        # ---------------------------------------------------------------

        if (
            self._config.run_normalization
            and (
                collected.record_count > 0
                or not self._config.fail_if_no_records
            )
        ):
            normalization_started = utc_now()

            try:
                context.check()

                normalization_result = (
                    await _maybe_await(
                        self._normalization_runner(
                            collected
                        )
                    )
                )

                normalization_completed = (
                    utc_now()
                )

                stages.append(
                    RuntimeStageRecord(
                        stage=(
                            RuntimeStage.NORMALIZATION
                        ),
                        started_at=(
                            normalization_started
                        ),
                        completed_at=(
                            normalization_completed
                        ),
                        completed_count=(
                            _normalization_output_count(
                                normalization_result
                            )
                        ),
                        failed_count=0,
                        attributes={
                            "input_record_count": (
                                collected.record_count
                            ),
                        },
                    )
                )

            except BaseException as exc:
                normalization_completed = (
                    utc_now()
                )

                issues.append(
                    _pipeline_issue(
                        exc,
                        code=(
                            "runtime_normalization_failed"
                        ),
                        stage=(
                            RuntimeStage.NORMALIZATION
                        ),
                        severity=(
                            RuntimeIssueSeverity.ERROR
                        ),
                    )
                )

                stages.append(
                    RuntimeStageRecord(
                        stage=(
                            RuntimeStage.NORMALIZATION
                        ),
                        started_at=(
                            normalization_started
                        ),
                        completed_at=(
                            normalization_completed
                        ),
                        completed_count=0,
                        failed_count=1,
                        attributes={
                            "input_record_count": (
                                collected.record_count
                            ),
                        },
                    )
                )

        # ---------------------------------------------------------------
        # Telemetry
        # ---------------------------------------------------------------

        if (
            self._config.run_telemetry
            and normalization_result
            is not None
            and (
                self._config.analyze_partial_results
                or not _has_failed_jobs(
                    jobs
                )
            )
        ):
            telemetry_started = utc_now()

            try:
                context.check()

                telemetry_result = (
                    await _maybe_await(
                        self._telemetry_runner(
                            normalization_result
                        )
                    )
                )

                telemetry_completed = utc_now()

                stages.append(
                    RuntimeStageRecord(
                        stage=(
                            RuntimeStage.TELEMETRY
                        ),
                        started_at=(
                            telemetry_started
                        ),
                        completed_at=(
                            telemetry_completed
                        ),
                        completed_count=(
                            _telemetry_output_count(
                                telemetry_result
                            )
                        ),
                        failed_count=0,
                    )
                )

            except BaseException as exc:
                telemetry_completed = utc_now()

                issues.append(
                    _pipeline_issue(
                        exc,
                        code=(
                            "runtime_telemetry_failed"
                        ),
                        stage=(
                            RuntimeStage.TELEMETRY
                        ),
                        severity=(
                            RuntimeIssueSeverity.ERROR
                        ),
                    )
                )

                stages.append(
                    RuntimeStageRecord(
                        stage=(
                            RuntimeStage.TELEMETRY
                        ),
                        started_at=(
                            telemetry_started
                        ),
                        completed_at=(
                            telemetry_completed
                        ),
                        completed_count=0,
                        failed_count=1,
                    )
                )

        completed_at = utc_now()

        state = determine_runtime_state(
            jobs,
            normalization_result=(
                normalization_result
            ),
            telemetry_result=(
                telemetry_result
            ),
            issues=issues,
            cancelled=context.cancelled,
        )

        return RuntimeResult(
            run_id=selected_run_id,
            state=state,
            plan=plan,
            jobs=jobs,
            normalization=(
                normalization_result
            ),
            telemetry=telemetry_result,
            issues=tuple(
                issues
            ),
            stages=tuple(
                stages
            ),
            started_at=started_at,
            completed_at=completed_at,
            attributes={
                "runtime.input_record_count": (
                    collected.record_count
                ),
                "runtime.normalization_completed": (
                    normalization_result
                    is not None
                ),
                "runtime.telemetry_completed": (
                    telemetry_result
                    is not None
                ),
                **dict(
                    self._config.attributes
                ),
            },
        )

    def run_sync(
        self,
        targets: Iterable[
            RuntimeTarget
        ],
        *,
        run_id: str | None = None,
        context: RuntimeContext | None = None,
    ) -> RuntimeResult:
        """
        Run the asynchronous runtime pipeline from synchronous code.

        Do not call this method from an active event loop. Use await run()
        instead.
        """

        try:
            asyncio.get_running_loop()

        except RuntimeError:
            return asyncio.run(
                self.run(
                    targets,
                    run_id=run_id,
                    context=context,
                )
            )

        raise RuntimeConfigurationError(
            "run_sync() cannot be used from an active "
            "event loop; await RuntimePipeline.run()"
        )


# ---------------------------------------------------------------------------
# Result counts
# ---------------------------------------------------------------------------

def _normalization_output_count(
    result: Any,
) -> int:
    """Estimate canonical output record count."""

    return sum(
        len(
            _result_sequence(
                result,
                *names,
            )
        )
        for names in (
            (
                "resources",
            ),
            (
                "relationships",
            ),
            (
                "metrics",
            ),
            (
                "logs",
            ),
            (
                "spans",
            ),
            (
                "traces",
            ),
            (
                "events",
            ),
        )
    )


def _telemetry_output_count(
    result: Any,
) -> int:
    """Estimate telemetry intelligence output count."""

    snapshot = getattr(
        result,
        "snapshot",
        None,
    )

    if snapshot is not None:
        return sum(
            len(
                _result_sequence(
                    snapshot,
                    name,
                )
            )
            for name in (
                "signals",
                "correlations",
                "health",
                "incidents",
            )
        )

    return sum(
        len(
            _result_sequence(
                result,
                name,
            )
        )
        for name in (
            "signals",
            "correlations",
            "health",
            "incidents",
        )
    )


# ---------------------------------------------------------------------------
# Runtime state
# ---------------------------------------------------------------------------

def _has_failed_jobs(
    jobs: Sequence[
        RuntimeJobResult
    ],
) -> bool:
    """Return whether jobs contain non-success states."""

    return any(
        job.state
        not in {
            RuntimeJobState.SUCCEEDED,
        }
        for job
        in jobs
    )


def determine_runtime_state(
    jobs: Sequence[
        RuntimeJobResult
    ],
    *,
    normalization_result: Any | None,
    telemetry_result: Any | None,
    issues: Sequence[
        RuntimeIssue
    ] = (),
    cancelled: bool = False,
) -> RuntimeState:
    """Determine overall runtime state."""

    if cancelled:
        return RuntimeState.CANCELLED

    if not jobs:
        if any(
            issue.severity
            in {
                RuntimeIssueSeverity.ERROR,
                RuntimeIssueSeverity.CRITICAL,
            }
            for issue
            in issues
        ):
            return RuntimeState.FAILED

        return RuntimeState.COMPLETED

    successful = sum(
        1
        for job
        in jobs
        if job.state
        == RuntimeJobState.SUCCEEDED
    )

    partial = sum(
        1
        for job
        in jobs
        if job.state
        == RuntimeJobState.PARTIAL
    )

    useful_records = sum(
        job.record_count
        for job
        in jobs
        if job.state
        in {
            RuntimeJobState.SUCCEEDED,
            RuntimeJobState.PARTIAL,
        }
    )

    failed = sum(
        1
        for job
        in jobs
        if job.state
        in {
            RuntimeJobState.FAILED,
            RuntimeJobState.TIMED_OUT,
            RuntimeJobState.CANCELLED,
        }
    )

    skipped = sum(
        1
        for job
        in jobs
        if job.state
        == RuntimeJobState.SKIPPED
    )

    downstream_failure = (
        normalization_result is None
        or telemetry_result is None
        and any(
            issue.stage
            in {
                RuntimeStage.NORMALIZATION,
                RuntimeStage.TELEMETRY,
            }
            and issue.severity
            in {
                RuntimeIssueSeverity.ERROR,
                RuntimeIssueSeverity.CRITICAL,
            }
            for issue
            in issues
        )
    )

    if (
        useful_records == 0
        and failed > 0
        and successful == 0
        and partial == 0
    ):
        return RuntimeState.FAILED

    if (
        failed > 0
        or partial > 0
        or skipped > 0
        or downstream_failure
    ):
        return RuntimeState.PARTIAL

    return RuntimeState.COMPLETED


# ---------------------------------------------------------------------------
# Issue creation
# ---------------------------------------------------------------------------

def _pipeline_issue(
    exc: BaseException,
    *,
    code: str,
    stage: RuntimeStage,
    severity: RuntimeIssueSeverity,
) -> RuntimeIssue:
    """Build a safe pipeline-level issue."""

    return RuntimeIssue(
        code=code,
        message=_safe_exception_message(
            exc
        ),
        severity=severity,
        stage=stage,
        retryable=False,
        attributes={
            "exception.type": (
                type(
                    exc
                ).__name__
            ),
        },
    )


# ---------------------------------------------------------------------------
# Convenience functions
# ---------------------------------------------------------------------------

async def run_runtime_pipeline(
    targets: Iterable[
        RuntimeTarget
    ],
    *,
    adapter_factory: ProviderAdapterFactory,
    config: RuntimePipelineConfig | None = None,
    request_builder: ProviderRequestBuilder = (
        build_provider_request
    ),
    normalization_runner: (
        NormalizationRunner
        | None
    ) = None,
    telemetry_runner: (
        TelemetryRunner
        | None
    ) = None,
    run_id: str | None = None,
    context: RuntimeContext | None = None,
) -> RuntimeResult:
    """Run one complete multi-cloud runtime cycle."""

    pipeline = RuntimePipeline(
        adapter_factory=adapter_factory,
        config=config,
        request_builder=request_builder,
        normalization_runner=(
            normalization_runner
        ),
        telemetry_runner=(
            telemetry_runner
        ),
    )

    return await pipeline.run(
        targets,
        run_id=run_id,
        context=context,
    )


def run_runtime_pipeline_sync(
    targets: Iterable[
        RuntimeTarget
    ],
    *,
    adapter_factory: ProviderAdapterFactory,
    config: RuntimePipelineConfig | None = None,
    request_builder: ProviderRequestBuilder = (
        build_provider_request
    ),
    normalization_runner: (
        NormalizationRunner
        | None
    ) = None,
    telemetry_runner: (
        TelemetryRunner
        | None
    ) = None,
    run_id: str | None = None,
    context: RuntimeContext | None = None,
) -> RuntimeResult:
    """Run one complete multi-cloud runtime cycle synchronously."""

    pipeline = RuntimePipeline(
        adapter_factory=adapter_factory,
        config=config,
        request_builder=request_builder,
        normalization_runner=(
            normalization_runner
        ),
        telemetry_runner=(
            telemetry_runner
        ),
    )

    return pipeline.run_sync(
        targets,
        run_id=run_id,
        context=context,
    )


# ---------------------------------------------------------------------------
# Public API
# ---------------------------------------------------------------------------

__all__ = [
    "NormalizationRunner",
    "RuntimeCollectedInputs",
    "RuntimePipeline",
    "RuntimePipelineConfig",
    "TelemetryRunner",
    "build_telemetry_runner",
    "default_normalization_runner",
    "determine_runtime_state",
    "merge_job_inputs",
    "new_run_id",
    "run_runtime_pipeline",
    "run_runtime_pipeline_sync",
    "utc_now",
]
