"""
Telemetry intelligence pipeline for the OSHA multi-cloud monitor.

The telemetry pipeline operates on an already-completed
NormalizationPipelineResult.

Processing order:

    NormalizationPipelineResult
                |
                +-- derive platform metrics
                |
                +-- correlate canonical evidence
                |
                +-- aggregate metrics/logs/traces/events/correlations
                |
                +-- synthesize resource health
                |
                +-- analyze dependency topology and blast radius
                |
                +-- synthesize operational incidents
                |
                v
        TelemetryPipelineResult
                |
                v
        TelemetrySnapshot

The ordering is deliberate:

1. Derived metrics depend only on canonical normalized data.
2. Correlation joins canonical evidence before aggregation.
3. Aggregation includes correlation counts.
4. Health consumes aggregates and correlation evidence.
5. Topology combines canonical relationships with health.
6. Incidents combine health, correlations, probable origins, and blast radius.

Boundary rules:

- provider-native metrics retain provider provenance
- platform-derived metrics retain derived provenance
- canonical logs remain logs
- canonical traces remain traces
- canonical events remain events
- aggregation does not mutate canonical records
- health is an inference, not provider truth
- fault-origin ranking is probabilistic
- incidents use probable-cause language unless stronger causal evidence exists
"""

from __future__ import annotations

import asyncio
from collections.abc import Mapping
from dataclasses import dataclass, field
from datetime import datetime, timezone
from enum import StrEnum
from types import MappingProxyType
from typing import Any

from ..normalization.pipeline import (
    NormalizationPipelineResult,
)
from .aggregation import (
    AggregationPolicy,
    AggregationResult,
    aggregate_telemetry,
)
from .correlation import (
    CorrelationPolicy,
    CorrelationResult,
    correlate_telemetry,
)
from .derived_metrics import (
    DerivedMetricPolicy,
    DerivedMetricResult,
    derive_metrics,
)
from .health import (
    HealthPolicy,
    HealthResult,
    synthesize_health,
)
from .incidents import (
    IncidentAnalysis,
    IncidentPolicy,
    IncidentResult,
    incidents_only,
    synthesize_incidents,
)
from .models import (
    TelemetrySnapshot,
    TelemetryWindow,
)
from .topology import (
    TopologyAnalysis,
    TopologyPolicy,
    analyze_topology,
)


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
    """Return an immutable shallow mapping."""

    return MappingProxyType(
        dict(
            values
            or {}
        )
    )


def _result_time(
    result: Any,
    names: tuple[str, ...],
) -> datetime | None:
    """Return the first timezone-aware datetime present on a result."""

    for name in names:
        value = getattr(
            result,
            name,
            None,
        )

        if not isinstance(
            value,
            datetime,
        ):
            continue

        if (
            value.tzinfo is None
            or value.utcoffset() is None
        ):
            continue

        return value.astimezone(
            timezone.utc
        )

    return None


def infer_telemetry_window(
    result: NormalizationPipelineResult,
) -> TelemetryWindow:
    """
    Infer the telemetry-analysis window from canonical observations.

    Preference order:

    1. timestamps present in logs, spans, events, and metrics
    2. normalization pipeline start/completion timestamps
    3. current UTC time as a zero-length fallback
    """

    timestamps: list[
        datetime
    ] = []

    for collection_name in (
        "metrics",
        "logs",
        "spans",
        "traces",
        "events",
    ):
        collection = getattr(
            result,
            collection_name,
            (),
        )

        for item in collection:
            for field_name in (
                "timestamp",
                "observed_timestamp",
                "start_time",
                "end_time",
                "created_at",
                "updated_at",
            ):
                value = getattr(
                    item,
                    field_name,
                    None,
                )

                if not isinstance(
                    value,
                    datetime,
                ):
                    continue

                if (
                    value.tzinfo is None
                    or value.utcoffset() is None
                ):
                    continue

                timestamps.append(
                    value.astimezone(
                        timezone.utc
                    )
                )

    if timestamps:
        return TelemetryWindow(
            start=min(
                timestamps
            ),
            end=max(
                timestamps
            ),
        )

    start = _result_time(
        result,
        (
            "started_at",
            "start_time",
            "created_at",
        ),
    )

    end = _result_time(
        result,
        (
            "completed_at",
            "end_time",
            "generated_at",
        ),
    )

    if (
        start is not None
        and end is not None
    ):
        if end < start:
            start, end = end, start

        return TelemetryWindow(
            start=start,
            end=end,
        )

    selected = (
        start
        or end
        or utc_now()
    )

    return TelemetryWindow(
        start=selected,
        end=selected,
    )


# ---------------------------------------------------------------------------
# Pipeline stages
# ---------------------------------------------------------------------------

class TelemetryPipelineStage(StrEnum):
    """Telemetry pipeline processing stages."""

    DERIVED_METRICS = "derived_metrics"

    CORRELATION = "correlation"

    AGGREGATION = "aggregation"

    HEALTH = "health"

    TOPOLOGY = "topology"

    INCIDENTS = "incidents"


@dataclass(
    frozen=True,
    slots=True,
    kw_only=True,
)
class TelemetryPipelineConfig:
    """Configuration for one telemetry intelligence pass."""

    derive_platform_metrics: bool = True

    correlate_signals: bool = True

    aggregate_signals: bool = True

    synthesize_resource_health: bool = True

    analyze_dependency_topology: bool = True

    synthesize_operational_incidents: bool = True

    anchor_resource_id: str | None = None

    window: TelemetryWindow | None = None

    derived_metric_policy: DerivedMetricPolicy = field(
        default_factory=DerivedMetricPolicy
    )

    correlation_policy: CorrelationPolicy = field(
        default_factory=CorrelationPolicy
    )

    aggregation_policy: AggregationPolicy = field(
        default_factory=AggregationPolicy
    )

    health_policy: HealthPolicy = field(
        default_factory=HealthPolicy
    )

    topology_policy: TopologyPolicy = field(
        default_factory=TopologyPolicy
    )

    incident_policy: IncidentPolicy = field(
        default_factory=IncidentPolicy
    )

    attributes: Mapping[str, Any] = field(
        default_factory=lambda: MappingProxyType({})
    )

    def __post_init__(self) -> None:
        anchor = (
            self.anchor_resource_id.strip()
            if (
                self.anchor_resource_id
                and self.anchor_resource_id.strip()
            )
            else None
        )

        object.__setattr__(
            self,
            "anchor_resource_id",
            anchor,
        )

        object.__setattr__(
            self,
            "attributes",
            _freeze_mapping(
                self.attributes
            ),
        )

        if (
            self.synthesize_resource_health
            and not self.aggregate_signals
        ):
            raise ValueError(
                "health synthesis requires aggregation"
            )

        if (
            self.analyze_dependency_topology
            and not self.synthesize_resource_health
        ):
            raise ValueError(
                "topology analysis requires health synthesis"
            )

        if (
            self.synthesize_operational_incidents
            and not self.analyze_dependency_topology
        ):
            raise ValueError(
                "incident synthesis requires topology analysis"
            )


# ---------------------------------------------------------------------------
# Stage record
# ---------------------------------------------------------------------------

@dataclass(
    frozen=True,
    slots=True,
    kw_only=True,
)
class TelemetryStageRecord:
    """Timing and output metadata for one pipeline stage."""

    stage: TelemetryPipelineStage

    started_at: datetime

    completed_at: datetime

    output_count: int

    attributes: Mapping[str, Any] = field(
        default_factory=lambda: MappingProxyType({})
    )

    def __post_init__(self) -> None:
        object.__setattr__(
            self,
            "started_at",
            _as_utc(
                "started_at",
                self.started_at,
            ),
        )

        object.__setattr__(
            self,
            "completed_at",
            _as_utc(
                "completed_at",
                self.completed_at,
            ),
        )

        if self.completed_at < self.started_at:
            raise ValueError(
                "completed_at must not precede started_at"
            )

        if self.output_count < 0:
            raise ValueError(
                "output_count must not be negative"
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
        """Return elapsed stage duration."""

        return (
            self.completed_at
            - self.started_at
        ).total_seconds()


# ---------------------------------------------------------------------------
# Detailed pipeline result
# ---------------------------------------------------------------------------

@dataclass(
    frozen=True,
    slots=True,
    kw_only=True,
)
class TelemetryPipelineResult:
    """Detailed result of one telemetry intelligence pass."""

    window: TelemetryWindow

    derived_metrics: DerivedMetricResult | None = None

    correlations: CorrelationResult | None = None

    aggregation: AggregationResult | None = None

    health: HealthResult | None = None

    topology: TopologyAnalysis | None = None

    incidents: IncidentResult | None = None

    snapshot: TelemetrySnapshot | None = None

    stages: tuple[
        TelemetryStageRecord,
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
            "stages",
            tuple(
                self.stages
            ),
        )

        object.__setattr__(
            self,
            "started_at",
            _as_utc(
                "started_at",
                self.started_at,
            ),
        )

        object.__setattr__(
            self,
            "completed_at",
            _as_utc(
                "completed_at",
                self.completed_at,
            ),
        )

        if self.completed_at < self.started_at:
            raise ValueError(
                "completed_at must not precede started_at"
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
        """Return total telemetry pipeline duration."""

        return (
            self.completed_at
            - self.started_at
        ).total_seconds()

    @property
    def incident_analyses(
        self,
    ) -> tuple[
        IncidentAnalysis,
        ...
    ]:
        """Return detailed incident analyses."""

        if self.incidents is None:
            return ()

        return self.incidents.incidents

    def summary(
        self,
    ) -> dict[str, Any]:
        """Return safe pipeline summary."""

        return {
            "window_start": (
                self.window.start.isoformat()
            ),
            "window_end": (
                self.window.end.isoformat()
            ),
            "duration_seconds": (
                self.duration_seconds
            ),
            "stages": [
                {
                    "stage": item.stage.value,
                    "duration_seconds": (
                        item.duration_seconds
                    ),
                    "output_count": (
                        item.output_count
                    ),
                }
                for item
                in self.stages
            ],
            "derived_metric_count": (
                len(
                    self.derived_metrics.metrics
                )
                if self.derived_metrics
                else 0
            ),
            "correlation_count": (
                len(
                    self.correlations.correlations
                )
                if self.correlations
                else 0
            ),
            "aggregate_count": (
                len(
                    self.aggregation.aggregates
                )
                if self.aggregation
                else 0
            ),
            "health_resource_count": (
                len(
                    self.health.resources
                )
                if self.health
                else 0
            ),
            "fault_origin_count": (
                len(
                    self.topology.fault_origins
                )
                if self.topology
                else 0
            ),
            "incident_count": (
                len(
                    self.incidents.incidents
                )
                if self.incidents
                else 0
            ),
            "started_at": (
                self.started_at.isoformat()
            ),
            "completed_at": (
                self.completed_at.isoformat()
            ),
        }


# ---------------------------------------------------------------------------
# Pipeline implementation
# ---------------------------------------------------------------------------

class TelemetryPipeline:
    """Orchestrates provider-neutral telemetry intelligence."""

    __slots__ = (
        "_config",
    )

    def __init__(
        self,
        *,
        config: TelemetryPipelineConfig | None = None,
    ) -> None:
        self._config = (
            config
            or TelemetryPipelineConfig()
        )

    @property
    def config(
        self,
    ) -> TelemetryPipelineConfig:
        """Return pipeline configuration."""

        return self._config

    def run(
        self,
        result: NormalizationPipelineResult,
    ) -> TelemetryPipelineResult:
        """Run telemetry processing synchronously."""

        started_at = utc_now()

        window = (
            self._config.window
            or infer_telemetry_window(
                result
            )
        )

        stages: list[
            TelemetryStageRecord
        ] = []

        derived_result: (
            DerivedMetricResult
            | None
        ) = None

        correlation_result: (
            CorrelationResult
            | None
        ) = None

        aggregation_result: (
            AggregationResult
            | None
        ) = None

        health_result: (
            HealthResult
            | None
        ) = None

        topology_result: (
            TopologyAnalysis
            | None
        ) = None

        incident_result: (
            IncidentResult
            | None
        ) = None

        # ---------------------------------------------------------------
        # Derived metrics
        # ---------------------------------------------------------------

        if self._config.derive_platform_metrics:
            stage_started = utc_now()

            derived_result = derive_metrics(
                result,
                anchor_resource_id=(
                    self._config.anchor_resource_id
                ),
                window=window,
                observed_at=(
                    window.end
                ),
                policy=(
                    self._config.derived_metric_policy
                ),
            )

            stage_completed = utc_now()

            stages.append(
                TelemetryStageRecord(
                    stage=(
                        TelemetryPipelineStage.DERIVED_METRICS
                    ),
                    started_at=stage_started,
                    completed_at=stage_completed,
                    output_count=len(
                        derived_result.metrics
                    ),
                    attributes={
                        "skipped_count": (
                            derived_result.skipped_count
                        ),
                    },
                )
            )

        # ---------------------------------------------------------------
        # Correlation
        # ---------------------------------------------------------------

        if self._config.correlate_signals:
            stage_started = utc_now()

            correlation_result = correlate_telemetry(
                result,
                window=window,
                policy=(
                    self._config.correlation_policy
                ),
            )

            stage_completed = utc_now()

            stages.append(
                TelemetryStageRecord(
                    stage=(
                        TelemetryPipelineStage.CORRELATION
                    ),
                    started_at=stage_started,
                    completed_at=stage_completed,
                    output_count=len(
                        correlation_result.correlations
                    ),
                    attributes={
                        "by_type": dict(
                            correlation_result.by_type
                        ),
                    },
                )
            )

        correlations = (
            correlation_result.correlations
            if correlation_result
            else ()
        )

        # ---------------------------------------------------------------
        # Aggregation
        # ---------------------------------------------------------------

        if self._config.aggregate_signals:
            stage_started = utc_now()

            aggregation_result = aggregate_telemetry(
                result,
                correlations=correlations,
                policy=(
                    self._config.aggregation_policy
                ),
                anchor_resource_id=(
                    self._config.anchor_resource_id
                ),
            )

            stage_completed = utc_now()

            stages.append(
                TelemetryStageRecord(
                    stage=(
                        TelemetryPipelineStage.AGGREGATION
                    ),
                    started_at=stage_started,
                    completed_at=stage_completed,
                    output_count=len(
                        aggregation_result.aggregates
                    ),
                    attributes={
                        "dropped_series": (
                            aggregation_result.dropped_series
                        ),
                        "dropped_observations": (
                            aggregation_result.dropped_observations
                        ),
                    },
                )
            )

        # ---------------------------------------------------------------
        # Health
        # ---------------------------------------------------------------

        if self._config.synthesize_resource_health:
            if aggregation_result is None:
                raise RuntimeError(
                    "health synthesis requires "
                    "an aggregation result"
                )

            stage_started = utc_now()

            health_result = synthesize_health(
                aggregation_result,
                correlations=correlations,
                policy=(
                    self._config.health_policy
                ),
            )

            stage_completed = utc_now()

            stages.append(
                TelemetryStageRecord(
                    stage=(
                        TelemetryPipelineStage.HEALTH
                    ),
                    started_at=stage_started,
                    completed_at=stage_completed,
                    output_count=len(
                        health_result.resources
                    ),
                    attributes={
                        "by_health": dict(
                            health_result.by_health
                        ),
                    },
                )
            )

        # ---------------------------------------------------------------
        # Topology
        # ---------------------------------------------------------------

        if self._config.analyze_dependency_topology:
            if health_result is None:
                raise RuntimeError(
                    "topology analysis requires "
                    "a health result"
                )

            stage_started = utc_now()

            topology_result = analyze_topology(
                result,
                health_result,
                correlations=correlations,
                policy=(
                    self._config.topology_policy
                ),
            )

            stage_completed = utc_now()

            stages.append(
                TelemetryStageRecord(
                    stage=(
                        TelemetryPipelineStage.TOPOLOGY
                    ),
                    started_at=stage_started,
                    completed_at=stage_completed,
                    output_count=len(
                        topology_result.impacts
                    ),
                    attributes={
                        "resource_count": len(
                            topology_result.graph.resources
                        ),
                        "edge_count": len(
                            topology_result.graph.edges
                        ),
                        "fault_origin_count": len(
                            topology_result.fault_origins
                        ),
                    },
                )
            )

        # ---------------------------------------------------------------
        # Incidents
        # ---------------------------------------------------------------

        if (
            self._config.synthesize_operational_incidents
        ):
            if (
                topology_result is None
                or health_result is None
            ):
                raise RuntimeError(
                    "incident synthesis requires "
                    "health and topology results"
                )

            stage_started = utc_now()

            incident_result = synthesize_incidents(
                topology_result,
                health_result,
                correlations=correlations,
                policy=(
                    self._config.incident_policy
                ),
                now=stage_started,
            )

            stage_completed = utc_now()

            stages.append(
                TelemetryStageRecord(
                    stage=(
                        TelemetryPipelineStage.INCIDENTS
                    ),
                    started_at=stage_started,
                    completed_at=stage_completed,
                    output_count=len(
                        incident_result.incidents
                    ),
                    attributes={
                        "by_status": dict(
                            incident_result.by_status
                        ),
                        "by_severity": dict(
                            incident_result.by_severity
                        ),
                    },
                )
            )

        completed_at = utc_now()

        snapshot = TelemetrySnapshot(
            window=window,
            signals=tuple(
                signal
                for analysis
                in (
                    incident_result.incidents
                    if incident_result
                    else ()
                )
                for signal
                in analysis.incident.signals
            ),
            correlations=(
                correlations
            ),
            health=(
                health_result.resources
                if health_result
                else ()
            ),
            incidents=(
                incidents_only(
                    incident_result
                )
                if incident_result
                else ()
            ),
            generated_at=(
                completed_at
            ),
            attributes={
                "telemetry.pipeline.duration_seconds": (
                    (
                        completed_at
                        - started_at
                    ).total_seconds()
                ),
                "telemetry.derived_metric_count": (
                    len(
                        derived_result.metrics
                    )
                    if derived_result
                    else 0
                ),
                "telemetry.aggregate_count": (
                    len(
                        aggregation_result.aggregates
                    )
                    if aggregation_result
                    else 0
                ),
                "telemetry.fault_origin_count": (
                    len(
                        topology_result.fault_origins
                    )
                    if topology_result
                    else 0
                ),
                **dict(
                    self._config.attributes
                ),
            },
        )

        return TelemetryPipelineResult(
            window=window,
            derived_metrics=derived_result,
            correlations=(
                correlation_result
            ),
            aggregation=(
                aggregation_result
            ),
            health=health_result,
            topology=topology_result,
            incidents=incident_result,
            snapshot=snapshot,
            stages=tuple(
                stages
            ),
            started_at=started_at,
            completed_at=completed_at,
            attributes={
                "anchor_resource_id": (
                    self._config.anchor_resource_id
                ),
                "stage_count": len(
                    stages
                ),
            },
        )

    async def run_async(
        self,
        result: NormalizationPipelineResult,
    ) -> TelemetryPipelineResult:
        """
        Run the CPU-bound telemetry pipeline without blocking an async loop.

        The current stages are synchronous and operate on in-memory canonical
        data. Running the pipeline in a worker thread keeps a provider or API
        event loop responsive.
        """

        return await asyncio.to_thread(
            self.run,
            result,
        )


# ---------------------------------------------------------------------------
# Convenience functions
# ---------------------------------------------------------------------------

def run_telemetry_pipeline(
    result: NormalizationPipelineResult,
    *,
    config: TelemetryPipelineConfig | None = None,
) -> TelemetryPipelineResult:
    """Run the telemetry pipeline synchronously."""

    return TelemetryPipeline(
        config=config,
    ).run(
        result
    )


async def run_telemetry_pipeline_async(
    result: NormalizationPipelineResult,
    *,
    config: TelemetryPipelineConfig | None = None,
) -> TelemetryPipelineResult:
    """Run the telemetry pipeline asynchronously."""

    return await TelemetryPipeline(
        config=config,
    ).run_async(
        result
    )


def build_telemetry_snapshot(
    result: NormalizationPipelineResult,
    *,
    config: TelemetryPipelineConfig | None = None,
) -> TelemetrySnapshot:
    """Run telemetry analysis and return the compact snapshot."""

    pipeline_result = run_telemetry_pipeline(
        result,
        config=config,
    )

    if pipeline_result.snapshot is None:
        raise RuntimeError(
            "telemetry pipeline did not produce a snapshot"
        )

    return pipeline_result.snapshot


# ---------------------------------------------------------------------------
# Public API
# ---------------------------------------------------------------------------

__all__ = [
    "TelemetryPipeline",
    "TelemetryPipelineConfig",
    "TelemetryPipelineResult",
    "TelemetryPipelineStage",
    "TelemetryStageRecord",
    "build_telemetry_snapshot",
    "infer_telemetry_window",
    "run_telemetry_pipeline",
    "run_telemetry_pipeline_async",
    "utc_now",
]
