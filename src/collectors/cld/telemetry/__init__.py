"""
Public API for OSHA provider-neutral telemetry.

This module intentionally avoids eagerly importing the telemetry dependency
graph.

Why:

    pipeline
        -> incidents
            -> topology
                -> health
                    -> aggregation
                        -> correlation
                            -> models

Eagerly re-exporting every symbol here makes circular-import failures much
more likely when an implementation module imports another telemetry module.

Public symbols are therefore resolved lazily through PEP 562 module
__getattr__.

Implementation modules should import directly from the module that owns a
symbol:

    from .models import TelemetryWindow
    from .health import HealthResult

rather than:

    from . import TelemetryWindow

The package-level API is intended for external consumers.
"""

from __future__ import annotations

from importlib import import_module
from typing import TYPE_CHECKING, Any


# ---------------------------------------------------------------------------
# Public symbol ownership
# ---------------------------------------------------------------------------

_EXPORTS: dict[str, str] = {
    # models
    "CorrelationType": ".models",
    "DerivedMetricDefinition": ".models",
    "DerivedMetricSource": ".models",
    "IncidentStatus": ".models",
    "OperationalCategory": ".models",
    "OperationalHealth": ".models",
    "OperationalSignal": ".models",
    "ResourceHealth": ".models",
    "TelemetryConfidence": ".models",
    "TelemetryCorrelation": ".models",
    "TelemetryEvidence": ".models",
    "TelemetryIncident": ".models",
    "TelemetryProvenance": ".models",
    "TelemetrySeverity": ".models",
    "TelemetrySignalType": ".models",
    "TelemetrySnapshot": ".models",
    "TelemetryStatus": ".models",
    "TelemetryWindow": ".models",

    # derived_metrics
    "DerivedMetricFamily": ".derived_metrics",
    "DerivedMetricPolicy": ".derived_metrics",
    "DerivedMetricResult": ".derived_metrics",
    "derive_metric_inputs": ".derived_metrics",
    "derive_metrics": ".derived_metrics",

    # correlation
    "CorrelationPolicy": ".correlation",
    "CorrelationResult": ".correlation",
    "TelemetryCorrelationIndex": ".correlation",
    "build_correlation_index": ".correlation",
    "correlate": ".correlation",
    "correlate_changes_to_failures": ".correlation",
    "correlate_logs_and_spans": ".correlation",
    "correlate_same_resource": ".correlation",
    "correlate_telemetry": ".correlation",
    "correlate_topology_failures": ".correlation",
    "make_evidence": ".correlation",

    # aggregation
    "AggregationKey": ".aggregation",
    "AggregationPolicy": ".aggregation",
    "AggregationResult": ".aggregation",
    "AggregationScope": ".aggregation",
    "CorrelationRollup": ".aggregation",
    "EventRollup": ".aggregation",
    "LogRollup": ".aggregation",
    "MetricRollup": ".aggregation",
    "NumericSummary": ".aggregation",
    "SpanRollup": ".aggregation",
    "TelemetryAggregate": ".aggregation",
    "TelemetryAggregator": ".aggregation",
    "TraceRollup": ".aggregation",
    "aggregate": ".aggregation",
    "aggregate_telemetry": ".aggregation",
    "align_bucket_start": ".aggregation",
    "latest_aggregate": ".aggregation",
    "metric_rollup": ".aggregation",
    "percentile": ".aggregation",
    "resource_aggregates": ".aggregation",

    # health
    "HealthEvidenceScore": ".health",
    "HealthPolicy": ".health",
    "HealthResult": ".health",
    "MetricHealthThreshold": ".health",
    "evaluate_resource_aggregate": ".health",
    "health_by_resource": ".health",
    "synthesize_health": ".health",

    # topology
    "DEFAULT_RELATIONSHIP_DIRECTIONS": ".topology",
    "BlastRadius": ".topology",
    "FaultOriginCandidate": ".topology",
    "TopologyAnalysis": ".topology",
    "TopologyDirection": ".topology",
    "TopologyEdge": ".topology",
    "TopologyGraph": ".topology",
    "TopologyImpact": ".topology",
    "TopologyImpactType": ".topology",
    "TopologyPath": ".topology",
    "TopologyPolicy": ".topology",
    "TopologyResource": ".topology",
    "analyze_topology": ".topology",
    "build_topology": ".topology",
    "calculate_blast_radius": ".topology",
    "classify_impacts": ".topology",
    "dependency_path": ".topology",
    "dependent_paths": ".topology",
    "downstream_dependencies": ".topology",
    "impacts_for_origin": ".topology",
    "origins_for_resource": ".topology",
    "rank_fault_origins": ".topology",

    # incidents
    "IncidentAnalysis": ".incidents",
    "IncidentPolicy": ".incidents",
    "IncidentResult": ".incidents",
    "IncidentTimelineEntry": ".incidents",
    "health_to_signal": ".incidents",
    "incident_by_id": ".incidents",
    "incidents_only": ".incidents",
    "synthesize_incident": ".incidents",
    "synthesize_incidents": ".incidents",

    # pipeline
    "TelemetryPipeline": ".pipeline",
    "TelemetryPipelineConfig": ".pipeline",
    "TelemetryPipelineResult": ".pipeline",
    "TelemetryPipelineStage": ".pipeline",
    "TelemetryStageRecord": ".pipeline",
    "build_telemetry_snapshot": ".pipeline",
    "infer_telemetry_window": ".pipeline",
    "run_telemetry_pipeline": ".pipeline",
    "run_telemetry_pipeline_async": ".pipeline",
}


# ---------------------------------------------------------------------------
# Stable public submodules
# ---------------------------------------------------------------------------

_SUBMODULES = frozenset(
    {
        "aggregation",
        "correlation",
        "derived_metrics",
        "events",
        "health",
        "incidents",
        "logs",
        "models",
        "pipeline",
        "topology",
        "traces",
    }
)


# ---------------------------------------------------------------------------
# Static type-checker imports
# ---------------------------------------------------------------------------

if TYPE_CHECKING:
    from .aggregation import (
        AggregationKey,
        AggregationPolicy,
        AggregationResult,
        AggregationScope,
        CorrelationRollup,
        EventRollup,
        LogRollup,
        MetricRollup,
        NumericSummary,
        SpanRollup,
        TelemetryAggregate,
        TelemetryAggregator,
        TraceRollup,
        aggregate,
        aggregate_telemetry,
        align_bucket_start,
        latest_aggregate,
        metric_rollup,
        percentile,
        resource_aggregates,
    )

    from .correlation import (
        CorrelationPolicy,
        CorrelationResult,
        TelemetryCorrelationIndex,
        build_correlation_index,
        correlate,
        correlate_changes_to_failures,
        correlate_logs_and_spans,
        correlate_same_resource,
        correlate_telemetry,
        correlate_topology_failures,
        make_evidence,
    )

    from .derived_metrics import (
        DerivedMetricFamily,
        DerivedMetricPolicy,
        DerivedMetricResult,
        derive_metric_inputs,
        derive_metrics,
    )

    from .health import (
        HealthEvidenceScore,
        HealthPolicy,
        HealthResult,
        MetricHealthThreshold,
        evaluate_resource_aggregate,
        health_by_resource,
        synthesize_health,
    )

    from .incidents import (
        IncidentAnalysis,
        IncidentPolicy,
        IncidentResult,
        IncidentTimelineEntry,
        health_to_signal,
        incident_by_id,
        incidents_only,
        synthesize_incident,
        synthesize_incidents,
    )

    from .models import (
        CorrelationType,
        DerivedMetricDefinition,
        DerivedMetricSource,
        IncidentStatus,
        OperationalCategory,
        OperationalHealth,
        OperationalSignal,
        ResourceHealth,
        TelemetryConfidence,
        TelemetryCorrelation,
        TelemetryEvidence,
        TelemetryIncident,
        TelemetryProvenance,
        TelemetrySeverity,
        TelemetrySignalType,
        TelemetrySnapshot,
        TelemetryStatus,
        TelemetryWindow,
    )

    from .pipeline import (
        TelemetryPipeline,
        TelemetryPipelineConfig,
        TelemetryPipelineResult,
        TelemetryPipelineStage,
        TelemetryStageRecord,
        build_telemetry_snapshot,
        infer_telemetry_window,
        run_telemetry_pipeline,
        run_telemetry_pipeline_async,
    )

    from .topology import (
        DEFAULT_RELATIONSHIP_DIRECTIONS,
        BlastRadius,
        FaultOriginCandidate,
        TopologyAnalysis,
        TopologyDirection,
        TopologyEdge,
        TopologyGraph,
        TopologyImpact,
        TopologyImpactType,
        TopologyPath,
        TopologyPolicy,
        TopologyResource,
        analyze_topology,
        build_topology,
        calculate_blast_radius,
        classify_impacts,
        dependency_path,
        dependent_paths,
        downstream_dependencies,
        impacts_for_origin,
        origins_for_resource,
        rank_fault_origins,
    )


# ---------------------------------------------------------------------------
# Lazy resolution
# ---------------------------------------------------------------------------

def __getattr__(
    name: str,
) -> Any:
    """
    Lazily resolve a public symbol or telemetry submodule.

    Successful lookups are cached in globals() so subsequent access has no
    importlib overhead.
    """

    module_name = _EXPORTS.get(
        name
    )

    if module_name is not None:
        module = import_module(
            module_name,
            __name__,
        )

        try:
            value = getattr(
                module,
                name,
            )

        except AttributeError as exc:
            raise AttributeError(
                f"public telemetry symbol {name!r} "
                f"is not defined by {module_name!r}"
            ) from exc

        globals()[
            name
        ] = value

        return value

    if name in _SUBMODULES:
        module = import_module(
            "." + name,
            __name__,
        )

        globals()[
            name
        ] = module

        return module

    raise AttributeError(
        f"module {__name__!r} "
        f"has no attribute {name!r}"
    )


def __dir__(
) -> list[str]:
    """Return stable public names for introspection."""

    return sorted(
        {
            *globals(),
            *_EXPORTS,
            *_SUBMODULES,
        }
    )


# ---------------------------------------------------------------------------
# Public API
# ---------------------------------------------------------------------------

__all__ = tuple(
    sorted(
        {
            *_EXPORTS,
            *_SUBMODULES,
        }
    )
)
