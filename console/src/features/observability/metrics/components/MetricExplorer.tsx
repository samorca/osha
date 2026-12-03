import {
  Activity,
  BarChart3,
  Clock3,
  RefreshCw,
  Sigma,
} from "lucide-react";

import {
  useMemo,
  useState,
} from "react";

import TimeSeriesChart from "@/components/charts/TimeSeriesChart";

import Card, {
  CardContent,
  CardHeader,
} from "@/components/ui/Card";

import Button from "@/components/ui/Button";
import EmptyState from "@/components/ui/EmptyState";
import Select from "@/components/ui/Select";

import type {
  TimeSeriesPoint,
  TimeSeriesReferenceLine,
  TimeSeriesSeries,
} from "@/components/charts/TimeSeriesChart";

import "./MetricExplorer.css";


/* =========================================================
   OSHA Console
   Metric Explorer
   ========================================================= */

import type { MetricAggregation } from "../aggregation";
export type { MetricAggregation } from "../aggregation";

export type MetricTimeRange =
  | "15m"
  | "1h"
  | "6h"
  | "24h"
  | "7d"
  | "30d";

export interface MetricDefinition {
  id: string;

  label: string;

  unit?: string;

  description?: string;

  yDomain?: [
    number | "auto",
    number | "auto",
  ];

  series: TimeSeriesSeries[];

  referenceLines?: TimeSeriesReferenceLine[];
}


export interface MetricExplorerProps {
  metrics?: MetricDefinition[];

  data?: TimeSeriesPoint[];

  selectedMetric?: string;

  onMetricChange?: (
    metricId: string,
  ) => void;

  aggregation?: MetricAggregation;

  onAggregationChange?: (
    aggregation: MetricAggregation,
  ) => void;

  timeRange?: MetricTimeRange;

  onTimeRangeChange?: (
    timeRange: MetricTimeRange,
  ) => void;

  loading?: boolean;

  refreshing?: boolean;

  onRefresh?: () => void;

  title?: string;

  description?: string;

  height?: number;

  className?: string;
}


/* =========================================================
   Options
   ========================================================= */

const AGGREGATION_OPTIONS = [
  {
    value: "avg",
    label: "Average",
  },

  {
    value: "min",
    label: "Minimum",
  },

  {
    value: "max",
    label: "Maximum",
  },

  {
    value: "sum",
    label: "Sum",
  },

  {
    value: "p50",
    label: "P50",
  },

  {
    value: "p95",
    label: "P95",
  },

  {
    value: "p99",
    label: "P99",
  },
];


const TIME_RANGE_OPTIONS = [
  {
    value: "15m",
    label: "Last 15 minutes",
  },

  {
    value: "1h",
    label: "Last hour",
  },

  {
    value: "6h",
    label: "Last 6 hours",
  },

  {
    value: "24h",
    label: "Last 24 hours",
  },

  {
    value: "7d",
    label: "Last 7 days",
  },

  {
    value: "30d",
    label: "Last 30 days",
  },
];


/* =========================================================
   Helpers
   ========================================================= */

function formatNumber(
  value: number | null,
  unit?: string,
): string {
  if (
    value === null ||
    !Number.isFinite(value)
  ) {
    return "--";
  }

  const formatted =
    new Intl.NumberFormat(
      undefined,
      {
        maximumFractionDigits: 2,
      },
    ).format(value);

  return unit
    ? `${formatted} ${unit}`
    : formatted;
}


function calculateSummary(
  data: TimeSeriesPoint[],
  seriesKey?: string,
) {
  if (!seriesKey) {
    return {
      current: null,
      min: null,
      max: null,
      average: null,
    };
  }


  const values =
    data
      .map((point) =>
        point[seriesKey],
      )
      .filter(
        (
          value,
        ): value is number =>
          typeof value ===
            "number" &&
          Number.isFinite(value),
      );


  if (values.length === 0) {
    return {
      current: null,
      min: null,
      max: null,
      average: null,
    };
  }


  const sum =
    values.reduce(
      (
        total,
        value,
      ) =>
        total + value,
      0,
    );


  return {
    current:
      values[
        values.length - 1
      ],

    min:
      Math.min(...values),

    max:
      Math.max(...values),

    average:
      sum /
      values.length,
  };
}


/* =========================================================
   MetricExplorer
   ========================================================= */

export function MetricExplorer({
  metrics = [],
  data = [],
  selectedMetric,
  onMetricChange,
  aggregation,
  onAggregationChange,
  timeRange,
  onTimeRangeChange,
  loading = false,
  refreshing = false,
  onRefresh,
  title = "Metric Explorer",
  description = "Explore infrastructure metrics across resources and time ranges.",
  height = 340,
  className,
}: MetricExplorerProps) {
  const [
    internalMetric,
    setInternalMetric,
  ] = useState(
    selectedMetric ??
    metrics[0]?.id ??
    "",
  );

  const [
    internalAggregation,
    setInternalAggregation,
  ] = useState<MetricAggregation>(
    aggregation ??
    "avg",
  );

  const [
    internalTimeRange,
    setInternalTimeRange,
  ] = useState<MetricTimeRange>(
    timeRange ??
    "1h",
  );


  /* -------------------------------------------------------
     Controlled / Uncontrolled State
     ------------------------------------------------------- */

  const metricId =
    selectedMetric ??
    internalMetric;

  const selectedAggregation =
    aggregation ??
    internalAggregation;

  const selectedTimeRange =
    timeRange ??
    internalTimeRange;


  const metric =
    metrics.find(
      (candidate) =>
        candidate.id ===
        metricId,
    ) ??
    metrics[0];


  /* -------------------------------------------------------
     Summary
     ------------------------------------------------------- */

  const primarySeries =
    metric?.series[0];

  const summary =
    useMemo(
      () =>
        calculateSummary(
          data,
          primarySeries?.key,
        ),
      [
        data,
        primarySeries?.key,
      ],
    );


  /* -------------------------------------------------------
     Options
     ------------------------------------------------------- */

  const metricOptions =
    metrics.map(
      (definition) => ({
        value:
          definition.id,

        label:
          definition.label,
      }),
    );


  /* -------------------------------------------------------
     Change Handlers
     ------------------------------------------------------- */

  function handleMetricChange(
    value: string,
  ) {
    setInternalMetric(value);

    onMetricChange?.(value);
  }


  function handleAggregationChange(
    value: string,
  ) {
    const next =
      value as MetricAggregation;

    setInternalAggregation(
      next,
    );

    onAggregationChange?.(
      next,
    );
  }


  function handleTimeRangeChange(
    value: string,
  ) {
    const next =
      value as MetricTimeRange;

    setInternalTimeRange(next);

    onTimeRangeChange?.(
      next,
    );
  }


  /* -------------------------------------------------------
     Classes
     ------------------------------------------------------- */

  const classes = [
    "metric-explorer",
  ];

  if (className) {
    classes.push(className);
  }


  /* -------------------------------------------------------
     Render
     ------------------------------------------------------- */

  return (
    <Card className={classes.join(" ")}>

      {/* ---------------------------------------------------
          Header
          --------------------------------------------------- */}

      <CardHeader
        title={title}
        description={description}
        icon={
          <Activity
            size={16}
            strokeWidth={1.8}
          />
        }
        action={
          <Button
            variant="ghost"
            size="sm"
            disabled={!onRefresh}
            loading={refreshing}
            leftIcon={
              <RefreshCw
                size={14}
                strokeWidth={1.8}
              />
            }
            onClick={onRefresh}
          >
            Refresh
          </Button>
        }
      />


      <CardContent>

        {/* -------------------------------------------------
            Controls
            ------------------------------------------------- */}

        <div className="metric-explorer__controls">
          <Select
            label="Metric"
            value={
              metric?.id ??
              ""
            }
            onChange={(event) =>
              handleMetricChange(
                event.target.value,
              )
            }
            options={
              metricOptions.length > 0
                ? metricOptions
                : [
                    {
                      value: "",
                      label:
                        "No metrics available",
                    },
                  ]
            }
            disabled={
              metricOptions.length ===
              0
            }
            selectSize="sm"
          />

          <Select
            label="Aggregation"
            value={
              selectedAggregation
            }
            onChange={(event) =>
              handleAggregationChange(
                event.target.value,
              )
            }
            options={
              AGGREGATION_OPTIONS
            }
            selectSize="sm"
          />

          <Select
            label="Time Range"
            value={
              selectedTimeRange
            }
            onChange={(event) =>
              handleTimeRangeChange(
                event.target.value,
              )
            }
            options={
              TIME_RANGE_OPTIONS
            }
            selectSize="sm"
          />

          <div className="metric-explorer__context">
            <Clock3
              size={14}
              strokeWidth={1.8}
              aria-hidden="true"
            />

            <span>
              {selectedTimeRange}
            </span>

            <span className="metric-explorer__context-divider" />

            <Sigma
              size={14}
              strokeWidth={1.8}
              aria-hidden="true"
            />

            <span>
              {selectedAggregation.toUpperCase()}
            </span>
          </div>
        </div>


        {/* -------------------------------------------------
            No Metric Definition
            ------------------------------------------------- */}

        {!metric && !loading ? (
          <EmptyState
            title="No metrics available"
            description="Metric definitions will appear here when observability data is connected."
            icon={
              <BarChart3
                size={25}
                strokeWidth={1.8}
              />
            }
            bordered
          />
        ) : (
          <>

            {/* ---------------------------------------------
                Metric Summary
                --------------------------------------------- */}

            <div className="metric-explorer__summary">

              <div className="metric-explorer__summary-item metric-explorer__summary-item--current">
                <span className="metric-explorer__summary-label">
                  Current
                </span>

                {loading ? (
                  <div className="metric-explorer__summary-skeleton" />
                ) : (
                  <strong>
                    {formatNumber(
                      summary.current,
                      primarySeries?.unit ??
                        metric?.unit,
                    )}
                  </strong>
                )}
              </div>


              <div className="metric-explorer__summary-item">
                <span className="metric-explorer__summary-label">
                  Average
                </span>

                {loading ? (
                  <div className="metric-explorer__summary-skeleton" />
                ) : (
                  <strong>
                    {formatNumber(
                      summary.average,
                      primarySeries?.unit ??
                        metric?.unit,
                    )}
                  </strong>
                )}
              </div>


              <div className="metric-explorer__summary-item">
                <span className="metric-explorer__summary-label">
                  Minimum
                </span>

                {loading ? (
                  <div className="metric-explorer__summary-skeleton" />
                ) : (
                  <strong>
                    {formatNumber(
                      summary.min,
                      primarySeries?.unit ??
                        metric?.unit,
                    )}
                  </strong>
                )}
              </div>


              <div className="metric-explorer__summary-item">
                <span className="metric-explorer__summary-label">
                  Maximum
                </span>

                {loading ? (
                  <div className="metric-explorer__summary-skeleton" />
                ) : (
                  <strong>
                    {formatNumber(
                      summary.max,
                      primarySeries?.unit ??
                        metric?.unit,
                    )}
                  </strong>
                )}
              </div>

            </div>


            {/* ---------------------------------------------
                Description
                --------------------------------------------- */}

            {metric?.description && (
              <div className="metric-explorer__metric-description">
                {metric.description}
              </div>
            )}


            {/* ---------------------------------------------
                Chart
                --------------------------------------------- */}

            <div className="metric-explorer__chart">
              {loading ? (
                <div
                  className="metric-explorer__chart-skeleton"
                  style={{
                    height,
                  }}
                  aria-hidden="true"
                >
                  <div className="metric-explorer__chart-skeleton-line" />
                </div>
              ) : (
                <TimeSeriesChart
                  data={data}
                  series={
                    metric?.series ??
                    []
                  }
                  height={height}
                  yDomain={
                    metric?.yDomain
                  }
                  yUnit={
                    metric?.unit
                  }
                  referenceLines={
                    metric?.referenceLines ??
                    []
                  }
                  emptyState={
                    <EmptyState
                      title="No metric samples"
                      description="Time-series samples will appear here when metric telemetry is available."
                      icon={
                        <Activity
                          size={24}
                          strokeWidth={1.8}
                        />
                      }
                      compact
                    />
                  }
                />
              )}
            </div>

          </>
        )}

      </CardContent>
    </Card>
  );
}


export default MetricExplorer;
