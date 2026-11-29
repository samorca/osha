import {
  Activity,
  BrainCircuit,
  Clock3,
  Gauge,
  RefreshCw,
  Sparkles,
  TrendingUp,
  TriangleAlert,
} from "lucide-react";

import {
  useMemo,
  useState,
} from "react";

import ForecastChart from "@/components/charts/ForecastChart";

import Card, {
  CardContent,
  CardHeader,
} from "@/components/ui/Card";

import Button from "@/components/ui/Button";
import EmptyState from "@/components/ui/EmptyState";
import Select from "@/components/ui/Select";
import StatusBadge from "@/components/ui/StatusBadge";

import type {
  ForecastPoint,
} from "@/components/charts/ForecastChart";

import type {
  OperationalStatus,
} from "@/components/ui/StatusBadge";

import "./ForecastExplorer.css";


/* =========================================================
   OSHA Console
   Forecast Explorer
   ========================================================= */

export type ForecastHorizon =
  | "1h"
  | "6h"
  | "24h"
  | "7d"
  | "30d";


export type ForecastAggregation =
  | "avg"
  | "min"
  | "max"
  | "sum"
  | "p50"
  | "p95"
  | "p99";


export interface ForecastMetricDefinition {
  id: string;

  label: string;

  unit?: string;

  description?: string;

  yDomain?: [
    number | "auto",
    number | "auto",
  ];

  thresholds?: {
    value: number;

    label?: string;

    status?: OperationalStatus;
  }[];
}


export interface ForecastSummary {
  currentValue?: number | null;

  projectedValue?: number | null;

  projectedChange?: number | null;

  confidence?: number | null;

  thresholdCrossingAt?: string | null;

  thresholdLabel?: string | null;

  status?: OperationalStatus;

  model?: string;

  generatedAt?: string;
}


export interface ForecastExplorerProps {
  metrics?: ForecastMetricDefinition[];

  data?: ForecastPoint[];

  summary?: ForecastSummary;

  selectedMetric?: string;

  onMetricChange?: (
    metricId: string,
  ) => void;

  horizon?: ForecastHorizon;

  onHorizonChange?: (
    horizon: ForecastHorizon,
  ) => void;

  aggregation?: ForecastAggregation;

  onAggregationChange?: (
    aggregation: ForecastAggregation,
  ) => void;

  showAggregation?: boolean;

  loading?: boolean;

  refreshing?: boolean;

  onRefresh?: () => void;

  title?: string;

  description?: string;

  height?: number;

  className?: string;
}


/* =========================================================
   Controls
   ========================================================= */

const HORIZON_OPTIONS = [
  {
    value: "1h",
    label: "Next hour",
  },

  {
    value: "6h",
    label: "Next 6 hours",
  },

  {
    value: "24h",
    label: "Next 24 hours",
  },

  {
    value: "7d",
    label: "Next 7 days",
  },

  {
    value: "30d",
    label: "Next 30 days",
  },

];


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


/* =========================================================
   Helpers
   ========================================================= */

function formatValue(
  value?: number | null,
  unit?: string,
  maximumFractionDigits = 2,
): string {
  if (
    value === undefined ||
    value === null ||
    !Number.isFinite(value)
  ) {
    return "--";
  }

  const formatted =
    new Intl.NumberFormat(
      undefined,
      {
        maximumFractionDigits,
      },
    ).format(value);

  return unit
    ? `${formatted} ${unit}`
    : formatted;
}


function formatPercent(
  value?: number | null,
): string {
  if (
    value === undefined ||
    value === null ||
    !Number.isFinite(value)
  ) {
    return "--";
  }

  const percentage =
    value >= 0 &&
    value <= 1
      ? value * 100
      : value;

  return `${new Intl.NumberFormat(
    undefined,
    {
      maximumFractionDigits: 1,
    },
  ).format(percentage)}%`;
}


function formatChange(
  value?: number | null,
  unit?: string,
): string {
  if (
    value === undefined ||
    value === null ||
    !Number.isFinite(value)
  ) {
    return "--";
  }

  const prefix =
    value > 0
      ? "+"
      : "";

  return `${prefix}${formatValue(
    value,
    unit,
  )}`;
}


function formatTimestamp(
  value?: string | null,
): string {
  if (!value) {
    return "--";
  }

  const date =
    new Date(value);

  if (
    Number.isNaN(
      date.getTime(),
    )
  ) {
    return value;
  }

  return new Intl.DateTimeFormat(
    undefined,
    {
      year: "numeric",
      month: "short",
      day: "2-digit",
      hour: "2-digit",
      minute: "2-digit",
    },
  ).format(date);
}


/* =========================================================
   ForecastExplorer
   ========================================================= */

export function ForecastExplorer({
  metrics = [],
  data = [],
  summary,
  selectedMetric,
  onMetricChange,
  horizon,
  onHorizonChange,
  aggregation,
  onAggregationChange,
  showAggregation = true,
  loading = false,
  refreshing = false,
  onRefresh,
  title = "Forecast Explorer",
  description = "Explore historical telemetry, projected trajectories, confidence ranges, and operational threshold crossings.",
  height = 360,
  className,
}: ForecastExplorerProps) {
  const [
    internalMetric,
    setInternalMetric,
  ] = useState(
    selectedMetric ??
    metrics[0]?.id ??
    "",
  );

  const [
    internalHorizon,
    setInternalHorizon,
  ] = useState<ForecastHorizon>(
    horizon ??
    "24h",
  );

  const [
    internalAggregation,
    setInternalAggregation,
  ] = useState<ForecastAggregation>(
    aggregation ??
    "avg",
  );


  /* -------------------------------------------------------
     Controlled / Uncontrolled
     ------------------------------------------------------- */

  const metricId =
    selectedMetric ??
    internalMetric;

  const selectedHorizon =
    horizon ??
    internalHorizon;

  const selectedAggregation =
    aggregation ??
    internalAggregation;


  const metric =
    useMemo(
      () =>
        metrics.find(
          (candidate) =>
            candidate.id ===
            metricId,
        ) ??
        metrics[0],
      [
        metrics,
        metricId,
      ],
    );


  const metricOptions =
    metrics.map(
      (definition) => ({
        value:
          definition.id,

        label:
          definition.label,
      }),
    );


  const hasForecast =
    data.length > 0;


  /* -------------------------------------------------------
     Change Handlers
     ------------------------------------------------------- */

  function handleMetricChange(
    value: string,
  ) {
    setInternalMetric(value);

    onMetricChange?.(value);
  }


  function handleHorizonChange(
    value: string,
  ) {
    const next =
      value as ForecastHorizon;

    setInternalHorizon(next);

    onHorizonChange?.(next);
  }


  function handleAggregationChange(
    value: string,
  ) {
    const next =
      value as ForecastAggregation;

    setInternalAggregation(
      next,
    );

    onAggregationChange?.(
      next,
    );
  }


  /* -------------------------------------------------------
     Classes
     ------------------------------------------------------- */

  const classes = [
    "forecast-explorer",
  ];

  if (className) {
    classes.push(className);
  }

  if (!showAggregation) {
    classes.push("forecast-explorer--without-aggregation");
  }


  return (
    <Card className={classes.join(" ")}>

      {/* ---------------------------------------------------
          Header
          --------------------------------------------------- */}

      <CardHeader
        title={title}
        description={description}
        icon={
          <TrendingUp
            size={16}
            strokeWidth={1.8}
          />
        }
        action={
          <div className="forecast-explorer__header-actions">
            <StatusBadge
              status={
                summary?.status ??
                "unknown"
              }
              label={
                summary?.model
                  ? undefined
                  : "No forecast"
              }
              size="sm"
            />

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
          </div>
        }
      />


      <CardContent>

        {/* -------------------------------------------------
            Controls
            ------------------------------------------------- */}

        <div className="forecast-explorer__controls">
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
                        "No forecast metrics",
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
            label="Horizon"
            value={
              selectedHorizon
            }
            onChange={(event) =>
              handleHorizonChange(
                event.target.value,
              )
            }
            options={
              HORIZON_OPTIONS
            }
            selectSize="sm"
          />

          {showAggregation && (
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
          )}

          <div className="forecast-explorer__context">
            <Clock3
              size={14}
              strokeWidth={1.8}
              aria-hidden="true"
            />

            <span>
              {selectedHorizon}
            </span>

            <span className="forecast-explorer__context-divider" />

            <BrainCircuit
              size={14}
              strokeWidth={1.8}
              aria-hidden="true"
            />

            <span>
              {summary?.model ??
                "--"}
            </span>
          </div>
        </div>


        {/* -------------------------------------------------
            No Metrics
            ------------------------------------------------- */}

        {!metric && !loading ? (
          <EmptyState
            title="No forecast metrics"
            description="Forecastable metrics will appear here when intelligence and forecasting data are connected."
            icon={
              <TrendingUp
                size={25}
                strokeWidth={1.8}
              />
            }
            bordered
          />
        ) : (
          <>

            {/* ---------------------------------------------
                Summary
                --------------------------------------------- */}

            <div className="forecast-explorer__summary">

              <div className="forecast-explorer__summary-item">
                <span>
                  Current
                </span>

                {loading ? (
                  <div className="forecast-explorer__summary-skeleton" />
                ) : (
                  <strong>
                    {formatValue(
                      summary?.currentValue,
                      metric?.unit,
                    )}
                  </strong>
                )}
              </div>


              <div className="forecast-explorer__summary-item forecast-explorer__summary-item--projected">
                <span>
                  Projected
                </span>

                {loading ? (
                  <div className="forecast-explorer__summary-skeleton" />
                ) : (
                  <strong>
                    {formatValue(
                      summary?.projectedValue,
                      metric?.unit,
                    )}
                  </strong>
                )}
              </div>


              <div className="forecast-explorer__summary-item">
                <span>
                  Change
                </span>

                {loading ? (
                  <div className="forecast-explorer__summary-skeleton" />
                ) : (
                  <strong>
                    {formatChange(
                      summary?.projectedChange,
                      metric?.unit,
                    )}
                  </strong>
                )}
              </div>


              <div className="forecast-explorer__summary-item">
                <span>
                  Confidence
                </span>

                {loading ? (
                  <div className="forecast-explorer__summary-skeleton" />
                ) : (
                  <strong>
                    {formatPercent(
                      summary?.confidence,
                    )}
                  </strong>
                )}
              </div>

            </div>


            {/* ---------------------------------------------
                Metric Description
                --------------------------------------------- */}

            {metric?.description && (
              <div className="forecast-explorer__description">
                {metric.description}
              </div>
            )}


            {/* ---------------------------------------------
                Threshold Alert
                --------------------------------------------- */}

            {summary?.thresholdCrossingAt && (
              <div className="forecast-explorer__threshold-alert">
                <TriangleAlert
                  size={17}
                  strokeWidth={1.8}
                  aria-hidden="true"
                />

                <div>
                  <strong>
                    Forecast threshold crossing
                  </strong>

                  <span>
                    {summary.thresholdLabel ??
                      "Configured threshold"}{" "}
                    is projected to be crossed around{" "}
                    {formatTimestamp(
                      summary.thresholdCrossingAt,
                    )}.
                  </span>
                </div>
              </div>
            )}


            {/* ---------------------------------------------
                Forecast Chart
                --------------------------------------------- */}

            <div className="forecast-explorer__chart">
              {loading ? (
                <div
                  className="forecast-explorer__chart-skeleton"
                  style={{
                    height,
                  }}
                  aria-hidden="true"
                >
                  <div className="forecast-explorer__chart-skeleton-line" />
                </div>
              ) : (
                <ForecastChart
                  data={data}
                  height={height}
                  unit={metric?.unit}
                  yDomain={
                    metric?.yDomain
                  }
                  thresholds={
                    metric?.thresholds ??
                    []
                  }
                  emptyState={
                    <EmptyState
                      title="Forecast unavailable"
                      description="Historical values, projected trajectory, and confidence intervals will appear here when forecasting data is available."
                      icon={
                        <Sparkles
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


            {/* ---------------------------------------------
                Forecast Context
                --------------------------------------------- */}

            <div className="forecast-explorer__footer">
              <div>
                <Activity
                  size={14}
                  strokeWidth={1.8}
                  aria-hidden="true"
                />

                <span>
                  Samples
                </span>

                <strong>
                  {hasForecast
                    ? data.length
                    : "--"}
                </strong>
              </div>

              <div>
                <BrainCircuit
                  size={14}
                  strokeWidth={1.8}
                  aria-hidden="true"
                />

                <span>
                  Model
                </span>

                <strong>
                  {summary?.model ??
                    "--"}
                </strong>
              </div>

              <div>
                <Gauge
                  size={14}
                  strokeWidth={1.8}
                  aria-hidden="true"
                />

                <span>
                  Generated
                </span>

                <strong>
                  {formatTimestamp(
                    summary?.generatedAt,
                  )}
                </strong>
              </div>
            </div>

          </>
        )}

      </CardContent>
    </Card>
  );
}


export default ForecastExplorer;
