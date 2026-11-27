import {
  ArrowDownRight,
  ArrowRight,
  ArrowUpRight,
} from "lucide-react";

import TimeSeriesChart from "@/components/charts/TimeSeriesChart";
import StatusBadge from "@/components/ui/StatusBadge";

import type {
  OperationalStatus,
} from "@/components/ui/StatusBadge";

import type {
  TimeSeriesPoint,
  TimeSeriesReferenceLine,
  TimeSeriesSeries,
} from "@/components/charts/TimeSeriesChart";

import type {
  ReactNode,
} from "react";


/* =========================================================
   OSHA Console
   Metric Chart
   ========================================================= */

export type MetricTrend =
  | "up"
  | "down"
  | "stable"
  | "unknown";

export interface MetricChartProps {
  title: ReactNode;

  description?: ReactNode;

  value: number | string | null;

  unit?: string;

  status?: OperationalStatus;

  statusLabel?: ReactNode;

  trend?: MetricTrend;

  change?: number | null;

  changeUnit?: string;

  changeLabel?: ReactNode;

  data: TimeSeriesPoint[];

  series: TimeSeriesSeries[];

  height?: number;

  yDomain?: [
    number | "auto",
    number | "auto",
  ];

  yUnit?: string;

  referenceLines?: TimeSeriesReferenceLine[];

  action?: ReactNode;

  footer?: ReactNode;

  loading?: boolean;

  formatTimestamp?: (
    timestamp: string | number,
  ) => string;

  formatValue?: (
    value: number,
    series: TimeSeriesSeries,
  ) => string;
}


/* =========================================================
   Metric Value Formatter
   ========================================================= */

function formatMetricValue(
  value: number | string | null,
): string {
  if (value === null) {
    return "—";
  }

  if (typeof value === "string") {
    return value;
  }

  return new Intl.NumberFormat(
    undefined,
    {
      maximumFractionDigits: 2,
    },
  ).format(value);
}


/* =========================================================
   Trend Icon
   ========================================================= */

function TrendIcon({
  trend,
}: {
  trend: MetricTrend;
}) {
  switch (trend) {
    case "up":
      return (
        <ArrowUpRight
          size={14}
          strokeWidth={2}
          aria-hidden="true"
        />
      );

    case "down":
      return (
        <ArrowDownRight
          size={14}
          strokeWidth={2}
          aria-hidden="true"
        />
      );

    case "stable":
      return (
        <ArrowRight
          size={14}
          strokeWidth={2}
          aria-hidden="true"
        />
      );

    case "unknown":
    default:
      return null;
  }
}


/* =========================================================
   MetricChart
   ========================================================= */

export function MetricChart({
  title,
  description,
  value,
  unit,
  status,
  statusLabel,
  trend = "unknown",
  change,
  changeUnit,
  changeLabel,
  data,
  series,
  height = 220,
  yDomain = [
    "auto",
    "auto",
  ],
  yUnit,
  referenceLines = [],
  action,
  footer,
  loading = false,
  formatTimestamp,
  formatValue,
}: MetricChartProps) {
  const hasTrend =
    trend !== "unknown" ||
    change !== null &&
    change !== undefined ||
    Boolean(changeLabel);


  const formattedChange =
    change !== null &&
    change !== undefined
      ? new Intl.NumberFormat(
          undefined,
          {
            signDisplay: "exceptZero",
            maximumFractionDigits: 2,
          },
        ).format(change)
      : null;


  return (
    <section className="metric-chart">

      {/* ---------------------------------------------------
          Header
          --------------------------------------------------- */}

      <header className="metric-chart__header">
        <div className="metric-chart__heading">
          <h3 className="metric-chart__title">
            {title}
          </h3>

          {description && (
            <div className="metric-chart__description">
              {description}
            </div>
          )}
        </div>

        {action && (
          <div className="metric-chart__action">
            {action}
          </div>
        )}
      </header>


      {/* ---------------------------------------------------
          Metric Summary
          --------------------------------------------------- */}

      <div className="metric-chart__summary">
        <div className="metric-chart__value-group">
          {loading ? (
            <div
              className="metric-chart__value-skeleton"
              aria-hidden="true"
            />
          ) : (
            <div className="metric-chart__value">
              {formatMetricValue(value)}

              {unit && (
                <span className="metric-chart__unit">
                  {unit}
                </span>
              )}
            </div>
          )}

          {hasTrend && !loading && (
            <div
              className={[
                "metric-chart__trend",
                `metric-chart__trend--${trend}`,
              ].join(" ")}
            >
              <TrendIcon trend={trend} />

              {formattedChange && (
                <span>
                  {formattedChange}
                  {changeUnit}
                </span>
              )}

              {changeLabel && (
                <span className="metric-chart__trend-label">
                  {changeLabel}
                </span>
              )}
            </div>
          )}
        </div>

        {status && !loading && (
          <StatusBadge
            status={status}
            label={statusLabel}
            size="sm"
          />
        )}
      </div>


      {/* ---------------------------------------------------
          Graph
          --------------------------------------------------- */}

      <div className="metric-chart__chart">
        {loading ? (
          <div
            className="metric-chart__chart-skeleton"
            style={{ height }}
            aria-hidden="true"
          >
            <div className="metric-chart__chart-skeleton-line" />
          </div>
        ) : (
          <TimeSeriesChart
            data={data}
            series={series}
            height={height}
            yDomain={yDomain}
            yUnit={yUnit}
            referenceLines={referenceLines}
            formatTimestamp={formatTimestamp}
            formatValue={formatValue}
          />
        )}
      </div>


      {/* ---------------------------------------------------
          Footer
          --------------------------------------------------- */}

      {footer && (
        <footer className="metric-chart__footer">
          {footer}
        </footer>
      )}

    </section>
  );
}


export default MetricChart;
