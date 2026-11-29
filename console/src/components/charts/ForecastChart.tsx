import {
  Area,
  CartesianGrid,
  ComposedChart,
  Line,
  ReferenceLine,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from "recharts";

import type {
  ReactNode,
} from "react";


/* =========================================================
   OSHA Console
   Forecast Chart
   ========================================================= */

export interface ForecastPoint {
  timestamp: string | number;

  actual?: number | null;

  forecast?: number | null;

  lower?: number | null;

  upper?: number | null;
}


export interface ForecastThreshold {
  value: number;

  label?: string;

  color?: string;
}


export interface ForecastChartProps {
  data: ForecastPoint[];

  height?: number;

  unit?: string;

  actualLabel?: string;

  forecastLabel?: string;

  actualColor?: string;

  forecastColor?: string;

  confidenceColor?: string;

  showConfidence?: boolean;

  thresholds?: ForecastThreshold[];

  yDomain?: [
    number | "auto",
    number | "auto",
  ];

  emptyState?: ReactNode;

  formatTimestamp?: (
    timestamp: string | number,
  ) => string;

  formatValue?: (
    value: number,
  ) => string;
}


/* =========================================================
   Default Formatters
   ========================================================= */

function defaultTimestampFormatter(
  timestamp: string | number,
): string {
  const date =
    new Date(timestamp);

  if (
    Number.isNaN(date.getTime())
  ) {
    return String(timestamp);
  }

  return new Intl.DateTimeFormat(
    undefined,
    {
      hour: "2-digit",
      minute: "2-digit",
    },
  ).format(date);
}


function defaultValueFormatter(
  value: number,
): string {
  return new Intl.NumberFormat(
    undefined,
    {
      maximumFractionDigits: 2,
    },
  ).format(value);
}


/* =========================================================
   Tooltip
   ========================================================= */

interface ForecastTooltipPayload {
  dataKey?: string | number;

  value?: string | number;
}


interface ForecastTooltipProps {
  active?: boolean;

  label?: string | number;

  payload?: readonly ForecastTooltipPayload[];

  unit?: string;

  actualLabel: string;

  forecastLabel: string;

  formatTimestamp: (
    timestamp: string | number,
  ) => string;

  formatValue: (
    value: number,
  ) => string;
}


function ForecastTooltip({
  active,
  label,
  payload,
  unit,
  actualLabel,
  forecastLabel,
  formatTimestamp,
  formatValue,
}: ForecastTooltipProps) {
  if (
    !active ||
    !payload ||
    payload.length === 0 ||
    label === undefined
  ) {
    return null;
  }


  const values =
    new Map<string, number>();

  payload.forEach((entry) => {
    if (
      typeof entry.value === "number" &&
      entry.dataKey !== undefined
    ) {
      values.set(
        String(entry.dataKey),
        entry.value,
      );
    }
  });


  function renderValue(
    value: number,
  ) {
    const formatted =
      formatValue(value);

    return unit
      ? `${formatted} ${unit}`
      : formatted;
  }


  return (
    <div className="forecast-chart__tooltip">
      <div className="forecast-chart__tooltip-time">
        {formatTimestamp(label)}
      </div>

      <div className="forecast-chart__tooltip-values">

        {values.has("actual") && (
          <div className="forecast-chart__tooltip-row">
            <span className="forecast-chart__tooltip-key">
              {actualLabel}
            </span>

            <span className="forecast-chart__tooltip-value">
              {renderValue(
                values.get("actual")!,
              )}
            </span>
          </div>
        )}

        {values.has("forecast") && (
          <div className="forecast-chart__tooltip-row">
            <span className="forecast-chart__tooltip-key">
              {forecastLabel}
            </span>

            <span className="forecast-chart__tooltip-value">
              {renderValue(
                values.get("forecast")!,
              )}
            </span>
          </div>
        )}

        {values.has("lower") &&
          values.has("upper") && (
            <div className="forecast-chart__tooltip-row forecast-chart__tooltip-row--muted">
              <span className="forecast-chart__tooltip-key">
                Range
              </span>

              <span className="forecast-chart__tooltip-value">
                {renderValue(
                  values.get("lower")!,
                )}
                {" – "}
                {renderValue(
                  values.get("upper")!,
                )}
              </span>
            </div>
          )}

      </div>
    </div>
  );
}


/* =========================================================
   ForecastChart
   ========================================================= */

export function ForecastChart({
  data,
  height = 300,
  unit,
  actualLabel = "Observed",
  forecastLabel = "Forecast",
  actualColor =
    "var(--chart-primary)",
  forecastColor =
    "var(--chart-tertiary)",
  confidenceColor =
    "var(--chart-tertiary)",
  showConfidence = true,
  thresholds = [],
  yDomain = [
    "auto",
    "auto",
  ],
  emptyState,
  formatTimestamp =
    defaultTimestampFormatter,
  formatValue =
    defaultValueFormatter,
}: ForecastChartProps) {
  if (data.length === 0) {
    return (
      <div
        className="forecast-chart__empty"
        style={{ height }}
      >
        {emptyState ?? (
          <span>
            No forecast data available.
          </span>
        )}
      </div>
    );
  }


  function formatYAxis(
    value: number,
  ): string {
    const formatted =
      new Intl.NumberFormat(
        undefined,
        {
          notation:
            Math.abs(value) >= 10000
              ? "compact"
              : "standard",

          maximumFractionDigits: 1,
        },
      ).format(value);

    return unit
      ? `${formatted}${unit}`
      : formatted;
  }


  return (
    <div className="forecast-chart">

      {/* ---------------------------------------------------
          Legend
          --------------------------------------------------- */}

      <div className="forecast-chart__legend">
        <div className="forecast-chart__legend-item">
          <span
            className="forecast-chart__legend-line"
            style={{
              background:
                actualColor,
            }}
          />

          <span>
            {actualLabel}
          </span>
        </div>

        <div className="forecast-chart__legend-item">
          <span
            className="forecast-chart__legend-line forecast-chart__legend-line--forecast"
            style={{
              borderColor:
                forecastColor,
            }}
          />

          <span>
            {forecastLabel}
          </span>
        </div>

        {showConfidence && (
          <div className="forecast-chart__legend-item">
            <span
              className="forecast-chart__legend-band"
              style={{
                background:
                  confidenceColor,
              }}
            />

            <span>
              Forecast range
            </span>
          </div>
        )}
      </div>


      {/* ---------------------------------------------------
          Chart
          --------------------------------------------------- */}

      <div
        className="forecast-chart__canvas"
        style={{ height }}
      >
        <ResponsiveContainer
          width="100%"
          height="100%"
        >
          <ComposedChart
            data={data}
            margin={{
              top: 8,
              right: 12,
              bottom: 4,
              left: 0,
            }}
          >
            <CartesianGrid
              stroke="var(--chart-grid)"
              strokeDasharray="3 3"
              vertical={false}
            />

            <XAxis
              dataKey="timestamp"
              tickFormatter={
                formatTimestamp
              }
              minTickGap={32}
              axisLine={false}
              tickLine={false}
              tick={{
                fill:
                  "var(--chart-axis)",
                fontSize: 11,
              }}
            />

            <YAxis
              domain={yDomain}
              tickFormatter={
                formatYAxis
              }
              width={54}
              axisLine={false}
              tickLine={false}
              tick={{
                fill:
                  "var(--chart-axis)",
                fontSize: 11,
              }}
            />

            <Tooltip
              cursor={{
                stroke:
                  "var(--color-border-strong)",
                strokeWidth: 1,
              }}
              content={(tooltipProps) => (
                <ForecastTooltip
                  active={
                    tooltipProps.active
                  }
                  label={
                    tooltipProps.label
                  }
                  payload={
                    tooltipProps.payload as
                      | readonly ForecastTooltipPayload[]
                      | undefined
                  }
                  unit={unit}
                  actualLabel={
                    actualLabel
                  }
                  forecastLabel={
                    forecastLabel
                  }
                  formatTimestamp={
                    formatTimestamp
                  }
                  formatValue={
                    formatValue
                  }
                />
              )}
            />

            {thresholds.map(
              (
                threshold,
                index,
              ) => (
                <ReferenceLine
                  key={`${threshold.value}-${index}`}
                  y={threshold.value}
                  stroke={
                    threshold.color ??
                    "var(--color-warning)"
                  }
                  strokeDasharray="5 5"
                  label={
                    threshold.label
                      ? {
                          value:
                            threshold.label,

                          fill:
                            "var(--color-text-tertiary)",

                          fontSize: 10,

                          position:
                            "insideTopRight",
                        }
                      : undefined
                  }
                />
              ),
            )}

            {showConfidence && (
              <>
                <Area
                  type="monotone"
                  dataKey="upper"
                  stroke="none"
                  fill={
                    confidenceColor
                  }
                  fillOpacity={0.08}
                  connectNulls={false}
                  isAnimationActive={false}
                />

                <Area
                  type="monotone"
                  dataKey="lower"
                  stroke="none"
                  fill="var(--color-background)"
                  fillOpacity={1}
                  connectNulls={false}
                  isAnimationActive={false}
                />
              </>
            )}

            <Line
              type="monotone"
              dataKey="actual"
              name={actualLabel}
              stroke={actualColor}
              strokeWidth={2}
              dot={false}
              activeDot={{
                r: 3,
                strokeWidth: 0,
              }}
              connectNulls={false}
              isAnimationActive={false}
            />

            <Line
              type="monotone"
              dataKey="forecast"
              name={forecastLabel}
              stroke={forecastColor}
              strokeWidth={2}
              strokeDasharray="6 4"
              dot={false}
              activeDot={{
                r: 3,
                strokeWidth: 0,
              }}
              connectNulls={false}
              isAnimationActive={false}
            />

          </ComposedChart>
        </ResponsiveContainer>
      </div>
    </div>
  );
}


export default ForecastChart;
