import {
  CartesianGrid,
  Line,
  LineChart,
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
   Time Series Chart
   ========================================================= */

export interface TimeSeriesPoint {
  timestamp: string | number;

  [key: string]:
    | string
    | number
    | null;
}


export interface TimeSeriesSeries {
  key: string;

  name: string;

  color?: string;

  unit?: string;

  strokeWidth?: number;

  dashed?: boolean;
}


export interface TimeSeriesReferenceLine {
  value: number;

  label?: string;

  color?: string;

  dashed?: boolean;
}


export interface TimeSeriesChartProps {
  data: TimeSeriesPoint[];

  series: TimeSeriesSeries[];

  height?: number;

  yDomain?: [
    number | "auto",
    number | "auto",
  ];

  yUnit?: string;

  showGrid?: boolean;

  showXAxis?: boolean;

  showYAxis?: boolean;

  showTooltip?: boolean;

  referenceLines?: TimeSeriesReferenceLine[];

  emptyState?: ReactNode;

  formatTimestamp?: (
    timestamp: string | number,
  ) => string;

  formatValue?: (
    value: number,
    series: TimeSeriesSeries,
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
  series: TimeSeriesSeries,
): string {
  const formatted =
    new Intl.NumberFormat(
      undefined,
      {
        maximumFractionDigits: 2,
      },
    ).format(value);

  return series.unit
    ? `${formatted} ${series.unit}`
    : formatted;
}


/* =========================================================
   Tooltip Content
   ========================================================= */

interface TooltipPayloadEntry {
  dataKey?: string | number;

  value?: string | number;

  color?: string;

  name?: string;
}


interface ChartTooltipProps {
  active?: boolean;

  label?: string | number;

  payload?: readonly TooltipPayloadEntry[];

  series: TimeSeriesSeries[];

  formatTimestamp: (
    timestamp: string | number,
  ) => string;

  formatValue: (
    value: number,
    series: TimeSeriesSeries,
  ) => string;
}


function ChartTooltip({
  active,
  label,
  payload,
  series,
  formatTimestamp,
  formatValue,
}: ChartTooltipProps) {
  if (
    !active ||
    !payload ||
    payload.length === 0 ||
    label === undefined
  ) {
    return null;
  }


  return (
    <div className="time-series-chart__tooltip">
      <div className="time-series-chart__tooltip-time">
        {formatTimestamp(label)}
      </div>

      <div className="time-series-chart__tooltip-values">
        {payload.map((entry) => {
          const dataKey =
            String(entry.dataKey ?? "");

          const definition =
            series.find(
              (item) =>
                item.key === dataKey,
            );

          if (
            !definition ||
            typeof entry.value !== "number"
          ) {
            return null;
          }

          return (
            <div
              key={dataKey}
              className="time-series-chart__tooltip-row"
            >
              <span
                className="time-series-chart__tooltip-dot"
                style={{
                  background:
                    definition.color ??
                    "var(--chart-primary)",
                }}
              />

              <span className="time-series-chart__tooltip-name">
                {definition.name}
              </span>

              <span className="time-series-chart__tooltip-value">
                {formatValue(
                  entry.value,
                  definition,
                )}
              </span>
            </div>
          );
        })}
      </div>
    </div>
  );
}


/* =========================================================
   TimeSeriesChart
   ========================================================= */

export function TimeSeriesChart({
  data,
  series,
  height = 280,
  yDomain = [
    "auto",
    "auto",
  ],
  yUnit,
  showGrid = true,
  showXAxis = true,
  showYAxis = true,
  showTooltip = true,
  referenceLines = [],
  emptyState,
  formatTimestamp =
    defaultTimestampFormatter,
  formatValue =
    defaultValueFormatter,
}: TimeSeriesChartProps) {
  if (
    data.length === 0 ||
    series.length === 0
  ) {
    return (
      <div
        className="time-series-chart__empty"
        style={{ height }}
      >
        {emptyState ?? (
          <span>
            No time-series data available.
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

    return yUnit
      ? `${formatted}${yUnit}`
      : formatted;
  }


  return (
    <div
      className="time-series-chart"
      style={{ height }}
    >
      <ResponsiveContainer
        width="100%"
        height="100%"
      >
        <LineChart
          data={data}
          margin={{
            top: 8,
            right: 12,
            bottom: 4,
            left: 0,
          }}
        >
          {showGrid && (
            <CartesianGrid
              stroke="var(--chart-grid)"
              strokeDasharray="3 3"
              vertical={false}
            />
          )}

          {showXAxis && (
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
          )}

          {showYAxis && (
            <YAxis
              domain={yDomain}
              tickFormatter={
                formatYAxis
              }
              width={52}
              axisLine={false}
              tickLine={false}
              tick={{
                fill:
                  "var(--chart-axis)",
                fontSize: 11,
              }}
            />
          )}

          {showTooltip && (
            <Tooltip
              cursor={{
                stroke:
                  "var(--color-border-strong)",
                strokeWidth: 1,
              }}
              content={(tooltipProps) => (
                <ChartTooltip
                  active={
                    tooltipProps.active
                  }
                  label={
                    tooltipProps.label
                  }
                  payload={
                    tooltipProps.payload as
                      | readonly TooltipPayloadEntry[]
                      | undefined
                  }
                  series={series}
                  formatTimestamp={
                    formatTimestamp
                  }
                  formatValue={
                    formatValue
                  }
                />
              )}
            />
          )}

          {referenceLines.map(
            (
              referenceLine,
              index,
            ) => (
              <ReferenceLine
                key={`${referenceLine.value}-${index}`}
                y={referenceLine.value}
                stroke={
                  referenceLine.color ??
                  "var(--color-warning)"
                }
                strokeDasharray={
                  referenceLine.dashed === false
                    ? undefined
                    : "5 5"
                }
                label={
                  referenceLine.label
                    ? {
                        value:
                          referenceLine.label,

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

          {series.map(
            (
              definition,
              index,
            ) => (
              <Line
                key={definition.key}
                type="monotone"
                dataKey={
                  definition.key
                }
                name={
                  definition.name
                }
                stroke={
                  definition.color ??
                  (
                    index === 0
                      ? "var(--chart-primary)"
                      : index === 1
                        ? "var(--chart-secondary)"
                        : "var(--chart-tertiary)"
                  )
                }
                strokeWidth={
                  definition.strokeWidth ??
                  2
                }
                strokeDasharray={
                  definition.dashed
                    ? "5 5"
                    : undefined
                }
                dot={data.length === 1 ? { r: 3, strokeWidth: 0 } : false}
                activeDot={{
                  r: 3,
                  strokeWidth: 0,
                }}
                connectNulls={false}
                isAnimationActive={false}
              />
            ),
          )}
        </LineChart>
      </ResponsiveContainer>
    </div>
  );
}


export default TimeSeriesChart;
