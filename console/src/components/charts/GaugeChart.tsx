import type {
  ReactNode,
} from "react";


/* =========================================================
   OSHA Console
   Gauge Chart
   ========================================================= */

export type GaugeSize =
  | "sm"
  | "md"
  | "lg";

export type GaugeStatus =
  | "normal"
  | "info"
  | "warning"
  | "critical"
  | "unknown";

export interface GaugeThreshold {
  value: number;

  status: GaugeStatus;
}

export interface GaugeChartProps {
  value: number | null;

  min?: number;

  max?: number;

  unit?: string;

  label?: ReactNode;

  description?: ReactNode;

  size?: GaugeSize;

  status?: GaugeStatus;

  thresholds?: GaugeThreshold[];

  showRange?: boolean;

  formatValue?: (
    value: number,
  ) => string;

  className?: string;
}


/* =========================================================
   Constants
   ========================================================= */

const SIZE_MAP: Record<
  GaugeSize,
  {
    width: number;
    height: number;
    strokeWidth: number;
  }
> = {
  sm: {
    width: 120,
    height: 72,
    strokeWidth: 10,
  },

  md: {
    width: 180,
    height: 106,
    strokeWidth: 13,
  },

  lg: {
    width: 240,
    height: 140,
    strokeWidth: 16,
  },
};


/* =========================================================
   Helpers
   ========================================================= */

function clamp(
  value: number,
  min: number,
  max: number,
): number {
  return Math.min(
    Math.max(value, min),
    max,
  );
}


function getThresholdStatus(
  value: number,
  thresholds: GaugeThreshold[],
): GaugeStatus | undefined {
  const sorted =
    [...thresholds].sort(
      (a, b) =>
        a.value - b.value,
    );

  let status:
    | GaugeStatus
    | undefined;

  for (const threshold of sorted) {
    if (value >= threshold.value) {
      status =
        threshold.status;
    }
  }

  return status;
}


function getGaugeColor(
  status: GaugeStatus,
): string {
  switch (status) {
    case "normal":
      return "var(--color-success)";

    case "info":
      return "var(--color-info)";

    case "warning":
      return "var(--color-warning)";

    case "critical":
      return "var(--color-critical)";

    case "unknown":
    default:
      return "var(--color-unknown)";
  }
}


function defaultFormatValue(
  value: number,
): string {
  return new Intl.NumberFormat(
    undefined,
    {
      maximumFractionDigits: 1,
    },
  ).format(value);
}


/* =========================================================
   GaugeChart
   ========================================================= */

export function GaugeChart({
  value,
  min = 0,
  max = 100,
  unit,
  label,
  description,
  size = "md",
  status,
  thresholds = [],
  showRange = false,
  formatValue =
    defaultFormatValue,
  className,
}: GaugeChartProps) {
  const dimensions =
    SIZE_MAP[size];

  const validRange =
    max > min;

  const effectiveValue =
    value === null ||
    !validRange
      ? null
      : clamp(
          value,
          min,
          max,
        );


  const calculatedStatus =
    effectiveValue === null
      ? "unknown"
      : status ??
        getThresholdStatus(
          effectiveValue,
          thresholds,
        ) ??
        "normal";


  const color =
    getGaugeColor(
      calculatedStatus,
    );


  const percentage =
    effectiveValue === null
      ? 0
      : (
          (effectiveValue - min) /
          (max - min)
        ) * 100;


  const radius =
    44;

  const circumference =
    Math.PI * radius;

  const progressLength =
    circumference *
    (percentage / 100);


  const classes = [
    "gauge-chart",
    `gauge-chart--${size}`,
    `gauge-chart--${calculatedStatus}`,
  ];

  if (className) {
    classes.push(className);
  }


  return (
    <div
      className={classes.join(" ")}
      role="img"
      aria-label={
        label
          ? `${String(label)}: ${
              effectiveValue === null
                ? "unknown"
                : `${formatValue(
                    effectiveValue,
                  )}${unit ?? ""}`
            }`
          : undefined
      }
    >

      {/* ---------------------------------------------------
          Gauge
          --------------------------------------------------- */}

      <div className="gauge-chart__visual">
        <svg
          viewBox="0 0 100 58"
          width={dimensions.width}
          height={dimensions.height}
          aria-hidden="true"
        >
          <path
            d="M 6 50 A 44 44 0 0 1 94 50"
            pathLength={circumference}
            fill="none"
            stroke="var(--color-surface-tertiary)"
            strokeWidth={dimensions.strokeWidth / 2}
            strokeLinecap="round"
          />

          {effectiveValue !== null && (
            <path
              d="M 6 50 A 44 44 0 0 1 94 50"
              pathLength={circumference}
              fill="none"
              stroke={color}
              strokeWidth={dimensions.strokeWidth / 2}
              strokeLinecap="round"
              strokeDasharray={`${progressLength} ${circumference}`}
            />
          )}
        </svg>

        <div className="gauge-chart__value-container">
          <div className="gauge-chart__value">
            {effectiveValue === null
              ? "—"
              : formatValue(
                  effectiveValue,
                )}

            {unit &&
              effectiveValue !== null && (
                <span className="gauge-chart__unit">
                  {unit}
                </span>
              )}
          </div>
        </div>
      </div>


      {/* ---------------------------------------------------
          Range
          --------------------------------------------------- */}

      {showRange && (
        <div className="gauge-chart__range">
          <span>
            {formatValue(min)}
          </span>

          <span>
            {formatValue(max)}
          </span>
        </div>
      )}


      {/* ---------------------------------------------------
          Label
          --------------------------------------------------- */}

      {label && (
        <div className="gauge-chart__label">
          {label}
        </div>
      )}

      {description && (
        <div className="gauge-chart__description">
          {description}
        </div>
      )}

    </div>
  );
}


export default GaugeChart;
