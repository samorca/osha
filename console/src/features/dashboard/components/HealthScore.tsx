import {
  Activity,
  AlertTriangle,
  CircleHelp,
  ShieldCheck,
} from "lucide-react";

import GaugeChart from "@/components/charts/GaugeChart";

import StatusBadge from "@/components/ui/StatusBadge";

import type {
  OperationalStatus,
} from "@/components/ui/StatusBadge";

import type {
  ReactNode,
} from "react";


/* =========================================================
   OSHA Console
   Infrastructure Health Score
   ========================================================= */

export interface HealthBreakdown {
  healthy?: number;

  warning?: number;

  critical?: number;

  unknown?: number;

  total?: number;
}


export interface HealthScoreProps {
  score: number | null;

  status?: OperationalStatus;

  label?: ReactNode;

  description?: ReactNode;

  breakdown?: HealthBreakdown;

  loading?: boolean;

  compact?: boolean;

  className?: string;
}


/* =========================================================
   Helpers
   ========================================================= */

function normalizeScore(
  score: number | null,
): number | null {
  if (
    score === null ||
    !Number.isFinite(score)
  ) {
    return null;
  }

  return Math.min(
    100,
    Math.max(0, score),
  );
}


function defaultStatus(
  score: number | null,
): OperationalStatus {
  if (score === null) {
    return "unknown";
  }

  /*
   * These thresholds are presentation defaults only.
   *
   * Once OSHA's backend health service supplies an explicit
   * status, pass that status to this component and it will
   * take precedence over these fallback thresholds.
   */
  if (score >= 90) {
    return "healthy";
  }

  if (score >= 70) {
    return "warning";
  }

  return "critical";
}


/* =========================================================
   Breakdown Item
   ========================================================= */

interface BreakdownItemProps {
  label: string;

  value?: number;

  status:
    | "healthy"
    | "warning"
    | "critical"
    | "unknown";

  icon: ReactNode;
}


function BreakdownItem({
  label,
  value,
  status,
  icon,
}: BreakdownItemProps) {
  return (
    <div
      className={[
        "health-score__breakdown-item",
        `health-score__breakdown-item--${status}`,
      ].join(" ")}
    >
      <div
        className="health-score__breakdown-icon"
        aria-hidden="true"
      >
        {icon}
      </div>

      <div className="health-score__breakdown-copy">
        <span className="health-score__breakdown-value">
          {value ?? "--"}
        </span>

        <span className="health-score__breakdown-label">
          {label}
        </span>
      </div>
    </div>
  );
}


/* =========================================================
   HealthScore
   ========================================================= */

export function HealthScore({
  score,
  status,
  label = "Infrastructure Health",
  description = "Overall operational health across monitored resources.",
  breakdown,
  loading = false,
  compact = false,
  className,
}: HealthScoreProps) {
  const normalizedScore =
    normalizeScore(score);

  const effectiveStatus =
    status ??
    defaultStatus(normalizedScore);


  const classes = [
    "health-score",
  ];

  if (compact) {
    classes.push(
      "health-score--compact",
    );
  }

  if (loading) {
    classes.push(
      "health-score--loading",
    );
  }

  if (className) {
    classes.push(className);
  }


  const hasBreakdown =
    breakdown !== undefined;


  return (
    <section
      className={classes.join(" ")}
      aria-label="Infrastructure health"
    >

      {/* ---------------------------------------------------
          Header
          --------------------------------------------------- */}

      <header className="health-score__header">
        <div>
          <h3 className="health-score__title">
            {label}
          </h3>

          {description && (
            <p className="health-score__description">
              {description}
            </p>
          )}
        </div>

        {!loading && (
          <StatusBadge
            status={effectiveStatus}
            label={
              normalizedScore === null
                ? "No data"
                : undefined
            }
            size="sm"
          />
        )}
      </header>


      {/* ---------------------------------------------------
          Main Score
          --------------------------------------------------- */}

      <div className="health-score__main">
        {loading ? (
          <div
            className="health-score__gauge-skeleton"
            aria-hidden="true"
          />
        ) : (
          <GaugeChart
            value={normalizedScore}
            min={0}
            max={100}
            unit="%"
            size={
              compact
                ? "sm"
                : "md"
            }
            status={
              normalizedScore === null
                ? "unknown"
                : effectiveStatus === "healthy" ||
                    effectiveStatus === "success"
                  ? "normal"
                  : effectiveStatus === "warning" ||
                      effectiveStatus === "degraded"
                    ? "warning"
                    : effectiveStatus === "critical" ||
                        effectiveStatus === "failed"
                      ? "critical"
                      : effectiveStatus === "info"
                        ? "info"
                        : "unknown"
            }
          />
        )}

        <div className="health-score__summary">
          {normalizedScore === null &&
            !loading && (
              <>
                <div className="health-score__summary-title">
                  Health score unavailable
                </div>

                <div className="health-score__summary-description">
                  OSHA health data has not been connected to this console.
                </div>
              </>
            )}

          {normalizedScore !== null &&
            !loading && (
              <>
                <div className="health-score__summary-title">
                  Current health score
                </div>

                <div className="health-score__summary-value">
                  {new Intl.NumberFormat(
                    undefined,
                    {
                      maximumFractionDigits: 1,
                    },
                  ).format(
                    normalizedScore,
                  )}
                  <span>%</span>
                </div>
              </>
            )}

          {loading && (
            <>
              <div className="health-score__text-skeleton health-score__text-skeleton--title" />
              <div className="health-score__text-skeleton health-score__text-skeleton--value" />
            </>
          )}

          {breakdown?.total !== undefined && (
            <div className="health-score__total">
              {breakdown.total} monitored resources
            </div>
          )}
        </div>
      </div>


      {/* ---------------------------------------------------
          Resource Breakdown
          --------------------------------------------------- */}

      {hasBreakdown && !compact && (
        <div className="health-score__breakdown">
          <BreakdownItem
            label="Healthy"
            value={breakdown?.healthy}
            status="healthy"
            icon={
              <ShieldCheck
                size={16}
              />
            }
          />

          <BreakdownItem
            label="Warning"
            value={breakdown?.warning}
            status="warning"
            icon={
              <AlertTriangle
                size={16}
              />
            }
          />

          <BreakdownItem
            label="Critical"
            value={breakdown?.critical}
            status="critical"
            icon={
              <Activity
                size={16}
              />
            }
          />

          <BreakdownItem
            label="Unknown"
            value={breakdown?.unknown}
            status="unknown"
            icon={
              <CircleHelp
                size={16}
              />
            }
          />
        </div>
      )}

    </section>
  );
}


export default HealthScore;
