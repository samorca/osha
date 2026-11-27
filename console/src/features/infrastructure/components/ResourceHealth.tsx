import {
  Activity,
  AlertTriangle,
  CircleHelp,
  Server,
  ShieldCheck,
  XCircle,
} from "lucide-react";

import DistributionChart from "@/components/charts/DistributionChart";

import Card, {
  CardContent,
  CardHeader,
} from "@/components/ui/Card";

import StatusBadge from "@/components/ui/StatusBadge";

import type {
  OperationalStatus,
} from "@/components/ui/StatusBadge";

import type {
  ReactNode,
} from "react";

import "./ResourceHealth.css";


/* =========================================================
   OSHA Console
   Resource Health
   ========================================================= */

export interface ResourceHealthCounts {
  total?: number;

  healthy?: number;

  warning?: number;

  critical?: number;

  offline?: number;

  unknown?: number;
}


export interface ResourceHealthProps {
  counts?: ResourceHealthCounts;

  overallStatus?: OperationalStatus;

  title?: ReactNode;

  description?: ReactNode;

  loading?: boolean;

  showDistribution?: boolean;

  compact?: boolean;

  className?: string;
}


/* =========================================================
   Default Counts
   ========================================================= */

const EMPTY_COUNTS: Required<ResourceHealthCounts> = {
  total: 0,

  healthy: 0,

  warning: 0,

  critical: 0,

  offline: 0,

  unknown: 0,
};


/* =========================================================
   Health Item
   ========================================================= */

interface HealthItemProps {
  label: string;

  value: number | undefined;

  tone:
    | "healthy"
    | "warning"
    | "critical"
    | "offline"
    | "unknown";

  icon: ReactNode;

  loading?: boolean;
}


function HealthItem({
  label,
  value,
  tone,
  icon,
  loading = false,
}: HealthItemProps) {
  return (
    <div
      className={[
        "resource-health__item",
        `resource-health__item--${tone}`,
      ].join(" ")}
    >
      <div
        className="resource-health__item-icon"
        aria-hidden="true"
      >
        {icon}
      </div>

      <div className="resource-health__item-content">
        {loading ? (
          <div
            className="resource-health__item-skeleton"
            aria-hidden="true"
          />
        ) : (
          <div className="resource-health__item-value">
            {value ?? "--"}
          </div>
        )}

        <div className="resource-health__item-label">
          {label}
        </div>
      </div>
    </div>
  );
}


/* =========================================================
   ResourceHealth
   ========================================================= */

export function ResourceHealth({
  counts,
  overallStatus = "unknown",
  title = "Resource Health",
  description = "Operational health across discovered infrastructure resources.",
  loading = false,
  showDistribution = true,
  compact = false,
  className,
}: ResourceHealthProps) {
  const resolvedCounts =
    counts ?? EMPTY_COUNTS;

  const hasData =
    counts !== undefined;


  const distributionData =
    hasData
      ? [
          {
            label: "Healthy",
            value:
              resolvedCounts.healthy ??
              0,
            color:
              "var(--color-success)",
          },

          {
            label: "Warning",
            value:
              resolvedCounts.warning ??
              0,
            color:
              "var(--color-warning)",
          },

          {
            label: "Critical",
            value:
              resolvedCounts.critical ??
              0,
            color:
              "var(--color-critical)",
          },

          {
            label: "Offline",
            value:
              resolvedCounts.offline ??
              0,
            color:
              "var(--color-offline)",
          },

          {
            label: "Unknown",
            value:
              resolvedCounts.unknown ??
              0,
            color:
              "var(--color-unknown)",
          },
        ]
      : [];


  const classes = [
    "resource-health",
  ];

  if (compact) {
    classes.push(
      "resource-health--compact",
    );
  }

  if (className) {
    classes.push(className);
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
          <Activity
            size={16}
            strokeWidth={1.8}
          />
        }
        action={
          !loading ? (
            <StatusBadge
              status={
                hasData
                  ? overallStatus
                  : "unknown"
              }
              label={
                hasData
                  ? undefined
                  : "No data"
              }
              size="sm"
            />
          ) : undefined
        }
      />


      <CardContent>

        {/* -------------------------------------------------
            Total
            ------------------------------------------------- */}

        <div className="resource-health__summary">
          <div className="resource-health__summary-icon">
            <Server
              size={20}
              strokeWidth={1.8}
              aria-hidden="true"
            />
          </div>

          <div className="resource-health__summary-content">
            {loading ? (
              <div
                className="resource-health__summary-skeleton"
                aria-hidden="true"
              />
            ) : (
              <div className="resource-health__summary-value">
                {hasData
                  ? resolvedCounts.total ??
                    0
                  : "--"}
              </div>
            )}

            <div className="resource-health__summary-label">
              Monitored resources
            </div>
          </div>
        </div>


        {/* -------------------------------------------------
            Breakdown
            ------------------------------------------------- */}

        <div className="resource-health__items">
          <HealthItem
            label="Healthy"
            value={
              hasData
                ? resolvedCounts.healthy
                : undefined
            }
            tone="healthy"
            loading={loading}
            icon={
              <ShieldCheck
                size={16}
                strokeWidth={1.8}
              />
            }
          />

          <HealthItem
            label="Warning"
            value={
              hasData
                ? resolvedCounts.warning
                : undefined
            }
            tone="warning"
            loading={loading}
            icon={
              <AlertTriangle
                size={16}
                strokeWidth={1.8}
              />
            }
          />

          <HealthItem
            label="Critical"
            value={
              hasData
                ? resolvedCounts.critical
                : undefined
            }
            tone="critical"
            loading={loading}
            icon={
              <XCircle
                size={16}
                strokeWidth={1.8}
              />
            }
          />

          <HealthItem
            label="Offline"
            value={
              hasData
                ? resolvedCounts.offline
                : undefined
            }
            tone="offline"
            loading={loading}
            icon={
              <Server
                size={16}
                strokeWidth={1.8}
              />
            }
          />

          <HealthItem
            label="Unknown"
            value={
              hasData
                ? resolvedCounts.unknown
                : undefined
            }
            tone="unknown"
            loading={loading}
            icon={
              <CircleHelp
                size={16}
                strokeWidth={1.8}
              />
            }
          />
        </div>


        {/* -------------------------------------------------
            Distribution
            ------------------------------------------------- */}

        {showDistribution &&
          !compact && (
            <div className="resource-health__distribution">
              {loading ? (
                <div
                  className="resource-health__distribution-skeleton"
                  aria-hidden="true"
                />
              ) : (
                <DistributionChart
                  data={distributionData}
                  height={220}
                  valueLabel="Resources"
                  showYAxis
                  emptyState={
                    <div className="resource-health__no-data">
                      Resource health distribution is not available.
                    </div>
                  }
                />
              )}
            </div>
          )}

      </CardContent>
    </Card>
  );
}


export default ResourceHealth;
