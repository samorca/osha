import {
  Cpu,
  Gauge,
  HardDrive,
  MemoryStick,
  Network,
} from "lucide-react";

import GaugeChart from "@/components/charts/GaugeChart";

import Card, {
  CardContent,
  CardHeader,
} from "@/components/ui/Card";

import StatusBadge from "@/components/ui/StatusBadge";

import type {
  OperationalStatus,
} from "@/components/ui/StatusBadge";

import type {
  GaugeStatus,
  GaugeThreshold,
} from "@/components/charts/GaugeChart";

import type {
  ReactNode,
} from "react";


/* =========================================================
   OSHA Console
   Resource Summary
   ========================================================= */

export type ResourceMetricType =
  | "cpu"
  | "memory"
  | "storage"
  | "network"
  | "accelerator"
  | "custom";


export interface ResourceMetric {
  id: string;

  type: ResourceMetricType;

  label: string;

  value: number | null;

  unit?: string;

  description?: string;

  status?: OperationalStatus;

  gaugeStatus?: GaugeStatus;

  thresholds?: GaugeThreshold[];

  min?: number;

  max?: number;

  icon?: ReactNode;
}


export interface ResourceSummaryProps {
  metrics?: ResourceMetric[];

  title?: ReactNode;

  description?: ReactNode;

  loading?: boolean;

  compact?: boolean;

  className?: string;
}


/* =========================================================
   Default Metrics
   ========================================================= */

const DEFAULT_METRICS: ResourceMetric[] = [
  {
    id: "cpu",
    type: "cpu",
    label: "CPU",
    value: null,
    unit: "%",
    status: "unknown",
  },

  {
    id: "memory",
    type: "memory",
    label: "Memory",
    value: null,
    unit: "%",
    status: "unknown",
  },

  {
    id: "storage",
    type: "storage",
    label: "Storage",
    value: null,
    unit: "%",
    status: "unknown",
  },

  {
    id: "network",
    type: "network",
    label: "Network",
    value: null,
    status: "unknown",
  },
];


/* =========================================================
   Helpers
   ========================================================= */

function getDefaultIcon(
  type: ResourceMetricType,
): ReactNode {
  switch (type) {
    case "cpu":
      return (
        <Cpu
          size={17}
          strokeWidth={1.8}
        />
      );

    case "memory":
      return (
        <MemoryStick
          size={17}
          strokeWidth={1.8}
        />
      );

    case "storage":
      return (
        <HardDrive
          size={17}
          strokeWidth={1.8}
        />
      );

    case "network":
      return (
        <Network
          size={17}
          strokeWidth={1.8}
        />
      );

    case "accelerator":
      return (
        <Gauge
          size={17}
          strokeWidth={1.8}
        />
      );

    case "custom":
    default:
      return null;
  }
}


function mapOperationalStatus(
  status?: OperationalStatus,
): GaugeStatus | undefined {
  switch (status) {
    case "healthy":
    case "success":
      return "normal";

    case "info":
      return "info";

    case "warning":
    case "degraded":
      return "warning";

    case "critical":
    case "failed":
      return "critical";

    case "offline":
    case "unknown":
      return "unknown";

    default:
      return undefined;
  }
}


/* =========================================================
   Resource Summary
   ========================================================= */

export function ResourceSummary({
  metrics = DEFAULT_METRICS,
  title = "Resource Health",
  description = "Utilization and capacity across core infrastructure resources.",
  loading = false,
  compact = false,
  className,
}: ResourceSummaryProps) {
  const classes = [
    "resource-summary",
  ];

  if (compact) {
    classes.push(
      "resource-summary--compact",
    );
  }

  if (loading) {
    classes.push(
      "resource-summary--loading",
    );
  }

  if (className) {
    classes.push(className);
  }


  return (
    <section className={classes.join(" ")}>
      <header className="resource-summary__header">
        <div>
          <h3 className="resource-summary__title">
            {title}
          </h3>

          {description && (
            <p className="resource-summary__description">
              {description}
            </p>
          )}
        </div>
      </header>

      <div className="resource-summary__grid">
        {metrics.map((metric) => {
          const icon =
            metric.icon ??
            getDefaultIcon(
              metric.type,
            );

          const effectiveGaugeStatus =
            metric.gaugeStatus ??
            mapOperationalStatus(
              metric.status,
            );


          return (
            <Card
              key={metric.id}
              className="resource-summary__card"
            >
              <CardHeader
                title={metric.label}
                description={
                  metric.description
                }
                icon={icon}
                action={
                  !loading &&
                  metric.status ? (
                    <StatusBadge
                      status={
                        metric.status
                      }
                      size="sm"
                      showDot
                    />
                  ) : undefined
                }
              />

              <CardContent>
                {loading ? (
                  <div
                    className="resource-summary__loading"
                    aria-hidden="true"
                  >
                    <div className="resource-summary__loading-gauge" />
                    <div className="resource-summary__loading-text" />
                  </div>
                ) : (
                  <GaugeChart
                    value={metric.value}
                    min={
                      metric.min ?? 0
                    }
                    max={
                      metric.max ?? 100
                    }
                    unit={metric.unit}
                    status={
                      effectiveGaugeStatus
                    }
                    thresholds={
                      metric.thresholds ??
                      []
                    }
                    size={
                      compact
                        ? "sm"
                        : "md"
                    }
                  />
                )}
              </CardContent>
            </Card>
          );
        })}
      </div>
    </section>
  );
}


export default ResourceSummary;
