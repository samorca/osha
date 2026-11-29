import {
  Boxes,
  CheckCircle2,
  CircleHelp,
  Layers3,
  RefreshCw,
  ShieldAlert,
  Timer,
} from "lucide-react";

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

import "./WorkloadStatus.css";


/* =========================================================
   OSHA Console
   Kubernetes Workload Status
   ========================================================= */

export type KubernetesWorkloadType =
  | "deployment"
  | "statefulset"
  | "daemonset"
  | "job"
  | "cronjob"
  | "replicaset"
  | "other";


export interface WorkloadTypeSummary {
  type: KubernetesWorkloadType;

  label?: string;

  total?: number | null;

  healthy?: number | null;

  degraded?: number | null;

  unavailable?: number | null;
}


export interface KubernetesWorkloadSummary {
  total?: number | null;

  healthy?: number | null;

  degraded?: number | null;

  unavailable?: number | null;

  updating?: number | null;

  status?: OperationalStatus;

  types?: WorkloadTypeSummary[];
}


export interface WorkloadStatusProps {
  summary?: KubernetesWorkloadSummary;

  title?: ReactNode;

  description?: ReactNode;

  loading?: boolean;

  compact?: boolean;

  className?: string;
}


/* =========================================================
   Default Workload Types
   ========================================================= */

const DEFAULT_WORKLOAD_TYPES: WorkloadTypeSummary[] = [
  {
    type: "deployment",
    label: "Deployments",
  },

  {
    type: "statefulset",
    label: "StatefulSets",
  },

  {
    type: "daemonset",
    label: "DaemonSets",
  },

  {
    type: "job",
    label: "Jobs",
  },
];


/* =========================================================
   Helpers
   ========================================================= */

function displayValue(
  value?: number | null,
): string {
  if (
    value === undefined ||
    value === null
  ) {
    return "--";
  }

  return new Intl.NumberFormat(
    undefined,
  ).format(value);
}


function workloadTypeLabel(
  type: KubernetesWorkloadType,
): string {
  switch (type) {
    case "deployment":
      return "Deployments";

    case "statefulset":
      return "StatefulSets";

    case "daemonset":
      return "DaemonSets";

    case "job":
      return "Jobs";

    case "cronjob":
      return "CronJobs";

    case "replicaset":
      return "ReplicaSets";

    case "other":
    default:
      return "Other";
  }
}


/* =========================================================
   Summary Metric
   ========================================================= */

interface SummaryMetricProps {
  label: string;

  value?: number | null;

  tone:
    | "neutral"
    | "healthy"
    | "warning"
    | "critical"
    | "info";

  icon: ReactNode;

  loading?: boolean;
}


function SummaryMetric({
  label,
  value,
  tone,
  icon,
  loading = false,
}: SummaryMetricProps) {
  return (
    <div
      className={[
        "workload-status__metric",
        `workload-status__metric--${tone}`,
      ].join(" ")}
    >
      <div
        className="workload-status__metric-icon"
        aria-hidden="true"
      >
        {icon}
      </div>

      <div className="workload-status__metric-content">
        {loading ? (
          <div
            className="workload-status__metric-skeleton"
            aria-hidden="true"
          />
        ) : (
          <div className="workload-status__metric-value">
            {displayValue(value)}
          </div>
        )}

        <div className="workload-status__metric-label">
          {label}
        </div>
      </div>
    </div>
  );
}


/* =========================================================
   Workload Type
   ========================================================= */

function WorkloadTypeItem({
  workload,
  loading,
}: {
  workload: WorkloadTypeSummary;
  loading: boolean;
}) {
  const label =
    workload.label ??
    workloadTypeLabel(
      workload.type,
    );


  return (
    <div className="workload-status__type">
      <div className="workload-status__type-heading">
        <div className="workload-status__type-icon">
          <Layers3
            size={14}
            strokeWidth={1.8}
            aria-hidden="true"
          />
        </div>

        <span className="workload-status__type-label">
          {label}
        </span>

        {loading ? (
          <div className="workload-status__type-total-skeleton" />
        ) : (
          <span className="workload-status__type-total">
            {displayValue(
              workload.total,
            )}
          </span>
        )}
      </div>

      <div className="workload-status__type-breakdown">
        <span className="workload-status__type-state workload-status__type-state--healthy">
          {displayValue(
            workload.healthy,
          )}
          <small>
            Healthy
          </small>
        </span>

        <span className="workload-status__type-state workload-status__type-state--warning">
          {displayValue(
            workload.degraded,
          )}
          <small>
            Degraded
          </small>
        </span>

        <span className="workload-status__type-state workload-status__type-state--critical">
          {displayValue(
            workload.unavailable,
          )}
          <small>
            Unavailable
          </small>
        </span>
      </div>
    </div>
  );
}


/* =========================================================
   WorkloadStatus
   ========================================================= */

export function WorkloadStatus({
  summary,
  title = "Workload Status",
  description = "Deployment and workload availability across the Kubernetes cluster.",
  loading = false,
  compact = false,
  className,
}: WorkloadStatusProps) {
  const hasData =
    summary !== undefined;

  const workloads =
    summary?.types ??
    DEFAULT_WORKLOAD_TYPES;


  const classes = [
    "workload-status",
  ];

  if (compact) {
    classes.push(
      "workload-status--compact",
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
          <Boxes
            size={16}
            strokeWidth={1.8}
          />
        }
        action={
          !loading ? (
            <StatusBadge
              status={
                hasData
                  ? summary.status ??
                    "unknown"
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
            Summary
            ------------------------------------------------- */}

        <div className="workload-status__summary">
          <SummaryMetric
            label="Total"
            value={
              hasData
                ? summary.total
                : undefined
            }
            tone="neutral"
            loading={loading}
            icon={
              <Boxes
                size={16}
                strokeWidth={1.8}
              />
            }
          />

          <SummaryMetric
            label="Healthy"
            value={
              hasData
                ? summary.healthy
                : undefined
            }
            tone="healthy"
            loading={loading}
            icon={
              <CheckCircle2
                size={16}
                strokeWidth={1.8}
              />
            }
          />

          <SummaryMetric
            label="Degraded"
            value={
              hasData
                ? summary.degraded
                : undefined
            }
            tone="warning"
            loading={loading}
            icon={
              <ShieldAlert
                size={16}
                strokeWidth={1.8}
              />
            }
          />

          <SummaryMetric
            label="Unavailable"
            value={
              hasData
                ? summary.unavailable
                : undefined
            }
            tone="critical"
            loading={loading}
            icon={
              <CircleHelp
                size={16}
                strokeWidth={1.8}
              />
            }
          />

          <SummaryMetric
            label="Updating"
            value={
              hasData
                ? summary.updating
                : undefined
            }
            tone="info"
            loading={loading}
            icon={
              <RefreshCw
                size={16}
                strokeWidth={1.8}
              />
            }
          />
        </div>


        {/* -------------------------------------------------
            Workload Types
            ------------------------------------------------- */}

        {!compact && (
          <div className="workload-status__types">
            <div className="workload-status__types-header">
              <div>
                <h4 className="workload-status__types-title">
                  Workload Types
                </h4>

              </div>

              <Timer
                size={15}
                strokeWidth={1.8}
                aria-hidden="true"
              />
            </div>

            <div className="workload-status__types-grid">
              {workloads.map(
                (workload) => (
                  <WorkloadTypeItem
                    key={workload.type}
                    workload={
                      hasData
                        ? workload
                        : {
                            ...workload,
                            total: undefined,
                            healthy: undefined,
                            degraded: undefined,
                            unavailable: undefined,
                          }
                    }
                    loading={loading}
                  />
                ),
              )}
            </div>
          </div>
        )}

      </CardContent>
    </Card>
  );
}


export default WorkloadStatus;
