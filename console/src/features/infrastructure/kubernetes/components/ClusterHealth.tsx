import {
  Box,
  Boxes,
  Cpu,
  MemoryStick,
  Orbit,
  Server,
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

import "./ClusterHealth.css";


/* =========================================================
   OSHA Console
   Kubernetes Cluster Health
   ========================================================= */

export interface KubernetesClusterSummary {
  name?: string;

  status?: OperationalStatus;

  nodes?: number | null;

  readyNodes?: number | null;

  workloads?: number | null;

  healthyWorkloads?: number | null;

  pods?: number | null;

  healthyPods?: number | null;

  cpuPercent?: number | null;

  memoryPercent?: number | null;
}


export interface ClusterHealthProps {
  cluster?: KubernetesClusterSummary;

  loading?: boolean;

  compact?: boolean;

  className?: string;
}


/* =========================================================
   Value Helpers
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


function ratioLabel(
  ready?: number | null,
  total?: number | null,
): string {
  if (
    ready === undefined ||
    ready === null ||
    total === undefined ||
    total === null
  ) {
    return "--";
  }

  return `${ready}/${total}`;
}


/* =========================================================
   Summary Item
   ========================================================= */

interface ClusterSummaryItemProps {
  label: string;

  value: string;

  description?: string;

  icon: React.ReactNode;

  loading?: boolean;
}


function ClusterSummaryItem({
  label,
  value,
  description,
  icon,
  loading = false,
}: ClusterSummaryItemProps) {
  return (
    <div className="cluster-health__item">
      <div
        className="cluster-health__item-icon"
        aria-hidden="true"
      >
        {icon}
      </div>

      <div className="cluster-health__item-content">
        {loading ? (
          <div
            className="cluster-health__item-skeleton"
            aria-hidden="true"
          />
        ) : (
          <div className="cluster-health__item-value">
            {value}
          </div>
        )}

        <div className="cluster-health__item-label">
          {label}
        </div>

        {description && (
          <div className="cluster-health__item-description">
            {description}
          </div>
        )}
      </div>
    </div>
  );
}


/* =========================================================
   ClusterHealth
   ========================================================= */

export function ClusterHealth({
  cluster,
  loading = false,
  compact = false,
  className,
}: ClusterHealthProps) {
  const hasData =
    cluster !== undefined;

  const status =
    cluster?.status ??
    "unknown";


  const classes = [
    "cluster-health",
  ];

  if (compact) {
    classes.push(
      "cluster-health--compact",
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
        title={
          cluster?.name ??
          "Kubernetes Cluster"
        }
        description="Cluster nodes, workloads, pods, and resource utilization."
        icon={
          <Orbit
            size={16}
            strokeWidth={1.8}
          />
        }
        action={
          !loading ? (
            <StatusBadge
              status={
                hasData
                  ? status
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
            Object Summary
            ------------------------------------------------- */}

        <div className="cluster-health__summary">
          <ClusterSummaryItem
            label="Nodes"
            value={
              displayValue(
                cluster?.nodes,
              )
            }
            description={
              hasData
                ? `${ratioLabel(
                    cluster?.readyNodes,
                    cluster?.nodes,
                  )} ready`
                : "Ready state unavailable"
            }
            loading={loading}
            icon={
              <Server
                size={17}
                strokeWidth={1.8}
              />
            }
          />

          <ClusterSummaryItem
            label="Workloads"
            value={
              displayValue(
                cluster?.workloads,
              )
            }
            description={
              hasData
                ? `${ratioLabel(
                    cluster?.healthyWorkloads,
                    cluster?.workloads,
                  )} healthy`
                : "Workload state unavailable"
            }
            loading={loading}
            icon={
              <Boxes
                size={17}
                strokeWidth={1.8}
              />
            }
          />

          <ClusterSummaryItem
            label="Pods"
            value={
              displayValue(
                cluster?.pods,
              )
            }
            description={
              hasData
                ? `${ratioLabel(
                    cluster?.healthyPods,
                    cluster?.pods,
                  )} healthy`
                : "Pod health unavailable"
            }
            loading={loading}
            icon={
              <Box
                size={17}
                strokeWidth={1.8}
              />
            }
          />
        </div>


        {/* -------------------------------------------------
            Utilization
            ------------------------------------------------- */}

        {!compact && (
          <div className="cluster-health__utilization">
            <div className="cluster-health__gauge">
              <div className="cluster-health__gauge-heading">
                <Cpu
                  size={15}
                  strokeWidth={1.8}
                  aria-hidden="true"
                />

                <span>
                  CPU
                </span>
              </div>

              {loading ? (
                <div className="cluster-health__gauge-skeleton" />
              ) : (
                <GaugeChart
                  value={
                    cluster?.cpuPercent ??
                    null
                  }
                  unit="%"
                  size="sm"
                  status={
                    hasData
                      ? undefined
                      : "unknown"
                  }
                />
              )}
            </div>


            <div className="cluster-health__gauge">
              <div className="cluster-health__gauge-heading">
                <MemoryStick
                  size={15}
                  strokeWidth={1.8}
                  aria-hidden="true"
                />

                <span>
                  Memory
                </span>
              </div>

              {loading ? (
                <div className="cluster-health__gauge-skeleton" />
              ) : (
                <GaugeChart
                  value={
                    cluster?.memoryPercent ??
                    null
                  }
                  unit="%"
                  size="sm"
                  status={
                    hasData
                      ? undefined
                      : "unknown"
                  }
                />
              )}
            </div>
          </div>
        )}

      </CardContent>
    </Card>
  );
}


export default ClusterHealth;
