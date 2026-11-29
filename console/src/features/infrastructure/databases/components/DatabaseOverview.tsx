import {
  Activity,
  CircleDot,
  Database,
  Gauge,
  Layers3,
  Network,
  Server,
  Timer,
  TriangleAlert,
} from "lucide-react";

import GaugeChart from "@/components/charts/GaugeChart";

import Card, {
  CardContent,
  CardHeader,
} from "@/components/ui/Card";

import StatusBadge from "@/components/ui/StatusBadge";

import type {
  GaugeThreshold,
} from "@/components/charts/GaugeChart";

import type {
  OperationalStatus,
} from "@/components/ui/StatusBadge";

import type {
  ReactNode,
} from "react";

import "./DatabaseOverview.css";


/* =========================================================
   OSHA Console
   Database Infrastructure Overview
   ========================================================= */

export interface DatabaseInstanceSummary {
  id: string;

  name: string;

  engine?: string;

  version?: string;

  status?: OperationalStatus;

  host?: string;

  connections?: number | null;

  maxConnections?: number | null;

  storagePercent?: number | null;

  latencyMs?: number | null;

  queriesPerSecond?: number | null;
}


export interface DatabaseSummary {
  status?: OperationalStatus;

  instances?: number | null;

  engines?: number | null;

  clusters?: number | null;

  databases?: number | null;

  connections?: number | null;

  maxConnections?: number | null;

  storagePercent?: number | null;

  degraded?: number | null;

  critical?: number | null;

  connectionThresholds?: GaugeThreshold[];

  storageThresholds?: GaugeThreshold[];

  instanceSummaries?: DatabaseInstanceSummary[];
}


export interface DatabaseOverviewProps {
  summary?: DatabaseSummary;

  title?: ReactNode;

  description?: ReactNode;

  loading?: boolean;

  compact?: boolean;

  className?: string;
}


/* =========================================================
   Helpers
   ========================================================= */

function displayNumber(
  value?: number | null,
  maximumFractionDigits = 0,
): string {
  if (
    value === undefined ||
    value === null ||
    !Number.isFinite(value)
  ) {
    return "--";
  }

  return new Intl.NumberFormat(
    undefined,
    {
      maximumFractionDigits,
    },
  ).format(value);
}


function connectionPercent(
  connections?: number | null,
  maxConnections?: number | null,
): number | null {
  if (
    connections === undefined ||
    connections === null ||
    maxConnections === undefined ||
    maxConnections === null ||
    maxConnections <= 0
  ) {
    return null;
  }

  return Math.min(
    100,
    Math.max(
      0,
      (
        connections /
        maxConnections
      ) * 100,
    ),
  );
}


/* =========================================================
   Summary Metric
   ========================================================= */

interface DatabaseMetricProps {
  label: string;

  value: ReactNode;

  icon: ReactNode;

  tone?:
    | "default"
    | "warning"
    | "critical";

  loading?: boolean;
}


function DatabaseMetric({
  label,
  value,
  icon,
  tone = "default",
  loading = false,
}: DatabaseMetricProps) {
  return (
    <div
      className={[
        "database-overview__metric",
        `database-overview__metric--${tone}`,
      ].join(" ")}
    >
      <div
        className="database-overview__metric-icon"
        aria-hidden="true"
      >
        {icon}
      </div>

      <div className="database-overview__metric-content">
        {loading ? (
          <div
            className="database-overview__metric-skeleton"
            aria-hidden="true"
          />
        ) : (
          <div className="database-overview__metric-value">
            {value}
          </div>
        )}

        <div className="database-overview__metric-label">
          {label}
        </div>
      </div>
    </div>
  );
}


/* =========================================================
   Database Instance
   ========================================================= */

function DatabaseInstance({
  instance,
}: {
  instance: DatabaseInstanceSummary;
}) {
  return (
    <div className="database-overview__instance">
      <div className="database-overview__instance-identity">
        <div className="database-overview__instance-icon">
          <Database
            size={15}
            strokeWidth={1.8}
            aria-hidden="true"
          />
        </div>

        <div className="database-overview__instance-copy">
          <span className="database-overview__instance-name">
            {instance.name}
          </span>

          <span className="database-overview__instance-engine">
            {[
              instance.engine,
              instance.version,
            ]
              .filter(Boolean)
              .join(" ") ||
              "Database"}
          </span>
        </div>
      </div>

      <div className="database-overview__instance-host">
        <Server
          size={12}
          strokeWidth={1.8}
          aria-hidden="true"
        />

        <span>
          {instance.host ??
            "--"}
        </span>
      </div>

      <div className="database-overview__instance-value">
        <span>
          {displayNumber(
            instance.connections,
          )}
        </span>

        <small>
          Connections
        </small>
      </div>

      <div className="database-overview__instance-value">
        <span>
          {displayNumber(
            instance.queriesPerSecond,
            1,
          )}
        </span>

        <small>
          Queries/s
        </small>
      </div>

      <div className="database-overview__instance-value">
        <span>
          {instance.latencyMs !==
            undefined &&
          instance.latencyMs !== null
            ? `${displayNumber(
                instance.latencyMs,
                1,
              )} ms`
            : "--"}
        </span>

        <small>
          Latency
        </small>
      </div>

      <StatusBadge
        status={
          instance.status ??
          "unknown"
        }
        size="sm"
      />
    </div>
  );
}


/* =========================================================
   DatabaseOverview
   ========================================================= */

export function DatabaseOverview({
  summary,
  title = "Database Overview",
  description = "Instances, connections, and health.",
  loading = false,
  compact = false,
  className,
}: DatabaseOverviewProps) {
  const hasData =
    summary !== undefined;

  const instances =
    summary?.instanceSummaries ??
    [];

  const connectionUtilization =
    connectionPercent(
      summary?.connections,
      summary?.maxConnections,
    );


  const classes = [
    "database-overview",
  ];

  if (compact) {
    classes.push(
      "database-overview--compact",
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
          <Database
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
            Inventory
            ------------------------------------------------- */}

        <div className="database-overview__summary">
          <DatabaseMetric
            label="Instances"
            value={
              displayNumber(
                hasData
                  ? summary.instances
                  : undefined,
              )
            }
            loading={loading}
            icon={
              <Database
                size={16}
                strokeWidth={1.8}
              />
            }
          />

          <DatabaseMetric
            label="Engines"
            value={
              displayNumber(
                hasData
                  ? summary.engines
                  : undefined,
              )
            }
            loading={loading}
            icon={
              <Layers3
                size={16}
                strokeWidth={1.8}
              />
            }
          />

          <DatabaseMetric
            label="Clusters"
            value={
              displayNumber(
                hasData
                  ? summary.clusters
                  : undefined,
              )
            }
            loading={loading}
            icon={
              <Network
                size={16}
                strokeWidth={1.8}
              />
            }
          />

          <DatabaseMetric
            label="Databases"
            value={
              displayNumber(
                hasData
                  ? summary.databases
                  : undefined,
              )
            }
            loading={loading}
            icon={
              <CircleDot
                size={16}
                strokeWidth={1.8}
              />
            }
          />

          <DatabaseMetric
            label="Degraded"
            value={
              displayNumber(
                hasData
                  ? summary.degraded
                  : undefined,
              )
            }
            tone="warning"
            loading={loading}
            icon={
              <TriangleAlert
                size={16}
                strokeWidth={1.8}
              />
            }
          />

          <DatabaseMetric
            label="Critical"
            value={
              displayNumber(
                hasData
                  ? summary.critical
                  : undefined,
              )
            }
            tone="critical"
            loading={loading}
            icon={
              <TriangleAlert
                size={16}
                strokeWidth={1.8}
              />
            }
          />
        </div>


        {/* -------------------------------------------------
            Capacity
            ------------------------------------------------- */}

        {!compact && (
          <div className="database-overview__gauges">
            <div className="database-overview__gauge">
              <div className="database-overview__gauge-heading">
                <Activity
                  size={15}
                  strokeWidth={1.8}
                  aria-hidden="true"
                />

                Connections
              </div>

              {loading ? (
                <div className="database-overview__gauge-skeleton" />
              ) : (
                <GaugeChart
                  value={
                    connectionUtilization
                  }
                  unit="%"
                  size="sm"
                  thresholds={
                    summary?.connectionThresholds ??
                    []
                  }
                  status={
                    hasData
                      ? undefined
                      : "unknown"
                  }
                />
              )}

              <div className="database-overview__gauge-detail">
                <strong>
                  {loading
                    ? "--"
                    : displayNumber(
                        summary?.connections,
                      )}
                </strong>

                <span>
                  of{" "}
                  {loading
                    ? "--"
                    : displayNumber(
                        summary?.maxConnections,
                      )}
                </span>
              </div>
            </div>


            <div className="database-overview__gauge">
              <div className="database-overview__gauge-heading">
                <Gauge
                  size={15}
                  strokeWidth={1.8}
                  aria-hidden="true"
                />

                Storage Utilization
              </div>

              {loading ? (
                <div className="database-overview__gauge-skeleton" />
              ) : (
                <GaugeChart
                  value={
                    summary?.storagePercent ??
                    null
                  }
                  unit="%"
                  size="sm"
                  thresholds={
                    summary?.storageThresholds ??
                    []
                  }
                  status={
                    hasData
                      ? undefined
                      : "unknown"
                  }
                />
              )}
            </div>


            <div className="database-overview__gauge database-overview__gauge--information">
              <div className="database-overview__gauge-heading">
                <Timer
                  size={15}
                  strokeWidth={1.8}
                  aria-hidden="true"
                />

                Operational State
              </div>

              <div className="database-overview__operational-state">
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
                  showIcon
                  showDot={false}
                />

              </div>
            </div>
          </div>
        )}


        {/* -------------------------------------------------
            Instances
            ------------------------------------------------- */}

        {!compact && (
          <div className="database-overview__instances">
            <div className="database-overview__section-header">
              <h4>
                Database Instances
              </h4>

              <span>
                Discovered database instances.
              </span>
            </div>

            {instances.length > 0 ? (
              <div className="database-overview__instance-list">
                {instances.map(
                  (instance) => (
                    <DatabaseInstance
                      key={instance.id}
                      instance={
                        instance
                      }
                    />
                  ),
                )}
              </div>
            ) : (
              <div className="database-overview__instances-empty">
                <Database
                  size={20}
                  strokeWidth={1.8}
                  aria-hidden="true"
                />

                <div>
                  <strong>
                    No database instances
                  </strong>

                  <span>
                    Database inventory is unavailable.
                  </span>
                </div>
              </div>
            )}
          </div>
        )}

      </CardContent>
    </Card>
  );
}


export default DatabaseOverview;
