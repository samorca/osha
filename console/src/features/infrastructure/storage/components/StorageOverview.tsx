import {
  Database,
  Gauge,
  HardDrive,
  Layers3,
  Server,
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

import "./StorageOverview.css";


/* =========================================================
   OSHA Console
   Storage Overview
   ========================================================= */

export interface StorageResourceSummary {
  id: string;

  name: string;

  type?: string;

  status?: OperationalStatus;

  capacityBytes?: number | null;

  usedBytes?: number | null;

  usedPercent?: number | null;

  readIops?: number | null;

  writeIops?: number | null;

  latencyMs?: number | null;
}


export interface StorageSummary {
  status?: OperationalStatus;

  resources?: number | null;

  filesystems?: number | null;

  volumes?: number | null;

  devices?: number | null;

  totalBytes?: number | null;

  usedBytes?: number | null;

  availableBytes?: number | null;

  usedPercent?: number | null;

  degraded?: number | null;

  critical?: number | null;

  utilizationThresholds?: GaugeThreshold[];

  topResources?: StorageResourceSummary[];
}


export interface StorageOverviewProps {
  summary?: StorageSummary;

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


function formatBytes(
  value?: number | null,
): string {
  if (
    value === undefined ||
    value === null ||
    !Number.isFinite(value)
  ) {
    return "--";
  }

  const absoluteValue =
    Math.abs(value);

  const units = [
    "B",
    "KB",
    "MB",
    "GB",
    "TB",
    "PB",
  ];

  if (absoluteValue < 1024) {
    return `${new Intl.NumberFormat(
      undefined,
      {
        maximumFractionDigits: 0,
      },
    ).format(value)} B`;
  }


  const exponent =
    Math.min(
      Math.floor(
        Math.log(absoluteValue) /
        Math.log(1024),
      ),
      units.length - 1,
    );


  const scaled =
    value /
    Math.pow(
      1024,
      exponent,
    );


  return `${new Intl.NumberFormat(
    undefined,
    {
      maximumFractionDigits: 1,
    },
  ).format(scaled)} ${units[exponent]}`;
}


function formatMetric(
  value?: number | null,
  suffix = "",
  maximumFractionDigits = 1,
): string {
  if (
    value === undefined ||
    value === null ||
    !Number.isFinite(value)
  ) {
    return "--";
  }

  return `${new Intl.NumberFormat(
    undefined,
    {
      maximumFractionDigits,
    },
  ).format(value)}${suffix}`;
}


/* =========================================================
   Summary Metric
   ========================================================= */

interface StorageMetricProps {
  label: string;

  value: ReactNode;

  icon: ReactNode;

  loading?: boolean;

  tone?:
    | "default"
    | "warning"
    | "critical";
}


function StorageMetric({
  label,
  value,
  icon,
  loading = false,
  tone = "default",
}: StorageMetricProps) {
  return (
    <div
      className={[
        "storage-overview__metric",
        `storage-overview__metric--${tone}`,
      ].join(" ")}
    >
      <div
        className="storage-overview__metric-icon"
        aria-hidden="true"
      >
        {icon}
      </div>

      <div className="storage-overview__metric-content">
        {loading ? (
          <div
            className="storage-overview__metric-skeleton"
            aria-hidden="true"
          />
        ) : (
          <div className="storage-overview__metric-value">
            {value}
          </div>
        )}

        <div className="storage-overview__metric-label">
          {label}
        </div>
      </div>
    </div>
  );
}


/* =========================================================
   Resource Row
   ========================================================= */

function StorageResourceRow({
  resource,
}: {
  resource: StorageResourceSummary;
}) {
  return (
    <div className="storage-overview__resource">
      <div className="storage-overview__resource-identity">
        <div className="storage-overview__resource-icon">
          <HardDrive
            size={15}
            strokeWidth={1.8}
            aria-hidden="true"
          />
        </div>

        <div className="storage-overview__resource-copy">
          <span className="storage-overview__resource-name">
            {resource.name}
          </span>

          <span className="storage-overview__resource-type">
            {resource.type ??
              "Storage"}
          </span>
        </div>
      </div>

      <div className="storage-overview__resource-capacity">
        <span>
          {formatBytes(
            resource.usedBytes,
          )}
        </span>

        <small>
          of{" "}
          {formatBytes(
            resource.capacityBytes,
          )}
        </small>
      </div>

      <div className="storage-overview__resource-utilization">
        {formatMetric(
          resource.usedPercent,
          "%",
        )}
      </div>

      <div className="storage-overview__resource-performance">
        <span>
          {formatMetric(
            resource.readIops,
          )}
          <small>
            Read IOPS
          </small>
        </span>

        <span>
          {formatMetric(
            resource.writeIops,
          )}
          <small>
            Write IOPS
          </small>
        </span>

        <span>
          {formatMetric(
            resource.latencyMs,
            " ms",
          )}
          <small>
            Latency
          </small>
        </span>
      </div>

      <StatusBadge
        status={
          resource.status ??
          "unknown"
        }
        size="sm"
      />
    </div>
  );
}


/* =========================================================
   StorageOverview
   ========================================================= */

export function StorageOverview({
  summary,
  title = "Storage Overview",
  description = "Capacity and performance.",
  loading = false,
  compact = false,
  className,
}: StorageOverviewProps) {
  const hasData =
    summary !== undefined;

  const topResources =
    summary?.topResources ??
    [];


  const classes = [
    "storage-overview",
  ];

  if (compact) {
    classes.push(
      "storage-overview--compact",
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
          <HardDrive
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
            Inventory Summary
            ------------------------------------------------- */}

        <div className="storage-overview__summary">
          <StorageMetric
            label="Resources"
            value={
              displayNumber(
                hasData
                  ? summary.resources
                  : undefined,
              )
            }
            loading={loading}
            icon={
              <HardDrive
                size={16}
                strokeWidth={1.8}
              />
            }
          />

          <StorageMetric
            label="Filesystems"
            value={
              displayNumber(
                hasData
                  ? summary.filesystems
                  : undefined,
              )
            }
            loading={loading}
            icon={
              <Server
                size={16}
                strokeWidth={1.8}
              />
            }
          />

          <StorageMetric
            label="Volumes"
            value={
              displayNumber(
                hasData
                  ? summary.volumes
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

          <StorageMetric
            label="Devices"
            value={
              displayNumber(
                hasData
                  ? summary.devices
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

          <StorageMetric
            label="Degraded"
            value={
              displayNumber(
                hasData
                  ? summary.degraded
                  : undefined,
              )
            }
            loading={loading}
            tone="warning"
            icon={
              <TriangleAlert
                size={16}
                strokeWidth={1.8}
              />
            }
          />

          <StorageMetric
            label="Critical"
            value={
              displayNumber(
                hasData
                  ? summary.critical
                  : undefined,
              )
            }
            loading={loading}
            tone="critical"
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
          <div className="storage-overview__capacity">
            <div className="storage-overview__capacity-gauge">
              <div className="storage-overview__capacity-title">
                <Gauge
                  size={15}
                  strokeWidth={1.8}
                  aria-hidden="true"
                />

                Capacity Utilization
              </div>

              {loading ? (
                <div className="storage-overview__gauge-skeleton" />
              ) : (
                <GaugeChart
                  value={
                    summary?.usedPercent ??
                    null
                  }
                  unit="%"
                  size="md"
                  thresholds={
                    summary?.utilizationThresholds ??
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


            <div className="storage-overview__capacity-values">
              <div>
                <span>
                  Total
                </span>

                <strong>
                  {loading
                    ? "--"
                    : formatBytes(
                        hasData
                          ? summary.totalBytes
                          : undefined,
                      )}
                </strong>
              </div>

              <div>
                <span>
                  Used
                </span>

                <strong>
                  {loading
                    ? "--"
                    : formatBytes(
                        hasData
                          ? summary.usedBytes
                          : undefined,
                      )}
                </strong>
              </div>

              <div>
                <span>
                  Available
                </span>

                <strong>
                  {loading
                    ? "--"
                    : formatBytes(
                        hasData
                          ? summary.availableBytes
                          : undefined,
                      )}
                </strong>
              </div>
            </div>
          </div>
        )}


        {/* -------------------------------------------------
            Top Storage Resources
            ------------------------------------------------- */}

        {!compact && (
          <div className="storage-overview__resources">
            <div className="storage-overview__section-header">
              <h4>
                Storage Resources
              </h4>

              <span>
                Capacity and performance.
              </span>
            </div>

            {topResources.length > 0 ? (
              <div className="storage-overview__resource-list">
                {topResources.map(
                  (resource) => (
                    <StorageResourceRow
                      key={resource.id}
                      resource={
                        resource
                      }
                    />
                  ),
                )}
              </div>
            ) : (
              <div className="storage-overview__resources-empty">
                <HardDrive
                  size={20}
                  strokeWidth={1.8}
                  aria-hidden="true"
                />

                <div>
                  <strong>
                    No storage resources
                  </strong>

                  <span>
                    Storage inventory is unavailable.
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


export default StorageOverview;
