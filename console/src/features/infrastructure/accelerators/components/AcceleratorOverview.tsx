import {
  Activity,
  Cpu,
  Gauge,
  MemoryStick,
  Server,
  Thermometer,
  TriangleAlert,
  Zap,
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

import "./AcceleratorOverview.css";


/* =========================================================
   OSHA Console
   Accelerator Overview
   ========================================================= */

export type AcceleratorKind =
  | "cpu"
  | "gpu"
  | "cuda"
  | "rocm"
  | "accelerator"
  | "other";


export interface AcceleratorDeviceSummary {
  id: string;

  name: string;

  kind?: AcceleratorKind;

  vendor?: string;

  model?: string;

  host?: string;

  status?: OperationalStatus;

  utilizationPercent?: number | null;

  memoryPercent?: number | null;

  temperatureCelsius?: number | null;

  powerWatts?: number | null;

  processes?: number | null;
}


export interface AcceleratorSummary {
  status?: OperationalStatus;

  devices?: number | null;

  hosts?: number | null;

  gpus?: number | null;

  cpus?: number | null;

  activeDevices?: number | null;

  degraded?: number | null;

  critical?: number | null;

  utilizationPercent?: number | null;

  memoryPercent?: number | null;

  temperatureCelsius?: number | null;

  powerWatts?: number | null;

  utilizationThresholds?: GaugeThreshold[];

  memoryThresholds?: GaugeThreshold[];

  deviceSummaries?: AcceleratorDeviceSummary[];
}


export interface AcceleratorOverviewProps {
  summary?: AcceleratorSummary;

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


function metricValue(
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

  return `${displayNumber(
    value,
    maximumFractionDigits,
  )}${suffix}`;
}


function acceleratorKindLabel(
  kind?: AcceleratorKind,
): string {
  switch (kind) {
    case "cpu":
      return "CPU";

    case "gpu":
      return "GPU";

    case "cuda":
      return "CUDA GPU";

    case "rocm":
      return "ROCm GPU";

    case "accelerator":
      return "Accelerator";

    case "other":
    default:
      return "Compute device";
  }
}


/* =========================================================
   Summary Metric
   ========================================================= */

interface AcceleratorMetricProps {
  label: string;

  value: ReactNode;

  icon: ReactNode;

  tone?:
    | "default"
    | "warning"
    | "critical";

  loading?: boolean;
}


function AcceleratorMetric({
  label,
  value,
  icon,
  tone = "default",
  loading = false,
}: AcceleratorMetricProps) {
  return (
    <div
      className={[
        "accelerator-overview__metric",
        `accelerator-overview__metric--${tone}`,
      ].join(" ")}
    >
      <div
        className="accelerator-overview__metric-icon"
        aria-hidden="true"
      >
        {icon}
      </div>

      <div className="accelerator-overview__metric-content">
        {loading ? (
          <div
            className="accelerator-overview__metric-skeleton"
            aria-hidden="true"
          />
        ) : (
          <div className="accelerator-overview__metric-value">
            {value}
          </div>
        )}

        <div className="accelerator-overview__metric-label">
          {label}
        </div>
      </div>
    </div>
  );
}


/* =========================================================
   Device Row
   ========================================================= */

function AcceleratorDevice({
  device,
}: {
  device: AcceleratorDeviceSummary;
}) {
  return (
    <div className="accelerator-overview__device">
      <div className="accelerator-overview__device-identity">
        <div className="accelerator-overview__device-icon">
          <Cpu
            size={15}
            strokeWidth={1.8}
            aria-hidden="true"
          />
        </div>

        <div className="accelerator-overview__device-copy">
          <span className="accelerator-overview__device-name">
            {device.name}
          </span>

          <span className="accelerator-overview__device-model">
            {[
              device.vendor,
              device.model,
            ]
              .filter(Boolean)
              .join(" ") ||
              acceleratorKindLabel(
                device.kind,
              )}
          </span>
        </div>
      </div>

      <div className="accelerator-overview__device-host">
        <Server
          size={12}
          strokeWidth={1.8}
          aria-hidden="true"
        />

        <span>
          {device.host ??
            "--"}
        </span>
      </div>

      <div className="accelerator-overview__device-value">
        <span>
          {metricValue(
            device.utilizationPercent,
            "%",
          )}
        </span>

        <small>
          Utilization
        </small>
      </div>

      <div className="accelerator-overview__device-value">
        <span>
          {metricValue(
            device.memoryPercent,
            "%",
          )}
        </span>

        <small>
          Memory
        </small>
      </div>

      <div className="accelerator-overview__device-value">
        <span>
          {metricValue(
            device.temperatureCelsius,
            "°C",
          )}
        </span>

        <small>
          Temperature
        </small>
      </div>

      <div className="accelerator-overview__device-value">
        <span>
          {metricValue(
            device.powerWatts,
            " W",
          )}
        </span>

        <small>
          Power
        </small>
      </div>

      <StatusBadge
        status={
          device.status ??
          "unknown"
        }
        size="sm"
      />
    </div>
  );
}


/* =========================================================
   AcceleratorOverview
   ========================================================= */

export function AcceleratorOverview({
  summary,
  title = "Accelerator Overview",
  description = "CPU, GPU, accelerator utilization, memory, temperature, power, and operational health.",
  loading = false,
  compact = false,
  className,
}: AcceleratorOverviewProps) {
  const hasData =
    summary !== undefined;

  const devices =
    summary?.deviceSummaries ??
    [];


  const classes = [
    "accelerator-overview",
  ];

  if (compact) {
    classes.push(
      "accelerator-overview--compact",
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
          <Cpu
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

        <div className="accelerator-overview__summary">
          <AcceleratorMetric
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
              <Cpu
                size={16}
                strokeWidth={1.8}
              />
            }
          />

          <AcceleratorMetric
            label="Hosts"
            value={
              displayNumber(
                hasData
                  ? summary.hosts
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

          <AcceleratorMetric
            label="GPUs"
            value={
              displayNumber(
                hasData
                  ? summary.gpus
                  : undefined,
              )
            }
            loading={loading}
            icon={
              <Gauge
                size={16}
                strokeWidth={1.8}
              />
            }
          />

          <AcceleratorMetric
            label="CPUs"
            value={
              displayNumber(
                hasData
                  ? summary.cpus
                  : undefined,
              )
            }
            loading={loading}
            icon={
              <Cpu
                size={16}
                strokeWidth={1.8}
              />
            }
          />

          <AcceleratorMetric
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

          <AcceleratorMetric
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
            Current Utilization
            ------------------------------------------------- */}

        {!compact && (
          <div className="accelerator-overview__gauges">

            <div className="accelerator-overview__gauge">
              <div className="accelerator-overview__gauge-heading">
                <Activity
                  size={15}
                  strokeWidth={1.8}
                  aria-hidden="true"
                />

                Utilization
              </div>

              {loading ? (
                <div className="accelerator-overview__gauge-skeleton" />
              ) : (
                <GaugeChart
                  value={
                    summary?.utilizationPercent ??
                    null
                  }
                  unit="%"
                  size="sm"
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


            <div className="accelerator-overview__gauge">
              <div className="accelerator-overview__gauge-heading">
                <MemoryStick
                  size={15}
                  strokeWidth={1.8}
                  aria-hidden="true"
                />

                Memory
              </div>

              {loading ? (
                <div className="accelerator-overview__gauge-skeleton" />
              ) : (
                <GaugeChart
                  value={
                    summary?.memoryPercent ??
                    null
                  }
                  unit="%"
                  size="sm"
                  thresholds={
                    summary?.memoryThresholds ??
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


            <div className="accelerator-overview__telemetry">
              <div>
                <Thermometer
                  size={17}
                  strokeWidth={1.8}
                  aria-hidden="true"
                />

                <span>
                  Temperature
                </span>

                <strong>
                  {loading
                    ? "--"
                    : metricValue(
                        summary?.temperatureCelsius,
                        "°C",
                      )}
                </strong>
              </div>

              <div>
                <Zap
                  size={17}
                  strokeWidth={1.8}
                  aria-hidden="true"
                />

                <span>
                  Power
                </span>

                <strong>
                  {loading
                    ? "--"
                    : metricValue(
                        summary?.powerWatts,
                        " W",
                      )}
                </strong>
              </div>

              <div>
                <Gauge
                  size={17}
                  strokeWidth={1.8}
                  aria-hidden="true"
                />

                <span>
                  Active Devices
                </span>

                <strong>
                  {loading
                    ? "--"
                    : displayNumber(
                        summary?.activeDevices,
                      )}
                </strong>
              </div>
            </div>

          </div>
        )}


        {/* -------------------------------------------------
            Devices
            ------------------------------------------------- */}

        {!compact && (
          <div className="accelerator-overview__devices">
            <div className="accelerator-overview__section-header">
              <h4>
                Compute Devices
              </h4>

              <span>
                Discovered CPU, GPU, CUDA, ROCm, and accelerator resources.
              </span>
            </div>

            {devices.length > 0 ? (
              <div className="accelerator-overview__device-list">
                {devices.map(
                  (device) => (
                    <AcceleratorDevice
                      key={device.id}
                      device={
                        device
                      }
                    />
                  ),
                )}
              </div>
            ) : (
              <div className="accelerator-overview__devices-empty">
                <Cpu
                  size={20}
                  strokeWidth={1.8}
                  aria-hidden="true"
                />

                <div>
                  <strong>
                    No accelerator data
                  </strong>

                  <span>
                    CPU, GPU, CUDA, ROCm, memory, temperature, and power telemetry will appear here when accelerator data is available.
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


export default AcceleratorOverview;
