import {
  Activity,
  Box,
  Clock3,
  Cpu,
  HardDrive,
  MemoryStick,
  Network,
  Server,
  Settings,
  Terminal,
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
  ReactNode,
} from "react";

import "./LinuxHostOverview.css";


/* =========================================================
   OSHA Console
   Linux Host Overview
   ========================================================= */

export interface LinuxHostSummary {
  id: string;

  hostname: string;

  status?: string;

  operationalStatus?: OperationalStatus;

  distribution?: string;

  release?: string;

  kernel?: string;

  architecture?: string;

  uptime?: string;

  cpuPercent?: number | null;

  memoryPercent?: number | null;

  storagePercent?: number | null;

  load1?: number | null;

  load5?: number | null;

  load15?: number | null;

  processCount?: number | null;

  runningProcesses?: number | null;

  serviceCount?: number | null;

  failedServices?: number | null;

  networkInterfaces?: number | null;

  containerCount?: number | null;
}


export interface LinuxHostOverviewProps {
  host?: LinuxHostSummary;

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


function loadValue(
  value?: number | null,
): string {
  return displayNumber(
    value,
    2,
  );
}


/* =========================================================
   Detail Item
   ========================================================= */

interface DetailItemProps {
  label: string;

  value: ReactNode;

  icon: ReactNode;

  loading?: boolean;
}


function DetailItem({
  label,
  value,
  icon,
  loading = false,
}: DetailItemProps) {
  return (
    <div className="linux-host-overview__detail">
      <div
        className="linux-host-overview__detail-icon"
        aria-hidden="true"
      >
        {icon}
      </div>

      <div className="linux-host-overview__detail-content">
        {loading ? (
          <div
            className="linux-host-overview__detail-skeleton"
            aria-hidden="true"
          />
        ) : (
          <div className="linux-host-overview__detail-value">
            {value}
          </div>
        )}

        <div className="linux-host-overview__detail-label">
          {label}
        </div>
      </div>
    </div>
  );
}


/* =========================================================
   LinuxHostOverview
   ========================================================= */

export function LinuxHostOverview({
  host,
  loading = false,
  compact = false,
  className,
}: LinuxHostOverviewProps) {
  const hasData =
    host !== undefined;

  const status =
    host?.operationalStatus ??
    "unknown";


  const classes = [
    "linux-host-overview",
  ];

  if (compact) {
    classes.push(
      "linux-host-overview--compact",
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
          host?.hostname ??
          "Linux Host"
        }
        description={
          hasData
            ? [
                host.distribution,
                host.release,
                host.architecture,
              ]
                .filter(Boolean)
                .join(" · ") ||
              "Linux host"
            : "Linux host system and resource health."
        }
        icon={
          <Terminal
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
                  ? host.status
                  : "No data"
              }
              size="sm"
            />
          ) : undefined
        }
      />


      <CardContent>

        {/* -------------------------------------------------
            Host Information
            ------------------------------------------------- */}

        <div className="linux-host-overview__identity">
          <div className="linux-host-overview__identity-icon">
            <Server
              size={22}
              strokeWidth={1.8}
              aria-hidden="true"
            />
          </div>

          <div className="linux-host-overview__identity-content">
            <div className="linux-host-overview__identity-name">
              {host?.hostname ??
                "Host unavailable"}
            </div>

            <div className="linux-host-overview__identity-meta">
              <span>
                Kernel
                {" "}
                <strong>
                  {host?.kernel ??
                    "--"}
                </strong>
              </span>

              <span>
                Architecture
                {" "}
                <strong>
                  {host?.architecture ??
                    "--"}
                </strong>
              </span>

              <span>
                Uptime
                {" "}
                <strong>
                  {host?.uptime ??
                    "--"}
                </strong>
              </span>
            </div>
          </div>
        </div>


        {/* -------------------------------------------------
            Utilization
            ------------------------------------------------- */}

        <div className="linux-host-overview__gauges">
          <div className="linux-host-overview__gauge">
            <div className="linux-host-overview__gauge-label">
              <Cpu
                size={14}
                strokeWidth={1.8}
                aria-hidden="true"
              />

              CPU
            </div>

            {loading ? (
              <div className="linux-host-overview__gauge-skeleton" />
            ) : (
              <GaugeChart
                value={
                  host?.cpuPercent ??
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


          <div className="linux-host-overview__gauge">
            <div className="linux-host-overview__gauge-label">
              <MemoryStick
                size={14}
                strokeWidth={1.8}
                aria-hidden="true"
              />

              Memory
            </div>

            {loading ? (
              <div className="linux-host-overview__gauge-skeleton" />
            ) : (
              <GaugeChart
                value={
                  host?.memoryPercent ??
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


          <div className="linux-host-overview__gauge">
            <div className="linux-host-overview__gauge-label">
              <HardDrive
                size={14}
                strokeWidth={1.8}
                aria-hidden="true"
              />

              Storage
            </div>

            {loading ? (
              <div className="linux-host-overview__gauge-skeleton" />
            ) : (
              <GaugeChart
                value={
                  host?.storagePercent ??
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


        {/* -------------------------------------------------
            Load
            ------------------------------------------------- */}

        {!compact && (
          <div className="linux-host-overview__load">
            <div className="linux-host-overview__section-heading">
              <Activity
                size={15}
                strokeWidth={1.8}
                aria-hidden="true"
              />

              <span>
                Load Average
              </span>
            </div>

            <div className="linux-host-overview__load-values">
              <div>
                <span className="linux-host-overview__load-value">
                  {loading
                    ? "--"
                    : loadValue(
                        host?.load1,
                      )}
                </span>

                <span className="linux-host-overview__load-label">
                  1 min
                </span>
              </div>

              <div>
                <span className="linux-host-overview__load-value">
                  {loading
                    ? "--"
                    : loadValue(
                        host?.load5,
                      )}
                </span>

                <span className="linux-host-overview__load-label">
                  5 min
                </span>
              </div>

              <div>
                <span className="linux-host-overview__load-value">
                  {loading
                    ? "--"
                    : loadValue(
                        host?.load15,
                      )}
                </span>

                <span className="linux-host-overview__load-label">
                  15 min
                </span>
              </div>
            </div>
          </div>
        )}


        {/* -------------------------------------------------
            System Summary
            ------------------------------------------------- */}

        {!compact && (
          <div className="linux-host-overview__details">
            <DetailItem
              label="Processes"
              value={
                displayNumber(
                  host?.processCount,
                )
              }
              loading={loading}
              icon={
                <Activity
                  size={15}
                  strokeWidth={1.8}
                />
              }
            />

            <DetailItem
              label="Running"
              value={
                displayNumber(
                  host?.runningProcesses,
                )
              }
              loading={loading}
              icon={
                <Cpu
                  size={15}
                  strokeWidth={1.8}
                />
              }
            />

            <DetailItem
              label="Services"
              value={
                displayNumber(
                  host?.serviceCount,
                )
              }
              loading={loading}
              icon={
                <Settings
                  size={15}
                  strokeWidth={1.8}
                />
              }
            />

            <DetailItem
              label="Failed Services"
              value={
                displayNumber(
                  host?.failedServices,
                )
              }
              loading={loading}
              icon={
                <Clock3
                  size={15}
                  strokeWidth={1.8}
                />
              }
            />

            <DetailItem
              label="Interfaces"
              value={
                displayNumber(
                  host?.networkInterfaces,
                )
              }
              loading={loading}
              icon={
                <Network
                  size={15}
                  strokeWidth={1.8}
                />
              }
            />

            <DetailItem
              label="Containers"
              value={
                displayNumber(
                  host?.containerCount,
                )
              }
              loading={loading}
              icon={
                <Box
                  size={15}
                  strokeWidth={1.8}
                />
              }
            />
          </div>
        )}

      </CardContent>
    </Card>
  );
}


export default LinuxHostOverview;
