import {
  Boxes,
  Cloud,
  Database,
  Globe2,
  HardDrive,
  Network,
  Server,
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

import "./CloudOverview.css";


/* =========================================================
   OSHA Console
   Cloud Infrastructure Overview
   ========================================================= */

export interface CloudProviderSummary {
  id: string;

  name: string;

  provider?: string;

  status?: OperationalStatus;

  regions?: number | null;

  resources?: number | null;

  compute?: number | null;

  networks?: number | null;

  storage?: number | null;

  databases?: number | null;

  services?: number | null;
}


export interface CloudOverviewSummary {
  status?: OperationalStatus;

  providers?: number | null;

  accounts?: number | null;

  regions?: number | null;

  resources?: number | null;

  compute?: number | null;

  networks?: number | null;

  storage?: number | null;

  databases?: number | null;

  providerSummaries?: CloudProviderSummary[];
}


export interface CloudOverviewProps {
  summary?: CloudOverviewSummary;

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


/* =========================================================
   Cloud Metric
   ========================================================= */

interface CloudMetricProps {
  label: string;

  value?: number | null;

  icon: ReactNode;

  loading?: boolean;
}


function CloudMetric({
  label,
  value,
  icon,
  loading = false,
}: CloudMetricProps) {
  return (
    <div className="cloud-overview__metric">
      <div
        className="cloud-overview__metric-icon"
        aria-hidden="true"
      >
        {icon}
      </div>

      <div className="cloud-overview__metric-content">
        {loading ? (
          <div
            className="cloud-overview__metric-skeleton"
            aria-hidden="true"
          />
        ) : (
          <div className="cloud-overview__metric-value">
            {displayNumber(value)}
          </div>
        )}

        <div className="cloud-overview__metric-label">
          {label}
        </div>
      </div>
    </div>
  );
}


/* =========================================================
   Provider
   ========================================================= */

function ProviderCard({
  provider,
  loading,
}: {
  provider: CloudProviderSummary;
  loading: boolean;
}) {
  return (
    <div className="cloud-overview__provider">
      <div className="cloud-overview__provider-header">
        <div className="cloud-overview__provider-identity">
          <div className="cloud-overview__provider-icon">
            <Cloud
              size={17}
              strokeWidth={1.8}
              aria-hidden="true"
            />
          </div>

          <div className="cloud-overview__provider-copy">
            <div className="cloud-overview__provider-name">
              {provider.name}
            </div>

            <div className="cloud-overview__provider-type">
              {provider.provider ??
                "Cloud provider"}
            </div>
          </div>
        </div>

        {!loading && (
          <StatusBadge
            status={
              provider.status ??
              "unknown"
            }
            size="sm"
          />
        )}
      </div>

      <div className="cloud-overview__provider-stats">
        <div>
          <span>
            {loading
              ? "--"
              : displayNumber(
                  provider.regions,
                )}
          </span>

          <small>
            Regions
          </small>
        </div>

        <div>
          <span>
            {loading
              ? "--"
              : displayNumber(
                  provider.resources,
                )}
          </span>

          <small>
            Resources
          </small>
        </div>

        <div>
          <span>
            {loading
              ? "--"
              : displayNumber(
                  provider.compute,
                )}
          </span>

          <small>
            Compute
          </small>
        </div>

        <div>
          <span>
            {loading
              ? "--"
              : displayNumber(
                  provider.services,
                )}
          </span>

          <small>
            Services
          </small>
        </div>
      </div>
    </div>
  );
}


/* =========================================================
   CloudOverview
   ========================================================= */

export function CloudOverview({
  summary,
  title = "Cloud Infrastructure",
  description = "Cloud providers, regions, compute, networking, storage, databases, and managed resources.",
  loading = false,
  compact = false,
  className,
}: CloudOverviewProps) {
  const hasData =
    summary !== undefined;

  const providers =
    summary?.providerSummaries ??
    [];


  const classes = [
    "cloud-overview",
  ];

  if (compact) {
    classes.push(
      "cloud-overview--compact",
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
          <Cloud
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

        <div className="cloud-overview__summary">
          <CloudMetric
            label="Providers"
            value={
              hasData
                ? summary.providers
                : undefined
            }
            loading={loading}
            icon={
              <Cloud
                size={16}
                strokeWidth={1.8}
              />
            }
          />

          <CloudMetric
            label="Accounts"
            value={
              hasData
                ? summary.accounts
                : undefined
            }
            loading={loading}
            icon={
              <Boxes
                size={16}
                strokeWidth={1.8}
              />
            }
          />

          <CloudMetric
            label="Regions"
            value={
              hasData
                ? summary.regions
                : undefined
            }
            loading={loading}
            icon={
              <Globe2
                size={16}
                strokeWidth={1.8}
              />
            }
          />

          <CloudMetric
            label="Resources"
            value={
              hasData
                ? summary.resources
                : undefined
            }
            loading={loading}
            icon={
              <Server
                size={16}
                strokeWidth={1.8}
              />
            }
          />
        </div>


        {/* -------------------------------------------------
            Resource Classes
            ------------------------------------------------- */}

        {!compact && (
          <div className="cloud-overview__resources">
            <div className="cloud-overview__resource">
              <Server
                size={16}
                strokeWidth={1.8}
                aria-hidden="true"
              />

              <span className="cloud-overview__resource-label">
                Compute
              </span>

              <strong>
                {loading
                  ? "--"
                  : displayNumber(
                      hasData
                        ? summary.compute
                        : undefined,
                    )}
              </strong>
            </div>

            <div className="cloud-overview__resource">
              <Network
                size={16}
                strokeWidth={1.8}
                aria-hidden="true"
              />

              <span className="cloud-overview__resource-label">
                Networks
              </span>

              <strong>
                {loading
                  ? "--"
                  : displayNumber(
                      hasData
                        ? summary.networks
                        : undefined,
                    )}
              </strong>
            </div>

            <div className="cloud-overview__resource">
              <HardDrive
                size={16}
                strokeWidth={1.8}
                aria-hidden="true"
              />

              <span className="cloud-overview__resource-label">
                Storage
              </span>

              <strong>
                {loading
                  ? "--"
                  : displayNumber(
                      hasData
                        ? summary.storage
                        : undefined,
                    )}
              </strong>
            </div>

            <div className="cloud-overview__resource">
              <Database
                size={16}
                strokeWidth={1.8}
                aria-hidden="true"
              />

              <span className="cloud-overview__resource-label">
                Databases
              </span>

              <strong>
                {loading
                  ? "--"
                  : displayNumber(
                      hasData
                        ? summary.databases
                        : undefined,
                    )}
              </strong>
            </div>
          </div>
        )}


        {/* -------------------------------------------------
            Providers
            ------------------------------------------------- */}

        {!compact && (
          <div className="cloud-overview__providers">
            <div className="cloud-overview__section-header">
              <h4>
                Providers
              </h4>

              <span>
                Connected cloud environments
              </span>
            </div>

            {providers.length > 0 ? (
              <div className="cloud-overview__provider-grid">
                {providers.map(
                  (provider) => (
                    <ProviderCard
                      key={provider.id}
                      provider={
                        provider
                      }
                      loading={
                        loading
                      }
                    />
                  ),
                )}
              </div>
            ) : (
              <div className="cloud-overview__providers-empty">
                <Cloud
                  size={20}
                  strokeWidth={1.7}
                  aria-hidden="true"
                />

                <div>
                  <strong>
                    No cloud provider data
                  </strong>

                  <span>
                    Connected cloud environments will appear here when cloud inventory data is available.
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


export default CloudOverview;
