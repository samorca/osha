import {
  Activity,
  CheckCircle2,
  Clock3,
  Cloud,
  Database,
  Gauge,
  RadioTower,
  RefreshCw,
  Server,
  ShieldCheck,
  TriangleAlert,
} from "lucide-react";

import {
  useMemo,
  useState,
} from "react";

import {
  ContentArea,
  ContentGrid,
  ContentSection,
} from "@/components/layout/ContentArea";

import DetailDrawer from "@/components/layout/DetailDrawer";
import PageHeader from "@/components/layout/PageHeader";

import Button from "@/components/ui/Button";

import Card, {
  CardContent,
  CardHeader,
} from "@/components/ui/Card";

import EmptyState from "@/components/ui/EmptyState";
import Select from "@/components/ui/Select";
import StatusBadge from "@/components/ui/StatusBadge";

import StatusCard from "@/features/dashboard/components/StatusCard";

import DataSourceNavigation from "@/features/data-sources/components/DataSourceNavigation";

import DataSourceExplorer from "@/features/data-sources/explorer/components/DataSourceExplorer";

import type {
  DataSourceHealth,
  DataSourceRecord,
} from "@/features/data-sources/explorer/components/DataSourceExplorer";

import DataSourceHealthPanel from "@/features/data-sources/health/components/DataSourceHealthPanel";

import type {
  DataSourceHealthSummary,
} from "@/features/data-sources/health/components/DataSourceHealthPanel";

import DataSourceCoverage from "@/features/data-sources/coverage/components/DataSourceCoverage";

import type {
  DataSourceCoverageSummary,
} from "@/features/data-sources/coverage/components/DataSourceCoverage";

import type {
  OperationalStatus,
} from "@/components/ui/StatusBadge";

import "./DataSourcesPage.css";


/* =========================================================
   OSHA Console
   Data Sources Overview
   ========================================================= */

/*
 * Data remains empty until discovery, collector,
 * integration, credential-reference, and coverage APIs
 * are connected.
 *
 * Secret material must never be placed in these records.
 * The UI should receive only authentication posture and
 * server-side secret references where required.
 */
const DATA_SOURCES:
  DataSourceRecord[] = [];


const DATA_SOURCE_HEALTH:
  DataSourceHealthSummary | undefined =
  undefined;


const DATA_SOURCE_COVERAGE:
  DataSourceCoverageSummary | undefined =
  undefined;


/* =========================================================
   Scope
   ========================================================= */

const ENVIRONMENT_OPTIONS = [
  {
    value: "all",
    label: "All environments",
  },
];


const PROVIDER_OPTIONS = [
  {
    value: "all",
    label: "All providers",
  },
];


const REGION_OPTIONS = [
  {
    value: "all",
    label: "All regions",
  },
];


const COLLECTOR_OPTIONS = [
  {
    value: "all",
    label: "All collectors",
  },
];


/* =========================================================
   Helpers
   ========================================================= */

function healthStatus(
  health?: DataSourceHealth,
): OperationalStatus {
  switch (health) {
    case "healthy":
      return "healthy";

    case "warning":
      return "warning";

    case "critical":
      return "critical";

    default:
      return "unknown";
  }
}


function healthLabel(
  health?: DataSourceHealth,
): string {
  switch (health) {
    case "healthy":
      return "Healthy";

    case "warning":
      return "Warning";

    case "critical":
      return "Critical";

    default:
      return "Unknown";
  }
}


function stateLabel(
  state?: DataSourceRecord["state"],
): string {
  switch (state) {
    case "connected":
      return "Connected";

    case "connecting":
      return "Connecting";

    case "degraded":
      return "Degraded";

    case "error":
      return "Error";

    case "disconnected":
      return "Disconnected";

    case "disabled":
      return "Disabled";

    default:
      return "Unknown";
  }
}


function categoryLabel(
  category?: DataSourceRecord["category"],
): string {
  switch (category) {
    case "cloud":
      return "Cloud";

    case "kubernetes":
      return "Kubernetes";

    case "observability":
      return "Observability";

    case "database":
      return "Database";

    case "infrastructure":
      return "Infrastructure";

    case "integration":
      return "Integration";

    default:
      return "Other";
  }
}


function authenticationLabel(
  auth?: DataSourceRecord["authenticationType"],
): string {
  switch (auth) {
    case "access-key":
      return "Access Key";

    case "api-key":
      return "API Key";

    case "basic":
      return "Basic";

    case "bearer-token":
      return "Bearer Token";

    case "certificate":
      return "Certificate";

    case "connection-string":
      return "Connection String";

    case "iam-role":
      return "IAM Role";

    case "managed-identity":
      return "Managed Identity";

    case "oauth":
      return "OAuth";

    case "service-account":
      return "Service Account";

    case "workload-identity":
      return "Workload Identity";

    case "none":
      return "None";

    default:
      return "Unknown";
  }
}


function displayNumber(
  value?: number | null,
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
  ).format(value);
}


function formatLatency(
  value?: number | null,
): string {
  if (
    value === undefined ||
    value === null ||
    !Number.isFinite(value)
  ) {
    return "--";
  }

  if (value >= 1000) {
    return `${new Intl.NumberFormat(
      undefined,
      {
        maximumFractionDigits: 2,
      },
    ).format(
      value / 1000,
    )}s`;
  }

  return `${new Intl.NumberFormat(
    undefined,
    {
      maximumFractionDigits: 0,
    },
  ).format(value)}ms`;
}


function formatRate(
  value?: number | null,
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
      style: "percent",
      maximumFractionDigits: 2,
    },
  ).format(
    Math.min(
      1,
      Math.max(0, value),
    ),
  );
}


function formatTimestamp(
  value?: string,
): string {
  if (!value) {
    return "--";
  }

  const date =
    new Date(value);

  if (
    Number.isNaN(
      date.getTime(),
    )
  ) {
    return value;
  }

  return new Intl.DateTimeFormat(
    undefined,
    {
      year: "numeric",
      month: "short",
      day: "2-digit",
      hour: "2-digit",
      minute: "2-digit",
    },
  ).format(date);
}


function collectionVolume(
  source: DataSourceRecord,
): number | null {
  const values = [
    source.metricsCollected,
    source.logsCollected,
    source.eventsCollected,
    source.tracesCollected,
  ];


  const validValues =
    values.filter(
      (value): value is number =>
        value !== undefined &&
        value !== null &&
        Number.isFinite(value),
    );


  if (validValues.length === 0) {
    return null;
  }


  return validValues.reduce(
    (total, value) =>
      total + value,
    0,
  );
}


/* =========================================================
   DataSourcesPage
   ========================================================= */

export function DataSourcesPage() {
  const [
    environmentFilter,
    setEnvironmentFilter,
  ] = useState("all");

  const [
    providerFilter,
    setProviderFilter,
  ] = useState("all");

  const [
    regionFilter,
    setRegionFilter,
  ] = useState("all");

  const [
    collectorFilter,
    setCollectorFilter,
  ] = useState("all");

  const [
    selectedSource,
    setSelectedSource,
  ] = useState<DataSourceRecord | null>(
    null,
  );


  /* -------------------------------------------------------
     Summary
     ------------------------------------------------------- */

  const summary =
    useMemo(() => {
      return DATA_SOURCES.reduce(
        (
          result,
          source,
        ) => {
          result.total += 1;

          if (
            source.state ===
            "connected"
          ) {
            result.connected += 1;
          }

          if (
            source.health ===
            "healthy"
          ) {
            result.healthy += 1;
          }

          if (
            source.health ===
              "warning" ||
            source.health ===
              "critical" ||
            source.state ===
              "degraded" ||
            source.state ===
              "error"
          ) {
            result.attention += 1;
          }

          if (
            source.enabled === false
          ) {
            result.disabled += 1;
          }

          return result;
        },
        {
          total: 0,
          connected: 0,
          healthy: 0,
          attention: 0,
          disabled: 0,
        },
      );
    }, []);


  return (
    <ContentArea
      size="wide"
      className="data-sources-page"
    >

      {/* ===================================================
          Header
          =================================================== */}

      <PageHeader
        eyebrow="Data Sources"
        title="Data Sources"
        description="Monitor infrastructure discovery, telemetry collectors, source connectivity, collection health, coverage, latency, and visibility gaps across OSHA."
        status={
          <div className="data-sources-page__header-status">
            <StatusBadge
              status={
                DATA_SOURCE_HEALTH?.status ??
                "unknown"
              }
              label={
                DATA_SOURCE_HEALTH
                  ? healthLabel(
                      DATA_SOURCE_HEALTH.health,
                    )
                  : "Awaiting data"
              }
              size="sm"
            />

            <span>
              Last successful collection{" "}
              {formatTimestamp(
                DATA_SOURCE_HEALTH?.lastSuccessfulCollectionAt,
              )}
            </span>
          </div>
        }
        actions={
          <>
            <Button
              variant="secondary"
              size="sm"
              disabled
              leftIcon={
                <RefreshCw
                  size={15}
                  strokeWidth={1.8}
                />
              }
            >
              Refresh
            </Button>

            <Button
              variant="primary"
              size="sm"
              disabled
              leftIcon={
                <RadioTower
                  size={15}
                  strokeWidth={1.8}
                />
              }
            >
              Add Source
            </Button>
          </>
        }
      />


      {/* ===================================================
          Navigation
          =================================================== */}

      <DataSourceNavigation />


      {/* ===================================================
          Scope
          =================================================== */}

      <div className="data-sources-page__scope">
        <Select
          label="Environment"
          value={environmentFilter}
          onChange={(event) =>
            setEnvironmentFilter(
              event.target.value,
            )
          }
          options={ENVIRONMENT_OPTIONS}
          selectSize="sm"
        />

        <Select
          label="Provider"
          value={providerFilter}
          onChange={(event) =>
            setProviderFilter(
              event.target.value,
            )
          }
          options={PROVIDER_OPTIONS}
          selectSize="sm"
        />

        <Select
          label="Region"
          value={regionFilter}
          onChange={(event) =>
            setRegionFilter(
              event.target.value,
            )
          }
          options={REGION_OPTIONS}
          selectSize="sm"
        />

        <Select
          label="Collector"
          value={collectorFilter}
          onChange={(event) =>
            setCollectorFilter(
              event.target.value,
            )
          }
          options={COLLECTOR_OPTIONS}
          selectSize="sm"
        />

        <div className="data-sources-page__scope-count">
          <RadioTower
            size={14}
            strokeWidth={1.8}
            aria-hidden="true"
          />

          <span>
            Sources
          </span>

          <strong>
            {DATA_SOURCES.length === 0
              ? "--"
              : summary.total}
          </strong>
        </div>
      </div>


      {/* ===================================================
          Overview
          =================================================== */}

      <ContentSection
        title="Source Summary"
        description="Current source connectivity and collector health."
      >
        <ContentGrid columns={4}>
          <StatusCard
            title="Connected"
            value={
              DATA_SOURCES.length === 0
                ? "--"
                : summary.connected
            }
            label="Sources connected"
            icon={
              <CheckCircle2
                size={16}
                strokeWidth={1.8}
              />
            }
            status="unknown"
            statusLabel="No data"
          />

          <StatusCard
            title="Healthy"
            value={
              DATA_SOURCES.length === 0
                ? "--"
                : summary.healthy
            }
            label="Collectors operating normally"
            icon={
              <ShieldCheck
                size={16}
                strokeWidth={1.8}
              />
            }
            status="unknown"
            statusLabel="No data"
          />

          <StatusCard
            title="Needs Attention"
            value={
              DATA_SOURCES.length === 0
                ? "--"
                : summary.attention
            }
            label="Degraded, warning, or failing"
            icon={
              <TriangleAlert
                size={16}
                strokeWidth={1.8}
              />
            }
            status="unknown"
            statusLabel="No data"
          />

          <StatusCard
            title="Resources Discovered"
            value={
              DATA_SOURCE_HEALTH
                ? displayNumber(
                    DATA_SOURCE_HEALTH.resourcesDiscovered,
                  )
                : "--"
            }
            label="Infrastructure visible to OSHA"
            icon={
              <Server
                size={16}
                strokeWidth={1.8}
              />
            }
            status="unknown"
            statusLabel="No data"
          />
        </ContentGrid>
      </ContentSection>


      {/* ===================================================
          Inventory
          =================================================== */}

      <ContentSection
        title="Source Inventory"
        description="Search and inspect infrastructure and telemetry collection sources."
      >
        <DataSourceExplorer
          sources={DATA_SOURCES}
          onSourceSelect={
            setSelectedSource
          }
        />
      </ContentSection>


      {/* ===================================================
          Health
          =================================================== */}

      <ContentSection
        title="Collection Health"
        description="Collector freshness, throughput, latency, and source failures."
      >
        <DataSourceHealthPanel
          health={
            DATA_SOURCE_HEALTH
          }
        />
      </ContentSection>


      {/* ===================================================
          Coverage
          =================================================== */}

      <ContentSection
        title="Visibility Coverage"
        description="Infrastructure and telemetry visibility across expected resources."
      >
        <DataSourceCoverage
          coverage={
            DATA_SOURCE_COVERAGE
          }
        />
      </ContentSection>


      {/* ===================================================
          Source Distribution
          =================================================== */}

      <ContentSection>
        <ContentGrid columns={12}>
          <Card className="content-span-7">
            <CardHeader
              title="Source Distribution"
              description="Connected data sources by operational domain."
              icon={
                <RadioTower
                  size={16}
                  strokeWidth={1.8}
                />
              }
            />

            <CardContent>
              <div className="data-sources-page__distribution">
                <div>
                  <Cloud
                    size={15}
                    strokeWidth={1.8}
                    aria-hidden="true"
                  />

                  <span>
                    Cloud
                  </span>

                  <strong>
                    --
                  </strong>
                </div>

                <div>
                  <Server
                    size={15}
                    strokeWidth={1.8}
                    aria-hidden="true"
                  />

                  <span>
                    Kubernetes
                  </span>

                  <strong>
                    --
                  </strong>
                </div>

                <div>
                  <Gauge
                    size={15}
                    strokeWidth={1.8}
                    aria-hidden="true"
                  />

                  <span>
                    Observability
                  </span>

                  <strong>
                    --
                  </strong>
                </div>

                <div>
                  <Database
                    size={15}
                    strokeWidth={1.8}
                    aria-hidden="true"
                  />

                  <span>
                    Databases
                  </span>

                  <strong>
                    --
                  </strong>
                </div>

                <div>
                  <Activity
                    size={15}
                    strokeWidth={1.8}
                    aria-hidden="true"
                  />

                  <span>
                    Infrastructure
                  </span>

                  <strong>
                    --
                  </strong>
                </div>

                <div>
                  <RadioTower
                    size={15}
                    strokeWidth={1.8}
                    aria-hidden="true"
                  />

                  <span>
                    Integrations
                  </span>

                  <strong>
                    --
                  </strong>
                </div>
              </div>
            </CardContent>
          </Card>


          <Card className="content-span-5">
            <CardHeader
              title="Collector Runtime"
              description="Collector service and ingestion-pipeline state."
              icon={
                <Activity
                  size={16}
                  strokeWidth={1.8}
                />
              }
            />

            <CardContent>
              <div className="data-sources-page__runtime">
                <div>
                  <span>
                    Active Collectors
                  </span>

                  <strong>
                    --
                  </strong>
                </div>

                <div>
                  <span>
                    Collection Queue
                  </span>

                  <strong>
                    --
                  </strong>
                </div>

                <div>
                  <span>
                    Average Latency
                  </span>

                  <strong>
                    {formatLatency(
                      DATA_SOURCE_HEALTH?.averageLatencyMs,
                    )}
                  </strong>
                </div>

                <div>
                  <span>
                    Error Rate
                  </span>

                  <strong>
                    {formatRate(
                      DATA_SOURCE_HEALTH?.errorRate,
                    )}
                  </strong>
                </div>

                <div>
                  <span>
                    Runtime Status
                  </span>

                  <StatusBadge
                    status="unknown"
                    label="Unknown"
                    size="sm"
                  />
                </div>

                <div>
                  <span>
                    Last Collection
                  </span>

                  <strong>
                    {formatTimestamp(
                      DATA_SOURCE_HEALTH?.lastCollectionAt,
                    )}
                  </strong>
                </div>
              </div>
            </CardContent>
          </Card>
        </ContentGrid>
      </ContentSection>


      {/* ===================================================
          Recent Activity
          =================================================== */}

      <ContentSection
        title="Collection Activity"
        description="Recent source connections, collection attempts, failures, permission changes, and collector updates."
      >
        <EmptyState
          title="No collection activity"
          description="Data source and collector activity will appear here when audit and collection-event data are connected."
          icon={
            <Clock3
              size={25}
              strokeWidth={1.8}
            />
          }
          bordered
        />
      </ContentSection>


      {/* ===================================================
          Source Detail
          =================================================== */}

      <DetailDrawer
        open={
          selectedSource !== null
        }
        title={
          selectedSource?.name ??
          "Data Source"
        }
        description={
          selectedSource?.description
        }
        eyebrow={
          selectedSource
            ? `${categoryLabel(
                selectedSource.category,
              )} Source`
            : "Data Source"
        }
        status={
          selectedSource ? (
            <StatusBadge
              status={
                selectedSource.status ??
                healthStatus(
                  selectedSource.health,
                )
              }
              label={
                healthLabel(
                  selectedSource.health,
                )
              }
              size="sm"
              showDot
            />
          ) : undefined
        }
        size="lg"
        onClose={() =>
          setSelectedSource(null)
        }
      >
        {selectedSource && (
          <div className="data-sources-page__detail">

            {/* ---------------------------------------------
                Summary
                --------------------------------------------- */}

            <div className="data-sources-page__detail-summary">
              <div>
                <span>
                  State
                </span>

                <strong>
                  {stateLabel(
                    selectedSource.state,
                  )}
                </strong>
              </div>

              <div>
                <span>
                  Resources
                </span>

                <strong>
                  {displayNumber(
                    selectedSource.resourcesDiscovered,
                  )}
                </strong>
              </div>

              <div>
                <span>
                  Collection
                </span>

                <strong>
                  {displayNumber(
                    collectionVolume(
                      selectedSource,
                    ),
                  )}
                </strong>
              </div>
            </div>


            {/* ---------------------------------------------
                Identity
                --------------------------------------------- */}

            <div className="detail-drawer__section">
              <h3 className="detail-drawer__section-title">
                Source
              </h3>

              <div className="detail-drawer__field">
                <span className="detail-drawer__field-label">
                  Source ID
                </span>

                <span className="detail-drawer__field-value monospace">
                  {selectedSource.id}
                </span>
              </div>

              <div className="detail-drawer__field">
                <span className="detail-drawer__field-label">
                  Category
                </span>

                <span className="detail-drawer__field-value">
                  {categoryLabel(
                    selectedSource.category,
                  )}
                </span>
              </div>

              <div className="detail-drawer__field">
                <span className="detail-drawer__field-label">
                  Provider
                </span>

                <span className="detail-drawer__field-value">
                  {selectedSource.provider}
                </span>
              </div>

              <div className="detail-drawer__field">
                <span className="detail-drawer__field-label">
                  Provider Type
                </span>

                <span className="detail-drawer__field-value">
                  {selectedSource.providerType ??
                    "--"}
                </span>
              </div>

              <div className="detail-drawer__field">
                <span className="detail-drawer__field-label">
                  Environment
                </span>

                <span className="detail-drawer__field-value">
                  {selectedSource.environment ??
                    "--"}
                </span>
              </div>

              <div className="detail-drawer__field">
                <span className="detail-drawer__field-label">
                  Region
                </span>

                <span className="detail-drawer__field-value">
                  {selectedSource.region ??
                    "--"}
                </span>
              </div>
            </div>


            {/* ---------------------------------------------
                Connection
                --------------------------------------------- */}

            <div className="detail-drawer__section">
              <h3 className="detail-drawer__section-title">
                Connection
              </h3>

              <div className="data-sources-page__connection">
                <div>
                  <RadioTower
                    size={15}
                    strokeWidth={1.8}
                    aria-hidden="true"
                  />

                  <span>
                    State
                  </span>

                  <strong>
                    {stateLabel(
                      selectedSource.state,
                    )}
                  </strong>
                </div>

                <div>
                  <ShieldCheck
                    size={15}
                    strokeWidth={1.8}
                    aria-hidden="true"
                  />

                  <span>
                    Enabled
                  </span>

                  <strong>
                    {selectedSource.enabled === true
                      ? "Yes"
                      : selectedSource.enabled === false
                        ? "No"
                        : "Unknown"}
                  </strong>
                </div>

                <div>
                  <ShieldCheck
                    size={15}
                    strokeWidth={1.8}
                    aria-hidden="true"
                  />

                  <span>
                    Authentication
                  </span>

                  <strong>
                    {authenticationLabel(
                      selectedSource.authenticationType,
                    )}
                  </strong>
                </div>

                <div>
                  <Clock3
                    size={15}
                    strokeWidth={1.8}
                    aria-hidden="true"
                  />

                  <span>
                    Interval
                  </span>

                  <strong>
                    {selectedSource.collectionInterval ??
                      "--"}
                  </strong>
                </div>
              </div>

              {selectedSource.endpoint && (
                <div className="data-sources-page__endpoint">
                  <span>
                    Endpoint
                  </span>

                  <strong>
                    {selectedSource.endpoint}
                  </strong>
                </div>
              )}
            </div>


            {/* ---------------------------------------------
                Collector
                --------------------------------------------- */}

            <div className="detail-drawer__section">
              <h3 className="detail-drawer__section-title">
                Collector
              </h3>

              <div className="detail-drawer__field">
                <span className="detail-drawer__field-label">
                  Collector
                </span>

                <span className="detail-drawer__field-value monospace">
                  {selectedSource.collector ??
                    "--"}
                </span>
              </div>

              <div className="detail-drawer__field">
                <span className="detail-drawer__field-label">
                  Version
                </span>

                <span className="detail-drawer__field-value monospace">
                  {selectedSource.collectorVersion ??
                    "--"}
                </span>
              </div>

              <div className="detail-drawer__field">
                <span className="detail-drawer__field-label">
                  Latency
                </span>

                <span className="detail-drawer__field-value monospace">
                  {formatLatency(
                    selectedSource.collectionLatencyMs,
                  )}
                </span>
              </div>

              <div className="detail-drawer__field">
                <span className="detail-drawer__field-label">
                  Error Rate
                </span>

                <span className="detail-drawer__field-value monospace">
                  {formatRate(
                    selectedSource.errorRate,
                  )}
                </span>
              </div>
            </div>


            {/* ---------------------------------------------
                Collection Volume
                --------------------------------------------- */}

            <div className="detail-drawer__section">
              <h3 className="detail-drawer__section-title">
                Collection
              </h3>

              <div className="data-sources-page__collection">
                <div>
                  <Gauge
                    size={15}
                    strokeWidth={1.8}
                    aria-hidden="true"
                  />

                  <span>
                    Metrics
                  </span>

                  <strong>
                    {displayNumber(
                      selectedSource.metricsCollected,
                    )}
                  </strong>
                </div>

                <div>
                  <Database
                    size={15}
                    strokeWidth={1.8}
                    aria-hidden="true"
                  />

                  <span>
                    Logs
                  </span>

                  <strong>
                    {displayNumber(
                      selectedSource.logsCollected,
                    )}
                  </strong>
                </div>

                <div>
                  <Activity
                    size={15}
                    strokeWidth={1.8}
                    aria-hidden="true"
                  />

                  <span>
                    Events
                  </span>

                  <strong>
                    {displayNumber(
                      selectedSource.eventsCollected,
                    )}
                  </strong>
                </div>

                <div>
                  <RadioTower
                    size={15}
                    strokeWidth={1.8}
                    aria-hidden="true"
                  />

                  <span>
                    Traces
                  </span>

                  <strong>
                    {displayNumber(
                      selectedSource.tracesCollected,
                    )}
                  </strong>
                </div>
              </div>
            </div>


            {/* ---------------------------------------------
                Capabilities
                --------------------------------------------- */}

            <div className="detail-drawer__section">
              <h3 className="detail-drawer__section-title">
                Capabilities
              </h3>

              {selectedSource.capabilities &&
              selectedSource.capabilities.length >
                0 ? (
                <div className="data-sources-page__capabilities">
                  {selectedSource.capabilities.map(
                    (capability) => (
                      <span
                        key={capability}
                      >
                        {capability}
                      </span>
                    ),
                  )}
                </div>
              ) : (
                <span className="data-sources-page__unknown">
                  Capability data unavailable.
                </span>
              )}
            </div>


            {/* ---------------------------------------------
                Collection Timing
                --------------------------------------------- */}

            <div className="detail-drawer__section">
              <h3 className="detail-drawer__section-title">
                Collection Timing
              </h3>

              <div className="data-sources-page__timing">
                <div>
                  <span>
                    Last Attempt
                  </span>

                  <strong>
                    {formatTimestamp(
                      selectedSource.lastAttemptAt,
                    )}
                  </strong>
                </div>

                <div>
                  <span>
                    Last Success
                  </span>

                  <strong>
                    {formatTimestamp(
                      selectedSource.lastSuccessfulCollectionAt,
                    )}
                  </strong>
                </div>
              </div>
            </div>


            {/* ---------------------------------------------
                Error
                --------------------------------------------- */}

            {selectedSource.lastError && (
              <div className="data-sources-page__error">
                <TriangleAlert
                  size={17}
                  strokeWidth={1.8}
                  aria-hidden="true"
                />

                <div>
                  <strong>
                    Last Collection Error
                  </strong>

                  <span>
                    {selectedSource.lastError}
                  </span>
                </div>
              </div>
            )}


            {/* ---------------------------------------------
                Security
                --------------------------------------------- */}

            <div className="data-sources-page__security">
              <ShieldCheck
                size={17}
                strokeWidth={1.8}
                aria-hidden="true"
              />

              <div>
                <strong>
                  Credentials remain server-side
                </strong>

                <span>
                  This view should expose authentication type and secret-reference posture only. Access keys, API keys, bearer tokens, certificates, passwords, private keys, and connection strings must not be returned to the console.
                </span>
              </div>
            </div>


            {/* ---------------------------------------------
                Metadata
                --------------------------------------------- */}

            {selectedSource.metadata &&
              Object.keys(
                selectedSource.metadata,
              ).length > 0 && (
              <div className="detail-drawer__section">
                <h3 className="detail-drawer__section-title">
                  Metadata
                </h3>

                {Object.entries(
                  selectedSource.metadata,
                ).map(
                  ([
                    key,
                    value,
                  ]) => (
                    <div
                      key={key}
                      className="detail-drawer__field"
                    >
                      <span className="detail-drawer__field-label">
                        {key}
                      </span>

                      <span className="detail-drawer__field-value monospace">
                        {value === null
                          ? "null"
                          : String(value)}
                      </span>
                    </div>
                  ),
                )}
              </div>
            )}

          </div>
        )}
      </DetailDrawer>

    </ContentArea>
  );
}


export default DataSourcesPage;
