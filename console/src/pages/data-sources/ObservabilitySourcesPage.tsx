import {
  Activity,
  BarChart3,
  CheckCircle2,
  Clock3,
  Eye,
  FileText,
  Gauge,
  Network,
  RadioTower,
  RefreshCw,
  Search,
  Server,
  ShieldCheck,
  TriangleAlert,
  Waypoints,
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

import "./ObservabilitySourcesPage.css";


/* =========================================================
   OSHA Console
   Observability Data Sources
   ========================================================= */

export type ObservabilityProvider =
  | "prometheus"
  | "grafana"
  | "opentelemetry"
  | "datadog"
  | "new-relic"
  | "elastic"
  | "splunk"
  | "loki"
  | "tempo"
  | "jaeger"
  | "other";


export type TelemetrySignal =
  | "metrics"
  | "logs"
  | "traces"
  | "events"
  | "profiles";


export type ObservabilityAccessState =
  | "complete"
  | "partial"
  | "insufficient"
  | "unknown";


export interface ObservabilitySourceRecord
  extends DataSourceRecord {
  observabilityProvider: ObservabilityProvider;

  accessState?: ObservabilityAccessState;

  signals?: TelemetrySignal[];

  workspaceId?: string;

  organizationId?: string;

  tenantId?: string;

  clusterId?: string;

  dataset?: string;

  indexPattern?: string;

  metricsSeries?: number | null;

  logStreams?: number | null;

  traceServices?: number | null;

  eventSources?: number | null;

  activeTargets?: number | null;

  unhealthyTargets?: number | null;

  dashboards?: number | null;

  rules?: number | null;

  exporters?: number | null;

  receivers?: number | null;

  processors?: number | null;

  pipelines?: number | null;

  retention?: string;

  ingestionRate?: string;

  queryLatencyMs?: number | null;

  remoteWriteEnabled?: boolean;

  otlpEnabled?: boolean;

  serviceDiscoveryEnabled?: boolean;
}


/*
 * Observability data remains empty until telemetry provider,
 * collector, OpenTelemetry, service-discovery, ingestion,
 * query, and coverage APIs are connected.
 *
 * API tokens, client secrets, passwords, private keys, and
 * webhook secrets must remain server-side.
 */
const OBSERVABILITY_SOURCES:
  ObservabilitySourceRecord[] = [];


const OBSERVABILITY_HEALTH:
  DataSourceHealthSummary | undefined =
  undefined;


const OBSERVABILITY_COVERAGE:
  DataSourceCoverageSummary | undefined =
  undefined;


/* =========================================================
   Scope
   ========================================================= */

const PROVIDER_OPTIONS = [
  {
    value: "all",
    label: "All providers",
  },
  {
    value: "prometheus",
    label: "Prometheus",
  },
  {
    value: "grafana",
    label: "Grafana",
  },
  {
    value: "opentelemetry",
    label: "OpenTelemetry",
  },
  {
    value: "datadog",
    label: "Datadog",
  },
  {
    value: "new-relic",
    label: "New Relic",
  },
  {
    value: "elastic",
    label: "Elastic",
  },
  {
    value: "splunk",
    label: "Splunk",
  },
  {
    value: "loki",
    label: "Loki",
  },
  {
    value: "tempo",
    label: "Tempo",
  },
  {
    value: "jaeger",
    label: "Jaeger",
  },
];


const SIGNAL_OPTIONS = [
  {
    value: "all",
    label: "All telemetry signals",
  },
  {
    value: "metrics",
    label: "Metrics",
  },
  {
    value: "logs",
    label: "Logs",
  },
  {
    value: "traces",
    label: "Traces",
  },
  {
    value: "events",
    label: "Events",
  },
  {
    value: "profiles",
    label: "Profiles",
  },
];


const ENVIRONMENT_OPTIONS = [
  {
    value: "all",
    label: "All environments",
  },
];


const REGION_OPTIONS = [
  {
    value: "all",
    label: "All regions",
  },
];


/* =========================================================
   Helpers
   ========================================================= */

function providerLabel(
  provider?: ObservabilityProvider,
): string {
  switch (provider) {
    case "prometheus":
      return "Prometheus";

    case "grafana":
      return "Grafana";

    case "opentelemetry":
      return "OpenTelemetry";

    case "datadog":
      return "Datadog";

    case "new-relic":
      return "New Relic";

    case "elastic":
      return "Elastic";

    case "splunk":
      return "Splunk";

    case "loki":
      return "Loki";

    case "tempo":
      return "Tempo";

    case "jaeger":
      return "Jaeger";

    default:
      return "Other";
  }
}


function accessLabel(
  state?: ObservabilityAccessState,
): string {
  switch (state) {
    case "complete":
      return "Complete";

    case "partial":
      return "Partial";

    case "insufficient":
      return "Insufficient";

    default:
      return "Unknown";
  }
}


function accessStatus(
  state?: ObservabilityAccessState,
): OperationalStatus {
  switch (state) {
    case "complete":
      return "healthy";

    case "partial":
      return "warning";

    case "insufficient":
      return "critical";

    default:
      return "unknown";
  }
}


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


function signalLabel(
  signal: TelemetrySignal,
): string {
  switch (signal) {
    case "metrics":
      return "Metrics";

    case "logs":
      return "Logs";

    case "traces":
      return "Traces";

    case "events":
      return "Events";

    case "profiles":
      return "Profiles";
  }
}


function authenticationLabel(
  auth?: DataSourceRecord["authenticationType"],
): string {
  switch (auth) {
    case "api-key":
      return "API Key";

    case "basic":
      return "Basic";

    case "bearer-token":
      return "Bearer Token";

    case "certificate":
      return "Certificate";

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


function availabilityLabel(
  value?: boolean,
): string {
  if (value === true) {
    return "Enabled";
  }

  if (value === false) {
    return "Disabled";
  }

  return "Unknown";
}


/* =========================================================
   ObservabilitySourcesPage
   ========================================================= */

export function ObservabilitySourcesPage() {
  const [
    providerFilter,
    setProviderFilter,
  ] = useState("all");

  const [
    signalFilter,
    setSignalFilter,
  ] = useState("all");

  const [
    environmentFilter,
    setEnvironmentFilter,
  ] = useState("all");

  const [
    regionFilter,
    setRegionFilter,
  ] = useState("all");

  const [
    selectedSource,
    setSelectedSource,
  ] = useState<ObservabilitySourceRecord | null>(
    null,
  );


  const filteredSources =
    useMemo(() => {
      return OBSERVABILITY_SOURCES.filter(
        (source) => {
          const matchesProvider =
            providerFilter === "all" ||
            source.observabilityProvider ===
              providerFilter;

          const matchesSignal =
            signalFilter === "all" ||
            source.signals?.includes(
              signalFilter as TelemetrySignal,
            );

          const matchesEnvironment =
            environmentFilter === "all" ||
            source.environment ===
              environmentFilter;

          const matchesRegion =
            regionFilter === "all" ||
            source.region ===
              regionFilter;

          return (
            matchesProvider &&
            matchesSignal &&
            matchesEnvironment &&
            matchesRegion
          );
        },
      );
    }, [
      providerFilter,
      signalFilter,
      environmentFilter,
      regionFilter,
    ]);


  const summary =
    useMemo(() => {
      return filteredSources.reduce(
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
            source.accessState ===
            "complete"
          ) {
            result.accessComplete += 1;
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

          result.series +=
            source.metricsSeries ??
            0;

          result.logStreams +=
            source.logStreams ??
            0;

          result.traceServices +=
            source.traceServices ??
            0;

          return result;
        },
        {
          total: 0,
          connected: 0,
          accessComplete: 0,
          attention: 0,
          series: 0,
          logStreams: 0,
          traceServices: 0,
        },
      );
    }, [filteredSources]);


  return (
    <ContentArea
      size="wide"
      className="observability-sources-page"
    >

      {/* ===================================================
          Header
          =================================================== */}

      <PageHeader
        eyebrow="Data Sources"
        title="Observability"
        description="Monitor metrics, logs, traces, events, OpenTelemetry pipelines, Prometheus targets, observability platforms, collector health, ingestion performance, and telemetry coverage."
        status={
          <div className="observability-sources-page__header-status">
            <StatusBadge
              status={
                OBSERVABILITY_HEALTH?.status ??
                "unknown"
              }
              label={
                OBSERVABILITY_HEALTH
                  ? "Telemetry health"
                  : "Awaiting data"
              }
              size="sm"
            />

            <span>
              Last successful collection{" "}
              {formatTimestamp(
                OBSERVABILITY_HEALTH?.lastSuccessfulCollectionAt,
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

      <div className="observability-sources-page__scope">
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
          label="Telemetry Signal"
          value={signalFilter}
          onChange={(event) =>
            setSignalFilter(
              event.target.value,
            )
          }
          options={SIGNAL_OPTIONS}
          selectSize="sm"
        />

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

        <div className="observability-sources-page__scope-count">
          <RadioTower
            size={14}
            strokeWidth={1.8}
            aria-hidden="true"
          />

          <span>
            Sources
          </span>

          <strong>
            {OBSERVABILITY_SOURCES.length ===
            0
              ? "--"
              : filteredSources.length}
          </strong>
        </div>
      </div>


      {/* ===================================================
          Summary
          =================================================== */}

      <ContentSection
        title="Observability Summary"
        description="Telemetry connectivity, access, collection health, and signal visibility."
      >
        <ContentGrid columns={4}>
          <StatusCard
            title="Connected"
            value={
              OBSERVABILITY_SOURCES.length ===
              0
                ? "--"
                : summary.connected
            }
            label="Connected telemetry sources"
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
            title="Access Complete"
            value={
              OBSERVABILITY_SOURCES.length ===
              0
                ? "--"
                : summary.accessComplete
            }
            label="Collection access complete"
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
              OBSERVABILITY_SOURCES.length ===
              0
                ? "--"
                : summary.attention
            }
            label="Degraded or failing sources"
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
            title="Metric Series"
            value={
              OBSERVABILITY_SOURCES.length ===
              0
                ? "--"
                : displayNumber(
                    summary.series,
                  )
            }
            label="Discovered metric series"
            icon={
              <Gauge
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
        title="Observability Inventory"
        description="Search and inspect telemetry platforms, collectors, tracing systems, metrics stores, and log platforms."
      >
        <DataSourceExplorer
          sources={filteredSources}
          initialCategory="observability"
          onSourceSelect={(source) =>
            setSelectedSource(
              source as ObservabilitySourceRecord,
            )
          }
        />
      </ContentSection>


      {/* ===================================================
          Health
          =================================================== */}

      <ContentSection
        title="Telemetry Collection Health"
        description="Collector freshness, ingestion volume, latency, failures, and stale observability sources."
      >
        <DataSourceHealthPanel
          health={
            OBSERVABILITY_HEALTH
          }
          title="Observability Source Health"
          description="Telemetry source connectivity, collection freshness, ingestion health, latency, and failures."
        />
      </ContentSection>


      {/* ===================================================
          Coverage
          =================================================== */}

      <ContentSection
        title="Telemetry Coverage"
        description="Metrics, logs, traces, events, topology, and health visibility across expected infrastructure."
      >
        <DataSourceCoverage
          coverage={
            OBSERVABILITY_COVERAGE
          }
          title="Telemetry Visibility Coverage"
          description="Expected infrastructure compared with available observability signals."
        />
      </ContentSection>


      {/* ===================================================
          Providers / Signals
          =================================================== */}

      <ContentSection>
        <ContentGrid columns={12}>
          <Card className="content-span-5">
            <CardHeader
              title="Observability Providers"
              description="Connected telemetry systems."
              icon={
                <RadioTower
                  size={16}
                  strokeWidth={1.8}
                />
              }
            />

            <CardContent>
              <div className="observability-sources-page__providers">
                <div>
                  <span>
                    Prometheus
                  </span>

                  <strong>--</strong>
                </div>

                <div>
                  <span>
                    OpenTelemetry
                  </span>

                  <strong>--</strong>
                </div>

                <div>
                  <span>
                    Grafana Stack
                  </span>

                  <strong>--</strong>
                </div>

                <div>
                  <span>
                    Datadog
                  </span>

                  <strong>--</strong>
                </div>

                <div>
                  <span>
                    New Relic
                  </span>

                  <strong>--</strong>
                </div>

                <div>
                  <span>
                    Elastic / Splunk
                  </span>

                  <strong>--</strong>
                </div>
              </div>
            </CardContent>
          </Card>


          <Card className="content-span-7">
            <CardHeader
              title="Telemetry Signals"
              description="Available telemetry across connected sources."
              icon={
                <Activity
                  size={16}
                  strokeWidth={1.8}
                />
              }
            />

            <CardContent>
              <div className="observability-sources-page__signals">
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
                    {OBSERVABILITY_SOURCES.length ===
                    0
                      ? "--"
                      : displayNumber(
                          summary.series,
                        )}
                  </strong>
                </div>

                <div>
                  <FileText
                    size={15}
                    strokeWidth={1.8}
                    aria-hidden="true"
                  />

                  <span>
                    Log Streams
                  </span>

                  <strong>
                    {OBSERVABILITY_SOURCES.length ===
                    0
                      ? "--"
                      : displayNumber(
                          summary.logStreams,
                        )}
                  </strong>
                </div>

                <div>
                  <Waypoints
                    size={15}
                    strokeWidth={1.8}
                    aria-hidden="true"
                  />

                  <span>
                    Trace Services
                  </span>

                  <strong>
                    {OBSERVABILITY_SOURCES.length ===
                    0
                      ? "--"
                      : displayNumber(
                          summary.traceServices,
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
                    Event Sources
                  </span>

                  <strong>--</strong>
                </div>

                <div>
                  <Eye
                    size={15}
                    strokeWidth={1.8}
                    aria-hidden="true"
                  />

                  <span>
                    Profiles
                  </span>

                  <strong>--</strong>
                </div>

                <div>
                  <Network
                    size={15}
                    strokeWidth={1.8}
                    aria-hidden="true"
                  />

                  <span>
                    Topology
                  </span>

                  <strong>--</strong>
                </div>
              </div>
            </CardContent>
          </Card>
        </ContentGrid>
      </ContentSection>


      {/* ===================================================
          Pipeline Runtime
          =================================================== */}

      <ContentSection>
        <ContentGrid columns={12}>
          <Card className="content-span-7">
            <CardHeader
              title="Telemetry Pipelines"
              description="Collector, receiver, processor, exporter, and pipeline state."
              icon={
                <Waypoints
                  size={16}
                  strokeWidth={1.8}
                />
              }
            />

            <CardContent>
              <div className="observability-sources-page__pipelines">
                <div>
                  <span>
                    Collectors
                  </span>

                  <strong>--</strong>
                </div>

                <div>
                  <span>
                    Receivers
                  </span>

                  <strong>--</strong>
                </div>

                <div>
                  <span>
                    Processors
                  </span>

                  <strong>--</strong>
                </div>

                <div>
                  <span>
                    Exporters
                  </span>

                  <strong>--</strong>
                </div>

                <div>
                  <span>
                    Pipelines
                  </span>

                  <strong>--</strong>
                </div>

                <div>
                  <span>
                    Active Targets
                  </span>

                  <strong>--</strong>
                </div>
              </div>
            </CardContent>
          </Card>


          <Card className="content-span-5">
            <CardHeader
              title="Ingestion Runtime"
              description="Current telemetry pipeline performance."
              icon={
                <BarChart3
                  size={16}
                  strokeWidth={1.8}
                />
              }
            />

            <CardContent>
              <div className="observability-sources-page__runtime">
                <div>
                  <span>
                    Ingestion Rate
                  </span>

                  <strong>--</strong>
                </div>

                <div>
                  <span>
                    Collection Latency
                  </span>

                  <strong>
                    {formatLatency(
                      OBSERVABILITY_HEALTH?.averageLatencyMs,
                    )}
                  </strong>
                </div>

                <div>
                  <span>
                    Error Rate
                  </span>

                  <strong>
                    {formatRate(
                      OBSERVABILITY_HEALTH?.errorRate,
                    )}
                  </strong>
                </div>

                <div>
                  <span>
                    Last Collection
                  </span>

                  <strong>
                    {formatTimestamp(
                      OBSERVABILITY_HEALTH?.lastCollectionAt,
                    )}
                  </strong>
                </div>
              </div>
            </CardContent>
          </Card>
        </ContentGrid>
      </ContentSection>


      {/* ===================================================
          Activity
          =================================================== */}

      <ContentSection
        title="Observability Collection Activity"
        description="Recent telemetry connections, target discovery, pipeline changes, collection failures, and exporter updates."
      >
        <EmptyState
          title="No observability collection activity"
          description="Telemetry source and collection activity will appear here when collector-event and audit data are connected."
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
          Detail Drawer
          =================================================== */}

      <DetailDrawer
        open={
          selectedSource !== null
        }
        title={
          selectedSource?.name ??
          "Observability Source"
        }
        description={
          selectedSource?.description
        }
        eyebrow={
          selectedSource
            ? providerLabel(
                selectedSource.observabilityProvider,
              )
            : "Observability Source"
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
          <div className="observability-sources-page__detail">

            {/* ---------------------------------------------
                Summary
                --------------------------------------------- */}

            <div className="observability-sources-page__detail-summary">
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
                  Access
                </span>

                <strong>
                  {accessLabel(
                    selectedSource.accessState,
                  )}
                </strong>
              </div>

              <div>
                <span>
                  Signals
                </span>

                <strong>
                  {selectedSource.signals?.length ??
                    "--"}
                </strong>
              </div>
            </div>


            {/* ---------------------------------------------
                Provider
                --------------------------------------------- */}

            <div className="detail-drawer__section">
              <h3 className="detail-drawer__section-title">
                Provider
              </h3>

              <div className="observability-sources-page__source">
                <div className="observability-sources-page__source-icon">
                  <RadioTower
                    size={19}
                    strokeWidth={1.8}
                    aria-hidden="true"
                  />
                </div>

                <div>
                  <span>
                    {providerLabel(
                      selectedSource.observabilityProvider,
                    )}
                  </span>

                  <strong>
                    {selectedSource.name}
                  </strong>

                  <small>
                    {selectedSource.id}
                  </small>
                </div>

                <StatusBadge
                  status={
                    accessStatus(
                      selectedSource.accessState,
                    )
                  }
                  label={
                    accessLabel(
                      selectedSource.accessState,
                    )
                  }
                  size="sm"
                />
              </div>
            </div>


            {/* ---------------------------------------------
                Identity
                --------------------------------------------- */}

            <div className="detail-drawer__section">
              <h3 className="detail-drawer__section-title">
                Identity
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
                  Workspace
                </span>

                <span className="detail-drawer__field-value monospace">
                  {selectedSource.workspaceId ??
                    "--"}
                </span>
              </div>

              <div className="detail-drawer__field">
                <span className="detail-drawer__field-label">
                  Organization
                </span>

                <span className="detail-drawer__field-value monospace">
                  {selectedSource.organizationId ??
                    "--"}
                </span>
              </div>

              <div className="detail-drawer__field">
                <span className="detail-drawer__field-label">
                  Tenant
                </span>

                <span className="detail-drawer__field-value monospace">
                  {selectedSource.tenantId ??
                    "--"}
                </span>
              </div>

              <div className="detail-drawer__field">
                <span className="detail-drawer__field-label">
                  Dataset
                </span>

                <span className="detail-drawer__field-value monospace">
                  {selectedSource.dataset ??
                    selectedSource.indexPattern ??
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

              <div className="observability-sources-page__connection">
                <div>
                  <Activity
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
                    Collection Interval
                  </span>

                  <strong>
                    {selectedSource.collectionInterval ??
                      "--"}
                  </strong>
                </div>
              </div>

              {selectedSource.endpoint && (
                <div className="observability-sources-page__endpoint">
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
                Signals
                --------------------------------------------- */}

            <div className="detail-drawer__section">
              <h3 className="detail-drawer__section-title">
                Telemetry Signals
              </h3>

              {selectedSource.signals &&
              selectedSource.signals.length >
                0 ? (
                <div className="observability-sources-page__signal-list">
                  {selectedSource.signals.map(
                    (signal) => (
                      <span key={signal}>
                        {signalLabel(signal)}
                      </span>
                    ),
                  )}
                </div>
              ) : (
                <span className="observability-sources-page__unknown">
                  Telemetry signal data unavailable.
                </span>
              )}
            </div>


            {/* ---------------------------------------------
                Telemetry Inventory
                --------------------------------------------- */}

            <div className="detail-drawer__section">
              <h3 className="detail-drawer__section-title">
                Telemetry Inventory
              </h3>

              <div className="observability-sources-page__inventory">
                <div>
                  <Gauge
                    size={15}
                    strokeWidth={1.8}
                    aria-hidden="true"
                  />

                  <span>
                    Metric Series
                  </span>

                  <strong>
                    {displayNumber(
                      selectedSource.metricsSeries,
                    )}
                  </strong>
                </div>

                <div>
                  <FileText
                    size={15}
                    strokeWidth={1.8}
                    aria-hidden="true"
                  />

                  <span>
                    Log Streams
                  </span>

                  <strong>
                    {displayNumber(
                      selectedSource.logStreams,
                    )}
                  </strong>
                </div>

                <div>
                  <Waypoints
                    size={15}
                    strokeWidth={1.8}
                    aria-hidden="true"
                  />

                  <span>
                    Trace Services
                  </span>

                  <strong>
                    {displayNumber(
                      selectedSource.traceServices,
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
                    Event Sources
                  </span>

                  <strong>
                    {displayNumber(
                      selectedSource.eventSources,
                    )}
                  </strong>
                </div>

                <div>
                  <Server
                    size={15}
                    strokeWidth={1.8}
                    aria-hidden="true"
                  />

                  <span>
                    Active Targets
                  </span>

                  <strong>
                    {displayNumber(
                      selectedSource.activeTargets,
                    )}
                  </strong>
                </div>

                <div>
                  <TriangleAlert
                    size={15}
                    strokeWidth={1.8}
                    aria-hidden="true"
                  />

                  <span>
                    Unhealthy Targets
                  </span>

                  <strong>
                    {displayNumber(
                      selectedSource.unhealthyTargets,
                    )}
                  </strong>
                </div>
              </div>
            </div>


            {/* ---------------------------------------------
                Pipeline
                --------------------------------------------- */}

            <div className="detail-drawer__section">
              <h3 className="detail-drawer__section-title">
                Pipeline
              </h3>

              <div className="observability-sources-page__pipeline">
                <div>
                  <span>
                    Receivers
                  </span>

                  <strong>
                    {displayNumber(
                      selectedSource.receivers,
                    )}
                  </strong>
                </div>

                <div>
                  <span>
                    Processors
                  </span>

                  <strong>
                    {displayNumber(
                      selectedSource.processors,
                    )}
                  </strong>
                </div>

                <div>
                  <span>
                    Exporters
                  </span>

                  <strong>
                    {displayNumber(
                      selectedSource.exporters,
                    )}
                  </strong>
                </div>

                <div>
                  <span>
                    Pipelines
                  </span>

                  <strong>
                    {displayNumber(
                      selectedSource.pipelines,
                    )}
                  </strong>
                </div>
              </div>
            </div>


            {/* ---------------------------------------------
                Protocol / Discovery
                --------------------------------------------- */}

            <div className="detail-drawer__section">
              <h3 className="detail-drawer__section-title">
                Collection Features
              </h3>

              <div className="observability-sources-page__features">
                <div>
                  <span>
                    OTLP
                  </span>

                  <strong>
                    {availabilityLabel(
                      selectedSource.otlpEnabled,
                    )}
                  </strong>
                </div>

                <div>
                  <span>
                    Remote Write
                  </span>

                  <strong>
                    {availabilityLabel(
                      selectedSource.remoteWriteEnabled,
                    )}
                  </strong>
                </div>

                <div>
                  <span>
                    Service Discovery
                  </span>

                  <strong>
                    {availabilityLabel(
                      selectedSource.serviceDiscoveryEnabled,
                    )}
                  </strong>
                </div>

                <div>
                  <span>
                    Retention
                  </span>

                  <strong>
                    {selectedSource.retention ??
                      "--"}
                  </strong>
                </div>
              </div>
            </div>


            {/* ---------------------------------------------
                Performance
                --------------------------------------------- */}

            <div className="detail-drawer__section">
              <h3 className="detail-drawer__section-title">
                Collection Performance
              </h3>

              <div className="observability-sources-page__performance">
                <div>
                  <BarChart3
                    size={15}
                    strokeWidth={1.8}
                    aria-hidden="true"
                  />

                  <span>
                    Ingestion Rate
                  </span>

                  <strong>
                    {selectedSource.ingestionRate ??
                      "--"}
                  </strong>
                </div>

                <div>
                  <Search
                    size={15}
                    strokeWidth={1.8}
                    aria-hidden="true"
                  />

                  <span>
                    Query Latency
                  </span>

                  <strong>
                    {formatLatency(
                      selectedSource.queryLatencyMs,
                    )}
                  </strong>
                </div>

                <div>
                  <Gauge
                    size={15}
                    strokeWidth={1.8}
                    aria-hidden="true"
                  />

                  <span>
                    Collection Latency
                  </span>

                  <strong>
                    {formatLatency(
                      selectedSource.collectionLatencyMs,
                    )}
                  </strong>
                </div>

                <div>
                  <TriangleAlert
                    size={15}
                    strokeWidth={1.8}
                    aria-hidden="true"
                  />

                  <span>
                    Error Rate
                  </span>

                  <strong>
                    {formatRate(
                      selectedSource.errorRate,
                    )}
                  </strong>
                </div>
              </div>
            </div>


            {/* ---------------------------------------------
                Timing
                --------------------------------------------- */}

            <div className="detail-drawer__section">
              <h3 className="detail-drawer__section-title">
                Collection Timing
              </h3>

              <div className="observability-sources-page__timing">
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
              <div className="observability-sources-page__error">
                <TriangleAlert
                  size={17}
                  strokeWidth={1.8}
                  aria-hidden="true"
                />

                <div>
                  <strong>
                    Last Telemetry Collection Error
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

            <div className="observability-sources-page__security">
              <ShieldCheck
                size={17}
                strokeWidth={1.8}
                aria-hidden="true"
              />

              <div>
                <strong>
                  Keep telemetry credentials server-side
                </strong>

                <span>
                  API tokens, OAuth client secrets, basic-auth passwords, TLS private keys, bearer tokens, and remote-write credentials should be stored in a server-side secret provider. The console should expose only authentication type and credential posture.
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


export default ObservabilitySourcesPage;
