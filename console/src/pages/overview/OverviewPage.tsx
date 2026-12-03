import {
  Activity,
  BrainCircuit,
  Boxes,
  ChevronRight,
  RefreshCw,
  Siren,
  Sparkles,
  Waypoints,
  Wrench,
} from "lucide-react";

import {
  Link,
} from "react-router-dom";

import {
  useQueries,
  useQuery,
} from "@tanstack/react-query";

import { useState } from "react";

import {
  getAcceleratorMetrics,
  getAccelerators,
  getHealth,
  getIncidents,
  getKubernetesTopology,
  getModels,
  getRemediationPlans,
  getTelemetryRecords,
} from "@/services/api/endpoints";

import type {
  AcceleratorMetricsResponse,
} from "@/types/api";

import {
  ROUTES,
} from "@/app/routes";

import DistributionChart from "@/components/charts/DistributionChart";

import {
  ContentArea,
  ContentGrid,
  ContentSection,
} from "@/components/layout/ContentArea";

import PageHeader from "@/components/layout/PageHeader";

import Button from "@/components/ui/Button";

import Card, {
  CardContent,
  CardHeader,
} from "@/components/ui/Card";

import EmptyState from "@/components/ui/EmptyState";
import Select from "@/components/ui/Select";
import StatusBadge from "@/components/ui/StatusBadge";
import type {
  OperationalStatus,
} from "@/components/ui/StatusBadge";

import ActiveIncidents from "@/features/dashboard/components/ActiveIncidents";
import type {
  DashboardIncident,
} from "@/features/dashboard/components/ActiveIncidents";
import RecentActivity from "@/features/dashboard/components/RecentActivity";
import type {
  DashboardActivity,
} from "@/features/dashboard/components/RecentActivity";
import ResourceSummary from "@/features/dashboard/components/ResourceSummary";
import StatusCard from "@/features/dashboard/components/StatusCard";

import OverviewCharts from "./OverviewCharts";
import {
  latestMetricAverage,
  latestMetricSum,
  mean,
  numericValue,
} from "./metrics";

import "./OverviewPage.css";


/* =========================================================
   OSHA Console
   Operations Overview
   ========================================================= */


/* =========================================================
   OverviewPage
   ========================================================= */

const REFRESH_INTERVAL = 30_000;

const ACTIVE_INCIDENT_STATUSES = new Set([
  "open",
  "investigating",
  "mitigated",
]);

function mapHealthStatus(status?: string): OperationalStatus {
  switch (status?.toLowerCase()) {
    case "healthy":
    case "ready":
    case "ok":
      return "healthy";
    case "degraded":
    case "warning":
      return "warning";
    case "critical":
    case "failed":
    case "unhealthy":
      return "critical";
    case "offline":
      return "offline";
    default:
      return "unknown";
  }
}

function getMemoryUtilization(
  metrics?: AcceleratorMetricsResponse["metrics"],
): number | null {
  const memory = metrics?.memory;
  const utilization = numericValue(memory?.utilization_percent);
  if (utilization !== null) {
    return utilization;
  }

  const used = numericValue(memory?.used_bytes);
  const total = numericValue(memory?.total_bytes);
  return used !== null && total !== null && total > 0
    ? (used / total) * 100
    : null;
}

function incidentSeverity(severity: string): DashboardIncident["severity"] {
  switch (severity.toLowerCase()) {
    case "critical":
      return "critical";
    case "high":
      return "high";
    case "medium":
      return "medium";
    case "low":
      return "low";
    default:
      return "info";
  }
}

function formatTimestamp(timestamp?: string | null): string | undefined {
  if (!timestamp) {
    return undefined;
  }

  const date = new Date(timestamp);
  return Number.isNaN(date.getTime())
    ? undefined
    : date.toLocaleString();
}

export function OverviewPage() {
  const [rangeMinutes, setRangeMinutes] = useState(1_440);
  const healthQuery = useQuery({
    queryKey: ["dashboard", "health"],
    queryFn: getHealth,
    refetchInterval: REFRESH_INTERVAL,
    retry: 1,
  });
  const topologyQuery = useQuery({
    queryKey: ["kubernetes", "topology", "all"],
    queryFn: () => getKubernetesTopology(),
    refetchInterval: REFRESH_INTERVAL,
    retry: 1,
  });
  const acceleratorQuery = useQuery({
    queryKey: ["dashboard", "accelerators"],
    queryFn: getAccelerators,
    refetchInterval: REFRESH_INTERVAL,
    retry: 1,
  });
  const incidentsQuery = useQuery({
    queryKey: ["dashboard", "incidents"],
    queryFn: () => getIncidents({ limit: 1000 }),
    refetchInterval: REFRESH_INTERVAL,
    retry: 1,
  });
  const remediationQuery = useQuery({
    queryKey: ["remediation", "plans"],
    queryFn: () => getRemediationPlans({ limit: 1000 }),
    refetchInterval: REFRESH_INTERVAL,
    retry: 1,
  });
  const modelsQuery = useQuery({
    queryKey: ["models", "inventory"],
    queryFn: () => getModels({ limit: 1000 }),
    refetchInterval: REFRESH_INTERVAL,
    retry: 1,
  });
  const linuxTelemetryQuery = useQuery({
    queryKey: ["dashboard", "linux-telemetry-metrics", rangeMinutes],
    queryFn: () =>
      getTelemetryRecords({
        rangeMinutes,
        source: "linux",
        signalTypes: ["metric"],
        metricNames: [
          "system.cpu.utilization",
          "system.memory.utilization",
          "system.filesystem.utilization",
          "system.network.io.receive.rate",
          "system.network.io.transmit.rate",
          "system.network.speed",
        ],
        limit: 1000,
      }),
    refetchInterval: REFRESH_INTERVAL,
    retry: 1,
  });

  const metricDevices = (acceleratorQuery.data?.devices ?? []).filter(
    (device) =>
      device.available &&
      ["cpu", "cuda", "rocm"].includes(device.kind.toLowerCase()),
  );
  const metricQueries = useQueries({
    queries: metricDevices.map((device) => ({
      queryKey: ["infrastructure", "accelerator-metrics", device.device_id],
      queryFn: () => getAcceleratorMetrics(device.device_id),
      refetchInterval: REFRESH_INTERVAL,
      retry: 1,
    })),
  });

  const queries = [
    healthQuery,
    topologyQuery,
    acceleratorQuery,
    incidentsQuery,
    remediationQuery,
    modelsQuery,
    linuxTelemetryQuery,
  ];
  const hasData = queries.some((query) => query.data !== undefined);
  const hasError =
    queries.some((query) => query.isError) ||
    metricQueries.some((query) => query.isError);
  const isRefreshing =
    queries.some((query) => query.isFetching) ||
    metricQueries.some((query) => query.isFetching);
  const lastUpdated = Math.max(
    0,
    ...queries.map((query) => query.dataUpdatedAt),
    ...metricQueries.map((query) => query.dataUpdatedAt),
  );
  const headerStatus: OperationalStatus = hasError
    ? hasData
      ? "warning"
      : "critical"
    : mapHealthStatus(healthQuery.data?.status);
  const headerStatusLabel = hasError
    ? hasData
      ? "Partial data"
      : "Unavailable"
    : hasData
      ? "Live data"
      : "Connecting";

  const topologyNodes = topologyQuery.data?.nodes ?? [];
  const statusCounts = {
    healthy: topologyNodes.filter((node) => node.status === "healthy").length,
    warning: topologyNodes.filter((node) => node.status === "warning").length,
    critical: topologyNodes.filter((node) => node.status === "critical").length,
    offline: topologyNodes.filter((node) => node.status === "offline").length,
    unknown: topologyNodes.filter((node) => node.status === "unknown").length,
  };
  const statusData = topologyQuery.data
    ? [
        { label: "Healthy", value: statusCounts.healthy, color: "var(--color-success)" },
        { label: "Warning", value: statusCounts.warning, color: "var(--color-warning)" },
        { label: "Critical", value: statusCounts.critical, color: "var(--color-critical)" },
        { label: "Offline", value: statusCounts.offline, color: "var(--color-offline)" },
        { label: "Unknown", value: statusCounts.unknown, color: "var(--color-unknown)" },
      ]
    : [];

  const linuxMetricRecords = linuxTelemetryQuery.data?.records ?? [];
  const latestSampleTime = Math.max(
    0,
    ...linuxMetricRecords
      .map((record) => Date.parse(record.collected_at))
      .filter(Number.isFinite),
  );
  const historicalSamples = latestSampleTime > 0 && Date.now() - latestSampleTime > 300_000;
  const failedFeeds = [
    healthQuery.isError ? "API health" : null,
    topologyQuery.isError ? "Kubernetes topology" : null,
    acceleratorQuery.isError || metricQueries.some((query) => query.isError) ? "accelerator metrics" : null,
    incidentsQuery.isError ? "incidents" : null,
    remediationQuery.isError ? "remediation" : null,
    modelsQuery.isError ? "model inventory" : null,
    linuxTelemetryQuery.isError ? "Linux telemetry" : null,
  ].filter((feed): feed is string => feed !== null);
  const truncatedFeeds = [
    linuxTelemetryQuery.data?.pagination.has_more ? "telemetry" : null,
    incidentsQuery.data?.pagination.has_more ? "incidents" : null,
    remediationQuery.data?.pagination.has_more ? "remediation" : null,
    modelsQuery.data?.pagination.has_more ? "models" : null,
    topologyQuery.data?.truncated ? "topology" : null,
  ].filter((feed): feed is string => feed !== null);
  const linuxCpuUtilization = latestMetricAverage(
    linuxMetricRecords,
    "system.cpu.utilization",
  );
  const linuxMemoryUtilization = latestMetricAverage(
    linuxMetricRecords,
    "system.memory.utilization",
  );
  const storageUtilization = latestMetricAverage(
    linuxMetricRecords,
    "system.filesystem.utilization",
  );
  const networkReceiveRate = latestMetricSum(
    linuxMetricRecords,
    "system.network.io.receive.rate",
  );
  const networkTransmitRate = latestMetricSum(
    linuxMetricRecords,
    "system.network.io.transmit.rate",
  );
  const networkSpeed = latestMetricSum(
    linuxMetricRecords,
    "system.network.speed",
  );
  const networkUtilization =
    networkReceiveRate !== null &&
    networkTransmitRate !== null &&
    networkSpeed !== null &&
    networkSpeed > 0
      ? Math.min(
          100,
          ((networkReceiveRate + networkTransmitRate) * 8 / networkSpeed) *
            100,
        )
      : null;

  const cpuUtilization = mean(
    metricQueries.map((query) =>
      numericValue(query.data?.metrics.cpu_percent),
    ),
  );
  const memoryUtilizationPercent = mean(
    metricQueries.map((query) =>
      getMemoryUtilization(query.data?.metrics),
    ),
  );

  const incidents = incidentsQuery.data?.incidents ?? [];
  const activeIncidents = incidents
    .filter((incident) =>
      ACTIVE_INCIDENT_STATUSES.has(incident.status.toLowerCase()),
    )
    .map<DashboardIncident>((incident) => ({
      id: incident.incident_id,
      title: incident.title,
      severity: incidentSeverity(incident.severity),
      status: incident.status,
      resource: incident.service ?? undefined,
      environment: incident.environment ?? undefined,
      startedAt: formatTimestamp(incident.created_at),
    }));
  const recentActivities = [...incidents]
    .sort(
      (left, right) =>
        new Date(right.updated_at).getTime() -
        new Date(left.updated_at).getTime(),
    )
    .map<DashboardActivity>((incident) => ({
      id: incident.incident_id,
      type: "incident",
      title: incident.title,
      description: incident.summary ?? undefined,
      resource: incident.service ?? undefined,
      timestamp: formatTimestamp(incident.updated_at),
      href: ROUTES.incidents.root,
    }));

  const plans = remediationQuery.data?.plans ?? [];
  const pendingApprovals = plans.filter(
    (plan) => plan.status === "pending_approval",
  ).length;
  const executingPlans = plans.filter(
    (plan) => plan.status === "executing",
  ).length;
  const failedPlans = plans.filter(
    (plan) => plan.status === "failed",
  ).length;
  const models = modelsQuery.data?.models ?? [];
  const anomalyModels = models.filter(
    (model) => model.family === "anomaly",
  );
  const rootCauseModels = models.filter(
    (model) => model.family === "incident_root_cause",
  );
  const capacityModels = models.filter(
    (model) => model.family === "capacity_forecasting",
  );
  const registeredModels =
    modelsQuery.data
      ? modelsQuery.data.pagination.total ?? models.length
      : undefined;
  const loadedModels =
    modelsQuery.data
      ? models.filter((model) => model.loaded).length
      : undefined;
  const telemetryUnavailable =
    acceleratorQuery.isError ||
    metricQueries.some((query) => query.isError) ||
    linuxTelemetryQuery.isError;
  const modelStatus: OperationalStatus = modelsQuery.data
    ? modelsQuery.isError
      ? "warning"
      : "healthy"
    : modelsQuery.isError
      ? "critical"
      : "unknown";
  const modelStatusLabel = modelsQuery.data
    ? modelsQuery.isError
      ? "Stale"
      : "Live"
    : modelsQuery.isError
      ? "Unavailable"
      : "Loading";

  const resourceMetrics = [
    {
      id: "cpu",
      type: "cpu" as const,
      label: "CPU",
      value: linuxCpuUtilization ?? cpuUtilization,
      unit: "%",
      status:
        linuxCpuUtilization === null && cpuUtilization === null
          ? "unknown" as const
          : "info" as const,
      description: linuxCpuUtilization === null && cpuUtilization === null
        ? telemetryUnavailable
          ? "CPU telemetry unavailable"
          : "No CPU telemetry reported"
        : linuxCpuUtilization === null
          ? "Mean utilization across available devices"
          : "Latest Linux host CPU utilization",
    },
    {
      id: "memory",
      type: "memory" as const,
      label: "Memory",
      value: linuxMemoryUtilization ?? memoryUtilizationPercent,
      unit: "%",
      status:
        linuxMemoryUtilization === null && memoryUtilizationPercent === null
          ? "unknown" as const
          : "info" as const,
      description:
        linuxMemoryUtilization === null && memoryUtilizationPercent === null
        ? telemetryUnavailable
          ? "Memory telemetry unavailable"
          : "No memory telemetry reported"
        : linuxMemoryUtilization === null
          ? "Mean utilization across available devices"
          : "Latest Linux host memory utilization",
    },
    {
      id: "storage",
      type: "storage" as const,
      label: "Storage",
      value: storageUtilization,
      unit: "%",
      status: storageUtilization === null ? "unknown" as const : "info" as const,
      description: storageUtilization === null
        ? telemetryUnavailable
          ? "Storage telemetry unavailable"
          : "No filesystem utilization reported"
        : "Mean utilization across Linux filesystems",
    },
    {
      id: "network",
      type: "network" as const,
      label: "Network",
      value: networkUtilization,
      unit: "%",
      status: networkUtilization === null ? "unknown" as const : "info" as const,
      description: networkUtilization === null
        ? telemetryUnavailable
          ? "Network telemetry unavailable"
          : "No network throughput or link speed reported"
        : "Latest receive and transmit rate as a share of link speed",
    },
  ];

  async function refreshDashboard() {
    await Promise.all(queries.map((query) => query.refetch()));
    await Promise.all(metricQueries.map((query) => query.refetch()));
  }

  return (
    <ContentArea
      size="wide"
      className="overview-page"
    >

      {/* ===================================================
          Header
          =================================================== */}

      <PageHeader
        eyebrow="Operations"
        title="Infrastructure overview"
        showBreadcrumbs={false}
        status={
          <div className="overview-page__header-status">
            <StatusBadge
              status={headerStatus}
              label={headerStatusLabel}
              size="sm"
            />

            <span>
              {lastUpdated > 0
                ? `Last updated ${new Date(lastUpdated).toLocaleTimeString()}`
                : "Waiting for live data"}
            </span>
          </div>
        }
        actions={
          <>
            <Select
              aria-label="Telemetry time range"
              selectSize="sm"
              value={rangeMinutes}
              onChange={(event) => setRangeMinutes(Number(event.target.value))}
              options={[
                { value: "60", label: "Last hour" },
                { value: "360", label: "Last 6 hours" },
                { value: "1440", label: "Last 24 hours" },
              ]}
            />
            <Button
              variant="secondary"
              size="sm"
              disabled={isRefreshing}
              onClick={() => {
                void refreshDashboard();
              }}
              leftIcon={
                <RefreshCw
                  size={15}
                  strokeWidth={1.8}
                />
              }
            >
              Refresh
            </Button>

            <Link
              to={ROUTES.incidents.root}
            >
              <Button
                variant="primary"
                size="sm"
                leftIcon={
                  <Siren
                    size={15}
                    strokeWidth={1.8}
                  />
                }
              >
                Incidents
              </Button>
            </Link>
          </>
        }
      />

      <div className="overview-page__data-note" role="status">
        <div>
          <strong>Collector telemetry</strong>
          <span>
            {latestSampleTime > 0
              ? `Last collected ${new Date(latestSampleTime).toLocaleString()}`
              : linuxTelemetryQuery.isPending ? "Loading persisted samples" : "No samples in the selected range"}
          </span>
        </div>
        <StatusBadge
          status={linuxTelemetryQuery.isError || historicalSamples ? "warning" : latestSampleTime > 0 ? "healthy" : "unknown"}
          label={linuxTelemetryQuery.isError ? "Feed unavailable" : historicalSamples ? "Historical samples" : latestSampleTime > 0 ? "Recent samples" : "No samples"}
          size="sm"
        />
      </div>
      {failedFeeds.length > 0 && (
        <div className="overview-page__feed-warning" role="status">
          Unavailable or stale feeds: {failedFeeds.join(", ")}. Available data remains visible; missing values are not zero.
        </div>
      )}
      {truncatedFeeds.length > 0 && (
        <p className="overview-page__sample-note">
          Limited feeds: {truncatedFeeds.join(", ")}. Charts and breakdowns describe the returned subset, not the complete inventory.
        </p>
      )}

      {/* ===================================================
          Core Infrastructure Utilization
          =================================================== */}

      <ContentSection
        title="Infrastructure Utilization"
        actions={
          <Link
            to={
              ROUTES.infrastructure.root
            }
            className="overview-page__header-link"
          >
            Infrastructure

            <ChevronRight
              size={13}
              strokeWidth={1.8}
              aria-hidden="true"
            />
          </Link>
        }
      >
        <ResourceSummary
          compact
          metrics={resourceMetrics}
          title=""
          description=""
          loading={
            acceleratorQuery.isPending ||
            metricQueries.some((query) => query.isPending) ||
            linuxTelemetryQuery.isPending
          }
        />
      </ContentSection>

      <OverviewCharts
        records={linuxMetricRecords}
        models={modelsQuery.data?.models}
        incidents={incidentsQuery.data?.incidents}
        plans={remediationQuery.data?.plans}
        telemetryLoading={linuxTelemetryQuery.isPending}
        telemetryError={linuxTelemetryQuery.isError}
        modelError={modelsQuery.isError}
        incidentError={incidentsQuery.isError}
        remediationError={remediationQuery.isError}
      />

      {/* ===================================================
          Resource Status + Operational Summary
          =================================================== */}

      <ContentSection>
        <ContentGrid columns={12}>

          {/* ------------------------------------------------
              Resource Status
              ------------------------------------------------ */}

          <Card className="content-span-7 overview-page__resource-status">
            <CardHeader
              title="Resource Status"
              description="Kubernetes resources grouped by reported state."
              icon={
                <Activity
                  size={16}
                  strokeWidth={1.8}
                />
              }
              action={
                <Link
                  to={
                    ROUTES.infrastructure.resources
                  }
                  className="overview-page__header-link"
                >
                  Resources

                  <ChevronRight
                    size={13}
                    strokeWidth={1.8}
                    aria-hidden="true"
                  />
                </Link>
              }
            />

            <CardContent>
              <DistributionChart
                data={statusData}
                height={280}
                valueLabel="Resources"
                emptyState={
                  <EmptyState
                    title={
                      topologyQuery.isError
                        ? "Resource status unavailable"
                        : topologyQuery.isPending
                          ? "Loading resource status"
                          : "No resource status reported"
                    }
                    description={
                      topologyQuery.isError
                        ? "Kubernetes resource status could not be loaded."
                        : topologyQuery.isPending
                          ? "Loading the latest Kubernetes topology."
                          : "The Kubernetes topology API returned no resources."
                    }
                    compact
                  />
                }
              />
            </CardContent>
          </Card>


          {/* ------------------------------------------------
              Operational Summary
              ------------------------------------------------ */}

          <div className="content-span-5 overview-page__operational-summary">

            <StatusCard
              title="Resources"
              value={
                topologyQuery.data
                  ? topologyNodes.length
                  : "Unavailable"
              }
              label="Kubernetes resources"
              icon={
                <Boxes
                  size={16}
                  strokeWidth={1.8}
                />
              }
              status={
                topologyQuery.data
                  ? topologyQuery.isError
                    ? "warning"
                    : "healthy"
                  : topologyQuery.isError
                    ? "critical"
                    : "unknown"
              }
              statusLabel={
                topologyQuery.data
                  ? topologyQuery.isError
                    ? "Stale"
                    : "Live"
                  : topologyQuery.isError
                    ? "Unavailable"
                    : "Loading"
              }
              loading={topologyQuery.isPending}
              href={
                ROUTES.infrastructure.resources
              }
              linkLabel="Inventory"
            />

            <StatusCard
              title="Incidents"
              value={
                incidentsQuery.data
                  ? activeIncidents.length
                  : "Unavailable"
              }
              label="Active incidents"
              icon={
                <Siren
                  size={16}
                  strokeWidth={1.8}
                />
              }
              status={
                incidentsQuery.data
                  ? incidentsQuery.isError
                    ? "warning"
                    : activeIncidents.length > 0
                      ? "warning"
                      : "healthy"
                  : incidentsQuery.isError
                    ? "critical"
                    : "unknown"
              }
              statusLabel={
                incidentsQuery.data
                  ? incidentsQuery.isError
                    ? "Stale"
                    : "Live"
                  : incidentsQuery.isError
                    ? "Unavailable"
                    : "Loading"
              }
              loading={incidentsQuery.isPending}
              href={
                ROUTES.incidents.root
              }
              linkLabel="Investigate"
            />

            <StatusCard
              title="Anomaly Models"
              value={modelsQuery.data ? anomalyModels.length : "Unavailable"}
              label="Registered models"
              icon={
                <BrainCircuit
                  size={16}
                  strokeWidth={1.8}
                />
              }
              status={modelStatus}
              statusLabel={modelStatusLabel}
              loading={modelsQuery.isPending}
              href={
                ROUTES.models.root
              }
              linkLabel="Inventory"
            />

            <StatusCard
              title="Approvals"
              value={
                remediationQuery.data
                  ? pendingApprovals
                  : "Unavailable"
              }
              label="Pending remediation"
              icon={
                <Wrench
                  size={16}
                  strokeWidth={1.8}
                />
              }
              status={
                remediationQuery.data
                  ? remediationQuery.isError
                    ? "warning"
                    : "healthy"
                  : remediationQuery.isError
                    ? "critical"
                    : "unknown"
              }
              statusLabel={
                remediationQuery.data
                  ? remediationQuery.isError
                    ? "Stale"
                    : "Live"
                  : remediationQuery.isError
                    ? "Unavailable"
                    : "Loading"
              }
              loading={remediationQuery.isPending}
              href={
                ROUTES.remediation.approvals
              }
              linkLabel="Review"
            />

          </div>

        </ContentGrid>
      </ContentSection>


      {/* ===================================================
          Active Operational Conditions
          =================================================== */}

      <ContentSection
        title="Needs Attention"
        description="Active incidents reported by the incidents API."
      >
        <ContentGrid columns={12}>

          <div className="content-span-12">
            <ActiveIncidents
              incidents={activeIncidents}
              totalCount={activeIncidents.length}
              error={
                incidentsQuery.isError && !incidentsQuery.data
                  ? "Unable to load current incident data."
                  : undefined
              }
              loading={incidentsQuery.isPending}
              maxItems={5}
            />
          </div>

        </ContentGrid>
      </ContentSection>


      {/* ===================================================
          Operational Intelligence
          =================================================== */}

      <ContentSection
        title="Operational Intelligence"
        description="Live registered model inventory and the availability of operational feeds."
      >
        <ContentGrid columns={12}>

          <Card className="content-span-4 overview-page__signal-card">
            <CardHeader
              title="Anomaly Models"
              description="Registered anomaly detection models."
              icon={
                <BrainCircuit
                  size={16}
                  strokeWidth={1.8}
                />
              }
            />

            <CardContent>
              <div className="overview-page__signal-value">
                {modelsQuery.data
                  ? anomalyModels.length
                  : modelsQuery.isPending
                    ? "Loading"
                    : "Unavailable"}
              </div>

              <div className="overview-page__signal-label">
                {modelsQuery.data
                  ? `${anomalyModels.filter((model) => model.loaded).length} loaded`
                  : modelsQuery.isPending
                    ? "Loading model inventory"
                    : "Model inventory unavailable"}
              </div>

              <Link
                to={
                  ROUTES.models.root
                }
                className="overview-page__signal-link"
              >
                Model inventory

                <ChevronRight
                  size={13}
                  strokeWidth={1.8}
                  aria-hidden="true"
                />
              </Link>
            </CardContent>
          </Card>


          <Card className="content-span-4 overview-page__signal-card">
            <CardHeader
              title="Root-cause Models"
              description="Registered incident analysis models."
              icon={
                <Sparkles
                  size={16}
                  strokeWidth={1.8}
                />
              }
            />

            <CardContent>
              <div className="overview-page__signal-value">
                {modelsQuery.data
                  ? rootCauseModels.length
                  : modelsQuery.isPending
                    ? "Loading"
                    : "Unavailable"}
              </div>

              <div className="overview-page__signal-label">
                {modelsQuery.data
                  ? `${rootCauseModels.filter((model) => model.loaded).length} loaded`
                  : modelsQuery.isPending
                    ? "Loading model inventory"
                    : "Model inventory unavailable"}
              </div>

              <Link
                to={
                  ROUTES.models.root
                }
                className="overview-page__signal-link"
              >
                Model inventory

                <ChevronRight
                  size={13}
                  strokeWidth={1.8}
                  aria-hidden="true"
                />
              </Link>
            </CardContent>
          </Card>


          <Card className="content-span-4 overview-page__signal-card">
            <CardHeader
              title="Capacity Models"
              description="Registered capacity forecasting models."
              icon={
                <Sparkles
                  size={16}
                  strokeWidth={1.8}
                />
              }
            />

            <CardContent>
              <div className="overview-page__signal-value">
                {modelsQuery.data
                  ? capacityModels.length
                  : modelsQuery.isPending
                    ? "Loading"
                    : "Unavailable"}
              </div>

              <div className="overview-page__signal-label">
                {modelsQuery.data
                  ? `${capacityModels.filter((model) => model.loaded).length} loaded`
                  : modelsQuery.isPending
                    ? "Loading model inventory"
                    : "Model inventory unavailable"}
              </div>

              <Link
                to={
                  ROUTES.models.root
                }
                className="overview-page__signal-link"
              >
                Model inventory

                <ChevronRight
                  size={13}
                  strokeWidth={1.8}
                  aria-hidden="true"
                />
              </Link>
            </CardContent>
          </Card>

        </ContentGrid>
      </ContentSection>


      {/* ===================================================
          Topology + Remediation
          =================================================== */}

      <ContentSection>
        <ContentGrid columns={12}>

          {/* ------------------------------------------------
              Topology
              ------------------------------------------------ */}

          <Card className="content-span-7">
            <CardHeader
              title="Infrastructure Topology"
              description="Infrastructure relationships and resource dependencies."
              icon={
                <Waypoints
                  size={16}
                  strokeWidth={1.8}
                />
              }
              action={
                <Link
                  to={
                    ROUTES.infrastructure.topology
                  }
                  className="overview-page__header-link"
                >
                  Explore

                  <ChevronRight
                    size={13}
                    strokeWidth={1.8}
                    aria-hidden="true"
                  />
                </Link>
              }
            />

            <CardContent>
              {topologyQuery.data ? (
                <div className="overview-page__remediation">
                  <div className="overview-page__remediation-item">
                    <span>Cluster</span>
                    <strong>{topologyQuery.data.cluster_name}</strong>
                  </div>
                  <div className="overview-page__remediation-item">
                    <span>Resources</span>
                    <strong>{topologyNodes.length}</strong>
                  </div>
                  <div className="overview-page__remediation-item">
                    <span>Relationships</span>
                    <strong>{topologyQuery.data.edges.length}</strong>
                  </div>
                  <div className="overview-page__remediation-item">
                    <span>Namespaces / nodes</span>
                    <strong>
                      {topologyQuery.data.summary.namespaces}
                      {" / "}
                      {topologyQuery.data.summary.nodes}
                    </strong>
                  </div>
                  {topologyQuery.data.truncated && (
                    <div className="overview-page__remediation-item">
                      <span>Data note</span>
                      <strong>Topology response truncated</strong>
                    </div>
                  )}
                </div>
              ) : (
                <EmptyState
                  title={
                    topologyQuery.isError
                      ? "Topology unavailable"
                      : "Loading topology"
                  }
                  description={
                    topologyQuery.isError
                      ? "The Kubernetes topology API could not be loaded."
                      : "Loading the latest Kubernetes topology."
                  }
                  icon={
                    <Waypoints
                      size={25}
                      strokeWidth={1.8}
                    />
                  }
                  compact
                />
              )}
            </CardContent>
          </Card>


          {/* ------------------------------------------------
              Remediation
              ------------------------------------------------ */}

          <Card className="content-span-5">
            <CardHeader
              title="Remediation"
              description="Recommendations, approvals, and execution state."
              icon={
                <Wrench
                  size={16}
                  strokeWidth={1.8}
                />
              }
              action={
                <Link
                  to={
                    ROUTES.remediation.recommendations
                  }
                  className="overview-page__header-link"
                >
                  Review

                  <ChevronRight
                    size={13}
                    strokeWidth={1.8}
                    aria-hidden="true"
                  />
                </Link>
              }
            />

            <CardContent>
              <div className="overview-page__remediation">
                <div className="overview-page__remediation-item">
                  <span>
                    Plans
                  </span>

                  <strong>
                    {remediationQuery.data
                      ? remediationQuery.data.pagination.total ??
                        plans.length
                      : "Unavailable"}
                  </strong>
                </div>

                <div className="overview-page__remediation-item">
                  <span>
                    Awaiting approval
                  </span>

                  <strong>
                    {remediationQuery.data
                      ? pendingApprovals
                      : "Unavailable"}
                  </strong>
                </div>

                <div className="overview-page__remediation-item">
                  <span>
                    Executing
                  </span>

                  <strong>
                    {remediationQuery.data
                      ? executingPlans
                      : "Unavailable"}
                  </strong>
                </div>

                <div className="overview-page__remediation-item">
                  <span>
                    Failed
                  </span>

                  <strong>
                    {remediationQuery.data
                      ? failedPlans
                      : "Unavailable"}
                  </strong>
                </div>
              </div>
            </CardContent>
          </Card>

        </ContentGrid>
      </ContentSection>


      {/* ===================================================
          Platform State
          =================================================== */}

      <ContentSection
        title="Platform State"
        description="Live health components and model and accelerator inventory."
      >
        <div className="overview-page__platform-grid">

          <div className="overview-page__platform-item">
            <span>
              API Components
            </span>

            <strong>
              {healthQuery.data
                ? healthQuery.data.components.length
                : healthQuery.isPending
                  ? "Loading"
                  : "Unavailable"}
            </strong>
          </div>

          <div className="overview-page__platform-item">
            <span>
              Registered Models
            </span>

            <strong>
              {registeredModels ??
                (modelsQuery.isPending ? "Loading" : "Unavailable")}
            </strong>
          </div>

          <div className="overview-page__platform-item">
            <span>
              Loaded Models
            </span>

            <strong>
              {loadedModels ??
                (modelsQuery.isPending ? "Loading" : "Unavailable")}
            </strong>
          </div>

          <div className="overview-page__platform-item">
            <span>
              Accelerator Devices
            </span>

            <strong>
              {acceleratorQuery.data?.device_count ??
                (acceleratorQuery.isPending ? "Loading" : "Unavailable")}
            </strong>
          </div>

          <div className="overview-page__platform-item">
            <span>
              API
            </span>

            <StatusBadge
              status={
                healthQuery.data
                  ? healthQuery.isError
                    ? "warning"
                    : mapHealthStatus(healthQuery.data.status)
                  : healthQuery.isError
                    ? "critical"
                    : "unknown"
              }
              label={
                healthQuery.data
                  ? healthQuery.isError
                    ? "Stale"
                    : healthQuery.data.status
                  : healthQuery.isError
                    ? "Unavailable"
                    : "Loading"
              }
              size="sm"
            />
          </div>

        </div>
      </ContentSection>


      {/* ===================================================
          Recent Activity
          =================================================== */}

      <ContentSection>
        <RecentActivity
          activities={recentActivities}
          error={
            incidentsQuery.isError && !incidentsQuery.data
              ? "Unable to load recent incident activity."
              : undefined
          }
          loading={incidentsQuery.isPending}
          maxItems={8}
        />
      </ContentSection>

    </ContentArea>
  );
}


export default OverviewPage;
