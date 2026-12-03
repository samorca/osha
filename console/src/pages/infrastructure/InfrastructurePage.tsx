import {
  Activity,
  Boxes,
  ChevronRight,
  Cloud,
  Cpu,
  Database,
  HardDrive,
  Network,
  Orbit,
  RefreshCw,
  Server,
  Terminal,
  Waypoints,
} from "lucide-react";

import {
  Link,
} from "react-router-dom";

import {
  useQuery,
} from "@tanstack/react-query";

import {
  useMemo,
} from "react";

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
import Alert from "@/components/ui/Alert";

import Card, {
  CardContent,
  CardHeader,
} from "@/components/ui/Card";

import EmptyState from "@/components/ui/EmptyState";

import StatusBadge from "@/components/ui/StatusBadge";
import type {
  OperationalStatus,
} from "@/components/ui/StatusBadge";

import InfrastructureNavigation from "@/features/infrastructure/components/InfrastructureNavigation";

import ResourceHealth from "@/features/infrastructure/components/ResourceHealth";

import StatusCard from "@/features/dashboard/components/StatusCard";

import {
  getAccelerators,
  getKubernetesTopology,
  getTelemetryMetrics,
} from "@/services/api/endpoints";

import type {
  KubernetesTopologyNode,
} from "@/types/api";

import "./InfrastructurePage.css";


/* =========================================================
   OSHA Console
   Infrastructure Overview
   ========================================================= */


/* =========================================================
   Infrastructure Domains
   ========================================================= */

const INFRASTRUCTURE_DOMAINS = [
  {
    id: "kubernetes",

    title: "Kubernetes",

    description:
      "Cluster resources and workloads.",

    path:
      ROUTES.infrastructure.kubernetes,

    icon: Orbit,

  },

  {
    id: "linux",

    title: "Linux",

    description:
      "Hosts, services, and system telemetry.",

    path:
      ROUTES.infrastructure.linux,

    icon: Terminal,

  },

  {
    id: "cloud",

    title: "Cloud",

    description:
      "Cloud providers and resources.",

    path:
      ROUTES.infrastructure.cloud,

    icon: Cloud,

  },

  {
    id: "storage",

    title: "Storage",

    description:
      "Capacity, devices, and performance.",

    path:
      ROUTES.infrastructure.storage,

    icon: HardDrive,

  },

  {
    id: "databases",

    title: "Databases",

    description:
      "Database instances and health.",

    path:
      ROUTES.infrastructure.databases,

    icon: Database,

  },

  {
    id: "accelerators",

    title: "Accelerators",

    description:
      "CPU and GPU inventory and metrics.",

    path:
      ROUTES.infrastructure.accelerators,

    icon: Cpu,

  },
];

const TOPOLOGY_STATUS_PRIORITY: Partial<
  Record<KubernetesTopologyNode["status"], number>
> = {
  critical: 0,
  warning: 1,
  offline: 2,
};


function getTopologyCounts(
  nodes: KubernetesTopologyNode[],
) {
  return nodes.reduce(
    (counts, node) => {
      counts[node.status] += 1;
      return counts;
    },
    {
      total: nodes.length,
      healthy: 0,
      warning: 0,
      critical: 0,
      offline: 0,
      unknown: 0,
    },
  );
}


function topologyStatus(
  counts?: ReturnType<typeof getTopologyCounts>,
): OperationalStatus {
  if (!counts || counts.total === 0) {
    return "unknown";
  }

  if (counts.critical > 0) {
    return "critical";
  }

  if (counts.warning > 0) {
    return "warning";
  }

  if (counts.offline > 0) {
    return "offline";
  }

  return counts.unknown > 0
    ? "warning"
    : "healthy";
}

function inventoryConnectionLabel(
  loaded: boolean,
  isError: boolean,
): string {
  if (loaded) {
    return isError ? "Stale" : "Live";
  }

  return isError ? "Unavailable" : "Loading";
}


function acceleratorQueryLabel(
  deviceCount?: number,
  isError = false,
): string {
  if (deviceCount !== undefined) {
    return isError
      ? "Stale"
      : deviceCount > 0
        ? "Live"
        : "No devices";
  }

  return isError ? "Unavailable" : "Loading";
}


/* =========================================================
   InfrastructurePage
   ========================================================= */

export function InfrastructurePage() {
  const topologyQuery = useQuery({
    queryKey: ["kubernetes", "topology", "all"],
    queryFn: () => getKubernetesTopology(),
    refetchInterval: 30_000,
    retry: 1,
  });

  const acceleratorsQuery = useQuery({
    queryKey: ["dashboard", "accelerators"],
    queryFn: getAccelerators,
    refetchInterval: 30_000,
    retry: 1,
  });
  const linuxQuery = useQuery({
    queryKey: ["infrastructure", "linux-hosts"],
    queryFn: () => getTelemetryMetrics({ source: "linux", rangeMinutes: 60 }),
    refetchInterval: 30_000,
    retry: 1,
  });

  const topologyCounts = useMemo(
    () =>
      topologyQuery.data
        ? getTopologyCounts(topologyQuery.data.nodes)
        : undefined,
    [topologyQuery.data],
  );

  const attentionNodes = useMemo(
    () =>
      (topologyQuery.data?.nodes ?? [])
        .filter((node) =>
          ["warning", "critical", "offline"].includes(node.status),
        )
        .sort((left, right) => {
          return (
            (TOPOLOGY_STATUS_PRIORITY[left.status] ?? 3) -
            (TOPOLOGY_STATUS_PRIORITY[right.status] ?? 3)
          );
        }),
    [topologyQuery.data],
  );

  const acceleratorDevices =
    acceleratorsQuery.data?.devices ?? [];
  const hasAcceleratorAttention =
    acceleratorDevices.some(
      (device) => !device.available || device.degraded,
    );
  const acceleratorStatus: OperationalStatus =
    !acceleratorsQuery.data
      ? acceleratorsQuery.isError
        ? "critical"
        : "unknown"
      : acceleratorsQuery.data.device_count === 0
        ? "unknown"
        : hasAcceleratorAttention
          ? "warning"
          : "healthy";

  const topologyLoaded =
    topologyQuery.data !== undefined;
  const acceleratorsLoaded =
    acceleratorsQuery.data !== undefined;
  const linuxLoaded = linuxQuery.data !== undefined;
  const connectedInventories =
    Number(topologyLoaded) +
    Number(acceleratorsLoaded) +
    Number(linuxLoaded);
  const anyInventoryError =
    topologyQuery.isError ||
    acceleratorsQuery.isError ||
    linuxQuery.isError;
  const allInventoriesLoaded =
    topologyLoaded &&
    acceleratorsLoaded &&
    linuxLoaded &&
    !anyInventoryError;

  const refresh = () => {
    void Promise.all([
      topologyQuery.refetch(),
      acceleratorsQuery.refetch(),
      linuxQuery.refetch(),
    ]);
  };

  const statusData = topologyCounts
    ? [
        {
          label: "Healthy",
          value: topologyCounts.healthy,
          color: "var(--color-success)",
        },
        {
          label: "Warning",
          value: topologyCounts.warning,
          color: "var(--color-warning)",
        },
        {
          label: "Critical",
          value: topologyCounts.critical,
          color: "var(--color-critical)",
        },
        {
          label: "Offline",
          value: topologyCounts.offline,
          color: "var(--color-offline)",
        },
        {
          label: "Unknown",
          value: topologyCounts.unknown,
          color: "var(--color-unknown)",
        },
      ]
    : [];

  return (
    <ContentArea
      size="wide"
      className="infrastructure-page"
    >

      {/* ===================================================
          Header
          =================================================== */}

      <PageHeader
        eyebrow="Operations"
        title="Infrastructure"
        description="Live infrastructure inventory and health."
        status={
          <StatusBadge
            status={
              allInventoriesLoaded
                ? "healthy"
                : connectedInventories > 0
                  ? "warning"
                  : anyInventoryError
                    ? "critical"
                    : "unknown"
            }
            label={
              allInventoriesLoaded
                ? "Live data"
                : connectedInventories > 0
                  ? "Partial data"
                  : anyInventoryError
                    ? "API unavailable"
                    : "Connecting"
            }
            size="sm"
          />
        }
        actions={
          <>
            <Button
              variant="secondary"
              size="sm"
              disabled={
                topologyQuery.isFetching ||
                acceleratorsQuery.isFetching ||
                linuxQuery.isFetching
              }
              leftIcon={
                <RefreshCw
                  size={15}
                  strokeWidth={1.8}
                />
              }
              onClick={refresh}
            >
              Refresh
            </Button>

            <Link
              to={
                ROUTES.infrastructure.topology
              }
            >
              <Button
                variant="primary"
                size="sm"
                leftIcon={
                  <Waypoints
                    size={15}
                    strokeWidth={1.8}
                  />
                }
              >
                Open Topology
              </Button>
            </Link>
          </>
        }
      />


      {/* ===================================================
          Workspace Navigation
          =================================================== */}

      <InfrastructureNavigation />

      {linuxQuery.isError && (
        <Alert variant="critical" title="Linux telemetry unavailable">
          Linux host counts could not be retrieved.
        </Alert>
      )}

      {topologyQuery.isError && (
        <Alert
          variant="critical"
          title="Kubernetes inventory unavailable"
        >
          {topologyQuery.error instanceof Error
            ? topologyQuery.error.message
            : "The Console could not load Kubernetes inventory."}
        </Alert>
      )}

      {acceleratorsQuery.isError && (
        <Alert
          variant="critical"
          title="Accelerator inventory unavailable"
        >
          {acceleratorsQuery.error instanceof Error
            ? acceleratorsQuery.error.message
            : "The Console could not load accelerator inventory."}
        </Alert>
      )}

      {topologyQuery.data?.truncated && (
        <Alert
          variant="warning"
          title="Kubernetes inventory is truncated"
        >
          Counts reflect the resources returned by the API limit.
        </Alert>
      )}


      {/* ===================================================
          Operational Summary
          =================================================== */}

      <ContentSection
        title="Operational Summary"
        description="Current infrastructure inventory, health, discovery, and topology state."
      >
        <ContentGrid columns={4}>
          <StatusCard
            title="Resources"
            value={
              topologyCounts
                ? topologyCounts.total
                : "--"
            }
            label="Kubernetes resources"
            icon={
              <Boxes
                size={16}
                strokeWidth={1.8}
              />
            }
            status={
              topologyCounts
                ? topologyStatus(topologyCounts)
                : "unknown"
            }
            statusLabel={
              topologyLoaded
                ? "Live"
                : "Unavailable"
            }
            loading={topologyQuery.isLoading}
            href={
              ROUTES.infrastructure.resources
            }
            linkLabel="View resources"
          />

          <StatusCard
            title="Healthy"
            value={
              topologyCounts
                ? topologyCounts.healthy
                : "--"
            }
            label="Kubernetes resources"
            icon={
              <Activity
                size={16}
                strokeWidth={1.8}
              />
            }
            status={
              topologyCounts
                ? topologyStatus(topologyCounts)
                : "unknown"
            }
            statusLabel={
              topologyLoaded
                ? "Live"
                : "Unavailable"
            }
            loading={topologyQuery.isLoading}
          />

          <StatusCard
            title="Attention"
            value={
              topologyCounts
                ? topologyCounts.warning +
                  topologyCounts.critical +
                  topologyCounts.offline
                : "--"
            }
            label="Warnings, critical, or offline"
            icon={
              <Server
                size={16}
                strokeWidth={1.8}
              />
            }
            status={
              topologyCounts
                ? topologyCounts.warning +
                    topologyCounts.critical +
                    topologyCounts.offline >
                  0
                  ? "warning"
                  : "healthy"
                : "unknown"
            }
            statusLabel={
              topologyLoaded
                ? "Live"
                : "Unavailable"
            }
            loading={topologyQuery.isLoading}
            href={
              ROUTES.infrastructure.resources
            }
            linkLabel="Investigate"
          />

          <StatusCard
            title="Relationships"
            value={
              topologyQuery.data?.edges.length ?? "--"
            }
            label="Kubernetes relationships"
            icon={
              <Waypoints
                size={16}
                strokeWidth={1.8}
              />
            }
            status={
              topologyLoaded
                ? "healthy"
                : "unknown"
            }
            statusLabel={
              topologyLoaded
                ? "Live"
                : "Unavailable"
            }
            loading={topologyQuery.isLoading}
            href={
              ROUTES.infrastructure.topology
            }
            linkLabel="Open topology"
          />
        </ContentGrid>
      </ContentSection>


      {/* ===================================================
          Health
          =================================================== */}

      <ContentSection>
        <ContentGrid columns={12}>

          <div className="content-span-7">
            <ResourceHealth
              title="Infrastructure Health"
              description="Live Kubernetes resource health."
              counts={topologyCounts}
              overallStatus={topologyStatus(topologyCounts)}
              loading={topologyQuery.isLoading}
              showDistribution={false}
            />
          </div>


          <Card className="content-span-5 infrastructure-page__attention">
            <CardHeader
              title="Needs Attention"
              description="Kubernetes resources requiring review."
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
                  className="infrastructure-page__header-link"
                >
                  Investigate

                  <ChevronRight
                    size={13}
                    strokeWidth={1.8}
                    aria-hidden="true"
                  />
                </Link>
              }
            />

            <CardContent>
              {topologyQuery.isLoading ? (
                <EmptyState
                  title="Loading inventory"
                  description="Checking Kubernetes resource health."
                  compact
                />
              ) : topologyQuery.isError ? (
                <EmptyState
                  title="Health data unavailable"
                  description="Kubernetes inventory could not be loaded."
                  compact
                />
              ) : attentionNodes.length === 0 ? (
                <EmptyState
                  title="No resources need attention"
                  description="No Kubernetes warnings or outages reported."
                  compact
                />
              ) : (
                <div className="infrastructure-page__attention-list">
                  {attentionNodes.slice(0, 5).map((node) => (
                    <div
                      key={node.id}
                      className="infrastructure-page__attention-item"
                    >
                      <div>
                        <strong>{node.label}</strong>
                        <span>{node.resource_type}</span>
                      </div>
                      <StatusBadge
                        status={node.status}
                        size="sm"
                      />
                    </div>
                  ))}
                  {attentionNodes.length > 5 && (
                    <span className="infrastructure-page__attention-more">
                      +{attentionNodes.length - 5} more
                    </span>
                  )}
                </div>
              )}
            </CardContent>
          </Card>

        </ContentGrid>
      </ContentSection>


      {/* ===================================================
          Infrastructure Domains
          =================================================== */}

      <ContentSection
        title="Infrastructure Domains"
        description="Operational state by infrastructure technology and resource domain."
      >
        <div className="infrastructure-page__domains">
          {INFRASTRUCTURE_DOMAINS.map(
            (domain) => {
              const Icon =
                domain.icon;
              const domainState =
                domain.id === "kubernetes"
                  ? {
                      status: topologyLoaded
                        ? topologyStatus(topologyCounts)
                        : topologyQuery.isError
                          ? "critical" as const
                          : "unknown" as const,
                      label: topologyLoaded
                        ? "Live"
                        : topologyQuery.isError
                          ? "Unavailable"
                          : "Loading",
                      count: topologyQuery.data?.nodes.length ?? null,
                    }
                  : domain.id === "accelerators"
                    ? {
                        status: acceleratorStatus,
                        label: acceleratorQueryLabel(
                          acceleratorsQuery.data?.device_count,
                          acceleratorsQuery.isError,
                        ),
                        count: acceleratorsQuery.data?.device_count ?? null,
                      }
                    : domain.id === "linux"
                      ? {
                          status: linuxQuery.isError ? "critical" as const : "unknown" as const,
                          label: linuxQuery.isError ? "Unavailable" : linuxQuery.isPending ? "Loading" : "Last hour",
                          count: linuxQuery.data?.resources.length ?? null,
                        }
                    : {
                        status: "unknown" as const,
                        label: "No API",
                        count: null,
                      };

              return (
                <Link
                  key={domain.id}
                  to={domain.path}
                  className="infrastructure-domain"
                >
                  <div className="infrastructure-domain__header">
                    <div className="infrastructure-domain__icon">
                      <Icon
                        size={19}
                        strokeWidth={1.8}
                        aria-hidden="true"
                      />
                    </div>

                    <StatusBadge
                      status={domainState.status}
                      label={domainState.label}
                      size="sm"
                      showDot
                    />
                  </div>

                  <div className="infrastructure-domain__body">
                    <div className="infrastructure-domain__heading">
                      <h3>
                        {domain.title}
                      </h3>

                      <ChevronRight
                        className="infrastructure-domain__chevron"
                        size={16}
                        strokeWidth={1.8}
                        aria-hidden="true"
                      />
                    </div>

                  </div>

                  <div className="infrastructure-domain__footer">
                    <span>
                      {domain.id === "accelerators"
                        ? "Devices"
                        : domain.id === "linux"
                          ? "Reporting hosts"
                        : "Resources"}
                    </span>

                    <strong>
                      {domainState.count ?? "--"}
                    </strong>
                  </div>
                </Link>
              );
            },
          )}
        </div>
      </ContentSection>


      {/* ===================================================
          Status Distribution
          =================================================== */}

      <ContentSection>
        <ContentGrid columns={12}>
          <Card className="content-span-7">
            <CardHeader
              title="Kubernetes Status"
              description="Resources grouped by reported state."
              icon={
                <Network
                  size={16}
                  strokeWidth={1.8}
                />
              }
            />

            <CardContent>
              <DistributionChart
                data={statusData}
                height={280}
                valueLabel="Resources"
                emptyState={
                  <EmptyState
                    title="No status data"
                    description="Kubernetes resource status is unavailable."
                    compact
                  />
                }
              />
            </CardContent>
          </Card>


          <Card className="content-span-5">
            <CardHeader
              title="Live Inventory"
              description="Connected inventory endpoints."
              icon={
                <Server
                  size={16}
                  strokeWidth={1.8}
                />
              }
            />

            <CardContent>
              <div className="infrastructure-page__coverage">
                <div className="infrastructure-page__coverage-metric">
                  <span>
                    Kubernetes API
                  </span>

                  <strong>
                    {inventoryConnectionLabel(
                      topologyLoaded,
                      topologyQuery.isError,
                    )}
                  </strong>
                </div>

                <div className="infrastructure-page__coverage-metric">
                  <span>
                    Accelerator API
                  </span>

                  <strong>
                    {inventoryConnectionLabel(
                      acceleratorsLoaded,
                      acceleratorsQuery.isError,
                    )}
                  </strong>
                </div>

                <div className="infrastructure-page__coverage-metric">
                  <span>
                    Kubernetes resources
                  </span>

                  <strong>
                    {topologyCounts?.total ?? "--"}
                  </strong>
                </div>

                <div className="infrastructure-page__coverage-metric">
                  <span>
                    Accelerator devices
                  </span>

                  <strong>
                    {acceleratorsQuery.data?.device_count ?? "--"}
                  </strong>
                </div>
              </div>

              <div className="infrastructure-page__coverage-note">
                Linux counts show hosts with metric samples in the last hour.
                Cloud, storage, and database inventory APIs are unavailable.
              </div>
            </CardContent>
          </Card>
        </ContentGrid>
      </ContentSection>


      {/* ===================================================
          Topology
          =================================================== */}

      <ContentSection
        title="Infrastructure Topology"
        description="Infrastructure relationships and dependencies across discovered resources."
        actions={
          <Link
            to={
              ROUTES.infrastructure.topology
            }
          >
            <Button
              variant="secondary"
              size="sm"
              rightIcon={
                <ChevronRight
                  size={14}
                  strokeWidth={1.8}
                />
              }
            >
              Explore Topology
            </Button>
          </Link>
        }
      >
        <Card className="infrastructure-page__topology">
          <CardContent>
            {topologyQuery.data ? (
              <div className="infrastructure-page__topology-preview">
                <div>
                  <span>Cluster</span>
                  <strong>{topologyQuery.data.cluster_name}</strong>
                </div>
                <div className="infrastructure-page__coverage">
                  <div className="infrastructure-page__coverage-metric">
                    <span>Resources</span>
                    <strong>{topologyQuery.data.nodes.length}</strong>
                  </div>
                  <div className="infrastructure-page__coverage-metric">
                    <span>Relationships</span>
                    <strong>{topologyQuery.data.edges.length}</strong>
                  </div>
                  <div className="infrastructure-page__coverage-metric">
                    <span>Namespaces</span>
                    <strong>{topologyQuery.data.summary.namespaces}</strong>
                  </div>
                  <div className="infrastructure-page__coverage-metric">
                    <span>Nodes</span>
                    <strong>{topologyQuery.data.summary.nodes}</strong>
                  </div>
                </div>
              </div>
            ) : (
              <EmptyState
                title="Topology unavailable"
                description="Kubernetes topology could not be loaded."
                icon={
                  <Waypoints
                    size={28}
                    strokeWidth={1.8}
                  />
                }
                size="lg"
              />
            )}
          </CardContent>
        </Card>
      </ContentSection>


      {/* ===================================================
          Resource Inventory
          =================================================== */}

      <ContentSection
        title="Resource Inventory"
        description="Entry points for infrastructure investigation."
      >
        <div className="infrastructure-page__quick-actions">

          <Link
            to={
              ROUTES.infrastructure.resources
            }
            className="infrastructure-page__quick-action"
          >
            <Boxes
              size={19}
              strokeWidth={1.8}
              aria-hidden="true"
            />

            <div>
              <strong>
                Browse Resources
              </strong>

              <span>
                Search and filter the complete infrastructure inventory.
              </span>
            </div>

            <ChevronRight
              size={16}
              strokeWidth={1.8}
              aria-hidden="true"
            />
          </Link>


          <Link
            to={
              ROUTES.infrastructure.topology
            }
            className="infrastructure-page__quick-action"
          >
            <Waypoints
              size={19}
              strokeWidth={1.8}
              aria-hidden="true"
            />

            <div>
              <strong>
                Explore Relationships
              </strong>

              <span>
                Investigate dependencies and resource topology.
              </span>
            </div>

            <ChevronRight
              size={16}
              strokeWidth={1.8}
              aria-hidden="true"
            />
          </Link>


          <Link
            to={
              ROUTES.sources.root
            }
            className="infrastructure-page__quick-action"
          >
            <Server
              size={19}
              strokeWidth={1.8}
              aria-hidden="true"
            />

            <div>
              <strong>
                Data Sources
              </strong>

              <span>
                Review collectors and connected infrastructure sources.
              </span>
            </div>

            <ChevronRight
              size={16}
              strokeWidth={1.8}
              aria-hidden="true"
            />
          </Link>

        </div>
      </ContentSection>

    </ContentArea>
  );
}


export default InfrastructurePage;
