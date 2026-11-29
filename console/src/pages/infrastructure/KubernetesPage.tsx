import {
  Box,
  Boxes,
  RefreshCw,
  Server,
} from "lucide-react";

import {
  useMemo,
  useState,
} from "react";

import {
  useQuery,
} from "@tanstack/react-query";

import {
  ContentArea,
  ContentGrid,
  ContentSection,
} from "@/components/layout/ContentArea";

import DetailDrawer from "@/components/layout/DetailDrawer";
import PageHeader from "@/components/layout/PageHeader";

import Alert from "@/components/ui/Alert";
import Button from "@/components/ui/Button";
import EmptyState from "@/components/ui/EmptyState";
import Select from "@/components/ui/Select";
import StatusBadge, {
  normalizeOperationalStatus,
} from "@/components/ui/StatusBadge";

import type {
  OperationalStatus,
} from "@/components/ui/StatusBadge";

import InfrastructureNavigation from "@/features/infrastructure/components/InfrastructureNavigation";

import ClusterHealth from "@/features/infrastructure/kubernetes/components/ClusterHealth";

import type {
  KubernetesClusterSummary,
} from "@/features/infrastructure/kubernetes/components/ClusterHealth";

import NodeTable from "@/features/infrastructure/kubernetes/components/NodeTable";

import PodTable from "@/features/infrastructure/kubernetes/components/PodTable";

import WorkloadStatus from "@/features/infrastructure/kubernetes/components/WorkloadStatus";

import type {
  KubernetesNode,
} from "@/features/infrastructure/kubernetes/components/NodeTable";

import type {
  KubernetesPod,
} from "@/features/infrastructure/kubernetes/components/PodTable";

import type {
  KubernetesWorkloadSummary,
} from "@/features/infrastructure/kubernetes/components/WorkloadStatus";

import {
  getKubernetesTopology,
} from "@/services/api/endpoints";

import type {
  KubernetesTopologyNode,
} from "@/types/api";

import "./KubernetesPage.css";


/* =========================================================
   OSHA Console
   Kubernetes Workspace
   ========================================================= */


const STATUS_OPTIONS = [
  {
    value: "all",
    label: "All statuses",
  },

  {
    value: "healthy",
    label: "Healthy",
  },

  {
    value: "warning",
    label: "Warning",
  },

  {
    value: "critical",
    label: "Critical",
  },

  {
    value: "offline",
    label: "Offline",
  },

  {
    value: "unknown",
    label: "Unknown",
  },
];


function countStatus(
  resources: KubernetesTopologyNode[],
  statuses: OperationalStatus[],
): number {
  return resources.filter((resource) =>
    statuses.includes(
      normalizeOperationalStatus(resource.status),
    ),
  ).length;
}


function aggregateStatus(
  resources: KubernetesTopologyNode[],
): OperationalStatus {
  if (resources.length === 0) {
    return "unknown";
  }

  const statuses = resources.map((resource) =>
    normalizeOperationalStatus(resource.status),
  );

  if (statuses.includes("critical") || statuses.includes("failed")) {
    return "critical";
  }

  if (statuses.includes("offline")) {
    return "offline";
  }

  if (statuses.includes("warning") || statuses.includes("degraded")) {
    return "warning";
  }

  if (statuses.includes("unknown")) {
    return "unknown";
  }

  return "healthy";
}


/* =========================================================
   KubernetesPage
   ========================================================= */

export function KubernetesPage() {
  const topologyQuery = useQuery({
    queryKey: ["kubernetes", "topology", "all"],
    queryFn: () => getKubernetesTopology(),
    refetchInterval: 30_000,
    retry: 1,
  });

  const [
    clusterFilter,
    setClusterFilter,
  ] = useState("all");

  const [
    namespaceFilter,
    setNamespaceFilter,
  ] = useState("all");

  const [
    statusFilter,
    setStatusFilter,
  ] = useState("all");

  const [
    selectedNode,
    setSelectedNode,
  ] = useState<KubernetesNode | null>(
    null,
  );

  const [
    selectedPod,
    setSelectedPod,
  ] = useState<KubernetesPod | null>(
    null,
  );

  const inventory = topologyQuery.data;
  const resourceNodes = inventory?.nodes ?? [];
  const nodeResources = useMemo(
    () => resourceNodes.filter((resource) => resource.resource_type === "node"),
    [resourceNodes],
  );
  const podResources = useMemo(
    () => resourceNodes.filter((resource) => resource.resource_type === "pod"),
    [resourceNodes],
  );
  const deploymentResources = useMemo(
    () =>
      resourceNodes.filter(
        (resource) => resource.resource_type === "deployment",
      ),
    [resourceNodes],
  );

  const nodes = useMemo<KubernetesNode[]>(
    () =>
      nodeResources.map((node) => ({
        id: node.id,
        name: node.label,
        operationalStatus: normalizeOperationalStatus(node.status),
      })),
    [nodeResources],
  );

  const pods = useMemo<KubernetesPod[]>(
    () =>
      podResources.map((pod) => ({
        id: pod.id,
        name: pod.label,
        namespace: pod.namespace ?? undefined,
        operationalStatus: normalizeOperationalStatus(pod.status),
        nodeName:
          pod.subtitle === "Unscheduled"
            ? "Unscheduled"
            : pod.subtitle ?? undefined,
      })),
    [podResources],
  );

  const clusterSummary = useMemo<KubernetesClusterSummary | undefined>(() => {
    if (!inventory) {
      return undefined;
    }

    const complete = !inventory.truncated;

    return {
      name: inventory.cluster_name,
      status: inventory.truncated
        ? "unknown"
        : aggregateStatus([
            ...nodeResources,
            ...podResources,
            ...deploymentResources,
          ]),
      nodes: inventory.summary.nodes,
      readyNodes: complete
        ? countStatus(nodeResources, ["healthy"])
        : null,
      workloads: inventory.summary.deployments,
      healthyWorkloads: complete
        ? countStatus(deploymentResources, ["healthy"])
        : null,
      pods: inventory.summary.pods,
      healthyPods: complete
        ? countStatus(podResources, ["healthy"])
        : null,
      cpuPercent: null,
      memoryPercent: null,
    };
  }, [deploymentResources, inventory, nodeResources, podResources]);

  const workloadSummary = useMemo<KubernetesWorkloadSummary | undefined>(() => {
    if (!inventory) {
      return undefined;
    }

    const complete = !inventory.truncated;
    const healthy = complete
      ? countStatus(deploymentResources, ["healthy"])
      : null;
    const degraded = complete
      ? countStatus(deploymentResources, ["warning", "degraded"])
      : null;
    const unavailable = complete
      ? countStatus(deploymentResources, ["critical", "failed", "offline"])
      : null;

    return {
      total: inventory.summary.deployments,
      healthy,
      degraded,
      unavailable,
      updating: null,
      status: complete
        ? aggregateStatus(deploymentResources)
        : "unknown",
      types: [
        {
          type: "deployment",
          total: inventory.summary.deployments,
          healthy,
          degraded,
          unavailable,
        },
      ],
    };
  }, [deploymentResources, inventory]);

  const clusterOptions = useMemo(
    () => [
      { value: "all", label: "All clusters" },
      ...(inventory
        ? [{ value: inventory.cluster_name, label: inventory.cluster_name }]
        : []),
    ],
    [inventory],
  );

  const namespaceOptions = useMemo(
    () => [
      { value: "all", label: "All namespaces" },
      ...(inventory?.available_namespaces ?? []).map((namespace) => ({
        value: namespace,
        label: namespace,
      })),
    ],
    [inventory],
  );

  const status: OperationalStatus = topologyQuery.isError
    ? "critical"
    : inventory
      ? "healthy"
      : "unknown";

  const refresh = () => {
    void topologyQuery.refetch();
  };


  /* -------------------------------------------------------
     Filters
     ------------------------------------------------------- */

  const matchesCluster =
    clusterFilter === "all" ||
    inventory?.cluster_name.toLowerCase() ===
      clusterFilter.toLowerCase();

  const visibleNodes = nodes.filter((node) =>
    matchesCluster &&
    (
      statusFilter === "all" ||
      normalizeOperationalStatus(node.operationalStatus) === statusFilter
    ),
  );

  const visiblePods = pods.filter((pod) => {
    const matchesNamespace =
      namespaceFilter === "all" ||
      pod.namespace?.toLowerCase() === namespaceFilter.toLowerCase();
    const matchesStatus =
      statusFilter === "all" ||
      normalizeOperationalStatus(pod.operationalStatus) === statusFilter;

    return matchesCluster && matchesNamespace && matchesStatus;
  });


  /* -------------------------------------------------------
     Selected Detail
     ------------------------------------------------------- */

  const drawerOpen =
    selectedNode !== null ||
    selectedPod !== null;


  function closeDrawer() {
    setSelectedNode(null);
    setSelectedPod(null);
  }


  /* -------------------------------------------------------
     Render
     ------------------------------------------------------- */

  return (
    <ContentArea
      size="wide"
      className="kubernetes-page"
    >

      {/* ===================================================
          Header
          =================================================== */}

      <PageHeader
        eyebrow="Infrastructure"
        title="Kubernetes"
        description="Inspect clusters, nodes, workloads, pods, resource utilization, and Kubernetes operational health."
        status={
          <StatusBadge
            status={status}
            label={
              topologyQuery.isError
                ? "Kubernetes API unavailable"
                : inventory
                  ? "Live cluster data"
                  : "Connecting to cluster"
            }
            size="sm"
          />
        }
        actions={
          <Button
            variant="secondary"
            size="sm"
            onClick={refresh}
            loading={topologyQuery.isFetching}
            leftIcon={
              <RefreshCw
                size={15}
                strokeWidth={1.8}
              />
            }
          >
            Refresh
          </Button>
        }
      />


      {/* ===================================================
          Infrastructure Navigation
          =================================================== */}

      <InfrastructureNavigation />


      {/* ===================================================
          Filters
          =================================================== */}

      <div className="kubernetes-page__filters">
        <Select
          label="Cluster"
          value={clusterFilter}
          onChange={(event) =>
            setClusterFilter(
              event.target.value,
            )
          }
          options={clusterOptions}
          selectSize="sm"
        />

        <Select
          label="Namespace"
          value={namespaceFilter}
          onChange={(event) =>
            setNamespaceFilter(
              event.target.value,
            )
          }
          options={namespaceOptions}
          selectSize="sm"
        />

        <Select
          label="Status"
          value={statusFilter}
          onChange={(event) =>
            setStatusFilter(
              event.target.value,
            )
          }
          options={STATUS_OPTIONS}
          selectSize="sm"
        />

        <div className="kubernetes-page__filter-summary">
          <span>
            Cluster
          </span>

          <strong>
            {clusterFilter === "all"
              ? "All clusters"
              : clusterFilter}
          </strong>
        </div>
      </div>


      {/* ===================================================
          Cluster + Workloads
          =================================================== */}

      {topologyQuery.isError && (
        <Alert
          variant="critical"
          title="Kubernetes inventory unavailable"
        >
          {topologyQuery.error instanceof Error
            ? topologyQuery.error.message
            : "The Console could not load cluster resources from the Kubernetes topology API."}
        </Alert>
      )}

      {inventory?.truncated && (
        <Alert
          variant="warning"
          title="Kubernetes inventory is truncated"
        >
          Some resource details are omitted because the topology API result
          reached its limit. Counts remain API-reported.
        </Alert>
      )}

      <ContentSection>
        <ContentGrid columns={12}>
          <div className="content-span-5">
            <ClusterHealth
              cluster={clusterSummary}
              loading={topologyQuery.isPending}
            />
          </div>

          <div className="content-span-7">
            <WorkloadStatus
              summary={workloadSummary}
              loading={topologyQuery.isPending}
            />
          </div>
        </ContentGrid>
      </ContentSection>


      {/* ===================================================
          Nodes
          =================================================== */}

      <ContentSection
        title="Nodes"
        description="Node readiness and identity from the live cluster inventory."
        actions={
          <div className="kubernetes-page__section-count">
            <Server
              size={14}
              strokeWidth={1.8}
              aria-hidden="true"
            />

            <span>
              {inventory ? visibleNodes.length : "--"}
            </span>
          </div>
        }
      >
        <NodeTable
          nodes={visibleNodes}
          loading={topologyQuery.isPending}
          onNodeSelect={(node) => {
            setSelectedPod(null);
            setSelectedNode(node);
          }}
        />
      </ContentSection>


      {/* ===================================================
          Pods
          =================================================== */}

      <ContentSection
        title="Pods"
        description="Pod readiness, namespace, and node placement from the live cluster inventory."
        actions={
          <div className="kubernetes-page__section-count">
            <Box
              size={14}
              strokeWidth={1.8}
              aria-hidden="true"
            />

            <span>
              {inventory ? visiblePods.length : "--"}
            </span>
          </div>
        }
      >
        <PodTable
          pods={visiblePods}
          loading={topologyQuery.isPending}
          onPodSelect={(pod) => {
            setSelectedNode(null);
            setSelectedPod(pod);
          }}
        />
      </ContentSection>


      {/* ===================================================
          Additional Kubernetes Context
          =================================================== */}

      <ContentSection
        title="Cluster Activity"
        description="Kubernetes events and operational activity."
      >
        <EmptyState
          title="Kubernetes activity not connected"
          description="Cluster events, scheduling activity, lifecycle changes, and operational findings will appear here when Kubernetes data is available."
          icon={
            <Boxes
              size={25}
              strokeWidth={1.8}
            />
          }
          bordered
        />
      </ContentSection>


      {/* ===================================================
          Node / Pod Detail Drawer
          =================================================== */}

      <DetailDrawer
        open={drawerOpen}
        title={
          selectedNode?.name ??
          selectedPod?.name ??
          "Kubernetes Resource"
        }
        description={
          selectedNode
            ? "Kubernetes Node"
            : selectedPod
              ? "Kubernetes Pod"
              : undefined
        }
        eyebrow="Kubernetes"
        status={
          selectedNode ? (
            <StatusBadge
              status={
                selectedNode.operationalStatus ??
                "unknown"
              }
              label={
                selectedNode.status
              }
              size="sm"
            />
          ) : selectedPod ? (
            <StatusBadge
              status={
                selectedPod.operationalStatus ??
                "unknown"
              }
              label={
                selectedPod.status
              }
              size="sm"
            />
          ) : undefined
        }
        size="md"
        onClose={closeDrawer}
      >

        {/* -------------------------------------------------
            Node Detail
            ------------------------------------------------- */}

        {selectedNode && (
          <div className="kubernetes-page__drawer">
            <div className="kubernetes-page__drawer-hero">
              <div className="kubernetes-page__drawer-icon">
                <Server
                  size={22}
                  strokeWidth={1.8}
                  aria-hidden="true"
                />
              </div>

              <div>
                <div className="kubernetes-page__drawer-name">
                  {selectedNode.name}
                </div>

                <div className="kubernetes-page__drawer-kind">
                  Node
                </div>
              </div>
            </div>

            <div className="detail-drawer__section">
              <h3 className="detail-drawer__section-title">
                Node
              </h3>

              <div className="detail-drawer__field">
                <span className="detail-drawer__field-label">
                  ID
                </span>

                <span className="detail-drawer__field-value">
                  {selectedNode.id}
                </span>
              </div>

              <div className="detail-drawer__field">
                <span className="detail-drawer__field-label">
                  Version
                </span>

                <span className="detail-drawer__field-value">
                  {selectedNode.version ??
                    "--"}
                </span>
              </div>

              <div className="detail-drawer__field">
                <span className="detail-drawer__field-label">
                  Roles
                </span>

                <span className="detail-drawer__field-value">
                  {selectedNode.roles?.join(
                    ", ",
                  ) ?? "--"}
                </span>
              </div>

              <div className="detail-drawer__field">
                <span className="detail-drawer__field-label">
                  Pods
                </span>

                <span className="detail-drawer__field-value">
                  {selectedNode.pods ??
                    "--"}
                  {selectedNode.podCapacity !==
                    undefined &&
                  selectedNode.podCapacity !==
                    null
                    ? ` / ${selectedNode.podCapacity}`
                    : ""}
                </span>
              </div>
            </div>
          </div>
        )}


        {/* -------------------------------------------------
            Pod Detail
            ------------------------------------------------- */}

        {selectedPod && (
          <div className="kubernetes-page__drawer">
            <div className="kubernetes-page__drawer-hero">
              <div className="kubernetes-page__drawer-icon">
                <Box
                  size={22}
                  strokeWidth={1.8}
                  aria-hidden="true"
                />
              </div>

              <div>
                <div className="kubernetes-page__drawer-name">
                  {selectedPod.name}
                </div>

                <div className="kubernetes-page__drawer-kind">
                  Pod
                </div>
              </div>
            </div>

            <div className="detail-drawer__section">
              <h3 className="detail-drawer__section-title">
                Pod
              </h3>

              <div className="detail-drawer__field">
                <span className="detail-drawer__field-label">
                  ID
                </span>

                <span className="detail-drawer__field-value">
                  {selectedPod.id}
                </span>
              </div>

              <div className="detail-drawer__field">
                <span className="detail-drawer__field-label">
                  Namespace
                </span>

                <span className="detail-drawer__field-value">
                  {selectedPod.namespace ??
                    "--"}
                </span>
              </div>

              <div className="detail-drawer__field">
                <span className="detail-drawer__field-label">
                  Node
                </span>

                <span className="detail-drawer__field-value">
                  {selectedPod.nodeName ??
                    "--"}
                </span>
              </div>

              <div className="detail-drawer__field">
                <span className="detail-drawer__field-label">
                  Restarts
                </span>

                <span className="detail-drawer__field-value">
                  {selectedPod.restarts ??
                    "--"}
                </span>
              </div>
            </div>
          </div>
        )}

      </DetailDrawer>

    </ContentArea>
  );
}


export default KubernetesPage;
