import {
  Boxes,
  RefreshCw,
  Waypoints,
} from "lucide-react";

import {
  useMemo,
  useState,
} from "react";

import {
  useQuery,
} from "@tanstack/react-query";

import {
  Link,
  useSearchParams,
} from "react-router-dom";

import {
  ROUTES,
} from "@/app/routes";

import {
  ContentArea,
  ContentSection,
} from "@/components/layout/ContentArea";

import PageHeader from "@/components/layout/PageHeader";

import Button from "@/components/ui/Button";

import Alert from "@/components/ui/Alert";
import Select from "@/components/ui/Select";

import StatusBadge from "@/components/ui/StatusBadge";

import InfrastructureTopology from "@/features/infrastructure/topology/components/InfrastructureTopology";

import type {
  TopologyEdge,
  TopologyNode,
} from "@/components/charts/TopologyGraph";

import {
  getKubernetesTopology,
} from "@/services/api/endpoints";

import "./TopologyPage.css";

const RESOURCE_TYPE_ORDER: Record<string, number> = {
  cluster: 0,
  namespace: 1,
  node: 2,
  deployment: 3,
  service: 4,
  ingress: 5,
  pod: 6,
};

const RESOURCE_LANE: Record<string, number> = {
  cluster: 0,
  namespace: 1,
  node: 1,
  deployment: 2,
  service: 2,
  ingress: 2,
  pod: 3,
};


/* =========================================================
   OSHA Console
   Infrastructure Topology Page
   ========================================================= */


/* =========================================================
   TopologyPage
   ========================================================= */

export function TopologyPage() {
  const [searchParams] = useSearchParams();
  const initialTypeFilter =
    searchParams.get("resourceType") ?? "all";
  const [namespace, setNamespace] = useState("all");
  const topologyQuery = useQuery({
    queryKey: ["kubernetes", "topology", namespace],
    queryFn: () =>
      getKubernetesTopology(namespace === "all" ? undefined : namespace),
    refetchInterval: 30_000,
    retry: 1,
  });

  const nodes = useMemo<TopologyNode[]>(() => {
    const resources = [
      ...(topologyQuery.data?.nodes ?? []),
    ].sort((left, right) =>
      (RESOURCE_TYPE_ORDER[left.resource_type] ?? 99)
        - (RESOURCE_TYPE_ORDER[right.resource_type] ?? 99)
      || (left.namespace ?? "").localeCompare(right.namespace ?? "")
      || left.label.localeCompare(right.label),
    );
    const columnCount = Math.max(
      1,
      Math.round(Math.sqrt(resources.length * 0.72)),
    );
    const lanes = Array.from(
      { length: 5 },
      () => [] as typeof resources,
    );

    for (const resource of resources) {
      lanes[RESOURCE_LANE[resource.resource_type] ?? 4].push(resource);
    }

    let rowOffset = 0;

    return lanes.flatMap((lane) => {
      const laneStart = rowOffset;
      rowOffset += Math.ceil(lane.length / columnCount);

      if (lane.length > 0) {
        rowOffset += 0.35;
      }

      return lane.map((node, index) => ({
        id: node.id,
        type: "oshaTopologyNode",
        position: {
          x: (index % columnCount) * 230,
          y: (laneStart + Math.floor(index / columnCount)) * 86,
        },
        data: {
          label: node.label,
          subtitle: node.namespace
            ? `${node.subtitle ?? node.resource_type} · ${node.namespace}`
            : node.subtitle ?? undefined,
          resourceType: node.resource_type,
          status: node.status,
          metadata: node.metadata ?? undefined,
        },
      }));
    });
  }, [topologyQuery.data]);

  const edges = useMemo<TopologyEdge[]>(
    () =>
      (topologyQuery.data?.edges ?? []).map((edge) => ({
        id: edge.id,
        source: edge.source,
        target: edge.target,
        label: edge.label,
        data: {
          label: edge.label,
          active: false,
        },
      })),
    [topologyQuery.data],
  );

  const refresh = topologyQuery.refetch;
  const clusterStatus = topologyQuery.isError
    ? "critical"
    : topologyQuery.data
      ? "healthy"
      : "warning";

  return (
    <ContentArea
      size="full"
      className="topology-page"
    >

      {/* ===================================================
          Header
          =================================================== */}

      <div className="topology-page__header">
        <PageHeader
          eyebrow="Infrastructure"
          title="Topology"
          description="Live, cluster-wide Kubernetes resources and relationships discovered from the control plane."
          status={
            <StatusBadge
              status={clusterStatus}
              label={
                topologyQuery.isError
                  ? "Kubernetes API unavailable"
                  : topologyQuery.data
                    ? "Live cluster data"
                    : "Connecting to cluster"
              }
              size="sm"
            />
          }
          actions={
            <>
              <Link
                to={
                  ROUTES.infrastructure.resources
                }
              >
                <Button
                  variant="secondary"
                  size="sm"
                  leftIcon={
                    <Boxes
                      size={15}
                      strokeWidth={1.8}
                    />
                  }
                >
                  Resources
                </Button>
              </Link>

              <Button
                variant="secondary"
                size="sm"
                leftIcon={
                  <RefreshCw
                    size={15}
                    strokeWidth={1.8}
                  />
                }
                onClick={() => void refresh()}
                disabled={topologyQuery.isFetching}
              >
                Refresh
              </Button>

            </>
          }
        />
      </div>


      {/* ===================================================
          Workspace Navigation
          =================================================== */}

      <nav
        className="topology-page__navigation"
        aria-label="Infrastructure workspace"
      >
        <Link
          to={
            ROUTES.infrastructure.root
          }
          className="topology-page__nav-link"
        >
          Infrastructure
        </Link>

        <Link
          to={
            ROUTES.infrastructure.resources
          }
          className="topology-page__nav-link"
        >
          Resources
        </Link>

        <Link
          to={
            ROUTES.infrastructure.topology
          }
          className="topology-page__nav-link topology-page__nav-link--active"
          aria-current="page"
        >
          <Waypoints
            size={14}
            strokeWidth={1.8}
            aria-hidden="true"
          />

          Topology
        </Link>

        <Link
          to={
            ROUTES.infrastructure.kubernetes
          }
          className="topology-page__nav-link"
        >
          Kubernetes
        </Link>

        <Link
          to={
            ROUTES.infrastructure.linux
          }
          className="topology-page__nav-link"
        >
          Linux
        </Link>

        <Link
          to={
            ROUTES.infrastructure.storage
          }
          className="topology-page__nav-link"
        >
          Storage
        </Link>
      </nav>

      {topologyQuery.isError && (
        <Alert
          variant="critical"
          title="Kubernetes inventory unavailable"
        >
          {topologyQuery.error instanceof Error
            ? topologyQuery.error.message
            : "The Console could not load cluster resources. Check API connectivity and the OSHA API service account's read-only RBAC."}
        </Alert>
      )}

      {topologyQuery.data?.truncated && (
        <Alert
          variant="warning"
          title="Topology result limit reached"
        >
          Showing a bounded subset of cluster resources. Select a namespace to
          focus the view; each response is capped at 1,000 graph resources.
        </Alert>
      )}


      {/* ===================================================
          Topology Workspace
          =================================================== */}

      <ContentSection
        title="Infrastructure Map"
        description={
          topologyQuery.data
            ? `${topologyQuery.data.cluster_name} · ${topologyQuery.data.summary.namespaces} namespaces · ${topologyQuery.data.summary.nodes} nodes · ${topologyQuery.data.summary.pods} pods`
            : "Select a resource to inspect its topology metadata and operational state."
        }
      >
        <div className="topology-page__namespace-filter">
          <Select
            aria-label="Kubernetes namespace"
            value={namespace}
            onChange={(event) => setNamespace(event.target.value)}
            selectSize="sm"
            options={[
              { value: "all", label: "All namespaces" },
              ...(topologyQuery.data?.available_namespaces ?? []).map(
                (name) => ({ value: name, label: name }),
              ),
            ]}
          />
        </div>

        <InfrastructureTopology
          nodes={nodes}
          edges={edges}
          initialTypeFilter={initialTypeFilter}
          loading={topologyQuery.isLoading}
          height="clamp(25rem, calc(100vh - 12rem), 60rem)"
          showToolbar
          showSummary
        />
      </ContentSection>

    </ContentArea>
  );
}


export default TopologyPage;
