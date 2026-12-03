import {
  Boxes,
  RefreshCw,
  Waypoints,
} from "lucide-react";

import { useState } from "react";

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

import {
  getKubernetesTopology,
} from "@/services/api/endpoints";

import "./TopologyPage.css";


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
    refetchIntervalInBackground: true,
    retry: 1,
  });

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
          metadata={
            topologyQuery.data
              ? `${topologyQuery.data.cluster_name} · ${topologyQuery.data.summary.namespaces} namespaces · ${topologyQuery.data.summary.pods} pods · Updated ${new Date(topologyQuery.data.metadata.generated_at).toLocaleTimeString()}`
              : "Explore discovered Kubernetes resources in an expandable hierarchy."
          }
          status={
            <StatusBadge
              status={clusterStatus}
              label={
                topologyQuery.isError
                  ? topologyQuery.data ? "Refresh failed / cached inventory" : "Kubernetes API unavailable"
                  : topologyQuery.data
                    ? "Live inventory / 30s"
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
          variant={topologyQuery.data ? "warning" : "critical"}
          title={topologyQuery.data ? "Showing previously fetched inventory" : "Kubernetes inventory unavailable"}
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
        title="Resource hierarchy"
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
          nodes={topologyQuery.data?.nodes}
          edges={topologyQuery.data?.edges}
          initialTypeFilter={initialTypeFilter}
          loading={topologyQuery.isLoading}
          height="clamp(34rem, calc(100dvh - 13rem), 68rem)"
          showToolbar
          showSummary
        />
      </ContentSection>

    </ContentArea>
  );
}


export default TopologyPage;
