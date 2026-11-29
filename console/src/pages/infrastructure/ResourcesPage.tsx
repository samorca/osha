import {
  Boxes,
  FilterX,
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
} from "react-router-dom";

import {
  ROUTES,
} from "@/app/routes";

import {
  getKubernetesTopology,
} from "@/services/api/endpoints";

import type {
  KubernetesTopologyNode,
} from "@/types/api";

import {
  ContentArea,
  ContentSection,
} from "@/components/layout/ContentArea";

import PageHeader from "@/components/layout/PageHeader";

import Button from "@/components/ui/Button";
import Search from "@/components/ui/Search";
import Select from "@/components/ui/Select";
import StatusBadge from "@/components/ui/StatusBadge";
import type {
  OperationalStatus,
} from "@/components/ui/StatusBadge";

import ResourceHealth from "@/features/infrastructure/components/ResourceHealth";
import type {
  ResourceHealthCounts,
} from "@/features/infrastructure/components/ResourceHealth";

import ResourceTable from "@/features/infrastructure/resources/components/ResourceTable";

import type {
  InfrastructureResource,
} from "@/features/infrastructure/resources/components/ResourceTable";

import "./ResourcesPage.css";


/* =========================================================
   OSHA Console
   Infrastructure Resources
   ========================================================= */


const REFRESH_INTERVAL = 30_000;

/* =========================================================
   Filter Options
   ========================================================= */

const TYPE_OPTIONS = [
  {
    value: "all",
    label: "All types",
  },

  {
    value: "cluster",
    label: "Cluster",
  },

  {
    value: "namespace",
    label: "Namespace",
  },

  {
    value: "node",
    label: "Node",
  },

  {
    value: "pod",
    label: "Pod",
  },

  {
    value: "deployment",
    label: "Deployment",
  },

  {
    value: "service",
    label: "Service",
  },

  {
    value: "ingress",
    label: "Ingress",
  },
];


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


const SOURCE_OPTIONS = [
  {
    value: "all",
    label: "All sources",
  },

  {
    value: "kubernetes",
    label: "Kubernetes",
  },
];


/* =========================================================
   ResourcesPage
   ========================================================= */

function resourceHealthCounts(
  nodes: KubernetesTopologyNode[],
): ResourceHealthCounts {
  return {
    total: nodes.length,
    healthy: nodes.filter((node) => node.status === "healthy").length,
    warning: nodes.filter((node) => node.status === "warning").length,
    critical: nodes.filter((node) => node.status === "critical").length,
    offline: nodes.filter((node) => node.status === "offline").length,
    unknown: nodes.filter((node) => node.status === "unknown").length,
  };
}

function overallResourceStatus(
  counts: ResourceHealthCounts,
): OperationalStatus {
  if (!counts.total) {
    return "unknown";
  }
  if ((counts.critical ?? 0) > 0) {
    return "critical";
  }
  if ((counts.warning ?? 0) > 0) {
    return "warning";
  }
  if ((counts.offline ?? 0) > 0) {
    return "offline";
  }
  return (counts.unknown ?? 0) > 0 ? "warning" : "healthy";
}

function formatUpdatedAt(timestamp?: string): string | undefined {
  if (!timestamp) {
    return undefined;
  }
  const date = new Date(timestamp);
  return Number.isNaN(date.getTime())
    ? undefined
    : date.toLocaleString();
}

export function ResourcesPage() {
  const [query, setQuery] =
    useState("");

  const [typeFilter, setTypeFilter] =
    useState("all");

  const [statusFilter, setStatusFilter] =
    useState("all");

  const [sourceFilter, setSourceFilter] =
    useState("all");

  const [namespaceFilter, setNamespaceFilter] =
    useState("all");

  const topologyQuery = useQuery({
    queryKey: ["kubernetes", "topology", "all"],
    queryFn: () => getKubernetesTopology(),
    refetchInterval: REFRESH_INTERVAL,
    retry: 1,
  });
  const topologyNodes = topologyQuery.data?.nodes ?? [];
  const resourceCounts = topologyQuery.data
    ? resourceHealthCounts(topologyNodes)
    : undefined;
  const resources = useMemo<InfrastructureResource[]>(
    () =>
      topologyNodes.map((node) => ({
        id: node.id,
        name: node.label,
        type: node.resource_type,
        source: "Kubernetes",
        namespace: node.namespace ?? undefined,
        operationalStatus: node.status,
        status: node.status,
        updatedAt: formatUpdatedAt(topologyQuery.data?.metadata.generated_at),
      })),
    [topologyNodes, topologyQuery.data?.metadata.generated_at],
  );
  const namespaceOptions = useMemo(
    () => [
      { value: "all", label: "All namespaces" },
      ...Array.from(
        new Set(
          resources
            .map((resource) => resource.namespace)
            .filter((namespace): namespace is string => Boolean(namespace)),
        ),
      )
        .sort((left, right) => left.localeCompare(right))
        .map((namespace) => ({ value: namespace, label: namespace })),
    ],
    [resources],
  );


  /* -------------------------------------------------------
     Filtering
     ------------------------------------------------------- */

  const filteredResources =
    useMemo(() => {
      const normalizedQuery =
        query
          .trim()
          .toLowerCase();


      return resources.filter(
        (resource) => {
          const matchesQuery =
            normalizedQuery.length === 0 ||
            resource.name
              .toLowerCase()
              .includes(
                normalizedQuery,
              ) ||
            resource.id
              .toLowerCase()
              .includes(
                normalizedQuery,
              ) ||
            resource.type
              .toLowerCase()
              .includes(
                normalizedQuery,
              ) ||
            resource.source
              ?.toLowerCase()
              .includes(
                normalizedQuery,
              ) ||
            resource.namespace
              ?.toLowerCase()
              .includes(
                normalizedQuery,
              );


          const matchesType =
            typeFilter === "all" ||
            resource.type.toLowerCase() ===
              typeFilter;


          const resourceStatus =
            (
              resource.operationalStatus ??
              resource.status ??
              "unknown"
            )
              .toString()
              .toLowerCase();


          const matchesStatus =
            statusFilter === "all" ||
            resourceStatus ===
              statusFilter;


          const matchesSource =
            sourceFilter === "all" ||
            resource.source
              ?.toLowerCase() ===
              sourceFilter;


          const matchesNamespace =
            namespaceFilter === "all" ||
            resource.namespace
              ?.toLowerCase() ===
              namespaceFilter;


          return (
            matchesQuery &&
            matchesType &&
            matchesStatus &&
            matchesSource &&
            matchesNamespace
          );
        },
      );
    }, [
      query,
      typeFilter,
      statusFilter,
      sourceFilter,
      namespaceFilter,
      resources,
    ]);


  /* -------------------------------------------------------
     Filter State
     ------------------------------------------------------- */

  const hasFilters =
    query.length > 0 ||
    typeFilter !== "all" ||
    statusFilter !== "all" ||
    sourceFilter !== "all" ||
    namespaceFilter !== "all";


  function clearFilters() {
    setQuery("");
    setTypeFilter("all");
    setStatusFilter("all");
    setSourceFilter("all");
    setNamespaceFilter("all");
  }
  function refreshResources() {
    void topologyQuery.refetch();
  }

  const headerStatus: OperationalStatus = resourceCounts
    ? topologyQuery.isError
      ? "warning"
      : overallResourceStatus(resourceCounts)
    : topologyQuery.isError
      ? "critical"
      : "unknown";
  const headerStatusLabel = resourceCounts
    ? topologyQuery.isError
      ? "Stale"
      : "Live data"
    : topologyQuery.isError
      ? "Unavailable"
      : "Loading";


  /* -------------------------------------------------------
     Render
     ------------------------------------------------------- */

  return (
    <ContentArea size="wide">
      <PageHeader
        eyebrow="Infrastructure"
        title="Resources"
        description="Live Kubernetes resource inventory and reported health."
        status={
          <StatusBadge
            status={headerStatus}
            label={headerStatusLabel}
            size="sm"
          />
        }
        actions={
          <>
            <Button
              variant="secondary"
              size="sm"
              leftIcon={
                <RefreshCw
                  size={15}
                  strokeWidth={1.8}
                />
              }
              disabled={topologyQuery.isFetching}
              onClick={refreshResources}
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
                Topology
              </Button>
            </Link>
          </>
        }
      />


      {/* ===================================================
          Resource Health
          =================================================== */}

      <ContentSection>
        <ResourceHealth
          counts={resourceCounts}
          overallStatus={
            resourceCounts
              ? topologyQuery.isError
                ? "warning"
                : overallResourceStatus(resourceCounts)
              : "unknown"
          }
          description="Kubernetes resources grouped by reported health."
          loading={topologyQuery.isPending}
        />
      </ContentSection>


      {/* ===================================================
          Filters
          =================================================== */}

      <ContentSection>
        <div className="resources-page__toolbar">
          <div className="resources-page__search">
            <Search
              value={query}
              onValueChange={
                setQuery
              }
              placeholder="Search resources by name, ID, type, namespace, or source..."
              fullWidth
              clearable
            />
          </div>

          <div className="resources-page__filters">
            <Select
              aria-label="Resource type"
              value={typeFilter}
              onChange={(event) =>
                setTypeFilter(
                  event.target.value,
                )
              }
              options={TYPE_OPTIONS}
              selectSize="sm"
            />

            <Select
              aria-label="Resource status"
              value={statusFilter}
              onChange={(event) =>
                setStatusFilter(
                  event.target.value,
                )
              }
              options={
                STATUS_OPTIONS
              }
              selectSize="sm"
            />

            <Select
              aria-label="Resource source"
              value={sourceFilter}
              onChange={(event) =>
                setSourceFilter(
                  event.target.value,
                )
              }
              options={
                SOURCE_OPTIONS
              }
              selectSize="sm"
            />

            <Select
              aria-label="Namespace"
              value={
                namespaceFilter
              }
              onChange={(event) =>
                setNamespaceFilter(
                  event.target.value,
                )
              }
              options={
                namespaceOptions
              }
              selectSize="sm"
            />

            {hasFilters && (
              <Button
                variant="ghost"
                size="sm"
                leftIcon={
                  <FilterX
                    size={14}
                    strokeWidth={1.8}
                  />
                }
                onClick={
                  clearFilters
                }
              >
                Clear
              </Button>
            )}
          </div>
        </div>
      </ContentSection>


      {/* ===================================================
          Resource Table
          =================================================== */}

      <ContentSection
        title="Infrastructure Resources"
        description={
          topologyQuery.data
            ? hasFilters
              ? `${filteredResources.length} of ${resources.length} live resources match the current filters.`
              : `${resources.length} live Kubernetes resources. Per-resource utilization metrics are not exposed by the topology API.`
            : topologyQuery.isPending
              ? "Loading live Kubernetes inventory."
              : "Kubernetes inventory is unavailable."
        }
        actions={
          <div className="resources-page__count">
            <Boxes
              size={14}
              strokeWidth={1.8}
              aria-hidden="true"
            />

            <span>
              {topologyQuery.data
                ? resources.length
                : topologyQuery.isPending
                  ? "Loading"
                  : "Unavailable"}
            </span>
          </div>
        }
      >
        <ResourceTable
          resources={filteredResources}
          loading={topologyQuery.isPending}
          environmentLabel="Namespace"
          showMetrics={false}
          emptyTitle={
            hasFilters
              ? "No matching resources"
              : "No infrastructure resources"
          }
          emptyDescription={
            hasFilters
              ? "No resources match the current search and filter selection."
              : topologyQuery.isError
                ? "The Kubernetes topology API could not return resource inventory."
                : topologyQuery.isPending
                  ? "Loading the latest Kubernetes resources."
                  : "The Kubernetes topology API returned no resources."
          }
        />
      </ContentSection>
    </ContentArea>
  );
}


export default ResourcesPage;
