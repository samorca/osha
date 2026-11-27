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
  Link,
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
import Search from "@/components/ui/Search";
import Select from "@/components/ui/Select";
import StatusBadge from "@/components/ui/StatusBadge";

import ResourceHealth from "@/features/infrastructure/components/ResourceHealth";

import ResourceTable from "@/features/infrastructure/resources/components/ResourceTable";

import type {
  InfrastructureResource,
} from "@/features/infrastructure/resources/components/ResourceTable";

import "./ResourcesPage.css";


/* =========================================================
   OSHA Console
   Infrastructure Resources
   ========================================================= */


/*
 * Resource data remains empty until the console is connected
 * to the OSHA resource/discovery API.
 */
const RESOURCES: InfrastructureResource[] = [];


/* =========================================================
   Filter Options
   ========================================================= */

const TYPE_OPTIONS = [
  {
    value: "all",
    label: "All types",
  },

  {
    value: "host",
    label: "Host",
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
    value: "container",
    label: "Container",
  },

  {
    value: "service",
    label: "Service",
  },

  {
    value: "storage",
    label: "Storage",
  },

  {
    value: "database",
    label: "Database",
  },

  {
    value: "accelerator",
    label: "Accelerator",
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
    value: "linux",
    label: "Linux",
  },

  {
    value: "kubernetes",
    label: "Kubernetes",
  },

  {
    value: "cloud",
    label: "Cloud",
  },

  {
    value: "storage",
    label: "Storage",
  },

  {
    value: "database",
    label: "Database",
  },

  {
    value: "accelerator",
    label: "Accelerator",
  },
];


const ENVIRONMENT_OPTIONS = [
  {
    value: "all",
    label: "All environments",
  },

  {
    value: "production",
    label: "Production",
  },

  {
    value: "development",
    label: "Development",
  },

  {
    value: "staging",
    label: "Staging",
  },
];


/* =========================================================
   ResourcesPage
   ========================================================= */

export function ResourcesPage() {
  const [query, setQuery] =
    useState("");

  const [typeFilter, setTypeFilter] =
    useState("all");

  const [statusFilter, setStatusFilter] =
    useState("all");

  const [sourceFilter, setSourceFilter] =
    useState("all");

  const [
    environmentFilter,
    setEnvironmentFilter,
  ] = useState("all");


  /* -------------------------------------------------------
     Filtering
     ------------------------------------------------------- */

  const filteredResources =
    useMemo(() => {
      const normalizedQuery =
        query
          .trim()
          .toLowerCase();


      return RESOURCES.filter(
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


          const matchesEnvironment =
            environmentFilter === "all" ||
            resource.environment
              ?.toLowerCase() ===
              environmentFilter;


          return (
            matchesQuery &&
            matchesType &&
            matchesStatus &&
            matchesSource &&
            matchesEnvironment
          );
        },
      );
    }, [
      query,
      typeFilter,
      statusFilter,
      sourceFilter,
      environmentFilter,
    ]);


  /* -------------------------------------------------------
     Filter State
     ------------------------------------------------------- */

  const hasFilters =
    query.length > 0 ||
    typeFilter !== "all" ||
    statusFilter !== "all" ||
    sourceFilter !== "all" ||
    environmentFilter !== "all";


  function clearFilters() {
    setQuery("");
    setTypeFilter("all");
    setStatusFilter("all");
    setSourceFilter("all");
    setEnvironmentFilter("all");
  }


  /* -------------------------------------------------------
     Render
     ------------------------------------------------------- */

  return (
    <ContentArea size="wide">
      <PageHeader
        eyebrow="Infrastructure"
        title="Resources"
        description="Browse discovered infrastructure resources, operational state, utilization, source, and environment."
        status={
          <StatusBadge
            status="unknown"
            label="Awaiting data"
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
              disabled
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
        <ResourceHealth />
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
              placeholder="Search resources by name, ID, type, or source..."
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
              aria-label="Environment"
              value={
                environmentFilter
              }
              onChange={(event) =>
                setEnvironmentFilter(
                  event.target.value,
                )
              }
              options={
                ENVIRONMENT_OPTIONS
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
          hasFilters
            ? `${filteredResources.length} resources match the current filters.`
            : "All resources discovered across the selected infrastructure environment."
        }
        actions={
          <div className="resources-page__count">
            <Boxes
              size={14}
              strokeWidth={1.8}
              aria-hidden="true"
            />

            <span>
              {RESOURCES.length === 0
                ? "--"
                : RESOURCES.length}
            </span>
          </div>
        }
      >
        <ResourceTable
          resources={
            filteredResources
          }
          emptyTitle={
            hasFilters
              ? "No matching resources"
              : "No infrastructure resources"
          }
          emptyDescription={
            hasFilters
              ? "No resources match the current search and filter selection."
              : "Discovered resources will appear here when infrastructure data is connected."
          }
        />
      </ContentSection>
    </ContentArea>
  );
}


export default ResourcesPage;
