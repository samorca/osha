import {
  Activity,
  Database,
  GitBranch,
  HardDrive,
  Link2,
  RefreshCw,
  Server,
} from "lucide-react";

import {
  useState,
} from "react";

import type {
  ReactNode,
} from "react";

import {
  ContentArea,
  ContentSection,
} from "@/components/layout/ContentArea";

import PageHeader from "@/components/layout/PageHeader";

import Button from "@/components/ui/Button";
import EmptyState from "@/components/ui/EmptyState";
import Search from "@/components/ui/Search";
import Select from "@/components/ui/Select";
import StatusBadge from "@/components/ui/StatusBadge";

import {
  Tabs,
  TabsContent,
  TabsList,
  TabsTrigger,
} from "@/components/ui/Tabs";

import InfrastructureNavigation from "@/features/infrastructure/components/InfrastructureNavigation";

import DatabaseOverview from "@/features/infrastructure/databases/components/DatabaseOverview";

import "./DatabasesPage.css";


/* =========================================================
   OSHA Console
   Database Infrastructure Workspace
   ========================================================= */


/*
 * Database engines and instances intentionally remain empty
 * until the OSHA database inventory/telemetry layer is
 * connected.
 */

const ENGINE_OPTIONS = [
  {
    value: "all",
    label: "All engines",
  },

  {
    value: "postgresql",
    label: "PostgreSQL",
  },

  {
    value: "mysql",
    label: "MySQL / MariaDB",
  },

  {
    value: "sqlserver",
    label: "SQL Server",
  },

  {
    value: "oracle",
    label: "Oracle",
  },

  {
    value: "mongodb",
    label: "MongoDB",
  },

  {
    value: "redis",
    label: "Redis",
  },

  {
    value: "other",
    label: "Other",
  },
];


const SOURCE_OPTIONS = [
  {
    value: "all",
    label: "All sources",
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


/* =========================================================
   Empty Workspace
   ========================================================= */

interface DatabaseEmptyWorkspaceProps {
  title: string;

  description: string;

  icon: ReactNode;
}


function DatabaseEmptyWorkspace({
  title,
  description,
  icon,
}: DatabaseEmptyWorkspaceProps) {
  return (
    <EmptyState
      title={title}
      description={description}
      icon={icon}
      bordered
      size="lg"
    />
  );
}


/* =========================================================
   DatabasesPage
   ========================================================= */

export function DatabasesPage() {
  const [query, setQuery] =
    useState("");

  const [
    engineFilter,
    setEngineFilter,
  ] = useState("all");

  const [
    sourceFilter,
    setSourceFilter,
  ] = useState("all");

  const [
    statusFilter,
    setStatusFilter,
  ] = useState("all");

  const [
    activeTab,
    setActiveTab,
  ] = useState("overview");


  return (
    <ContentArea
      size="wide"
      className="databases-page"
    >

      {/* ===================================================
          Header
          =================================================== */}

      <PageHeader
        eyebrow="Infrastructure"
        title="Databases"
        description="Database inventory and health."
        status={
          <StatusBadge
            status="unknown"
            label="No inventory"
            size="sm"
          />
        }
        actions={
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
        }
      />


      {/* ===================================================
          Infrastructure Navigation
          =================================================== */}

      <InfrastructureNavigation />


      {/* ===================================================
          Filters
          =================================================== */}

      <div className="databases-page__filters">
        <div className="databases-page__search">
          <Search
            value={query}
            onValueChange={
              setQuery
            }
            placeholder="Search database instances..."
            fullWidth
            clearable
          />
        </div>

        <Select
          label="Engine"
          value={engineFilter}
          onChange={(event) =>
            setEngineFilter(
              event.target.value,
            )
          }
          options={ENGINE_OPTIONS}
          selectSize="sm"
        />

        <Select
          label="Source"
          value={sourceFilter}
          onChange={(event) =>
            setSourceFilter(
              event.target.value,
            )
          }
          options={SOURCE_OPTIONS}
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
      </div>


      {/* ===================================================
          Workspace
          =================================================== */}

      <Tabs
        value={activeTab}
        onValueChange={
          setActiveTab
        }
      >
        <TabsList
          ariaLabel="Database infrastructure workspace"
        >
          <TabsTrigger
            value="overview"
            icon={
              <Database
                size={15}
              />
            }
          >
            Overview
          </TabsTrigger>

          <TabsTrigger
            value="instances"
            icon={
              <Server
                size={15}
              />
            }
          >
            Instances
          </TabsTrigger>

          <TabsTrigger
            value="connections"
            icon={
              <Link2
                size={15}
              />
            }
          >
            Connections
          </TabsTrigger>

          <TabsTrigger
            value="performance"
            icon={
              <Activity
                size={15}
              />
            }
          >
            Performance
          </TabsTrigger>

          <TabsTrigger
            value="storage"
            icon={
              <HardDrive
                size={15}
              />
            }
          >
            Storage
          </TabsTrigger>

          <TabsTrigger
            value="replication"
            icon={
              <GitBranch
                size={15}
              />
            }
          >
            Replication
          </TabsTrigger>

          <TabsTrigger
            value="activity"
            icon={
              <Activity
                size={15}
              />
            }
          >
            Activity
          </TabsTrigger>
        </TabsList>


        {/* =================================================
            Overview
            ================================================= */}

        <TabsContent value="overview">
          <ContentSection>
            <DatabaseOverview />
          </ContentSection>
        </TabsContent>


        {/* =================================================
            Instances
            ================================================= */}

        <TabsContent value="instances">
          <ContentSection
            title="Database Instances"
            description="Engines and availability."
          >
            <DatabaseEmptyWorkspace
              title="No database inventory"
              description="Database inventory is unavailable."
              icon={
                <Server
                  size={26}
                  strokeWidth={1.8}
                />
              }
            />
          </ContentSection>
        </TabsContent>


        {/* =================================================
            Connections
            ================================================= */}

        <TabsContent value="connections">
          <ContentSection
            title="Connections"
            description="Connections and pool utilization."
          >
            <DatabaseEmptyWorkspace
              title="No connection data"
              description="Connection telemetry is unavailable."
              icon={
                <Link2
                  size={26}
                  strokeWidth={1.8}
                />
              }
            />
          </ContentSection>
        </TabsContent>


        {/* =================================================
            Performance
            ================================================= */}

        <TabsContent value="performance">
          <ContentSection
            title="Database Performance"
            description="Query throughput and latency."
          >
            <DatabaseEmptyWorkspace
              title="No performance data"
              description="Database telemetry is unavailable."
              icon={
                <Activity
                  size={26}
                  strokeWidth={1.8}
                />
              }
            />
          </ContentSection>
        </TabsContent>


        {/* =================================================
            Storage
            ================================================= */}

        <TabsContent value="storage">
          <ContentSection
            title="Database Storage"
            description="Capacity and usage."
          >
            <DatabaseEmptyWorkspace
              title="No storage data"
              description="Database storage telemetry is unavailable."
              icon={
                <HardDrive
                  size={26}
                  strokeWidth={1.8}
                />
              }
            />
          </ContentSection>
        </TabsContent>


        {/* =================================================
            Replication
            ================================================= */}

        <TabsContent value="replication">
          <ContentSection
            title="Replication"
            description="Replica state and lag."
          >
            <DatabaseEmptyWorkspace
              title="No replication data"
              description="Replication telemetry is unavailable."
              icon={
                <GitBranch
                  size={26}
                  strokeWidth={1.8}
                />
              }
            />
          </ContentSection>
        </TabsContent>


        {/* =================================================
            Activity
            ================================================= */}

        <TabsContent value="activity">
          <ContentSection
            title="Database Activity"
            description="Operational events."
          >
            <DatabaseEmptyWorkspace
              title="No database activity"
              description="Database event data is unavailable."
              icon={
                <Database
                  size={26}
                  strokeWidth={1.8}
                />
              }
            />
          </ContentSection>
        </TabsContent>

      </Tabs>
    </ContentArea>
  );
}


export default DatabasesPage;
