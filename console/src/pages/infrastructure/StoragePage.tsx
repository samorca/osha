import {
  Activity,
  Database,
  HardDrive,
  Layers3,
  RefreshCw,
  Server,
  Sparkles,
} from "lucide-react";

import {
  useState,
} from "react";

import type {
  ReactNode,
} from "react";

import ForecastChart from "@/components/charts/ForecastChart";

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

import StorageOverview from "@/features/infrastructure/storage/components/StorageOverview";

import "./StoragePage.css";


/* =========================================================
   OSHA Console
   Storage Infrastructure Workspace
   ========================================================= */


/*
 * Storage inventory and telemetry remain intentionally
 * disconnected until the OSHA storage collection layer is
 * connected to the console.
 */

const SOURCE_OPTIONS = [
  {
    value: "all",
    label: "All sources",
  },
];


const TYPE_OPTIONS = [
  {
    value: "all",
    label: "All storage types",
  },

  {
    value: "filesystem",
    label: "Filesystem",
  },

  {
    value: "volume",
    label: "Volume",
  },

  {
    value: "device",
    label: "Block device",
  },

  {
    value: "object",
    label: "Object storage",
  },

  {
    value: "network",
    label: "Network storage",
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

interface StorageEmptyWorkspaceProps {
  title: string;

  description: string;

  icon: ReactNode;
}


function StorageEmptyWorkspace({
  title,
  description,
  icon,
}: StorageEmptyWorkspaceProps) {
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
   StoragePage
   ========================================================= */

export function StoragePage() {
  const [query, setQuery] =
    useState("");

  const [
    sourceFilter,
    setSourceFilter,
  ] = useState("all");

  const [
    typeFilter,
    setTypeFilter,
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
      className="storage-page"
    >

      {/* ===================================================
          Header
          =================================================== */}

      <PageHeader
        eyebrow="Infrastructure"
        title="Storage"
        description="Storage capacity and health."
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

      <div className="storage-page__filters">
        <div className="storage-page__search">
          <Search
            value={query}
            onValueChange={setQuery}
            placeholder="Search storage resources..."
            fullWidth
            clearable
          />
        </div>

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
          label="Type"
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
          Workspace Tabs
          =================================================== */}

      <Tabs
        value={activeTab}
        onValueChange={
          setActiveTab
        }
      >
        <TabsList
          ariaLabel="Storage infrastructure workspace"
        >
          <TabsTrigger
            value="overview"
            icon={
              <HardDrive
                size={15}
              />
            }
          >
            Overview
          </TabsTrigger>

          <TabsTrigger
            value="filesystems"
            icon={
              <Server
                size={15}
              />
            }
          >
            Filesystems
          </TabsTrigger>

          <TabsTrigger
            value="volumes"
            icon={
              <Layers3
                size={15}
              />
            }
          >
            Volumes
          </TabsTrigger>

          <TabsTrigger
            value="devices"
            icon={
              <Database
                size={15}
              />
            }
          >
            Devices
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
            value="forecasting"
            icon={
              <Sparkles
                size={15}
              />
            }
          >
            Forecasting
          </TabsTrigger>
        </TabsList>


        {/* =================================================
            Overview
            ================================================= */}

        <TabsContent value="overview">
          <ContentSection>
            <StorageOverview />
          </ContentSection>

          <ContentSection
            title="Storage Activity"
            description="Recent storage events."
          >
            <StorageEmptyWorkspace
              title="No storage activity"
              description="Storage event data is unavailable."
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
            Filesystems
            ================================================= */}

        <TabsContent value="filesystems">
          <ContentSection
            title="Filesystems"
            description="Filesystem inventory and usage."
          >
            <StorageEmptyWorkspace
              title="No filesystem data"
              description="Filesystem inventory is unavailable."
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
            Volumes
            ================================================= */}

        <TabsContent value="volumes">
          <ContentSection
            title="Volumes"
            description="Volume inventory and capacity."
          >
            <StorageEmptyWorkspace
              title="No volume data"
              description="Volume inventory is unavailable."
              icon={
                <Layers3
                  size={26}
                  strokeWidth={1.8}
                />
              }
            />
          </ContentSection>
        </TabsContent>


        {/* =================================================
            Devices
            ================================================= */}

        <TabsContent value="devices">
          <ContentSection
            title="Block Devices"
            description="Device inventory and health."
          >
            <StorageEmptyWorkspace
              title="No device data"
              description="Block-device inventory is unavailable."
              icon={
                <Database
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
            title="Storage Performance"
            description="IOPS, throughput, and latency."
          >
            <StorageEmptyWorkspace
              title="No performance data"
              description="Storage telemetry is unavailable."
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
            Forecasting
            ================================================= */}

        <TabsContent value="forecasting">
          <ContentSection
            title="Capacity Forecast"
            description="Projected storage usage."
          >
            <div className="storage-page__forecast">
              <ForecastChart
                data={[]}
                height={320}
                unit="%"
                yDomain={[
                  0,
                  100,
                ]}
                emptyState={
                  <EmptyState
                    title="No capacity forecast"
                    description="Storage usage history is unavailable."
                    icon={
                      <Sparkles
                        size={26}
                        strokeWidth={1.8}
                      />
                    }
                    compact
                  />
                }
              />
            </div>
          </ContentSection>
        </TabsContent>

      </Tabs>
    </ContentArea>
  );
}


export default StoragePage;
