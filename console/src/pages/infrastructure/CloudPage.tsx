import {
  Boxes,
  Cloud,
  Database,
  HardDrive,
  Network,
  RefreshCw,
  Server,
  Settings,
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

import Alert from "@/components/ui/Alert";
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

import CloudOverview from "@/features/infrastructure/cloud/components/CloudOverview";

import "./CloudPage.css";


/* =========================================================
   OSHA Console
   Cloud Infrastructure Workspace
   ========================================================= */


/*
 * Cloud data is intentionally not simulated.
 *
 * Provider, account, region and resource options will later
 * come from OSHA's cloud inventory/discovery layer.
 */

const PROVIDER_OPTIONS = [
  {
    value: "all",
    label: "All providers",
  },
];


const ACCOUNT_OPTIONS = [
  {
    value: "all",
    label: "All accounts",
  },
];


const REGION_OPTIONS = [
  {
    value: "all",
    label: "All regions",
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

interface CloudEmptyWorkspaceProps {
  title: string;

  description: string;

  icon: ReactNode;
}


function CloudEmptyWorkspace({
  title,
  description,
  icon,
}: CloudEmptyWorkspaceProps) {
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
   CloudPage
   ========================================================= */

export function CloudPage() {
  const [query, setQuery] =
    useState("");

  const [
    providerFilter,
    setProviderFilter,
  ] = useState("all");

  const [
    accountFilter,
    setAccountFilter,
  ] = useState("all");

  const [
    regionFilter,
    setRegionFilter,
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
      className="cloud-page"
    >

      {/* ===================================================
          Header
          =================================================== */}

      <PageHeader
        eyebrow="Infrastructure"
        title="Cloud"
        description="Explore cloud providers, accounts, regions, compute, networking, storage, databases, and managed cloud services."
        status={
          <StatusBadge
            status="unknown"
            label="Inventory unavailable"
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

      <Alert
        variant="warning"
        title="Cloud inventory is unavailable"
      >
        The OSHA API does not currently expose cloud inventory data. Provider,
        account, region, and resource totals will remain unavailable until an
        inventory endpoint is provided.
      </Alert>


      {/* ===================================================
          Filters
          =================================================== */}

      <div className="cloud-page__filters">
        <div className="cloud-page__search">
          <Search
            value={query}
            onValueChange={setQuery}
            placeholder="Search cloud resources..."
            fullWidth
            clearable
          />
        </div>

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
          label="Account"
          value={accountFilter}
          onChange={(event) =>
            setAccountFilter(
              event.target.value,
            )
          }
          options={ACCOUNT_OPTIONS}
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
          ariaLabel="Cloud infrastructure workspace"
        >
          <TabsTrigger
            value="overview"
            icon={
              <Cloud size={15} />
            }
          >
            Overview
          </TabsTrigger>

          <TabsTrigger
            value="compute"
            icon={
              <Server size={15} />
            }
          >
            Compute
          </TabsTrigger>

          <TabsTrigger
            value="network"
            icon={
              <Network size={15} />
            }
          >
            Network
          </TabsTrigger>

          <TabsTrigger
            value="storage"
            icon={
              <HardDrive size={15} />
            }
          >
            Storage
          </TabsTrigger>

          <TabsTrigger
            value="databases"
            icon={
              <Database size={15} />
            }
          >
            Databases
          </TabsTrigger>

          <TabsTrigger
            value="services"
            icon={
              <Boxes size={15} />
            }
          >
            Services
          </TabsTrigger>

          <TabsTrigger
            value="configuration"
            icon={
              <Settings size={15} />
            }
          >
            Configuration
          </TabsTrigger>
        </TabsList>


        {/* =================================================
            Overview
            ================================================= */}

        <TabsContent value="overview">
          <ContentSection>
            <CloudOverview />
          </ContentSection>

          <ContentSection
            title="Cloud Activity"
            description="Recent cloud infrastructure changes, lifecycle activity, findings, and provider events."
          >
            <CloudEmptyWorkspace
              title="Cloud activity not connected"
              description="Cloud events and inventory changes will appear here when provider data is available."
              icon={
                <Cloud
                  size={26}
                  strokeWidth={1.8}
                />
              }
            />
          </ContentSection>
        </TabsContent>


        {/* =================================================
            Compute
            ================================================= */}

        <TabsContent value="compute">
          <ContentSection
            title="Compute"
            description="Virtual machines, instances, nodes, compute capacity, utilization, and lifecycle state."
          >
            <CloudEmptyWorkspace
              title="Compute inventory not connected"
              description="Cloud compute resources will appear here when provider inventory data is available."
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
            Network
            ================================================= */}

        <TabsContent value="network">
          <ContentSection
            title="Network"
            description="Virtual networks, subnets, gateways, load balancers, addresses, and cloud network resources."
          >
            <CloudEmptyWorkspace
              title="Cloud network data not connected"
              description="Virtual network resources and network state will appear here when cloud inventory is available."
              icon={
                <Network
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
            title="Storage"
            description="Volumes, disks, object storage, snapshots, capacity, and storage services."
          >
            <CloudEmptyWorkspace
              title="Cloud storage data not connected"
              description="Cloud storage inventory, capacity, and operational state will appear here when data is available."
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
            Databases
            ================================================= */}

        <TabsContent value="databases">
          <ContentSection
            title="Databases"
            description="Managed database instances, clusters, capacity, availability, and service state."
          >
            <CloudEmptyWorkspace
              title="Cloud database data not connected"
              description="Managed databases and database service inventory will appear here when provider data is available."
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
            Services
            ================================================= */}

        <TabsContent value="services">
          <ContentSection
            title="Managed Services"
            description="Provider-managed services and infrastructure capabilities discovered across connected environments."
          >
            <CloudEmptyWorkspace
              title="Managed service data not connected"
              description="Discovered cloud services will appear here when cloud provider data is available."
              icon={
                <Boxes
                  size={26}
                  strokeWidth={1.8}
                />
              }
            />
          </ContentSection>
        </TabsContent>


        {/* =================================================
            Configuration
            ================================================= */}

        <TabsContent value="configuration">
          <ContentSection
            title="Configuration"
            description="Cloud resource metadata, tags, configuration state, and discovered provider properties."
          >
            <CloudEmptyWorkspace
              title="Cloud configuration data not connected"
              description="Provider configuration and resource metadata will appear here when cloud inventory is available."
              icon={
                <Settings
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


export default CloudPage;
