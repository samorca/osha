import {
  Box,
  HardDrive,
  Network,
  Package,
  RefreshCw,
  Search as SearchIcon,
  Server,
  Settings,
  ShieldCheck,
  Terminal,
} from "lucide-react";

import {
  useState,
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

import LinuxHostOverview from "@/features/infrastructure/linux/components/LinuxHostOverview";

import "./LinuxPage.css";


/* =========================================================
   OSHA Console
   Linux Infrastructure Workspace
   ========================================================= */


/*
 * Host and telemetry inventory intentionally remain empty
 * until the OSHA Linux collection layer is connected.
 */

const HOST_OPTIONS = [
  {
    value: "all",
    label: "All hosts",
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
   Linux Empty Workspace
   ========================================================= */

interface LinuxEmptyWorkspaceProps {
  title: string;

  description: string;

  icon: React.ReactNode;
}


function LinuxEmptyWorkspace({
  title,
  description,
  icon,
}: LinuxEmptyWorkspaceProps) {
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
   LinuxPage
   ========================================================= */

export function LinuxPage() {
  const [query, setQuery] =
    useState("");

  const [hostFilter, setHostFilter] =
    useState("all");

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
      className="linux-page"
    >

      {/* ===================================================
          Header
          =================================================== */}

      <PageHeader
        eyebrow="Infrastructure"
        title="Linux"
        description="Inspect Linux hosts, system utilization, processes, services, networking, storage, containers, packages, and security state."
        status={
          <StatusBadge
            status="unknown"
            label="Linux telemetry unavailable"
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
        title="Linux telemetry is not available through the OSHA API"
      >
        The Linux collector currently writes local telemetry, but this Console
        has no API endpoint for Linux host inventory yet. Host metrics and
        activity are not being fabricated.
      </Alert>


      {/* ===================================================
          Host Filters
          =================================================== */}

      <div className="linux-page__filters">
        <div className="linux-page__search">
          <Search
            value={query}
            onValueChange={setQuery}
            placeholder="Search Linux hosts..."
            fullWidth
            clearable
          />
        </div>

        <Select
          label="Host"
          value={hostFilter}
          onChange={(event) =>
            setHostFilter(
              event.target.value,
            )
          }
          options={HOST_OPTIONS}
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

        <div className="linux-page__filter-status">
          <Server
            size={14}
            strokeWidth={1.8}
            aria-hidden="true"
          />

          <span>
            Hosts
          </span>

          <strong>
            --
          </strong>
        </div>
      </div>


      {/* ===================================================
          Linux Workspace Tabs
          =================================================== */}

      <Tabs
        value={activeTab}
        onValueChange={setActiveTab}
      >
        <TabsList
          ariaLabel="Linux workspace"
        >
          <TabsTrigger
            value="overview"
            icon={
              <Terminal
                size={15}
              />
            }
          >
            Overview
          </TabsTrigger>

          <TabsTrigger
            value="processes"
            icon={
              <SearchIcon
                size={15}
              />
            }
          >
            Processes
          </TabsTrigger>

          <TabsTrigger
            value="services"
            icon={
              <Settings
                size={15}
              />
            }
          >
            Services
          </TabsTrigger>

          <TabsTrigger
            value="network"
            icon={
              <Network
                size={15}
              />
            }
          >
            Network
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
            value="containers"
            icon={
              <Box
                size={15}
              />
            }
          >
            Containers
          </TabsTrigger>

          <TabsTrigger
            value="packages"
            icon={
              <Package
                size={15}
              />
            }
          >
            Packages
          </TabsTrigger>

          <TabsTrigger
            value="security"
            icon={
              <ShieldCheck
                size={15}
              />
            }
          >
            Security
          </TabsTrigger>
        </TabsList>


        {/* =================================================
            Overview
            ================================================= */}

        <TabsContent value="overview">
          <ContentSection>
            <LinuxHostOverview />
          </ContentSection>

          <ContentSection
            title="Linux Activity"
            description="Recent host events, system changes, service activity, and operational findings."
          >
            <LinuxEmptyWorkspace
              title="Linux activity not connected"
              description="Host events and operational activity will appear here when Linux telemetry is available."
              icon={
                <Terminal
                  size={26}
                  strokeWidth={1.8}
                />
              }
            />
          </ContentSection>
        </TabsContent>


        {/* =================================================
            Processes
            ================================================= */}

        <TabsContent value="processes">
          <ContentSection
            title="Processes"
            description="Running processes, CPU usage, memory consumption, process state, and ownership."
          >
            <LinuxEmptyWorkspace
              title="Process data not connected"
              description="Linux process inventory and process telemetry will appear here when collection data is available."
              icon={
                <SearchIcon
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
            title="Services"
            description="System services, unit state, failures, and lifecycle activity."
          >
            <LinuxEmptyWorkspace
              title="Service data not connected"
              description="systemd and service state will appear here when Linux service telemetry is available."
              icon={
                <Settings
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
            description="Interfaces, addresses, routes, sockets, connections, and network activity."
          >
            <LinuxEmptyWorkspace
              title="Network data not connected"
              description="Linux interface, routing, socket, and network telemetry will appear here when data is available."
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
            description="Filesystems, mounts, block devices, capacity, utilization, and I/O health."
          >
            <LinuxEmptyWorkspace
              title="Storage data not connected"
              description="Linux filesystem and block-device telemetry will appear here when storage data is available."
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
            Containers
            ================================================= */}

        <TabsContent value="containers">
          <ContentSection
            title="Containers"
            description="Container runtime inventory and host-level container activity."
          >
            <LinuxEmptyWorkspace
              title="Container data not connected"
              description="Container inventory and runtime state will appear here when Linux container data is available."
              icon={
                <Box
                  size={26}
                  strokeWidth={1.8}
                />
              }
            />
          </ContentSection>
        </TabsContent>


        {/* =================================================
            Packages
            ================================================= */}

        <TabsContent value="packages">
          <ContentSection
            title="Packages"
            description="Installed packages, package changes, and host software inventory."
          >
            <LinuxEmptyWorkspace
              title="Package data not connected"
              description="Installed package inventory and software changes will appear here when package data is available."
              icon={
                <Package
                  size={26}
                  strokeWidth={1.8}
                />
              }
            />
          </ContentSection>
        </TabsContent>


        {/* =================================================
            Security
            ================================================= */}

        <TabsContent value="security">
          <ContentSection
            title="Security"
            description="Host security posture, access activity, configuration findings, and security-relevant events."
          >
            <LinuxEmptyWorkspace
              title="Security data not connected"
              description="Linux security posture and security-related host findings will appear here when data is available."
              icon={
                <ShieldCheck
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


export default LinuxPage;
