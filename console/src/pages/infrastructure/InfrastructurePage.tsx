import {
  Boxes,
  ChevronRight,
  Cloud,
  Cpu,
  Database,
  HardDrive,
  Network,
  Orbit,
  Server,
  Terminal,
  Waypoints,
} from "lucide-react";

import {
  Link,
} from "react-router-dom";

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

import Card, {
  CardContent,
  CardHeader,
} from "@/components/ui/Card";

import EmptyState from "@/components/ui/EmptyState";

import StatusBadge from "@/components/ui/StatusBadge";

import StatusCard from "@/features/dashboard/components/StatusCard";


/* =========================================================
   OSHA Console
   Infrastructure Workspace
   ========================================================= */

interface InfrastructureWorkspace {
  id: string;

  title: string;

  description: string;

  path: string;

  icon: React.ReactNode;
}


const INFRASTRUCTURE_WORKSPACES: InfrastructureWorkspace[] = [
  {
    id: "resources",

    title: "Resources",

    description:
      "Browse discovered infrastructure resources and their operational state.",

    path:
      ROUTES.infrastructure.resources,

    icon: (
      <Boxes
        size={19}
        strokeWidth={1.8}
      />
    ),
  },

  {
    id: "topology",

    title: "Topology",

    description:
      "Explore resource relationships, dependencies, and infrastructure structure.",

    path:
      ROUTES.infrastructure.topology,

    icon: (
      <Waypoints
        size={19}
        strokeWidth={1.8}
      />
    ),
  },

  {
    id: "kubernetes",

    title: "Kubernetes",

    description:
      "Inspect clusters, nodes, workloads, pods, and Kubernetes health.",

    path:
      ROUTES.infrastructure.kubernetes,

    icon: (
      <Orbit
        size={19}
        strokeWidth={1.8}
      />
    ),
  },

  {
    id: "linux",

    title: "Linux",

    description:
      "Inspect Linux hosts, services, processes, networking, and storage.",

    path:
      ROUTES.infrastructure.linux,

    icon: (
      <Terminal
        size={19}
        strokeWidth={1.8}
      />
    ),
  },

  {
    id: "cloud",

    title: "Cloud",

    description:
      "View cloud compute, network, storage, and managed infrastructure resources.",

    path:
      ROUTES.infrastructure.cloud,

    icon: (
      <Cloud
        size={19}
        strokeWidth={1.8}
      />
    ),
  },

  {
    id: "storage",

    title: "Storage",

    description:
      "Review capacity, utilization, performance, and storage health.",

    path:
      ROUTES.infrastructure.storage,

    icon: (
      <HardDrive
        size={19}
        strokeWidth={1.8}
      />
    ),
  },

  {
    id: "databases",

    title: "Databases",

    description:
      "Inspect database infrastructure and service health.",

    path:
      ROUTES.infrastructure.databases,

    icon: (
      <Database
        size={19}
        strokeWidth={1.8}
      />
    ),
  },

  {
    id: "accelerators",

    title: "Accelerators",

    description:
      "Inspect CPU, GPU, CUDA, ROCm, and accelerator telemetry.",

    path:
      ROUTES.infrastructure.accelerators,

    icon: (
      <Cpu
        size={19}
        strokeWidth={1.8}
      />
    ),
  },
];


/* =========================================================
   InfrastructurePage
   ========================================================= */

export function InfrastructurePage() {
  return (
    <ContentArea size="wide">

      {/* ===================================================
          Header
          =================================================== */}

      <PageHeader
        eyebrow="Operations"
        title="Infrastructure"
        description="Explore discovered resources, infrastructure relationships, workloads, storage, databases, and accelerator systems."
        status={
          <StatusBadge
            status="unknown"
            label="Awaiting data"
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
          Summary
          =================================================== */}

      <ContentSection
        title="Infrastructure Summary"
        description="High-level resource discovery and operational state."
      >
        <ContentGrid columns={4}>
          <StatusCard
            title="Resources"
            value="--"
            label="Discovered resources"
            icon={
              <Boxes
                size={16}
                strokeWidth={1.8}
              />
            }
            status="unknown"
            statusLabel="No data"
            href={
              ROUTES.infrastructure.resources
            }
          />

          <StatusCard
            title="Sources"
            value="--"
            label="Infrastructure sources"
            icon={
              <Server
                size={16}
                strokeWidth={1.8}
              />
            }
            status="unknown"
            statusLabel="No data"
            href={
              ROUTES.sources.root
            }
          />

          <StatusCard
            title="Relationships"
            value="--"
            label="Topology relationships"
            icon={
              <Waypoints
                size={16}
                strokeWidth={1.8}
              />
            }
            status="unknown"
            statusLabel="No data"
            href={
              ROUTES.infrastructure.topology
            }
          />

          <StatusCard
            title="Health"
            value="--"
            label="Resources requiring attention"
            icon={
              <Network
                size={16}
                strokeWidth={1.8}
              />
            }
            status="unknown"
            statusLabel="No data"
          />
        </ContentGrid>
      </ContentSection>


      {/* ===================================================
          Resource Status
          =================================================== */}

      <ContentSection>
        <ContentGrid columns={12}>

          <Card className="content-span-7">
            <CardHeader
              title="Resource Status"
              description="Distribution of monitored infrastructure by operational state."
              icon={
                <Network
                  size={16}
                  strokeWidth={1.8}
                />
              }
            />

            <CardContent>
              <DistributionChart
                data={[]}
                height={280}
                valueLabel="Resources"
                emptyState={
                  <EmptyState
                    title="No resource status data"
                    description="Infrastructure health distribution will appear here after resource data is connected."
                    compact
                  />
                }
              />
            </CardContent>
          </Card>


          <Card className="content-span-5">
            <CardHeader
              title="Discovery"
              description="Current infrastructure discovery state."
              icon={
                <Server
                  size={16}
                  strokeWidth={1.8}
                />
              }
            />

            <CardContent>
              <EmptyState
                title="Discovery data not connected"
                description="Collector and resource discovery status will appear here after OSHA data is connected."
                icon={
                  <Server
                    size={24}
                    strokeWidth={1.8}
                  />
                }
                compact
              />
            </CardContent>
          </Card>

        </ContentGrid>
      </ContentSection>


      {/* ===================================================
          Infrastructure Workspaces
          =================================================== */}

      <ContentSection
        title="Infrastructure Workspaces"
        description="Open a specialized infrastructure view."
      >
        <div className="infrastructure-workspace-grid">
          {INFRASTRUCTURE_WORKSPACES.map(
            (workspace) => (
              <Link
                key={workspace.id}
                to={workspace.path}
                className="infrastructure-workspace"
              >
                <div className="infrastructure-workspace__icon">
                  {workspace.icon}
                </div>

                <div className="infrastructure-workspace__content">
                  <div className="infrastructure-workspace__heading">
                    <h3 className="infrastructure-workspace__title">
                      {workspace.title}
                    </h3>

                    <ChevronRight
                      className="infrastructure-workspace__chevron"
                      size={16}
                      strokeWidth={1.8}
                      aria-hidden="true"
                    />
                  </div>

                  <p className="infrastructure-workspace__description">
                    {workspace.description}
                  </p>
                </div>
              </Link>
            ),
          )}
        </div>
      </ContentSection>


      {/* ===================================================
          Topology Preview
          =================================================== */}

      <ContentSection
        title="Infrastructure Topology"
        description="Resource relationships and infrastructure dependencies."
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
              Open Topology
            </Button>
          </Link>
        }
      >
        <Card>
          <CardContent>
            <EmptyState
              title="Topology data not connected"
              description="Discovered infrastructure relationships will appear here when topology data becomes available."
              icon={
                <Waypoints
                  size={26}
                  strokeWidth={1.8}
                />
              }
              size="lg"
            />
          </CardContent>
        </Card>
      </ContentSection>

    </ContentArea>
  );
}


export default InfrastructurePage;
