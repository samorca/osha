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
  useMemo,
  useState,
} from "react";

import {
  useQuery,
} from "@tanstack/react-query";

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
  Table,
  TableBody,
  TableCell,
  TableHead,
  TableHeaderCell,
  TableRow,
} from "@/components/ui/Table";

import {
  Tabs,
  TabsContent,
  TabsList,
  TabsTrigger,
} from "@/components/ui/Tabs";

import InfrastructureNavigation from "@/features/infrastructure/components/InfrastructureNavigation";

import LinuxHostOverview from "@/features/infrastructure/linux/components/LinuxHostOverview";
import {
  getTelemetryRecords,
} from "@/services/api/endpoints";
import type {
  TelemetryRecord,
} from "@/types/api";

import "./LinuxPage.css";


/* =========================================================
   OSHA Console
   Linux Infrastructure Workspace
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


const TAB_RESOURCE_KINDS: Record<string, string[]> = {
  processes: ["process"],
  services: ["service"],
  network: ["interface", "route", "socket", "connection"],
  storage: ["filesystem", "mount", "block_device"],
  containers: ["container"],
  packages: ["package"],
};

const TAB_SIGNAL_TYPES: Record<string, string[]> = {
  overview: [
    "resource_state",
    "log",
    "security_observation",
    "collector_issue",
    "collector_status",
  ],
  security: [
    "security_observation",
    "collector_error",
    "collector_issue",
    "log",
  ],
};


function isRecord(
  value: unknown,
): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}


function recordPayload(
  record: TelemetryRecord,
): Record<string, unknown> {
  const payload = record.record["payload"];
  return isRecord(payload) ? payload : {};
}


function recordHost(
  record: TelemetryRecord,
): string {
  return String(
    record.record["host_name"] ??
    record.record["host_id"] ??
    "Unknown host",
  );
}


function displayPayloadValue(
  value: unknown,
): string {
  if (value === undefined || value === null || value === "") {
    return "--";
  }
  if (typeof value === "number") {
    return new Intl.NumberFormat(undefined, {
      maximumFractionDigits: 2,
    }).format(value);
  }
  return String(value);
}


interface TelemetryRowsProps {
  records: TelemetryRecord[];
  loading: boolean;
  error: boolean;
}


function TelemetryRows({
  records,
  loading,
  error,
}: TelemetryRowsProps) {
  if (loading && records.length === 0) {
    return (
      <EmptyState
        title="Loading Linux telemetry"
        description="Reading the latest persisted Linux collection records."
        compact
      />
    );
  }

  if (error && records.length === 0) {
    return (
      <EmptyState
        title="Linux telemetry unavailable"
        description="The telemetry API could not load persisted Linux records."
        compact
      />
    );
  }

  if (records.length === 0) {
    return (
      <EmptyState
        title="No Linux records in this view"
        description="The selected host and collection interval returned no records."
        compact
      />
    );
  }

  return (
    <Table density="compact" striped>
      <TableHead>
        <TableRow>
          <TableHeaderCell>Observed</TableHeaderCell>
          <TableHeaderCell>Type</TableHeaderCell>
          <TableHeaderCell>Resource</TableHeaderCell>
          <TableHeaderCell>Status</TableHeaderCell>
          <TableHeaderCell>Value</TableHeaderCell>
          <TableHeaderCell>Details</TableHeaderCell>
        </TableRow>
      </TableHead>
      <TableBody>
        {records.map((record) => {
          const payload = recordPayload(record);
          const resourceName = displayPayloadValue(
            payload["name"] ?? payload["resource_id"] ?? payload["collector"],
          );
          const kind = displayPayloadValue(
            payload["kind"] ?? payload["metric_type"] ?? record.signal_type,
          );
          const status = displayPayloadValue(
            payload["state"] ?? payload["status"] ?? payload["severity"],
          );
          const rawValue = payload["value"];
          const value = typeof rawValue === "number"
            ? `${displayPayloadValue(rawValue)} ${displayPayloadValue(payload["unit"])}`.trim()
            : displayPayloadValue(payload["reason"] ?? payload["code"]);

          return (
            <TableRow key={record.record_id}>
              <TableCell muted>
                {new Date(record.collected_at).toLocaleString()}
              </TableCell>
              <TableCell>{kind}</TableCell>
              <TableCell>{resourceName}</TableCell>
              <TableCell>{status}</TableCell>
              <TableCell mono>{value}</TableCell>
              <TableCell>
                <details className="linux-page__record-details">
                  <summary>View record</summary>
                  <pre>{JSON.stringify(payload, null, 2)}</pre>
                </details>
              </TableCell>
            </TableRow>
          );
        })}
      </TableBody>
    </Table>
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

  const tabSignalTypes = TAB_SIGNAL_TYPES[activeTab] ?? (
    activeTab === "security"
      ? TAB_SIGNAL_TYPES.security
      : ["resource_state"]
  );
  const resourceKinds = TAB_RESOURCE_KINDS[activeTab] ?? [];
  const recordsQuery = useQuery({
    queryKey: [
      "telemetry",
      "records",
      "linux",
      activeTab,
    ],
    queryFn: () =>
      getTelemetryRecords({
        source: "linux",
        signalTypes: tabSignalTypes,
        resourceKinds,
        rangeMinutes: 1_440,
        limit: 1_000,
      }),
    refetchInterval: 30_000,
    retry: 1,
  });
  const statusQuery = useQuery({
    queryKey: ["telemetry", "linux", "collector-status"],
    queryFn: () =>
      getTelemetryRecords({
        source: "linux",
        signalTypes: ["collector_status"],
        rangeMinutes: 43_200,
        limit: 1_000,
      }),
    refetchInterval: 30_000,
    retry: 1,
  });

  const hostSummaries = useMemo(() => {
    const records = recordsQuery.data?.records ?? [];
    const statusRecords = statusQuery.data?.records ?? [];
    const hosts = new Map<string, {
      id: string;
      hostname: string;
      status: "healthy" | "warning" | "unknown";
    }>();
    for (const record of statusRecords) {
      const hostname = recordHost(record);
      if (hostname === "Unknown host" || hosts.has(hostname)) {
        continue;
      }
      const complete = recordPayload(record)["complete"];
      hosts.set(hostname, {
        id: String(record.record["host_id"] ?? hostname),
        hostname,
        status: typeof complete === "boolean"
          ? complete ? "healthy" : "warning"
          : "unknown",
      });
    }
    for (const record of records) {
      const hostname = recordHost(record);
      if (hostname === "Unknown host" || hosts.has(hostname)) {
        continue;
      }
      hosts.set(hostname, {
        id: String(record.record["host_id"] ?? hostname),
        hostname,
        status: "unknown",
      });
    }
    return [...hosts.values()].sort((left, right) =>
      left.hostname.localeCompare(right.hostname),
    );
  }, [recordsQuery.data, statusQuery.data]);

  const hostOptions = [
    { value: "all", label: "All hosts" },
    ...hostSummaries.map((host) => ({
      value: host.hostname,
      label: host.hostname,
    })),
  ];
  const filteredHosts = hostSummaries.filter((host) =>
    (hostFilter === "all" || host.hostname === hostFilter) &&
    (statusFilter === "all" || host.status === statusFilter),
  );
  const eligibleHosts = new Set(filteredHosts.map((host) => host.hostname));
  const visibleRecords = (recordsQuery.data?.records ?? []).filter((record) => {
    const payload = recordPayload(record);
    const searchable = [
      recordHost(record),
      record.signal_type,
      payload["kind"],
      payload["name"],
      payload["reason"],
      payload["code"],
      payload["state"],
    ].filter((value) => value !== undefined).join(" ").toLowerCase();
    return (
      eligibleHosts.has(recordHost(record)) &&
      searchable.includes(query.trim().toLowerCase())
    );
  });

  const latestStatus = statusQuery.data?.records[0];
  const latestStatusPayload = latestStatus
    ? recordPayload(latestStatus)
    : undefined;
  const statusAgeMs = latestStatus
    ? Date.now() - new Date(latestStatus.collected_at).getTime()
    : Number.POSITIVE_INFINITY;
  const collectionStatus = statusAgeMs > 5 * 60_000
    ? "unknown"
    : latestStatusPayload?.["complete"] === true
    ? "healthy"
    : latestStatusPayload?.["complete"] === false
      ? "warning"
      : "unknown";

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
            status={
              recordsQuery.isError
                ? "critical"
                : recordsQuery.isPending
                  ? "unknown"
                  : collectionStatus
            }
            label={
              recordsQuery.isError
                ? "Telemetry unavailable"
                : recordsQuery.isPending
                  ? "Loading"
                  : hostSummaries.length === 0
                    ? "No host data"
                    : collectionStatus === "unknown"
                      ? "Status unknown"
                      : collectionStatus === "healthy"
                        ? "Collecting"
                        : "Collection issues"
            }
            size="sm"
          />
        }
        actions={
          <Button
            variant="secondary"
            size="sm"
            onClick={() => {
              void recordsQuery.refetch();
              void statusQuery.refetch();
            }}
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

      {recordsQuery.isError && (
        <Alert
          variant="warning"
          title="Linux telemetry could not be refreshed"
        >
          Previously loaded records remain visible when available. Check API
          and collector health before treating this view as current.
        </Alert>
      )}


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
          options={hostOptions}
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
            {hostSummaries.length}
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
            {filteredHosts.map((host) => (
              <LinuxHostOverview
                key={host.id}
                host={{
                  ...host,
                  operationalStatus: host.status,
                }}
                compact={hostSummaries.length > 1}
              />
            ))}
            {filteredHosts.length === 0 && (
              <EmptyState
                title="Linux host inventory is empty"
                description={
                  recordsQuery.isError
                    ? "The latest host inventory could not be loaded."
                    : "No Linux host telemetry has been persisted for this environment yet."
                }
                compact
              />
            )}
          </ContentSection>

          <ContentSection
            title="Linux Activity"
            description="Recent host events, system changes, service activity, and operational findings."
          >
            <TelemetryRows
              records={visibleRecords}
              loading={recordsQuery.isPending}
              error={recordsQuery.isError}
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
            <TelemetryRows
              records={visibleRecords}
              loading={recordsQuery.isPending}
              error={recordsQuery.isError}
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
            <TelemetryRows
              records={visibleRecords}
              loading={recordsQuery.isPending}
              error={recordsQuery.isError}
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
            <TelemetryRows
              records={visibleRecords}
              loading={recordsQuery.isPending}
              error={recordsQuery.isError}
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
            <TelemetryRows
              records={visibleRecords}
              loading={recordsQuery.isPending}
              error={recordsQuery.isError}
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
            <TelemetryRows
              records={visibleRecords}
              loading={recordsQuery.isPending}
              error={recordsQuery.isError}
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
            <TelemetryRows
              records={visibleRecords}
              loading={recordsQuery.isPending}
              error={recordsQuery.isError}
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
            <TelemetryRows
              records={visibleRecords}
              loading={recordsQuery.isPending}
              error={recordsQuery.isError}
            />
          </ContentSection>
        </TabsContent>

      </Tabs>
    </ContentArea>
  );
}


export default LinuxPage;
