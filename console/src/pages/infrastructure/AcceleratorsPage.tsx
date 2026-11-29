import {
  Activity,
  Cpu,
  Gauge,
  MemoryStick,
  RefreshCw,
  Server,
  Thermometer,
  Zap,
} from "lucide-react";

import {
  useMemo,
  useState,
} from "react";

import {
  useQueries,
  useQuery,
} from "@tanstack/react-query";

import type {
  ReactNode,
} from "react";

import {
  ContentArea,
  ContentSection,
} from "@/components/layout/ContentArea";

import PageHeader from "@/components/layout/PageHeader";

import Button from "@/components/ui/Button";
import Alert from "@/components/ui/Alert";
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

import AcceleratorOverview from "@/features/infrastructure/accelerators/components/AcceleratorOverview";
import type {
  AcceleratorDeviceSummary,
  AcceleratorKind,
  AcceleratorSummary,
} from "@/features/infrastructure/accelerators/components/AcceleratorOverview";

import {
  getAcceleratorMetrics,
  getAccelerators,
} from "@/services/api/endpoints";

import type {
  AcceleratorDevice as AcceleratorInventoryDevice,
  AcceleratorMetricsResponse,
} from "@/types/api";

import "./AcceleratorsPage.css";


/* =========================================================
   OSHA Console
   Accelerator Infrastructure Workspace
   ========================================================= */


/*
 * Accelerator inventory and telemetry remain intentionally
 * empty until the OSHA accelerator collection layer is
 * connected.
 */

const KIND_OPTIONS = [
  {
    value: "all",
    label: "All device types",
  },

  {
    value: "cpu",
    label: "CPU",
  },

  {
    value: "gpu",
    label: "GPU",
  },

  {
    value: "cuda",
    label: "CUDA GPU",
  },

  {
    value: "rocm",
    label: "ROCm GPU",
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

function normalizeKind(
  kind: string,
): AcceleratorKind {
  switch (kind.toLowerCase()) {
    case "cpu":
      return "cpu";
    case "gpu":
      return "gpu";
    case "cuda":
      return "cuda";
    case "rocm":
      return "rocm";
    case "accelerator":
      return "accelerator";
    default:
      return "other";
  }
}


function numericMetric(
  metrics: AcceleratorMetricsResponse["metrics"] | undefined,
  key: string,
): number | null {
  const value = metrics?.[key];

  return typeof value === "number" &&
    Number.isFinite(value)
    ? value
    : null;
}


function supportsMetrics(
  device: AcceleratorInventoryDevice,
): boolean {
  return device.available &&
    ["cpu", "cuda", "rocm"].includes(
      device.kind.toLowerCase(),
    );
}


/* =========================================================
   Empty Workspace
   ========================================================= */

interface AcceleratorEmptyWorkspaceProps {
  title: string;

  description: string;

  icon: ReactNode;
}


function AcceleratorEmptyWorkspace({
  title,
  description,
  icon,
}: AcceleratorEmptyWorkspaceProps) {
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
   AcceleratorsPage
   ========================================================= */

export function AcceleratorsPage() {
  const [query, setQuery] =
    useState("");

  const [
    kindFilter,
    setKindFilter,
  ] = useState("all");

  const [
    vendorFilter,
    setVendorFilter,
  ] = useState("all");

  const [
    statusFilter,
    setStatusFilter,
  ] = useState("all");

  const [
    activeTab,
    setActiveTab,
  ] = useState("overview");

  const inventoryQuery = useQuery({
    queryKey: ["infrastructure", "accelerators"],
    queryFn: getAccelerators,
    refetchInterval: 30_000,
    retry: 1,
  });

  const inventoryDevices =
    inventoryQuery.data?.devices ?? [];

  const metricDevices = useMemo(
    () => inventoryDevices.filter(supportsMetrics),
    [inventoryDevices],
  );

  const metricQueries = useQueries({
    queries: metricDevices.map((device) => ({
      queryKey: [
        "infrastructure",
        "accelerator-metrics",
        device.device_id,
      ],
      queryFn: () =>
        getAcceleratorMetrics(device.device_id),
      refetchInterval: 30_000,
      retry: 1,
    })),
  });

  const vendorOptions = useMemo(
    () => [
      {
        value: "all",
        label: "All vendors",
      },
      ...Array.from(
        new Set(
          inventoryDevices
            .map((device) => device.vendor?.trim())
            .filter(
              (vendor): vendor is string =>
                Boolean(vendor),
            ),
        ),
      )
        .sort((left, right) =>
          left.localeCompare(right),
        )
        .map((vendor) => ({
          value: vendor,
          label: vendor,
        })),
    ],
    [inventoryDevices],
  );

  const metricByDevice = useMemo(
    () =>
      new Map(
        metricDevices.map(
          (device, index) => [
            device.device_id,
            metricQueries[index]?.data?.metrics,
          ],
        ),
      ),
    [metricDevices, metricQueries],
  );

  const deviceSummaries = useMemo<AcceleratorDeviceSummary[]>(
    () =>
      inventoryDevices.map((device) => {
        const kind = normalizeKind(device.kind);
        const metrics = metricByDevice.get(device.device_id);

        return {
          id: device.device_id,
          name: device.name ?? device.device_id,
          kind,
          vendor: device.vendor ?? undefined,
          status: !device.available
            ? "offline"
            : device.degraded
              ? "warning"
              : "healthy",
          utilizationPercent:
            kind === "cpu"
              ? numericMetric(metrics, "cpu_percent")
              : null,
          memoryPercent:
            metrics?.memory?.utilization_percent ?? null,
        };
      }),
    [inventoryDevices, metricByDevice],
  );

  const visibleDevices = useMemo(() => {
    const searchTerm = query.trim().toLowerCase();

    return deviceSummaries.filter((device) => {
      const matchesSearch =
        searchTerm.length === 0 ||
        [
          device.id,
          device.name,
          device.vendor,
          device.kind,
        ].some((value) =>
          value?.toLowerCase().includes(searchTerm),
        );
      const matchesKind =
        kindFilter === "all" ||
        device.kind === kindFilter;
      const matchesVendor =
        vendorFilter === "all" ||
        device.vendor === vendorFilter;
      const matchesStatus =
        statusFilter === "all" ||
        device.status === statusFilter;

      return matchesSearch &&
        matchesKind &&
        matchesVendor &&
        matchesStatus;
    });
  }, [
    deviceSummaries,
    kindFilter,
    query,
    statusFilter,
    vendorFilter,
  ]);

  const summary = useMemo<AcceleratorSummary | undefined>(() => {
    if (!inventoryQuery.data) {
      return undefined;
    }

    const hasOfflineDevices = visibleDevices.some(
      (device) => device.status === "offline",
    );
    const hasDegradedDevices = visibleDevices.some(
      (device) => device.status === "warning",
    );

    return {
      status: visibleDevices.length === 0
        ? "unknown"
        : hasOfflineDevices || hasDegradedDevices
          ? "warning"
          : "healthy",
      devices: visibleDevices.length,
      cpus: visibleDevices.filter(
        (device) => device.kind === "cpu",
      ).length,
      gpus: visibleDevices.filter(
        (device) =>
          device.kind === "gpu" ||
          device.kind === "cuda" ||
          device.kind === "rocm",
      ).length,
      activeDevices: visibleDevices.filter(
        (device) => device.status !== "offline",
      ).length,
      degraded: visibleDevices.filter(
        (device) => device.status === "warning",
      ).length,
      deviceSummaries: visibleDevices,
    };
  }, [inventoryQuery.data, visibleDevices]);

  const metricError = metricQueries.find(
    (result) => result.isError,
  )?.error;

  const refresh = () => {
    void Promise.all([
      inventoryQuery.refetch(),
      ...metricQueries.map((result) => result.refetch()),
    ]);
  };


  return (
    <ContentArea
      size="wide"
      className="accelerators-page"
    >

      {/* ===================================================
          Header
          =================================================== */}

      <PageHeader
        eyebrow="Infrastructure"
        title="Accelerators"
        description="Live accelerator inventory and device metrics."
        status={
          <StatusBadge
            status="unknown"
            label={
              inventoryQuery.isError
                ? "API unavailable"
                : inventoryQuery.data
                  ? `${inventoryQuery.data.device_count} devices`
                  : "Loading inventory"
            }
            size="sm"
          />
        }
        actions={
          <Button
            variant="secondary"
            size="sm"
            disabled={inventoryQuery.isFetching}
            leftIcon={
              <RefreshCw
                size={15}
                strokeWidth={1.8}
              />
            }
            onClick={refresh}
          >
            Refresh
          </Button>
        }
      />


      {/* ===================================================
          Infrastructure Navigation
          =================================================== */}

      <InfrastructureNavigation />

      {inventoryQuery.isError && (
        <Alert
          variant="critical"
          title="Accelerator inventory unavailable"
        >
          {inventoryQuery.error instanceof Error
            ? inventoryQuery.error.message
            : "The accelerator inventory request failed."}
        </Alert>
      )}

      {metricError && (
        <Alert
          variant="warning"
          title="Some device metrics are unavailable"
        >
          {metricError instanceof Error
            ? metricError.message
            : "The Console could not retrieve metrics for one or more devices."}
        </Alert>
      )}


      {/* ===================================================
          Filters
          =================================================== */}

      <div className="accelerators-page__filters">
        <div className="accelerators-page__search">
          <Search
            value={query}
            onValueChange={
              setQuery
            }
            placeholder="Search accelerator devices..."
            fullWidth
            clearable
          />
        </div>

        <Select
          label="Type"
          value={kindFilter}
          onChange={(event) =>
            setKindFilter(
              event.target.value,
            )
          }
          options={KIND_OPTIONS}
          selectSize="sm"
        />

        <Select
          label="Vendor"
          value={vendorFilter}
          onChange={(event) =>
            setVendorFilter(
              event.target.value,
            )
          }
          options={vendorOptions}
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
          ariaLabel="Accelerator infrastructure workspace"
        >
          <TabsTrigger
            value="overview"
            icon={
              <Cpu size={15} />
            }
          >
            Overview
          </TabsTrigger>

          <TabsTrigger
            value="devices"
            icon={
              <Server size={15} />
            }
          >
            Devices
          </TabsTrigger>

          <TabsTrigger
            value="utilization"
            icon={
              <Gauge size={15} />
            }
          >
            Utilization
          </TabsTrigger>

          <TabsTrigger
            value="memory"
            icon={
              <MemoryStick
                size={15}
              />
            }
          >
            Memory
          </TabsTrigger>

          <TabsTrigger
            value="thermals"
            icon={
              <Thermometer
                size={15}
              />
            }
          >
            Thermals & Power
          </TabsTrigger>

          <TabsTrigger
            value="processes"
            icon={
              <Activity
                size={15}
              />
            }
          >
            Processes
          </TabsTrigger>

          <TabsTrigger
            value="activity"
            icon={
              <Zap size={15} />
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
            <AcceleratorOverview
              summary={summary}
              loading={inventoryQuery.isLoading}
              description="Inventory and live device metrics."
            />
          </ContentSection>
        </TabsContent>


        {/* =================================================
            Devices
            ================================================= */}

        <TabsContent value="devices">
          <ContentSection
            title="Compute Devices"
            description="Inventory and device health."
          >
            <AcceleratorOverview
              summary={summary}
              loading={inventoryQuery.isLoading}
              title="Compute Devices"
              description="Discovered devices and available metrics."
            />
          </ContentSection>
        </TabsContent>


        {/* =================================================
            Utilization
            ================================================= */}

        <TabsContent value="utilization">
          <ContentSection
            title="Accelerator Utilization"
            description="Device utilization, compute activity, workload pressure, and utilization trends."
          >
            <AcceleratorEmptyWorkspace
              title="Utilization data not connected"
              description="CPU, GPU, and accelerator utilization telemetry will appear here when device metrics are available."
              icon={
                <Gauge
                  size={26}
                  strokeWidth={1.8}
                />
              }
            />
          </ContentSection>
        </TabsContent>


        {/* =================================================
            Memory
            ================================================= */}

        <TabsContent value="memory">
          <ContentSection
            title="Device Memory"
            description="Memory utilization, allocation, pressure, capacity, and device-memory trends."
          >
            <AcceleratorEmptyWorkspace
              title="Accelerator memory data not connected"
              description="GPU memory, VRAM, accelerator memory capacity, and utilization will appear here when telemetry is available."
              icon={
                <MemoryStick
                  size={26}
                  strokeWidth={1.8}
                />
              }
            />
          </ContentSection>
        </TabsContent>


        {/* =================================================
            Thermals & Power
            ================================================= */}

        <TabsContent value="thermals">
          <ContentSection
            title="Thermals & Power"
            description="Device temperature, thermal state, power consumption, limits, and hardware operating conditions."
          >
            <div className="accelerators-page__thermal-grid">
              <AcceleratorEmptyWorkspace
                title="Thermal data not connected"
                description="Device temperatures and thermal state will appear here when hardware telemetry is available."
                icon={
                  <Thermometer
                    size={26}
                    strokeWidth={1.8}
                  />
                }
              />

              <AcceleratorEmptyWorkspace
                title="Power data not connected"
                description="Device power draw, power limits, and power telemetry will appear here when hardware data is available."
                icon={
                  <Zap
                    size={26}
                    strokeWidth={1.8}
                  />
                }
              />
            </div>
          </ContentSection>
        </TabsContent>


        {/* =================================================
            Processes
            ================================================= */}

        <TabsContent value="processes">
          <ContentSection
            title="Accelerator Processes"
            description="Processes and workloads consuming accelerator compute and device memory."
          >
            <AcceleratorEmptyWorkspace
              title="Accelerator process data not connected"
              description="Processes using GPU, CUDA, ROCm, and other accelerator resources will appear here when process telemetry is available."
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
            Activity
            ================================================= */}

        <TabsContent value="activity">
          <ContentSection
            title="Accelerator Activity"
            description="Device lifecycle events, hardware findings, performance changes, and operational activity."
          >
            <AcceleratorEmptyWorkspace
              title="Accelerator activity not connected"
              description="Device events, hardware state changes, accelerator findings, and operational activity will appear here when telemetry is available."
              icon={
                <Zap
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


export default AcceleratorsPage;
