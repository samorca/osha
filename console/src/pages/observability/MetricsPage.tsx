import {
  Activity,
  Clock3,
  Cpu,
  Gauge,
  HardDrive,
  MemoryStick,
  Network,
  RefreshCw,
  Server,
} from "lucide-react";

import {
  useState,
} from "react";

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
import Search from "@/components/ui/Search";
import Select from "@/components/ui/Select";
import StatusBadge from "@/components/ui/StatusBadge";

import MetricExplorer from "@/features/observability/metrics/components/MetricExplorer";

import ObservabilityNavigation from "@/features/observability/components/ObservabilityNavigation";

import type {
  MetricDefinition,
} from "@/features/observability/metrics/components/MetricExplorer";

import type {
  TimeSeriesPoint,
} from "@/components/charts/TimeSeriesChart";

import "./MetricsPage.css";


/* =========================================================
   OSHA Console
   Metrics Workspace
   ========================================================= */


/*
 * Metric definitions establish the UI taxonomy only.
 *
 * Metric samples remain empty until OSHA's metrics query
 * layer is connected.
 */

const METRICS: MetricDefinition[] = [
  {
    id: "cpu.utilization",

    label: "CPU Utilization",

    unit: "%",

    description:
      "CPU utilization across the selected infrastructure resource scope.",

    yDomain: [
      0,
      100,
    ],

    series: [
      {
        key: "value",
        name: "CPU",
        unit: "%",
        color:
          "var(--chart-cpu)",
      },
    ],
  },

  {
    id: "memory.utilization",

    label: "Memory Utilization",

    unit: "%",

    description:
      "Memory utilization across the selected infrastructure resource scope.",

    yDomain: [
      0,
      100,
    ],

    series: [
      {
        key: "value",
        name: "Memory",
        unit: "%",
        color:
          "var(--chart-memory)",
      },
    ],
  },

  {
    id: "storage.utilization",

    label: "Storage Utilization",

    unit: "%",

    description:
      "Storage utilization across the selected filesystem, volume, or storage resource scope.",

    yDomain: [
      0,
      100,
    ],

    series: [
      {
        key: "value",
        name: "Storage",
        unit: "%",
        color:
          "var(--chart-storage)",
      },
    ],
  },

  {
    id: "network.throughput",

    label: "Network Throughput",

    unit: "MB/s",

    description:
      "Network receive and transmit throughput across the selected resource scope.",

    series: [
      {
        key: "receive",
        name: "Receive",
        unit: "MB/s",
        color:
          "var(--chart-network)",
      },

      {
        key: "transmit",
        name: "Transmit",
        unit: "MB/s",
        color:
          "var(--chart-secondary)",
      },
    ],
  },
];


const METRIC_DATA: TimeSeriesPoint[] = [];


/* =========================================================
   Scope Options
   ========================================================= */

const SOURCE_OPTIONS = [
  {
    value: "all",
    label: "All sources",
  },
];


const RESOURCE_OPTIONS = [
  {
    value: "all",
    label: "All resources",
  },
];


const ENVIRONMENT_OPTIONS = [
  {
    value: "all",
    label: "All environments",
  },
];


/* =========================================================
   MetricsPage
   ========================================================= */

export function MetricsPage() {
  const [query, setQuery] =
    useState("");

  const [
    sourceFilter,
    setSourceFilter,
  ] = useState("all");

  const [
    resourceFilter,
    setResourceFilter,
  ] = useState("all");

  const [
    environmentFilter,
    setEnvironmentFilter,
  ] = useState("all");

  const [
    selectedMetric,
    setSelectedMetric,
  ] = useState(
    METRICS[0]?.id ??
    "",
  );


  return (
    <ContentArea
      size="wide"
      className="metrics-page"
    >

      {/* ===================================================
          Header
          =================================================== */}

      <PageHeader
        eyebrow="Observability"
        title="Metrics"
        description="Explore infrastructure telemetry, utilization, capacity, throughput, and performance trends across monitored resources."
        status={
          <div className="metrics-page__header-status">
            <StatusBadge
              status="unknown"
              label="Awaiting data"
              size="sm"
            />

            <span>
              Last sample --
            </span>
          </div>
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
          Observability Navigation
          =================================================== */}

      <ObservabilityNavigation />


      {/* ===================================================
          Resource Scope
          =================================================== */}

      <div className="metrics-page__scope">
        <div className="metrics-page__search">
          <Search
            value={query}
            onValueChange={
              setQuery
            }
            placeholder="Search resources or metrics..."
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
          label="Resource"
          value={resourceFilter}
          onChange={(event) =>
            setResourceFilter(
              event.target.value,
            )
          }
          options={RESOURCE_OPTIONS}
          selectSize="sm"
        />

        <Select
          label="Environment"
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
      </div>


      {/* ===================================================
          Metric Explorer
          =================================================== */}

      <ContentSection>
        <MetricExplorer
          metrics={METRICS}
          data={METRIC_DATA}
          selectedMetric={
            selectedMetric
          }
          onMetricChange={
            setSelectedMetric
          }
          height={360}
        />
      </ContentSection>


      {/* ===================================================
          Common Metric Families
          =================================================== */}

      <ContentSection
        title="Metric Families"
        description="Common infrastructure telemetry categories."
      >
        <ContentGrid columns={4}>

          <button
            type="button"
            className="metrics-page__family metrics-page__family--cpu"
            onClick={() =>
              setSelectedMetric(
                "cpu.utilization",
              )
            }
          >
            <div className="metrics-page__family-icon">
              <Cpu
                size={19}
                strokeWidth={1.8}
                aria-hidden="true"
              />
            </div>

            <div className="metrics-page__family-content">
              <strong>
                CPU
              </strong>

              <span>
                Utilization, load, saturation, and compute activity.
              </span>
            </div>
          </button>


          <button
            type="button"
            className="metrics-page__family metrics-page__family--memory"
            onClick={() =>
              setSelectedMetric(
                "memory.utilization",
              )
            }
          >
            <div className="metrics-page__family-icon">
              <MemoryStick
                size={19}
                strokeWidth={1.8}
                aria-hidden="true"
              />
            </div>

            <div className="metrics-page__family-content">
              <strong>
                Memory
              </strong>

              <span>
                Utilization, available memory, cache, and pressure.
              </span>
            </div>
          </button>


          <button
            type="button"
            className="metrics-page__family metrics-page__family--storage"
            onClick={() =>
              setSelectedMetric(
                "storage.utilization",
              )
            }
          >
            <div className="metrics-page__family-icon">
              <HardDrive
                size={19}
                strokeWidth={1.8}
                aria-hidden="true"
              />
            </div>

            <div className="metrics-page__family-content">
              <strong>
                Storage
              </strong>

              <span>
                Capacity, utilization, throughput, IOPS, and latency.
              </span>
            </div>
          </button>


          <button
            type="button"
            className="metrics-page__family metrics-page__family--network"
            onClick={() =>
              setSelectedMetric(
                "network.throughput",
              )
            }
          >
            <div className="metrics-page__family-icon">
              <Network
                size={19}
                strokeWidth={1.8}
                aria-hidden="true"
              />
            </div>

            <div className="metrics-page__family-content">
              <strong>
                Network
              </strong>

              <span>
                Receive, transmit, errors, drops, and throughput.
              </span>
            </div>
          </button>

        </ContentGrid>
      </ContentSection>


      {/* ===================================================
          Telemetry Coverage
          =================================================== */}

      <ContentSection>
        <ContentGrid columns={12}>

          <Card className="content-span-7">
            <CardHeader
              title="Telemetry Coverage"
              description="Metric availability across monitored infrastructure."
              icon={
                <Activity
                  size={16}
                  strokeWidth={1.8}
                />
              }
            />

            <CardContent>
              <div className="metrics-page__coverage">
                <div>
                  <span>
                    Resources
                  </span>

                  <strong>
                    --
                  </strong>
                </div>

                <div>
                  <span>
                    Metric Series
                  </span>

                  <strong>
                    --
                  </strong>
                </div>

                <div>
                  <span>
                    Samples
                  </span>

                  <strong>
                    --
                  </strong>
                </div>

                <div>
                  <span>
                    Sources
                  </span>

                  <strong>
                    --
                  </strong>
                </div>

                <div>
                  <span>
                    Oldest Sample
                  </span>

                  <strong>
                    --
                  </strong>
                </div>

                <div>
                  <span>
                    Latest Sample
                  </span>

                  <strong>
                    --
                  </strong>
                </div>
              </div>
            </CardContent>
          </Card>


          <Card className="content-span-5">
            <CardHeader
              title="Metric Query"
              description="Current metric-query execution context."
              icon={
                <Gauge
                  size={16}
                  strokeWidth={1.8}
                />
              }
            />

            <CardContent>
              <div className="metrics-page__query-state">
                <div>
                  <span>
                    Metric
                  </span>

                  <strong>
                    {selectedMetric ||
                      "--"}
                  </strong>
                </div>

                <div>
                  <span>
                    Resource
                  </span>

                  <strong>
                    {resourceFilter ===
                    "all"
                      ? "All"
                      : resourceFilter}
                  </strong>
                </div>

                <div>
                  <span>
                    Source
                  </span>

                  <strong>
                    {sourceFilter ===
                    "all"
                      ? "All"
                      : sourceFilter}
                  </strong>
                </div>

                <div>
                  <span>
                    Environment
                  </span>

                  <strong>
                    {environmentFilter ===
                    "all"
                      ? "All"
                      : environmentFilter}
                  </strong>
                </div>
              </div>
            </CardContent>
          </Card>

        </ContentGrid>
      </ContentSection>


      {/* ===================================================
          Saved Views
          =================================================== */}

      <ContentSection
        title="Saved Metric Views"
        description="Reusable metric queries and investigation views."
      >
        <EmptyState
          title="No saved metric views"
          description="Saved queries and metric investigation views will appear here when persistence is connected."
          icon={
            <Clock3
              size={25}
              strokeWidth={1.8}
            />
          }
          bordered
        />
      </ContentSection>


      {/* ===================================================
          No Data Explanation
          =================================================== */}

      <ContentSection>
        <div className="metrics-page__data-note">
          <Server
            size={18}
            strokeWidth={1.8}
            aria-hidden="true"
          />

          <div>
            <strong>
              Metric telemetry is not yet connected
            </strong>

            <span>
              The workspace is ready for OSHA's metrics query layer. Resource selectors, aggregation, time ranges, multi-series visualization, and summary statistics will populate when metric data becomes available.
            </span>
          </div>
        </div>
      </ContentSection>

    </ContentArea>
  );
}


export default MetricsPage;
