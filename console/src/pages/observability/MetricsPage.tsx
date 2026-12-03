import {
  Activity,
  Cpu,
  Gauge,
  HardDrive,
  MemoryStick,
  Network,
  RefreshCw,
} from "lucide-react";

import {
  useEffect,
  useMemo,
  useState,
} from "react";

import {
  keepPreviousData,
  useQuery,
} from "@tanstack/react-query";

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
import { aggregateMetricSamples, type MetricAggregation } from "@/features/observability/metrics/aggregation";

import ObservabilityNavigation from "@/features/observability/components/ObservabilityNavigation";

import type {
  MetricDefinition,
  MetricTimeRange,
} from "@/features/observability/metrics/components/MetricExplorer";

import type {
  TimeSeriesPoint,
} from "@/components/charts/TimeSeriesChart";

import {
  getTelemetryMetrics,
} from "@/services/api/endpoints";

import "./MetricsPage.css";


const RANGE_MINUTES: Record<MetricTimeRange, number> = {
  "15m": 15,
  "1h": 60,
  "6h": 360,
  "24h": 1_440,
  "7d": 10_080,
  "30d": 43_200,
};

const FAMILIES = [
  {
    id: "cpu",
    label: "CPU",
    search: "cpu",
    description: "Utilization, load, saturation, and compute activity.",
    className: "cpu",
    icon: <Cpu size={19} strokeWidth={1.8} aria-hidden="true" />,
  },
  {
    id: "memory",
    label: "Memory",
    search: "memory",
    description: "Utilization, available memory, cache, and pressure.",
    className: "memory",
    icon: <MemoryStick size={19} strokeWidth={1.8} aria-hidden="true" />,
  },
  {
    id: "storage",
    label: "Storage",
    search: "disk|storage|filesystem",
    description: "Capacity, utilization, throughput, IOPS, and latency.",
    className: "storage",
    icon: <HardDrive size={19} strokeWidth={1.8} aria-hidden="true" />,
  },
  {
    id: "network",
    label: "Network",
    search: "network|interface|packet",
    description: "Receive, transmit, errors, drops, and throughput.",
    className: "network",
    icon: <Network size={19} strokeWidth={1.8} aria-hidden="true" />,
  },
];


function formatTime(value?: string): string {
  if (!value) {
    return "--";
  }
  const date = new Date(value);
  return Number.isNaN(date.getTime())
    ? "--"
    : date.toLocaleString();
}


export function MetricsPage() {
  const [query, setQuery] = useState("");
  const [sourceFilter, setSourceFilter] = useState("all");
  const [resourceFilter, setResourceFilter] = useState("all");
  const [selectedMetric, setSelectedMetric] = useState("");
  const [timeRange, setTimeRange] = useState<MetricTimeRange>("1h");
  const [aggregation, setAggregation] = useState<MetricAggregation>("avg");

  const metricsQuery = useQuery({
    queryKey: [
      "telemetry",
      "metrics",
      sourceFilter,
      resourceFilter,
      selectedMetric,
      timeRange,
    ],
    queryFn: () =>
      getTelemetryMetrics({
        rangeMinutes: RANGE_MINUTES[timeRange],
        source:
          sourceFilter === "linux" || sourceFilter === "kubernetes"
            ? sourceFilter
            : undefined,
        resourceId: resourceFilter === "all" ? undefined : resourceFilter,
        metricName: selectedMetric || undefined,
      }),
    refetchInterval: 30_000,
    retry: 1,
    placeholderData: keepPreviousData,
  });

  const catalog = metricsQuery.data?.metrics ?? [];
  const availableMetrics = useMemo(
    () =>
      catalog.filter((metric) =>
        metric.name.toLowerCase().includes(query.trim().toLowerCase()),
      ),
    [catalog, query],
  );

  useEffect(() => {
    if (metricsQuery.isPending || metricsQuery.isPlaceholderData || metricsQuery.isError) {
      return;
    }
    if (!availableMetrics.some((metric) => metric.name === selectedMetric)) {
      setSelectedMetric(availableMetrics[0]?.name ?? "");
    }
  }, [availableMetrics, selectedMetric, metricsQuery.isPending, metricsQuery.isPlaceholderData, metricsQuery.isError]);

  const metricDefinitions = useMemo<MetricDefinition[]>(
    () =>
      availableMetrics.map((metric) => ({
        id: metric.name,
        label: metric.name,
        unit: metric.unit ?? undefined,
        description: `Persisted ${metric.unit ?? "numeric"} samples from Linux and Kubernetes collectors.`,
        series: [
          {
            key: "value",
            name: metric.name,
            unit: metric.unit ?? undefined,
            color: "var(--chart-primary)",
          },
        ],
      })),
    [availableMetrics],
  );

  const chartData = useMemo<TimeSeriesPoint[]>(
    () => aggregateMetricSamples(metricsQuery.data?.samples ?? [], aggregation),
    [metricsQuery.data?.samples, aggregation],
  );

  const metricResources = (metricsQuery.data?.resources ?? []).filter(
    (resource) => sourceFilter === "all" || resource.source === sourceFilter,
  );
  const sourceOptions = [
    { value: "all", label: "All sources" },
    ...[...new Set((metricsQuery.data?.resources ?? []).map((item) => item.source))]
      .map((source) => ({ value: source, label: source })),
  ];
  const resourceOptions = [
    { value: "all", label: "All resources" },
    ...metricResources.map((resource) => ({
      value: resource.resource_id,
      label: resource.resource_name ?? resource.resource_id,
    })),
  ];
  const sources = new Set(metricResources.map((resource) => resource.source));
  const samples = metricsQuery.data?.samples ?? [];
  const latestSample = samples.at(-1);
  const sampleAgeMs = latestSample
    ? Date.now() - new Date(latestSample.timestamp).getTime()
    : Number.POSITIVE_INFINITY;
  const sampleStatus = metricsQuery.isError
    ? "critical"
    : metricsQuery.isPending || !latestSample
      ? "unknown"
      : sampleAgeMs > 5 * 60_000
        ? "warning"
        : "healthy";

  function selectFamily(search: string) {
    const expression = new RegExp(search, "i");
    const matchingMetric = catalog.find((metric) => expression.test(metric.name));
    if (matchingMetric) {
      setQuery("");
      setSelectedMetric(matchingMetric.name);
    }
  }

  return (
    <ContentArea size="wide" className="metrics-page">
      <PageHeader
        eyebrow="Observability"
        title="Metrics"
        description="Explore persisted Linux and Kubernetes metric samples across monitored resources and time ranges."
        status={
          <div className="metrics-page__header-status">
            <StatusBadge
              status={sampleStatus}
              label={
                metricsQuery.isError
                  ? "Telemetry unavailable"
                  : metricsQuery.isPending
                    ? "Loading"
                    : latestSample
                      ? sampleAgeMs > 5 * 60_000
                        ? "Stale samples"
                        : "Live samples"
                      : "No samples"
              }
              size="sm"
            />
            <span>Last sample {formatTime(latestSample?.timestamp)}</span>
          </div>
        }
        actions={
          <Button
            variant="secondary"
            size="sm"
            onClick={() => void metricsQuery.refetch()}
            disabled={metricsQuery.isFetching}
            leftIcon={<RefreshCw size={15} strokeWidth={1.8} />}
          >
            Refresh
          </Button>
        }
      />

      <ObservabilityNavigation />

      <div className="metrics-page__scope">
        <div className="metrics-page__search">
          <Search
            value={query}
            onValueChange={setQuery}
            placeholder="Search metrics..."
            fullWidth
            clearable
          />
        </div>
        <Select
          label="Source"
          value={sourceFilter}
          onChange={(event) => {
            setSourceFilter(event.target.value);
            setResourceFilter("all");
          }}
          options={sourceOptions}
          selectSize="sm"
        />
        <Select
          label="Resource"
          value={resourceFilter}
          onChange={(event) => setResourceFilter(event.target.value)}
          options={resourceOptions}
          selectSize="sm"
        />
      </div>

      {metricsQuery.isError && (
        <EmptyState
          title="Metric query unavailable"
          description="The telemetry API could not retrieve persisted metric samples."
          compact
        />
      )}

      <ContentSection>
        <p className="metrics-page__aggregation-note">
          Aggregation combines samples at each collection timestamp. Percentiles use linear interpolation.
        </p>
        <MetricExplorer
          metrics={metricDefinitions}
          data={chartData}
          selectedMetric={selectedMetric}
          onMetricChange={setSelectedMetric}
          aggregation={aggregation}
          onAggregationChange={setAggregation}
          timeRange={timeRange}
          onTimeRangeChange={setTimeRange}
          loading={metricsQuery.isPending}
          refreshing={metricsQuery.isFetching}
          onRefresh={() => void metricsQuery.refetch()}
          height={360}
        />
      </ContentSection>

      <ContentSection
        title="Metric Families"
        description="Choose a collected metric by infrastructure category."
      >
        <ContentGrid columns={4}>
          {FAMILIES.map((family) => (
            <button
              key={family.id}
              type="button"
              className={`metrics-page__family metrics-page__family--${family.className}`}
              disabled={!catalog.some((metric) => new RegExp(family.search, "i").test(metric.name))}
              onClick={() => selectFamily(family.search)}
            >
              <div className="metrics-page__family-icon">{family.icon}</div>
              <div className="metrics-page__family-content">
                <strong>{family.label}</strong>
                <span>{family.description}</span>
              </div>
            </button>
          ))}
        </ContentGrid>
      </ContentSection>

      <ContentSection>
        <ContentGrid columns={12}>
          <Card className="content-span-7">
            <CardHeader
              title="Telemetry Coverage"
              description="Metric availability in the selected environment and time range."
              icon={<Activity size={16} strokeWidth={1.8} />}
            />
            <CardContent>
              <div className="metrics-page__coverage">
                <div><span>Resources</span><strong>{metricResources.length}</strong></div>
                <div><span>Metric Series</span><strong>{catalog.length}</strong></div>
                <div><span>Selected Samples</span><strong>{samples.length}</strong></div>
                <div><span>Sources</span><strong>{sources.size}</strong></div>
                <div><span>Oldest Sample</span><strong>{formatTime(samples[0]?.timestamp)}</strong></div>
                <div><span>Latest Sample</span><strong>{formatTime(latestSample?.timestamp)}</strong></div>
              </div>
            </CardContent>
          </Card>

          <Card className="content-span-5">
            <CardHeader
              title="Metric Query"
              description="Current environment-scoped query."
              icon={<Gauge size={16} strokeWidth={1.8} />}
            />
            <CardContent>
              <div className="metrics-page__query-state">
                <div><span>Metric</span><strong>{selectedMetric || "--"}</strong></div>
                <div><span>Resource</span><strong>{resourceFilter === "all" ? "All" : resourceFilter}</strong></div>
                <div><span>Source</span><strong>{sourceFilter === "all" ? "All" : sourceFilter}</strong></div>
                <div><span>Environment</span><strong>{metricsQuery.data?.environment_id ?? "--"}</strong></div>
              </div>
            </CardContent>
          </Card>
        </ContentGrid>
      </ContentSection>
    </ContentArea>
  );
}


export default MetricsPage;
