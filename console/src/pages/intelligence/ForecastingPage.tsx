import { useMutation, useQuery } from "@tanstack/react-query";
import { Cpu, TrendingUp } from "lucide-react";
import { useEffect, useMemo, useState } from "react";

import {
  ContentArea,
  ContentGrid,
} from "@/components/layout/ContentArea";
import PageHeader from "@/components/layout/PageHeader";
import Button from "@/components/ui/Button";
import Card, { CardContent, CardHeader } from "@/components/ui/Card";
import ErrorState from "@/components/feedback/ErrorState";
import Select from "@/components/ui/Select";
import StatusBadge from "@/components/ui/StatusBadge";
import IntelligenceNavigation from "@/features/intelligence/components/IntelligenceNavigation";
import ForecastExplorer from "@/features/intelligence/forecasting/components/ForecastExplorer";
import type {
  ForecastHorizon,
  ForecastMetricDefinition,
  ForecastSummary,
} from "@/features/intelligence/forecasting/components/ForecastExplorer";
import type {
  ForecastPoint,
} from "@/components/charts/ForecastChart";
import {
  forecastCapacity,
  getAcceleratorMetrics,
  getAccelerators,
} from "@/services/api/endpoints";
import type {
  AcceleratorMetricsResponse,
  CapacityMetric,
  CapacityTelemetryPoint,
} from "@/types/api";

interface MetricSample extends CapacityTelemetryPoint {}

const HORIZON_HOURS: Record<ForecastHorizon, number> = {
  "1h": 1,
  "6h": 6,
  "24h": 24,
  "7d": 7 * 24,
  "30d": 30 * 24,
};

function metricValue(
  response: AcceleratorMetricsResponse | undefined,
  metric: CapacityMetric,
): number | null {
  if (!response) {
    return null;
  }
  const raw =
    metric === "cpu"
      ? response.metrics.cpu_percent
      : response.metrics.memory?.utilization_percent;
  return typeof raw === "number" && Number.isFinite(raw) ? raw : null;
}

export default function ForecastingPage() {
  const [deviceId, setDeviceId] = useState("");
  const [metric, setMetric] = useState<"cpu" | "memory">("cpu");
  const [horizon, setHorizon] = useState<ForecastHorizon>("24h");
  const [samples, setSamples] = useState<MetricSample[]>([]);

  const acceleratorsQuery = useQuery({
    queryKey: ["forecasting", "accelerators"],
    queryFn: getAccelerators,
  });
  const availableDevices = (acceleratorsQuery.data?.devices ?? []).filter(
    (device) => device.available,
  );
  const metricsQuery = useQuery({
    queryKey: ["forecasting", "metrics", deviceId],
    queryFn: () => getAcceleratorMetrics(deviceId),
    enabled: Boolean(deviceId),
    refetchInterval: 15_000,
  });
  const forecastMutation = useMutation({
    mutationFn: forecastCapacity,
  });

  useEffect(() => {
    if (!deviceId && availableDevices.length > 0) {
      const preferred =
        availableDevices.find((device) => device.kind === "cpu") ??
        availableDevices[0];
      setDeviceId(preferred.device_id);
    }
  }, [availableDevices, deviceId]);

  const currentValue = metricValue(metricsQuery.data, metric);
  const sampleTimestamp =
    metricsQuery.data?.sampled_at ??
    metricsQuery.data?.metadata.generated_at;

  useEffect(() => {
    setSamples([]);
    forecastMutation.reset();
  }, [deviceId, metric]);

  useEffect(() => {
    if (currentValue === null || !sampleTimestamp) {
      return;
    }
    setSamples((current) => {
      if (current.some((sample) => sample.timestamp === sampleTimestamp)) {
        return current;
      }
      return [
        ...current,
        { timestamp: sampleTimestamp, value: currentValue },
      ].slice(-500);
    });
  }, [currentValue, sampleTimestamp]);

  const sortedSamples = useMemo(
    () =>
      [...samples].sort(
        (a, b) => Date.parse(a.timestamp) - Date.parse(b.timestamp),
      ),
    [samples],
  );
  const forecast = forecastMutation.data;
  const forecastStatus =
    forecast?.status === "healthy"
      ? "healthy"
      : forecast?.status === "warning"
        ? "warning"
        : forecast?.status === "critical"
          ? "critical"
          : "unknown";
  const forecastMetrics: ForecastMetricDefinition[] = [
    {
      id: "cpu",
      label: "CPU Utilization",
      unit: "%",
      description: "Live CPU utilization and projected capacity from the selected device.",
      yDomain: [0, 100],
      thresholds:
        forecast?.metric === "cpu"
          ? [{ value: forecast.threshold, label: "Capacity threshold" }]
          : [],
    },
    {
      id: "memory",
      label: "Memory Utilization",
      unit: "%",
      description: "Live memory utilization and projected capacity from the selected device.",
      yDomain: [0, 100],
      thresholds:
        forecast?.metric === "memory"
          ? [{ value: forecast.threshold, label: "Capacity threshold" }]
          : [],
    },
  ];
  const forecastPoints = forecast?.points ?? [];
  const lastForecastPoint =
    forecastPoints[forecastPoints.length - 1];
  const forecastSummary: ForecastSummary = {
    currentValue:
      forecast?.current_value ??
      currentValue,
    projectedValue:
      lastForecastPoint?.value,
    projectedChange:
      lastForecastPoint && forecast
        ? lastForecastPoint.value - forecast.current_value
        : undefined,
    confidence: forecast?.confidence,
    thresholdCrossingAt:
      forecast?.predicted_threshold_time,
    thresholdLabel: "Capacity threshold",
    status: forecast ? forecastStatus : "unknown",
    model: forecast?.model_name,
    generatedAt: forecast?.generated_at,
  };
  const explorerData: ForecastPoint[] = [
    ...sortedSamples.map((sample) => ({
      timestamp: sample.timestamp,
      actual: sample.value,
    })),
    ...forecastPoints.map((point) => ({
      timestamp: point.timestamp,
      forecast: point.value,
      lower: point.lower_bound,
      upper: point.upper_bound,
    })),
  ];

  function runForecast() {
    if (!deviceId || sortedSamples.length < 4) {
      return;
    }
    forecastMutation.mutate({
      resource_id: deviceId,
      metric,
      history: sortedSamples,
      horizon_hours: HORIZON_HOURS[horizon],
      step_minutes: horizon === "30d" ? 60 : 15,
    });
  }

  function changeMetric(value: string) {
    if (value === "cpu" || value === "memory") {
      setMetric(value);
      forecastMutation.reset();
    }
  }

  function changeHorizon(value: ForecastHorizon) {
    setHorizon(value);
    forecastMutation.reset();
  }

  function refreshForecast() {
    void metricsQuery.refetch();
    if (sortedSamples.length >= 4) {
      runForecast();
    }
  }

  return (
    <ContentArea size="wide">
      <PageHeader
        eyebrow="Intelligence"
        title="Capacity forecasting"
        description="Build a forecast from live host telemetry samples and the OSHA capacity forecasting API."
        status={
          <StatusBadge
            status={forecastMutation.isError ? "failed" : forecast ? forecastStatus : "unknown"}
            label={forecastMutation.isError ? "Forecast failed" : forecast?.status ?? "Collecting samples"}
            size="sm"
          />
        }
      />

      <IntelligenceNavigation />

      <ContentGrid columns={12}>
        <Card className="content-span-4">
          <CardHeader
            title="Live sample collection"
            description="The Console samples the selected live device every 15 seconds while this page is open."
            icon={<Cpu size={17} strokeWidth={1.8} />}
          />
          <CardContent>
            <div className="osha-feature-form">
              <Select
                label="Device"
                value={deviceId}
                onChange={(event) => {
                  setDeviceId(event.target.value);
                  forecastMutation.reset();
                }}
                options={availableDevices.map((device) => ({
                  value: device.device_id,
                  label: `${device.name ?? device.device_id} · ${device.kind}`,
                }))}
                placeholder="Select an available device"
                fullWidth
                disabled={availableDevices.length === 0}
              />
              <Select
                label="Metric"
                value={metric}
                onChange={(event) => changeMetric(event.target.value)}
                options={[
                  { value: "cpu", label: "CPU utilization" },
                  { value: "memory", label: "Memory utilization" },
                ]}
                fullWidth
              />
              <div className="osha-feature-summary">
                <div>
                  <span className="osha-feature-label">Current reading</span>
                  <strong>{currentValue === null ? "Unavailable" : `${currentValue.toFixed(1)}%`}</strong>
                </div>
                <div>
                  <span className="osha-feature-label">Samples</span>
                  <strong>{sortedSamples.length}</strong>
                </div>
              </div>
              {acceleratorsQuery.isError && (
                <ErrorState
                  title="Could not load accelerator inventory"
                  error={acceleratorsQuery.error}
                  size="sm"
                  showTechnicalDetails
                  onRetry={() => void acceleratorsQuery.refetch()}
                />
              )}
              {metricsQuery.isError && (
                <ErrorState
                  title="Live telemetry is unavailable"
                  error={metricsQuery.error}
                  size="sm"
                  showTechnicalDetails
                  onRetry={() => void metricsQuery.refetch()}
                />
              )}
              {forecastMutation.isError && (
                <ErrorState
                  title="Forecast request failed"
                  error={forecastMutation.error}
                  size="sm"
                  showTechnicalDetails
                />
              )}
              <Button
                variant="primary"
                loading={forecastMutation.isPending}
                disabled={sortedSamples.length < 4}
                onClick={runForecast}
                leftIcon={<TrendingUp size={15} />}
              >
                Forecast from {sortedSamples.length} samples
              </Button>
            </div>
          </CardContent>
        </Card>

        <ForecastExplorer
          className="content-span-8"
          metrics={forecastMetrics}
          data={explorerData}
          summary={forecastSummary}
          selectedMetric={metric}
          onMetricChange={changeMetric}
          horizon={horizon}
          onHorizonChange={changeHorizon}
          showAggregation={false}
          loading={Boolean(deviceId) && metricsQuery.isPending}
          refreshing={
            metricsQuery.isFetching ||
            forecastMutation.isPending
          }
          onRefresh={refreshForecast}
          title="Capacity forecast"
          description="Compare live telemetry with the selected capacity forecast horizon."
          height={340}
        />
      </ContentGrid>
    </ContentArea>
  );
}
