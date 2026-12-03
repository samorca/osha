import type { TelemetryRecord } from "../../types/api";

export function numericValue(value: unknown): number | null {
  return typeof value === "number" && Number.isFinite(value) ? value : null;
}

export function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

export function mean(values: Array<number | null>): number | null {
  const reported = values.filter((value): value is number => value !== null);
  return reported.length ? reported.reduce((sum, value) => sum + value, 0) / reported.length : null;
}

interface MetricSnapshot {
  host: string;
  timestamp: number;
  values: number[];
}

function snapshots(records: TelemetryRecord[], metricName: string): MetricSnapshot[] {
  const grouped = new Map<string, MetricSnapshot>();
  for (const record of records) {
    const payload = record.record["payload"];
    if (record.signal_type !== "metric" || !isRecord(payload) || payload["name"] !== metricName) {
      continue;
    }
    const value = numericValue(payload["value"]);
    const timestamp = Date.parse(record.collected_at);
    if (value === null || !Number.isFinite(timestamp)) {
      continue;
    }
    const hostId = record.record["host_id"];
    const host = typeof hostId === "string" ? hostId : record.source;
    const key = JSON.stringify([host, timestamp]);
    const snapshot = grouped.get(key) ?? { host, timestamp, values: [] };
    snapshot.values.push(value);
    grouped.set(key, snapshot);
  }
  return [...grouped.values()];
}

function aggregate(values: number[], mode: "mean" | "sum"): number {
  const sum = values.reduce((total, value) => total + value, 0);
  return mode === "sum" ? sum : sum / values.length;
}

function latestMetricValues(records: TelemetryRecord[], metricName: string): number[][] {
  const latest = new Map<string, MetricSnapshot>();
  for (const snapshot of snapshots(records, metricName)) {
    const previous = latest.get(snapshot.host);
    if (!previous || snapshot.timestamp > previous.timestamp) {
      latest.set(snapshot.host, snapshot);
    }
  }
  return [...latest.values()].map((snapshot) => snapshot.values);
}

export function latestMetricAverage(records: TelemetryRecord[], metricName: string): number | null {
  return mean(latestMetricValues(records, metricName).map((values) => aggregate(values, "mean")));
}

export function latestMetricSum(records: TelemetryRecord[], metricName: string): number | null {
  const values = latestMetricValues(records, metricName);
  return values.length ? values.reduce((total, sample) => total + aggregate(sample, "sum"), 0) : null;
}

export interface MetricSeriesDefinition {
  key: string;
  metric: string;
  aggregate: "mean" | "sum";
  divisor?: number;
}

export interface MetricHistoryPoint {
  timestamp: number;
  [key: string]: number | null;
}

export function metricHistory(
  records: TelemetryRecord[],
  series: MetricSeriesDefinition[],
  bucketMilliseconds = 60_000,
): MetricHistoryPoint[] {
  if (!Number.isFinite(bucketMilliseconds) || bucketMilliseconds <= 0) {
    throw new RangeError("Metric history requires a positive finite bucket duration.");
  }
  const points = new Map<number, MetricHistoryPoint>();
  for (const definition of series) {
    const divisor = definition.divisor ?? 1;
    if (!Number.isFinite(divisor) || divisor <= 0) {
      throw new RangeError("Metric history requires a positive finite divisor.");
    }
    const buckets = new Map<number, Map<string, number[]>>();
    for (const snapshot of snapshots(records, definition.metric)) {
      const timestamp = Math.floor(snapshot.timestamp / bucketMilliseconds) * bucketMilliseconds;
      const hosts = buckets.get(timestamp) ?? new Map<string, number[]>();
      const values = hosts.get(snapshot.host) ?? [];
      values.push(aggregate(snapshot.values, definition.aggregate));
      hosts.set(snapshot.host, values);
      buckets.set(timestamp, hosts);
    }
    for (const [timestamp, hosts] of buckets) {
      const point = points.get(timestamp) ?? {
        ...Object.fromEntries(series.map((item) => [item.key, null])),
        timestamp,
      };
      // Average repeated snapshots per host before combining hosts.
      const values = [...hosts.values()].map((samples) => aggregate(samples, "mean"));
      point[definition.key] = aggregate(values, definition.aggregate) / divisor;
      points.set(timestamp, point);
    }
  }
  return [...points.values()].sort((left, right) => left.timestamp - right.timestamp);
}
