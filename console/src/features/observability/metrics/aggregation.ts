export type MetricAggregation = "avg" | "min" | "max" | "sum" | "p50" | "p95" | "p99";

export function aggregateMetricSamples(
  samples: readonly { timestamp: string; value: number }[],
  aggregation: MetricAggregation,
): { timestamp: number; value: number }[] {
  const grouped = new Map<number, number[]>();
  for (const sample of samples) {
    const timestamp = Date.parse(sample.timestamp);
    if (!Number.isFinite(timestamp) || !Number.isFinite(sample.value)) {
      continue;
    }
    const values = grouped.get(timestamp) ?? [];
    values.push(sample.value);
    grouped.set(timestamp, values);
  }
  return [...grouped.entries()]
    .sort(([left], [right]) => left - right)
    .map(([timestamp, values]) => {
      values.sort((left, right) => left - right);
      let value: number;
      switch (aggregation) {
        case "min": value = values[0]; break;
        case "max": value = values[values.length - 1]; break;
        case "sum": value = values.reduce((sum, item) => sum + item, 0); break;
        case "avg": value = values.reduce((sum, item) => sum + item, 0) / values.length; break;
        default: {
          const percentile = aggregation === "p50" ? 0.5 : aggregation === "p95" ? 0.95 : 0.99;
          const index = (values.length - 1) * percentile;
          const lower = Math.floor(index);
          value = values[lower] + (values[Math.ceil(index)] - values[lower]) * (index - lower);
        }
      }
      return { timestamp, value };
    });
}
