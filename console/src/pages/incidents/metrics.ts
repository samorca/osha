export type IncidentChartHours = 1 | 6 | 24;

interface IncidentReading {
  createdAt: string;
  severity?: string;
}

export function incidentReadings(
  incidents: readonly IncidentReading[],
  hours: IncidentChartHours,
  observedAt: number,
) {
  if (![1, 6, 24].includes(hours) || !Number.isFinite(observedAt)) {
    throw new RangeError("Incident charts require a valid observation time and range.");
  }
  const bucketMs = (hours === 1 ? 5 : hours === 6 ? 30 : 60) * 60_000;
  const start = observedAt - hours * 3_600_000;
  const arrivals = Array.from({ length: hours * 3_600_000 / bucketMs }, (_, index) => ({
    timestamp: start + index * bucketMs,
    created: 0,
  }));
  const severity = { critical: 0, high: 0, medium: 0, low: 0, info: 0, unknown: 0 };
  let total = 0;
  for (const incident of incidents) {
    const createdAt = Date.parse(incident.createdAt);
    if (!Number.isFinite(createdAt) || createdAt < start || createdAt > observedAt) {
      continue;
    }
    const index = Math.min(arrivals.length - 1, Math.floor((createdAt - start) / bucketMs));
    arrivals[index].created += 1;
    const level = incident.severity?.toLowerCase();
    switch (level) {
      case "critical":
      case "high":
      case "medium":
      case "low":
      case "info":
        severity[level] += 1;
        break;
      default:
        severity.unknown += 1;
    }
    total += 1;
  }
  return { arrivals, severity, total };
}
