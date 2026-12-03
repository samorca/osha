interface ScopeRecord {
  source?: string;
  rootService?: string;
  environment?: string;
  resource?: string;
}

const RANGE_MS: Record<string, number> = {
  "15m": 15 * 60_000,
  "1h": 60 * 60_000,
  "6h": 6 * 60 * 60_000,
  "24h": 24 * 60 * 60_000,
};

export function isWithinFeedRange(timestamp: string, range: string, now = Date.now()): boolean {
  const duration = RANGE_MS[range];
  if (duration === undefined) throw new RangeError(`Unsupported feed time range: ${range}`);
  const time = new Date(timestamp).getTime();
  return Number.isFinite(time) && time >= now - duration && time <= now;
}

export function scopeOptions(values: (string | undefined)[], label: string) {
  return [
    { value: "all", label },
    ...[...new Set(values.filter((value): value is string => Boolean(value)))]
      .sort()
      .map((value) => ({ value, label: value })),
  ];
}

export function filterScope<T extends ScopeRecord>(
  records: T[],
  source: string,
  resource: string,
  environment: string,
): T[] {
  return records.filter((record) =>
    (source === "all" || (record.source ?? record.rootService) === source)
    && (resource === "all" || record.resource === resource)
    && (environment === "all" || record.environment === environment),
  );
}

export function uniqueCount(values: (string | undefined)[]): number {
  return new Set(values.filter(Boolean)).size;
}

export function formatFeedTime(value?: string): string {
  if (!value) return "--";
  const date = new Date(value);
  return Number.isNaN(date.getTime()) ? "--" : date.toLocaleString();
}

export function p95Duration(values: number[]): number | undefined {
  const sorted = values.filter(Number.isFinite).sort((a, b) => a - b);
  return sorted.length ? sorted[Math.ceil(sorted.length * 0.95) - 1] : undefined;
}
