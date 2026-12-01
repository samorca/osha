"use client";

import {
  useInfiniteQuery,
} from "@tanstack/react-query";

import {
  ChevronLeft,
  ChevronRight,
  RefreshCw,
  Search,
  SlidersHorizontal,
} from "lucide-react";

import {
  useMemo,
  useState,
} from "react";

import {
  getTelemetryRecords,
} from "@/services/api/endpoints";

import type {
  TelemetryRecord,
  TelemetryRecordsResponse,
} from "@/types/api";

import "./findings.css";


const FINDING_RANGE_MINUTES = 43_200;
const API_PAGE_SIZE = 1_000;
const TABLE_PAGE_SIZE = 10;

const SEVERITIES = [
  "critical",
  "high",
  "medium",
  "low",
  "info",
  "unknown",
] as const;

type Severity = typeof SEVERITIES[number];
type SeverityFilter = "all" | Severity;
type FindingSort = "newest" | "oldest" | "severity";

interface SecurityFinding {
  key: string;
  id: string;
  title: string;
  description: string | null;
  severity: Severity;
  asset: string | null;
  environment: string;
  source: TelemetryRecord["source"];
  observedAt: string;
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function nonEmptyString(value: unknown): string | null {
  return typeof value === "string" && value.trim().length > 0
    ? value.trim()
    : null;
}

function normalizeSeverity(value: unknown): Severity {
  if (typeof value !== "string") {
    return "unknown";
  }

  const severity = value.toLowerCase();
  return SEVERITIES.includes(severity as Severity)
    ? severity as Severity
    : "unknown";
}

function mapSecurityObservation(record: TelemetryRecord): SecurityFinding | null {
  if (record.signal_type !== "security_observation") {
    return null;
  }

  const payload = record.record["payload"];
  if (!isRecord(payload) || payload["compliant"] !== false) {
    return null;
  }

  const title = nonEmptyString(payload["name"]);
  if (!title) {
    return null;
  }

  const id = nonEmptyString(payload["observation_id"]) ?? record.record_id;
  const asset = nonEmptyString(payload["resource_id"]);
  const observedAt =
    nonEmptyString(payload["observed_at"]) ?? record.collected_at;

  return {
    key: `${record.source}:${id}:${asset ?? ""}`,
    id,
    title,
    description: nonEmptyString(payload["description"]),
    severity: normalizeSeverity(payload["severity"]),
    asset,
    environment: record.environment_id,
    source: record.source,
    observedAt,
  };
}

function latestUniqueFindings(
  records: TelemetryRecord[],
): SecurityFinding[] {
  const findings = new Map<string, SecurityFinding>();

  for (const record of records) {
    const finding = mapSecurityObservation(record);
    if (finding && !findings.has(finding.key)) {
      findings.set(finding.key, finding);
    }
  }

  return [...findings.values()];
}

function formatSeverity(severity: Severity): string {
  return severity === "unknown"
    ? "Unknown"
    : severity[0].toUpperCase() + severity.slice(1);
}

function formatTimestamp(timestamp: string): string {
  const date = new Date(timestamp);
  return Number.isNaN(date.getTime())
    ? "—"
    : date.toLocaleString();
}

export default function FindingsPage() {
  const [severity, setSeverity] = useState<SeverityFilter>("all");
  const [search, setSearch] = useState("");
  const [environment, setEnvironment] = useState("all");
  const [source, setSource] = useState("all");
  const [sort, setSort] = useState<FindingSort>("newest");
  const [filtersOpen, setFiltersOpen] = useState(false);
  const [page, setPage] = useState(1);
  const [expandedFinding, setExpandedFinding] = useState<string | null>(null);

  const findingsQuery = useInfiniteQuery<
    TelemetryRecordsResponse,
    Error,
    { pages: TelemetryRecordsResponse[]; pageParams: number[] },
    string[],
    number
  >({
    queryKey: ["security-findings", String(FINDING_RANGE_MINUTES)],
    initialPageParam: 0,
    queryFn: ({ pageParam }) =>
      getTelemetryRecords({
        rangeMinutes: FINDING_RANGE_MINUTES,
        signalTypes: ["security_observation"],
        limit: API_PAGE_SIZE,
        offset: pageParam,
      }),
    getNextPageParam: (lastPage) => {
      const { has_more, offset, returned } = lastPage.pagination;
      return has_more ? offset + returned : undefined;
    },
  });

  const records = useMemo(
    () => findingsQuery.data?.pages.flatMap((result) => result.records) ?? [],
    [findingsQuery.data],
  );
  const findings = useMemo(
    () => latestUniqueFindings(records),
    [records],
  );

  const environmentOptions = useMemo(
    () => [...new Set(findings.map((finding) => finding.environment))].sort(),
    [findings],
  );
  const sourceOptions = useMemo(
    () => [...new Set(findings.map((finding) => finding.source))].sort(),
    [findings],
  );

  const severityCounts = useMemo(() => {
    const counts = new Map<SeverityFilter, number>([
      ["all", findings.length],
      ...SEVERITIES.map((value) => [value, 0] as [Severity, number]),
    ]);

    for (const finding of findings) {
      counts.set(finding.severity, (counts.get(finding.severity) ?? 0) + 1);
    }

    return counts;
  }, [findings]);

  const filteredFindings = useMemo(() => {
    const normalizedSearch = search.trim().toLowerCase();
    const filtered = findings.filter((finding) => {
      const matchesSeverity =
        severity === "all" || finding.severity === severity;
      const matchesEnvironment =
        environment === "all" || finding.environment === environment;
      const matchesSource = source === "all" || finding.source === source;
      const matchesSearch =
        !normalizedSearch ||
        [
          finding.id,
          finding.title,
          finding.description,
          finding.asset,
          finding.environment,
          finding.source,
        ]
          .filter(Boolean)
          .join(" ")
          .toLowerCase()
          .includes(normalizedSearch);

      return (
        matchesSeverity &&
        matchesEnvironment &&
        matchesSource &&
        matchesSearch
      );
    });

    return filtered.sort((left, right) => {
      if (sort === "severity") {
        return SEVERITIES.indexOf(left.severity) -
          SEVERITIES.indexOf(right.severity);
      }

      const timestampDifference =
        new Date(left.observedAt).getTime() -
        new Date(right.observedAt).getTime();
      return sort === "newest"
        ? -timestampDifference
        : timestampDifference;
    });
  }, [environment, findings, search, severity, sort, source]);

  const pageCount = Math.max(
    1,
    Math.ceil(filteredFindings.length / TABLE_PAGE_SIZE),
  );
  const currentPage = Math.min(page, pageCount);
  const startIndex = (currentPage - 1) * TABLE_PAGE_SIZE;
  const visibleFindings = filteredFindings.slice(
    startIndex,
    startIndex + TABLE_PAGE_SIZE,
  );
  function clearFilters() {
    setSeverity("all");
    setSearch("");
    setEnvironment("all");
    setSource("all");
    setSort("newest");
    setPage(1);
  }

  function selectSeverity(value: SeverityFilter) {
    setSeverity(value);
    setPage(1);
  }

  const isInitialLoading = findingsQuery.isPending;
  const requestFailed = findingsQuery.isError && !findingsQuery.data;

  return (
    <div className="findings-page">
      <header className="findings-page-header">
        <div>
          <span className="findings-eyebrow">Security posture</span>
          <h1>Findings</h1>
          <p>
            Current non-compliant security observations reported by connected
            collectors.
          </p>
        </div>

        <div className="findings-header-actions">
          <button
            className="findings-create-filter"
            onClick={() => setFiltersOpen((open) => !open)}
            type="button"
          >
            <SlidersHorizontal aria-hidden="true" size={16} />
            Filters
          </button>
          <button
            aria-label="Refresh findings"
            className="findings-filter-button"
            disabled={findingsQuery.isFetching}
            onClick={() => void findingsQuery.refetch()}
            type="button"
          >
            <RefreshCw aria-hidden="true" size={16} />
            Refresh
          </button>
        </div>
      </header>

      <section aria-label="Finding severity" className="findings-severity-tabs">
        {(["all", ...SEVERITIES] as SeverityFilter[]).map((value) => (
          <button
            aria-pressed={severity === value}
            className={severity === value ? "is-active" : ""}
            key={value}
            onClick={() => selectSeverity(value)}
            type="button"
          >
            <span>{value === "all" ? "All" : formatSeverity(value)}</span>
            <strong>
              {isInitialLoading
                ? "—"
                : requestFailed
                  ? "Unavailable"
                  : (severityCounts.get(value) ?? 0).toLocaleString()}
            </strong>
          </button>
        ))}
      </section>

      <section className="findings-toolbar">
        <label className="findings-search">
          <Search aria-hidden="true" size={16} />
          <input
            aria-label="Search findings"
            onChange={(event) => {
              setSearch(event.target.value);
              setPage(1);
            }}
            placeholder="Search findings, assets, sources..."
            type="search"
            value={search}
          />
        </label>

        <label className="findings-sort">
          <span>Sort</span>
          <select
            aria-label="Sort findings"
            onChange={(event) => {
              setSort(event.target.value as FindingSort);
              setPage(1);
            }}
            value={sort}
          >
            <option value="newest">Newest observed</option>
            <option value="oldest">Oldest observed</option>
            <option value="severity">Severity</option>
          </select>
        </label>
      </section>

      {filtersOpen && (
        <section aria-label="Finding filters" className="findings-filter-panel">
          <div className="findings-filter-grid">
            <label>
              <span>Environment</span>
              <select
                onChange={(event) => {
                  setEnvironment(event.target.value);
                  setPage(1);
                }}
                value={environment}
              >
                <option value="all">All environments</option>
                {environmentOptions.map((value) => (
                  <option key={value} value={value}>{value}</option>
                ))}
              </select>
            </label>

            <label>
              <span>Source</span>
              <select
                onChange={(event) => {
                  setSource(event.target.value);
                  setPage(1);
                }}
                value={source}
              >
                <option value="all">All sources</option>
                {sourceOptions.map((value) => (
                  <option key={value} value={value}>{value}</option>
                ))}
              </select>
            </label>
          </div>

          <div className="findings-filter-footer">
            <button onClick={clearFilters} type="button">Clear filters</button>
            <button
              className="findings-apply-filter"
              onClick={() => setFiltersOpen(false)}
              type="button"
            >
              Close
            </button>
          </div>
        </section>
      )}

      <section className="findings-table-panel">
        <div className="findings-table-meta">
          <div>
            <strong>
              {requestFailed
                ? "Unavailable"
                : findings.length.toLocaleString()}
            </strong>
            <span>unique non-compliant findings loaded</span>
          </div>
          <span>
            {requestFailed
              ? "Security observations API unavailable"
              : `${records.length.toLocaleString()} API observations · last 30 days`}
          </span>
        </div>

        {findingsQuery.isError && findingsQuery.data && (
          <p role="alert">
            Could not refresh findings. Showing the most recent API results
            already loaded.
          </p>
        )}

        {isInitialLoading ? (
          <div className="findings-empty" role="status">
            Loading security observations from the API…
          </div>
        ) : requestFailed ? (
          <div className="findings-empty" role="alert">
            <h2>Findings unavailable</h2>
            <p>The security observations API could not be reached.</p>
            <button
              onClick={() => void findingsQuery.refetch()}
              type="button"
            >
              Retry
            </button>
          </div>
        ) : filteredFindings.length === 0 ? (
          <div className="findings-empty">
            <h2>
              {findings.length === 0
                ? "No non-compliant observations"
                : "No findings match these filters"}
            </h2>
            <p>
              {findings.length === 0
                ? "The API returned no security observations marked non-compliant in the selected time window."
                : "Adjust the search or filters to broaden the results."}
            </p>
            {findings.length > 0 && (
              <button onClick={clearFilters} type="button">
                Clear filters
              </button>
            )}
          </div>
        ) : (
          <div className="findings-table-scroll">
            <table className="findings-table">
              <thead>
                <tr>
                  <th>Severity</th>
                  <th>Finding</th>
                  <th>Asset</th>
                  <th>Environment</th>
                  <th>Source</th>
                  <th>Compliance</th>
                  <th>Observed</th>
                  <th><span className="findings-visually-hidden">Details</span></th>
                </tr>
              </thead>
              <tbody>
                {visibleFindings.map((finding) => (
                  <FragmentRow
                    expanded={expandedFinding === finding.key}
                    finding={finding}
                    key={finding.key}
                    onToggle={() => {
                      setExpandedFinding((current) =>
                        current === finding.key ? null : finding.key,
                      );
                    }}
                  />
                ))}
              </tbody>
            </table>
          </div>
        )}

        <footer className="findings-pagination">
          <div>
            Showing{" "}
            <strong>
              {filteredFindings.length === 0
                ? 0
                : startIndex + 1}
            </strong>
            {"–"}
            <strong>
              {Math.min(startIndex + TABLE_PAGE_SIZE, filteredFindings.length)}
            </strong>
            {" of "}
            <strong>{filteredFindings.length.toLocaleString()}</strong>
            {" loaded findings"}
          </div>

          <div className="findings-pagination-controls">
            <button
              aria-label="Previous page"
              disabled={currentPage <= 1}
              onClick={() => setPage((value) => Math.max(1, value - 1))}
              type="button"
            >
              <ChevronLeft aria-hidden="true" size={16} />
            </button>
            <span>{currentPage} / {pageCount}</span>
            <button
              aria-label="Next page"
              disabled={currentPage >= pageCount}
              onClick={() => setPage((value) => Math.min(pageCount, value + 1))}
              type="button"
            >
              <ChevronRight aria-hidden="true" size={16} />
            </button>
          </div>

          {findingsQuery.hasNextPage && (
            <button
              className="findings-load-more"
              disabled={findingsQuery.isFetchingNextPage}
              onClick={() => void findingsQuery.fetchNextPage()}
              type="button"
            >
              {findingsQuery.isFetchingNextPage
                ? "Loading older observations…"
                : "Load older observations"}
            </button>
          )}
        </footer>
      </section>

      <aside className="findings-api-notice">
        Counts reflect unique non-compliant observations returned by the
        environment-scoped telemetry API. Older records can be loaded on demand;
        risk scores and ownership are not shown because the API does not provide
        them.
      </aside>
    </div>
  );
}

function FragmentRow({
  expanded,
  finding,
  onToggle,
}: {
  expanded: boolean;
  finding: SecurityFinding;
  onToggle: () => void;
}) {
  return (
    <>
      <tr>
        <td>
          <SeverityBadge severity={finding.severity} />
        </td>
        <td>
          <div className="findings-title">
            <strong>{finding.title}</strong>
            <span>{finding.id}</span>
          </div>
        </td>
        <td>
          <span className="findings-asset">
            {finding.asset ?? "—"}
          </span>
        </td>
        <td>
          <span className="findings-environment">
            {finding.environment || "—"}
          </span>
        </td>
        <td>{finding.source}</td>
        <td>
          <span className="findings-status is-noncompliant">Non-compliant</span>
        </td>
        <td>
          <span className="findings-age">
            {formatTimestamp(finding.observedAt)}
          </span>
        </td>
        <td>
          <button
            aria-expanded={expanded}
            aria-label={`${expanded ? "Hide" : "Show"} details for ${finding.id}`}
            className="findings-row-action"
            onClick={onToggle}
            type="button"
          >
            {expanded ? "−" : "+"}
          </button>
        </td>
      </tr>
      {expanded && (
        <tr>
          <td colSpan={8}>
            <div className="findings-detail">
              <strong>Observation details</strong>
              <p>{finding.description ?? "No description was returned by the API."}</p>
              <span>
                {finding.source} · {finding.environment} ·{" "}
                {formatTimestamp(finding.observedAt)}
              </span>
            </div>
          </td>
        </tr>
      )}
    </>
  );
}

function SeverityBadge({ severity }: { severity: Severity }) {
  return (
    <span className={`findings-severity is-${severity}`}>
      <span aria-hidden="true" />
      {formatSeverity(severity)}
    </span>
  );
}
