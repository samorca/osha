import {
  ChevronRight,
  Clock3,
  Route,
  Server,
  Timer,
} from "lucide-react";

import {
  useMemo,
  useState,
} from "react";

import EmptyState from "@/components/ui/EmptyState";
import Search from "@/components/ui/Search";
import Select from "@/components/ui/Select";
import StatusBadge from "@/components/ui/StatusBadge";
import { isWithinFeedRange } from "@/features/observability/feed";

import type {
  OperationalStatus,
} from "@/components/ui/StatusBadge";

import "./TraceExplorer.css";


/* =========================================================
   OSHA Console
   Trace Explorer
   ========================================================= */

export type TraceStatus =
  | "ok"
  | "error"
  | "unset"
  | "unknown";


export interface TraceSpanSummary {
  id: string;

  parentId?: string;

  service: string;

  operation: string;

  durationMs: number;

  status?: TraceStatus;

  startedAt?: string;
}


export interface ObservabilityTrace {
  id: string;

  rootService: string;

  operation: string;

  timestamp: string;

  durationMs: number;

  status?: TraceStatus;

  spanCount?: number | null;

  errorCount?: number | null;

  environment?: string;

  resource?: string;

  spans?: TraceSpanSummary[];

  attributes?: Record<
    string,
    string | number | boolean | null
  >;
}


export interface TraceExplorerProps {
  traces?: ObservabilityTrace[];

  loading?: boolean;

  onTraceSelect?: (
    trace: ObservabilityTrace,
  ) => void;

  className?: string;
}


/* =========================================================
   Options
   ========================================================= */

const STATUS_OPTIONS = [
  {
    value: "all",
    label: "All statuses",
  },

  {
    value: "ok",
    label: "OK",
  },

  {
    value: "error",
    label: "Error",
  },

  {
    value: "unset",
    label: "Unset",
  },

  {
    value: "unknown",
    label: "Unknown",
  },
];


const DURATION_OPTIONS = [
  {
    value: "all",
    label: "All durations",
  },

  {
    value: "fast",
    label: "Under 100 ms",
  },

  {
    value: "medium",
    label: "100 ms to 1 s",
  },

  {
    value: "slow",
    label: "Over 1 s",
  },
];


const TIME_RANGE_OPTIONS = [
  {
    value: "15m",
    label: "Last 15 minutes",
  },

  {
    value: "1h",
    label: "Last hour",
  },

  {
    value: "6h",
    label: "Last 6 hours",
  },

  {
    value: "24h",
    label: "Last 24 hours",
  },

];


/* =========================================================
   Helpers
   ========================================================= */

function traceOperationalStatus(
  status?: TraceStatus,
): OperationalStatus {
  switch (status) {
    case "ok":
      return "healthy";

    case "error":
      return "critical";

    case "unset":
    case "unknown":
    default:
      return "unknown";
  }
}


function formatDuration(
  durationMs: number,
): string {
  if (
    !Number.isFinite(
      durationMs,
    )
  ) {
    return "--";
  }

  if (durationMs < 1) {
    return `${new Intl.NumberFormat(
      undefined,
      {
        maximumFractionDigits: 2,
      },
    ).format(durationMs)} ms`;
  }

  if (durationMs < 1000) {
    return `${new Intl.NumberFormat(
      undefined,
      {
        maximumFractionDigits: 1,
      },
    ).format(durationMs)} ms`;
  }

  return `${new Intl.NumberFormat(
    undefined,
    {
      maximumFractionDigits: 2,
    },
  ).format(
    durationMs / 1000,
  )} s`;
}


function formatTimestamp(
  timestamp: string,
): string {
  const date =
    new Date(timestamp);

  if (
    Number.isNaN(
      date.getTime(),
    )
  ) {
    return timestamp;
  }

  return new Intl.DateTimeFormat(
    undefined,
    {
      year: "2-digit",
      month: "2-digit",
      day: "2-digit",
      hour: "2-digit",
      minute: "2-digit",
      second: "2-digit",
    },
  ).format(date);
}


function matchesDuration(
  durationMs: number,
  filter: string,
): boolean {
  switch (filter) {
    case "fast":
      return durationMs < 100;

    case "medium":
      return (
        durationMs >= 100 &&
        durationMs <= 1000
      );

    case "slow":
      return durationMs > 1000;

    case "all":
    default:
      return true;
  }
}


/* =========================================================
   Skeleton
   ========================================================= */

function TraceSkeleton() {
  return (
    <div
      className="trace-explorer__row trace-explorer__row--loading"
      aria-hidden="true"
    >
      <div className="trace-explorer__skeleton trace-explorer__skeleton--time" />
      <div className="trace-explorer__skeleton trace-explorer__skeleton--service" />
      <div className="trace-explorer__skeleton trace-explorer__skeleton--operation" />
      <div className="trace-explorer__skeleton trace-explorer__skeleton--duration" />
      <div className="trace-explorer__skeleton trace-explorer__skeleton--status" />
    </div>
  );
}


/* =========================================================
   TraceExplorer
   ========================================================= */

export function TraceExplorer({
  traces = [],
  loading = false,
  onTraceSelect,
  className,
}: TraceExplorerProps) {
  const [query, setQuery] =
    useState("");

  const [
    statusFilter,
    setStatusFilter,
  ] = useState("all");

  const [
    durationFilter,
    setDurationFilter,
  ] = useState("all");

  const [
    timeRange,
    setTimeRange,
  ] = useState("1h");


  const filteredTraces =
    useMemo(() => {
      const search =
        query
          .trim()
          .toLowerCase();
      const now = Date.now();


      return traces.filter(
        (trace) => {
          const status =
            trace.status ??
            "unknown";


          const matchesStatus =
            statusFilter === "all" ||
            status ===
              statusFilter;


          const durationMatches =
            matchesDuration(
              trace.durationMs,
              durationFilter,
            );


          const matchesQuery =
            search.length === 0 ||
            trace.id
              .toLowerCase()
              .includes(search) ||
            trace.rootService
              .toLowerCase()
              .includes(search) ||
            trace.operation
              .toLowerCase()
              .includes(search) ||
            trace.resource
              ?.toLowerCase()
              .includes(search) ||
            trace.environment
              ?.toLowerCase()
              .includes(search);


          return (
            isWithinFeedRange(trace.timestamp, timeRange, now) &&
            matchesStatus &&
            durationMatches &&
            matchesQuery
          );
        },
      );
    }, [
      traces,
      query,
      statusFilter,
      durationFilter,
      timeRange,
    ]);


  const classes = [
    "trace-explorer",
  ];

  if (className) {
    classes.push(className);
  }


  return (
    <div className={classes.join(" ")}>

      {/* ---------------------------------------------------
          Controls
          --------------------------------------------------- */}

      <div className="trace-explorer__controls">
        <div className="trace-explorer__search">
          <Search
            value={query}
            onValueChange={
              setQuery
            }
            placeholder="Search trace ID, service, operation, or resource..."
            fullWidth
            clearable
          />
        </div>

        <Select
          aria-label="Trace status"
          value={statusFilter}
          onChange={(event) =>
            setStatusFilter(
              event.target.value,
            )
          }
          options={STATUS_OPTIONS}
          selectSize="sm"
        />

        <Select
          aria-label="Trace duration"
          value={durationFilter}
          onChange={(event) =>
            setDurationFilter(
              event.target.value,
            )
          }
          options={
            DURATION_OPTIONS
          }
          selectSize="sm"
        />

        <Select
          aria-label="Trace time range"
          value={timeRange}
          onChange={(event) =>
            setTimeRange(
              event.target.value,
            )
          }
          options={
            TIME_RANGE_OPTIONS
          }
          selectSize="sm"
        />

        <div className="trace-explorer__context">
          <Clock3
            size={14}
            strokeWidth={1.8}
            aria-hidden="true"
          />

          <span>
            {traces.length === 0
              ? "--"
              : filteredTraces.length}
          </span>
        </div>
      </div>


      {/* ---------------------------------------------------
          Header
          --------------------------------------------------- */}

      <div className="trace-explorer__header">
        <span>
          Timestamp
        </span>

        <span>
          Service
        </span>

        <span>
          Operation
        </span>

        <span>
          Duration
        </span>

        <span>
          Spans
        </span>

        <span>
          Status
        </span>

        <span />
      </div>


      {/* ---------------------------------------------------
          Trace List
          --------------------------------------------------- */}

      <div className="trace-explorer__list">
        {loading ? (
          Array.from({
            length: 7,
          }).map((_, index) => (
            <TraceSkeleton
              key={index}
            />
          ))
        ) : filteredTraces.length === 0 ? (
          <EmptyState
            title={
              traces.length === 0
                ? "No trace data"
                : "No matching traces"
            }
            description={
              traces.length === 0
                ? "Distributed traces will appear here when tracing data is connected."
                : "No traces match the current search and filter selection."
            }
            icon={
              <Route
                size={25}
                strokeWidth={1.8}
              />
            }
            size="lg"
          />
        ) : (
          filteredTraces.map(
            (trace) => (
              <button
                key={trace.id}
                type="button"
                className="trace-explorer__row"
                onClick={() =>
                  onTraceSelect?.(
                    trace,
                  )
                }
              >
                <span className="trace-explorer__timestamp">
                  {formatTimestamp(
                    trace.timestamp,
                  )}
                </span>

                <span className="trace-explorer__service">
                  <Server
                    size={11}
                    strokeWidth={1.8}
                    aria-hidden="true"
                  />

                  {trace.rootService}
                </span>

                <span className="trace-explorer__operation">
                  {trace.operation}
                </span>

                <span className="trace-explorer__duration">
                  <Timer
                    size={11}
                    strokeWidth={1.8}
                    aria-hidden="true"
                  />

                  {formatDuration(
                    trace.durationMs,
                  )}
                </span>

                <span className="trace-explorer__spans">
                  {trace.spanCount ??
                    "--"}
                </span>

                <StatusBadge
                  status={
                    traceOperationalStatus(
                      trace.status,
                    )
                  }
                  label={
                    trace.status ??
                    "unknown"
                  }
                  size="sm"
                  showDot
                />

                <ChevronRight
                  className="trace-explorer__chevron"
                  size={15}
                  strokeWidth={1.8}
                  aria-hidden="true"
                />
              </button>
            ),
          )
        )}
      </div>
    </div>
  );
}


export default TraceExplorer;
