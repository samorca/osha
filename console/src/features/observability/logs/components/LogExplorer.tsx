import {
  ChevronRight,
  Clock3,
  FileText,
  Server,
} from "lucide-react";

import {
  useMemo,
  useState,
} from "react";

import EmptyState from "@/components/ui/EmptyState";
import Search from "@/components/ui/Search";
import Select from "@/components/ui/Select";

import "./LogExplorer.css";


/* =========================================================
   OSHA Console
   Log Explorer
   ========================================================= */

export type LogLevel =
  | "trace"
  | "debug"
  | "info"
  | "warning"
  | "error"
  | "critical"
  | "unknown";


export interface ObservabilityLog {
  id: string;

  timestamp: string;

  level?: LogLevel;

  message: string;

  source?: string;

  resource?: string;

  service?: string;

  namespace?: string;

  environment?: string;

  traceId?: string;

  metadata?: Record<
    string,
    string | number | boolean | null
  >;
}


export interface LogExplorerProps {
  logs?: ObservabilityLog[];

  loading?: boolean;

  onLogSelect?: (
    log: ObservabilityLog,
  ) => void;

  className?: string;
}


/* =========================================================
   Options
   ========================================================= */

const LEVEL_OPTIONS = [
  {
    value: "all",
    label: "All levels",
  },

  {
    value: "critical",
    label: "Critical",
  },

  {
    value: "error",
    label: "Error",
  },

  {
    value: "warning",
    label: "Warning",
  },

  {
    value: "info",
    label: "Info",
  },

  {
    value: "debug",
    label: "Debug",
  },

  {
    value: "trace",
    label: "Trace",
  },
];


const TIME_OPTIONS = [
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

  {
    value: "7d",
    label: "Last 7 days",
  },
];

const TIME_RANGE_MS: Record<string, number> = {
  "15m": 15 * 60 * 1000,
  "1h": 60 * 60 * 1000,
  "6h": 6 * 60 * 60 * 1000,
  "24h": 24 * 60 * 60 * 1000,
  "7d": 7 * 24 * 60 * 60 * 1000,
};


/* =========================================================
   Helpers
   ========================================================= */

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


/* =========================================================
   Loading Row
   ========================================================= */

function LogSkeleton() {
  return (
    <div
      className="log-explorer__row log-explorer__row--loading"
      aria-hidden="true"
    >
      <div className="log-explorer__skeleton log-explorer__skeleton--time" />
      <div className="log-explorer__skeleton log-explorer__skeleton--level" />
      <div className="log-explorer__skeleton log-explorer__skeleton--source" />
      <div className="log-explorer__skeleton log-explorer__skeleton--message" />
    </div>
  );
}


/* =========================================================
   LogExplorer
   ========================================================= */

export function LogExplorer({
  logs = [],
  loading = false,
  onLogSelect,
  className,
}: LogExplorerProps) {
  const [query, setQuery] =
    useState("");

  const [
    levelFilter,
    setLevelFilter,
  ] = useState("all");

  const [
    timeRange,
    setTimeRange,
  ] = useState("1h");


  const filteredLogs =
    useMemo(() => {
      const search =
        query
          .trim()
          .toLowerCase();

      const cutoff =
        Date.now() -
        TIME_RANGE_MS[timeRange];

      return logs.filter((log) => {
        const timestamp =
          new Date(log.timestamp).getTime();

        const matchesTime =
          Number.isFinite(timestamp) &&
          timestamp >= cutoff;

        const matchesLevel =
          levelFilter === "all" ||
          (log.level ?? "unknown").toLowerCase() === levelFilter;

        const metadataMatches =
          Object.entries(log.metadata ?? {}).some(
            ([key, value]) =>
              key.toLowerCase().includes(search) ||
              String(value ?? "").toLowerCase().includes(search),
          );

        const matchesSearch =
          search.length === 0 ||
          log.message.toLowerCase().includes(search) ||
          log.source?.toLowerCase().includes(search) ||
          log.resource?.toLowerCase().includes(search) ||
          log.service?.toLowerCase().includes(search) ||
          log.namespace?.toLowerCase().includes(search) ||
          log.traceId?.toLowerCase().includes(search) ||
          metadataMatches;

        return matchesTime && matchesLevel && matchesSearch;
      });
    }, [
      logs,
      query,
      levelFilter,
      timeRange,
    ]);


  const classes = [
    "log-explorer",
  ];

  if (className) {
    classes.push(className);
  }


  return (
    <div className={classes.join(" ")}>

      {/* ---------------------------------------------------
          Controls
          --------------------------------------------------- */}

      <div className="log-explorer__controls">
        <div className="log-explorer__search">
          <Search
            value={query}
            onValueChange={setQuery}
            placeholder="Search logs, resources, services, or trace IDs..."
            fullWidth
            clearable
          />
        </div>

        <Select
          aria-label="Log level"
          value={levelFilter}
          onChange={(event) =>
            setLevelFilter(
              event.target.value,
            )
          }
          options={LEVEL_OPTIONS}
          selectSize="sm"
        />

        <Select
          aria-label="Log time range"
          value={timeRange}
          onChange={(event) =>
            setTimeRange(
              event.target.value,
            )
          }
          options={TIME_OPTIONS}
          selectSize="sm"
        />

        <div className="log-explorer__context">
          <Clock3
            size={14}
            strokeWidth={1.8}
            aria-hidden="true"
          />

          <span>
            {timeRange}
          </span>

          <span>
            {logs.length === 0
              ? "--"
              : `${filteredLogs.length} of ${logs.length} logs`}
          </span>
        </div>
      </div>


      {/* ---------------------------------------------------
          Column Header
          --------------------------------------------------- */}

      <div className="log-explorer__header">
        <span>
          Timestamp
        </span>

        <span>
          Level
        </span>

        <span>
          Source
        </span>

        <span>
          Message
        </span>

        <span />
      </div>


      {/* ---------------------------------------------------
          Stream
          --------------------------------------------------- */}

      <div className="log-explorer__stream">
        {loading ? (
          Array.from({
            length: 8,
          }).map((_, index) => (
            <LogSkeleton
              key={index}
            />
          ))
        ) : filteredLogs.length === 0 ? (
          <div aria-live="polite">
            <EmptyState
              title={
                logs.length === 0
                  ? "No log data"
                  : "No matching logs"
              }
              description={
                logs.length === 0
                  ? "Log records will appear here when observability log data is connected."
                  : "No log records match the current search, level, and time filters."
              }
              icon={
                <FileText
                  size={25}
                  strokeWidth={1.8}
                />
              }
              size="lg"
            />
          </div>
        ) : (
          filteredLogs.map(
            (log) => (
              <button
                key={log.id}
                type="button"
                className="log-explorer__row"
                onClick={() =>
                  onLogSelect?.(
                    log,
                  )
                }
              >
                <span className="log-explorer__timestamp">
                  {formatTimestamp(
                    log.timestamp,
                  )}
                </span>

                <span
                  className={[
                    "log-explorer__level",
                    `log-explorer__level--${
                      log.level ??
                      "unknown"
                    }`,
                  ].join(" ")}
                >
                  {log.level ??
                    "unknown"}
                </span>

                <span className="log-explorer__source">
                  <Server
                    size={11}
                    strokeWidth={1.8}
                    aria-hidden="true"
                  />

                  {log.source ??
                    log.service ??
                    log.resource ??
                    "--"}
                </span>

                <span className="log-explorer__message">
                  {log.message}
                </span>

                <ChevronRight
                  className="log-explorer__chevron"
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


export default LogExplorer;
