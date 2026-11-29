import {
  Activity,
  BrainCircuit,
  ChevronRight,
  Clock3,
  GitBranch,
  Network,
  Server,
} from "lucide-react";

import {
  useMemo,
  useState,
} from "react";

import EmptyState from "@/components/ui/EmptyState";
import Search from "@/components/ui/Search";
import Select from "@/components/ui/Select";
import StatusBadge from "@/components/ui/StatusBadge";

import type {
  OperationalStatus,
} from "@/components/ui/StatusBadge";

import "./CorrelationExplorer.css";


/* =========================================================
   OSHA Console
   Correlation Explorer
   ========================================================= */

export type CorrelationSeverity =
  | "critical"
  | "high"
  | "medium"
  | "low"
  | "info"
  | "unknown";


export type CorrelationState =
  | "active"
  | "investigating"
  | "confirmed"
  | "dismissed"
  | "resolved"
  | "unknown";


export type CorrelationType =
  | "temporal"
  | "resource"
  | "metric"
  | "event"
  | "incident"
  | "dependency"
  | "behavioral"
  | "other";


export interface CorrelationFinding {
  id: string;

  title: string;

  description?: string;

  severity?: CorrelationSeverity;

  state?: CorrelationState;

  type?: CorrelationType;

  operationalStatus?: OperationalStatus;

  score?: number | null;

  confidence?: number | null;

  primaryResourceId?: string;

  primaryResourceName?: string;

  primaryResourceType?: string;

  resourceCount?: number | null;

  anomalyCount?: number | null;

  eventCount?: number | null;

  incidentCount?: number | null;

  evidenceCount?: number | null;

  source?: string;

  environment?: string;

  model?: string;

  detectedAt: string;

  updatedAt?: string;

  duration?: string;

  metadata?: Record<
    string,
    string | number | boolean | null
  >;
}


export interface CorrelationExplorerProps {
  correlations?: CorrelationFinding[];

  loading?: boolean;

  onCorrelationSelect?: (
    correlation: CorrelationFinding,
  ) => void;

  className?: string;
}


/* =========================================================
   Options
   ========================================================= */

const SEVERITY_OPTIONS = [
  {
    value: "all",
    label: "All severities",
  },

  {
    value: "critical",
    label: "Critical",
  },

  {
    value: "high",
    label: "High",
  },

  {
    value: "medium",
    label: "Medium",
  },

  {
    value: "low",
    label: "Low",
  },

  {
    value: "info",
    label: "Info",
  },

  {
    value: "unknown",
    label: "Unknown",
  },
];


const STATE_OPTIONS = [
  {
    value: "all",
    label: "All states",
  },

  {
    value: "active",
    label: "Active",
  },

  {
    value: "investigating",
    label: "Investigating",
  },

  {
    value: "confirmed",
    label: "Confirmed",
  },

  {
    value: "dismissed",
    label: "Dismissed",
  },

  {
    value: "resolved",
    label: "Resolved",
  },

  {
    value: "unknown",
    label: "Unknown",
  },
];


const TYPE_OPTIONS = [
  {
    value: "all",
    label: "All correlation types",
  },

  {
    value: "temporal",
    label: "Temporal",
  },

  {
    value: "resource",
    label: "Resource",
  },

  {
    value: "metric",
    label: "Metric",
  },

  {
    value: "event",
    label: "Event",
  },

  {
    value: "incident",
    label: "Incident",
  },

  {
    value: "dependency",
    label: "Dependency",
  },

  {
    value: "behavioral",
    label: "Behavioral",
  },
];


const TIME_RANGE_OPTIONS = [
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

  {
    value: "30d",
    label: "Last 30 days",
  },
];


/* =========================================================
   Helpers
   ========================================================= */

function severityStatus(
  severity?: CorrelationSeverity,
): OperationalStatus {
  switch (severity) {
    case "critical":
    case "high":
      return "critical";

    case "medium":
      return "warning";

    case "low":
    case "info":
      return "info";

    case "unknown":
    default:
      return "unknown";
  }
}


function severityLabel(
  severity?: CorrelationSeverity,
): string {
  switch (severity) {
    case "critical":
      return "Critical";

    case "high":
      return "High";

    case "medium":
      return "Medium";

    case "low":
      return "Low";

    case "info":
      return "Info";

    case "unknown":
    default:
      return "Unknown";
  }
}


function stateLabel(
  state?: CorrelationState,
): string {
  switch (state) {
    case "active":
      return "Active";

    case "investigating":
      return "Investigating";

    case "confirmed":
      return "Confirmed";

    case "dismissed":
      return "Dismissed";

    case "resolved":
      return "Resolved";

    case "unknown":
    default:
      return "Unknown";
  }
}


function typeLabel(
  type?: CorrelationType,
): string {
  switch (type) {
    case "temporal":
      return "Temporal";

    case "resource":
      return "Resource";

    case "metric":
      return "Metric";

    case "event":
      return "Event";

    case "incident":
      return "Incident";

    case "dependency":
      return "Dependency";

    case "behavioral":
      return "Behavioral";

    case "other":
    default:
      return "Other";
  }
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


function formatNumber(
  value?: number | null,
  maximumFractionDigits = 2,
): string {
  if (
    value === undefined ||
    value === null ||
    !Number.isFinite(value)
  ) {
    return "--";
  }

  return new Intl.NumberFormat(
    undefined,
    {
      maximumFractionDigits,
    },
  ).format(value);
}


function formatConfidence(
  value?: number | null,
): string {
  if (
    value === undefined ||
    value === null ||
    !Number.isFinite(value)
  ) {
    return "--";
  }

  const percentage =
    value >= 0 &&
    value <= 1
      ? value * 100
      : value;

  return `${formatNumber(
    percentage,
    1,
  )}%`;
}


/* =========================================================
   Evidence Summary
   ========================================================= */

function EvidenceSummary({
  correlation,
}: {
  correlation: CorrelationFinding;
}) {
  return (
    <div className="correlation-explorer__evidence">
      <span>
        <Server
          size={11}
          strokeWidth={1.8}
          aria-hidden="true"
        />

        {correlation.resourceCount ??
          "--"}
      </span>

      <span>
        <BrainCircuit
          size={11}
          strokeWidth={1.8}
          aria-hidden="true"
        />

        {correlation.anomalyCount ??
          "--"}
      </span>

      <span>
        <Activity
          size={11}
          strokeWidth={1.8}
          aria-hidden="true"
        />

        {correlation.eventCount ??
          "--"}
      </span>
    </div>
  );
}


/* =========================================================
   Loading Row
   ========================================================= */

function CorrelationSkeleton() {
  return (
    <div
      className="correlation-explorer__item correlation-explorer__item--loading"
      aria-hidden="true"
    >
      <div className="correlation-explorer__skeleton-icon" />

      <div className="correlation-explorer__skeleton-content">
        <div className="correlation-explorer__skeleton correlation-explorer__skeleton--title" />

        <div className="correlation-explorer__skeleton correlation-explorer__skeleton--description" />

        <div className="correlation-explorer__skeleton correlation-explorer__skeleton--metadata" />
      </div>

      <div className="correlation-explorer__skeleton correlation-explorer__skeleton--score" />
    </div>
  );
}


/* =========================================================
   CorrelationExplorer
   ========================================================= */

export function CorrelationExplorer({
  correlations = [],
  loading = false,
  onCorrelationSelect,
  className,
}: CorrelationExplorerProps) {
  const [query, setQuery] =
    useState("");

  const [
    severityFilter,
    setSeverityFilter,
  ] = useState("all");

  const [
    stateFilter,
    setStateFilter,
  ] = useState("active");

  const [
    typeFilter,
    setTypeFilter,
  ] = useState("all");

  const [
    timeRange,
    setTimeRange,
  ] = useState("24h");


  const filteredCorrelations =
    useMemo(() => {
      const search =
        query
          .trim()
          .toLowerCase();


      return correlations.filter(
        (correlation) => {
          const severity =
            correlation.severity ??
            "unknown";

          const state =
            correlation.state ??
            "unknown";

          const type =
            correlation.type ??
            "other";


          const matchesSeverity =
            severityFilter === "all" ||
            severity ===
              severityFilter;


          const matchesState =
            stateFilter === "all" ||
            state ===
              stateFilter;


          const matchesType =
            typeFilter === "all" ||
            type === typeFilter;


          const matchesSearch =
            search.length === 0 ||
            correlation.id
              .toLowerCase()
              .includes(search) ||
            correlation.title
              .toLowerCase()
              .includes(search) ||
            correlation.description
              ?.toLowerCase()
              .includes(search) ||
            correlation.primaryResourceName
              ?.toLowerCase()
              .includes(search) ||
            correlation.primaryResourceId
              ?.toLowerCase()
              .includes(search) ||
            correlation.source
              ?.toLowerCase()
              .includes(search) ||
            correlation.model
              ?.toLowerCase()
              .includes(search);


          return (
            matchesSeverity &&
            matchesState &&
            matchesType &&
            matchesSearch
          );
        },
      );
    }, [
      correlations,
      query,
      severityFilter,
      stateFilter,
      typeFilter,
    ]);


  const classes = [
    "correlation-explorer",
  ];

  if (className) {
    classes.push(className);
  }


  return (
    <div className={classes.join(" ")}>

      {/* ---------------------------------------------------
          Controls
          --------------------------------------------------- */}

      <div className="correlation-explorer__controls">
        <div className="correlation-explorer__search">
          <Search
            value={query}
            onValueChange={
              setQuery
            }
            placeholder="Search correlations by resource, model, source, or description..."
            fullWidth
            clearable
          />
        </div>

        <Select
          aria-label="Correlation severity"
          value={
            severityFilter
          }
          onChange={(event) =>
            setSeverityFilter(
              event.target.value,
            )
          }
          options={
            SEVERITY_OPTIONS
          }
          selectSize="sm"
        />

        <Select
          aria-label="Correlation state"
          value={stateFilter}
          onChange={(event) =>
            setStateFilter(
              event.target.value,
            )
          }
          options={STATE_OPTIONS}
          selectSize="sm"
        />

        <Select
          aria-label="Correlation type"
          value={typeFilter}
          onChange={(event) =>
            setTypeFilter(
              event.target.value,
            )
          }
          options={TYPE_OPTIONS}
          selectSize="sm"
        />

        <Select
          aria-label="Correlation time range"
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

        <div className="correlation-explorer__context">
          <Clock3
            size={14}
            strokeWidth={1.8}
            aria-hidden="true"
          />

          <span>
            {correlations.length === 0
              ? "--"
              : filteredCorrelations.length}
          </span>
        </div>
      </div>


      {/* ---------------------------------------------------
          Header
          --------------------------------------------------- */}

      <div className="correlation-explorer__header">
        <span>
          Finding
        </span>

        <span>
          Primary Resource
        </span>

        <span>
          Type
        </span>

        <span>
          Severity
        </span>

        <span>
          State
        </span>

        <span>
          Evidence
        </span>

        <span>
          Score
        </span>

        <span>
          Confidence
        </span>

        <span>
          Detected
        </span>

        <span />
      </div>


      {/* ---------------------------------------------------
          Findings
          --------------------------------------------------- */}

      <div className="correlation-explorer__list">
        {loading ? (
          Array.from({
            length: 7,
          }).map((_, index) => (
            <CorrelationSkeleton
              key={index}
            />
          ))
        ) : filteredCorrelations.length ===
          0 ? (
          <EmptyState
            title={
              correlations.length === 0
                ? "No correlation data"
                : "No matching correlations"
            }
            description={
              correlations.length === 0
                ? "Correlated anomalies, events, incidents, and resource relationships will appear here when intelligence data is connected."
                : "No correlation findings match the current search and filter selection."
            }
            icon={
              <GitBranch
                size={26}
                strokeWidth={1.8}
              />
            }
            size="lg"
          />
        ) : (
          filteredCorrelations.map(
            (correlation) => {
              const severity =
                correlation.severity ??
                "unknown";

              const state =
                correlation.state ??
                "unknown";


              return (
                <button
                  key={correlation.id}
                  type="button"
                  className="correlation-explorer__item"
                  onClick={() =>
                    onCorrelationSelect?.(
                      correlation,
                    )
                  }
                >

                  {/* ----------------------------------------
                      Finding
                      ---------------------------------------- */}

                  <div className="correlation-explorer__finding">
                    <div
                      className={[
                        "correlation-explorer__icon",
                        `correlation-explorer__icon--${severity}`,
                      ].join(" ")}
                      aria-hidden="true"
                    >
                      <GitBranch
                        size={17}
                        strokeWidth={1.8}
                      />
                    </div>

                    <div className="correlation-explorer__finding-copy">
                      <span className="correlation-explorer__title">
                        {correlation.title}
                      </span>

                      <span className="correlation-explorer__description">
                        {correlation.description ??
                          correlation.id}
                      </span>
                    </div>
                  </div>


                  {/* ----------------------------------------
                      Primary Resource
                      ---------------------------------------- */}

                  <div className="correlation-explorer__resource">
                    <Server
                      size={12}
                      strokeWidth={1.8}
                      aria-hidden="true"
                    />

                    <div>
                      <span>
                        {correlation.primaryResourceName ??
                          correlation.primaryResourceId ??
                          "--"}
                      </span>

                      <small>
                        {correlation.primaryResourceType ??
                          "Resource"}
                      </small>
                    </div>
                  </div>


                  {/* ----------------------------------------
                      Type
                      ---------------------------------------- */}

                  <span className="correlation-explorer__type">
                    <Network
                      size={11}
                      strokeWidth={1.8}
                      aria-hidden="true"
                    />

                    {typeLabel(
                      correlation.type,
                    )}
                  </span>


                  {/* ----------------------------------------
                      Severity
                      ---------------------------------------- */}

                  <StatusBadge
                    status={
                      correlation.operationalStatus ??
                      severityStatus(
                        severity,
                      )
                    }
                    label={
                      severityLabel(
                        severity,
                      )
                    }
                    size="sm"
                    showDot
                  />


                  {/* ----------------------------------------
                      State
                      ---------------------------------------- */}

                  <span
                    className={[
                      "correlation-explorer__state",
                      `correlation-explorer__state--${state}`,
                    ].join(" ")}
                  >
                    {stateLabel(state)}
                  </span>


                  {/* ----------------------------------------
                      Evidence
                      ---------------------------------------- */}

                  <EvidenceSummary
                    correlation={
                      correlation
                    }
                  />


                  {/* ----------------------------------------
                      Score
                      ---------------------------------------- */}

                  <span className="correlation-explorer__score">
                    {formatNumber(
                      correlation.score,
                    )}
                  </span>


                  {/* ----------------------------------------
                      Confidence
                      ---------------------------------------- */}

                  <span className="correlation-explorer__confidence">
                    {formatConfidence(
                      correlation.confidence,
                    )}
                  </span>


                  {/* ----------------------------------------
                      Detected
                      ---------------------------------------- */}

                  <span className="correlation-explorer__timestamp">
                    {formatTimestamp(
                      correlation.detectedAt,
                    )}
                  </span>


                  <ChevronRight
                    className="correlation-explorer__chevron"
                    size={15}
                    strokeWidth={1.8}
                    aria-hidden="true"
                  />
                </button>
              );
            },
          )
        )}
      </div>
    </div>
  );
}


export default CorrelationExplorer;
