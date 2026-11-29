import {
  Activity,
  BrainCircuit,
  ChevronRight,
  Clock3,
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

import "./AnomalyExplorer.css";


/* =========================================================
   OSHA Console
   Anomaly Explorer
   ========================================================= */

export type AnomalySeverity =
  | "critical"
  | "high"
  | "medium"
  | "low"
  | "info"
  | "unknown";


export type AnomalyState =
  | "active"
  | "investigating"
  | "acknowledged"
  | "resolved"
  | "suppressed"
  | "unknown";


export interface AnomalyDetection {
  id: string;

  title: string;

  description?: string;

  severity?: AnomalySeverity;

  state?: AnomalyState;

  operationalStatus?: OperationalStatus;

  score?: number | null;

  confidence?: number | null;

  metric?: string;

  resourceId?: string;

  resourceName?: string;

  resourceType?: string;

  source?: string;

  environment?: string;

  detectedAt: string;

  updatedAt?: string;

  duration?: string;

  correlatedEvents?: number | null;

  correlatedResources?: number | null;

  model?: string;

  metadata?: Record<
    string,
    string | number | boolean | null
  >;
}


export interface AnomalyExplorerProps {
  anomalies?: AnomalyDetection[];

  loading?: boolean;

  onAnomalySelect?: (
    anomaly: AnomalyDetection,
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
    value: "acknowledged",
    label: "Acknowledged",
  },

  {
    value: "resolved",
    label: "Resolved",
  },

  {
    value: "suppressed",
    label: "Suppressed",
  },

  {
    value: "unknown",
    label: "Unknown",
  },
];


const RESOURCE_TYPE_OPTIONS = [
  {
    value: "all",
    label: "All resource types",
  },

  {
    value: "host",
    label: "Host",
  },

  {
    value: "node",
    label: "Node",
  },

  {
    value: "pod",
    label: "Pod",
  },

  {
    value: "container",
    label: "Container",
  },

  {
    value: "service",
    label: "Service",
  },

  {
    value: "storage",
    label: "Storage",
  },

  {
    value: "database",
    label: "Database",
  },

  {
    value: "accelerator",
    label: "Accelerator",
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
  severity?: AnomalySeverity,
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
  severity?: AnomalySeverity,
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
  state?: AnomalyState,
): string {
  switch (state) {
    case "active":
      return "Active";

    case "investigating":
      return "Investigating";

    case "acknowledged":
      return "Acknowledged";

    case "resolved":
      return "Resolved";

    case "suppressed":
      return "Suppressed";

    case "unknown":
    default:
      return "Unknown";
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


function formatPercent(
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

  return `${new Intl.NumberFormat(
    undefined,
    {
      maximumFractionDigits: 1,
    },
  ).format(percentage)}%`;
}


function formatScore(
  score?: number | null,
): string {
  if (
    score === undefined ||
    score === null ||
    !Number.isFinite(score)
  ) {
    return "--";
  }

  return new Intl.NumberFormat(
    undefined,
    {
      maximumFractionDigits: 2,
    },
  ).format(score);
}


/* =========================================================
   Loading Item
   ========================================================= */

function AnomalySkeleton() {
  return (
    <div
      className="anomaly-explorer__item anomaly-explorer__item--loading"
      aria-hidden="true"
    >
      <div className="anomaly-explorer__skeleton-icon" />

      <div className="anomaly-explorer__skeleton-content">
        <div className="anomaly-explorer__skeleton anomaly-explorer__skeleton--title" />

        <div className="anomaly-explorer__skeleton anomaly-explorer__skeleton--description" />

        <div className="anomaly-explorer__skeleton anomaly-explorer__skeleton--metadata" />
      </div>

      <div className="anomaly-explorer__skeleton anomaly-explorer__skeleton--score" />
    </div>
  );
}


/* =========================================================
   Anomaly Explorer
   ========================================================= */

export function AnomalyExplorer({
  anomalies = [],
  loading = false,
  onAnomalySelect,
  className,
}: AnomalyExplorerProps) {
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
    resourceTypeFilter,
    setResourceTypeFilter,
  ] = useState("all");

  const [
    timeRange,
    setTimeRange,
  ] = useState("24h");


  const filteredAnomalies =
    useMemo(() => {
      const search =
        query
          .trim()
          .toLowerCase();


      return anomalies.filter(
        (anomaly) => {
          const severity =
            anomaly.severity ??
            "unknown";

          const state =
            anomaly.state ??
            "unknown";

          const resourceType =
            anomaly.resourceType ??
            "unknown";


          const matchesSeverity =
            severityFilter === "all" ||
            severity ===
              severityFilter;


          const matchesState =
            stateFilter === "all" ||
            state ===
              stateFilter;


          const matchesResourceType =
            resourceTypeFilter === "all" ||
            resourceType.toLowerCase() ===
              resourceTypeFilter;


          const matchesSearch =
            search.length === 0 ||
            anomaly.id
              .toLowerCase()
              .includes(search) ||
            anomaly.title
              .toLowerCase()
              .includes(search) ||
            anomaly.description
              ?.toLowerCase()
              .includes(search) ||
            anomaly.metric
              ?.toLowerCase()
              .includes(search) ||
            anomaly.resourceName
              ?.toLowerCase()
              .includes(search) ||
            anomaly.resourceId
              ?.toLowerCase()
              .includes(search) ||
            anomaly.source
              ?.toLowerCase()
              .includes(search) ||
            anomaly.model
              ?.toLowerCase()
              .includes(search);


          return (
            matchesSeverity &&
            matchesState &&
            matchesResourceType &&
            matchesSearch
          );
        },
      );
    }, [
      anomalies,
      query,
      severityFilter,
      stateFilter,
      resourceTypeFilter,
    ]);


  const classes = [
    "anomaly-explorer",
  ];

  if (className) {
    classes.push(className);
  }


  return (
    <div className={classes.join(" ")}>

      {/* ---------------------------------------------------
          Controls
          --------------------------------------------------- */}

      <div className="anomaly-explorer__controls">
        <div className="anomaly-explorer__search">
          <Search
            value={query}
            onValueChange={
              setQuery
            }
            placeholder="Search anomalies by resource, metric, model, or description..."
            fullWidth
            clearable
          />
        </div>

        <Select
          aria-label="Anomaly severity"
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
          aria-label="Anomaly state"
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
          aria-label="Anomaly resource type"
          value={
            resourceTypeFilter
          }
          onChange={(event) =>
            setResourceTypeFilter(
              event.target.value,
            )
          }
          options={
            RESOURCE_TYPE_OPTIONS
          }
          selectSize="sm"
        />

        <Select
          aria-label="Anomaly time range"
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

        <div className="anomaly-explorer__context">
          <Clock3
            size={14}
            strokeWidth={1.8}
            aria-hidden="true"
          />

          <span>
            {anomalies.length === 0
              ? "--"
              : filteredAnomalies.length}
          </span>
        </div>
      </div>


      {/* ---------------------------------------------------
          Column Header
          --------------------------------------------------- */}

      <div className="anomaly-explorer__header">
        <span>
          Detection
        </span>

        <span>
          Resource
        </span>

        <span>
          Severity
        </span>

        <span>
          State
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
          Detections
          --------------------------------------------------- */}

      <div className="anomaly-explorer__list">
        {loading ? (
          Array.from({
            length: 7,
          }).map((_, index) => (
            <AnomalySkeleton
              key={index}
            />
          ))
        ) : filteredAnomalies.length === 0 ? (
          <EmptyState
            title={
              anomalies.length === 0
                ? "No anomaly data"
                : "No matching anomalies"
            }
            description={
              anomalies.length === 0
                ? "Anomaly detections will appear here when intelligence data is connected."
                : "No anomaly detections match the current search and filter selection."
            }
            icon={
              <BrainCircuit
                size={26}
                strokeWidth={1.8}
              />
            }
            size="lg"
          />
        ) : (
          filteredAnomalies.map(
            (anomaly) => {
              const severity =
                anomaly.severity ??
                "unknown";

              const state =
                anomaly.state ??
                "unknown";


              return (
                <button
                  key={anomaly.id}
                  type="button"
                  className="anomaly-explorer__item"
                  onClick={() =>
                    onAnomalySelect?.(
                      anomaly,
                    )
                  }
                >

                  {/* ----------------------------------------
                      Detection
                      ---------------------------------------- */}

                  <div className="anomaly-explorer__detection">
                    <div
                      className={[
                        "anomaly-explorer__icon",
                        `anomaly-explorer__icon--${severity}`,
                      ].join(" ")}
                      aria-hidden="true"
                    >
                      <Activity
                        size={17}
                        strokeWidth={1.8}
                      />
                    </div>

                    <div className="anomaly-explorer__detection-copy">
                      <span className="anomaly-explorer__title">
                        {anomaly.title}
                      </span>

                      <span className="anomaly-explorer__metric">
                        {anomaly.metric ??
                          anomaly.description ??
                          anomaly.id}
                      </span>
                    </div>
                  </div>


                  {/* ----------------------------------------
                      Resource
                      ---------------------------------------- */}

                  <div className="anomaly-explorer__resource">
                    <Server
                      size={12}
                      strokeWidth={1.8}
                      aria-hidden="true"
                    />

                    <div>
                      <span>
                        {anomaly.resourceName ??
                          anomaly.resourceId ??
                          "--"}
                      </span>

                      <small>
                        {anomaly.resourceType ??
                          "Resource"}
                      </small>
                    </div>
                  </div>


                  {/* ----------------------------------------
                      Severity
                      ---------------------------------------- */}

                  <StatusBadge
                    status={
                      anomaly.operationalStatus ??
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
                      "anomaly-explorer__state",
                      `anomaly-explorer__state--${state}`,
                    ].join(" ")}
                  >
                    {stateLabel(state)}
                  </span>


                  {/* ----------------------------------------
                      Score
                      ---------------------------------------- */}

                  <span className="anomaly-explorer__score">
                    {formatScore(
                      anomaly.score,
                    )}
                  </span>


                  {/* ----------------------------------------
                      Confidence
                      ---------------------------------------- */}

                  <span className="anomaly-explorer__confidence">
                    {formatPercent(
                      anomaly.confidence,
                    )}
                  </span>


                  {/* ----------------------------------------
                      Detected
                      ---------------------------------------- */}

                  <span className="anomaly-explorer__timestamp">
                    {formatTimestamp(
                      anomaly.detectedAt,
                    )}
                  </span>


                  <ChevronRight
                    className="anomaly-explorer__chevron"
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


export default AnomalyExplorer;
