import {
  Activity,
  ChevronRight,
  Clock3,
  Search as SearchIcon,
  Server,
  ShieldAlert,
  Users,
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

import "./IncidentExplorer.css";


/* =========================================================
   OSHA Console
   Incident Explorer
   ========================================================= */

export type IncidentSeverity =
  | "critical"
  | "high"
  | "medium"
  | "low"
  | "info"
  | "unknown";


export type IncidentState =
  | "open"
  | "acknowledged"
  | "investigating"
  | "mitigated"
  | "mitigating"
  | "monitoring"
  | "resolved"
  | "closed"
  | "suppressed"
  | "unknown";


export type IncidentSource =
  | "anomaly"
  | "correlation"
  | "prediction"
  | "event"
  | "manual"
  | "automation"
  | "other";


export interface IncidentSummary {
  id: string;

  title: string;

  description?: string;

  severity?: IncidentSeverity;

  state?: IncidentState;

  operationalStatus?: OperationalStatus;

  source?: IncidentSource | string;

  environment?: string;

  service?: string;

  primaryResourceId?: string;

  primaryResourceName?: string;

  primaryResourceType?: string;

  affectedResources?: number | null;

  affectedServices?: number | null;

  affectedUsers?: number | null;

  anomalyCount?: number | null;

  eventCount?: number | null;

  correlationCount?: number | null;

  recommendationCount?: number | null;

  assignee?: string;

  ownerTeam?: string;

  createdAt: string;

  acknowledgedAt?: string;

  updatedAt?: string;

  resolvedAt?: string;

  duration?: string;

  rootCauseConfidence?: number | null;

  metadata?: Record<
    string,
    string | number | boolean | null
  >;
}


export interface IncidentExplorerProps {
  incidents?: IncidentSummary[];

  loading?: boolean;

  initialState?: string;

  onIncidentSelect?: (
    incident: IncidentSummary,
  ) => void;

  className?: string;
}


/* =========================================================
   Filter Options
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
    label: "All active",
  },

  {
    value: "open",
    label: "Open",
  },

  {
    value: "acknowledged",
    label: "Acknowledged",
  },

  {
    value: "investigating",
    label: "Investigating",
  },

  {
    value: "mitigating",
    label: "Mitigating",
  },

  {
    value: "mitigated",
    label: "Mitigated",
  },

  {
    value: "monitoring",
    label: "Monitoring",
  },

  {
    value: "resolved",
    label: "Resolved",
  },

  {
    value: "closed",
    label: "Closed",
  },

  {
    value: "suppressed",
    label: "Suppressed",
  },
];


const SOURCE_OPTIONS = [
  {
    value: "all",
    label: "All sources",
  },

  {
    value: "anomaly",
    label: "Anomaly",
  },

  {
    value: "correlation",
    label: "Correlation",
  },

  {
    value: "prediction",
    label: "Prediction",
  },

  {
    value: "event",
    label: "Event",
  },

  {
    value: "manual",
    label: "Manual",
  },

  {
    value: "automation",
    label: "Automation",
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

  {
    value: "all",
    label: "All time",
  },
];


/* =========================================================
   Helpers
   ========================================================= */

const ACTIVE_STATES:
  IncidentState[] = [
    "open",
    "acknowledged",
    "investigating",
    "mitigated",
    "mitigating",
    "monitoring",
  ];


function severityStatus(
  severity?: IncidentSeverity,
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

    default:
      return "unknown";
  }
}


function severityLabel(
  severity?: IncidentSeverity,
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

    default:
      return "Unknown";
  }
}


function stateLabel(
  state?: IncidentState,
): string {
  switch (state) {
    case "open":
      return "Open";

    case "acknowledged":
      return "Acknowledged";

    case "investigating":
      return "Investigating";

    case "mitigated":
      return "Mitigated";

    case "mitigating":
      return "Mitigating";

    case "monitoring":
      return "Monitoring";

    case "resolved":
      return "Resolved";

    case "closed":
      return "Closed";

    case "suppressed":
      return "Suppressed";

    default:
      return "Unknown";
  }
}


function displayCount(
  value?: number | null,
): string {
  if (
    value === undefined ||
    value === null
  ) {
    return "--";
  }

  return new Intl.NumberFormat(
    undefined,
  ).format(value);
}


function formatTimestamp(
  value?: string,
): string {
  if (!value) {
    return "--";
  }

  const date =
    new Date(value);

  if (
    Number.isNaN(
      date.getTime(),
    )
  ) {
    return value;
  }

  return new Intl.DateTimeFormat(
    undefined,
    {
      year: "2-digit",
      month: "2-digit",
      day: "2-digit",
      hour: "2-digit",
      minute: "2-digit",
    },
  ).format(date);
}


function matchesStateFilter(
  state: IncidentState,
  filter: string,
): boolean {
  if (filter === "all") {
    return true;
  }

  if (filter === "active") {
    return ACTIVE_STATES.includes(
      state,
    );
  }

  return state === filter;
}


/* =========================================================
   Skeleton
   ========================================================= */

function IncidentSkeleton() {
  return (
    <div
      className="incident-explorer__item incident-explorer__item--loading"
      aria-hidden="true"
    >
      <div className="incident-explorer__skeleton-icon" />

      <div className="incident-explorer__skeleton-content">
        <div className="incident-explorer__skeleton incident-explorer__skeleton--title" />

        <div className="incident-explorer__skeleton incident-explorer__skeleton--description" />

        <div className="incident-explorer__skeleton incident-explorer__skeleton--metadata" />
      </div>

      <div className="incident-explorer__skeleton incident-explorer__skeleton--value" />
    </div>
  );
}


/* =========================================================
   Incident Explorer
   ========================================================= */

export function IncidentExplorer({
  incidents = [],
  loading = false,
  initialState = "all",
  onIncidentSelect,
  className,
}: IncidentExplorerProps) {
  const [query, setQuery] =
    useState("");

  const [
    severityFilter,
    setSeverityFilter,
  ] = useState("all");

  const [
    stateFilter,
    setStateFilter,
  ] = useState(
    initialState,
  );

  const [
    sourceFilter,
    setSourceFilter,
  ] = useState("all");

  const [
    timeRange,
    setTimeRange,
  ] = useState("24h");

  const sourceValues = [...new Set([
    ...incidents.map((incident) => incident.source)
      .filter((source): source is string => Boolean(source)),
    ...(sourceFilter === "all" ? [] : [sourceFilter]),
  ])].sort();
  const sourceOptions = sourceValues.length
    ? [
        { value: "all", label: "All sources" },
        ...sourceValues.map((source) => ({
          value: source,
          label: SOURCE_OPTIONS.find((option) => option.value === source)?.label ?? source,
        })),
      ]
    : [{ value: "all", label: "Source data unavailable" }];


  const filteredIncidents =
    useMemo(() => {
      const search =
        query
          .trim()
          .toLowerCase();
      const timeRangeHours: Record<string, number> = {
        "1h": 1,
        "6h": 6,
        "24h": 24,
        "7d": 7 * 24,
        "30d": 30 * 24,
      };
      const cutoff =
        timeRange === "all"
          ? null
          : Date.now() -
            (timeRangeHours[timeRange] ?? 24) *
              60 *
              60 *
              1000;


      return incidents.filter(
        (incident) => {
          const severity =
            incident.severity ??
            "unknown";

          const state =
            incident.state ??
            "unknown";


          const matchesSeverity =
            severityFilter === "all" ||
            severity ===
              severityFilter;


          const matchesState =
            matchesStateFilter(
              state,
              stateFilter,
            );


          const matchesSource =
            sourceFilter === "all" ||
            incident.source ===
              sourceFilter;

          const createdAt =
            Date.parse(incident.createdAt);
          const matchesTimeRange =
            cutoff === null ||
            !Number.isFinite(createdAt) ||
            createdAt >= cutoff;


          const matchesSearch =
            search.length === 0 ||
            incident.id
              .toLowerCase()
              .includes(search) ||
            incident.title
              .toLowerCase()
              .includes(search) ||
            incident.description
              ?.toLowerCase()
              .includes(search) ||
            incident.primaryResourceName
              ?.toLowerCase()
              .includes(search) ||
            incident.primaryResourceId
              ?.toLowerCase()
              .includes(search) ||
            incident.service
              ?.toLowerCase()
              .includes(search) ||
            incident.environment
              ?.toLowerCase()
              .includes(search) ||
            incident.ownerTeam
              ?.toLowerCase()
              .includes(search) ||
            incident.assignee
              ?.toLowerCase()
              .includes(search);


          return (
            matchesSeverity &&
            matchesState &&
            matchesSource &&
            matchesTimeRange &&
            matchesSearch
          );
        },
      );
    }, [
      incidents,
      query,
      severityFilter,
      stateFilter,
      sourceFilter,
      timeRange,
    ]);


  const classes = [
    "incident-explorer",
  ];

  if (className) {
    classes.push(className);
  }


  return (
    <div className={classes.join(" ")}>

      {/* ===================================================
          Controls
          =================================================== */}

      <div className="incident-explorer__controls">
        <div className="incident-explorer__search">
          <Search
            value={query}
            onValueChange={
              setQuery
            }
            placeholder="Search incidents, resources, services, teams, or IDs..."
            fullWidth
            clearable
          />
        </div>

        <Select
          aria-label="Incident severity"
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
          aria-label="Incident state"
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
          aria-label="Incident source"
          value={sourceFilter}
          onChange={(event) =>
            setSourceFilter(
              event.target.value,
            )
          }
          options={sourceOptions}
          disabled={sourceValues.length === 0}
          selectSize="sm"
        />

        <Select
          aria-label="Incident time range"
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

        <div className="incident-explorer__context">
          <SearchIcon
            size={14}
            strokeWidth={1.8}
            aria-hidden="true"
          />

          <span>
            {loading
              ? "--"
              : filteredIncidents.length}
          </span>
        </div>
      </div>


      {/* ===================================================
          Header
          =================================================== */}

      <div
        className="incident-explorer__list"
        role="region"
        aria-label="Incident results"
        tabIndex={0}
      >
      <div className="incident-explorer__header">
        <span>
          Incident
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
          Impact
        </span>

        <span>
          Owner
        </span>

        <span>
          Updated
        </span>

        <span />
      </div>


      {/* ===================================================
          Incidents
          =================================================== */}

        {loading ? (
          Array.from({
            length: 8,
          }).map((_, index) => (
            <IncidentSkeleton
              key={index}
            />
          ))
        ) : filteredIncidents.length ===
          0 ? (
          <EmptyState
            title={
              incidents.length === 0
                ? "No incident records"
                : "No matching incidents"
            }
            description={
              incidents.length === 0
                ? "No incident records have been published for this scope. Telemetry readings and loaded models alone do not mean an incident has been detected."
                : "No incidents match the current search and filter selection."
            }
            icon={
              <ShieldAlert
                size={26}
                strokeWidth={1.8}
              />
            }
            size="lg"
          />
        ) : (
          filteredIncidents.map(
            (incident) => {
              const severity =
                incident.severity ??
                "unknown";

              const state =
                incident.state ??
                "unknown";


              return (
                <button
                  key={incident.id}
                  type="button"
                  className="incident-explorer__item"
                  onClick={() =>
                    onIncidentSelect?.(
                      incident,
                    )
                  }
                >

                  {/* ----------------------------------------
                      Incident
                      ---------------------------------------- */}

                  <div className="incident-explorer__identity">
                    <div
                      className={[
                        "incident-explorer__icon",
                        `incident-explorer__icon--${severity}`,
                      ].join(" ")}
                      aria-hidden="true"
                    >
                      <ShieldAlert
                        size={17}
                        strokeWidth={1.8}
                      />
                    </div>

                    <div className="incident-explorer__identity-copy">
                      <div className="incident-explorer__title-row">
                        <span className="incident-explorer__id">
                          {incident.id}
                        </span>

                        <span className="incident-explorer__title">
                          {incident.title}
                        </span>
                        {incident.metadata?.unconfirmed && (
                          <StatusBadge status="warning" label="Unconfirmed" size="sm" />
                        )}
                      </div>

                      <span className="incident-explorer__description">
                        {incident.description ??
                          incident.service ??
                          "Operational incident"}
                      </span>

                      <div className="incident-explorer__incident-meta">
                        <span>
                          <Clock3
                            size={11}
                            strokeWidth={1.8}
                            aria-hidden="true"
                          />

                          {incident.duration ??
                            formatTimestamp(
                              incident.createdAt,
                            )}
                        </span>

                        {incident.source && (
                          <span className="incident-explorer__source">
                            {incident.source}
                          </span>
                        )}
                      </div>
                    </div>
                  </div>


                  {/* ----------------------------------------
                      Resource
                      ---------------------------------------- */}

                  <div className="incident-explorer__resource">
                    <Server
                      size={12}
                      strokeWidth={1.8}
                      aria-hidden="true"
                    />

                    <div>
                      <span>
                        {incident.primaryResourceName ??
                          incident.primaryResourceId ??
                          "--"}
                      </span>

                      <small>
                        {incident.primaryResourceType ??
                          "Resource"}
                      </small>
                    </div>
                  </div>


                  {/* ----------------------------------------
                      Severity
                      ---------------------------------------- */}

                  <StatusBadge
                    status={
                      incident.operationalStatus ??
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
                      "incident-explorer__state",
                      `incident-explorer__state--${state}`,
                    ].join(" ")}
                  >
                    {stateLabel(state)}
                  </span>


                  {/* ----------------------------------------
                      Impact
                      ---------------------------------------- */}

                  <div className="incident-explorer__impact">
                    <span
                      title="Affected resources"
                    >
                      <Server
                        size={11}
                        strokeWidth={1.8}
                        aria-hidden="true"
                      />

                      {displayCount(
                        incident.affectedResources,
                      )}
                    </span>

                    <span
                      title="Affected services"
                    >
                      <Activity
                        size={11}
                        strokeWidth={1.8}
                        aria-hidden="true"
                      />

                      {displayCount(
                        incident.affectedServices,
                      )}
                    </span>

                    <span
                      title="Affected users"
                    >
                      <Users
                        size={11}
                        strokeWidth={1.8}
                        aria-hidden="true"
                      />

                      {displayCount(
                        incident.affectedUsers,
                      )}
                    </span>
                  </div>


                  {/* ----------------------------------------
                      Owner
                      ---------------------------------------- */}

                  <div className="incident-explorer__owner">
                    <span>
                      {incident.assignee ??
                        incident.ownerTeam ??
                        "Unassigned"}
                    </span>

                    {incident.assignee &&
                      incident.ownerTeam && (
                        <small>
                          {incident.ownerTeam}
                        </small>
                      )}
                  </div>


                  {/* ----------------------------------------
                      Updated
                      ---------------------------------------- */}

                  <span className="incident-explorer__timestamp">
                    {formatTimestamp(
                      incident.updatedAt ??
                        incident.createdAt,
                    )}
                  </span>


                  <ChevronRight
                    className="incident-explorer__chevron"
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


export default IncidentExplorer;
