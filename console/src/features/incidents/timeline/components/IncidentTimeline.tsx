import {
  Activity,
  Bell,
  BrainCircuit,
  CheckCircle2,
  ChevronRight,
  Clock3,
  FileText,
  GitBranch,
  History,
  MessageSquareText,
  Route,
  Search as SearchIcon,
  Server,
  ShieldAlert,
  Sparkles,
  UserRound,
  Wrench,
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

import type {
  ComponentType,
} from "react";

import "./IncidentTimeline.css";


/* =========================================================
   OSHA Console
   Incident Timeline
   ========================================================= */

export type IncidentTimelineEntryType =
  | "incident"
  | "state-change"
  | "anomaly"
  | "correlation"
  | "prediction"
  | "metric"
  | "event"
  | "log"
  | "trace"
  | "root-cause"
  | "recommendation"
  | "remediation"
  | "comment"
  | "assignment"
  | "resolution"
  | "other";


export type IncidentTimelineSeverity =
  | "critical"
  | "warning"
  | "info"
  | "success"
  | "unknown";


export interface IncidentTimelineEntry {
  id: string;

  timestamp: string;

  type: IncidentTimelineEntryType;

  title: string;

  description?: string;

  severity?: IncidentTimelineSeverity;

  status?: OperationalStatus;

  source?: string;

  actor?: string;

  resourceId?: string;

  resourceName?: string;

  resourceType?: string;

  relatedId?: string;

  relatedType?: string;

  duration?: string;

  metadata?: Record<
    string,
    string | number | boolean | null
  >;
}


export interface IncidentTimelineProps {
  incidentId?: string;

  entries?: IncidentTimelineEntry[];

  loading?: boolean;

  onEntrySelect?: (
    entry: IncidentTimelineEntry,
  ) => void;

  className?: string;
}


/* =========================================================
   Filter Options
   ========================================================= */

const TYPE_OPTIONS = [
  {
    value: "all",
    label: "All activity",
  },

  {
    value: "incident",
    label: "Incident",
  },

  {
    value: "state-change",
    label: "State Changes",
  },

  {
    value: "anomaly",
    label: "Anomalies",
  },

  {
    value: "correlation",
    label: "Correlations",
  },

  {
    value: "prediction",
    label: "Predictions",
  },

  {
    value: "event",
    label: "Events",
  },

  {
    value: "log",
    label: "Logs",
  },

  {
    value: "trace",
    label: "Traces",
  },

  {
    value: "root-cause",
    label: "Root Cause",
  },

  {
    value: "recommendation",
    label: "Recommendations",
  },

  {
    value: "remediation",
    label: "Remediation",
  },

  {
    value: "comment",
    label: "Comments",
  },

  {
    value: "assignment",
    label: "Assignments",
  },

  {
    value: "resolution",
    label: "Resolution",
  },
];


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
    value: "warning",
    label: "Warning",
  },

  {
    value: "info",
    label: "Info",
  },

  {
    value: "success",
    label: "Success",
  },

  {
    value: "unknown",
    label: "Unknown",
  },
];


const ORDER_OPTIONS = [
  {
    value: "desc",
    label: "Newest first",
  },

  {
    value: "asc",
    label: "Oldest first",
  },
];


/* =========================================================
   Helpers
   ========================================================= */

function statusForSeverity(
  severity?: IncidentTimelineSeverity,
): OperationalStatus {
  switch (severity) {
    case "critical":
      return "critical";

    case "warning":
      return "warning";

    case "info":
      return "info";

    case "success":
      return "healthy";

    case "unknown":
    default:
      return "unknown";
  }
}


function severityLabel(
  severity?: IncidentTimelineSeverity,
): string {
  switch (severity) {
    case "critical":
      return "Critical";

    case "warning":
      return "Warning";

    case "info":
      return "Info";

    case "success":
      return "Success";

    default:
      return "Unknown";
  }
}


function typeLabel(
  type: IncidentTimelineEntryType,
): string {
  switch (type) {
    case "incident":
      return "Incident";

    case "state-change":
      return "State Change";

    case "anomaly":
      return "Anomaly";

    case "correlation":
      return "Correlation";

    case "prediction":
      return "Prediction";

    case "metric":
      return "Metric";

    case "event":
      return "Event";

    case "log":
      return "Log";

    case "trace":
      return "Trace";

    case "root-cause":
      return "Root Cause";

    case "recommendation":
      return "Recommendation";

    case "remediation":
      return "Remediation";

    case "comment":
      return "Comment";

    case "assignment":
      return "Assignment";

    case "resolution":
      return "Resolution";

    case "other":
    default:
      return "Activity";
  }
}


function iconForType(
  type: IncidentTimelineEntryType,
): ComponentType<{
  size?: number;
  strokeWidth?: number;
  "aria-hidden"?: boolean | "true" | "false";
}> {
  switch (type) {
    case "incident":
      return ShieldAlert;

    case "state-change":
      return History;

    case "anomaly":
      return BrainCircuit;

    case "correlation":
      return GitBranch;

    case "prediction":
      return Sparkles;

    case "metric":
      return Activity;

    case "event":
      return Bell;

    case "log":
      return FileText;

    case "trace":
      return Route;

    case "root-cause":
      return SearchIcon;

    case "recommendation":
    case "remediation":
      return Wrench;

    case "comment":
      return MessageSquareText;

    case "assignment":
      return UserRound;

    case "resolution":
      return CheckCircle2;

    case "other":
    default:
      return Clock3;
  }
}


function timestampValue(
  timestamp: string,
): number {
  const value =
    new Date(
      timestamp,
    ).getTime();

  return Number.isFinite(value)
    ? value
    : 0;
}


function formatDate(
  timestamp: string,
): string {
  const date =
    new Date(timestamp);

  if (
    Number.isNaN(
      date.getTime(),
    )
  ) {
    return "Unknown date";
  }

  return new Intl.DateTimeFormat(
    undefined,
    {
      year: "numeric",
      month: "long",
      day: "numeric",
    },
  ).format(date);
}


function formatTime(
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
      hour: "2-digit",
      minute: "2-digit",
      second: "2-digit",
    },
  ).format(date);
}


function formatFullTimestamp(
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
      year: "numeric",
      month: "short",
      day: "2-digit",
      hour: "2-digit",
      minute: "2-digit",
      second: "2-digit",
    },
  ).format(date);
}


/* =========================================================
   Grouping
   ========================================================= */

interface TimelineGroup {
  key: string;

  label: string;

  entries: IncidentTimelineEntry[];
}


function groupEntries(
  entries: IncidentTimelineEntry[],
): TimelineGroup[] {
  const groups =
    new Map<
      string,
      TimelineGroup
    >();


  entries.forEach(
    (entry) => {
      const date =
        new Date(
          entry.timestamp,
        );

      const key =
        Number.isNaN(
          date.getTime(),
        )
          ? "unknown"
          : [
              date.getFullYear(),
              String(
                date.getMonth() + 1,
              ).padStart(2, "0"),
              String(
                date.getDate(),
              ).padStart(2, "0"),
            ].join("-");


      if (!groups.has(key)) {
        groups.set(
          key,
          {
            key,
            label:
              formatDate(
                entry.timestamp,
              ),
            entries: [],
          },
        );
      }


      groups
        .get(key)
        ?.entries.push(entry);
    },
  );


  return Array.from(
    groups.values(),
  );
}


/* =========================================================
   Loading Entry
   ========================================================= */

function TimelineSkeleton() {
  return (
    <div
      className="incident-timeline__entry incident-timeline__entry--loading"
      aria-hidden="true"
    >
      <div className="incident-timeline__skeleton-time" />

      <div className="incident-timeline__skeleton-marker" />

      <div className="incident-timeline__skeleton-content">
        <div className="incident-timeline__skeleton incident-timeline__skeleton--title" />

        <div className="incident-timeline__skeleton incident-timeline__skeleton--description" />

        <div className="incident-timeline__skeleton incident-timeline__skeleton--metadata" />
      </div>
    </div>
  );
}


/* =========================================================
   IncidentTimeline
   ========================================================= */

export function IncidentTimeline({
  incidentId,
  entries = [],
  loading = false,
  onEntrySelect,
  className,
}: IncidentTimelineProps) {
  const [query, setQuery] =
    useState("");

  const [
    typeFilter,
    setTypeFilter,
  ] = useState("all");

  const [
    severityFilter,
    setSeverityFilter,
  ] = useState("all");

  const [
    order,
    setOrder,
  ] = useState("desc");


  const filteredEntries =
    useMemo(() => {
      const search =
        query
          .trim()
          .toLowerCase();


      return [...entries]
        .filter((entry) => {
          const severity =
            entry.severity ??
            "unknown";


          const matchesType =
            typeFilter === "all" ||
            entry.type ===
              typeFilter;


          const matchesSeverity =
            severityFilter === "all" ||
            severity ===
              severityFilter;


          const matchesSearch =
            search.length === 0 ||
            entry.id
              .toLowerCase()
              .includes(search) ||
            entry.title
              .toLowerCase()
              .includes(search) ||
            entry.description
              ?.toLowerCase()
              .includes(search) ||
            entry.source
              ?.toLowerCase()
              .includes(search) ||
            entry.actor
              ?.toLowerCase()
              .includes(search) ||
            entry.resourceName
              ?.toLowerCase()
              .includes(search) ||
            entry.resourceId
              ?.toLowerCase()
              .includes(search) ||
            entry.relatedId
              ?.toLowerCase()
              .includes(search);


          return (
            matchesType &&
            matchesSeverity &&
            matchesSearch
          );
        })
        .sort(
          (left, right) => {
            const difference =
              timestampValue(
                left.timestamp,
              ) -
              timestampValue(
                right.timestamp,
              );

            return order === "asc"
              ? difference
              : -difference;
          },
        );
    }, [
      entries,
      query,
      typeFilter,
      severityFilter,
      order,
    ]);


  const groups =
    useMemo(
      () =>
        groupEntries(
          filteredEntries,
        ),
      [
        filteredEntries,
      ],
    );


  const classes = [
    "incident-timeline",
  ];

  if (className) {
    classes.push(className);
  }


  return (
    <div className={classes.join(" ")}>

      {/* ===================================================
          Controls
          =================================================== */}

      <div className="incident-timeline__controls">
        <div className="incident-timeline__search">
          <Search
            value={query}
            onValueChange={
              setQuery
            }
            placeholder="Search timeline activity, resources, actors, or IDs..."
            fullWidth
            clearable
          />
        </div>

        <Select
          aria-label="Timeline activity type"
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
          aria-label="Timeline severity"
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
          aria-label="Timeline ordering"
          value={order}
          onChange={(event) =>
            setOrder(
              event.target.value,
            )
          }
          options={ORDER_OPTIONS}
          selectSize="sm"
        />

        <div className="incident-timeline__context">
          <History
            size={14}
            strokeWidth={1.8}
            aria-hidden="true"
          />

          {incidentId && (
            <span className="incident-timeline__incident-id">
              {incidentId}
            </span>
          )}

          <strong>
            {entries.length === 0
              ? "--"
              : filteredEntries.length}
          </strong>
        </div>
      </div>


      {/* ===================================================
          Timeline
          =================================================== */}

      <div className="incident-timeline__surface">
        {loading ? (
          <div className="incident-timeline__loading">
            {Array.from({
              length: 7,
            }).map((_, index) => (
              <TimelineSkeleton
                key={index}
              />
            ))}
          </div>
        ) : filteredEntries.length ===
          0 ? (
          <EmptyState
            title={
              entries.length === 0
                ? "No incident timeline data"
                : "No matching timeline activity"
            }
            description={
              entries.length === 0
                ? "Incident state changes, telemetry findings, evidence, investigation activity, and remediation events will appear here when timeline data is available."
                : "No timeline entries match the current search and filter selection."
            }
            icon={
              <History
                size={26}
                strokeWidth={1.8}
              />
            }
            size="lg"
          />
        ) : (
          <div className="incident-timeline__groups">
            {groups.map(
              (group) => (
                <section
                  key={group.key}
                  className="incident-timeline__group"
                >
                  <div className="incident-timeline__date">
                    <span>
                      {group.label}
                    </span>

                    <strong>
                      {group.entries.length}
                    </strong>
                  </div>

                  <div className="incident-timeline__entries">
                    {group.entries.map(
                      (entry) => {
                        const Icon =
                          iconForType(
                            entry.type,
                          );

                        const severity =
                          entry.severity ??
                          "unknown";


                        return (
                          <button
                            key={entry.id}
                            type="button"
                            className="incident-timeline__entry"
                            onClick={() =>
                              onEntrySelect?.(
                                entry,
                              )
                            }
                          >

                            {/* -----------------------------
                                Time
                                ----------------------------- */}

                            <div className="incident-timeline__time">
                              <strong>
                                {formatTime(
                                  entry.timestamp,
                                )}
                              </strong>

                              <span title={
                                formatFullTimestamp(
                                  entry.timestamp,
                                )
                              }>
                                {entry.duration ??
                                  ""}
                              </span>
                            </div>


                            {/* -----------------------------
                                Marker
                                ----------------------------- */}

                            <div className="incident-timeline__rail">
                              <div
                                className={[
                                  "incident-timeline__marker",
                                  `incident-timeline__marker--${severity}`,
                                ].join(" ")}
                              >
                                <Icon
                                  size={14}
                                  strokeWidth={1.8}
                                  aria-hidden="true"
                                />
                              </div>
                            </div>


                            {/* -----------------------------
                                Content
                                ----------------------------- */}

                            <div className="incident-timeline__content">
                              <div className="incident-timeline__heading">
                                <div className="incident-timeline__title-wrap">
                                  <span className="incident-timeline__type">
                                    {typeLabel(
                                      entry.type,
                                    )}
                                  </span>

                                  <strong>
                                    {entry.title}
                                  </strong>
                                </div>

                                <StatusBadge
                                  status={
                                    entry.status ??
                                    statusForSeverity(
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
                              </div>

                              {entry.description && (
                                <p className="incident-timeline__description">
                                  {entry.description}
                                </p>
                              )}

                              <div className="incident-timeline__metadata">
                                {entry.resourceName ||
                                entry.resourceId ? (
                                  <span>
                                    <Server
                                      size={11}
                                      strokeWidth={1.8}
                                      aria-hidden="true"
                                    />

                                    {entry.resourceName ??
                                      entry.resourceId}
                                  </span>
                                ) : null}

                                {entry.source && (
                                  <span>
                                    {entry.source}
                                  </span>
                                )}

                                {entry.actor && (
                                  <span>
                                    <UserRound
                                      size={11}
                                      strokeWidth={1.8}
                                      aria-hidden="true"
                                    />

                                    {entry.actor}
                                  </span>
                                )}

                                {entry.relatedId && (
                                  <span className="incident-timeline__related-id">
                                    {entry.relatedType
                                      ? `${entry.relatedType}: `
                                      : ""}
                                    {entry.relatedId}
                                  </span>
                                )}
                              </div>
                            </div>


                            <ChevronRight
                              className="incident-timeline__chevron"
                              size={15}
                              strokeWidth={1.8}
                              aria-hidden="true"
                            />
                          </button>
                        );
                      },
                    )}
                  </div>
                </section>
              ),
            )}
          </div>
        )}
      </div>
    </div>
  );
}


export default IncidentTimeline;
