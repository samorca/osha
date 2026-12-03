import {
  Activity,
  ChevronRight,
  CircleAlert,
  Clock3,
  Radio,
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
import { isWithinFeedRange } from "@/features/observability/feed";

import type {
  OperationalStatus,
} from "@/components/ui/StatusBadge";

import "./EventStream.css";


/* =========================================================
   OSHA Console
   Event Stream
   ========================================================= */

export type ObservabilityEventSeverity =
  | "info"
  | "warning"
  | "critical"
  | "unknown";


export type ObservabilityEventType =
  | "resource"
  | "lifecycle"
  | "health"
  | "configuration"
  | "deployment"
  | "security"
  | "collector"
  | "system"
  | "other";


export interface ObservabilityEvent {
  id: string;

  timestamp: string;

  title: string;

  description?: string;

  type?: ObservabilityEventType;

  severity?: ObservabilityEventSeverity;

  status?: OperationalStatus;

  source?: string;

  resource?: string;

  environment?: string;

  namespace?: string;

  reason?: string;

  count?: number | null;

  metadata?: Record<
    string,
    string | number | boolean | null
  >;
}


export interface EventStreamProps {
  events?: ObservabilityEvent[];

  loading?: boolean;

  onEventSelect?: (
    event: ObservabilityEvent,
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
    value: "warning",
    label: "Warning",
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


const TYPE_OPTIONS = [
  {
    value: "all",
    label: "All event types",
  },

  {
    value: "health",
    label: "Health",
  },

  {
    value: "resource",
    label: "Resource",
  },

  {
    value: "lifecycle",
    label: "Lifecycle",
  },

  {
    value: "deployment",
    label: "Deployment",
  },

  {
    value: "configuration",
    label: "Configuration",
  },

  {
    value: "collector",
    label: "Collector",
  },

  {
    value: "security",
    label: "Security",
  },

  {
    value: "system",
    label: "System",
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

function severityStatus(
  severity?: ObservabilityEventSeverity,
): OperationalStatus {
  switch (severity) {
    case "critical":
      return "critical";

    case "warning":
      return "warning";

    case "info":
      return "info";

    case "unknown":
    default:
      return "unknown";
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


/* =========================================================
   Loading Row
   ========================================================= */

function EventSkeleton() {
  return (
    <div
      className="event-stream__item event-stream__item--loading"
      aria-hidden="true"
    >
      <div className="event-stream__skeleton-icon" />

      <div className="event-stream__skeleton-content">
        <div className="event-stream__skeleton event-stream__skeleton--title" />

        <div className="event-stream__skeleton event-stream__skeleton--description" />

        <div className="event-stream__skeleton event-stream__skeleton--metadata" />
      </div>
    </div>
  );
}


/* =========================================================
   EventStream
   ========================================================= */

export function EventStream({
  events = [],
  loading = false,
  onEventSelect,
  className,
}: EventStreamProps) {
  const [query, setQuery] =
    useState("");

  const [
    severityFilter,
    setSeverityFilter,
  ] = useState("all");

  const [
    typeFilter,
    setTypeFilter,
  ] = useState("all");

  const [
    timeRange,
    setTimeRange,
  ] = useState("1h");


  const filteredEvents =
    useMemo(() => {
      const search =
        query
          .trim()
          .toLowerCase();
      const now = Date.now();


      return events.filter(
        (event) => {
          const severity =
            event.severity ??
            "unknown";

          const type =
            event.type ??
            "other";


          const matchesSeverity =
            severityFilter === "all" ||
            severity ===
              severityFilter;


          const matchesType =
            typeFilter === "all" ||
            type === typeFilter;


          const matchesQuery =
            search.length === 0 ||
            event.title
              .toLowerCase()
              .includes(search) ||
            event.description
              ?.toLowerCase()
              .includes(search) ||
            event.resource
              ?.toLowerCase()
              .includes(search) ||
            event.source
              ?.toLowerCase()
              .includes(search) ||
            event.reason
              ?.toLowerCase()
              .includes(search);


          return (
            isWithinFeedRange(event.timestamp, timeRange, now) &&
            matchesSeverity &&
            matchesType &&
            matchesQuery
          );
        },
      );
    }, [
      events,
      query,
      severityFilter,
      typeFilter,
      timeRange,
    ]);


  const classes = [
    "event-stream",
  ];

  if (className) {
    classes.push(className);
  }


  return (
    <div className={classes.join(" ")}>

      {/* ---------------------------------------------------
          Controls
          --------------------------------------------------- */}

      <div className="event-stream__controls">
        <div className="event-stream__search">
          <Search
            value={query}
            onValueChange={
              setQuery
            }
            placeholder="Search events by resource, reason, source, or description..."
            fullWidth
            clearable
          />
        </div>

        <Select
          aria-label="Event severity"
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
          aria-label="Event type"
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
          aria-label="Event time range"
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

        <div className="event-stream__context">
          <Clock3
            size={14}
            strokeWidth={1.8}
            aria-hidden="true"
          />

          <span>
            {events.length === 0
              ? "--"
              : filteredEvents.length}
          </span>
        </div>
      </div>


      {/* ---------------------------------------------------
          Event List
          --------------------------------------------------- */}

      <div className="event-stream__list">
        {loading ? (
          Array.from({
            length: 7,
          }).map((_, index) => (
            <EventSkeleton
              key={index}
            />
          ))
        ) : filteredEvents.length === 0 ? (
          <EmptyState
            title={
              events.length === 0
                ? "No event data"
                : "No matching events"
            }
            description={
              events.length === 0
                ? "Infrastructure and operational events will appear here when event data is connected."
                : "No events match the current search and filter selection."
            }
            icon={
              <Radio
                size={25}
                strokeWidth={1.8}
              />
            }
            size="lg"
          />
        ) : (
          filteredEvents.map(
            (event) => (
              <button
                key={event.id}
                type="button"
                className="event-stream__item"
                onClick={() =>
                  onEventSelect?.(
                    event,
                  )
                }
              >
                <div
                  className={[
                    "event-stream__icon",
                    `event-stream__icon--${
                      event.severity ??
                      "unknown"
                    }`,
                  ].join(" ")}
                  aria-hidden="true"
                >
                  {event.severity ===
                  "critical" ? (
                    <CircleAlert
                      size={17}
                      strokeWidth={1.8}
                    />
                  ) : (
                    <Activity
                      size={17}
                      strokeWidth={1.8}
                    />
                  )}
                </div>

                <div className="event-stream__content">
                  <div className="event-stream__heading">
                    <span className="event-stream__title">
                      {event.title}
                    </span>

                    <StatusBadge
                      status={
                        event.status ??
                        severityStatus(
                          event.severity,
                        )
                      }
                      label={
                        event.severity
                      }
                      size="sm"
                      showDot
                    />
                  </div>

                  {event.description && (
                    <div className="event-stream__description">
                      {event.description}
                    </div>
                  )}

                  <div className="event-stream__metadata">
                    <span className="event-stream__timestamp">
                      {formatTimestamp(
                        event.timestamp,
                      )}
                    </span>

                    {event.resource && (
                      <span>
                        <Server
                          size={11}
                          strokeWidth={1.8}
                          aria-hidden="true"
                        />

                        {event.resource}
                      </span>
                    )}

                    {event.source && (
                      <span>
                        {event.source}
                      </span>
                    )}

                    {event.reason && (
                      <span>
                        {event.reason}
                      </span>
                    )}

                    {event.count !==
                      undefined &&
                      event.count !==
                        null &&
                      event.count > 1 && (
                        <span className="event-stream__count">
                          ×{event.count}
                        </span>
                      )}
                  </div>
                </div>

                <ChevronRight
                  className="event-stream__chevron"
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


export default EventStream;
