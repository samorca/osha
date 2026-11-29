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
  Network,
  Route,
  Search as SearchIcon,
  Server,
  ShieldAlert,
  Sparkles,
  TriangleAlert,
  XCircle,
} from "lucide-react";

import {
  useMemo,
  useState,
} from "react";

import type {
  ComponentType,
} from "react";

import EmptyState from "@/components/ui/EmptyState";
import Search from "@/components/ui/Search";
import Select from "@/components/ui/Select";
import StatusBadge from "@/components/ui/StatusBadge";

import type {
  OperationalStatus,
} from "@/components/ui/StatusBadge";

import "./IncidentEvidence.css";


/* =========================================================
   OSHA Console
   Incident Evidence
   ========================================================= */

export type IncidentEvidenceType =
  | "metric"
  | "anomaly"
  | "correlation"
  | "prediction"
  | "event"
  | "log"
  | "trace"
  | "topology"
  | "change"
  | "configuration"
  | "root-cause"
  | "other";


export type IncidentEvidenceDirection =
  | "supporting"
  | "contradicting"
  | "neutral";


export type IncidentEvidenceSeverity =
  | "critical"
  | "warning"
  | "info"
  | "success"
  | "unknown";


export interface IncidentEvidenceItem {
  id: string;

  type: IncidentEvidenceType;

  title: string;

  description?: string;

  direction?: IncidentEvidenceDirection;

  severity?: IncidentEvidenceSeverity;

  status?: OperationalStatus;

  strength?: number | null;

  confidence?: number | null;

  timestamp?: string;

  source?: string;

  environment?: string;

  resourceId?: string;

  resourceName?: string;

  resourceType?: string;

  metric?: string;

  value?: string | number | null;

  baseline?: string | number | null;

  relatedId?: string;

  relatedType?: string;

  metadata?: Record<
    string,
    string | number | boolean | null
  >;
}


export interface IncidentEvidenceProps {
  incidentId?: string;

  evidence?: IncidentEvidenceItem[];

  loading?: boolean;

  onEvidenceSelect?: (
    evidence: IncidentEvidenceItem,
  ) => void;

  className?: string;
}


/* =========================================================
   Filter Options
   ========================================================= */

const TYPE_OPTIONS = [
  {
    value: "all",
    label: "All evidence types",
  },

  {
    value: "metric",
    label: "Metrics",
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
    value: "topology",
    label: "Topology",
  },

  {
    value: "change",
    label: "Changes",
  },

  {
    value: "configuration",
    label: "Configuration",
  },

  {
    value: "root-cause",
    label: "Root Cause",
  },
];


const DIRECTION_OPTIONS = [
  {
    value: "all",
    label: "All directions",
  },

  {
    value: "supporting",
    label: "Supporting",
  },

  {
    value: "contradicting",
    label: "Contradicting",
  },

  {
    value: "neutral",
    label: "Neutral",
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
    value: "strength",
    label: "Strongest first",
  },

  {
    value: "newest",
    label: "Newest first",
  },

  {
    value: "oldest",
    label: "Oldest first",
  },
];


/* =========================================================
   Helpers
   ========================================================= */

function statusForSeverity(
  severity?: IncidentEvidenceSeverity,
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
  severity?: IncidentEvidenceSeverity,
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


function directionLabel(
  direction?: IncidentEvidenceDirection,
): string {
  switch (direction) {
    case "supporting":
      return "Supporting";

    case "contradicting":
      return "Contradicting";

    case "neutral":
    default:
      return "Neutral";
  }
}


function typeLabel(
  type: IncidentEvidenceType,
): string {
  switch (type) {
    case "metric":
      return "Metric";

    case "anomaly":
      return "Anomaly";

    case "correlation":
      return "Correlation";

    case "prediction":
      return "Prediction";

    case "event":
      return "Event";

    case "log":
      return "Log";

    case "trace":
      return "Trace";

    case "topology":
      return "Topology";

    case "change":
      return "Change";

    case "configuration":
      return "Configuration";

    case "root-cause":
      return "Root Cause";

    case "other":
    default:
      return "Evidence";
  }
}


function iconForType(
  type: IncidentEvidenceType,
): ComponentType<{
  size?: number;
  strokeWidth?: number;
  "aria-hidden"?: boolean | "true" | "false";
}> {
  switch (type) {
    case "metric":
      return Activity;

    case "anomaly":
      return BrainCircuit;

    case "correlation":
      return GitBranch;

    case "prediction":
      return Sparkles;

    case "event":
      return Bell;

    case "log":
      return FileText;

    case "trace":
      return Route;

    case "topology":
      return Network;

    case "change":
    case "configuration":
      return History;

    case "root-cause":
      return SearchIcon;

    case "other":
    default:
      return ShieldAlert;
  }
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


function timestampValue(
  timestamp?: string,
): number {
  if (!timestamp) {
    return 0;
  }

  const value =
    new Date(
      timestamp,
    ).getTime();

  return Number.isFinite(value)
    ? value
    : 0;
}


function formatTimestamp(
  timestamp?: string,
): string {
  if (!timestamp) {
    return "--";
  }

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


function formatEvidenceValue(
  value?: string | number | null,
): string {
  if (
    value === undefined ||
    value === null
  ) {
    return "--";
  }

  if (
    typeof value === "number"
  ) {
    return new Intl.NumberFormat(
      undefined,
      {
        maximumFractionDigits: 2,
      },
    ).format(value);
  }

  return value;
}


/* =========================================================
   Summary Counts
   ========================================================= */

interface EvidenceCounts {
  total: number;

  supporting: number;

  contradicting: number;

  neutral: number;
}


function countEvidence(
  evidence: IncidentEvidenceItem[],
): EvidenceCounts {
  return evidence.reduce(
    (
      result,
      item,
    ) => {
      result.total += 1;

      const direction =
        item.direction ??
        "neutral";

      result[direction] += 1;

      return result;
    },
    {
      total: 0,
      supporting: 0,
      contradicting: 0,
      neutral: 0,
    },
  );
}


/* =========================================================
   Skeleton
   ========================================================= */

function EvidenceSkeleton() {
  return (
    <div
      className="incident-evidence__item incident-evidence__item--loading"
      aria-hidden="true"
    >
      <div className="incident-evidence__skeleton-icon" />

      <div className="incident-evidence__skeleton-content">
        <div className="incident-evidence__skeleton incident-evidence__skeleton--title" />

        <div className="incident-evidence__skeleton incident-evidence__skeleton--description" />

        <div className="incident-evidence__skeleton incident-evidence__skeleton--metadata" />
      </div>

      <div className="incident-evidence__skeleton incident-evidence__skeleton--value" />
    </div>
  );
}


/* =========================================================
   IncidentEvidence
   ========================================================= */

export function IncidentEvidence({
  incidentId,
  evidence = [],
  loading = false,
  onEvidenceSelect,
  className,
}: IncidentEvidenceProps) {
  const [query, setQuery] =
    useState("");

  const [
    typeFilter,
    setTypeFilter,
  ] = useState("all");

  const [
    directionFilter,
    setDirectionFilter,
  ] = useState("all");

  const [
    severityFilter,
    setSeverityFilter,
  ] = useState("all");

  const [
    order,
    setOrder,
  ] = useState("strength");


  const counts =
    useMemo(
      () =>
        countEvidence(
          evidence,
        ),
      [
        evidence,
      ],
    );


  const filteredEvidence =
    useMemo(() => {
      const search =
        query
          .trim()
          .toLowerCase();


      return [...evidence]
        .filter((item) => {
          const direction =
            item.direction ??
            "neutral";

          const severity =
            item.severity ??
            "unknown";


          const matchesType =
            typeFilter === "all" ||
            item.type ===
              typeFilter;


          const matchesDirection =
            directionFilter === "all" ||
            direction ===
              directionFilter;


          const matchesSeverity =
            severityFilter === "all" ||
            severity ===
              severityFilter;


          const matchesSearch =
            search.length === 0 ||
            item.id
              .toLowerCase()
              .includes(search) ||
            item.title
              .toLowerCase()
              .includes(search) ||
            item.description
              ?.toLowerCase()
              .includes(search) ||
            item.source
              ?.toLowerCase()
              .includes(search) ||
            item.resourceName
              ?.toLowerCase()
              .includes(search) ||
            item.resourceId
              ?.toLowerCase()
              .includes(search) ||
            item.metric
              ?.toLowerCase()
              .includes(search) ||
            item.relatedId
              ?.toLowerCase()
              .includes(search);


          return (
            matchesType &&
            matchesDirection &&
            matchesSeverity &&
            matchesSearch
          );
        })
        .sort(
          (left, right) => {
            if (order === "newest") {
              return (
                timestampValue(
                  right.timestamp,
                ) -
                timestampValue(
                  left.timestamp,
                )
              );
            }

            if (order === "oldest") {
              return (
                timestampValue(
                  left.timestamp,
                ) -
                timestampValue(
                  right.timestamp,
                )
              );
            }

            return (
              (
                right.strength ??
                -1
              ) -
              (
                left.strength ??
                -1
              )
            );
          },
        );
    }, [
      evidence,
      query,
      typeFilter,
      directionFilter,
      severityFilter,
      order,
    ]);


  const classes = [
    "incident-evidence",
  ];

  if (className) {
    classes.push(className);
  }


  return (
    <div className={classes.join(" ")}>

      {/* ===================================================
          Summary
          =================================================== */}

      <div className="incident-evidence__summary">
        <div className="incident-evidence__summary-item">
          <div className="incident-evidence__summary-icon">
            <ShieldAlert
              size={16}
              strokeWidth={1.8}
              aria-hidden="true"
            />
          </div>

          <div>
            <span>
              Evidence
            </span>

            <strong>
              {evidence.length === 0
                ? "--"
                : counts.total}
            </strong>
          </div>
        </div>


        <div className="incident-evidence__summary-item incident-evidence__summary-item--supporting">
          <div className="incident-evidence__summary-icon">
            <CheckCircle2
              size={16}
              strokeWidth={1.8}
              aria-hidden="true"
            />
          </div>

          <div>
            <span>
              Supporting
            </span>

            <strong>
              {evidence.length === 0
                ? "--"
                : counts.supporting}
            </strong>
          </div>
        </div>


        <div className="incident-evidence__summary-item incident-evidence__summary-item--contradicting">
          <div className="incident-evidence__summary-icon">
            <XCircle
              size={16}
              strokeWidth={1.8}
              aria-hidden="true"
            />
          </div>

          <div>
            <span>
              Contradicting
            </span>

            <strong>
              {evidence.length === 0
                ? "--"
                : counts.contradicting}
            </strong>
          </div>
        </div>


        <div className="incident-evidence__summary-item incident-evidence__summary-item--neutral">
          <div className="incident-evidence__summary-icon">
            <Activity
              size={16}
              strokeWidth={1.8}
              aria-hidden="true"
            />
          </div>

          <div>
            <span>
              Neutral
            </span>

            <strong>
              {evidence.length === 0
                ? "--"
                : counts.neutral}
            </strong>
          </div>
        </div>
      </div>


      {/* ===================================================
          Controls
          =================================================== */}

      <div className="incident-evidence__controls">
        <div className="incident-evidence__search">
          <Search
            value={query}
            onValueChange={
              setQuery
            }
            placeholder="Search evidence, resources, metrics, sources, or IDs..."
            fullWidth
            clearable
          />
        </div>

        <Select
          aria-label="Evidence type"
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
          aria-label="Evidence direction"
          value={
            directionFilter
          }
          onChange={(event) =>
            setDirectionFilter(
              event.target.value,
            )
          }
          options={
            DIRECTION_OPTIONS
          }
          selectSize="sm"
        />

        <Select
          aria-label="Evidence severity"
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
          aria-label="Evidence ordering"
          value={order}
          onChange={(event) =>
            setOrder(
              event.target.value,
            )
          }
          options={ORDER_OPTIONS}
          selectSize="sm"
        />

        <div className="incident-evidence__context">
          <SearchIcon
            size={14}
            strokeWidth={1.8}
            aria-hidden="true"
          />

          {incidentId && (
            <span>
              {incidentId}
            </span>
          )}

          <strong>
            {evidence.length === 0
              ? "--"
              : filteredEvidence.length}
          </strong>
        </div>
      </div>


      {/* ===================================================
          Header
          =================================================== */}

      <div className="incident-evidence__header">
        <span>
          Evidence
        </span>

        <span>
          Resource
        </span>

        <span>
          Direction
        </span>

        <span>
          Severity
        </span>

        <span>
          Strength
        </span>

        <span>
          Confidence
        </span>

        <span>
          Observed
        </span>

        <span />
      </div>


      {/* ===================================================
          Evidence List
          =================================================== */}

      <div className="incident-evidence__list">
        {loading ? (
          Array.from({
            length: 7,
          }).map((_, index) => (
            <EvidenceSkeleton
              key={index}
            />
          ))
        ) : filteredEvidence.length ===
          0 ? (
          <EmptyState
            title={
              evidence.length === 0
                ? "No incident evidence"
                : "No matching evidence"
            }
            description={
              evidence.length === 0
                ? "Metrics, anomalies, correlations, events, logs, traces, topology, changes, and root-cause evidence will appear here when incident evidence is available."
                : "No evidence matches the current search and filter selection."
            }
            icon={
              <SearchIcon
                size={26}
                strokeWidth={1.8}
              />
            }
            size="lg"
          />
        ) : (
          filteredEvidence.map(
            (item) => {
              const Icon =
                iconForType(
                  item.type,
                );

              const direction =
                item.direction ??
                "neutral";

              const severity =
                item.severity ??
                "unknown";


              return (
                <button
                  key={item.id}
                  type="button"
                  className={[
                    "incident-evidence__item",
                    `incident-evidence__item--${direction}`,
                  ].join(" ")}
                  onClick={() =>
                    onEvidenceSelect?.(
                      item,
                    )
                  }
                >

                  {/* ----------------------------------------
                      Evidence Identity
                      ---------------------------------------- */}

                  <div className="incident-evidence__identity">
                    <div
                      className={[
                        "incident-evidence__icon",
                        `incident-evidence__icon--${item.type}`,
                      ].join(" ")}
                    >
                      <Icon
                        size={16}
                        strokeWidth={1.8}
                        aria-hidden="true"
                      />
                    </div>

                    <div className="incident-evidence__identity-copy">
                      <div className="incident-evidence__title-row">
                        <span className="incident-evidence__type">
                          {typeLabel(
                            item.type,
                          )}
                        </span>

                        <strong>
                          {item.title}
                        </strong>
                      </div>

                      <span className="incident-evidence__description">
                        {item.description ??
                          item.metric ??
                          item.id}
                      </span>

                      <div className="incident-evidence__identity-meta">
                        {item.metric && (
                          <span className="incident-evidence__metric">
                            {item.metric}
                          </span>
                        )}

                        {item.source && (
                          <span>
                            {item.source}
                          </span>
                        )}

                        {item.value !==
                          undefined &&
                          item.value !==
                            null && (
                          <span>
                            Value{" "}
                            <strong>
                              {formatEvidenceValue(
                                item.value,
                              )}
                            </strong>
                          </span>
                        )}

                        {item.baseline !==
                          undefined &&
                          item.baseline !==
                            null && (
                          <span>
                            Baseline{" "}
                            <strong>
                              {formatEvidenceValue(
                                item.baseline,
                              )}
                            </strong>
                          </span>
                        )}
                      </div>
                    </div>
                  </div>


                  {/* ----------------------------------------
                      Resource
                      ---------------------------------------- */}

                  <div className="incident-evidence__resource">
                    <Server
                      size={12}
                      strokeWidth={1.8}
                      aria-hidden="true"
                    />

                    <div>
                      <span>
                        {item.resourceName ??
                          item.resourceId ??
                          "--"}
                      </span>

                      <small>
                        {item.resourceType ??
                          "Resource"}
                      </small>
                    </div>
                  </div>


                  {/* ----------------------------------------
                      Direction
                      ---------------------------------------- */}

                  <span
                    className={[
                      "incident-evidence__direction",
                      `incident-evidence__direction--${direction}`,
                    ].join(" ")}
                  >
                    {direction ===
                    "supporting" ? (
                      <CheckCircle2
                        size={11}
                        strokeWidth={1.8}
                        aria-hidden="true"
                      />
                    ) : direction ===
                      "contradicting" ? (
                      <XCircle
                        size={11}
                        strokeWidth={1.8}
                        aria-hidden="true"
                      />
                    ) : (
                      <Activity
                        size={11}
                        strokeWidth={1.8}
                        aria-hidden="true"
                      />
                    )}

                    {directionLabel(
                      direction,
                    )}
                  </span>


                  {/* ----------------------------------------
                      Severity
                      ---------------------------------------- */}

                  <StatusBadge
                    status={
                      item.status ??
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


                  {/* ----------------------------------------
                      Strength
                      ---------------------------------------- */}

                  <span className="incident-evidence__strength">
                    {formatPercent(
                      item.strength,
                    )}
                  </span>


                  {/* ----------------------------------------
                      Confidence
                      ---------------------------------------- */}

                  <span className="incident-evidence__confidence">
                    {formatPercent(
                      item.confidence,
                    )}
                  </span>


                  {/* ----------------------------------------
                      Time
                      ---------------------------------------- */}

                  <span className="incident-evidence__timestamp">
                    <Clock3
                      size={11}
                      strokeWidth={1.8}
                      aria-hidden="true"
                    />

                    {formatTimestamp(
                      item.timestamp,
                    )}
                  </span>


                  <ChevronRight
                    className="incident-evidence__chevron"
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


      {/* ===================================================
          Footer Hint
          =================================================== */}

      {evidence.length > 0 && (
        <div className="incident-evidence__footer">
          <TriangleAlert
            size={14}
            strokeWidth={1.8}
            aria-hidden="true"
          />

          <span>
            Supporting evidence strengthens an incident hypothesis; contradicting evidence should remain visible during investigation and root-cause validation.
          </span>
        </div>
      )}

    </div>
  );
}


export default IncidentEvidence;
