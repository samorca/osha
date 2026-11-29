import {
  CheckCircle2,
  ChevronRight,
  CircleX,
  Clock3,
  History,
  RotateCcw,
  Search as SearchIcon,
  Server,
  ShieldCheck,
  Timer,
  UserRound,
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

import "./RemediationHistory.css";


/* =========================================================
   OSHA Console
   Remediation History
   ========================================================= */

export type RemediationHistoryOutcome =
  | "succeeded"
  | "failed"
  | "rolled-back"
  | "cancelled"
  | "expired"
  | "rejected"
  | "unknown";


export type RemediationHistoryRisk =
  | "critical"
  | "high"
  | "medium"
  | "low"
  | "minimal"
  | "unknown";


export type RemediationHistoryTrigger =
  | "manual"
  | "approved"
  | "policy"
  | "automatic"
  | "self-healing"
  | "unknown";


export type RemediationHistoryVerification =
  | "passed"
  | "failed"
  | "skipped"
  | "unknown";


export interface RemediationHistoryRecord {
  id: string;

  recommendationId?: string;

  recommendationTitle: string;

  approvalId?: string;

  executionId?: string;

  incidentId?: string;

  description?: string;

  outcome?: RemediationHistoryOutcome;

  risk?: RemediationHistoryRisk;

  status?: OperationalStatus;

  trigger?: RemediationHistoryTrigger;

  verification?: RemediationHistoryVerification;

  resourceId?: string;

  resourceName?: string;

  resourceType?: string;

  environment?: string;

  actor?: string;

  executor?: string;

  ownerTeam?: string;

  policy?: string;

  startedAt?: string;

  completedAt: string;

  duration?: string;

  rollbackPerformed?: boolean;

  rollbackExecutionId?: string;

  affectedResources?: number | null;

  metadata?: Record<
    string,
    string | number | boolean | null
  >;
}


export interface RemediationHistoryProps {
  records?: RemediationHistoryRecord[];

  loading?: boolean;

  onRecordSelect?: (
    record: RemediationHistoryRecord,
  ) => void;

  className?: string;
}


/* =========================================================
   Filter Options
   ========================================================= */

const OUTCOME_OPTIONS = [
  {
    value: "all",
    label: "All outcomes",
  },

  {
    value: "succeeded",
    label: "Succeeded",
  },

  {
    value: "failed",
    label: "Failed",
  },

  {
    value: "rolled-back",
    label: "Rolled Back",
  },

  {
    value: "cancelled",
    label: "Cancelled",
  },

  {
    value: "expired",
    label: "Expired",
  },

  {
    value: "rejected",
    label: "Rejected",
  },
];


const RISK_OPTIONS = [
  {
    value: "all",
    label: "All risk levels",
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
    value: "minimal",
    label: "Minimal",
  },
];


const TRIGGER_OPTIONS = [
  {
    value: "all",
    label: "All triggers",
  },

  {
    value: "manual",
    label: "Manual",
  },

  {
    value: "approved",
    label: "Approved",
  },

  {
    value: "policy",
    label: "Policy",
  },

  {
    value: "automatic",
    label: "Automatic",
  },

  {
    value: "self-healing",
    label: "Self-Healing",
  },
];


const VERIFICATION_OPTIONS = [
  {
    value: "all",
    label: "All verification",
  },

  {
    value: "passed",
    label: "Passed",
  },

  {
    value: "failed",
    label: "Failed",
  },

  {
    value: "skipped",
    label: "Skipped",
  },
];


const TIME_RANGE_OPTIONS = [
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
    value: "90d",
    label: "Last 90 days",
  },

  {
    value: "all",
    label: "All time",
  },
];


const ORDER_OPTIONS = [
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

function riskStatus(
  risk?: RemediationHistoryRisk,
): OperationalStatus {
  switch (risk) {
    case "critical":
    case "high":
      return "critical";

    case "medium":
      return "warning";

    case "low":
    case "minimal":
      return "info";

    default:
      return "unknown";
  }
}


function riskLabel(
  risk?: RemediationHistoryRisk,
): string {
  switch (risk) {
    case "critical":
      return "Critical";

    case "high":
      return "High";

    case "medium":
      return "Medium";

    case "low":
      return "Low";

    case "minimal":
      return "Minimal";

    default:
      return "Unknown";
  }
}


function outcomeLabel(
  outcome?: RemediationHistoryOutcome,
): string {
  switch (outcome) {
    case "succeeded":
      return "Succeeded";

    case "failed":
      return "Failed";

    case "rolled-back":
      return "Rolled Back";

    case "cancelled":
      return "Cancelled";

    case "expired":
      return "Expired";

    case "rejected":
      return "Rejected";

    default:
      return "Unknown";
  }
}


function triggerLabel(
  trigger?: RemediationHistoryTrigger,
): string {
  switch (trigger) {
    case "manual":
      return "Manual";

    case "approved":
      return "Approved";

    case "policy":
      return "Policy";

    case "automatic":
      return "Automatic";

    case "self-healing":
      return "Self-Healing";

    default:
      return "Unknown";
  }
}


function verificationLabel(
  verification?: RemediationHistoryVerification,
): string {
  switch (verification) {
    case "passed":
      return "Passed";

    case "failed":
      return "Failed";

    case "skipped":
      return "Skipped";

    default:
      return "Unknown";
  }
}


function timestampValue(
  value?: string,
): number {
  if (!value) {
    return 0;
  }

  const timestamp =
    new Date(value).getTime();

  return Number.isFinite(
    timestamp,
  )
    ? timestamp
    : 0;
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


function timeRangeStart(
  range: string,
): number | null {
  const now =
    Date.now();

  switch (range) {
    case "24h":
      return (
        now -
        24 *
          60 *
          60 *
          1000
      );

    case "7d":
      return (
        now -
        7 *
          24 *
          60 *
          60 *
          1000
      );

    case "30d":
      return (
        now -
        30 *
          24 *
          60 *
          60 *
          1000
      );

    case "90d":
      return (
        now -
        90 *
          24 *
          60 *
          60 *
          1000
      );

    default:
      return null;
  }
}


function outcomeIcon(
  outcome?: RemediationHistoryOutcome,
) {
  switch (outcome) {
    case "succeeded":
      return (
        <CheckCircle2
          size={17}
          strokeWidth={1.8}
          aria-hidden="true"
        />
      );

    case "failed":
    case "rejected":
      return (
        <CircleX
          size={17}
          strokeWidth={1.8}
          aria-hidden="true"
        />
      );

    case "rolled-back":
      return (
        <RotateCcw
          size={17}
          strokeWidth={1.8}
          aria-hidden="true"
        />
      );

    default:
      return (
        <History
          size={17}
          strokeWidth={1.8}
          aria-hidden="true"
        />
      );
  }
}


/* =========================================================
   Loading
   ========================================================= */

function HistorySkeleton() {
  return (
    <div
      className="remediation-history__item remediation-history__item--loading"
      aria-hidden="true"
    >
      <div className="remediation-history__skeleton-icon" />

      <div className="remediation-history__skeleton-content">
        <div className="remediation-history__skeleton remediation-history__skeleton--title" />

        <div className="remediation-history__skeleton remediation-history__skeleton--description" />

        <div className="remediation-history__skeleton remediation-history__skeleton--metadata" />
      </div>

      <div className="remediation-history__skeleton remediation-history__skeleton--value" />
    </div>
  );
}


/* =========================================================
   RemediationHistory
   ========================================================= */

export function RemediationHistory({
  records = [],
  loading = false,
  onRecordSelect,
  className,
}: RemediationHistoryProps) {
  const [query, setQuery] =
    useState("");

  const [
    outcomeFilter,
    setOutcomeFilter,
  ] = useState("all");

  const [
    riskFilter,
    setRiskFilter,
  ] = useState("all");

  const [
    triggerFilter,
    setTriggerFilter,
  ] = useState("all");

  const [
    verificationFilter,
    setVerificationFilter,
  ] = useState("all");

  const [
    timeRange,
    setTimeRange,
  ] = useState("30d");

  const [
    order,
    setOrder,
  ] = useState("newest");


  const filteredRecords =
    useMemo(() => {
      const search =
        query
          .trim()
          .toLowerCase();

      const rangeStart =
        timeRangeStart(
          timeRange,
        );


      return [...records]
        .filter((record) => {
          const outcome =
            record.outcome ??
            "unknown";

          const risk =
            record.risk ??
            "unknown";

          const trigger =
            record.trigger ??
            "unknown";

          const verification =
            record.verification ??
            "unknown";


          const matchesOutcome =
            outcomeFilter === "all" ||
            outcome ===
              outcomeFilter;


          const matchesRisk =
            riskFilter === "all" ||
            risk === riskFilter;


          const matchesTrigger =
            triggerFilter === "all" ||
            trigger ===
              triggerFilter;


          const matchesVerification =
            verificationFilter ===
              "all" ||
            verification ===
              verificationFilter;


          const completed =
            timestampValue(
              record.completedAt,
            );


          const matchesTime =
            rangeStart === null ||
            completed >=
              rangeStart;


          const matchesSearch =
            search.length === 0 ||
            record.id
              .toLowerCase()
              .includes(search) ||
            record.recommendationTitle
              .toLowerCase()
              .includes(search) ||
            record.recommendationId
              ?.toLowerCase()
              .includes(search) ||
            record.approvalId
              ?.toLowerCase()
              .includes(search) ||
            record.executionId
              ?.toLowerCase()
              .includes(search) ||
            record.incidentId
              ?.toLowerCase()
              .includes(search) ||
            record.resourceName
              ?.toLowerCase()
              .includes(search) ||
            record.resourceId
              ?.toLowerCase()
              .includes(search) ||
            record.actor
              ?.toLowerCase()
              .includes(search) ||
            record.executor
              ?.toLowerCase()
              .includes(search) ||
            record.ownerTeam
              ?.toLowerCase()
              .includes(search) ||
            record.policy
              ?.toLowerCase()
              .includes(search);


          return (
            matchesOutcome &&
            matchesRisk &&
            matchesTrigger &&
            matchesVerification &&
            matchesTime &&
            matchesSearch
          );
        })
        .sort(
          (left, right) => {
            const leftTime =
              timestampValue(
                left.completedAt,
              );

            const rightTime =
              timestampValue(
                right.completedAt,
              );


            return order === "oldest"
              ? leftTime -
                  rightTime
              : rightTime -
                  leftTime;
          },
        );
    }, [
      records,
      query,
      outcomeFilter,
      riskFilter,
      triggerFilter,
      verificationFilter,
      timeRange,
      order,
    ]);


  const classes = [
    "remediation-history",
  ];

  if (className) {
    classes.push(className);
  }


  return (
    <div className={classes.join(" ")}>

      {/* ===================================================
          Controls
          =================================================== */}

      <div className="remediation-history__controls">
        <div className="remediation-history__search">
          <Search
            value={query}
            onValueChange={
              setQuery
            }
            placeholder="Search remediation history, incidents, resources, actors, executors, or policies..."
            fullWidth
            clearable
          />
        </div>

        <Select
          aria-label="Remediation outcome"
          value={
            outcomeFilter
          }
          onChange={(event) =>
            setOutcomeFilter(
              event.target.value,
            )
          }
          options={OUTCOME_OPTIONS}
          selectSize="sm"
        />

        <Select
          aria-label="Remediation risk"
          value={riskFilter}
          onChange={(event) =>
            setRiskFilter(
              event.target.value,
            )
          }
          options={RISK_OPTIONS}
          selectSize="sm"
        />

        <Select
          aria-label="Remediation trigger"
          value={triggerFilter}
          onChange={(event) =>
            setTriggerFilter(
              event.target.value,
            )
          }
          options={TRIGGER_OPTIONS}
          selectSize="sm"
        />

        <Select
          aria-label="Remediation verification"
          value={
            verificationFilter
          }
          onChange={(event) =>
            setVerificationFilter(
              event.target.value,
            )
          }
          options={
            VERIFICATION_OPTIONS
          }
          selectSize="sm"
        />

        <Select
          aria-label="Remediation history time range"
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

        <Select
          aria-label="Remediation history ordering"
          value={order}
          onChange={(event) =>
            setOrder(
              event.target.value,
            )
          }
          options={ORDER_OPTIONS}
          selectSize="sm"
        />

        <div className="remediation-history__context">
          <SearchIcon
            size={14}
            strokeWidth={1.8}
            aria-hidden="true"
          />

          <strong>
            {records.length === 0
              ? "--"
              : filteredRecords.length}
          </strong>
        </div>
      </div>


      {/* ===================================================
          Header
          =================================================== */}

      <div className="remediation-history__header">
        <span>
          Remediation
        </span>

        <span>
          Resource
        </span>

        <span>
          Risk
        </span>

        <span>
          Outcome
        </span>

        <span>
          Verification
        </span>

        <span>
          Trigger
        </span>

        <span>
          Actor
        </span>

        <span>
          Duration
        </span>

        <span>
          Completed
        </span>

        <span />
      </div>


      {/* ===================================================
          Records
          =================================================== */}

      <div className="remediation-history__list">
        {loading ? (
          Array.from({
            length: 8,
          }).map((_, index) => (
            <HistorySkeleton
              key={index}
            />
          ))
        ) : filteredRecords.length ===
          0 ? (
          <EmptyState
            title={
              records.length === 0
                ? "No remediation history"
                : "No matching remediation history"
            }
            description={
              records.length === 0
                ? "Completed, failed, rejected, cancelled, expired, and rolled-back remediation activity will appear here when history data is available."
                : "No remediation records match the current search and filter selection."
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
          filteredRecords.map(
            (record) => {
              const risk =
                record.risk ??
                "unknown";

              const outcome =
                record.outcome ??
                "unknown";

              const trigger =
                record.trigger ??
                "unknown";

              const verification =
                record.verification ??
                "unknown";


              return (
                <button
                  key={record.id}
                  type="button"
                  className="remediation-history__item"
                  onClick={() =>
                    onRecordSelect?.(
                      record,
                    )
                  }
                >

                  {/* ----------------------------------------
                      Identity
                      ---------------------------------------- */}

                  <div className="remediation-history__identity">
                    <div
                      className={[
                        "remediation-history__icon",
                        `remediation-history__icon--${outcome}`,
                      ].join(" ")}
                    >
                      {outcomeIcon(
                        outcome,
                      )}
                    </div>

                    <div className="remediation-history__identity-copy">
                      <div className="remediation-history__title-row">
                        <span className="remediation-history__id">
                          {record.id}
                        </span>

                        <strong>
                          {record.recommendationTitle}
                        </strong>
                      </div>

                      <span className="remediation-history__description">
                        {record.description ??
                          record.recommendationId ??
                          record.executionId ??
                          "Remediation record"}
                      </span>

                      <div className="remediation-history__identity-meta">
                        {record.incidentId && (
                          <span>
                            Incident{" "}
                            <strong>
                              {record.incidentId}
                            </strong>
                          </span>
                        )}

                        {record.executionId && (
                          <span>
                            Execution{" "}
                            <strong>
                              {record.executionId}
                            </strong>
                          </span>
                        )}

                        {record.rollbackPerformed && (
                          <span className="remediation-history__rollback">
                            <RotateCcw
                              size={11}
                              strokeWidth={1.8}
                              aria-hidden="true"
                            />

                            Rollback performed
                          </span>
                        )}
                      </div>
                    </div>
                  </div>


                  {/* ----------------------------------------
                      Resource
                      ---------------------------------------- */}

                  <div className="remediation-history__resource">
                    <Server
                      size={12}
                      strokeWidth={1.8}
                      aria-hidden="true"
                    />

                    <div>
                      <span>
                        {record.resourceName ??
                          record.resourceId ??
                          "--"}
                      </span>

                      <small>
                        {record.resourceType ??
                          "Resource"}
                      </small>
                    </div>
                  </div>


                  {/* ----------------------------------------
                      Risk
                      ---------------------------------------- */}

                  <StatusBadge
                    status={
                      record.status ??
                      riskStatus(risk)
                    }
                    label={
                      riskLabel(risk)
                    }
                    size="sm"
                    showDot
                  />


                  {/* ----------------------------------------
                      Outcome
                      ---------------------------------------- */}

                  <span
                    className={[
                      "remediation-history__outcome",
                      `remediation-history__outcome--${outcome}`,
                    ].join(" ")}
                  >
                    {outcomeLabel(
                      outcome,
                    )}
                  </span>


                  {/* ----------------------------------------
                      Verification
                      ---------------------------------------- */}

                  <span
                    className={[
                      "remediation-history__verification",
                      `remediation-history__verification--${verification}`,
                    ].join(" ")}
                  >
                    {verification ===
                    "passed" ? (
                      <ShieldCheck
                        size={11}
                        strokeWidth={1.8}
                        aria-hidden="true"
                      />
                    ) : verification ===
                      "failed" ? (
                      <CircleX
                        size={11}
                        strokeWidth={1.8}
                        aria-hidden="true"
                      />
                    ) : (
                      <Clock3
                        size={11}
                        strokeWidth={1.8}
                        aria-hidden="true"
                      />
                    )}

                    {verificationLabel(
                      verification,
                    )}
                  </span>


                  {/* ----------------------------------------
                      Trigger
                      ---------------------------------------- */}

                  <span className="remediation-history__trigger">
                    {triggerLabel(
                      trigger,
                    )}
                  </span>


                  {/* ----------------------------------------
                      Actor
                      ---------------------------------------- */}

                  <div className="remediation-history__actor">
                    <UserRound
                      size={12}
                      strokeWidth={1.8}
                      aria-hidden="true"
                    />

                    <div>
                      <span>
                        {record.actor ??
                          record.executor ??
                          "--"}
                      </span>

                      {record.ownerTeam && (
                        <small>
                          {record.ownerTeam}
                        </small>
                      )}
                    </div>
                  </div>


                  {/* ----------------------------------------
                      Duration
                      ---------------------------------------- */}

                  <span className="remediation-history__duration">
                    <Timer
                      size={11}
                      strokeWidth={1.8}
                      aria-hidden="true"
                    />

                    {record.duration ??
                      "--"}
                  </span>


                  {/* ----------------------------------------
                      Completed
                      ---------------------------------------- */}

                  <span className="remediation-history__timestamp">
                    {formatTimestamp(
                      record.completedAt,
                    )}
                  </span>


                  <ChevronRight
                    className="remediation-history__chevron"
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


export default RemediationHistory;
