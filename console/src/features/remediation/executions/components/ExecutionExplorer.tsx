import {
  CheckCircle2,
  ChevronRight,
  CircleX,
  Clock3,
  LoaderCircle,
  RotateCcw,
  Search as SearchIcon,
  Server,
  ShieldCheck,
  Timer,
  TriangleAlert,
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

import "./ExecutionExplorer.css";


/* =========================================================
   OSHA Console
   Remediation Execution Explorer
   ========================================================= */

export type ExecutionState =
  | "queued"
  | "preparing"
  | "executing"
  | "verifying"
  | "succeeded"
  | "failed"
  | "rolling-back"
  | "rolled-back"
  | "cancelled"
  | "unknown";


export type ExecutionRisk =
  | "critical"
  | "high"
  | "medium"
  | "low"
  | "minimal"
  | "unknown";


export type VerificationState =
  | "pending"
  | "running"
  | "passed"
  | "failed"
  | "skipped"
  | "unknown";


export type ExecutionTrigger =
  | "manual"
  | "approved"
  | "policy"
  | "automatic"
  | "self-healing"
  | "unknown";


export interface RemediationExecution {
  id: string;

  recommendationId: string;

  recommendationTitle: string;

  approvalId?: string;

  incidentId?: string;

  description?: string;

  state?: ExecutionState;

  risk?: ExecutionRisk;

  status?: OperationalStatus;

  verificationState?: VerificationState;

  trigger?: ExecutionTrigger;

  progress?: number | null;

  currentStep?: string;

  completedSteps?: number | null;

  totalSteps?: number | null;

  resourceId?: string;

  resourceName?: string;

  resourceType?: string;

  environment?: string;

  executor?: string;

  requestedBy?: string;

  policy?: string;

  queuedAt?: string;

  startedAt?: string;

  updatedAt?: string;

  completedAt?: string;

  estimatedDuration?: string;

  rollbackAvailable?: boolean;

  rollbackExecutionId?: string;

  affectedResources?: number | null;

  metadata?: Record<
    string,
    string | number | boolean | null
  >;
}


export interface ExecutionExplorerProps {
  executions?: RemediationExecution[];

  loading?: boolean;

  initialState?: string;

  onExecutionSelect?: (
    execution: RemediationExecution,
  ) => void;

  className?: string;
}


/* =========================================================
   Filter Options
   ========================================================= */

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
    value: "queued",
    label: "Queued",
  },

  {
    value: "preparing",
    label: "Preparing",
  },

  {
    value: "executing",
    label: "Executing",
  },

  {
    value: "verifying",
    label: "Verifying",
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
    value: "rolling-back",
    label: "Rolling Back",
  },

  {
    value: "rolled-back",
    label: "Rolled Back",
  },

  {
    value: "cancelled",
    label: "Cancelled",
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


const VERIFICATION_OPTIONS = [
  {
    value: "all",
    label: "All verification states",
  },

  {
    value: "pending",
    label: "Pending",
  },

  {
    value: "running",
    label: "Running",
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


const ORDER_OPTIONS = [
  {
    value: "newest",
    label: "Newest first",
  },

  {
    value: "oldest",
    label: "Oldest first",
  },

  {
    value: "risk",
    label: "Highest risk",
  },

  {
    value: "progress",
    label: "Lowest progress",
  },
];


/* =========================================================
   Helpers
   ========================================================= */

const ACTIVE_STATES:
  ExecutionState[] = [
    "queued",
    "preparing",
    "executing",
    "verifying",
    "rolling-back",
  ];


const RISK_PRIORITY:
  Record<
    ExecutionRisk,
    number
  > = {
    critical: 5,
    high: 4,
    medium: 3,
    low: 2,
    minimal: 1,
    unknown: 0,
  };


function riskStatus(
  risk?: ExecutionRisk,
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
  risk?: ExecutionRisk,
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


function stateLabel(
  state?: ExecutionState,
): string {
  switch (state) {
    case "queued":
      return "Queued";

    case "preparing":
      return "Preparing";

    case "executing":
      return "Executing";

    case "verifying":
      return "Verifying";

    case "succeeded":
      return "Succeeded";

    case "failed":
      return "Failed";

    case "rolling-back":
      return "Rolling Back";

    case "rolled-back":
      return "Rolled Back";

    case "cancelled":
      return "Cancelled";

    default:
      return "Unknown";
  }
}


function verificationLabel(
  state?: VerificationState,
): string {
  switch (state) {
    case "pending":
      return "Pending";

    case "running":
      return "Running";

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


function triggerLabel(
  trigger?: ExecutionTrigger,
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


function normalizeProgress(
  value?: number | null,
): number {
  if (
    value === undefined ||
    value === null ||
    !Number.isFinite(value)
  ) {
    return 0;
  }

  const percentage =
    value >= 0 &&
    value <= 1
      ? value * 100
      : value;

  return Math.min(
    100,
    Math.max(
      0,
      percentage,
    ),
  );
}


function formatProgress(
  value?: number | null,
): string {
  if (
    value === undefined ||
    value === null ||
    !Number.isFinite(value)
  ) {
    return "--";
  }

  return `${new Intl.NumberFormat(
    undefined,
    {
      maximumFractionDigits: 0,
    },
  ).format(
    normalizeProgress(value),
  )}%`;
}


function matchesState(
  state: ExecutionState,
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

function ExecutionSkeleton() {
  return (
    <div
      className="execution-explorer__item execution-explorer__item--loading"
      aria-hidden="true"
    >
      <div className="execution-explorer__skeleton-icon" />

      <div className="execution-explorer__skeleton-content">
        <div className="execution-explorer__skeleton execution-explorer__skeleton--title" />
        <div className="execution-explorer__skeleton execution-explorer__skeleton--description" />
        <div className="execution-explorer__skeleton execution-explorer__skeleton--metadata" />
      </div>

      <div className="execution-explorer__skeleton execution-explorer__skeleton--value" />
    </div>
  );
}


/* =========================================================
   ExecutionExplorer
   ========================================================= */

export function ExecutionExplorer({
  executions = [],
  loading = false,
  initialState = "active",
  onExecutionSelect,
  className,
}: ExecutionExplorerProps) {
  const [query, setQuery] =
    useState("");

  const [
    stateFilter,
    setStateFilter,
  ] = useState(
    initialState,
  );

  const [
    riskFilter,
    setRiskFilter,
  ] = useState("all");

  const [
    verificationFilter,
    setVerificationFilter,
  ] = useState("all");

  const [
    triggerFilter,
    setTriggerFilter,
  ] = useState("all");

  const [
    order,
    setOrder,
  ] = useState("newest");


  const filteredExecutions =
    useMemo(() => {
      const search =
        query
          .trim()
          .toLowerCase();


      return [...executions]
        .filter(
          (execution) => {
            const state =
              execution.state ??
              "unknown";

            const risk =
              execution.risk ??
              "unknown";

            const verification =
              execution.verificationState ??
              "unknown";

            const trigger =
              execution.trigger ??
              "unknown";


            const stateMatches =
              matchesState(
                state,
                stateFilter,
              );


            const riskMatches =
              riskFilter === "all" ||
              risk === riskFilter;


            const verificationMatches =
              verificationFilter ===
                "all" ||
              verification ===
                verificationFilter;


            const triggerMatches =
              triggerFilter === "all" ||
              trigger ===
                triggerFilter;


            const searchMatches =
              search.length === 0 ||
              execution.id
                .toLowerCase()
                .includes(search) ||
              execution.recommendationId
                .toLowerCase()
                .includes(search) ||
              execution.recommendationTitle
                .toLowerCase()
                .includes(search) ||
              execution.description
                ?.toLowerCase()
                .includes(search) ||
              execution.approvalId
                ?.toLowerCase()
                .includes(search) ||
              execution.incidentId
                ?.toLowerCase()
                .includes(search) ||
              execution.resourceName
                ?.toLowerCase()
                .includes(search) ||
              execution.resourceId
                ?.toLowerCase()
                .includes(search) ||
              execution.executor
                ?.toLowerCase()
                .includes(search) ||
              execution.policy
                ?.toLowerCase()
                .includes(search);


            return (
              stateMatches &&
              riskMatches &&
              verificationMatches &&
              triggerMatches &&
              searchMatches
            );
          },
        )
        .sort(
          (left, right) => {
            if (order === "risk") {
              return (
                RISK_PRIORITY[
                  right.risk ??
                    "unknown"
                ] -
                RISK_PRIORITY[
                  left.risk ??
                    "unknown"
                ]
              );
            }


            if (
              order === "progress"
            ) {
              return (
                normalizeProgress(
                  left.progress,
                ) -
                normalizeProgress(
                  right.progress,
                )
              );
            }


            const leftTime =
              timestampValue(
                left.startedAt ??
                left.queuedAt,
              );

            const rightTime =
              timestampValue(
                right.startedAt ??
                right.queuedAt,
              );


            return order === "oldest"
              ? leftTime -
                  rightTime
              : rightTime -
                  leftTime;
          },
        );
    }, [
      executions,
      query,
      stateFilter,
      riskFilter,
      verificationFilter,
      triggerFilter,
      order,
    ]);


  const classes = [
    "execution-explorer",
  ];

  if (className) {
    classes.push(className);
  }


  return (
    <div className={classes.join(" ")}>

      {/* ===================================================
          Controls
          =================================================== */}

      <div className="execution-explorer__controls">
        <div className="execution-explorer__search">
          <Search
            value={query}
            onValueChange={
              setQuery
            }
            placeholder="Search executions, recommendations, incidents, resources, executors, or policies..."
            fullWidth
            clearable
          />
        </div>

        <Select
          aria-label="Execution state"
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
          aria-label="Execution risk"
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
          aria-label="Verification state"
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
          aria-label="Execution trigger"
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
          aria-label="Execution ordering"
          value={order}
          onChange={(event) =>
            setOrder(
              event.target.value,
            )
          }
          options={ORDER_OPTIONS}
          selectSize="sm"
        />

        <div className="execution-explorer__context">
          <SearchIcon
            size={14}
            strokeWidth={1.8}
            aria-hidden="true"
          />

          <strong>
            {executions.length === 0
              ? "--"
              : filteredExecutions.length}
          </strong>
        </div>
      </div>


      {/* ===================================================
          Header
          =================================================== */}

      <div className="execution-explorer__header">
        <span>
          Execution
        </span>

        <span>
          Resource
        </span>

        <span>
          Risk
        </span>

        <span>
          State
        </span>

        <span>
          Progress
        </span>

        <span>
          Verification
        </span>

        <span>
          Trigger
        </span>

        <span>
          Started
        </span>

        <span />
      </div>


      {/* ===================================================
          Executions
          =================================================== */}

      <div className="execution-explorer__list">
        {loading ? (
          Array.from({
            length: 8,
          }).map((_, index) => (
            <ExecutionSkeleton
              key={index}
            />
          ))
        ) : filteredExecutions.length ===
          0 ? (
          <EmptyState
            title={
              executions.length === 0
                ? "No remediation executions"
                : "No matching executions"
            }
            description={
              executions.length === 0
                ? "Authorized remediation executions will appear here when execution data is connected."
                : "No executions match the current search and filter selection."
            }
            icon={
              <Wrench
                size={26}
                strokeWidth={1.8}
              />
            }
            size="lg"
          />
        ) : (
          filteredExecutions.map(
            (execution) => {
              const state =
                execution.state ??
                "unknown";

              const risk =
                execution.risk ??
                "unknown";

              const verification =
                execution.verificationState ??
                "unknown";

              const trigger =
                execution.trigger ??
                "unknown";

              const progress =
                normalizeProgress(
                  execution.progress,
                );


              return (
                <button
                  key={execution.id}
                  type="button"
                  className="execution-explorer__item"
                  onClick={() =>
                    onExecutionSelect?.(
                      execution,
                    )
                  }
                >

                  {/* ----------------------------------------
                      Execution Identity
                      ---------------------------------------- */}

                  <div className="execution-explorer__identity">
                    <div
                      className={[
                        "execution-explorer__icon",
                        `execution-explorer__icon--${state}`,
                      ].join(" ")}
                    >
                      {state ===
                      "succeeded" ? (
                        <CheckCircle2
                          size={17}
                          strokeWidth={1.8}
                          aria-hidden="true"
                        />
                      ) : state ===
                        "failed" ? (
                        <CircleX
                          size={17}
                          strokeWidth={1.8}
                          aria-hidden="true"
                        />
                      ) : state ===
                          "rolling-back" ||
                        state ===
                          "rolled-back" ? (
                        <RotateCcw
                          size={17}
                          strokeWidth={1.8}
                          aria-hidden="true"
                        />
                      ) : state ===
                          "executing" ||
                        state ===
                          "verifying" ? (
                        <LoaderCircle
                          size={17}
                          strokeWidth={1.8}
                          aria-hidden="true"
                        />
                      ) : (
                        <Wrench
                          size={17}
                          strokeWidth={1.8}
                          aria-hidden="true"
                        />
                      )}
                    </div>

                    <div className="execution-explorer__identity-copy">
                      <div className="execution-explorer__title-row">
                        <span className="execution-explorer__id">
                          {execution.id}
                        </span>

                        <strong>
                          {execution.recommendationTitle}
                        </strong>
                      </div>

                      <span className="execution-explorer__description">
                        {execution.currentStep ??
                          execution.description ??
                          execution.recommendationId}
                      </span>

                      <div className="execution-explorer__identity-meta">
                        <span>
                          Recommendation{" "}
                          <strong>
                            {execution.recommendationId}
                          </strong>
                        </span>

                        {execution.incidentId && (
                          <span>
                            Incident{" "}
                            <strong>
                              {execution.incidentId}
                            </strong>
                          </span>
                        )}

                        {execution.estimatedDuration && (
                          <span>
                            <Timer
                              size={11}
                              strokeWidth={1.8}
                              aria-hidden="true"
                            />

                            {execution.estimatedDuration}
                          </span>
                        )}

                        {execution.rollbackAvailable && (
                          <span className="execution-explorer__rollback">
                            Rollback available
                          </span>
                        )}
                      </div>
                    </div>
                  </div>


                  {/* ----------------------------------------
                      Resource
                      ---------------------------------------- */}

                  <div className="execution-explorer__resource">
                    <Server
                      size={12}
                      strokeWidth={1.8}
                      aria-hidden="true"
                    />

                    <div>
                      <span>
                        {execution.resourceName ??
                          execution.resourceId ??
                          "--"}
                      </span>

                      <small>
                        {execution.resourceType ??
                          "Resource"}
                      </small>
                    </div>
                  </div>


                  {/* ----------------------------------------
                      Risk
                      ---------------------------------------- */}

                  <StatusBadge
                    status={
                      execution.status ??
                      riskStatus(risk)
                    }
                    label={
                      riskLabel(risk)
                    }
                    size="sm"
                    showDot
                  />


                  {/* ----------------------------------------
                      State
                      ---------------------------------------- */}

                  <span
                    className={[
                      "execution-explorer__state",
                      `execution-explorer__state--${state}`,
                    ].join(" ")}
                  >
                    {stateLabel(state)}
                  </span>


                  {/* ----------------------------------------
                      Progress
                      ---------------------------------------- */}

                  <div className="execution-explorer__progress">
                    <div className="execution-explorer__progress-heading">
                      <span>
                        {formatProgress(
                          execution.progress,
                        )}
                      </span>

                      {execution.totalSteps !==
                        undefined &&
                        execution.totalSteps !==
                          null && (
                        <small>
                          {execution.completedSteps ??
                            0}
                          /
                          {execution.totalSteps}
                        </small>
                      )}
                    </div>

                    <div className="execution-explorer__progress-track">
                      <div
                        className={[
                          "execution-explorer__progress-value",
                          `execution-explorer__progress-value--${state}`,
                        ].join(" ")}
                        style={{
                          width:
                            `${progress}%`,
                        }}
                      />
                    </div>
                  </div>


                  {/* ----------------------------------------
                      Verification
                      ---------------------------------------- */}

                  <span
                    className={[
                      "execution-explorer__verification",
                      `execution-explorer__verification--${verification}`,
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
                      <TriangleAlert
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

                  <span className="execution-explorer__trigger">
                    {triggerLabel(
                      trigger,
                    )}
                  </span>


                  {/* ----------------------------------------
                      Started
                      ---------------------------------------- */}

                  <span className="execution-explorer__timestamp">
                    {formatTimestamp(
                      execution.startedAt ??
                        execution.queuedAt,
                    )}
                  </span>


                  <ChevronRight
                    className="execution-explorer__chevron"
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


export default ExecutionExplorer;
