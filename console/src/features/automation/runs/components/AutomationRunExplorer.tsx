import {
  CheckCircle2,
  ChevronRight,
  CircleX,
  Clock3,
  LoaderCircle,
  LockKeyhole,
  RotateCcw,
  Search as SearchIcon,
  Server,
  ShieldCheck,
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

import "./AutomationRunExplorer.css";


/* =========================================================
   Types
   ========================================================= */

export type AutomationRunState =
  | "queued"
  | "evaluating"
  | "awaiting-approval"
  | "executing"
  | "verifying"
  | "succeeded"
  | "failed"
  | "rolling-back"
  | "rolled-back"
  | "cancelled"
  | "blocked"
  | "unknown";


export type AutomationRunMode =
  | "observe"
  | "recommend"
  | "approval-required"
  | "autonomous"
  | "unknown";


export type AutomationRunRisk =
  | "critical"
  | "high"
  | "medium"
  | "low"
  | "minimal"
  | "unknown";


export type AutomationRunTrigger =
  | "anomaly"
  | "incident"
  | "prediction"
  | "threshold"
  | "schedule"
  | "event"
  | "manual"
  | "unknown";


export type AutomationRunVerification =
  | "pending"
  | "running"
  | "passed"
  | "failed"
  | "skipped"
  | "unknown";


export interface AutomationRun {
  id: string;
  policyId?: string;
  policyName?: string;
  actionId?: string;
  actionName: string;
  description?: string;
  state?: AutomationRunState;
  mode?: AutomationRunMode;
  risk?: AutomationRunRisk;
  status?: OperationalStatus;
  trigger?: AutomationRunTrigger;
  verification?: AutomationRunVerification;
  progress?: number | null;
  currentStep?: string;
  completedSteps?: number | null;
  totalSteps?: number | null;
  resourceId?: string;
  resourceName?: string;
  resourceType?: string;
  environment?: string;
  incidentId?: string;
  approvalId?: string;
  executor?: string;
  startedAt?: string;
  updatedAt?: string;
  completedAt?: string;
  duration?: string;
  rollbackAvailable?: boolean;
  rollbackPerformed?: boolean;
  rollbackRunId?: string;
  metadata?: Record<
    string,
    string | number | boolean | null
  >;
}


export interface AutomationRunExplorerProps {
  runs?: AutomationRun[];
  loading?: boolean;
  initialState?: string;
  onRunSelect?: (
    run: AutomationRun,
  ) => void;
  className?: string;
}


/* =========================================================
   Options
   ========================================================= */

const STATE_OPTIONS = [
  { value: "all", label: "All states" },
  { value: "active", label: "All active" },
  { value: "queued", label: "Queued" },
  { value: "evaluating", label: "Evaluating" },
  { value: "awaiting-approval", label: "Awaiting Approval" },
  { value: "executing", label: "Executing" },
  { value: "verifying", label: "Verifying" },
  { value: "succeeded", label: "Succeeded" },
  { value: "failed", label: "Failed" },
  { value: "rolling-back", label: "Rolling Back" },
  { value: "rolled-back", label: "Rolled Back" },
  { value: "cancelled", label: "Cancelled" },
  { value: "blocked", label: "Blocked" },
];


const MODE_OPTIONS = [
  { value: "all", label: "All modes" },
  { value: "observe", label: "Observe" },
  { value: "recommend", label: "Recommend" },
  { value: "approval-required", label: "Approval Required" },
  { value: "autonomous", label: "Autonomous" },
];


const RISK_OPTIONS = [
  { value: "all", label: "All risk levels" },
  { value: "critical", label: "Critical" },
  { value: "high", label: "High" },
  { value: "medium", label: "Medium" },
  { value: "low", label: "Low" },
  { value: "minimal", label: "Minimal" },
];


const VERIFICATION_OPTIONS = [
  { value: "all", label: "All verification" },
  { value: "pending", label: "Pending" },
  { value: "running", label: "Running" },
  { value: "passed", label: "Passed" },
  { value: "failed", label: "Failed" },
  { value: "skipped", label: "Skipped" },
];


const ORDER_OPTIONS = [
  { value: "newest", label: "Newest first" },
  { value: "oldest", label: "Oldest first" },
  { value: "risk", label: "Highest risk" },
  { value: "progress", label: "Lowest progress" },
];


const ACTIVE_STATES: AutomationRunState[] = [
  "queued",
  "evaluating",
  "awaiting-approval",
  "executing",
  "verifying",
  "rolling-back",
];


const RISK_PRIORITY: Record<
  AutomationRunRisk,
  number
> = {
  critical: 5,
  high: 4,
  medium: 3,
  low: 2,
  minimal: 1,
  unknown: 0,
};


/* =========================================================
   Helpers
   ========================================================= */

function riskStatus(
  risk?: AutomationRunRisk,
): OperationalStatus {
  if (
    risk === "critical" ||
    risk === "high"
  ) {
    return "critical";
  }

  if (risk === "medium") {
    return "warning";
  }

  if (
    risk === "low" ||
    risk === "minimal"
  ) {
    return "info";
  }

  return "unknown";
}


function label(
  value?: string,
): string {
  if (!value) {
    return "Unknown";
  }

  return value
    .split("-")
    .map(
      (part) =>
        part.charAt(0).toUpperCase() +
        part.slice(1),
    )
    .join(" ");
}


function timestampValue(
  value?: string,
): number {
  if (!value) {
    return 0;
  }

  const result =
    new Date(value).getTime();

  return Number.isFinite(result)
    ? result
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


function progressValue(
  value?: number | null,
): number {
  if (
    value === undefined ||
    value === null ||
    !Number.isFinite(value)
  ) {
    return 0;
  }

  const result =
    value >= 0 &&
    value <= 1
      ? value * 100
      : value;

  return Math.min(
    100,
    Math.max(0, result),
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

  return `${Math.round(
    progressValue(value),
  )}%`;
}


function matchesState(
  state: AutomationRunState,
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

function RunSkeleton() {
  return (
    <div
      className="automation-run-explorer__item automation-run-explorer__item--loading"
      aria-hidden="true"
    >
      <div className="automation-run-explorer__skeleton-icon" />

      <div className="automation-run-explorer__skeleton-content">
        <div className="automation-run-explorer__skeleton automation-run-explorer__skeleton--title" />
        <div className="automation-run-explorer__skeleton automation-run-explorer__skeleton--description" />
        <div className="automation-run-explorer__skeleton automation-run-explorer__skeleton--metadata" />
      </div>

      <div className="automation-run-explorer__skeleton automation-run-explorer__skeleton--value" />
    </div>
  );
}


/* =========================================================
   Component
   ========================================================= */

export function AutomationRunExplorer({
  runs = [],
  loading = false,
  initialState = "active",
  onRunSelect,
  className,
}: AutomationRunExplorerProps) {
  const [query, setQuery] =
    useState("");

  const [
    stateFilter,
    setStateFilter,
  ] = useState(initialState);

  const [
    modeFilter,
    setModeFilter,
  ] = useState("all");

  const [
    riskFilter,
    setRiskFilter,
  ] = useState("all");

  const [
    verificationFilter,
    setVerificationFilter,
  ] = useState("all");

  const [
    order,
    setOrder,
  ] = useState("newest");


  const filteredRuns =
    useMemo(() => {
      const search =
        query
          .trim()
          .toLowerCase();


      return [...runs]
        .filter((run) => {
          const state =
            run.state ??
            "unknown";

          const mode =
            run.mode ??
            "unknown";

          const risk =
            run.risk ??
            "unknown";

          const verification =
            run.verification ??
            "unknown";


          const matchesSearch =
            search.length === 0 ||
            run.id
              .toLowerCase()
              .includes(search) ||
            run.actionName
              .toLowerCase()
              .includes(search) ||
            run.description
              ?.toLowerCase()
              .includes(search) ||
            run.policyName
              ?.toLowerCase()
              .includes(search) ||
            run.policyId
              ?.toLowerCase()
              .includes(search) ||
            run.resourceName
              ?.toLowerCase()
              .includes(search) ||
            run.resourceId
              ?.toLowerCase()
              .includes(search) ||
            run.incidentId
              ?.toLowerCase()
              .includes(search) ||
            run.executor
              ?.toLowerCase()
              .includes(search);


          return (
            matchesState(
              state,
              stateFilter,
            ) &&
            (
              modeFilter === "all" ||
              mode === modeFilter
            ) &&
            (
              riskFilter === "all" ||
              risk === riskFilter
            ) &&
            (
              verificationFilter ===
                "all" ||
              verification ===
                verificationFilter
            ) &&
            matchesSearch
          );
        })
        .sort((left, right) => {
          if (order === "risk") {
            return (
              RISK_PRIORITY[
                right.risk ?? "unknown"
              ] -
              RISK_PRIORITY[
                left.risk ?? "unknown"
              ]
            );
          }

          if (order === "progress") {
            return (
              progressValue(
                left.progress,
              ) -
              progressValue(
                right.progress,
              )
            );
          }

          const leftTime =
            timestampValue(
              left.startedAt,
            );

          const rightTime =
            timestampValue(
              right.startedAt,
            );

          return order === "oldest"
            ? leftTime - rightTime
            : rightTime - leftTime;
        });
    }, [
      runs,
      query,
      stateFilter,
      modeFilter,
      riskFilter,
      verificationFilter,
      order,
    ]);


  const classes = [
    "automation-run-explorer",
  ];

  if (className) {
    classes.push(className);
  }


  return (
    <div className={classes.join(" ")}>
      <div className="automation-run-explorer__controls">
        <div className="automation-run-explorer__search">
          <Search
            value={query}
            onValueChange={setQuery}
            placeholder="Search runs, policies, actions, incidents, resources, or executors..."
            fullWidth
            clearable
          />
        </div>

        <Select
          aria-label="Automation run state"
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
          aria-label="Automation run mode"
          value={modeFilter}
          onChange={(event) =>
            setModeFilter(
              event.target.value,
            )
          }
          options={MODE_OPTIONS}
          selectSize="sm"
        />

        <Select
          aria-label="Automation run risk"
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
          aria-label="Automation verification"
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
          aria-label="Automation run ordering"
          value={order}
          onChange={(event) =>
            setOrder(
              event.target.value,
            )
          }
          options={ORDER_OPTIONS}
          selectSize="sm"
        />

        <div className="automation-run-explorer__context">
          <SearchIcon
            size={14}
            strokeWidth={1.8}
            aria-hidden="true"
          />

          <strong>
            {runs.length === 0
              ? "--"
              : filteredRuns.length}
          </strong>
        </div>
      </div>


      <div className="automation-run-explorer__header">
        <span>Run</span>
        <span>Resource</span>
        <span>Risk</span>
        <span>State</span>
        <span>Mode</span>
        <span>Progress</span>
        <span>Verification</span>
        <span>Started</span>
        <span />
      </div>


      <div className="automation-run-explorer__list">
        {loading ? (
          Array.from({
            length: 8,
          }).map((_, index) => (
            <RunSkeleton key={index} />
          ))
        ) : filteredRuns.length === 0 ? (
          <EmptyState
            title={
              runs.length === 0
                ? "No automation runs"
                : "No matching runs"
            }
            description={
              runs.length === 0
                ? "Policy-driven and self-healing runs will appear here when automation runtime data is connected."
                : "No automation runs match the current search and filter selection."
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
          filteredRuns.map((run) => {
            const state =
              run.state ??
              "unknown";

            const mode =
              run.mode ??
              "unknown";

            const risk =
              run.risk ??
              "unknown";

            const verification =
              run.verification ??
              "unknown";

            const progress =
              progressValue(
                run.progress,
              );


            return (
              <button
                key={run.id}
                type="button"
                className="automation-run-explorer__item"
                onClick={() =>
                  onRunSelect?.(run)
                }
              >
                <div className="automation-run-explorer__identity">
                  <div
                    className={[
                      "automation-run-explorer__icon",
                      `automation-run-explorer__icon--${state}`,
                    ].join(" ")}
                  >
                    {state === "succeeded" ? (
                      <CheckCircle2
                        size={17}
                        strokeWidth={1.8}
                        aria-hidden="true"
                      />
                    ) : state === "failed" ||
                      state === "blocked" ? (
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
                    ) : (
                      <LoaderCircle
                        size={17}
                        strokeWidth={1.8}
                        aria-hidden="true"
                      />
                    )}
                  </div>

                  <div className="automation-run-explorer__identity-copy">
                    <div className="automation-run-explorer__title-row">
                      <span className="automation-run-explorer__id">
                        {run.id}
                      </span>

                      <strong>
                        {run.actionName}
                      </strong>
                    </div>

                    <span className="automation-run-explorer__description">
                      {run.currentStep ??
                        run.description ??
                        run.policyName ??
                        "Automation run"}
                    </span>

                    <div className="automation-run-explorer__identity-meta">
                      {run.policyName ||
                      run.policyId ? (
                        <span>
                          Policy{" "}
                          <strong>
                            {run.policyName ??
                              run.policyId}
                          </strong>
                        </span>
                      ) : null}

                      {run.incidentId && (
                        <span>
                          Incident{" "}
                          <strong>
                            {run.incidentId}
                          </strong>
                        </span>
                      )}

                      {run.duration && (
                        <span>
                          <Clock3
                            size={11}
                            strokeWidth={1.8}
                            aria-hidden="true"
                          />

                          {run.duration}
                        </span>
                      )}

                      {run.rollbackAvailable && (
                        <span className="automation-run-explorer__rollback">
                          Rollback available
                        </span>
                      )}
                    </div>
                  </div>
                </div>


                <div className="automation-run-explorer__resource">
                  <Server
                    size={12}
                    strokeWidth={1.8}
                    aria-hidden="true"
                  />

                  <div>
                    <span>
                      {run.resourceName ??
                        run.resourceId ??
                        "--"}
                    </span>

                    <small>
                      {run.resourceType ??
                        run.environment ??
                        "Resource"}
                    </small>
                  </div>
                </div>


                <StatusBadge
                  status={
                    run.status ??
                    riskStatus(risk)
                  }
                  label={label(risk)}
                  size="sm"
                  showDot
                />


                <span
                  className={[
                    "automation-run-explorer__state",
                    `automation-run-explorer__state--${state}`,
                  ].join(" ")}
                >
                  {label(state)}
                </span>


                <span
                  className={[
                    "automation-run-explorer__mode",
                    `automation-run-explorer__mode--${mode}`,
                  ].join(" ")}
                >
                  {mode ===
                  "approval-required" ? (
                    <LockKeyhole
                      size={11}
                      strokeWidth={1.8}
                      aria-hidden="true"
                    />
                  ) : null}

                  {label(mode)}
                </span>


                <div className="automation-run-explorer__progress">
                  <div className="automation-run-explorer__progress-heading">
                    <span>
                      {formatProgress(
                        run.progress,
                      )}
                    </span>

                    {run.totalSteps !==
                      undefined &&
                      run.totalSteps !==
                        null && (
                      <small>
                        {run.completedSteps ??
                          0}
                        /
                        {run.totalSteps}
                      </small>
                    )}
                  </div>

                  <div className="automation-run-explorer__progress-track">
                    <div
                      className={[
                        "automation-run-explorer__progress-value",
                        `automation-run-explorer__progress-value--${state}`,
                      ].join(" ")}
                      style={{
                        width:
                          `${progress}%`,
                      }}
                    />
                  </div>
                </div>


                <span
                  className={[
                    "automation-run-explorer__verification",
                    `automation-run-explorer__verification--${verification}`,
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

                  {label(verification)}
                </span>


                <span className="automation-run-explorer__timestamp">
                  {formatTimestamp(
                    run.startedAt,
                  )}
                </span>


                <ChevronRight
                  className="automation-run-explorer__chevron"
                  size={15}
                  strokeWidth={1.8}
                  aria-hidden="true"
                />
              </button>
            );
          })
        )}
      </div>
    </div>
  );
}


export default AutomationRunExplorer;
