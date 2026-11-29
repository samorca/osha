import {
  Bot,
  ChevronRight,
  Clock3,
  LockKeyhole,
  PauseCircle,
  RotateCcw,
  Search as SearchIcon,
  Server,
  ShieldCheck,
  TriangleAlert,
  Workflow,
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

import "./AutomationPolicyExplorer.css";


/* =========================================================
   OSHA Console
   Automation Policy Explorer
   ========================================================= */

export type AutomationPolicyMode =
  | "disabled"
  | "observe"
  | "recommend"
  | "approval-required"
  | "autonomous"
  | "unknown";


export type AutomationPolicyState =
  | "active"
  | "paused"
  | "draft"
  | "blocked"
  | "archived"
  | "unknown";


export type AutomationPolicyRisk =
  | "critical"
  | "high"
  | "medium"
  | "low"
  | "minimal"
  | "unknown";


export type AutomationTriggerType =
  | "anomaly"
  | "incident"
  | "prediction"
  | "threshold"
  | "schedule"
  | "event"
  | "manual"
  | "other";


export interface AutomationPolicy {
  id: string;

  name: string;

  description?: string;

  state?: AutomationPolicyState;

  mode?: AutomationPolicyMode;

  risk?: AutomationPolicyRisk;

  status?: OperationalStatus;

  triggerType?: AutomationTriggerType;

  actionType?: string;

  environment?: string;

  resourceType?: string;

  scope?: string;

  ownerTeam?: string;

  policyVersion?: string;

  runs?: number | null;

  successfulRuns?: number | null;

  failedRuns?: number | null;

  successRate?: number | null;

  maxAffectedResources?: number | null;

  cooldown?: string;

  timeout?: string;

  approvalRequired?: boolean;

  rollbackRequired?: boolean;

  verificationRequired?: boolean;

  emergencyStopEnabled?: boolean;

  lastRunAt?: string;

  updatedAt?: string;

  metadata?: Record<
    string,
    string | number | boolean | null
  >;
}


export interface AutomationPolicyExplorerProps {
  policies?: AutomationPolicy[];

  loading?: boolean;

  initialState?: string;

  onPolicySelect?: (
    policy: AutomationPolicy,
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
    label: "Active",
  },

  {
    value: "paused",
    label: "Paused",
  },

  {
    value: "draft",
    label: "Draft",
  },

  {
    value: "blocked",
    label: "Blocked",
  },

  {
    value: "archived",
    label: "Archived",
  },
];


const MODE_OPTIONS = [
  {
    value: "all",
    label: "All modes",
  },

  {
    value: "observe",
    label: "Observe",
  },

  {
    value: "recommend",
    label: "Recommend",
  },

  {
    value: "approval-required",
    label: "Approval Required",
  },

  {
    value: "autonomous",
    label: "Autonomous",
  },

  {
    value: "disabled",
    label: "Disabled",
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
    value: "anomaly",
    label: "Anomaly",
  },

  {
    value: "incident",
    label: "Incident",
  },

  {
    value: "prediction",
    label: "Prediction",
  },

  {
    value: "threshold",
    label: "Threshold",
  },

  {
    value: "schedule",
    label: "Schedule",
  },

  {
    value: "event",
    label: "Event",
  },

  {
    value: "manual",
    label: "Manual",
  },
];


const ORDER_OPTIONS = [
  {
    value: "updated",
    label: "Recently updated",
  },

  {
    value: "name",
    label: "Policy name",
  },

  {
    value: "risk",
    label: "Highest risk",
  },

  {
    value: "success",
    label: "Highest success rate",
  },
];


/* =========================================================
   Helpers
   ========================================================= */

const RISK_PRIORITY:
  Record<
    AutomationPolicyRisk,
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
  risk?: AutomationPolicyRisk,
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
  risk?: AutomationPolicyRisk,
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
  state?: AutomationPolicyState,
): string {
  switch (state) {
    case "active":
      return "Active";

    case "paused":
      return "Paused";

    case "draft":
      return "Draft";

    case "blocked":
      return "Blocked";

    case "archived":
      return "Archived";

    default:
      return "Unknown";
  }
}


function modeLabel(
  mode?: AutomationPolicyMode,
): string {
  switch (mode) {
    case "disabled":
      return "Disabled";

    case "observe":
      return "Observe";

    case "recommend":
      return "Recommend";

    case "approval-required":
      return "Approval Required";

    case "autonomous":
      return "Autonomous";

    default:
      return "Unknown";
  }
}


function triggerLabel(
  trigger?: AutomationTriggerType,
): string {
  switch (trigger) {
    case "anomaly":
      return "Anomaly";

    case "incident":
      return "Incident";

    case "prediction":
      return "Prediction";

    case "threshold":
      return "Threshold";

    case "schedule":
      return "Schedule";

    case "event":
      return "Event";

    case "manual":
      return "Manual";

    default:
      return "Other";
  }
}


function formatNumber(
  value?: number | null,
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
  ).format(value);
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


/* =========================================================
   Skeleton
   ========================================================= */

function PolicySkeleton() {
  return (
    <div
      className="automation-policy-explorer__item automation-policy-explorer__item--loading"
      aria-hidden="true"
    >
      <div className="automation-policy-explorer__skeleton-icon" />

      <div className="automation-policy-explorer__skeleton-content">
        <div className="automation-policy-explorer__skeleton automation-policy-explorer__skeleton--title" />

        <div className="automation-policy-explorer__skeleton automation-policy-explorer__skeleton--description" />

        <div className="automation-policy-explorer__skeleton automation-policy-explorer__skeleton--metadata" />
      </div>

      <div className="automation-policy-explorer__skeleton automation-policy-explorer__skeleton--value" />
    </div>
  );
}


/* =========================================================
   AutomationPolicyExplorer
   ========================================================= */

export function AutomationPolicyExplorer({
  policies = [],
  loading = false,
  initialState = "all",
  onPolicySelect,
  className,
}: AutomationPolicyExplorerProps) {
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
    triggerFilter,
    setTriggerFilter,
  ] = useState("all");

  const [
    order,
    setOrder,
  ] = useState("updated");


  const filteredPolicies =
    useMemo(() => {
      const search =
        query
          .trim()
          .toLowerCase();


      return [...policies]
        .filter((policy) => {
          const state =
            policy.state ??
            "unknown";

          const mode =
            policy.mode ??
            "unknown";

          const risk =
            policy.risk ??
            "unknown";

          const trigger =
            policy.triggerType ??
            "other";


          const matchesState =
            stateFilter === "all" ||
            state === stateFilter;


          const matchesMode =
            modeFilter === "all" ||
            mode === modeFilter;


          const matchesRisk =
            riskFilter === "all" ||
            risk === riskFilter;


          const matchesTrigger =
            triggerFilter === "all" ||
            trigger ===
              triggerFilter;


          const matchesSearch =
            search.length === 0 ||
            policy.id
              .toLowerCase()
              .includes(search) ||
            policy.name
              .toLowerCase()
              .includes(search) ||
            policy.description
              ?.toLowerCase()
              .includes(search) ||
            policy.environment
              ?.toLowerCase()
              .includes(search) ||
            policy.resourceType
              ?.toLowerCase()
              .includes(search) ||
            policy.scope
              ?.toLowerCase()
              .includes(search) ||
            policy.ownerTeam
              ?.toLowerCase()
              .includes(search) ||
            policy.actionType
              ?.toLowerCase()
              .includes(search);


          return (
            matchesState &&
            matchesMode &&
            matchesRisk &&
            matchesTrigger &&
            matchesSearch
          );
        })
        .sort((left, right) => {
          if (order === "name") {
            return left.name.localeCompare(
              right.name,
            );
          }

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

          if (order === "success") {
            return (
              (
                right.successRate ??
                -1
              ) -
              (
                left.successRate ??
                -1
              )
            );
          }

          return (
            timestampValue(
              right.updatedAt,
            ) -
            timestampValue(
              left.updatedAt,
            )
          );
        });
    }, [
      policies,
      query,
      stateFilter,
      modeFilter,
      riskFilter,
      triggerFilter,
      order,
    ]);


  const classes = [
    "automation-policy-explorer",
  ];

  if (className) {
    classes.push(className);
  }


  return (
    <div className={classes.join(" ")}>

      {/* ===================================================
          Controls
          =================================================== */}

      <div className="automation-policy-explorer__controls">
        <div className="automation-policy-explorer__search">
          <Search
            value={query}
            onValueChange={setQuery}
            placeholder="Search policies, actions, resources, environments, scopes, or owners..."
            fullWidth
            clearable
          />
        </div>

        <Select
          aria-label="Automation policy state"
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
          aria-label="Automation policy mode"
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
          aria-label="Automation policy risk"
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
          aria-label="Automation trigger type"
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
          aria-label="Automation policy ordering"
          value={order}
          onChange={(event) =>
            setOrder(
              event.target.value,
            )
          }
          options={ORDER_OPTIONS}
          selectSize="sm"
        />

        <div className="automation-policy-explorer__context">
          <SearchIcon
            size={14}
            strokeWidth={1.8}
            aria-hidden="true"
          />

          <strong>
            {policies.length === 0
              ? "--"
              : filteredPolicies.length}
          </strong>
        </div>
      </div>


      {/* ===================================================
          Header
          =================================================== */}

      <div className="automation-policy-explorer__header">
        <span>Policy</span>
        <span>Target Scope</span>
        <span>Mode</span>
        <span>State</span>
        <span>Risk</span>
        <span>Safeguards</span>
        <span>Success</span>
        <span>Last Run</span>
        <span />
      </div>


      {/* ===================================================
          Policy List
          =================================================== */}

      <div className="automation-policy-explorer__list">
        {loading ? (
          Array.from({
            length: 8,
          }).map((_, index) => (
            <PolicySkeleton
              key={index}
            />
          ))
        ) : filteredPolicies.length ===
          0 ? (
          <EmptyState
            title={
              policies.length === 0
                ? "No automation policies"
                : "No matching policies"
            }
            description={
              policies.length === 0
                ? "Automation and self-healing policies will appear here when policy data is connected."
                : "No automation policies match the current search and filter selection."
            }
            icon={
              <Workflow
                size={26}
                strokeWidth={1.8}
              />
            }
            size="lg"
          />
        ) : (
          filteredPolicies.map(
            (policy) => {
              const state =
                policy.state ??
                "unknown";

              const mode =
                policy.mode ??
                "unknown";

              const risk =
                policy.risk ??
                "unknown";


              return (
                <button
                  key={policy.id}
                  type="button"
                  className="automation-policy-explorer__item"
                  onClick={() =>
                    onPolicySelect?.(
                      policy,
                    )
                  }
                >

                  {/* ----------------------------------------
                      Policy
                      ---------------------------------------- */}

                  <div className="automation-policy-explorer__identity">
                    <div
                      className={[
                        "automation-policy-explorer__icon",
                        `automation-policy-explorer__icon--${state}`,
                      ].join(" ")}
                    >
                      {state === "active" ? (
                        <Bot
                          size={17}
                          strokeWidth={1.8}
                          aria-hidden="true"
                        />
                      ) : state === "paused" ? (
                        <PauseCircle
                          size={17}
                          strokeWidth={1.8}
                          aria-hidden="true"
                        />
                      ) : state === "blocked" ? (
                        <TriangleAlert
                          size={17}
                          strokeWidth={1.8}
                          aria-hidden="true"
                        />
                      ) : (
                        <Workflow
                          size={17}
                          strokeWidth={1.8}
                          aria-hidden="true"
                        />
                      )}
                    </div>

                    <div className="automation-policy-explorer__identity-copy">
                      <div className="automation-policy-explorer__title-row">
                        <span className="automation-policy-explorer__id">
                          {policy.id}
                        </span>

                        <strong>
                          {policy.name}
                        </strong>
                      </div>

                      <span className="automation-policy-explorer__description">
                        {policy.description ??
                          policy.actionType ??
                          "Automation policy"}
                      </span>

                      <div className="automation-policy-explorer__identity-meta">
                        <span>
                          Trigger{" "}
                          <strong>
                            {triggerLabel(
                              policy.triggerType,
                            )}
                          </strong>
                        </span>

                        {policy.actionType && (
                          <span>
                            Action{" "}
                            <strong>
                              {policy.actionType}
                            </strong>
                          </span>
                        )}

                        {policy.policyVersion && (
                          <span>
                            Version{" "}
                            <strong>
                              {policy.policyVersion}
                            </strong>
                          </span>
                        )}
                      </div>
                    </div>
                  </div>


                  {/* ----------------------------------------
                      Scope
                      ---------------------------------------- */}

                  <div className="automation-policy-explorer__scope">
                    <Server
                      size={12}
                      strokeWidth={1.8}
                      aria-hidden="true"
                    />

                    <div>
                      <span>
                        {policy.scope ??
                          policy.resourceType ??
                          "--"}
                      </span>

                      <small>
                        {policy.environment ??
                          "All environments"}
                      </small>
                    </div>
                  </div>


                  {/* ----------------------------------------
                      Mode
                      ---------------------------------------- */}

                  <span
                    className={[
                      "automation-policy-explorer__mode",
                      `automation-policy-explorer__mode--${mode}`,
                    ].join(" ")}
                  >
                    {modeLabel(mode)}
                  </span>


                  {/* ----------------------------------------
                      State
                      ---------------------------------------- */}

                  <span
                    className={[
                      "automation-policy-explorer__state",
                      `automation-policy-explorer__state--${state}`,
                    ].join(" ")}
                  >
                    {stateLabel(state)}
                  </span>


                  {/* ----------------------------------------
                      Risk
                      ---------------------------------------- */}

                  <StatusBadge
                    status={
                      policy.status ??
                      riskStatus(risk)
                    }
                    label={riskLabel(risk)}
                    size="sm"
                    showDot
                  />


                  {/* ----------------------------------------
                      Safeguards
                      ---------------------------------------- */}

                  <div className="automation-policy-explorer__safeguards">
                    <span
                      className={
                        policy.approvalRequired
                          ? "automation-policy-explorer__safeguard automation-policy-explorer__safeguard--enabled"
                          : "automation-policy-explorer__safeguard"
                      }
                      title="Approval required"
                    >
                      <LockKeyhole
                        size={11}
                        strokeWidth={1.8}
                        aria-hidden="true"
                      />
                    </span>

                    <span
                      className={
                        policy.rollbackRequired
                          ? "automation-policy-explorer__safeguard automation-policy-explorer__safeguard--enabled"
                          : "automation-policy-explorer__safeguard"
                      }
                      title="Rollback required"
                    >
                      <RotateCcw
                        size={11}
                        strokeWidth={1.8}
                        aria-hidden="true"
                      />
                    </span>

                    <span
                      className={
                        policy.verificationRequired
                          ? "automation-policy-explorer__safeguard automation-policy-explorer__safeguard--enabled"
                          : "automation-policy-explorer__safeguard"
                      }
                      title="Verification required"
                    >
                      <ShieldCheck
                        size={11}
                        strokeWidth={1.8}
                        aria-hidden="true"
                      />
                    </span>

                    <span
                      className={
                        policy.emergencyStopEnabled
                          ? "automation-policy-explorer__safeguard automation-policy-explorer__safeguard--enabled"
                          : "automation-policy-explorer__safeguard"
                      }
                      title="Emergency stop enabled"
                    >
                      <TriangleAlert
                        size={11}
                        strokeWidth={1.8}
                        aria-hidden="true"
                      />
                    </span>
                  </div>


                  {/* ----------------------------------------
                      Success Rate
                      ---------------------------------------- */}

                  <div className="automation-policy-explorer__success">
                    <div className="automation-policy-explorer__success-heading">
                      <span>
                        {formatPercent(
                          policy.successRate,
                        )}
                      </span>

                      <small>
                        {formatNumber(
                          policy.runs,
                        )}{" "}
                        runs
                      </small>
                    </div>

                    <div className="automation-policy-explorer__success-track">
                      <div
                        className="automation-policy-explorer__success-value"
                        style={{
                          width:
                            policy.successRate !==
                              undefined &&
                            policy.successRate !==
                              null
                              ? `${Math.min(
                                  100,
                                  Math.max(
                                    0,
                                    policy.successRate <= 1
                                      ? policy.successRate * 100
                                      : policy.successRate,
                                  ),
                                )}%`
                              : "0%",
                        }}
                      />
                    </div>
                  </div>


                  {/* ----------------------------------------
                      Last Run
                      ---------------------------------------- */}

                  <span className="automation-policy-explorer__timestamp">
                    <Clock3
                      size={11}
                      strokeWidth={1.8}
                      aria-hidden="true"
                    />

                    {formatTimestamp(
                      policy.lastRunAt,
                    )}
                  </span>


                  <ChevronRight
                    className="automation-policy-explorer__chevron"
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


export default AutomationPolicyExplorer;
