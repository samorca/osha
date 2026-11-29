import {
  Activity,
  CheckCircle2,
  ChevronRight,
  Clock3,
  Database,
  HardDrive,
  LockKeyhole,
  PauseCircle,
  RefreshCw,
  RotateCcw,
  Search as SearchIcon,
  Server,
  ShieldCheck,
  Sparkles,
  Wrench,
  Zap,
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

import "./AutomationActionExplorer.css";


/* =========================================================
   OSHA Console
   Automation Action Explorer
   ========================================================= */

export type AutomationActionType =
  | "restart"
  | "scale"
  | "failover"
  | "rollback"
  | "configuration"
  | "cleanup"
  | "capacity"
  | "repair"
  | "optimization"
  | "quarantine"
  | "custom";


export type AutomationActionState =
  | "available"
  | "restricted"
  | "disabled"
  | "deprecated"
  | "unknown";


export type AutomationActionRisk =
  | "critical"
  | "high"
  | "medium"
  | "low"
  | "minimal"
  | "unknown";


export type AutomationActionApproval =
  | "required"
  | "policy"
  | "automatic"
  | "none"
  | "unknown";


export interface AutomationAction {
  id: string;

  name: string;

  description?: string;

  type: AutomationActionType;

  state?: AutomationActionState;

  risk?: AutomationActionRisk;

  status?: OperationalStatus;

  approval?: AutomationActionApproval;

  resourceType?: string;

  environment?: string;

  scope?: string;

  provider?: string;

  executor?: string;

  policyCount?: number | null;

  executionCount?: number | null;

  successRate?: number | null;

  maxAffectedResources?: number | null;

  timeout?: string;

  cooldown?: string;

  rollbackSupported?: boolean;

  verificationRequired?: boolean;

  dryRunSupported?: boolean;

  concurrencyProtected?: boolean;

  lastExecutedAt?: string;

  updatedAt?: string;

  metadata?: Record<
    string,
    string | number | boolean | null
  >;
}


export interface AutomationActionExplorerProps {
  actions?: AutomationAction[];

  loading?: boolean;

  initialState?: string;

  onActionSelect?: (
    action: AutomationAction,
  ) => void;

  className?: string;
}


/* =========================================================
   Options
   ========================================================= */

const TYPE_OPTIONS = [
  {
    value: "all",
    label: "All action types",
  },

  {
    value: "restart",
    label: "Restart",
  },

  {
    value: "scale",
    label: "Scale",
  },

  {
    value: "failover",
    label: "Failover",
  },

  {
    value: "rollback",
    label: "Rollback",
  },

  {
    value: "configuration",
    label: "Configuration",
  },

  {
    value: "cleanup",
    label: "Cleanup",
  },

  {
    value: "capacity",
    label: "Capacity",
  },

  {
    value: "repair",
    label: "Repair",
  },

  {
    value: "optimization",
    label: "Optimization",
  },

  {
    value: "quarantine",
    label: "Quarantine",
  },

  {
    value: "custom",
    label: "Custom",
  },
];


const STATE_OPTIONS = [
  {
    value: "all",
    label: "All states",
  },

  {
    value: "available",
    label: "Available",
  },

  {
    value: "restricted",
    label: "Restricted",
  },

  {
    value: "disabled",
    label: "Disabled",
  },

  {
    value: "deprecated",
    label: "Deprecated",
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


const APPROVAL_OPTIONS = [
  {
    value: "all",
    label: "All approval modes",
  },

  {
    value: "required",
    label: "Approval Required",
  },

  {
    value: "policy",
    label: "Policy Controlled",
  },

  {
    value: "automatic",
    label: "Automatic",
  },

  {
    value: "none",
    label: "No Approval",
  },
];


const ORDER_OPTIONS = [
  {
    value: "name",
    label: "Action name",
  },

  {
    value: "risk",
    label: "Highest risk",
  },

  {
    value: "usage",
    label: "Most executed",
  },

  {
    value: "success",
    label: "Highest success rate",
  },

  {
    value: "updated",
    label: "Recently updated",
  },
];


/* =========================================================
   Helpers
   ========================================================= */

const RISK_PRIORITY:
  Record<
    AutomationActionRisk,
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
  risk?: AutomationActionRisk,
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
  risk?: AutomationActionRisk,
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
  state?: AutomationActionState,
): string {
  switch (state) {
    case "available":
      return "Available";

    case "restricted":
      return "Restricted";

    case "disabled":
      return "Disabled";

    case "deprecated":
      return "Deprecated";

    default:
      return "Unknown";
  }
}


function approvalLabel(
  approval?: AutomationActionApproval,
): string {
  switch (approval) {
    case "required":
      return "Required";

    case "policy":
      return "Policy";

    case "automatic":
      return "Automatic";

    case "none":
      return "None";

    default:
      return "Unknown";
  }
}


function typeLabel(
  type: AutomationActionType,
): string {
  switch (type) {
    case "restart":
      return "Restart";

    case "scale":
      return "Scale";

    case "failover":
      return "Failover";

    case "rollback":
      return "Rollback";

    case "configuration":
      return "Configuration";

    case "cleanup":
      return "Cleanup";

    case "capacity":
      return "Capacity";

    case "repair":
      return "Repair";

    case "optimization":
      return "Optimization";

    case "quarantine":
      return "Quarantine";

    case "custom":
    default:
      return "Custom";
  }
}


function iconForType(
  type: AutomationActionType,
): ComponentType<{
  size?: number;
  strokeWidth?: number;
  "aria-hidden"?: boolean | "true" | "false";
}> {
  switch (type) {
    case "restart":
      return RefreshCw;

    case "scale":
      return Activity;

    case "failover":
      return Zap;

    case "rollback":
      return RotateCcw;

    case "configuration":
      return Wrench;

    case "cleanup":
      return HardDrive;

    case "capacity":
      return Server;

    case "repair":
      return Wrench;

    case "optimization":
      return Sparkles;

    case "quarantine":
      return ShieldCheck;

    case "custom":
    default:
      return Wrench;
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


function successWidth(
  value?: number | null,
): string {
  if (
    value === undefined ||
    value === null ||
    !Number.isFinite(value)
  ) {
    return "0%";
  }

  const percentage =
    value >= 0 &&
    value <= 1
      ? value * 100
      : value;

  return `${Math.min(
    100,
    Math.max(
      0,
      percentage,
    ),
  )}%`;
}


/* =========================================================
   Skeleton
   ========================================================= */

function ActionSkeleton() {
  return (
    <div
      className="automation-action-explorer__item automation-action-explorer__item--loading"
      aria-hidden="true"
    >
      <div className="automation-action-explorer__skeleton-icon" />

      <div className="automation-action-explorer__skeleton-content">
        <div className="automation-action-explorer__skeleton automation-action-explorer__skeleton--title" />

        <div className="automation-action-explorer__skeleton automation-action-explorer__skeleton--description" />

        <div className="automation-action-explorer__skeleton automation-action-explorer__skeleton--metadata" />
      </div>

      <div className="automation-action-explorer__skeleton automation-action-explorer__skeleton--value" />
    </div>
  );
}


/* =========================================================
   AutomationActionExplorer
   ========================================================= */

export function AutomationActionExplorer({
  actions = [],
  loading = false,
  initialState = "all",
  onActionSelect,
  className,
}: AutomationActionExplorerProps) {
  const [
    query,
    setQuery,
  ] = useState("");

  const [
    typeFilter,
    setTypeFilter,
  ] = useState("all");

  const [
    stateFilter,
    setStateFilter,
  ] = useState(initialState);

  const [
    riskFilter,
    setRiskFilter,
  ] = useState("all");

  const [
    approvalFilter,
    setApprovalFilter,
  ] = useState("all");

  const [
    order,
    setOrder,
  ] = useState("name");


  /* -------------------------------------------------------
     Filtering
     ------------------------------------------------------- */

  const filteredActions =
    useMemo(() => {
      const search =
        query
          .trim()
          .toLowerCase();


      return [...actions]
        .filter((action) => {
          const state =
            action.state ??
            "unknown";

          const risk =
            action.risk ??
            "unknown";

          const approval =
            action.approval ??
            "unknown";


          const matchesType =
            typeFilter === "all" ||
            action.type ===
              typeFilter;


          const matchesState =
            stateFilter === "all" ||
            state ===
              stateFilter;


          const matchesRisk =
            riskFilter === "all" ||
            risk ===
              riskFilter;


          const matchesApproval =
            approvalFilter === "all" ||
            approval ===
              approvalFilter;


          const matchesSearch =
            search.length === 0 ||
            action.id
              .toLowerCase()
              .includes(search) ||
            action.name
              .toLowerCase()
              .includes(search) ||
            action.description
              ?.toLowerCase()
              .includes(search) ||
            action.resourceType
              ?.toLowerCase()
              .includes(search) ||
            action.environment
              ?.toLowerCase()
              .includes(search) ||
            action.scope
              ?.toLowerCase()
              .includes(search) ||
            action.provider
              ?.toLowerCase()
              .includes(search) ||
            action.executor
              ?.toLowerCase()
              .includes(search);


          return (
            matchesType &&
            matchesState &&
            matchesRisk &&
            matchesApproval &&
            matchesSearch
          );
        })
        .sort((left, right) => {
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


          if (order === "usage") {
            return (
              (
                right.executionCount ??
                -1
              ) -
              (
                left.executionCount ??
                -1
              )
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


          if (order === "updated") {
            return (
              timestampValue(
                right.updatedAt,
              ) -
              timestampValue(
                left.updatedAt,
              )
            );
          }


          return left.name.localeCompare(
            right.name,
          );
        });
    }, [
      actions,
      query,
      typeFilter,
      stateFilter,
      riskFilter,
      approvalFilter,
      order,
    ]);


  /* -------------------------------------------------------
     Classes
     ------------------------------------------------------- */

  const classes = [
    "automation-action-explorer",
  ];

  if (className) {
    classes.push(className);
  }


  return (
    <div className={classes.join(" ")}>

      {/* ===================================================
          Controls
          =================================================== */}

      <div className="automation-action-explorer__controls">
        <div className="automation-action-explorer__search">
          <Search
            value={query}
            onValueChange={setQuery}
            placeholder="Search actions, resource types, scopes, providers, or executors..."
            fullWidth
            clearable
          />
        </div>

        <Select
          aria-label="Automation action type"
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
          aria-label="Automation action state"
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
          aria-label="Automation action risk"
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
          aria-label="Automation approval mode"
          value={approvalFilter}
          onChange={(event) =>
            setApprovalFilter(
              event.target.value,
            )
          }
          options={APPROVAL_OPTIONS}
          selectSize="sm"
        />

        <Select
          aria-label="Automation action ordering"
          value={order}
          onChange={(event) =>
            setOrder(
              event.target.value,
            )
          }
          options={ORDER_OPTIONS}
          selectSize="sm"
        />

        <div className="automation-action-explorer__context">
          <SearchIcon
            size={14}
            strokeWidth={1.8}
            aria-hidden="true"
          />

          <strong>
            {actions.length === 0
              ? "--"
              : filteredActions.length}
          </strong>
        </div>
      </div>


      {/* ===================================================
          Table Header
          =================================================== */}

      <div className="automation-action-explorer__header">
        <span>Action</span>
        <span>Target</span>
        <span>State</span>
        <span>Risk</span>
        <span>Approval</span>
        <span>Safeguards</span>
        <span>Policies</span>
        <span>Success</span>
        <span>Last Execution</span>
        <span />
      </div>


      {/* ===================================================
          Action List
          =================================================== */}

      <div className="automation-action-explorer__list">
        {loading ? (
          Array.from({
            length: 8,
          }).map((_, index) => (
            <ActionSkeleton
              key={index}
            />
          ))
        ) : filteredActions.length ===
          0 ? (
          <EmptyState
            title={
              actions.length === 0
                ? "No automation actions"
                : "No matching actions"
            }
            description={
              actions.length === 0
                ? "Automation action definitions will appear here when the action registry is connected."
                : "No automation actions match the current search and filter selection."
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
          filteredActions.map(
            (action) => {
              const Icon =
                iconForType(
                  action.type,
                );

              const state =
                action.state ??
                "unknown";

              const risk =
                action.risk ??
                "unknown";

              const approval =
                action.approval ??
                "unknown";


              return (
                <button
                  key={action.id}
                  type="button"
                  className="automation-action-explorer__item"
                  onClick={() =>
                    onActionSelect?.(
                      action,
                    )
                  }
                >

                  {/* ----------------------------------------
                      Identity
                      ---------------------------------------- */}

                  <div className="automation-action-explorer__identity">
                    <div
                      className={[
                        "automation-action-explorer__icon",
                        `automation-action-explorer__icon--${risk}`,
                      ].join(" ")}
                    >
                      <Icon
                        size={17}
                        strokeWidth={1.8}
                        aria-hidden="true"
                      />
                    </div>

                    <div className="automation-action-explorer__identity-copy">
                      <div className="automation-action-explorer__title-row">
                        <span className="automation-action-explorer__id">
                          {action.id}
                        </span>

                        <strong>
                          {action.name}
                        </strong>
                      </div>

                      <span className="automation-action-explorer__description">
                        {action.description ??
                          typeLabel(
                            action.type,
                          )}
                      </span>

                      <div className="automation-action-explorer__identity-meta">
                        <span>
                          Type{" "}
                          <strong>
                            {typeLabel(
                              action.type,
                            )}
                          </strong>
                        </span>

                        {action.provider && (
                          <span>
                            Provider{" "}
                            <strong>
                              {action.provider}
                            </strong>
                          </span>
                        )}

                        {action.executor && (
                          <span>
                            Executor{" "}
                            <strong>
                              {action.executor}
                            </strong>
                          </span>
                        )}

                        {action.timeout && (
                          <span>
                            <Clock3
                              size={11}
                              strokeWidth={1.8}
                              aria-hidden="true"
                            />

                            {action.timeout}
                          </span>
                        )}
                      </div>
                    </div>
                  </div>


                  {/* ----------------------------------------
                      Target
                      ---------------------------------------- */}

                  <div className="automation-action-explorer__target">
                    {action.resourceType
                      ?.toLowerCase()
                      .includes(
                        "database",
                      ) ? (
                      <Database
                        size={12}
                        strokeWidth={1.8}
                        aria-hidden="true"
                      />
                    ) : (
                      <Server
                        size={12}
                        strokeWidth={1.8}
                        aria-hidden="true"
                      />
                    )}

                    <div>
                      <span>
                        {action.scope ??
                          action.resourceType ??
                          "--"}
                      </span>

                      <small>
                        {action.environment ??
                          "All environments"}
                      </small>
                    </div>
                  </div>


                  {/* ----------------------------------------
                      State
                      ---------------------------------------- */}

                  <span
                    className={[
                      "automation-action-explorer__state",
                      `automation-action-explorer__state--${state}`,
                    ].join(" ")}
                  >
                    {state ===
                    "available" ? (
                      <CheckCircle2
                        size={11}
                        strokeWidth={1.8}
                        aria-hidden="true"
                      />
                    ) : state ===
                      "restricted" ? (
                      <LockKeyhole
                        size={11}
                        strokeWidth={1.8}
                        aria-hidden="true"
                      />
                    ) : (
                      <PauseCircle
                        size={11}
                        strokeWidth={1.8}
                        aria-hidden="true"
                      />
                    )}

                    {stateLabel(state)}
                  </span>


                  {/* ----------------------------------------
                      Risk
                      ---------------------------------------- */}

                  <StatusBadge
                    status={
                      action.status ??
                      riskStatus(risk)
                    }
                    label={riskLabel(risk)}
                    size="sm"
                    showDot
                  />


                  {/* ----------------------------------------
                      Approval
                      ---------------------------------------- */}

                  <span
                    className={[
                      "automation-action-explorer__approval",
                      `automation-action-explorer__approval--${approval}`,
                    ].join(" ")}
                  >
                    {approval ===
                    "required" ? (
                      <LockKeyhole
                        size={11}
                        strokeWidth={1.8}
                        aria-hidden="true"
                      />
                    ) : (
                      <ShieldCheck
                        size={11}
                        strokeWidth={1.8}
                        aria-hidden="true"
                      />
                    )}

                    {approvalLabel(
                      approval,
                    )}
                  </span>


                  {/* ----------------------------------------
                      Safeguards
                      ---------------------------------------- */}

                  <div className="automation-action-explorer__safeguards">
                    <span
                      className={[
                        "automation-action-explorer__safeguard",
                        action.rollbackSupported
                          ? "automation-action-explorer__safeguard--enabled"
                          : "",
                      ]
                        .filter(Boolean)
                        .join(" ")}
                      title="Rollback supported"
                    >
                      <RotateCcw
                        size={11}
                        strokeWidth={1.8}
                        aria-hidden="true"
                      />
                    </span>

                    <span
                      className={[
                        "automation-action-explorer__safeguard",
                        action.verificationRequired
                          ? "automation-action-explorer__safeguard--enabled"
                          : "",
                      ]
                        .filter(Boolean)
                        .join(" ")}
                      title="Verification required"
                    >
                      <ShieldCheck
                        size={11}
                        strokeWidth={1.8}
                        aria-hidden="true"
                      />
                    </span>

                    <span
                      className={[
                        "automation-action-explorer__safeguard",
                        action.dryRunSupported
                          ? "automation-action-explorer__safeguard--enabled"
                          : "",
                      ]
                        .filter(Boolean)
                        .join(" ")}
                      title="Dry run supported"
                    >
                      <Sparkles
                        size={11}
                        strokeWidth={1.8}
                        aria-hidden="true"
                      />
                    </span>

                    <span
                      className={[
                        "automation-action-explorer__safeguard",
                        action.concurrencyProtected
                          ? "automation-action-explorer__safeguard--enabled"
                          : "",
                      ]
                        .filter(Boolean)
                        .join(" ")}
                      title="Concurrency protected"
                    >
                      <LockKeyhole
                        size={11}
                        strokeWidth={1.8}
                        aria-hidden="true"
                      />
                    </span>
                  </div>


                  {/* ----------------------------------------
                      Policies
                      ---------------------------------------- */}

                  <span className="automation-action-explorer__count">
                    {formatNumber(
                      action.policyCount,
                    )}
                  </span>


                  {/* ----------------------------------------
                      Success Rate
                      ---------------------------------------- */}

                  <div className="automation-action-explorer__success">
                    <div className="automation-action-explorer__success-heading">
                      <span>
                        {formatPercent(
                          action.successRate,
                        )}
                      </span>

                      <small>
                        {formatNumber(
                          action.executionCount,
                        )}{" "}
                        runs
                      </small>
                    </div>

                    <div className="automation-action-explorer__success-track">
                      <div
                        className="automation-action-explorer__success-value"
                        style={{
                          width:
                            successWidth(
                              action.successRate,
                            ),
                        }}
                      />
                    </div>
                  </div>


                  {/* ----------------------------------------
                      Last Execution
                      ---------------------------------------- */}

                  <span className="automation-action-explorer__timestamp">
                    {formatTimestamp(
                      action.lastExecutedAt,
                    )}
                  </span>


                  {/* ----------------------------------------
                      Open
                      ---------------------------------------- */}

                  <ChevronRight
                    className="automation-action-explorer__chevron"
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


export default AutomationActionExplorer;
