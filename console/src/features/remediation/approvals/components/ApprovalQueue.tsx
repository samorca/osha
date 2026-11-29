import {
  CheckCircle2,
  ChevronRight,
  Clock3,
  Search as SearchIcon,
  Server,
  ShieldCheck,
  Timer,
  UserRound,
  XCircle,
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

import "./ApprovalQueue.css";


/* =========================================================
   OSHA Console
   Remediation Approval Queue
   ========================================================= */

export type ApprovalRisk =
  | "critical"
  | "high"
  | "medium"
  | "low"
  | "minimal"
  | "unknown";


export type ApprovalState =
  | "pending"
  | "reviewing"
  | "approved"
  | "rejected"
  | "expired"
  | "cancelled"
  | "unknown";


export type ApprovalMode =
  | "manual"
  | "policy"
  | "automatic"
  | "unknown";


export interface RemediationApproval {
  id: string;

  recommendationId: string;

  recommendationTitle: string;

  description?: string;

  state?: ApprovalState;

  risk?: ApprovalRisk;

  status?: OperationalStatus;

  mode?: ApprovalMode;

  confidence?: number | null;

  requestedAt: string;

  expiresAt?: string;

  reviewedAt?: string;

  requestedBy?: string;

  reviewer?: string;

  ownerTeam?: string;

  incidentId?: string;

  resourceId?: string;

  resourceName?: string;

  resourceType?: string;

  environment?: string;

  policy?: string;

  reasonRequired?: boolean;

  rollbackAvailable?: boolean;

  affectedResources?: number | null;

  estimatedDuration?: string;

  metadata?: Record<
    string,
    string | number | boolean | null
  >;
}


export interface ApprovalQueueProps {
  approvals?: RemediationApproval[];

  loading?: boolean;

  initialState?: string;

  onApprovalSelect?: (
    approval: RemediationApproval,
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
    value: "pending",
    label: "Pending",
  },

  {
    value: "reviewing",
    label: "Reviewing",
  },

  {
    value: "approved",
    label: "Approved",
  },

  {
    value: "rejected",
    label: "Rejected",
  },

  {
    value: "expired",
    label: "Expired",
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

  {
    value: "unknown",
    label: "Unknown",
  },
];


const MODE_OPTIONS = [
  {
    value: "all",
    label: "All approval modes",
  },

  {
    value: "manual",
    label: "Manual",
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
    value: "unknown",
    label: "Unknown",
  },
];


const ORDER_OPTIONS = [
  {
    value: "oldest",
    label: "Oldest pending",
  },

  {
    value: "newest",
    label: "Newest first",
  },

  {
    value: "risk",
    label: "Highest risk",
  },

  {
    value: "expiry",
    label: "Expiring soon",
  },
];


/* =========================================================
   Helpers
   ========================================================= */

const RISK_PRIORITY:
  Record<
    ApprovalRisk,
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
  risk?: ApprovalRisk,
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
  risk?: ApprovalRisk,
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
  state?: ApprovalState,
): string {
  switch (state) {
    case "pending":
      return "Pending";

    case "reviewing":
      return "Reviewing";

    case "approved":
      return "Approved";

    case "rejected":
      return "Rejected";

    case "expired":
      return "Expired";

    case "cancelled":
      return "Cancelled";

    default:
      return "Unknown";
  }
}


function modeLabel(
  mode?: ApprovalMode,
): string {
  switch (mode) {
    case "manual":
      return "Manual";

    case "policy":
      return "Policy";

    case "automatic":
      return "Automatic";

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


/* =========================================================
   Expiry
   ========================================================= */

function expiryState(
  expiresAt?: string,
) {
  if (!expiresAt) {
    return {
      label: "--",
      urgent: false,
      expired: false,
    };
  }


  const expiry =
    timestampValue(
      expiresAt,
    );

  if (!expiry) {
    return {
      label: expiresAt,
      urgent: false,
      expired: false,
    };
  }


  const difference =
    expiry -
    Date.now();


  if (difference <= 0) {
    return {
      label: "Expired",
      urgent: true,
      expired: true,
    };
  }


  const minutes =
    Math.ceil(
      difference /
        60_000,
    );


  if (minutes < 60) {
    return {
      label:
        `${minutes}m`,
      urgent: true,
      expired: false,
    };
  }


  const hours =
    Math.ceil(
      minutes / 60,
    );


  if (hours < 24) {
    return {
      label:
        `${hours}h`,
      urgent:
        hours <= 4,
      expired: false,
    };
  }


  return {
    label:
      `${Math.ceil(
        hours / 24,
      )}d`,
    urgent: false,
    expired: false,
  };
}


/* =========================================================
   Skeleton
   ========================================================= */

function ApprovalSkeleton() {
  return (
    <div
      className="approval-queue__item approval-queue__item--loading"
      aria-hidden="true"
    >
      <div className="approval-queue__skeleton-icon" />

      <div className="approval-queue__skeleton-content">
        <div className="approval-queue__skeleton approval-queue__skeleton--title" />

        <div className="approval-queue__skeleton approval-queue__skeleton--description" />

        <div className="approval-queue__skeleton approval-queue__skeleton--metadata" />
      </div>

      <div className="approval-queue__skeleton approval-queue__skeleton--value" />
    </div>
  );
}


/* =========================================================
   ApprovalQueue
   ========================================================= */

export function ApprovalQueue({
  approvals = [],
  loading = false,
  initialState = "pending",
  onApprovalSelect,
  className,
}: ApprovalQueueProps) {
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
    modeFilter,
    setModeFilter,
  ] = useState("all");

  const [
    order,
    setOrder,
  ] = useState("oldest");


  const filteredApprovals =
    useMemo(() => {
      const search =
        query
          .trim()
          .toLowerCase();


      return [...approvals]
        .filter(
          (approval) => {
            const state =
              approval.state ??
              "unknown";

            const risk =
              approval.risk ??
              "unknown";

            const mode =
              approval.mode ??
              "unknown";


            const matchesState =
              stateFilter === "all" ||
              state ===
                stateFilter;


            const matchesRisk =
              riskFilter === "all" ||
              risk === riskFilter;


            const matchesMode =
              modeFilter === "all" ||
              mode === modeFilter;


            const matchesSearch =
              search.length === 0 ||
              approval.id
                .toLowerCase()
                .includes(search) ||
              approval.recommendationId
                .toLowerCase()
                .includes(search) ||
              approval.recommendationTitle
                .toLowerCase()
                .includes(search) ||
              approval.description
                ?.toLowerCase()
                .includes(search) ||
              approval.incidentId
                ?.toLowerCase()
                .includes(search) ||
              approval.resourceName
                ?.toLowerCase()
                .includes(search) ||
              approval.resourceId
                ?.toLowerCase()
                .includes(search) ||
              approval.reviewer
                ?.toLowerCase()
                .includes(search) ||
              approval.ownerTeam
                ?.toLowerCase()
                .includes(search) ||
              approval.policy
                ?.toLowerCase()
                .includes(search);


            return (
              matchesState &&
              matchesRisk &&
              matchesMode &&
              matchesSearch
            );
          },
        )
        .sort(
          (left, right) => {
            if (
              order === "risk"
            ) {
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
              order === "expiry"
            ) {
              const leftExpiry =
                timestampValue(
                  left.expiresAt,
                ) ||
                Number.MAX_SAFE_INTEGER;

              const rightExpiry =
                timestampValue(
                  right.expiresAt,
                ) ||
                Number.MAX_SAFE_INTEGER;

              return (
                leftExpiry -
                rightExpiry
              );
            }


            if (
              order === "newest"
            ) {
              return (
                timestampValue(
                  right.requestedAt,
                ) -
                timestampValue(
                  left.requestedAt,
                )
              );
            }


            return (
              timestampValue(
                left.requestedAt,
              ) -
              timestampValue(
                right.requestedAt,
              )
            );
          },
        );
    }, [
      approvals,
      query,
      stateFilter,
      riskFilter,
      modeFilter,
      order,
    ]);


  const classes = [
    "approval-queue",
  ];

  if (className) {
    classes.push(className);
  }


  return (
    <div className={classes.join(" ")}>

      {/* ===================================================
          Controls
          =================================================== */}

      <div className="approval-queue__controls">
        <div className="approval-queue__search">
          <Search
            value={query}
            onValueChange={
              setQuery
            }
            placeholder="Search approvals, recommendations, incidents, resources, reviewers, or policies..."
            fullWidth
            clearable
          />
        </div>

        <Select
          aria-label="Approval state"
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
          aria-label="Approval risk"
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
          aria-label="Approval mode"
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
          aria-label="Approval queue ordering"
          value={order}
          onChange={(event) =>
            setOrder(
              event.target.value,
            )
          }
          options={ORDER_OPTIONS}
          selectSize="sm"
        />

        <div className="approval-queue__context">
          <SearchIcon
            size={14}
            strokeWidth={1.8}
            aria-hidden="true"
          />

          <strong>
            {approvals.length === 0
              ? "--"
              : filteredApprovals.length}
          </strong>
        </div>
      </div>


      {/* ===================================================
          Header
          =================================================== */}

      <div className="approval-queue__header">
        <span>
          Approval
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
          Mode
        </span>

        <span>
          Reviewer
        </span>

        <span>
          Expires
        </span>

        <span>
          Requested
        </span>

        <span />
      </div>


      {/* ===================================================
          Queue
          =================================================== */}

      <div className="approval-queue__list">
        {loading ? (
          Array.from({
            length: 8,
          }).map((_, index) => (
            <ApprovalSkeleton
              key={index}
            />
          ))
        ) : filteredApprovals.length ===
          0 ? (
          <EmptyState
            title={
              approvals.length === 0
                ? "No approval requests"
                : "No matching approvals"
            }
            description={
              approvals.length === 0
                ? "Remediation actions requiring authorization will appear here when approval workflow data is connected."
                : "No approval requests match the current search and filter selection."
            }
            icon={
              <ShieldCheck
                size={26}
                strokeWidth={1.8}
              />
            }
            size="lg"
          />
        ) : (
          filteredApprovals.map(
            (approval) => {
              const risk =
                approval.risk ??
                "unknown";

              const state =
                approval.state ??
                "unknown";

              const mode =
                approval.mode ??
                "unknown";

              const expiry =
                expiryState(
                  approval.expiresAt,
                );


              return (
                <button
                  key={approval.id}
                  type="button"
                  className="approval-queue__item"
                  onClick={() =>
                    onApprovalSelect?.(
                      approval,
                    )
                  }
                >

                  {/* ----------------------------------------
                      Approval
                      ---------------------------------------- */}

                  <div className="approval-queue__identity">
                    <div
                      className={[
                        "approval-queue__icon",
                        `approval-queue__icon--${risk}`,
                      ].join(" ")}
                    >
                      <ShieldCheck
                        size={17}
                        strokeWidth={1.8}
                        aria-hidden="true"
                      />
                    </div>

                    <div className="approval-queue__identity-copy">
                      <div className="approval-queue__title-row">
                        <span className="approval-queue__id">
                          {approval.id}
                        </span>

                        <strong>
                          {approval.recommendationTitle}
                        </strong>
                      </div>

                      <span className="approval-queue__description">
                        {approval.description ??
                          approval.recommendationId}
                      </span>

                      <div className="approval-queue__identity-meta">
                        <span>
                          Recommendation{" "}
                          <strong>
                            {approval.recommendationId}
                          </strong>
                        </span>

                        {approval.incidentId && (
                          <span>
                            Incident{" "}
                            <strong>
                              {approval.incidentId}
                            </strong>
                          </span>
                        )}

                        {approval.estimatedDuration && (
                          <span>
                            <Clock3
                              size={11}
                              strokeWidth={1.8}
                              aria-hidden="true"
                            />

                            {approval.estimatedDuration}
                          </span>
                        )}

                        {approval.rollbackAvailable && (
                          <span className="approval-queue__rollback">
                            Rollback available
                          </span>
                        )}
                      </div>
                    </div>
                  </div>


                  {/* ----------------------------------------
                      Resource
                      ---------------------------------------- */}

                  <div className="approval-queue__resource">
                    <Server
                      size={12}
                      strokeWidth={1.8}
                      aria-hidden="true"
                    />

                    <div>
                      <span>
                        {approval.resourceName ??
                          approval.resourceId ??
                          "--"}
                      </span>

                      <small>
                        {approval.resourceType ??
                          "Resource"}
                      </small>
                    </div>
                  </div>


                  {/* ----------------------------------------
                      Risk
                      ---------------------------------------- */}

                  <StatusBadge
                    status={
                      approval.status ??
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
                      "approval-queue__state",
                      `approval-queue__state--${state}`,
                    ].join(" ")}
                  >
                    {state ===
                    "approved" ? (
                      <CheckCircle2
                        size={11}
                        strokeWidth={1.8}
                        aria-hidden="true"
                      />
                    ) : state ===
                      "rejected" ? (
                      <XCircle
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

                    {stateLabel(state)}
                  </span>


                  {/* ----------------------------------------
                      Mode
                      ---------------------------------------- */}

                  <span
                    className={[
                      "approval-queue__mode",
                      `approval-queue__mode--${mode}`,
                    ].join(" ")}
                  >
                    {modeLabel(mode)}
                  </span>


                  {/* ----------------------------------------
                      Reviewer
                      ---------------------------------------- */}

                  <div className="approval-queue__reviewer">
                    <UserRound
                      size={12}
                      strokeWidth={1.8}
                      aria-hidden="true"
                    />

                    <div>
                      <span>
                        {approval.reviewer ??
                          "Unassigned"}
                      </span>

                      {approval.ownerTeam && (
                        <small>
                          {approval.ownerTeam}
                        </small>
                      )}
                    </div>
                  </div>


                  {/* ----------------------------------------
                      Expiry
                      ---------------------------------------- */}

                  <span
                    className={[
                      "approval-queue__expiry",
                      expiry.urgent
                        ? "approval-queue__expiry--urgent"
                        : "",
                      expiry.expired
                        ? "approval-queue__expiry--expired"
                        : "",
                    ]
                      .filter(Boolean)
                      .join(" ")}
                    title={
                      approval.expiresAt
                        ? formatTimestamp(
                            approval.expiresAt,
                          )
                        : undefined
                    }
                  >
                    <Timer
                      size={11}
                      strokeWidth={1.8}
                      aria-hidden="true"
                    />

                    {expiry.label}
                  </span>


                  {/* ----------------------------------------
                      Requested
                      ---------------------------------------- */}

                  <span className="approval-queue__timestamp">
                    {formatTimestamp(
                      approval.requestedAt,
                    )}
                  </span>


                  <ChevronRight
                    className="approval-queue__chevron"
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


export default ApprovalQueue;
