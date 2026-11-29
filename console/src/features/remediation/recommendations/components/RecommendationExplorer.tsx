import {
  CheckCircle2,
  ChevronRight,
  Clock3,
  Search as SearchIcon,
  Server,
  ShieldCheck,
  Sparkles,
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

import "./RecommendationExplorer.css";


/* =========================================================
   OSHA Console
   Recommendation Explorer
   ========================================================= */

export type RemediationRisk =
  | "critical"
  | "high"
  | "medium"
  | "low"
  | "minimal"
  | "unknown";


export type RecommendationState =
  | "proposed"
  | "reviewing"
  | "approved"
  | "rejected"
  | "executing"
  | "completed"
  | "expired"
  | "suppressed"
  | "unknown";


export type RecommendationType =
  | "configuration"
  | "restart"
  | "scale"
  | "capacity"
  | "failover"
  | "rollback"
  | "cleanup"
  | "repair"
  | "optimization"
  | "security"
  | "other";


export type ApprovalRequirement =
  | "required"
  | "policy"
  | "automatic"
  | "none"
  | "unknown";


export interface RemediationRecommendation {
  id: string;

  title: string;

  description?: string;

  type?: RecommendationType;

  state?: RecommendationState;

  risk?: RemediationRisk;

  operationalStatus?: OperationalStatus;

  confidence?: number | null;

  expectedBenefit?: number | null;

  approvalRequirement?: ApprovalRequirement;

  incidentId?: string;

  incidentTitle?: string;

  resourceId?: string;

  resourceName?: string;

  resourceType?: string;

  environment?: string;

  source?: string;

  model?: string;

  policy?: string;

  createdAt: string;

  updatedAt?: string;

  expiresAt?: string;

  estimatedDuration?: string;

  affectedResources?: number | null;

  evidenceCount?: number | null;

  rollbackAvailable?: boolean;

  metadata?: Record<
    string,
    string | number | boolean | null
  >;
}


export interface RecommendationExplorerProps {
  recommendations?: RemediationRecommendation[];

  loading?: boolean;

  initialState?: string;

  onRecommendationSelect?: (
    recommendation: RemediationRecommendation,
  ) => void;

  className?: string;
}


/* =========================================================
   Filter Options
   ========================================================= */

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


const STATE_OPTIONS = [
  {
    value: "all",
    label: "All states",
  },

  {
    value: "proposed",
    label: "Proposed",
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
    value: "executing",
    label: "Executing",
  },

  {
    value: "completed",
    label: "Completed",
  },

  {
    value: "expired",
    label: "Expired",
  },

  {
    value: "suppressed",
    label: "Suppressed",
  },
];


const TYPE_OPTIONS = [
  {
    value: "all",
    label: "All action types",
  },

  {
    value: "configuration",
    label: "Configuration",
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
    value: "capacity",
    label: "Capacity",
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
    value: "cleanup",
    label: "Cleanup",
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
    value: "security",
    label: "Security",
  },
];


const APPROVAL_OPTIONS = [
  {
    value: "all",
    label: "All approval modes",
  },

  {
    value: "required",
    label: "Approval required",
  },

  {
    value: "policy",
    label: "Policy controlled",
  },

  {
    value: "automatic",
    label: "Automatic",
  },

  {
    value: "none",
    label: "No approval",
  },
];


const ORDER_OPTIONS = [
  {
    value: "newest",
    label: "Newest first",
  },

  {
    value: "risk",
    label: "Highest risk",
  },

  {
    value: "confidence",
    label: "Highest confidence",
  },
];


/* =========================================================
   Helpers
   ========================================================= */

const RISK_PRIORITY:
  Record<
    RemediationRisk,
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
  risk?: RemediationRisk,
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
  risk?: RemediationRisk,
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
  state?: RecommendationState,
): string {
  switch (state) {
    case "proposed":
      return "Proposed";

    case "reviewing":
      return "Reviewing";

    case "approved":
      return "Approved";

    case "rejected":
      return "Rejected";

    case "executing":
      return "Executing";

    case "completed":
      return "Completed";

    case "expired":
      return "Expired";

    case "suppressed":
      return "Suppressed";

    default:
      return "Unknown";
  }
}


function typeLabel(
  type?: RecommendationType,
): string {
  switch (type) {
    case "configuration":
      return "Configuration";

    case "restart":
      return "Restart";

    case "scale":
      return "Scale";

    case "capacity":
      return "Capacity";

    case "failover":
      return "Failover";

    case "rollback":
      return "Rollback";

    case "cleanup":
      return "Cleanup";

    case "repair":
      return "Repair";

    case "optimization":
      return "Optimization";

    case "security":
      return "Security";

    default:
      return "Other";
  }
}


function approvalLabel(
  requirement?: ApprovalRequirement,
): string {
  switch (requirement) {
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


/* =========================================================
   Skeleton
   ========================================================= */

function RecommendationSkeleton() {
  return (
    <div
      className="recommendation-explorer__item recommendation-explorer__item--loading"
      aria-hidden="true"
    >
      <div className="recommendation-explorer__skeleton-icon" />

      <div className="recommendation-explorer__skeleton-content">
        <div className="recommendation-explorer__skeleton recommendation-explorer__skeleton--title" />

        <div className="recommendation-explorer__skeleton recommendation-explorer__skeleton--description" />

        <div className="recommendation-explorer__skeleton recommendation-explorer__skeleton--metadata" />
      </div>

      <div className="recommendation-explorer__skeleton recommendation-explorer__skeleton--value" />
    </div>
  );
}


/* =========================================================
   RecommendationExplorer
   ========================================================= */

export function RecommendationExplorer({
  recommendations = [],
  loading = false,
  initialState = "all",
  onRecommendationSelect,
  className,
}: RecommendationExplorerProps) {
  const [query, setQuery] =
    useState("");

  const [
    riskFilter,
    setRiskFilter,
  ] = useState("all");

  const [
    stateFilter,
    setStateFilter,
  ] = useState(
    initialState,
  );

  const [
    typeFilter,
    setTypeFilter,
  ] = useState("all");

  const [
    approvalFilter,
    setApprovalFilter,
  ] = useState("all");

  const [
    order,
    setOrder,
  ] = useState("newest");


  const filteredRecommendations =
    useMemo(() => {
      const search =
        query
          .trim()
          .toLowerCase();


      return [...recommendations]
        .filter(
          (recommendation) => {
            const risk =
              recommendation.risk ??
              "unknown";

            const state =
              recommendation.state ??
              "unknown";

            const type =
              recommendation.type ??
              "other";

            const approval =
              recommendation.approvalRequirement ??
              "unknown";


            const matchesRisk =
              riskFilter === "all" ||
              risk === riskFilter;


            const matchesState =
              stateFilter === "all" ||
              state === stateFilter;


            const matchesType =
              typeFilter === "all" ||
              type === typeFilter;


            const matchesApproval =
              approvalFilter === "all" ||
              approval ===
                approvalFilter;


            const matchesSearch =
              search.length === 0 ||
              recommendation.id
                .toLowerCase()
                .includes(search) ||
              recommendation.title
                .toLowerCase()
                .includes(search) ||
              recommendation.description
                ?.toLowerCase()
                .includes(search) ||
              recommendation.incidentId
                ?.toLowerCase()
                .includes(search) ||
              recommendation.incidentTitle
                ?.toLowerCase()
                .includes(search) ||
              recommendation.resourceName
                ?.toLowerCase()
                .includes(search) ||
              recommendation.resourceId
                ?.toLowerCase()
                .includes(search) ||
              recommendation.model
                ?.toLowerCase()
                .includes(search) ||
              recommendation.policy
                ?.toLowerCase()
                .includes(search);


            return (
              matchesRisk &&
              matchesState &&
              matchesType &&
              matchesApproval &&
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
              order ===
              "confidence"
            ) {
              return (
                (
                  right.confidence ??
                  -1
                ) -
                (
                  left.confidence ??
                  -1
                )
              );
            }


            return (
              timestampValue(
                right.createdAt,
              ) -
              timestampValue(
                left.createdAt,
              )
            );
          },
        );
    }, [
      recommendations,
      query,
      riskFilter,
      stateFilter,
      typeFilter,
      approvalFilter,
      order,
    ]);


  const classes = [
    "recommendation-explorer",
  ];

  if (className) {
    classes.push(className);
  }


  return (
    <div className={classes.join(" ")}>

      {/* ===================================================
          Controls
          =================================================== */}

      <div className="recommendation-explorer__controls">
        <div className="recommendation-explorer__search">
          <Search
            value={query}
            onValueChange={
              setQuery
            }
            placeholder="Search recommendations, incidents, resources, models, or policies..."
            fullWidth
            clearable
          />
        </div>

        <Select
          aria-label="Recommendation risk"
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
          aria-label="Recommendation state"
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
          aria-label="Recommendation type"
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
          aria-label="Recommendation approval requirement"
          value={
            approvalFilter
          }
          onChange={(event) =>
            setApprovalFilter(
              event.target.value,
            )
          }
          options={
            APPROVAL_OPTIONS
          }
          selectSize="sm"
        />

        <Select
          aria-label="Recommendation ordering"
          value={order}
          onChange={(event) =>
            setOrder(
              event.target.value,
            )
          }
          options={ORDER_OPTIONS}
          selectSize="sm"
        />

        <div className="recommendation-explorer__context">
          <SearchIcon
            size={14}
            strokeWidth={1.8}
            aria-hidden="true"
          />

          <strong>
            {recommendations.length ===
            0
              ? "--"
              : filteredRecommendations.length}
          </strong>
        </div>
      </div>


      {/* ===================================================
          Header
          =================================================== */}

      <div className="recommendation-explorer__header">
        <span>
          Recommendation
        </span>

        <span>
          Resource
        </span>

        <span>
          Type
        </span>

        <span>
          Risk
        </span>

        <span>
          State
        </span>

        <span>
          Approval
        </span>

        <span>
          Confidence
        </span>

        <span>
          Created
        </span>

        <span />
      </div>


      {/* ===================================================
          Recommendations
          =================================================== */}

      <div className="recommendation-explorer__list">
        {loading ? (
          Array.from({
            length: 8,
          }).map((_, index) => (
            <RecommendationSkeleton
              key={index}
            />
          ))
        ) : filteredRecommendations.length ===
          0 ? (
          <EmptyState
            title={
              recommendations.length ===
              0
                ? "No remediation recommendations"
                : "No matching recommendations"
            }
            description={
              recommendations.length ===
                0
                ? "Recommended remediation actions will appear here when the remediation engine is connected."
                : "No recommendations match the current search and filter selection."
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
          filteredRecommendations.map(
            (recommendation) => {
              const risk =
                recommendation.risk ??
                "unknown";

              const state =
                recommendation.state ??
                "unknown";

              const approval =
                recommendation.approvalRequirement ??
                "unknown";


              return (
                <button
                  key={
                    recommendation.id
                  }
                  type="button"
                  className="recommendation-explorer__item"
                  onClick={() =>
                    onRecommendationSelect?.(
                      recommendation,
                    )
                  }
                >

                  {/* ----------------------------------------
                      Recommendation
                      ---------------------------------------- */}

                  <div className="recommendation-explorer__identity">
                    <div
                      className={[
                        "recommendation-explorer__icon",
                        `recommendation-explorer__icon--${risk}`,
                      ].join(" ")}
                    >
                      <Wrench
                        size={17}
                        strokeWidth={1.8}
                        aria-hidden="true"
                      />
                    </div>

                    <div className="recommendation-explorer__identity-copy">
                      <div className="recommendation-explorer__title-row">
                        <span className="recommendation-explorer__id">
                          {recommendation.id}
                        </span>

                        <strong>
                          {recommendation.title}
                        </strong>
                      </div>

                      <span className="recommendation-explorer__description">
                        {recommendation.description ??
                          recommendation.incidentTitle ??
                          recommendation.incidentId ??
                          "Remediation recommendation"}
                      </span>

                      <div className="recommendation-explorer__identity-meta">
                        {recommendation.incidentId && (
                          <span>
                            Incident{" "}
                            <strong>
                              {recommendation.incidentId}
                            </strong>
                          </span>
                        )}

                        {recommendation.estimatedDuration && (
                          <span>
                            <Clock3
                              size={11}
                              strokeWidth={1.8}
                              aria-hidden="true"
                            />

                            {recommendation.estimatedDuration}
                          </span>
                        )}

                        {recommendation.rollbackAvailable && (
                          <span className="recommendation-explorer__rollback">
                            Rollback available
                          </span>
                        )}
                      </div>
                    </div>
                  </div>


                  {/* ----------------------------------------
                      Resource
                      ---------------------------------------- */}

                  <div className="recommendation-explorer__resource">
                    <Server
                      size={12}
                      strokeWidth={1.8}
                      aria-hidden="true"
                    />

                    <div>
                      <span>
                        {recommendation.resourceName ??
                          recommendation.resourceId ??
                          "--"}
                      </span>

                      <small>
                        {recommendation.resourceType ??
                          "Resource"}
                      </small>
                    </div>
                  </div>


                  {/* ----------------------------------------
                      Type
                      ---------------------------------------- */}

                  <span className="recommendation-explorer__type">
                    {typeLabel(
                      recommendation.type,
                    )}
                  </span>


                  {/* ----------------------------------------
                      Risk
                      ---------------------------------------- */}

                  <StatusBadge
                    status={
                      recommendation.operationalStatus ??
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
                      "recommendation-explorer__state",
                      `recommendation-explorer__state--${state}`,
                    ].join(" ")}
                  >
                    {stateLabel(state)}
                  </span>


                  {/* ----------------------------------------
                      Approval
                      ---------------------------------------- */}

                  <span
                    className={[
                      "recommendation-explorer__approval",
                      `recommendation-explorer__approval--${approval}`,
                    ].join(" ")}
                  >
                    {approval ===
                    "required" ? (
                      <TriangleAlert
                        size={11}
                        strokeWidth={1.8}
                        aria-hidden="true"
                      />
                    ) : approval ===
                        "automatic" ||
                      approval ===
                        "none" ? (
                      <CheckCircle2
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
                      Confidence
                      ---------------------------------------- */}

                  <span className="recommendation-explorer__confidence">
                    <Sparkles
                      size={11}
                      strokeWidth={1.8}
                      aria-hidden="true"
                    />

                    {formatPercent(
                      recommendation.confidence,
                    )}
                  </span>


                  {/* ----------------------------------------
                      Created
                      ---------------------------------------- */}

                  <span className="recommendation-explorer__timestamp">
                    {formatTimestamp(
                      recommendation.createdAt,
                    )}
                  </span>


                  <ChevronRight
                    className="recommendation-explorer__chevron"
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


export default RecommendationExplorer;
