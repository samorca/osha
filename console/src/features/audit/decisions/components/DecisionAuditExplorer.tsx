import {
  AlertOctagon,
  Bot,
  BrainCircuit,
  ChevronRight,
  CircleOff,
  Clock3,
  FileCheck2,
  Gavel,
  Search as SearchIcon,
  ShieldCheck,
  UserCheck,
} from "lucide-react";

import {
  useMemo,
  useState,
} from "react";

import type {
  LucideIcon,
} from "lucide-react";

import EmptyState from "@/components/ui/EmptyState";
import Search from "@/components/ui/Search";
import Select from "@/components/ui/Select";
import StatusBadge from "@/components/ui/StatusBadge";

import type {
  OperationalStatus,
} from "@/components/ui/StatusBadge";

import "./DecisionAuditExplorer.css";


/* =========================================================
   OSHA Console
   Decision Audit Explorer
   ========================================================= */

export type DecisionType =
  | "authorization"
  | "policy"
  | "model"
  | "automation"
  | "recommendation"
  | "approval"
  | "override"
  | "remediation"
  | "governance"
  | "other";


export type DecisionOutcome =
  | "allow"
  | "deny"
  | "approve"
  | "reject"
  | "recommend"
  | "escalate"
  | "defer"
  | "cancel"
  | "unknown";


export type DecisionState =
  | "pending"
  | "final"
  | "overridden"
  | "expired"
  | "superseded"
  | "cancelled"
  | "unknown";


export type DecisionRisk =
  | "critical"
  | "high"
  | "medium"
  | "low"
  | "minimal"
  | "unknown";


export type DecisionActorType =
  | "user"
  | "service"
  | "automation"
  | "model"
  | "policy-engine"
  | "system"
  | "unknown";


export type DecisionReviewState =
  | "not-required"
  | "pending"
  | "approved"
  | "rejected"
  | "expired"
  | "unknown";


export type DecisionIntegrityState =
  | "verified"
  | "unverified"
  | "invalid"
  | "not-applicable"
  | "unknown";


export interface DecisionActor {
  id?: string;

  displayName?: string;

  type: DecisionActorType;

  email?: string;

  serviceId?: string;

  modelId?: string;

  modelVersion?: string;

  policyEngineId?: string;
}


export interface DecisionSubject {
  id?: string;

  name?: string;

  type?: string;

  environment?: string;

  namespace?: string;
}


export interface DecisionEvidence {
  id: string;

  type:
    | "policy"
    | "evaluation"
    | "audit-event"
    | "model-output"
    | "telemetry"
    | "approval"
    | "document"
    | "other";

  name?: string;

  reference?: string;

  digest?: string;

  verified?: boolean;

  redacted?: boolean;
}


export interface DecisionOverride {
  actor?: DecisionActor;

  outcome?: DecisionOutcome;

  reason?: string;

  occurredAt?: string;
}


export interface DecisionAuditRecord {
  id: string;

  decisionType: DecisionType;

  action: string;

  summary?: string;

  outcome?: DecisionOutcome;

  state?: DecisionState;

  risk?: DecisionRisk;

  status?: OperationalStatus;

  actor: DecisionActor;

  subject?: DecisionSubject;

  policyId?: string;

  policyVersion?: string;

  ruleId?: string;

  modelId?: string;

  modelVersion?: string;

  recommendation?: string;

  rationale?: string;

  confidence?: number | null;

  humanReviewRequired?: boolean;

  reviewState?: DecisionReviewState;

  reviewer?: string;

  reviewDecision?: string;

  override?: DecisionOverride;

  evidence?: DecisionEvidence[];

  source?: string;

  environment?: string;

  correlationId?: string;

  traceId?: string;

  requestId?: string;

  integrityState?: DecisionIntegrityState;

  integrityDigest?: string;

  decidedAt: string;

  expiresAt?: string;

  metadata?: Record<
    string,
    string | number | boolean | null
  >;
}


type DecisionTypeFilter =
  | DecisionType
  | "all";


type DecisionOutcomeFilter =
  | DecisionOutcome
  | "all";


type DecisionStateFilter =
  | DecisionState
  | "all";


type DecisionRiskFilter =
  | DecisionRisk
  | "all";


type DecisionReviewFilter =
  | DecisionReviewState
  | "all";


type DecisionAuditOrder =
  | "newest"
  | "oldest"
  | "risk"
  | "confidence"
  | "actor";


export interface DecisionAuditExplorerProps {
  decisions?: DecisionAuditRecord[];

  loading?: boolean;

  initialType?: DecisionTypeFilter;

  initialState?: DecisionStateFilter;

  onDecisionSelect?: (
    decision: DecisionAuditRecord,
  ) => void;

  className?: string;
}


/* =========================================================
   Options
   ========================================================= */

const TYPE_OPTIONS = [
  {
    value: "all",
    label: "All decision types",
  },
  {
    value: "authorization",
    label: "Authorization",
  },
  {
    value: "policy",
    label: "Policy",
  },
  {
    value: "model",
    label: "Model",
  },
  {
    value: "automation",
    label: "Automation",
  },
  {
    value: "recommendation",
    label: "Recommendation",
  },
  {
    value: "approval",
    label: "Approval",
  },
  {
    value: "override",
    label: "Override",
  },
  {
    value: "remediation",
    label: "Remediation",
  },
  {
    value: "governance",
    label: "Governance",
  },
  {
    value: "other",
    label: "Other",
  },
];


const OUTCOME_OPTIONS = [
  {
    value: "all",
    label: "All outcomes",
  },
  {
    value: "allow",
    label: "Allow",
  },
  {
    value: "deny",
    label: "Deny",
  },
  {
    value: "approve",
    label: "Approve",
  },
  {
    value: "reject",
    label: "Reject",
  },
  {
    value: "recommend",
    label: "Recommend",
  },
  {
    value: "escalate",
    label: "Escalate",
  },
  {
    value: "defer",
    label: "Defer",
  },
  {
    value: "cancel",
    label: "Cancel",
  },
  {
    value: "unknown",
    label: "Unknown",
  },
];


const STATE_OPTIONS = [
  {
    value: "all",
    label: "All decision states",
  },
  {
    value: "pending",
    label: "Pending",
  },
  {
    value: "final",
    label: "Final",
  },
  {
    value: "overridden",
    label: "Overridden",
  },
  {
    value: "expired",
    label: "Expired",
  },
  {
    value: "superseded",
    label: "Superseded",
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


const REVIEW_OPTIONS = [
  {
    value: "all",
    label: "All review states",
  },
  {
    value: "not-required",
    label: "Not Required",
  },
  {
    value: "pending",
    label: "Pending",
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
    value: "confidence",
    label: "Highest confidence",
  },
  {
    value: "actor",
    label: "Actor",
  },
];


const RISK_PRIORITY:
  Record<
    DecisionRisk,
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
   Public Labels
   ========================================================= */

export function decisionTypeLabel(
  type: DecisionType,
): string {
  switch (type) {
    case "authorization":
      return "Authorization";

    case "policy":
      return "Policy";

    case "model":
      return "Model";

    case "automation":
      return "Automation";

    case "recommendation":
      return "Recommendation";

    case "approval":
      return "Approval";

    case "override":
      return "Override";

    case "remediation":
      return "Remediation";

    case "governance":
      return "Governance";

    default:
      return "Other";
  }
}


export function decisionOutcomeLabel(
  outcome?: DecisionOutcome,
): string {
  switch (outcome) {
    case "allow":
      return "Allow";

    case "deny":
      return "Deny";

    case "approve":
      return "Approve";

    case "reject":
      return "Reject";

    case "recommend":
      return "Recommend";

    case "escalate":
      return "Escalate";

    case "defer":
      return "Defer";

    case "cancel":
      return "Cancel";

    default:
      return "Unknown";
  }
}


export function decisionStateLabel(
  state?: DecisionState,
): string {
  switch (state) {
    case "pending":
      return "Pending";

    case "final":
      return "Final";

    case "overridden":
      return "Overridden";

    case "expired":
      return "Expired";

    case "superseded":
      return "Superseded";

    case "cancelled":
      return "Cancelled";

    default:
      return "Unknown";
  }
}


export function decisionRiskLabel(
  risk?: DecisionRisk,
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


export function decisionReviewLabel(
  state?: DecisionReviewState,
): string {
  switch (state) {
    case "not-required":
      return "Not Required";

    case "pending":
      return "Pending";

    case "approved":
      return "Approved";

    case "rejected":
      return "Rejected";

    case "expired":
      return "Expired";

    default:
      return "Unknown";
  }
}


export function decisionIntegrityLabel(
  state?: DecisionIntegrityState,
): string {
  switch (state) {
    case "verified":
      return "Verified";

    case "unverified":
      return "Unverified";

    case "invalid":
      return "Invalid";

    case "not-applicable":
      return "N/A";

    default:
      return "Unknown";
  }
}


/* =========================================================
   Status Helpers
   ========================================================= */

export function decisionOutcomeStatus(
  outcome?: DecisionOutcome,
): OperationalStatus {
  switch (outcome) {
    case "allow":
    case "approve":
      return "healthy";

    case "recommend":
    case "defer":
    case "escalate":
      return "warning";

    case "deny":
    case "reject":
      return "critical";

    case "cancel":
      return "info";

    default:
      return "unknown";
  }
}


export function decisionRiskStatus(
  risk?: DecisionRisk,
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


export function decisionReviewStatus(
  state?: DecisionReviewState,
): OperationalStatus {
  switch (state) {
    case "approved":
      return "healthy";

    case "pending":
      return "warning";

    case "rejected":
    case "expired":
      return "critical";

    case "not-required":
      return "info";

    default:
      return "unknown";
  }
}


export function decisionIntegrityStatus(
  state?: DecisionIntegrityState,
): OperationalStatus {
  switch (state) {
    case "verified":
      return "healthy";

    case "unverified":
      return "warning";

    case "invalid":
      return "critical";

    case "not-applicable":
      return "info";

    default:
      return "unknown";
  }
}


/* =========================================================
   Icon Helpers
   ========================================================= */

function decisionIcon(
  type: DecisionType,
): LucideIcon {
  switch (type) {
    case "authorization":
    case "policy":
      return ShieldCheck;

    case "model":
    case "recommendation":
      return BrainCircuit;

    case "automation":
    case "remediation":
      return Bot;

    case "approval":
      return UserCheck;

    case "override":
      return AlertOctagon;

    case "governance":
      return Gavel;

    default:
      return FileCheck2;
  }
}


function actorIcon(
  type: DecisionActorType,
): LucideIcon {
  switch (type) {
    case "user":
      return UserCheck;

    case "model":
      return BrainCircuit;

    case "automation":
      return Bot;

    case "policy-engine":
      return Gavel;

    case "service":
    case "system":
      return ShieldCheck;

    default:
      return CircleOff;
  }
}


/* =========================================================
   Formatting
   ========================================================= */

export function formatDecisionTimestamp(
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
      year: "numeric",
      month: "short",
      day: "2-digit",
      hour: "2-digit",
      minute: "2-digit",
      second: "2-digit",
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


function normalizeConfidence(
  value?: number | null,
): number | null {
  if (
    value === undefined ||
    value === null ||
    !Number.isFinite(value)
  ) {
    return null;
  }

  return Math.min(
    1,
    Math.max(0, value),
  );
}


function formatConfidence(
  value?: number | null,
): string {
  const confidence =
    normalizeConfidence(value);

  if (confidence === null) {
    return "--";
  }

  return new Intl.NumberFormat(
    undefined,
    {
      style: "percent",
      maximumFractionDigits: 1,
    },
  ).format(confidence);
}


function confidenceWidth(
  value?: number | null,
): string {
  const confidence =
    normalizeConfidence(value);

  return confidence === null
    ? "0%"
    : `${confidence * 100}%`;
}


function sortableNumber(
  value?: number | null,
  fallback = -1,
): number {
  return (
    value !== undefined &&
    value !== null &&
    Number.isFinite(value)
  )
    ? value
    : fallback;
}


function actorName(
  actor: DecisionActor,
): string {
  return (
    actor.displayName ??
    actor.email ??
    actor.id ??
    "Unknown actor"
  );
}


function subjectName(
  subject?: DecisionSubject,
): string {
  return (
    subject?.name ??
    subject?.id ??
    "No subject"
  );
}


/* =========================================================
   Loading
   ========================================================= */

function DecisionSkeleton() {
  return (
    <div
      className="decision-audit-explorer__item decision-audit-explorer__item--loading"
      aria-hidden="true"
    >
      <div className="decision-audit-explorer__skeleton-icon" />

      <div className="decision-audit-explorer__skeleton-copy">
        <div className="decision-audit-explorer__skeleton decision-audit-explorer__skeleton--title" />

        <div className="decision-audit-explorer__skeleton decision-audit-explorer__skeleton--description" />

        <div className="decision-audit-explorer__skeleton decision-audit-explorer__skeleton--metadata" />
      </div>

      <div className="decision-audit-explorer__skeleton decision-audit-explorer__skeleton--value" />
    </div>
  );
}


/* =========================================================
   DecisionAuditExplorer
   ========================================================= */

export function DecisionAuditExplorer({
  decisions = [],
  loading = false,
  initialType = "all",
  initialState = "all",
  onDecisionSelect,
  className,
}: DecisionAuditExplorerProps) {
  const [
    query,
    setQuery,
  ] = useState("");

  const [
    typeFilter,
    setTypeFilter,
  ] = useState<DecisionTypeFilter>(
    initialType,
  );

  const [
    outcomeFilter,
    setOutcomeFilter,
  ] = useState<DecisionOutcomeFilter>(
    "all",
  );

  const [
    stateFilter,
    setStateFilter,
  ] = useState<DecisionStateFilter>(
    initialState,
  );

  const [
    riskFilter,
    setRiskFilter,
  ] = useState<DecisionRiskFilter>(
    "all",
  );

  const [
    reviewFilter,
    setReviewFilter,
  ] = useState<DecisionReviewFilter>(
    "all",
  );

  const [
    order,
    setOrder,
  ] = useState<DecisionAuditOrder>(
    "newest",
  );


  const filteredDecisions =
    useMemo(() => {
      const search =
        query
          .trim()
          .toLowerCase();


      return [...decisions]
        .filter((decision) => {
          const outcome =
            decision.outcome ??
            "unknown";

          const state =
            decision.state ??
            "unknown";

          const risk =
            decision.risk ??
            "unknown";

          const review =
            decision.reviewState ??
            "unknown";


          const matchesType =
            typeFilter === "all" ||
            decision.decisionType ===
              typeFilter;


          const matchesOutcome =
            outcomeFilter === "all" ||
            outcome ===
              outcomeFilter;


          const matchesState =
            stateFilter === "all" ||
            state ===
              stateFilter;


          const matchesRisk =
            riskFilter === "all" ||
            risk ===
              riskFilter;


          const matchesReview =
            reviewFilter === "all" ||
            review ===
              reviewFilter;


          const matchesSearch =
            search.length === 0 ||
            decision.id
              .toLowerCase()
              .includes(search) ||
            decision.action
              .toLowerCase()
              .includes(search) ||
            decision.summary
              ?.toLowerCase()
              .includes(search) ||
            decision.rationale
              ?.toLowerCase()
              .includes(search) ||
            decision.recommendation
              ?.toLowerCase()
              .includes(search) ||
            actorName(
              decision.actor,
            )
              .toLowerCase()
              .includes(search) ||
            decision.actor.id
              ?.toLowerCase()
              .includes(search) ||
            subjectName(
              decision.subject,
            )
              .toLowerCase()
              .includes(search) ||
            decision.subject?.id
              ?.toLowerCase()
              .includes(search) ||
            decision.policyId
              ?.toLowerCase()
              .includes(search) ||
            decision.ruleId
              ?.toLowerCase()
              .includes(search) ||
            decision.modelId
              ?.toLowerCase()
              .includes(search) ||
            decision.modelVersion
              ?.toLowerCase()
              .includes(search) ||
            decision.correlationId
              ?.toLowerCase()
              .includes(search) ||
            decision.traceId
              ?.toLowerCase()
              .includes(search) ||
            decision.requestId
              ?.toLowerCase()
              .includes(search);


          return (
            matchesType &&
            matchesOutcome &&
            matchesState &&
            matchesRisk &&
            matchesReview &&
            matchesSearch
          );
        })
        .sort((left, right) => {
          if (order === "oldest") {
            return (
              timestampValue(
                left.decidedAt,
              ) -
              timestampValue(
                right.decidedAt,
              )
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


          if (order === "confidence") {
            return (
              sortableNumber(
                right.confidence,
              ) -
              sortableNumber(
                left.confidence,
              )
            );
          }


          if (order === "actor") {
            return actorName(
              left.actor,
            ).localeCompare(
              actorName(
                right.actor,
              ),
            );
          }


          return (
            timestampValue(
              right.decidedAt,
            ) -
            timestampValue(
              left.decidedAt,
            )
          );
        });
    }, [
      decisions,
      query,
      typeFilter,
      outcomeFilter,
      stateFilter,
      riskFilter,
      reviewFilter,
      order,
    ]);


  const classes = [
    "decision-audit-explorer",
  ];

  if (className) {
    classes.push(className);
  }


  return (
    <div
      className={classes.join(" ")}
      aria-busy={loading}
    >
      {loading && (
        <span
          className="decision-audit-explorer__sr-only"
          role="status"
        >
          Loading audited decisions.
        </span>
      )}


      {/* ===================================================
          Controls
          =================================================== */}

      <div className="decision-audit-explorer__controls">
        <div className="decision-audit-explorer__search">
          <Search
            value={query}
            onValueChange={setQuery}
            placeholder="Search decisions, actors, subjects, policies, models, rationale, correlation IDs, trace IDs, or requests..."
            fullWidth
            clearable
          />
        </div>

        <Select
          aria-label="Decision type"
          value={typeFilter}
          onChange={(event) =>
            setTypeFilter(
              event.target.value as DecisionTypeFilter,
            )
          }
          options={TYPE_OPTIONS}
          selectSize="sm"
        />

        <Select
          aria-label="Decision outcome"
          value={outcomeFilter}
          onChange={(event) =>
            setOutcomeFilter(
              event.target.value as DecisionOutcomeFilter,
            )
          }
          options={OUTCOME_OPTIONS}
          selectSize="sm"
        />

        <Select
          aria-label="Decision state"
          value={stateFilter}
          onChange={(event) =>
            setStateFilter(
              event.target.value as DecisionStateFilter,
            )
          }
          options={STATE_OPTIONS}
          selectSize="sm"
        />

        <Select
          aria-label="Decision risk"
          value={riskFilter}
          onChange={(event) =>
            setRiskFilter(
              event.target.value as DecisionRiskFilter,
            )
          }
          options={RISK_OPTIONS}
          selectSize="sm"
        />

        <Select
          aria-label="Decision review state"
          value={reviewFilter}
          onChange={(event) =>
            setReviewFilter(
              event.target.value as DecisionReviewFilter,
            )
          }
          options={REVIEW_OPTIONS}
          selectSize="sm"
        />

        <Select
          aria-label="Decision ordering"
          value={order}
          onChange={(event) =>
            setOrder(
              event.target.value as DecisionAuditOrder,
            )
          }
          options={ORDER_OPTIONS}
          selectSize="sm"
        />

        <div
          className="decision-audit-explorer__context"
          role="status"
          aria-live="polite"
          aria-atomic="true"
        >
          <SearchIcon
            size={14}
            strokeWidth={1.8}
            aria-hidden="true"
          />

          <strong>
            <span className="decision-audit-explorer__sr-only">
              Matching decisions:{" "}
            </span>

            {loading
              ? "Loading"
              : filteredDecisions.length}
          </strong>
        </div>
      </div>


      {/* ===================================================
          Visual Header
          =================================================== */}

      <div
        className="decision-audit-explorer__header"
        aria-hidden="true"
      >
        <span>Decision</span>
        <span>Actor</span>
        <span>Subject</span>
        <span>Outcome</span>
        <span>Risk</span>
        <span>Review</span>
        <span>Confidence</span>
        <span>Evidence</span>
        <span>Decided</span>
        <span />
      </div>


      {/* ===================================================
          Decision List
          =================================================== */}

      <div
        className="decision-audit-explorer__list"
        aria-label="Audited decisions"
      >
        {loading ? (
          Array.from({
            length: 10,
          }).map((_, index) => (
            <DecisionSkeleton
              key={index}
            />
          ))
        ) : filteredDecisions.length ===
          0 ? (
          <div className="decision-audit-explorer__empty">
            <EmptyState
              title={
                decisions.length === 0
                  ? "No audited decisions"
                  : "No matching decisions"
              }
              description={
                decisions.length === 0
                  ? "Authorization, policy, model, automation, recommendation, approval, override, remediation, and governance decisions will appear here when decision auditing is connected."
                  : "No audited decisions match the current search and filter selection."
              }
              icon={
                <Gavel
                  size={26}
                  strokeWidth={1.8}
                />
              }
              size="lg"
            />
          </div>
        ) : (
          filteredDecisions.map(
            (decision) => {
              const outcome =
                decision.outcome ??
                "unknown";

              const risk =
                decision.risk ??
                "unknown";

              const review =
                decision.reviewState ??
                "unknown";

              const DecisionIcon =
                decisionIcon(
                  decision.decisionType,
                );

              const ActorIcon =
                actorIcon(
                  decision.actor.type,
                );


              return (
                <button
                  key={decision.id}
                  type="button"
                  className={[
                    "decision-audit-explorer__item",
                    `decision-audit-explorer__item--${risk}`,
                  ].join(" ")}
                  aria-label={[
                    decision.action,
                    decisionTypeLabel(
                      decision.decisionType,
                    ),
                    actorName(
                      decision.actor,
                    ),
                    decisionOutcomeLabel(
                      outcome,
                    ),
                    `${decisionRiskLabel(
                      risk,
                    )} risk`,
                    formatDecisionTimestamp(
                      decision.decidedAt,
                    ),
                  ].join(", ")}
                  onClick={() =>
                    onDecisionSelect?.(
                      decision,
                    )
                  }
                >

                  {/* ----------------------------------------
                      Decision Identity
                      ---------------------------------------- */}

                  <div className="decision-audit-explorer__identity">
                    <div
                      className={[
                        "decision-audit-explorer__icon",
                        `decision-audit-explorer__icon--${decision.decisionType}`,
                      ].join(" ")}
                    >
                      <DecisionIcon
                        size={17}
                        strokeWidth={1.8}
                        aria-hidden="true"
                      />
                    </div>

                    <div className="decision-audit-explorer__identity-copy">
                      <div className="decision-audit-explorer__title-row">
                        <span className="decision-audit-explorer__type">
                          {decisionTypeLabel(
                            decision.decisionType,
                          )}
                        </span>

                        <strong>
                          {decision.action}
                        </strong>
                      </div>

                      <span className="decision-audit-explorer__description">
                        {decision.summary ??
                          decision.rationale ??
                          decision.recommendation ??
                          "Decision rationale unavailable"}
                      </span>

                      <div className="decision-audit-explorer__identity-meta">
                        <span>
                          Decision{" "}
                          <strong>
                            {decision.id}
                          </strong>
                        </span>

                        {decision.policyId && (
                          <span>
                            Policy{" "}
                            <strong>
                              {decision.policyId}
                            </strong>
                          </span>
                        )}

                        {decision.modelId && (
                          <span>
                            Model{" "}
                            <strong>
                              {decision.modelId}
                              {decision.modelVersion
                                ? `:${decision.modelVersion}`
                                : ""}
                            </strong>
                          </span>
                        )}

                        {decision.correlationId && (
                          <span>
                            Correlation{" "}
                            <strong>
                              {decision.correlationId}
                            </strong>
                          </span>
                        )}

                        {decision.override && (
                          <span className="decision-audit-explorer__override">
                            Overridden
                          </span>
                        )}
                      </div>
                    </div>
                  </div>


                  {/* ----------------------------------------
                      Actor
                      ---------------------------------------- */}

                  <div className="decision-audit-explorer__actor">
                    <ActorIcon
                      size={13}
                      strokeWidth={1.8}
                      aria-hidden="true"
                    />

                    <div>
                      <span>
                        {actorName(
                          decision.actor,
                        )}
                      </span>

                      <small>
                        {decision.actor.type
                          .split("-")
                          .map(
                            (part) =>
                              part
                                .charAt(0)
                                .toUpperCase() +
                              part.slice(1),
                          )
                          .join(" ")}
                      </small>
                    </div>
                  </div>


                  {/* ----------------------------------------
                      Subject
                      ---------------------------------------- */}

                  <div className="decision-audit-explorer__subject">
                    <span>
                      {subjectName(
                        decision.subject,
                      )}
                    </span>

                    <small>
                      {decision.subject?.type ??
                        "--"}
                    </small>
                  </div>


                  {/* ----------------------------------------
                      Outcome
                      ---------------------------------------- */}

                  <StatusBadge
                    status={
                      decision.status ??
                      decisionOutcomeStatus(
                        outcome,
                      )
                    }
                    label={
                      decisionOutcomeLabel(
                        outcome,
                      )
                    }
                    size="sm"
                    showDot
                  />


                  {/* ----------------------------------------
                      Risk
                      ---------------------------------------- */}

                  <StatusBadge
                    status={
                      decisionRiskStatus(
                        risk,
                      )
                    }
                    label={
                      decisionRiskLabel(
                        risk,
                      )
                    }
                    size="sm"
                  />


                  {/* ----------------------------------------
                      Review
                      ---------------------------------------- */}

                  <StatusBadge
                    status={
                      decisionReviewStatus(
                        review,
                      )
                    }
                    label={
                      decisionReviewLabel(
                        review,
                      )
                    }
                    size="sm"
                  />


                  {/* ----------------------------------------
                      Confidence
                      ---------------------------------------- */}

                  <div className="decision-audit-explorer__confidence">
                    <div className="decision-audit-explorer__confidence-heading">
                      <span>
                        {formatConfidence(
                          decision.confidence,
                        )}
                      </span>

                      <small>
                        confidence
                      </small>
                    </div>

                    <div className="decision-audit-explorer__confidence-track">
                      <div
                        className="decision-audit-explorer__confidence-value"
                        style={{
                          width:
                            confidenceWidth(
                              decision.confidence,
                            ),
                        }}
                      />
                    </div>
                  </div>


                  {/* ----------------------------------------
                      Evidence
                      ---------------------------------------- */}

                  <div className="decision-audit-explorer__evidence">
                    <FileCheck2
                      size={12}
                      strokeWidth={1.8}
                      aria-hidden="true"
                    />

                    <div>
                      <strong>
                        {decision.evidence?.length ??
                          0}
                      </strong>

                      <span>
                        {decisionIntegrityLabel(
                          decision.integrityState,
                        )}
                      </span>
                    </div>
                  </div>


                  {/* ----------------------------------------
                      Decided
                      ---------------------------------------- */}

                  <span className="decision-audit-explorer__timestamp">
                    <Clock3
                      size={11}
                      strokeWidth={1.8}
                      aria-hidden="true"
                    />

                    <span className="decision-audit-explorer__sr-only">
                      Decided at:{" "}
                    </span>

                    {formatDecisionTimestamp(
                      decision.decidedAt,
                    )}
                  </span>


                  <ChevronRight
                    className="decision-audit-explorer__chevron"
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
          Integrity Notice
          =================================================== */}

      {decisions.length > 0 && (
        <div className="decision-audit-explorer__notice">
          <ShieldCheck
            size={14}
            strokeWidth={1.8}
            aria-hidden="true"
          />

          <span>
            Decision records must distinguish recommendations from final outcomes and preserve the exact actor, model or policy version, inputs or redacted references, evidence, confidence, rationale, review state, override, timestamp, and correlation identifiers. Decision authorization and integrity verification must remain server-enforced.
          </span>
        </div>
      )}
    </div>
  );
}


export default DecisionAuditExplorer;
