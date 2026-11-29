import {
  AlertOctagon,
  Bot,
  BrainCircuit,
  CheckCircle2,
  Clock3,
  FileCheck2,
  Gavel,
  RefreshCw,
  ShieldCheck,
  TriangleAlert,
  UserCheck,
} from "lucide-react";

import {
  useMemo,
  useState,
} from "react";

import {
  ContentArea,
  ContentGrid,
  ContentSection,
} from "@/components/layout/ContentArea";

import DetailDrawer from "@/components/layout/DetailDrawer";
import PageHeader from "@/components/layout/PageHeader";

import Button from "@/components/ui/Button";
import Card, {
  CardContent,
  CardHeader,
} from "@/components/ui/Card";
import EmptyState from "@/components/ui/EmptyState";
import Select from "@/components/ui/Select";
import StatusBadge from "@/components/ui/StatusBadge";

import StatusCard from "@/features/dashboard/components/StatusCard";
import AuditNavigation from "@/features/audit/components/AuditNavigation";

import DecisionAuditExplorer, {
  decisionIntegrityLabel,
  decisionIntegrityStatus,
  decisionOutcomeLabel,
  decisionOutcomeStatus,
  decisionReviewLabel,
  decisionReviewStatus,
  decisionRiskLabel,
  decisionRiskStatus,
  decisionStateLabel,
  decisionTypeLabel,
  formatDecisionTimestamp,
} from "@/features/audit/decisions/components/DecisionAuditExplorer";

import type {
  DecisionActorType,
  DecisionAuditRecord,
  DecisionOutcome,
  DecisionReviewState,
  DecisionRisk,
  DecisionState,
  DecisionType,
} from "@/features/audit/decisions/components/DecisionAuditExplorer";

import "./AuditDecisionsPage.css";


/* =========================================================
   Data
   ========================================================= */

const AUDIT_DECISIONS:
  DecisionAuditRecord[] = [];


type TypeFilter =
  | DecisionType
  | "all";

type OutcomeFilter =
  | DecisionOutcome
  | "all";

type StateFilter =
  | DecisionState
  | "all";

type RiskFilter =
  | DecisionRisk
  | "all";

type ReviewFilter =
  | DecisionReviewState
  | "all";


const ENVIRONMENT_OPTIONS = [
  {
    value: "all",
    label: "All environments",
  },
];


const TYPE_OPTIONS = [
  ["all", "All decision types"],
  ["authorization", "Authorization"],
  ["policy", "Policy"],
  ["model", "Model"],
  ["automation", "Automation"],
  ["recommendation", "Recommendation"],
  ["approval", "Approval"],
  ["override", "Override"],
  ["remediation", "Remediation"],
  ["governance", "Governance"],
  ["other", "Other"],
].map(([value, label]) => ({
  value,
  label,
}));


const OUTCOME_OPTIONS = [
  ["all", "All outcomes"],
  ["allow", "Allow"],
  ["deny", "Deny"],
  ["approve", "Approve"],
  ["reject", "Reject"],
  ["recommend", "Recommend"],
  ["escalate", "Escalate"],
  ["defer", "Defer"],
  ["cancel", "Cancel"],
  ["unknown", "Unknown"],
].map(([value, label]) => ({
  value,
  label,
}));


const STATE_OPTIONS = [
  ["all", "All states"],
  ["pending", "Pending"],
  ["final", "Final"],
  ["overridden", "Overridden"],
  ["expired", "Expired"],
  ["superseded", "Superseded"],
  ["cancelled", "Cancelled"],
  ["unknown", "Unknown"],
].map(([value, label]) => ({
  value,
  label,
}));


const RISK_OPTIONS = [
  ["all", "All risk levels"],
  ["critical", "Critical"],
  ["high", "High"],
  ["medium", "Medium"],
  ["low", "Low"],
  ["minimal", "Minimal"],
  ["unknown", "Unknown"],
].map(([value, label]) => ({
  value,
  label,
}));


const REVIEW_OPTIONS = [
  ["all", "All review states"],
  ["not-required", "Not Required"],
  ["pending", "Pending"],
  ["approved", "Approved"],
  ["rejected", "Rejected"],
  ["expired", "Expired"],
  ["unknown", "Unknown"],
].map(([value, label]) => ({
  value,
  label,
}));


/* =========================================================
   Helpers
   ========================================================= */

function displayNumber(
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


function formatConfidence(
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
    {
      style: "percent",
      maximumFractionDigits: 1,
    },
  ).format(
    Math.min(
      1,
      Math.max(0, value),
    ),
  );
}


function actorLabel(
  type: DecisionActorType,
): string {
  switch (type) {
    case "user":
      return "User";
    case "service":
      return "Service";
    case "automation":
      return "Automation";
    case "model":
      return "Model";
    case "policy-engine":
      return "Policy Engine";
    case "system":
      return "System";
    default:
      return "Unknown";
  }
}


function booleanLabel(
  value?: boolean,
): string {
  if (value === true) {
    return "Yes";
  }

  if (value === false) {
    return "No";
  }

  return "Unknown";
}


/* =========================================================
   Page
   ========================================================= */

export function AuditDecisionsPage() {
  const [
    environmentFilter,
    setEnvironmentFilter,
  ] = useState("all");

  const [
    typeFilter,
    setTypeFilter,
  ] = useState<TypeFilter>(
    "all",
  );

  const [
    outcomeFilter,
    setOutcomeFilter,
  ] = useState<OutcomeFilter>(
    "all",
  );

  const [
    stateFilter,
    setStateFilter,
  ] = useState<StateFilter>(
    "all",
  );

  const [
    riskFilter,
    setRiskFilter,
  ] = useState<RiskFilter>(
    "all",
  );

  const [
    reviewFilter,
    setReviewFilter,
  ] = useState<ReviewFilter>(
    "all",
  );

  const [
    selectedDecision,
    setSelectedDecision,
  ] = useState<DecisionAuditRecord | null>(
    null,
  );


  const decisions =
    useMemo(() => {
      return AUDIT_DECISIONS.filter(
        (decision) =>
          (
            environmentFilter === "all" ||
            decision.environment ===
              environmentFilter
          ) &&
          (
            typeFilter === "all" ||
            decision.decisionType ===
              typeFilter
          ) &&
          (
            outcomeFilter === "all" ||
            (
              decision.outcome ??
              "unknown"
            ) === outcomeFilter
          ) &&
          (
            stateFilter === "all" ||
            (
              decision.state ??
              "unknown"
            ) === stateFilter
          ) &&
          (
            riskFilter === "all" ||
            (
              decision.risk ??
              "unknown"
            ) === riskFilter
          ) &&
          (
            reviewFilter === "all" ||
            (
              decision.reviewState ??
              "unknown"
            ) === reviewFilter
          ),
      );
    }, [
      environmentFilter,
      typeFilter,
      outcomeFilter,
      stateFilter,
      riskFilter,
      reviewFilter,
    ]);


  const stats =
    useMemo(() => {
      const result = {
        total: decisions.length,
        highRisk: 0,
        pendingReview: 0,
        overrides: 0,
        evidence: 0,
        verified: 0,
        integrityAttention: 0,
        confidenceTotal: 0,
        confidenceSamples: 0,

        types: {
          authorization: 0,
          policy: 0,
          model: 0,
          automation: 0,
          recommendation: 0,
          approval: 0,
          override: 0,
          remediation: 0,
          governance: 0,
          other: 0,
        } satisfies Record<
          DecisionType,
          number
        >,

        actors: {
          user: 0,
          service: 0,
          automation: 0,
          model: 0,
          "policy-engine": 0,
          system: 0,
          unknown: 0,
        } satisfies Record<
          DecisionActorType,
          number
        >,

        outcomes: {
          allow: 0,
          deny: 0,
          approve: 0,
          reject: 0,
          recommend: 0,
          escalate: 0,
          defer: 0,
          cancel: 0,
          unknown: 0,
        } satisfies Record<
          DecisionOutcome,
          number
        >,

        reviews: {
          "not-required": 0,
          pending: 0,
          approved: 0,
          rejected: 0,
          expired: 0,
          unknown: 0,
        } satisfies Record<
          DecisionReviewState,
          number
        >,
      };


      for (
        const decision of
        decisions
      ) {
        result.types[
          decision.decisionType
        ] += 1;

        result.actors[
          decision.actor.type
        ] += 1;

        result.outcomes[
          decision.outcome ??
          "unknown"
        ] += 1;

        result.reviews[
          decision.reviewState ??
          "unknown"
        ] += 1;


        if (
          decision.risk ===
            "critical" ||
          decision.risk ===
            "high"
        ) {
          result.highRisk += 1;
        }


        if (
          decision.reviewState ===
          "pending"
        ) {
          result.pendingReview += 1;
        }


        if (
          decision.override ||
          decision.state ===
            "overridden"
        ) {
          result.overrides += 1;
        }


        if (
          decision.integrityState ===
          "verified"
        ) {
          result.verified += 1;
        }


        if (
          decision.integrityState ===
            "unverified" ||
          decision.integrityState ===
            "invalid"
        ) {
          result.integrityAttention +=
            1;
        }


        result.evidence +=
          decision.evidence?.length ??
          0;


        if (
          decision.confidence !==
            undefined &&
          decision.confidence !==
            null &&
          Number.isFinite(
            decision.confidence,
          )
        ) {
          result.confidenceTotal +=
            Math.min(
              1,
              Math.max(
                0,
                decision.confidence,
              ),
            );

          result.confidenceSamples +=
            1;
        }
      }


      return result;
    }, [decisions]);


  const averageConfidence =
    stats.confidenceSamples > 0
      ? stats.confidenceTotal /
        stats.confidenceSamples
      : null;


  return (
    <ContentArea
      size="wide"
      className="audit-decisions-page"
    >

      <PageHeader
        eyebrow="Audit"
        title="Decisions"
        description="Inspect authorization, policy, model-assisted, automated, human-review, remediation, governance, and override decisions with rationale, confidence, evidence, and final outcomes."
        status={
          <div className="audit-decisions-page__header-status">
            <StatusBadge
              status={
                stats.highRisk > 0 ||
                stats.integrityAttention > 0
                  ? "warning"
                  : AUDIT_DECISIONS.length
                      ? "healthy"
                      : "unknown"
              }
              label={
                AUDIT_DECISIONS.length
                  ? "Decision posture"
                  : "Awaiting data"
              }
              size="sm"
              showDot
            />

            <span>
              Decisions{" "}
              {AUDIT_DECISIONS.length
                ? displayNumber(
                    decisions.length,
                  )
                : "--"}
            </span>
          </div>
        }
        actions={
          <Button
            variant="secondary"
            size="sm"
            disabled
            leftIcon={
              <RefreshCw
                size={15}
                strokeWidth={1.8}
              />
            }
          >
            Refresh
          </Button>
        }
      />


      <AuditNavigation />


      {/* ===================================================
          Scope
          =================================================== */}

      <div className="audit-decisions-page__scope">
        <Select
          label="Environment"
          value={environmentFilter}
          onChange={(event) =>
            setEnvironmentFilter(
              event.target.value,
            )
          }
          options={ENVIRONMENT_OPTIONS}
          selectSize="sm"
        />

        <Select
          label="Decision Type"
          value={typeFilter}
          onChange={(event) =>
            setTypeFilter(
              event.target.value as TypeFilter,
            )
          }
          options={TYPE_OPTIONS}
          selectSize="sm"
        />

        <Select
          label="Outcome"
          value={outcomeFilter}
          onChange={(event) =>
            setOutcomeFilter(
              event.target.value as OutcomeFilter,
            )
          }
          options={OUTCOME_OPTIONS}
          selectSize="sm"
        />

        <Select
          label="State"
          value={stateFilter}
          onChange={(event) =>
            setStateFilter(
              event.target.value as StateFilter,
            )
          }
          options={STATE_OPTIONS}
          selectSize="sm"
        />

        <Select
          label="Risk"
          value={riskFilter}
          onChange={(event) =>
            setRiskFilter(
              event.target.value as RiskFilter,
            )
          }
          options={RISK_OPTIONS}
          selectSize="sm"
        />

        <Select
          label="Review"
          value={reviewFilter}
          onChange={(event) =>
            setReviewFilter(
              event.target.value as ReviewFilter,
            )
          }
          options={REVIEW_OPTIONS}
          selectSize="sm"
        />

        <div className="audit-decisions-page__scope-count">
          <Gavel
            size={14}
            strokeWidth={1.8}
            aria-hidden="true"
          />

          <span>
            Decisions
          </span>

          <strong>
            {AUDIT_DECISIONS.length
              ? decisions.length
              : "--"}
          </strong>
        </div>
      </div>


      {/* ===================================================
          Summary
          =================================================== */}

      <ContentSection
        title="Decision Summary"
        description="Current decision volume, risk, review, and override posture."
      >
        <ContentGrid columns={4}>
          <StatusCard
            title="Decisions"
            value={
              AUDIT_DECISIONS.length
                ? stats.total
                : "--"
            }
            label="Decisions in current scope"
            icon={
              <Gavel
                size={16}
                strokeWidth={1.8}
              />
            }
            status="unknown"
            statusLabel="No data"
          />

          <StatusCard
            title="High Risk"
            value={
              AUDIT_DECISIONS.length
                ? stats.highRisk
                : "--"
            }
            label="Critical or high risk"
            icon={
              <AlertOctagon
                size={16}
                strokeWidth={1.8}
              />
            }
            status="unknown"
            statusLabel="No data"
          />

          <StatusCard
            title="Pending Reviews"
            value={
              AUDIT_DECISIONS.length
                ? stats.pendingReview
                : "--"
            }
            label="Human reviews pending"
            icon={
              <UserCheck
                size={16}
                strokeWidth={1.8}
              />
            }
            status="unknown"
            statusLabel="No data"
          />

          <StatusCard
            title="Overrides"
            value={
              AUDIT_DECISIONS.length
                ? stats.overrides
                : "--"
            }
            label="Overridden decisions"
            icon={
              <TriangleAlert
                size={16}
                strokeWidth={1.8}
              />
            }
            status="unknown"
            statusLabel="No data"
          />
        </ContentGrid>
      </ContentSection>


      {/* ===================================================
          Explorer
          =================================================== */}

      <ContentSection
        title="Decision Ledger"
        description="Search and inspect decision authority, subject, outcome, risk, review state, confidence, evidence, and traceability."
      >
        <DecisionAuditExplorer
          decisions={decisions}
          onDecisionSelect={
            setSelectedDecision
          }
        />
      </ContentSection>


      {/* ===================================================
          Composition
          =================================================== */}

      <ContentSection>
        <ContentGrid columns={12}>
          <Card className="content-span-7">
            <CardHeader
              title="Decision Types"
              description="Decisions by operational purpose."
              icon={
                <Gavel
                  size={16}
                  strokeWidth={1.8}
                />
              }
            />

            <CardContent>
              <div className="audit-decisions-page__types">
                <div>
                  <ShieldCheck
                    size={15}
                    strokeWidth={1.8}
                  />
                  <span>Authorization</span>
                  <strong>
                    {AUDIT_DECISIONS.length
                      ? stats.types.authorization
                      : "--"}
                  </strong>
                </div>

                <div>
                  <FileCheck2
                    size={15}
                    strokeWidth={1.8}
                  />
                  <span>Policy</span>
                  <strong>
                    {AUDIT_DECISIONS.length
                      ? stats.types.policy
                      : "--"}
                  </strong>
                </div>

                <div>
                  <BrainCircuit
                    size={15}
                    strokeWidth={1.8}
                  />
                  <span>Model</span>
                  <strong>
                    {AUDIT_DECISIONS.length
                      ? stats.types.model
                      : "--"}
                  </strong>
                </div>

                <div>
                  <Bot
                    size={15}
                    strokeWidth={1.8}
                  />
                  <span>Automation</span>
                  <strong>
                    {AUDIT_DECISIONS.length
                      ? stats.types.automation
                      : "--"}
                  </strong>
                </div>

                <div>
                  <UserCheck
                    size={15}
                    strokeWidth={1.8}
                  />
                  <span>Approval</span>
                  <strong>
                    {AUDIT_DECISIONS.length
                      ? stats.types.approval
                      : "--"}
                  </strong>
                </div>

                <div>
                  <TriangleAlert
                    size={15}
                    strokeWidth={1.8}
                  />
                  <span>Override</span>
                  <strong>
                    {AUDIT_DECISIONS.length
                      ? stats.types.override
                      : "--"}
                  </strong>
                </div>
              </div>
            </CardContent>
          </Card>


          <Card className="content-span-5">
            <CardHeader
              title="Decision Authorities"
              description="Actors issuing decisions."
              icon={
                <UserCheck
                  size={16}
                  strokeWidth={1.8}
                />
              }
            />

            <CardContent>
              <div className="audit-decisions-page__authorities">
                <div>
                  <span>Human</span>
                  <strong>
                    {AUDIT_DECISIONS.length
                      ? stats.actors.user
                      : "--"}
                  </strong>
                </div>

                <div>
                  <span>Policy Engine</span>
                  <strong>
                    {AUDIT_DECISIONS.length
                      ? stats.actors[
                          "policy-engine"
                        ]
                      : "--"}
                  </strong>
                </div>

                <div>
                  <span>Model</span>
                  <strong>
                    {AUDIT_DECISIONS.length
                      ? stats.actors.model
                      : "--"}
                  </strong>
                </div>

                <div>
                  <span>Automation</span>
                  <strong>
                    {AUDIT_DECISIONS.length
                      ? stats.actors.automation
                      : "--"}
                  </strong>
                </div>
              </div>
            </CardContent>
          </Card>
        </ContentGrid>
      </ContentSection>


      {/* ===================================================
          Outcomes
          =================================================== */}

      <ContentSection>
        <ContentGrid columns={12}>
          <Card className="content-span-6">
            <CardHeader
              title="Final Outcomes"
              description="Recorded decision outcomes."
              icon={
                <CheckCircle2
                  size={16}
                  strokeWidth={1.8}
                />
              }
            />

            <CardContent>
              <div className="audit-decisions-page__outcomes">
                <div>
                  <span>Allow / Approve</span>
                  <strong>
                    {AUDIT_DECISIONS.length
                      ? stats.outcomes.allow +
                        stats.outcomes.approve
                      : "--"}
                  </strong>
                </div>

                <div>
                  <span>Deny / Reject</span>
                  <strong>
                    {AUDIT_DECISIONS.length
                      ? stats.outcomes.deny +
                        stats.outcomes.reject
                      : "--"}
                  </strong>
                </div>

                <div>
                  <span>Recommend</span>
                  <strong>
                    {AUDIT_DECISIONS.length
                      ? stats.outcomes.recommend
                      : "--"}
                  </strong>
                </div>

                <div>
                  <span>Escalate / Defer</span>
                  <strong>
                    {AUDIT_DECISIONS.length
                      ? stats.outcomes.escalate +
                        stats.outcomes.defer
                      : "--"}
                  </strong>
                </div>
              </div>
            </CardContent>
          </Card>


          <Card className="content-span-6">
            <CardHeader
              title="Human Review"
              description="Decision review workflow."
              icon={
                <UserCheck
                  size={16}
                  strokeWidth={1.8}
                />
              }
            />

            <CardContent>
              <div className="audit-decisions-page__reviews">
                <div>
                  <span>Pending</span>
                  <strong>
                    {AUDIT_DECISIONS.length
                      ? stats.reviews.pending
                      : "--"}
                  </strong>
                </div>

                <div>
                  <span>Approved</span>
                  <strong>
                    {AUDIT_DECISIONS.length
                      ? stats.reviews.approved
                      : "--"}
                  </strong>
                </div>

                <div>
                  <span>Rejected / Expired</span>
                  <strong>
                    {AUDIT_DECISIONS.length
                      ? stats.reviews.rejected +
                        stats.reviews.expired
                      : "--"}
                  </strong>
                </div>

                <div>
                  <span>Not Required</span>
                  <strong>
                    {AUDIT_DECISIONS.length
                      ? stats.reviews[
                          "not-required"
                        ]
                      : "--"}
                  </strong>
                </div>
              </div>
            </CardContent>
          </Card>
        </ContentGrid>
      </ContentSection>


      {/* ===================================================
          Evidence
          =================================================== */}

      <ContentSection>
        <ContentGrid columns={12}>
          <Card className="content-span-7">
            <CardHeader
              title="Evidence and Integrity"
              description="Decision evidence and verification posture."
              icon={
                <FileCheck2
                  size={16}
                  strokeWidth={1.8}
                />
              }
            />

            <CardContent>
              <div className="audit-decisions-page__evidence">
                <div>
                  <span>Evidence References</span>
                  <strong>
                    {AUDIT_DECISIONS.length
                      ? displayNumber(
                          stats.evidence,
                        )
                      : "--"}
                  </strong>
                </div>

                <div>
                  <span>Verified Decisions</span>
                  <strong>
                    {AUDIT_DECISIONS.length
                      ? stats.verified
                      : "--"}
                  </strong>
                </div>

                <div>
                  <span>Integrity Attention</span>
                  <strong>
                    {AUDIT_DECISIONS.length
                      ? stats.integrityAttention
                      : "--"}
                  </strong>
                </div>

                <div>
                  <span>Overrides</span>
                  <strong>
                    {AUDIT_DECISIONS.length
                      ? stats.overrides
                      : "--"}
                  </strong>
                </div>
              </div>
            </CardContent>
          </Card>


          <Card className="content-span-5">
            <CardHeader
              title="Confidence"
              description="Recorded confidence where applicable."
              icon={
                <BrainCircuit
                  size={16}
                  strokeWidth={1.8}
                />
              }
            />

            <CardContent>
              <div className="audit-decisions-page__confidence">
                <div>
                  <span>Average Confidence</span>
                  <strong>
                    {formatConfidence(
                      averageConfidence,
                    )}
                  </strong>
                </div>

                <div>
                  <span>Measured</span>
                  <strong>
                    {AUDIT_DECISIONS.length
                      ? stats.confidenceSamples
                      : "--"}
                  </strong>
                </div>

                <div>
                  <span>Missing Confidence</span>
                  <strong>
                    {AUDIT_DECISIONS.length
                      ? Math.max(
                          0,
                          stats.total -
                            stats.confidenceSamples,
                        )
                      : "--"}
                  </strong>
                </div>
              </div>
            </CardContent>
          </Card>
        </ContentGrid>
      </ContentSection>


      <ContentSection
        title="Decision Administration Activity"
        description="Recent policy changes, model-version changes, review assignments, overrides, and evidence updates."
      >
        <EmptyState
          title="No decision administration activity"
          description="Decision administration events will appear here when policy, model, approval, and audit event streams are connected."
          icon={
            <Clock3
              size={25}
              strokeWidth={1.8}
            />
          }
          bordered
        />
      </ContentSection>


      {/* ===================================================
          Detail Drawer
          =================================================== */}

      <DetailDrawer
        open={
          selectedDecision !== null
        }
        title={
          selectedDecision?.action ??
          "Audited Decision"
        }
        description={
          selectedDecision?.summary
        }
        eyebrow={
          selectedDecision
            ? `${decisionTypeLabel(
                selectedDecision.decisionType,
              )} · ${selectedDecision.id}`
            : "Audited Decision"
        }
        status={
          selectedDecision ? (
            <StatusBadge
              status={
                selectedDecision.status ??
                decisionOutcomeStatus(
                  selectedDecision.outcome,
                )
              }
              label={
                decisionOutcomeLabel(
                  selectedDecision.outcome,
                )
              }
              size="sm"
              showDot
            />
          ) : undefined
        }
        size="lg"
        onClose={() =>
          setSelectedDecision(null)
        }
      >
        {selectedDecision && (
          <div className="audit-decisions-page__detail">

            <div className="audit-decisions-page__detail-summary">
              <div>
                <span>State</span>
                <strong>
                  {decisionStateLabel(
                    selectedDecision.state,
                  )}
                </strong>
              </div>

              <div>
                <span>Risk</span>
                <strong>
                  {decisionRiskLabel(
                    selectedDecision.risk,
                  )}
                </strong>
              </div>

              <div>
                <span>Confidence</span>
                <strong>
                  {formatConfidence(
                    selectedDecision.confidence,
                  )}
                </strong>
              </div>
            </div>


            <div className="detail-drawer__section">
              <h3 className="detail-drawer__section-title">
                Decision Identity
              </h3>

              <div className="audit-decisions-page__identity">
                <div className="audit-decisions-page__identity-icon">
                  <Gavel
                    size={19}
                    strokeWidth={1.8}
                  />
                </div>

                <div>
                  <span>
                    {decisionTypeLabel(
                      selectedDecision.decisionType,
                    )}
                  </span>

                  <strong>
                    {selectedDecision.action}
                  </strong>

                  <small>
                    {selectedDecision.id}
                  </small>
                </div>

                <StatusBadge
                  status={
                    decisionRiskStatus(
                      selectedDecision.risk,
                    )
                  }
                  label={
                    decisionRiskLabel(
                      selectedDecision.risk,
                    )
                  }
                  size="sm"
                />
              </div>
            </div>


            <div className="detail-drawer__section">
              <h3 className="detail-drawer__section-title">
                Actor and Subject
              </h3>

              <div className="detail-drawer__field">
                <span className="detail-drawer__field-label">
                  Actor
                </span>

                <span className="detail-drawer__field-value">
                  {selectedDecision.actor.displayName ??
                    selectedDecision.actor.email ??
                    selectedDecision.actor.id ??
                    "--"}
                </span>
              </div>

              <div className="detail-drawer__field">
                <span className="detail-drawer__field-label">
                  Actor Type
                </span>

                <span className="detail-drawer__field-value">
                  {actorLabel(
                    selectedDecision.actor.type,
                  )}
                </span>
              </div>

              <div className="detail-drawer__field">
                <span className="detail-drawer__field-label">
                  Subject
                </span>

                <span className="detail-drawer__field-value">
                  {selectedDecision.subject?.name ??
                    selectedDecision.subject?.id ??
                    "--"}
                </span>
              </div>

              <div className="detail-drawer__field">
                <span className="detail-drawer__field-label">
                  Subject Type
                </span>

                <span className="detail-drawer__field-value">
                  {selectedDecision.subject?.type ??
                    "--"}
                </span>
              </div>

              <div className="detail-drawer__field">
                <span className="detail-drawer__field-label">
                  Environment
                </span>

                <span className="detail-drawer__field-value">
                  {selectedDecision.environment ??
                    selectedDecision.subject?.environment ??
                    "--"}
                </span>
              </div>
            </div>


            <div className="detail-drawer__section">
              <h3 className="detail-drawer__section-title">
                Authority
              </h3>

              <div className="detail-drawer__field">
                <span className="detail-drawer__field-label">
                  Policy
                </span>

                <span className="detail-drawer__field-value monospace">
                  {selectedDecision.policyId ??
                    "--"}
                  {selectedDecision.policyVersion
                    ? `:${selectedDecision.policyVersion}`
                    : ""}
                </span>
              </div>

              <div className="detail-drawer__field">
                <span className="detail-drawer__field-label">
                  Rule
                </span>

                <span className="detail-drawer__field-value monospace">
                  {selectedDecision.ruleId ??
                    "--"}
                </span>
              </div>

              <div className="detail-drawer__field">
                <span className="detail-drawer__field-label">
                  Model
                </span>

                <span className="detail-drawer__field-value monospace">
                  {selectedDecision.modelId ??
                    selectedDecision.actor.modelId ??
                    "--"}
                  {(
                    selectedDecision.modelVersion ??
                    selectedDecision.actor.modelVersion
                  )
                    ? `:${
                        selectedDecision.modelVersion ??
                        selectedDecision.actor.modelVersion
                      }`
                    : ""}
                </span>
              </div>

              <div className="detail-drawer__field">
                <span className="detail-drawer__field-label">
                  Source
                </span>

                <span className="detail-drawer__field-value">
                  {selectedDecision.source ??
                    "--"}
                </span>
              </div>
            </div>


            {selectedDecision.recommendation && (
              <div className="audit-decisions-page__callout">
                <BrainCircuit
                  size={17}
                  strokeWidth={1.8}
                />

                <div>
                  <strong>
                    Recommendation
                  </strong>

                  <span>
                    {selectedDecision.recommendation}
                  </span>
                </div>
              </div>
            )}


            {selectedDecision.rationale && (
              <div className="audit-decisions-page__callout">
                <FileCheck2
                  size={17}
                  strokeWidth={1.8}
                />

                <div>
                  <strong>
                    Rationale
                  </strong>

                  <span>
                    {selectedDecision.rationale}
                  </span>
                </div>
              </div>
            )}


            <div className="detail-drawer__section">
              <h3 className="detail-drawer__section-title">
                Review
              </h3>

              <div className="audit-decisions-page__detail-grid">
                <div>
                  <span>Required</span>
                  <strong>
                    {booleanLabel(
                      selectedDecision.humanReviewRequired,
                    )}
                  </strong>
                </div>

                <div>
                  <span>Review State</span>

                  <StatusBadge
                    status={
                      decisionReviewStatus(
                        selectedDecision.reviewState,
                      )
                    }
                    label={
                      decisionReviewLabel(
                        selectedDecision.reviewState,
                      )
                    }
                    size="sm"
                  />
                </div>

                <div>
                  <span>Reviewer</span>
                  <strong>
                    {selectedDecision.reviewer ??
                      "--"}
                  </strong>
                </div>

                <div>
                  <span>Review Decision</span>
                  <strong>
                    {selectedDecision.reviewDecision ??
                      "--"}
                  </strong>
                </div>
              </div>
            </div>


            {selectedDecision.override && (
              <div className="detail-drawer__section">
                <h3 className="detail-drawer__section-title">
                  Override
                </h3>

                <div className="audit-decisions-page__override">
                  <AlertOctagon
                    size={18}
                    strokeWidth={1.8}
                  />

                  <div>
                    <strong>
                      {selectedDecision.override.actor?.displayName ??
                        selectedDecision.override.actor?.email ??
                        selectedDecision.override.actor?.id ??
                        "Unknown override actor"}
                    </strong>

                    <span>
                      {selectedDecision.override.reason ??
                        "Override rationale unavailable."}
                    </span>

                    <small>
                      {decisionOutcomeLabel(
                        selectedDecision.override.outcome,
                      )}
                      {" · "}
                      {formatDecisionTimestamp(
                        selectedDecision.override.occurredAt,
                      )}
                    </small>
                  </div>
                </div>
              </div>
            )}


            <div className="detail-drawer__section">
              <h3 className="detail-drawer__section-title">
                Evidence
              </h3>

              {selectedDecision.evidence?.length ? (
                <div className="audit-decisions-page__evidence-list">
                  {selectedDecision.evidence.map(
                    (evidence) => (
                      <div
                        key={evidence.id}
                        className="audit-decisions-page__evidence-item"
                      >
                        <FileCheck2
                          size={15}
                          strokeWidth={1.8}
                        />

                        <div>
                          <strong>
                            {evidence.name ??
                              evidence.id}
                          </strong>

                          <span>
                            {evidence.type}
                          </span>

                          <small>
                            {evidence.reference ??
                              "--"}
                          </small>
                        </div>

                        <StatusBadge
                          status={
                            evidence.verified
                              ? "healthy"
                              : "warning"
                          }
                          label={
                            evidence.verified
                              ? "Verified"
                              : "Unverified"
                          }
                          size="sm"
                        />
                      </div>
                    ),
                  )}
                </div>
              ) : (
                <span className="audit-decisions-page__unknown">
                  No evidence references were recorded.
                </span>
              )}
            </div>


            <div className="detail-drawer__section">
              <h3 className="detail-drawer__section-title">
                Traceability and Integrity
              </h3>

              <div className="detail-drawer__field">
                <span className="detail-drawer__field-label">
                  Correlation ID
                </span>

                <span className="detail-drawer__field-value monospace">
                  {selectedDecision.correlationId ??
                    "--"}
                </span>
              </div>

              <div className="detail-drawer__field">
                <span className="detail-drawer__field-label">
                  Trace ID
                </span>

                <span className="detail-drawer__field-value monospace">
                  {selectedDecision.traceId ??
                    "--"}
                </span>
              </div>

              <div className="detail-drawer__field">
                <span className="detail-drawer__field-label">
                  Request ID
                </span>

                <span className="detail-drawer__field-value monospace">
                  {selectedDecision.requestId ??
                    "--"}
                </span>
              </div>

              <div className="detail-drawer__field">
                <span className="detail-drawer__field-label">
                  Decided
                </span>

                <span className="detail-drawer__field-value monospace">
                  {formatDecisionTimestamp(
                    selectedDecision.decidedAt,
                  )}
                </span>
              </div>

              <div className="audit-decisions-page__detail-grid">
                <div>
                  <span>Integrity</span>

                  <StatusBadge
                    status={
                      decisionIntegrityStatus(
                        selectedDecision.integrityState,
                      )
                    }
                    label={
                      decisionIntegrityLabel(
                        selectedDecision.integrityState,
                      )
                    }
                    size="sm"
                  />
                </div>

                <div>
                  <span>Final State</span>
                  <strong>
                    {decisionStateLabel(
                      selectedDecision.state,
                    )}
                  </strong>
                </div>
              </div>

              {selectedDecision.integrityDigest && (
                <div className="audit-decisions-page__digest">
                  <span>
                    Integrity Digest
                  </span>

                  <strong>
                    {selectedDecision.integrityDigest}
                  </strong>
                </div>
              )}
            </div>


            <div className="audit-decisions-page__notice">
              <ShieldCheck
                size={17}
                strokeWidth={1.8}
              />

              <div>
                <strong>
                  Recommendation and final decision are separate evidence
                </strong>

                <span>
                  Decision execution must use current policy, model, authorization, subject, and review state. Historical recommendations, approvals, confidence scores, or displayed outcomes must not independently authorize a new action.
                </span>
              </div>
            </div>

          </div>
        )}
      </DetailDrawer>

    </ContentArea>
  );
}


export default AuditDecisionsPage;
