import {
  AlertOctagon,
  CheckCircle2,
  Clock3,
  Eye,
  FileCheck2,
  Gavel,
  RefreshCw,
  Scale,
  ShieldAlert,
  ShieldCheck,
  TriangleAlert,
  UserCheck,
  XCircle,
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

import ModelNavigation from "@/features/models/components/ModelNavigation";

import ModelGovernancePanel from "@/features/models/governance/components/ModelGovernancePanel";

import type {
  ModelGovernanceControl,
  ModelGovernanceFinding,
  ModelGovernanceFindingSeverity,
  ModelGovernanceFindingState,
  ModelGovernanceReview,
  ModelGovernanceReviewState,
  ModelGovernanceRisk,
  ModelGovernanceState,
  ModelGovernanceSummary,
} from "@/features/models/governance/components/ModelGovernancePanel";

import type {
  OperationalStatus,
} from "@/components/ui/StatusBadge";

import "./ModelGovernancePage.css";


/* =========================================================
   OSHA Console
   Model Governance
   ========================================================= */

/*
 * Governance data remains empty until model registry,
 * policy, evidence, approval, risk, review, finding, and
 * audit APIs are connected.
 *
 * Governance decisions must reference immutable model
 * versions, policy versions, evaluation evidence, dataset
 * lineage, reviewers, and recorded decision timestamps.
 */
const MODEL_GOVERNANCE:
  ModelGovernanceSummary | undefined =
  undefined;


/* =========================================================
   Filters
   ========================================================= */

type GovernanceStateFilter =
  | ModelGovernanceState
  | "all";


type GovernanceRiskFilter =
  | ModelGovernanceRisk
  | "all";


type ReviewStateFilter =
  | ModelGovernanceReviewState
  | "all";


type FindingSeverityFilter =
  | ModelGovernanceFindingSeverity
  | "all";


const GOVERNANCE_STATE_OPTIONS = [
  {
    value: "all",
    label: "All governance states",
  },
  {
    value: "compliant",
    label: "Compliant",
  },
  {
    value: "review-required",
    label: "Review Required",
  },
  {
    value: "non-compliant",
    label: "Non-Compliant",
  },
  {
    value: "not-assessed",
    label: "Not Assessed",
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


const REVIEW_STATE_OPTIONS = [
  {
    value: "all",
    label: "All review states",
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
  {
    value: "not-required",
    label: "Not Required",
  },
];


const FINDING_SEVERITY_OPTIONS = [
  {
    value: "all",
    label: "All finding severities",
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
    value: "info",
    label: "Info",
  },
];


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
      year: "numeric",
      month: "short",
      day: "2-digit",
      hour: "2-digit",
      minute: "2-digit",
    },
  ).format(date);
}


function governanceLabel(
  state?: ModelGovernanceState,
): string {
  switch (state) {
    case "compliant":
      return "Compliant";

    case "review-required":
      return "Review Required";

    case "non-compliant":
      return "Non-Compliant";

    case "not-assessed":
      return "Not Assessed";

    default:
      return "Unknown";
  }
}


function governanceStatus(
  state?: ModelGovernanceState,
): OperationalStatus {
  switch (state) {
    case "compliant":
      return "healthy";

    case "review-required":
      return "warning";

    case "non-compliant":
      return "critical";

    default:
      return "unknown";
  }
}


function reviewLabel(
  state?: ModelGovernanceReviewState,
): string {
  switch (state) {
    case "pending":
      return "Pending";

    case "approved":
      return "Approved";

    case "rejected":
      return "Rejected";

    case "expired":
      return "Expired";

    case "not-required":
      return "Not Required";

    default:
      return "Unknown";
  }
}


function reviewStatus(
  state?: ModelGovernanceReviewState,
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


function severityLabel(
  severity: ModelGovernanceFindingSeverity,
): string {
  switch (severity) {
    case "critical":
      return "Critical";

    case "high":
      return "High";

    case "medium":
      return "Medium";

    case "low":
      return "Low";

    case "info":
      return "Info";
  }
}


function severityStatus(
  severity: ModelGovernanceFindingSeverity,
): OperationalStatus {
  switch (severity) {
    case "critical":
    case "high":
      return "critical";

    case "medium":
      return "warning";

    case "low":
    case "info":
      return "info";
  }
}


function findingStateLabel(
  state?: ModelGovernanceFindingState,
): string {
  switch (state) {
    case "open":
      return "Open";

    case "accepted":
      return "Accepted";

    case "resolved":
      return "Resolved";

    case "waived":
      return "Waived";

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
   ModelGovernancePage
   ========================================================= */

export function ModelGovernancePage() {
  const controls =
    MODEL_GOVERNANCE?.controls ??
    [];

  const reviews =
    MODEL_GOVERNANCE?.reviews ??
    [];

  const findings =
    MODEL_GOVERNANCE?.findings ??
    [];

  const [
    governanceFilter,
    setGovernanceFilter,
  ] = useState<GovernanceStateFilter>(
    "all",
  );

  const [
    riskFilter,
    setRiskFilter,
  ] = useState<GovernanceRiskFilter>(
    "all",
  );

  const [
    reviewFilter,
    setReviewFilter,
  ] = useState<ReviewStateFilter>(
    "all",
  );

  const [
    severityFilter,
    setSeverityFilter,
  ] = useState<FindingSeverityFilter>(
    "all",
  );

  const [
    selectedFinding,
    setSelectedFinding,
  ] = useState<ModelGovernanceFinding | null>(
    null,
  );

  const [
    selectedReview,
    setSelectedReview,
  ] = useState<ModelGovernanceReview | null>(
    null,
  );


  const filteredReviews =
    useMemo(() => {
      return reviews.filter(
        (review) =>
          reviewFilter === "all" ||
          review.state ===
            reviewFilter,
      );
    }, [
      reviews,
      reviewFilter,
    ]);


  const filteredFindings =
    useMemo(() => {
      return findings.filter(
        (finding) =>
          severityFilter === "all" ||
          finding.severity ===
            severityFilter,
      );
    }, [
      findings,
      severityFilter,
    ]);


  const filteredGovernance =
    useMemo<ModelGovernanceSummary | undefined>(
      () => {
        if (!MODEL_GOVERNANCE) {
          return undefined;
        }

        const matchesGovernance =
          governanceFilter === "all" ||
          MODEL_GOVERNANCE.state ===
            governanceFilter;

        const matchesRisk =
          riskFilter === "all" ||
          MODEL_GOVERNANCE.risk ===
            riskFilter;

        if (
          !matchesGovernance ||
          !matchesRisk
        ) {
          return {
            ...MODEL_GOVERNANCE,
            controls: [],
            findings: [],
            reviews: [],
          };
        }

        return {
          ...MODEL_GOVERNANCE,
          controls,
          findings:
            filteredFindings,
          reviews:
            filteredReviews,
          openFindings:
            filteredFindings.filter(
              (finding) =>
                finding.state === "open",
            ).length,
          blockingFindings:
            filteredFindings.filter(
              (finding) =>
                finding.state ===
                  "open" &&
                (
                  finding.severity ===
                    "critical" ||
                  finding.severity ===
                    "high"
                ),
            ).length,
          pendingReviews:
            filteredReviews.filter(
              (review) =>
                review.state ===
                "pending",
            ).length,
        };
      },
      [
        controls,
        filteredFindings,
        filteredReviews,
        governanceFilter,
        riskFilter,
      ],
    );


  const categorySummary =
    useMemo(() => {
      return controls.reduce(
        (
          result,
          control,
        ) => {
          result[control.category] +=
            1;

          return result;
        },
        {
          approval: 0,
          evaluation: 0,
          explainability: 0,
          bias: 0,
          privacy: 0,
          security: 0,
          "human-oversight": 0,
          audit: 0,
          documentation: 0,
          data: 0,
          other: 0,
        } satisfies Record<
          ModelGovernanceControl["category"],
          number
        >,
      );
    }, [controls]);


  return (
    <ContentArea
      size="wide"
      className="model-governance-page"
    >

      {/* ===================================================
          Header
          =================================================== */}

      <PageHeader
        eyebrow="Models"
        title="Governance"
        description="Monitor model risk, approvals, policy controls, human oversight, explainability, bias assessment, documentation, evidence, reviews, and blocking findings."
        status={
          <div className="model-governance-page__header-status">
            <StatusBadge
              status={
                MODEL_GOVERNANCE?.status ??
                governanceStatus(
                  MODEL_GOVERNANCE?.state,
                )
              }
              label={
                MODEL_GOVERNANCE
                  ? governanceLabel(
                      MODEL_GOVERNANCE.state,
                    )
                  : "Awaiting data"
              }
              size="sm"
              showDot
            />

            <span>
              Last assessment{" "}
              {formatTimestamp(
                MODEL_GOVERNANCE?.lastAssessmentAt,
              )}
            </span>
          </div>
        }
        actions={
          <>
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

            <Button
              variant="primary"
              size="sm"
              disabled
              leftIcon={
                <Gavel
                  size={15}
                  strokeWidth={1.8}
                />
              }
            >
              Run Assessment
            </Button>
          </>
        }
      />


      {/* ===================================================
          Navigation
          =================================================== */}

      <ModelNavigation />


      {/* ===================================================
          Scope
          =================================================== */}

      <div className="model-governance-page__scope">
        <Select
          label="Governance State"
          value={governanceFilter}
          onChange={(event) =>
            setGovernanceFilter(
              event.target.value as GovernanceStateFilter,
            )
          }
          options={
            GOVERNANCE_STATE_OPTIONS
          }
          selectSize="sm"
        />

        <Select
          label="Risk"
          value={riskFilter}
          onChange={(event) =>
            setRiskFilter(
              event.target.value as GovernanceRiskFilter,
            )
          }
          options={RISK_OPTIONS}
          selectSize="sm"
        />

        <Select
          label="Review State"
          value={reviewFilter}
          onChange={(event) =>
            setReviewFilter(
              event.target.value as ReviewStateFilter,
            )
          }
          options={
            REVIEW_STATE_OPTIONS
          }
          selectSize="sm"
        />

        <Select
          label="Finding Severity"
          value={severityFilter}
          onChange={(event) =>
            setSeverityFilter(
              event.target.value as FindingSeverityFilter,
            )
          }
          options={
            FINDING_SEVERITY_OPTIONS
          }
          selectSize="sm"
        />

        <div className="model-governance-page__scope-count">
          <ShieldCheck
            size={14}
            strokeWidth={1.8}
            aria-hidden="true"
          />

          <span>
            Controls
          </span>

          <strong>
            {MODEL_GOVERNANCE
              ? controls.length
              : "--"}
          </strong>
        </div>
      </div>


      {/* ===================================================
          Summary
          =================================================== */}

      <ContentSection
        title="Governance Summary"
        description="Current control compliance, pending review, and blocking-finding posture."
      >
        <ContentGrid columns={4}>
          <StatusCard
            title="Satisfied Controls"
            value={
              MODEL_GOVERNANCE
                ? displayNumber(
                    MODEL_GOVERNANCE.satisfiedControls,
                  )
                : "--"
            }
            label="Controls currently satisfied"
            icon={
              <CheckCircle2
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
              MODEL_GOVERNANCE
                ? displayNumber(
                    filteredGovernance?.pendingReviews,
                  )
                : "--"
            }
            label="Reviews awaiting decisions"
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
            title="Open Findings"
            value={
              MODEL_GOVERNANCE
                ? displayNumber(
                    filteredGovernance?.openFindings,
                  )
                : "--"
            }
            label="Unresolved governance findings"
            icon={
              <TriangleAlert
                size={16}
                strokeWidth={1.8}
              />
            }
            status="unknown"
            statusLabel="No data"
          />

          <StatusCard
            title="Blocking Findings"
            value={
              MODEL_GOVERNANCE
                ? displayNumber(
                    filteredGovernance?.blockingFindings,
                  )
                : "--"
            }
            label="Findings blocking promotion"
            icon={
              <ShieldAlert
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
          Governance Panel
          =================================================== */}

      <ContentSection
        title="Governance Posture"
        description="Policy controls, oversight requirements, review decisions, evidence, and governance findings."
      >
        <ModelGovernancePanel
          governance={
            filteredGovernance
          }
          onFindingSelect={
            setSelectedFinding
          }
          onReviewSelect={
            setSelectedReview
          }
        />
      </ContentSection>


      {/* ===================================================
          Control Categories
          =================================================== */}

      <ContentSection>
        <ContentGrid columns={12}>
          <Card className="content-span-7">
            <CardHeader
              title="Control Categories"
              description="Governance controls by policy domain."
              icon={
                <Gavel
                  size={16}
                  strokeWidth={1.8}
                />
              }
            />

            <CardContent>
              <div className="model-governance-page__categories">
                <div>
                  <UserCheck
                    size={15}
                    strokeWidth={1.8}
                    aria-hidden="true"
                  />

                  <span>
                    Approval
                  </span>

                  <strong>
                    {MODEL_GOVERNANCE
                      ? categorySummary.approval
                      : "--"}
                  </strong>
                </div>

                <div>
                  <FileCheck2
                    size={15}
                    strokeWidth={1.8}
                    aria-hidden="true"
                  />

                  <span>
                    Evaluation
                  </span>

                  <strong>
                    {MODEL_GOVERNANCE
                      ? categorySummary.evaluation
                      : "--"}
                  </strong>
                </div>

                <div>
                  <Eye
                    size={15}
                    strokeWidth={1.8}
                    aria-hidden="true"
                  />

                  <span>
                    Explainability
                  </span>

                  <strong>
                    {MODEL_GOVERNANCE
                      ? categorySummary.explainability
                      : "--"}
                  </strong>
                </div>

                <div>
                  <Scale
                    size={15}
                    strokeWidth={1.8}
                    aria-hidden="true"
                  />

                  <span>
                    Bias
                  </span>

                  <strong>
                    {MODEL_GOVERNANCE
                      ? categorySummary.bias
                      : "--"}
                  </strong>
                </div>

                <div>
                  <ShieldCheck
                    size={15}
                    strokeWidth={1.8}
                    aria-hidden="true"
                  />

                  <span>
                    Security / Privacy
                  </span>

                  <strong>
                    {MODEL_GOVERNANCE
                      ? categorySummary.security +
                        categorySummary.privacy
                      : "--"}
                  </strong>
                </div>

                <div>
                  <UserCheck
                    size={15}
                    strokeWidth={1.8}
                    aria-hidden="true"
                  />

                  <span>
                    Human Oversight
                  </span>

                  <strong>
                    {MODEL_GOVERNANCE
                      ? categorySummary[
                          "human-oversight"
                        ]
                      : "--"}
                  </strong>
                </div>

                <div>
                  <FileCheck2
                    size={15}
                    strokeWidth={1.8}
                    aria-hidden="true"
                  />

                  <span>
                    Audit / Documentation
                  </span>

                  <strong>
                    {MODEL_GOVERNANCE
                      ? categorySummary.audit +
                        categorySummary.documentation
                      : "--"}
                  </strong>
                </div>

                <div>
                  <ShieldCheck
                    size={15}
                    strokeWidth={1.8}
                    aria-hidden="true"
                  />

                  <span>
                    Data Governance
                  </span>

                  <strong>
                    {MODEL_GOVERNANCE
                      ? categorySummary.data
                      : "--"}
                  </strong>
                </div>
              </div>
            </CardContent>
          </Card>


          <Card className="content-span-5">
            <CardHeader
              title="Control Outcomes"
              description="Current policy-control assessment state."
              icon={
                <ShieldCheck
                  size={16}
                  strokeWidth={1.8}
                />
              }
            />

            <CardContent>
              <div className="model-governance-page__outcomes">
                <div>
                  <span>
                    Satisfied
                  </span>

                  <strong>
                    {displayNumber(
                      MODEL_GOVERNANCE?.satisfiedControls,
                    )}
                  </strong>
                </div>

                <div>
                  <span>
                    Warning
                  </span>

                  <strong>
                    {displayNumber(
                      MODEL_GOVERNANCE?.warningControls,
                    )}
                  </strong>
                </div>

                <div>
                  <span>
                    Failed
                  </span>

                  <strong>
                    {displayNumber(
                      MODEL_GOVERNANCE?.failedControls,
                    )}
                  </strong>
                </div>

                <div>
                  <span>
                    Waived
                  </span>

                  <strong>
                    {displayNumber(
                      MODEL_GOVERNANCE?.waivedControls,
                    )}
                  </strong>
                </div>
              </div>
            </CardContent>
          </Card>
        </ContentGrid>
      </ContentSection>


      {/* ===================================================
          Evidence / Review
          =================================================== */}

      <ContentSection>
        <ContentGrid columns={12}>
          <Card className="content-span-7">
            <CardHeader
              title="Evidence Readiness"
              description="Required governance evidence and operational safeguards."
              icon={
                <FileCheck2
                  size={16}
                  strokeWidth={1.8}
                />
              }
            />

            <CardContent>
              <div className="model-governance-page__evidence">
                <div>
                  <Eye
                    size={15}
                    strokeWidth={1.8}
                    aria-hidden="true"
                  />

                  <span>
                    Explainability
                  </span>

                  <strong>
                    {booleanLabel(
                      MODEL_GOVERNANCE?.explainabilityAvailable,
                    )}
                  </strong>
                </div>

                <div>
                  <Scale
                    size={15}
                    strokeWidth={1.8}
                    aria-hidden="true"
                  />

                  <span>
                    Bias Assessment
                  </span>

                  <strong>
                    {booleanLabel(
                      MODEL_GOVERNANCE?.biasAssessmentCompleted,
                    )}
                  </strong>
                </div>

                <div>
                  <UserCheck
                    size={15}
                    strokeWidth={1.8}
                    aria-hidden="true"
                  />

                  <span>
                    Human Review
                  </span>

                  <strong>
                    {booleanLabel(
                      MODEL_GOVERNANCE?.humanReviewConfigured,
                    )}
                  </strong>
                </div>

                <div>
                  <FileCheck2
                    size={15}
                    strokeWidth={1.8}
                    aria-hidden="true"
                  />

                  <span>
                    Audit Logging
                  </span>

                  <strong>
                    {booleanLabel(
                      MODEL_GOVERNANCE?.auditLoggingEnabled,
                    )}
                  </strong>
                </div>

                <div>
                  <FileCheck2
                    size={15}
                    strokeWidth={1.8}
                    aria-hidden="true"
                  />

                  <span>
                    Model Card
                  </span>

                  <strong>
                    {booleanLabel(
                      MODEL_GOVERNANCE?.modelCardAvailable,
                    )}
                  </strong>
                </div>

                <div>
                  <ShieldCheck
                    size={15}
                    strokeWidth={1.8}
                    aria-hidden="true"
                  />

                  <span>
                    Data Lineage
                  </span>

                  <strong>
                    {booleanLabel(
                      MODEL_GOVERNANCE?.dataLineageAvailable,
                    )}
                  </strong>
                </div>
              </div>
            </CardContent>
          </Card>


          <Card className="content-span-5">
            <CardHeader
              title="Review Schedule"
              description="Assessment and review timing."
              icon={
                <Clock3
                  size={16}
                  strokeWidth={1.8}
                />
              }
            />

            <CardContent>
              <div className="model-governance-page__schedule">
                <div>
                  <span>
                    Last Assessment
                  </span>

                  <strong>
                    {formatTimestamp(
                      MODEL_GOVERNANCE?.lastAssessmentAt,
                    )}
                  </strong>
                </div>

                <div>
                  <span>
                    Next Review
                  </span>

                  <strong>
                    {formatTimestamp(
                      MODEL_GOVERNANCE?.nextReviewAt,
                    )}
                  </strong>
                </div>

                <div>
                  <span>
                    Reviews
                  </span>

                  <strong>
                    {MODEL_GOVERNANCE
                      ? filteredReviews.length
                      : "--"}
                  </strong>
                </div>

                <div>
                  <span>
                    Pending Decisions
                  </span>

                  <strong>
                    {displayNumber(
                      filteredGovernance?.pendingReviews,
                    )}
                  </strong>
                </div>
              </div>
            </CardContent>
          </Card>
        </ContentGrid>
      </ContentSection>


      {/* ===================================================
          Activity
          =================================================== */}

      <ContentSection
        title="Governance Activity"
        description="Recent assessments, approvals, rejections, control changes, evidence updates, waivers, findings, and remediation decisions."
      >
        <EmptyState
          title="No governance activity"
          description="Model governance and review activity will appear here when policy, workflow, and audit events are connected."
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
          Finding Detail
          =================================================== */}

      <DetailDrawer
        open={
          selectedFinding !== null
        }
        title={
          selectedFinding?.title ??
          "Governance Finding"
        }
        description={
          selectedFinding?.description
        }
        eyebrow={
          selectedFinding
            ? `${severityLabel(
                selectedFinding.severity,
              )} severity`
            : "Governance Finding"
        }
        status={
          selectedFinding ? (
            <StatusBadge
              status={
                severityStatus(
                  selectedFinding.severity,
                )
              }
              label={
                findingStateLabel(
                  selectedFinding.state,
                )
              }
              size="sm"
              showDot
            />
          ) : undefined
        }
        size="md"
        onClose={() =>
          setSelectedFinding(null)
        }
      >
        {selectedFinding && (
          <div className="model-governance-page__detail">

            <div className="model-governance-page__finding-hero">
              <div className="model-governance-page__finding-icon">
                {selectedFinding.severity ===
                  "critical" ||
                selectedFinding.severity ===
                  "high" ? (
                  <AlertOctagon
                    size={21}
                    strokeWidth={1.8}
                    aria-hidden="true"
                  />
                ) : (
                  <TriangleAlert
                    size={21}
                    strokeWidth={1.8}
                    aria-hidden="true"
                  />
                )}
              </div>

              <div>
                <span>
                  Finding
                </span>

                <strong>
                  {selectedFinding.title}
                </strong>

                <small>
                  {selectedFinding.id}
                </small>
              </div>

              <StatusBadge
                status={
                  severityStatus(
                    selectedFinding.severity,
                  )
                }
                label={
                  severityLabel(
                    selectedFinding.severity,
                  )
                }
                size="sm"
              />
            </div>


            <div className="detail-drawer__section">
              <h3 className="detail-drawer__section-title">
                Finding Details
              </h3>

              <div className="detail-drawer__field">
                <span className="detail-drawer__field-label">
                  State
                </span>

                <span className="detail-drawer__field-value">
                  {findingStateLabel(
                    selectedFinding.state,
                  )}
                </span>
              </div>

              <div className="detail-drawer__field">
                <span className="detail-drawer__field-label">
                  Severity
                </span>

                <span className="detail-drawer__field-value">
                  {severityLabel(
                    selectedFinding.severity,
                  )}
                </span>
              </div>

              <div className="detail-drawer__field">
                <span className="detail-drawer__field-label">
                  Control
                </span>

                <span className="detail-drawer__field-value monospace">
                  {selectedFinding.controlId ??
                    "--"}
                </span>
              </div>

              <div className="detail-drawer__field">
                <span className="detail-drawer__field-label">
                  Owner
                </span>

                <span className="detail-drawer__field-value">
                  {selectedFinding.owner ??
                    "--"}
                </span>
              </div>

              <div className="detail-drawer__field">
                <span className="detail-drawer__field-label">
                  Created
                </span>

                <span className="detail-drawer__field-value monospace">
                  {formatTimestamp(
                    selectedFinding.createdAt,
                  )}
                </span>
              </div>

              <div className="detail-drawer__field">
                <span className="detail-drawer__field-label">
                  Due
                </span>

                <span className="detail-drawer__field-value monospace">
                  {formatTimestamp(
                    selectedFinding.dueAt,
                  )}
                </span>
              </div>
            </div>


            {selectedFinding.recommendation && (
              <div className="model-governance-page__recommendation">
                <ShieldCheck
                  size={17}
                  strokeWidth={1.8}
                  aria-hidden="true"
                />

                <div>
                  <strong>
                    Recommendation
                  </strong>

                  <span>
                    {selectedFinding.recommendation}
                  </span>
                </div>
              </div>
            )}


            <div className="model-governance-page__notice">
              <ShieldCheck
                size={17}
                strokeWidth={1.8}
                aria-hidden="true"
              />

              <div>
                <strong>
                  Finding resolution must preserve evidence
                </strong>

                <span>
                  Resolution, acceptance, and waiver decisions should record the finding version, affected model version, control and policy version, reviewer, rationale, supporting evidence, expiration, and complete audit history.
                </span>
              </div>
            </div>

          </div>
        )}
      </DetailDrawer>


      {/* ===================================================
          Review Detail
          =================================================== */}

      <DetailDrawer
        open={
          selectedReview !== null
        }
        title={
          selectedReview?.name ??
          "Governance Review"
        }
        description={
          selectedReview?.decision
        }
        eyebrow="Review and Approval"
        status={
          selectedReview ? (
            <StatusBadge
              status={
                reviewStatus(
                  selectedReview.state,
                )
              }
              label={
                reviewLabel(
                  selectedReview.state,
                )
              }
              size="sm"
              showDot
            />
          ) : undefined
        }
        size="md"
        onClose={() =>
          setSelectedReview(null)
        }
      >
        {selectedReview && (
          <div className="model-governance-page__detail">

            <div className="model-governance-page__review-hero">
              <div className="model-governance-page__review-icon">
                {selectedReview.state ===
                "approved" ? (
                  <CheckCircle2
                    size={21}
                    strokeWidth={1.8}
                    aria-hidden="true"
                  />
                ) : selectedReview.state ===
                    "rejected" ||
                  selectedReview.state ===
                    "expired" ? (
                  <XCircle
                    size={21}
                    strokeWidth={1.8}
                    aria-hidden="true"
                  />
                ) : (
                  <UserCheck
                    size={21}
                    strokeWidth={1.8}
                    aria-hidden="true"
                  />
                )}
              </div>

              <div>
                <span>
                  Governance Review
                </span>

                <strong>
                  {selectedReview.name}
                </strong>

                <small>
                  {selectedReview.id}
                </small>
              </div>

              <StatusBadge
                status={
                  reviewStatus(
                    selectedReview.state,
                  )
                }
                label={
                  reviewLabel(
                    selectedReview.state,
                  )
                }
                size="sm"
              />
            </div>


            <div className="detail-drawer__section">
              <h3 className="detail-drawer__section-title">
                Review Details
              </h3>

              <div className="detail-drawer__field">
                <span className="detail-drawer__field-label">
                  Reviewer
                </span>

                <span className="detail-drawer__field-value">
                  {selectedReview.reviewer ??
                    "--"}
                </span>
              </div>

              <div className="detail-drawer__field">
                <span className="detail-drawer__field-label">
                  Reviewer Team
                </span>

                <span className="detail-drawer__field-value">
                  {selectedReview.reviewerTeam ??
                    "--"}
                </span>
              </div>

              <div className="detail-drawer__field">
                <span className="detail-drawer__field-label">
                  Required
                </span>

                <span className="detail-drawer__field-value">
                  {booleanLabel(
                    selectedReview.required,
                  )}
                </span>
              </div>

              <div className="detail-drawer__field">
                <span className="detail-drawer__field-label">
                  Requested
                </span>

                <span className="detail-drawer__field-value monospace">
                  {formatTimestamp(
                    selectedReview.requestedAt,
                  )}
                </span>
              </div>

              <div className="detail-drawer__field">
                <span className="detail-drawer__field-label">
                  Decided
                </span>

                <span className="detail-drawer__field-value monospace">
                  {formatTimestamp(
                    selectedReview.decidedAt,
                  )}
                </span>
              </div>

              <div className="detail-drawer__field">
                <span className="detail-drawer__field-label">
                  Expires
                </span>

                <span className="detail-drawer__field-value monospace">
                  {formatTimestamp(
                    selectedReview.expiresAt,
                  )}
                </span>
              </div>
            </div>


            {selectedReview.decision && (
              <div className="model-governance-page__decision">
                <FileCheck2
                  size={17}
                  strokeWidth={1.8}
                  aria-hidden="true"
                />

                <div>
                  <strong>
                    Decision
                  </strong>

                  <span>
                    {selectedReview.decision}
                  </span>
                </div>
              </div>
            )}


            <div className="model-governance-page__notice">
              <ShieldCheck
                size={17}
                strokeWidth={1.8}
                aria-hidden="true"
              />

              <div>
                <strong>
                  Approval decisions must be immutable and attributable
                </strong>

                <span>
                  Approval and rejection workflows should validate reviewer authority and record the exact model version, policy version, evaluation evidence, decision, rationale, timestamp, expiration, and audit correlation identifier.
                </span>
              </div>
            </div>

          </div>
        )}
      </DetailDrawer>

    </ContentArea>
  );
}


export default ModelGovernancePage;
