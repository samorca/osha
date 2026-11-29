import {
  AlertOctagon,
  CheckCircle2,
  Clock3,
  Eye,
  FileCheck2,
  Gavel,
  Scale,
  ShieldAlert,
  ShieldCheck,
  TriangleAlert,
  UserCheck,
  XCircle,
} from "lucide-react";

import Card, {
  CardContent,
  CardHeader,
} from "@/components/ui/Card";

import EmptyState from "@/components/ui/EmptyState";
import StatusBadge from "@/components/ui/StatusBadge";

import type {
  OperationalStatus,
} from "@/components/ui/StatusBadge";

import "./ModelGovernancePanel.css";


/* =========================================================
   OSHA Console
   Model Governance Panel
   ========================================================= */

export type ModelGovernanceState =
  | "compliant"
  | "review-required"
  | "non-compliant"
  | "not-assessed"
  | "unknown";


export type ModelGovernanceRisk =
  | "critical"
  | "high"
  | "medium"
  | "low"
  | "minimal"
  | "unknown";


export type ModelGovernanceControlState =
  | "satisfied"
  | "warning"
  | "failed"
  | "waived"
  | "not-assessed"
  | "unknown";


export type ModelGovernanceFindingSeverity =
  | "critical"
  | "high"
  | "medium"
  | "low"
  | "info";


export type ModelGovernanceFindingState =
  | "open"
  | "accepted"
  | "resolved"
  | "waived"
  | "unknown";


export type ModelGovernanceReviewState =
  | "pending"
  | "approved"
  | "rejected"
  | "expired"
  | "not-required"
  | "unknown";


/* =========================================================
   Models
   ========================================================= */

export interface ModelGovernanceControl {
  id: string;

  name: string;

  description?: string;

  category:
    | "approval"
    | "evaluation"
    | "explainability"
    | "bias"
    | "privacy"
    | "security"
    | "human-oversight"
    | "audit"
    | "documentation"
    | "data"
    | "other";

  state?: ModelGovernanceControlState;

  required?: boolean;

  evidence?: string;

  owner?: string;

  evaluatedAt?: string;
}


export interface ModelGovernanceFinding {
  id: string;

  title: string;

  description?: string;

  severity: ModelGovernanceFindingSeverity;

  state?: ModelGovernanceFindingState;

  controlId?: string;

  owner?: string;

  recommendation?: string;

  createdAt?: string;

  dueAt?: string;
}


export interface ModelGovernanceReview {
  id: string;

  name: string;

  reviewer?: string;

  reviewerTeam?: string;

  state?: ModelGovernanceReviewState;

  required?: boolean;

  decision?: string;

  requestedAt?: string;

  decidedAt?: string;

  expiresAt?: string;
}


export interface ModelGovernanceSummary {
  status?: OperationalStatus;

  state?: ModelGovernanceState;

  risk?: ModelGovernanceRisk;

  totalControls?: number | null;

  satisfiedControls?: number | null;

  warningControls?: number | null;

  failedControls?: number | null;

  waivedControls?: number | null;

  openFindings?: number | null;

  blockingFindings?: number | null;

  pendingReviews?: number | null;

  approvalRequired?: boolean;

  explainabilityRequired?: boolean;

  explainabilityAvailable?: boolean;

  biasAssessmentRequired?: boolean;

  biasAssessmentCompleted?: boolean;

  humanReviewRequired?: boolean;

  humanReviewConfigured?: boolean;

  auditLoggingRequired?: boolean;

  auditLoggingEnabled?: boolean;

  modelCardRequired?: boolean;

  modelCardAvailable?: boolean;

  dataLineageRequired?: boolean;

  dataLineageAvailable?: boolean;

  lastAssessmentAt?: string;

  nextReviewAt?: string;

  controls?: ModelGovernanceControl[];

  findings?: ModelGovernanceFinding[];

  reviews?: ModelGovernanceReview[];
}


export interface ModelGovernancePanelProps {
  governance?: ModelGovernanceSummary;

  loading?: boolean;

  title?: string;

  description?: string;

  onFindingSelect?: (
    finding: ModelGovernanceFinding,
  ) => void;

  onReviewSelect?: (
    review: ModelGovernanceReview,
  ) => void;

  className?: string;
}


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


function riskLabel(
  risk?: ModelGovernanceRisk,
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


function riskStatus(
  risk?: ModelGovernanceRisk,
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


function controlLabel(
  state?: ModelGovernanceControlState,
): string {
  switch (state) {
    case "satisfied":
      return "Satisfied";

    case "warning":
      return "Warning";

    case "failed":
      return "Failed";

    case "waived":
      return "Waived";

    case "not-assessed":
      return "Not Assessed";

    default:
      return "Unknown";
  }
}


function controlStatus(
  state?: ModelGovernanceControlState,
): OperationalStatus {
  switch (state) {
    case "satisfied":
      return "healthy";

    case "warning":
      return "warning";

    case "failed":
      return "critical";

    case "waived":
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


function featureLabel(
  required?: boolean,
  available?: boolean,
): string {
  if (required === false) {
    return "Not Required";
  }

  if (
    required === true &&
    available === true
  ) {
    return "Ready";
  }

  if (
    required === true &&
    available === false
  ) {
    return "Missing";
  }

  if (available === true) {
    return "Available";
  }

  if (available === false) {
    return "Unavailable";
  }

  return "Unknown";
}


function featureStatus(
  required?: boolean,
  available?: boolean,
): OperationalStatus {
  if (
    required === true &&
    available === false
  ) {
    return "critical";
  }

  if (available === true) {
    return "healthy";
  }

  if (required === false) {
    return "info";
  }

  return "unknown";
}


function categoryLabel(
  category: ModelGovernanceControl["category"],
): string {
  switch (category) {
    case "approval":
      return "Approval";

    case "evaluation":
      return "Evaluation";

    case "explainability":
      return "Explainability";

    case "bias":
      return "Bias";

    case "privacy":
      return "Privacy";

    case "security":
      return "Security";

    case "human-oversight":
      return "Human Oversight";

    case "audit":
      return "Audit";

    case "documentation":
      return "Documentation";

    case "data":
      return "Data";

    default:
      return "Other";
  }
}


/* =========================================================
   Finding Skeleton
   ========================================================= */

function GovernanceSkeleton() {
  return (
    <div
      className="model-governance-panel__finding model-governance-panel__finding--loading"
      aria-hidden="true"
    >
      <div className="model-governance-panel__skeleton-icon" />

      <div className="model-governance-panel__skeleton-copy">
        <div className="model-governance-panel__skeleton model-governance-panel__skeleton--title" />

        <div className="model-governance-panel__skeleton model-governance-panel__skeleton--description" />

        <div className="model-governance-panel__skeleton model-governance-panel__skeleton--metadata" />
      </div>
    </div>
  );
}


/* =========================================================
   ModelGovernancePanel
   ========================================================= */

export function ModelGovernancePanel({
  governance,
  loading = false,
  title = "Model Governance",
  description = "Risk classification, policy controls, approvals, human oversight, explainability, bias assessment, evidence, and governance findings.",
  onFindingSelect,
  onReviewSelect,
  className,
}: ModelGovernancePanelProps) {
  const controls =
    governance?.controls ??
    [];

  const findings =
    governance?.findings ??
    [];

  const reviews =
    governance?.reviews ??
    [];


  const classes = [
    "model-governance-panel",
  ];

  if (className) {
    classes.push(className);
  }


  return (
    <Card className={classes.join(" ")}>
      <CardHeader
        title={title}
        description={description}
        icon={
          <Gavel
            size={16}
            strokeWidth={1.8}
          />
        }
        action={
          !loading ? (
            <StatusBadge
              status={
                governance?.status ??
                governanceStatus(
                  governance?.state,
                )
              }
              label={
                governance
                  ? governanceLabel(
                      governance.state,
                    )
                  : "No data"
              }
              size="sm"
              showDot
            />
          ) : undefined
        }
      />

      <CardContent>
        <div
          className="model-governance-panel__content"
          aria-busy={loading}
        >
          {loading && (
            <span
              className="model-governance-panel__sr-only"
              role="status"
            >
              Loading model governance data.
            </span>
          )}


          {/* =================================================
              Posture
              ================================================= */}

          <div
            className={[
              "model-governance-panel__posture",
              `model-governance-panel__posture--${governance?.state ?? "unknown"}`,
            ].join(" ")}
          >
            <div className="model-governance-panel__posture-icon">
              {governance?.state ===
              "compliant" ? (
                <ShieldCheck
                  size={24}
                  strokeWidth={1.8}
                  aria-hidden="true"
                />
              ) : governance?.state ===
                "non-compliant" ? (
                <ShieldAlert
                  size={24}
                  strokeWidth={1.8}
                  aria-hidden="true"
                />
              ) : (
                <TriangleAlert
                  size={24}
                  strokeWidth={1.8}
                  aria-hidden="true"
                />
              )}
            </div>

            <div className="model-governance-panel__posture-copy">
              <span>
                Governance Posture
              </span>

              <strong>
                {governanceLabel(
                  governance?.state,
                )}
              </strong>

            </div>

            <div className="model-governance-panel__posture-status">
              <StatusBadge
                status={
                  governanceStatus(
                    governance?.state,
                  )
                }
                label={
                  governanceLabel(
                    governance?.state,
                  )
                }
                size="sm"
              />

              <StatusBadge
                status={
                  riskStatus(
                    governance?.risk,
                  )
                }
                label={`${riskLabel(
                  governance?.risk,
                )} risk`}
                size="sm"
              />
            </div>
          </div>


          {/* =================================================
              Summary
              ================================================= */}

          <div className="model-governance-panel__summary">
            <div>
              <Gavel
                size={16}
                strokeWidth={1.8}
                aria-hidden="true"
              />

              <span>
                Controls
              </span>

              <strong>
                {loading
                  ? "--"
                  : displayNumber(
                      governance?.totalControls,
                    )}
              </strong>
            </div>

            <div className="model-governance-panel__summary--healthy">
              <CheckCircle2
                size={16}
                strokeWidth={1.8}
                aria-hidden="true"
              />

              <span>
                Satisfied
              </span>

              <strong>
                {loading
                  ? "--"
                  : displayNumber(
                      governance?.satisfiedControls,
                    )}
              </strong>
            </div>

            <div className="model-governance-panel__summary--warning">
              <TriangleAlert
                size={16}
                strokeWidth={1.8}
                aria-hidden="true"
              />

              <span>
                Warnings
              </span>

              <strong>
                {loading
                  ? "--"
                  : displayNumber(
                      governance?.warningControls,
                    )}
              </strong>
            </div>

            <div className="model-governance-panel__summary--critical">
              <XCircle
                size={16}
                strokeWidth={1.8}
                aria-hidden="true"
              />

              <span>
                Failed
              </span>

              <strong>
                {loading
                  ? "--"
                  : displayNumber(
                      governance?.failedControls,
                    )}
              </strong>
            </div>
          </div>


          {/* =================================================
              Governance Requirements
              ================================================= */}

          <div className="model-governance-panel__section">
            <div className="model-governance-panel__section-heading">
              <div>
                <h4>
                  Governance Requirements
                </h4>

                <span>
                  Required model-safety, oversight, evidence, and audit capabilities.
                </span>
              </div>
            </div>

            <div className="model-governance-panel__requirements">
              <div>
                <UserCheck
                  size={15}
                  strokeWidth={1.8}
                  aria-hidden="true"
                />

                <span>
                  Approval
                </span>

                <StatusBadge
                  status={
                    governance?.approvalRequired
                      ? "warning"
                      : "info"
                  }
                  label={
                    governance?.approvalRequired
                      ? "Required"
                      : "Not Required"
                  }
                  size="sm"
                />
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

                <StatusBadge
                  status={
                    featureStatus(
                      governance?.explainabilityRequired,
                      governance?.explainabilityAvailable,
                    )
                  }
                  label={
                    featureLabel(
                      governance?.explainabilityRequired,
                      governance?.explainabilityAvailable,
                    )
                  }
                  size="sm"
                />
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

                <StatusBadge
                  status={
                    featureStatus(
                      governance?.biasAssessmentRequired,
                      governance?.biasAssessmentCompleted,
                    )
                  }
                  label={
                    featureLabel(
                      governance?.biasAssessmentRequired,
                      governance?.biasAssessmentCompleted,
                    )
                  }
                  size="sm"
                />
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

                <StatusBadge
                  status={
                    featureStatus(
                      governance?.humanReviewRequired,
                      governance?.humanReviewConfigured,
                    )
                  }
                  label={
                    featureLabel(
                      governance?.humanReviewRequired,
                      governance?.humanReviewConfigured,
                    )
                  }
                  size="sm"
                />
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

                <StatusBadge
                  status={
                    featureStatus(
                      governance?.auditLoggingRequired,
                      governance?.auditLoggingEnabled,
                    )
                  }
                  label={
                    featureLabel(
                      governance?.auditLoggingRequired,
                      governance?.auditLoggingEnabled,
                    )
                  }
                  size="sm"
                />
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

                <StatusBadge
                  status={
                    featureStatus(
                      governance?.modelCardRequired,
                      governance?.modelCardAvailable,
                    )
                  }
                  label={
                    featureLabel(
                      governance?.modelCardRequired,
                      governance?.modelCardAvailable,
                    )
                  }
                  size="sm"
                />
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

                <StatusBadge
                  status={
                    featureStatus(
                      governance?.dataLineageRequired,
                      governance?.dataLineageAvailable,
                    )
                  }
                  label={
                    featureLabel(
                      governance?.dataLineageRequired,
                      governance?.dataLineageAvailable,
                    )
                  }
                  size="sm"
                />
              </div>
            </div>
          </div>


          {/* =================================================
              Review Schedule
              ================================================= */}

          <div className="model-governance-panel__schedule">
            <div>
              <Clock3
                size={15}
                strokeWidth={1.8}
                aria-hidden="true"
              />

              <div>
                <span>
                  Last Assessment
                </span>

                <strong>
                  {formatTimestamp(
                    governance?.lastAssessmentAt,
                  )}
                </strong>
              </div>
            </div>

            <div>
              <Clock3
                size={15}
                strokeWidth={1.8}
                aria-hidden="true"
              />

              <div>
                <span>
                  Next Review
                </span>

                <strong>
                  {formatTimestamp(
                    governance?.nextReviewAt,
                  )}
                </strong>
              </div>
            </div>

            <div>
              <AlertOctagon
                size={15}
                strokeWidth={1.8}
                aria-hidden="true"
              />

              <div>
                <span>
                  Open Findings
                </span>

                <strong>
                  {displayNumber(
                    governance?.openFindings,
                  )}
                </strong>
              </div>
            </div>

            <div>
              <ShieldAlert
                size={15}
                strokeWidth={1.8}
                aria-hidden="true"
              />

              <div>
                <span>
                  Blocking Findings
                </span>

                <strong>
                  {displayNumber(
                    governance?.blockingFindings,
                  )}
                </strong>
              </div>
            </div>
          </div>


          {/* =================================================
              Policy Controls
              ================================================= */}

          <div className="model-governance-panel__section">
            <div className="model-governance-panel__section-heading">
              <div>
                <h4>
                  Policy Controls
                </h4>

                <span>
                  Current governance controls and supporting evidence.
                </span>
              </div>

              {!loading && (
                <strong>
                  {controls.length}
                </strong>
              )}
            </div>


            {!loading &&
            controls.length === 0 ? (
              <EmptyState
                title="No governance controls"
                description="Approval, evaluation, security, privacy, explainability, bias, audit, documentation, and data controls will appear here when governance policy is connected."
                icon={
                  <Gavel
                    size={24}
                    strokeWidth={1.8}
                  />
                }
                compact
              />
            ) : !loading ? (
              <div className="model-governance-panel__controls">
                {controls.map(
                  (control) => (
                    <div
                      key={control.id}
                      className={[
                        "model-governance-panel__control",
                        `model-governance-panel__control--${control.state ?? "unknown"}`,
                      ].join(" ")}
                    >
                      <div className="model-governance-panel__control-heading">
                        <div>
                          <span>
                            {categoryLabel(
                              control.category,
                            )}
                          </span>

                          <strong>
                            {control.name}
                          </strong>
                        </div>

                        <StatusBadge
                          status={
                            controlStatus(
                              control.state,
                            )
                          }
                          label={
                            controlLabel(
                              control.state,
                            )
                          }
                          size="sm"
                        />
                      </div>

                      {control.description && (
                        <p>
                          {control.description}
                        </p>
                      )}

                      <div className="model-governance-panel__control-meta">
                        <span>
                          Required{" "}
                          <strong>
                            {control.required === true
                              ? "Yes"
                              : control.required === false
                                ? "No"
                                : "Unknown"}
                          </strong>
                        </span>

                        {control.owner && (
                          <span>
                            Owner{" "}
                            <strong>
                              {control.owner}
                            </strong>
                          </span>
                        )}

                        <span>
                          Evaluated{" "}
                          <strong>
                            {formatTimestamp(
                              control.evaluatedAt,
                            )}
                          </strong>
                        </span>
                      </div>

                      {control.evidence && (
                        <div className="model-governance-panel__evidence">
                          <FileCheck2
                            size={13}
                            strokeWidth={1.8}
                            aria-hidden="true"
                          />

                          <span>
                            {control.evidence}
                          </span>
                        </div>
                      )}
                    </div>
                  ),
                )}
              </div>
            ) : null}
          </div>


          {/* =================================================
              Reviews
              ================================================= */}

          <div className="model-governance-panel__section">
            <div className="model-governance-panel__section-heading">
              <div>
                <h4>
                  Reviews and Approvals
                </h4>

                <span>
                  Required governance, operational, safety, and model-owner decisions.
                </span>
              </div>

              {!loading && (
                <strong>
                  <span className="model-governance-panel__sr-only">
                    Pending reviews:{" "}
                  </span>

                  {displayNumber(
                    governance?.pendingReviews,
                  )}
                </strong>
              )}
            </div>


            {!loading &&
            reviews.length === 0 ? (
              <EmptyState
                title="No governance reviews"
                description="Required reviews and approval decisions will appear here when governance workflow is connected."
                icon={
                  <UserCheck
                    size={24}
                    strokeWidth={1.8}
                  />
                }
                compact
              />
            ) : !loading ? (
              <div className="model-governance-panel__reviews">
                {reviews.map(
                  (review) => (
                    <button
                      key={review.id}
                      type="button"
                      className={[
                        "model-governance-panel__review",
                        `model-governance-panel__review--${review.state ?? "unknown"}`,
                      ].join(" ")}
                      aria-label={[
                        review.name,
                        reviewLabel(
                          review.state,
                        ),
                        review.reviewer ??
                          review.reviewerTeam,
                      ]
                        .filter(Boolean)
                        .join(", ")}
                      onClick={() =>
                        onReviewSelect?.(
                          review,
                        )
                      }
                    >
                      <div className="model-governance-panel__review-icon">
                        {review.state ===
                        "approved" ? (
                          <CheckCircle2
                            size={16}
                            strokeWidth={1.8}
                            aria-hidden="true"
                          />
                        ) : review.state ===
                            "rejected" ||
                          review.state ===
                            "expired" ? (
                          <XCircle
                            size={16}
                            strokeWidth={1.8}
                            aria-hidden="true"
                          />
                        ) : (
                          <Clock3
                            size={16}
                            strokeWidth={1.8}
                            aria-hidden="true"
                          />
                        )}
                      </div>

                      <div className="model-governance-panel__review-copy">
                        <div className="model-governance-panel__review-heading">
                          <div>
                            <strong>
                              {review.name}
                            </strong>

                            <span>
                              {review.required
                                ? "Required review"
                                : "Review"}
                            </span>
                          </div>

                          <StatusBadge
                            status={
                              reviewStatus(
                                review.state,
                              )
                            }
                            label={
                              reviewLabel(
                                review.state,
                              )
                            }
                            size="sm"
                          />
                        </div>

                        <div className="model-governance-panel__review-meta">
                          <span>
                            Reviewer{" "}
                            <strong>
                              {review.reviewer ??
                                review.reviewerTeam ??
                                "--"}
                            </strong>
                          </span>

                          <span>
                            Requested{" "}
                            <strong>
                              {formatTimestamp(
                                review.requestedAt,
                              )}
                            </strong>
                          </span>

                          <span>
                            Decision{" "}
                            <strong>
                              {formatTimestamp(
                                review.decidedAt,
                              )}
                            </strong>
                          </span>
                        </div>

                        {review.decision && (
                          <p>
                            {review.decision}
                          </p>
                        )}
                      </div>
                    </button>
                  ),
                )}
              </div>
            ) : null}
          </div>


          {/* =================================================
              Findings
              ================================================= */}

          <div className="model-governance-panel__section">
            <div className="model-governance-panel__section-heading">
              <div>
                <h4>
                  Governance Findings
                </h4>

                <span>
                  Open compliance, safety, policy, documentation, or oversight findings.
                </span>
              </div>

              {!loading && (
                <strong
                  role="status"
                  aria-live="polite"
                  aria-atomic="true"
                >
                  <span className="model-governance-panel__sr-only">
                    Governance findings:{" "}
                  </span>

                  {findings.length}
                </strong>
              )}
            </div>


            {loading ? (
              <div className="model-governance-panel__findings">
                {Array.from({
                  length: 4,
                }).map((_, index) => (
                  <GovernanceSkeleton
                    key={index}
                  />
                ))}
              </div>
            ) : findings.length === 0 ? (
              governance ? (
                <div className="model-governance-panel__clear">
                  <CheckCircle2
                    size={20}
                    strokeWidth={1.8}
                    aria-hidden="true"
                  />

                  <div>
                    <strong>
                      No governance findings
                    </strong>

                    <span>
                      No open governance findings are currently reported for this model.
                    </span>
                  </div>
                </div>
              ) : (
                <EmptyState
                  title="Governance data unavailable"
                  description="Policy controls, reviews, evidence, and findings will appear here when model governance data is connected."
                  icon={
                    <Gavel
                      size={25}
                      strokeWidth={1.8}
                    />
                  }
                  compact
                />
              )
            ) : (
              <div className="model-governance-panel__findings">
                {findings.map(
                  (finding) => (
                    <button
                      key={finding.id}
                      type="button"
                      className={[
                        "model-governance-panel__finding",
                        `model-governance-panel__finding--${finding.severity}`,
                      ].join(" ")}
                      onClick={() =>
                        onFindingSelect?.(
                          finding,
                        )
                      }
                      aria-label={[
                        finding.title,
                        `${severityLabel(
                          finding.severity,
                        )} severity`,
                        finding.state ??
                          "unknown state",
                      ].join(", ")}
                    >
                      <div className="model-governance-panel__finding-icon">
                        {finding.severity ===
                          "critical" ||
                        finding.severity ===
                          "high" ? (
                          <AlertOctagon
                            size={16}
                            strokeWidth={1.8}
                            aria-hidden="true"
                          />
                        ) : finding.severity ===
                          "medium" ? (
                          <TriangleAlert
                            size={16}
                            strokeWidth={1.8}
                            aria-hidden="true"
                          />
                        ) : (
                          <ShieldAlert
                            size={16}
                            strokeWidth={1.8}
                            aria-hidden="true"
                          />
                        )}
                      </div>

                      <div className="model-governance-panel__finding-copy">
                        <div className="model-governance-panel__finding-heading">
                          <div>
                            <strong>
                              {finding.title}
                            </strong>

                            <span>
                              {finding.state ??
                                "unknown"}
                            </span>
                          </div>

                          <StatusBadge
                            status={
                              severityStatus(
                                finding.severity,
                              )
                            }
                            label={
                              severityLabel(
                                finding.severity,
                              )
                            }
                            size="sm"
                            showDot
                          />
                        </div>

                        {finding.description && (
                          <p>
                            {finding.description}
                          </p>
                        )}

                        <div className="model-governance-panel__finding-meta">
                          {finding.owner && (
                            <span>
                              Owner{" "}
                              <strong>
                                {finding.owner}
                              </strong>
                            </span>
                          )}

                          {finding.controlId && (
                            <span>
                              Control{" "}
                              <strong>
                                {finding.controlId}
                              </strong>
                            </span>
                          )}

                          <span>
                            Created{" "}
                            <strong>
                              {formatTimestamp(
                                finding.createdAt,
                              )}
                            </strong>
                          </span>

                          <span>
                            Due{" "}
                            <strong>
                              {formatTimestamp(
                                finding.dueAt,
                              )}
                            </strong>
                          </span>
                        </div>

                        {finding.recommendation && (
                          <div className="model-governance-panel__recommendation">
                            <strong>
                              Recommendation
                            </strong>

                            <span>
                              {finding.recommendation}
                            </span>
                          </div>
                        )}
                      </div>
                    </button>
                  ),
                )}
              </div>
            )}
          </div>


          {/* =================================================
              Enforcement Notice
              ================================================= */}

          {governance && (
            <div className="model-governance-panel__notice">
              <ShieldCheck
                size={16}
                strokeWidth={1.8}
                aria-hidden="true"
              />

              <div>
                <strong>
                  Governance authority must be enforced server-side
                </strong>

                <span>
                  Deployment and production inference should revalidate the exact model version, current risk classification, required controls, evaluation evidence, approvals, human-review policy, unresolved blocking findings, and audit requirements. This panel reports governance posture but must not grant execution authority.
                </span>
              </div>
            </div>
          )}

        </div>
      </CardContent>
    </Card>
  );
}


export default ModelGovernancePanel;
