import {
  CheckCircle2,
  Clock3,
  RefreshCw,
  Server,
  ShieldCheck,
  Timer,
  TriangleAlert,
  UserRound,
  Wrench,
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

import ApprovalQueue from "@/features/remediation/approvals/components/ApprovalQueue";

import type {
  ApprovalRisk,
  RemediationApproval,
} from "@/features/remediation/approvals/components/ApprovalQueue";

import RemediationNavigation from "@/features/remediation/components/RemediationNavigation";

import type {
  OperationalStatus,
} from "@/components/ui/StatusBadge";

import "./ApprovalsPage.css";


/* =========================================================
   OSHA Console
   Remediation Approvals
   ========================================================= */


/*
 * Approval records remain empty until the remediation
 * authorization API is connected.
 *
 * Approve and reject actions are intentionally disabled
 * until server-side authorization, policy evaluation,
 * reason capture, concurrency control, and audit logging
 * are available.
 */
const APPROVALS:
  RemediationApproval[] = [];


/* =========================================================
   Scope Options
   ========================================================= */

const ENVIRONMENT_OPTIONS = [
  {
    value: "all",
    label: "All environments",
  },
];


const OWNER_OPTIONS = [
  {
    value: "all",
    label: "All owners",
  },
];


const POLICY_OPTIONS = [
  {
    value: "all",
    label: "All policies",
  },
];


const REVIEWER_OPTIONS = [
  {
    value: "all",
    label: "All reviewers",
  },
];


/* =========================================================
   Helpers
   ========================================================= */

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
  state?: RemediationApproval["state"],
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
  mode?: RemediationApproval["mode"],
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


/* =========================================================
   ApprovalsPage
   ========================================================= */

export function ApprovalsPage() {
  const [
    environmentFilter,
    setEnvironmentFilter,
  ] = useState("all");

  const [
    ownerFilter,
    setOwnerFilter,
  ] = useState("all");

  const [
    policyFilter,
    setPolicyFilter,
  ] = useState("all");

  const [
    reviewerFilter,
    setReviewerFilter,
  ] = useState("all");

  const [
    selectedApproval,
    setSelectedApproval,
  ] = useState<RemediationApproval | null>(
    null,
  );


  /* -------------------------------------------------------
     Queue Summary
     ------------------------------------------------------- */

  const summary =
    useMemo(() => {
      return APPROVALS.reduce(
        (
          result,
          approval,
        ) => {
          result.total += 1;

          if (
            approval.state ===
            "pending"
          ) {
            result.pending += 1;
          }

          if (
            approval.state ===
            "reviewing"
          ) {
            result.reviewing += 1;
          }

          if (
            approval.risk ===
              "critical" ||
            approval.risk ===
              "high"
          ) {
            result.highRisk += 1;
          }

          if (
            approval.state ===
            "expired"
          ) {
            result.expired += 1;
          }

          return result;
        },
        {
          total: 0,
          pending: 0,
          reviewing: 0,
          highRisk: 0,
          expired: 0,
        },
      );
    }, []);


  return (
    <ContentArea
      size="wide"
      className="approvals-page"
    >

      {/* ===================================================
          Header
          =================================================== */}

      <PageHeader
        eyebrow="Remediation"
        title="Approvals"
        description="Review remediation authorization requests, operational risk, policy context, affected resources, rollback readiness, and approval expiry."
        status={
          <div className="approvals-page__header-status">
            <StatusBadge
              status="unknown"
              label="Awaiting data"
              size="sm"
            />

            <span>
              Last request --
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


      {/* ===================================================
          Navigation
          =================================================== */}

      <RemediationNavigation />


      {/* ===================================================
          Scope
          =================================================== */}

      <div className="approvals-page__scope">
        <Select
          label="Environment"
          value={
            environmentFilter
          }
          onChange={(event) =>
            setEnvironmentFilter(
              event.target.value,
            )
          }
          options={
            ENVIRONMENT_OPTIONS
          }
          selectSize="sm"
        />

        <Select
          label="Owner"
          value={ownerFilter}
          onChange={(event) =>
            setOwnerFilter(
              event.target.value,
            )
          }
          options={OWNER_OPTIONS}
          selectSize="sm"
        />

        <Select
          label="Policy"
          value={policyFilter}
          onChange={(event) =>
            setPolicyFilter(
              event.target.value,
            )
          }
          options={POLICY_OPTIONS}
          selectSize="sm"
        />

        <Select
          label="Reviewer"
          value={reviewerFilter}
          onChange={(event) =>
            setReviewerFilter(
              event.target.value,
            )
          }
          options={
            REVIEWER_OPTIONS
          }
          selectSize="sm"
        />

        <div className="approvals-page__scope-count">
          <ShieldCheck
            size={14}
            strokeWidth={1.8}
            aria-hidden="true"
          />

          <span>
            Requests
          </span>

          <strong>
            {APPROVALS.length === 0
              ? "--"
              : summary.total}
          </strong>
        </div>
      </div>


      {/* ===================================================
          Approval Summary
          =================================================== */}

      <ContentSection
        title="Approval Summary"
        description="Current authorization workload and remediation risk."
      >
        <ContentGrid columns={4}>
          <StatusCard
            title="Pending"
            value={
              APPROVALS.length === 0
                ? "--"
                : summary.pending
            }
            label="Awaiting authorization"
            icon={
              <Clock3
                size={16}
                strokeWidth={1.8}
              />
            }
            status="unknown"
            statusLabel="No data"
          />

          <StatusCard
            title="Reviewing"
            value={
              APPROVALS.length === 0
                ? "--"
                : summary.reviewing
            }
            label="Under operator review"
            icon={
              <UserRound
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
              APPROVALS.length === 0
                ? "--"
                : summary.highRisk
            }
            label="Critical or high risk"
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
            title="Expired"
            value={
              APPROVALS.length === 0
                ? "--"
                : summary.expired
            }
            label="Authorization window expired"
            icon={
              <Timer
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
          Approval Queue
          =================================================== */}

      <ContentSection
        title="Approval Queue"
        description="Review remediation requests requiring authorization or policy validation."
      >
        <ApprovalQueue
          approvals={APPROVALS}
          onApprovalSelect={
            setSelectedApproval
          }
        />
      </ContentSection>


      {/* ===================================================
          Queue Coverage + Policy State
          =================================================== */}

      <ContentSection>
        <ContentGrid columns={12}>

          <Card className="content-span-7">
            <CardHeader
              title="Queue Coverage"
              description="Operational scope represented in the current approval queue."
              icon={
                <Server
                  size={16}
                  strokeWidth={1.8}
                />
              }
            />

            <CardContent>
              <div className="approvals-page__coverage">
                <div>
                  <span>
                    Recommendations
                  </span>

                  <strong>
                    --
                  </strong>
                </div>

                <div>
                  <span>
                    Incidents
                  </span>

                  <strong>
                    --
                  </strong>
                </div>

                <div>
                  <span>
                    Resources
                  </span>

                  <strong>
                    --
                  </strong>
                </div>

                <div>
                  <span>
                    Environments
                  </span>

                  <strong>
                    --
                  </strong>
                </div>

                <div>
                  <span>
                    Owner Teams
                  </span>

                  <strong>
                    --
                  </strong>
                </div>

                <div>
                  <span>
                    Reviewers
                  </span>

                  <strong>
                    --
                  </strong>
                </div>
              </div>
            </CardContent>
          </Card>


          <Card className="content-span-5">
            <CardHeader
              title="Authorization State"
              description="Authorization policy and approval-service status."
              icon={
                <ShieldCheck
                  size={16}
                  strokeWidth={1.8}
                />
              }
            />

            <CardContent>
              <div className="approvals-page__authorization">
                <div>
                  <span>
                    Active Policies
                  </span>

                  <strong>
                    --
                  </strong>
                </div>

                <div>
                  <span>
                    Policy Evaluations
                  </span>

                  <strong>
                    --
                  </strong>
                </div>

                <div>
                  <span>
                    Last Evaluation
                  </span>

                  <strong>
                    --
                  </strong>
                </div>

                <div>
                  <span>
                    Service Status
                  </span>

                  <StatusBadge
                    status="unknown"
                    label="Unknown"
                    size="sm"
                  />
                </div>
              </div>
            </CardContent>
          </Card>

        </ContentGrid>
      </ContentSection>


      {/* ===================================================
          Decision Activity
          =================================================== */}

      <ContentSection
        title="Approval Activity"
        description="Recent approval assignments, reviews, authorizations, rejections, expirations, and cancellations."
      >
        <EmptyState
          title="No approval activity"
          description="Remediation authorization activity will appear here when approval workflow data is connected."
          icon={
            <ShieldCheck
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
          selectedApproval !== null
        }
        title={
          selectedApproval?.recommendationTitle ??
          "Remediation Approval"
        }
        description={
          selectedApproval?.description
        }
        eyebrow={
          selectedApproval?.id ??
          "Approval Request"
        }
        status={
          selectedApproval ? (
            <StatusBadge
              status={
                selectedApproval.status ??
                riskStatus(
                  selectedApproval.risk,
                )
              }
              label={
                riskLabel(
                  selectedApproval.risk,
                )
              }
              size="sm"
            />
          ) : undefined
        }
        size="lg"
        onClose={() =>
          setSelectedApproval(null)
        }
        footer={
          selectedApproval ? (
            <div className="approvals-page__drawer-actions">
              <Button
                variant="secondary"
                size="sm"
                disabled
                leftIcon={
                  <XCircle
                    size={15}
                    strokeWidth={1.8}
                  />
                }
              >
                Reject
              </Button>

              <Button
                variant="primary"
                size="sm"
                disabled
                leftIcon={
                  <CheckCircle2
                    size={15}
                    strokeWidth={1.8}
                  />
                }
              >
                Approve
              </Button>
            </div>
          ) : undefined
        }
      >
        {selectedApproval && (
          <div className="approvals-page__detail">

            {/* ---------------------------------------------
                Summary
                --------------------------------------------- */}

            <div className="approvals-page__detail-summary">
              <div>
                <span>
                  State
                </span>

                <strong>
                  {stateLabel(
                    selectedApproval.state,
                  )}
                </strong>
              </div>

              <div>
                <span>
                  Confidence
                </span>

                <strong>
                  {formatPercent(
                    selectedApproval.confidence,
                  )}
                </strong>
              </div>

              <div>
                <span>
                  Expires
                </span>

                <strong>
                  {formatTimestamp(
                    selectedApproval.expiresAt,
                  )}
                </strong>
              </div>
            </div>


            {/* ---------------------------------------------
                Request
                --------------------------------------------- */}

            <div className="detail-drawer__section">
              <h3 className="detail-drawer__section-title">
                Approval Request
              </h3>

              <div className="detail-drawer__field">
                <span className="detail-drawer__field-label">
                  Recommendation ID
                </span>

                <span className="detail-drawer__field-value monospace">
                  {selectedApproval.recommendationId}
                </span>
              </div>

              <div className="detail-drawer__field">
                <span className="detail-drawer__field-label">
                  Incident
                </span>

                <span className="detail-drawer__field-value monospace">
                  {selectedApproval.incidentId ??
                    "--"}
                </span>
              </div>

              <div className="detail-drawer__field">
                <span className="detail-drawer__field-label">
                  Mode
                </span>

                <span className="detail-drawer__field-value">
                  {modeLabel(
                    selectedApproval.mode,
                  )}
                </span>
              </div>

              <div className="detail-drawer__field">
                <span className="detail-drawer__field-label">
                  Requested
                </span>

                <span className="detail-drawer__field-value monospace">
                  {formatTimestamp(
                    selectedApproval.requestedAt,
                  )}
                </span>
              </div>

              <div className="detail-drawer__field">
                <span className="detail-drawer__field-label">
                  Requested By
                </span>

                <span className="detail-drawer__field-value">
                  {selectedApproval.requestedBy ??
                    "--"}
                </span>
              </div>

              <div className="detail-drawer__field">
                <span className="detail-drawer__field-label">
                  Reviewed
                </span>

                <span className="detail-drawer__field-value monospace">
                  {formatTimestamp(
                    selectedApproval.reviewedAt,
                  )}
                </span>
              </div>
            </div>


            {/* ---------------------------------------------
                Resource
                --------------------------------------------- */}

            <div className="detail-drawer__section">
              <h3 className="detail-drawer__section-title">
                Target Resource
              </h3>

              <div className="approvals-page__resource">
                <div className="approvals-page__resource-icon">
                  <Server
                    size={18}
                    strokeWidth={1.8}
                    aria-hidden="true"
                  />
                </div>

                <div>
                  <strong>
                    {selectedApproval.resourceName ??
                      selectedApproval.resourceId ??
                      "Unknown resource"}
                  </strong>

                  <span>
                    {selectedApproval.resourceType ??
                      "Resource"}
                  </span>

                  <small>
                    {selectedApproval.environment ??
                      "--"}
                  </small>
                </div>
              </div>
            </div>


            {/* ---------------------------------------------
                Authorization
                --------------------------------------------- */}

            <div className="detail-drawer__section">
              <h3 className="detail-drawer__section-title">
                Authorization
              </h3>

              <div className="approvals-page__authorization-detail">
                <div>
                  <UserRound
                    size={15}
                    strokeWidth={1.8}
                    aria-hidden="true"
                  />

                  <span>
                    Reviewer
                  </span>

                  <strong>
                    {selectedApproval.reviewer ??
                      "Unassigned"}
                  </strong>
                </div>

                <div>
                  <ShieldCheck
                    size={15}
                    strokeWidth={1.8}
                    aria-hidden="true"
                  />

                  <span>
                    Policy
                  </span>

                  <strong>
                    {selectedApproval.policy ??
                      "--"}
                  </strong>
                </div>

                <div>
                  <Wrench
                    size={15}
                    strokeWidth={1.8}
                    aria-hidden="true"
                  />

                  <span>
                    Affected Resources
                  </span>

                  <strong>
                    {formatNumber(
                      selectedApproval.affectedResources,
                    )}
                  </strong>
                </div>

                <div>
                  <Clock3
                    size={15}
                    strokeWidth={1.8}
                    aria-hidden="true"
                  />

                  <span>
                    Estimated Duration
                  </span>

                  <strong>
                    {selectedApproval.estimatedDuration ??
                      "--"}
                  </strong>
                </div>
              </div>
            </div>


            {/* ---------------------------------------------
                Safety
                --------------------------------------------- */}

            <div className="detail-drawer__section">
              <h3 className="detail-drawer__section-title">
                Safety Controls
              </h3>

              <div className="approvals-page__safety">
                <div>
                  <span>
                    Rollback
                  </span>

                  <strong>
                    {selectedApproval.rollbackAvailable
                      ? "Available"
                      : "Unavailable"}
                  </strong>
                </div>

                <div>
                  <span>
                    Decision Reason
                  </span>

                  <strong>
                    {selectedApproval.reasonRequired
                      ? "Required"
                      : "Optional"}
                  </strong>
                </div>

                <div>
                  <span>
                    Owner Team
                  </span>

                  <strong>
                    {selectedApproval.ownerTeam ??
                      "--"}
                  </strong>
                </div>

                <div>
                  <span>
                    Approval Mode
                  </span>

                  <strong>
                    {modeLabel(
                      selectedApproval.mode,
                    )}
                  </strong>
                </div>
              </div>
            </div>


            {/* ---------------------------------------------
                Warning
                --------------------------------------------- */}

            <div className="approvals-page__warning">
              <TriangleAlert
                size={17}
                strokeWidth={1.8}
                aria-hidden="true"
              />

              <div>
                <strong>
                  Authorization changes execution eligibility
                </strong>

                <span>
                  Before approving, verify the target scope, incident context, active policy, expected impact, rollback path, current resource state, and authorization expiry.
                </span>
              </div>
            </div>


            {/* ---------------------------------------------
                Metadata
                --------------------------------------------- */}

            {selectedApproval.metadata &&
              Object.keys(
                selectedApproval.metadata,
              ).length > 0 && (
              <div className="detail-drawer__section">
                <h3 className="detail-drawer__section-title">
                  Metadata
                </h3>

                {Object.entries(
                  selectedApproval.metadata,
                ).map(
                  ([
                    key,
                    value,
                  ]) => (
                    <div
                      key={key}
                      className="detail-drawer__field"
                    >
                      <span className="detail-drawer__field-label">
                        {key}
                      </span>

                      <span className="detail-drawer__field-value monospace">
                        {value === null
                          ? "null"
                          : String(
                              value,
                            )}
                      </span>
                    </div>
                  ),
                )}
              </div>
            )}

          </div>
        )}
      </DetailDrawer>

    </ContentArea>
  );
}


export default ApprovalsPage;
