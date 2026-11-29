import {
  Activity,
  CheckCircle2,
  CircleX,
  Clock3,
  History,
  RefreshCw,
  RotateCcw,
  Server,
  ShieldCheck,
  UserRound,
  Wrench,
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

import RemediationNavigation from "@/features/remediation/components/RemediationNavigation";

import RemediationHistory from "@/features/remediation/history/components/RemediationHistory";

import type {
  RemediationHistoryRecord,
  RemediationHistoryRisk,
} from "@/features/remediation/history/components/RemediationHistory";

import type {
  OperationalStatus,
} from "@/components/ui/StatusBadge";

import "./RemediationHistoryPage.css";


/* =========================================================
   OSHA Console
   Remediation History Page
   ========================================================= */


/*
 * History records remain empty until OSHA's remediation
 * persistence and audit APIs are connected.
 */
const HISTORY_RECORDS:
  RemediationHistoryRecord[] = [];


/* =========================================================
   Scope Options
   ========================================================= */

const ENVIRONMENT_OPTIONS = [
  {
    value: "all",
    label: "All environments",
  },
];


const RESOURCE_OPTIONS = [
  {
    value: "all",
    label: "All resources",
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


/* =========================================================
   Helpers
   ========================================================= */

function riskStatus(
  risk?: RemediationHistoryRisk,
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
  risk?: RemediationHistoryRisk,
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


function outcomeLabel(
  outcome?: RemediationHistoryRecord["outcome"],
): string {
  switch (outcome) {
    case "succeeded":
      return "Succeeded";

    case "failed":
      return "Failed";

    case "rolled-back":
      return "Rolled Back";

    case "cancelled":
      return "Cancelled";

    case "expired":
      return "Expired";

    case "rejected":
      return "Rejected";

    default:
      return "Unknown";
  }
}


function verificationLabel(
  verification?: RemediationHistoryRecord["verification"],
): string {
  switch (verification) {
    case "passed":
      return "Passed";

    case "failed":
      return "Failed";

    case "skipped":
      return "Skipped";

    default:
      return "Unknown";
  }
}


function triggerLabel(
  trigger?: RemediationHistoryRecord["trigger"],
): string {
  switch (trigger) {
    case "manual":
      return "Manual";

    case "approved":
      return "Approved";

    case "policy":
      return "Policy";

    case "automatic":
      return "Automatic";

    case "self-healing":
      return "Self-Healing";

    default:
      return "Unknown";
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
      second: "2-digit",
    },
  ).format(date);
}


/* =========================================================
   RemediationHistoryPage
   ========================================================= */

export function RemediationHistoryPage() {
  const [
    environmentFilter,
    setEnvironmentFilter,
  ] = useState("all");

  const [
    resourceFilter,
    setResourceFilter,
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
    selectedRecord,
    setSelectedRecord,
  ] = useState<RemediationHistoryRecord | null>(
    null,
  );


  /* -------------------------------------------------------
     Summary
     ------------------------------------------------------- */

  const summary =
    useMemo(() => {
      return HISTORY_RECORDS.reduce(
        (
          result,
          record,
        ) => {
          result.total += 1;

          if (
            record.outcome ===
            "succeeded"
          ) {
            result.succeeded += 1;
          }

          if (
            record.outcome ===
            "failed"
          ) {
            result.failed += 1;
          }

          if (
            record.rollbackPerformed ||
            record.outcome ===
              "rolled-back"
          ) {
            result.rolledBack += 1;
          }

          if (
            record.verification ===
            "passed"
          ) {
            result.verified += 1;
          }

          return result;
        },
        {
          total: 0,
          succeeded: 0,
          failed: 0,
          rolledBack: 0,
          verified: 0,
        },
      );
    }, []);


  return (
    <ContentArea
      size="wide"
      className="remediation-history-page"
    >

      {/* ===================================================
          Header
          =================================================== */}

      <PageHeader
        eyebrow="Remediation"
        title="History"
        description="Review completed remediation activity, execution outcomes, verification results, rollback events, policies, actors, and affected infrastructure."
        status={
          <div className="remediation-history-page__header-status">
            <StatusBadge
              status="unknown"
              label="Awaiting data"
              size="sm"
            />

            <span>
              Last remediation --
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

      <div className="remediation-history-page__scope">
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
          label="Resource"
          value={resourceFilter}
          onChange={(event) =>
            setResourceFilter(
              event.target.value,
            )
          }
          options={RESOURCE_OPTIONS}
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

        <div className="remediation-history-page__scope-count">
          <History
            size={14}
            strokeWidth={1.8}
            aria-hidden="true"
          />

          <span>
            Records
          </span>

          <strong>
            {HISTORY_RECORDS.length ===
            0
              ? "--"
              : summary.total}
          </strong>
        </div>
      </div>


      {/* ===================================================
          History Summary
          =================================================== */}

      <ContentSection
        title="Remediation Summary"
        description="Historical remediation outcomes and post-action verification."
      >
        <ContentGrid columns={4}>
          <StatusCard
            title="Succeeded"
            value={
              HISTORY_RECORDS.length ===
              0
                ? "--"
                : summary.succeeded
            }
            label="Successful remediations"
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
            title="Failed"
            value={
              HISTORY_RECORDS.length ===
              0
                ? "--"
                : summary.failed
            }
            label="Failed remediations"
            icon={
              <CircleX
                size={16}
                strokeWidth={1.8}
              />
            }
            status="unknown"
            statusLabel="No data"
          />

          <StatusCard
            title="Rolled Back"
            value={
              HISTORY_RECORDS.length ===
              0
                ? "--"
                : summary.rolledBack
            }
            label="Rollback performed"
            icon={
              <RotateCcw
                size={16}
                strokeWidth={1.8}
              />
            }
            status="unknown"
            statusLabel="No data"
          />

          <StatusCard
            title="Verified"
            value={
              HISTORY_RECORDS.length ===
              0
                ? "--"
                : summary.verified
            }
            label="Verification passed"
            icon={
              <ShieldCheck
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
          History Explorer
          =================================================== */}

      <ContentSection
        title="Remediation Records"
        description="Search completed remediation workflow and execution history."
      >
        <RemediationHistory
          records={
            HISTORY_RECORDS
          }
          onRecordSelect={
            setSelectedRecord
          }
        />
      </ContentSection>


      {/* ===================================================
          Outcome Coverage
          =================================================== */}

      <ContentSection>
        <ContentGrid columns={12}>
          <Card className="content-span-7">
            <CardHeader
              title="Historical Coverage"
              description="Operational entities represented in remediation history."
              icon={
                <Activity
                  size={16}
                  strokeWidth={1.8}
                />
              }
            />

            <CardContent>
              <div className="remediation-history-page__coverage">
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
                    Approvals
                  </span>

                  <strong>
                    --
                  </strong>
                </div>

                <div>
                  <span>
                    Executions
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
                    Policies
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
              title="Outcome Distribution"
              description="Historical remediation terminal states."
              icon={
                <CheckCircle2
                  size={16}
                  strokeWidth={1.8}
                />
              }
            />

            <CardContent>
              <div className="remediation-history-page__outcomes">
                <div>
                  <span>
                    Succeeded
                  </span>

                  <strong>
                    --
                  </strong>
                </div>

                <div>
                  <span>
                    Failed
                  </span>

                  <strong>
                    --
                  </strong>
                </div>

                <div>
                  <span>
                    Rolled Back
                  </span>

                  <strong>
                    --
                  </strong>
                </div>

                <div>
                  <span>
                    Cancelled
                  </span>

                  <strong>
                    --
                  </strong>
                </div>
              </div>
            </CardContent>
          </Card>
        </ContentGrid>
      </ContentSection>


      {/* ===================================================
          Performance
          =================================================== */}

      <ContentSection>
        <ContentGrid columns={12}>
          <Card className="content-span-5">
            <CardHeader
              title="Verification Outcomes"
              description="Post-remediation verification history."
              icon={
                <ShieldCheck
                  size={16}
                  strokeWidth={1.8}
                />
              }
            />

            <CardContent>
              <div className="remediation-history-page__verification">
                <div>
                  <span>
                    Passed
                  </span>

                  <strong>
                    --
                  </strong>
                </div>

                <div>
                  <span>
                    Failed
                  </span>

                  <strong>
                    --
                  </strong>
                </div>

                <div>
                  <span>
                    Skipped
                  </span>

                  <strong>
                    --
                  </strong>
                </div>

                <div>
                  <span>
                    Unknown
                  </span>

                  <strong>
                    --
                  </strong>
                </div>
              </div>
            </CardContent>
          </Card>


          <Card className="content-span-7">
            <CardHeader
              title="Historical Performance"
              description="Execution duration, rollback frequency, and remediation effectiveness."
              icon={
                <Clock3
                  size={16}
                  strokeWidth={1.8}
                />
              }
            />

            <CardContent>
              <div className="remediation-history-page__performance">
                <div>
                  <span>
                    Mean Execution Time
                  </span>

                  <strong>
                    --
                  </strong>
                </div>

                <div>
                  <span>
                    Rollback Rate
                  </span>

                  <strong>
                    --
                  </strong>
                </div>

                <div>
                  <span>
                    Verification Pass Rate
                  </span>

                  <strong>
                    --
                  </strong>
                </div>

                <div>
                  <span>
                    Latest Remediation
                  </span>

                  <strong>
                    --
                  </strong>
                </div>
              </div>
            </CardContent>
          </Card>
        </ContentGrid>
      </ContentSection>


      {/* ===================================================
          Audit Activity
          =================================================== */}

      <ContentSection
        title="Audit Activity"
        description="Historical remediation decision, execution, verification, and rollback audit activity."
      >
        <EmptyState
          title="No remediation audit activity"
          description="Audit-aligned remediation activity will appear here when historical workflow data is connected."
          icon={
            <History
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
          selectedRecord !== null
        }
        title={
          selectedRecord?.recommendationTitle ??
          "Remediation History"
        }
        description={
          selectedRecord?.description
        }
        eyebrow={
          selectedRecord?.id ??
          "History Record"
        }
        status={
          selectedRecord ? (
            <StatusBadge
              status={
                selectedRecord.status ??
                riskStatus(
                  selectedRecord.risk,
                )
              }
              label={
                riskLabel(
                  selectedRecord.risk,
                )
              }
              size="sm"
            />
          ) : undefined
        }
        size="lg"
        onClose={() =>
          setSelectedRecord(null)
        }
      >
        {selectedRecord && (
          <div className="remediation-history-page__detail">

            {/* ---------------------------------------------
                Summary
                --------------------------------------------- */}

            <div className="remediation-history-page__detail-summary">
              <div>
                <span>
                  Outcome
                </span>

                <strong>
                  {outcomeLabel(
                    selectedRecord.outcome,
                  )}
                </strong>
              </div>

              <div>
                <span>
                  Verification
                </span>

                <strong>
                  {verificationLabel(
                    selectedRecord.verification,
                  )}
                </strong>
              </div>

              <div>
                <span>
                  Duration
                </span>

                <strong>
                  {selectedRecord.duration ??
                    "--"}
                </strong>
              </div>
            </div>


            {/* ---------------------------------------------
                Workflow Identity
                --------------------------------------------- */}

            <div className="detail-drawer__section">
              <h3 className="detail-drawer__section-title">
                Workflow
              </h3>

              <div className="detail-drawer__field">
                <span className="detail-drawer__field-label">
                  History ID
                </span>

                <span className="detail-drawer__field-value monospace">
                  {selectedRecord.id}
                </span>
              </div>

              <div className="detail-drawer__field">
                <span className="detail-drawer__field-label">
                  Recommendation
                </span>

                <span className="detail-drawer__field-value monospace">
                  {selectedRecord.recommendationId ??
                    "--"}
                </span>
              </div>

              <div className="detail-drawer__field">
                <span className="detail-drawer__field-label">
                  Approval
                </span>

                <span className="detail-drawer__field-value monospace">
                  {selectedRecord.approvalId ??
                    "--"}
                </span>
              </div>

              <div className="detail-drawer__field">
                <span className="detail-drawer__field-label">
                  Execution
                </span>

                <span className="detail-drawer__field-value monospace">
                  {selectedRecord.executionId ??
                    "--"}
                </span>
              </div>

              <div className="detail-drawer__field">
                <span className="detail-drawer__field-label">
                  Incident
                </span>

                <span className="detail-drawer__field-value monospace">
                  {selectedRecord.incidentId ??
                    "--"}
                </span>
              </div>
            </div>


            {/* ---------------------------------------------
                Target Resource
                --------------------------------------------- */}

            <div className="detail-drawer__section">
              <h3 className="detail-drawer__section-title">
                Target Resource
              </h3>

              <div className="remediation-history-page__resource">
                <div className="remediation-history-page__resource-icon">
                  <Server
                    size={18}
                    strokeWidth={1.8}
                    aria-hidden="true"
                  />
                </div>

                <div>
                  <strong>
                    {selectedRecord.resourceName ??
                      selectedRecord.resourceId ??
                      "Unknown resource"}
                  </strong>

                  <span>
                    {selectedRecord.resourceType ??
                      "Resource"}
                  </span>

                  <small>
                    {selectedRecord.environment ??
                      "--"}
                  </small>
                </div>
              </div>
            </div>


            {/* ---------------------------------------------
                Execution Context
                --------------------------------------------- */}

            <div className="detail-drawer__section">
              <h3 className="detail-drawer__section-title">
                Execution Context
              </h3>

              <div className="remediation-history-page__context-grid">
                <div>
                  <UserRound
                    size={15}
                    strokeWidth={1.8}
                    aria-hidden="true"
                  />

                  <span>
                    Actor
                  </span>

                  <strong>
                    {selectedRecord.actor ??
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
                    Executor
                  </span>

                  <strong>
                    {selectedRecord.executor ??
                      "--"}
                  </strong>
                </div>

                <div>
                  <Activity
                    size={15}
                    strokeWidth={1.8}
                    aria-hidden="true"
                  />

                  <span>
                    Trigger
                  </span>

                  <strong>
                    {triggerLabel(
                      selectedRecord.trigger,
                    )}
                  </strong>
                </div>

                <div>
                  <Server
                    size={15}
                    strokeWidth={1.8}
                    aria-hidden="true"
                  />

                  <span>
                    Affected Resources
                  </span>

                  <strong>
                    {formatNumber(
                      selectedRecord.affectedResources,
                    )}
                  </strong>
                </div>
              </div>
            </div>


            {/* ---------------------------------------------
                Timing
                --------------------------------------------- */}

            <div className="detail-drawer__section">
              <h3 className="detail-drawer__section-title">
                Timing
              </h3>

              <div className="remediation-history-page__timing">
                <div>
                  <span>
                    Started
                  </span>

                  <strong>
                    {formatTimestamp(
                      selectedRecord.startedAt,
                    )}
                  </strong>
                </div>

                <div>
                  <span>
                    Completed
                  </span>

                  <strong>
                    {formatTimestamp(
                      selectedRecord.completedAt,
                    )}
                  </strong>
                </div>

                <div>
                  <span>
                    Duration
                  </span>

                  <strong>
                    {selectedRecord.duration ??
                      "--"}
                  </strong>
                </div>

                <div>
                  <span>
                    Owner Team
                  </span>

                  <strong>
                    {selectedRecord.ownerTeam ??
                      "--"}
                  </strong>
                </div>
              </div>
            </div>


            {/* ---------------------------------------------
                Policy / Verification
                --------------------------------------------- */}

            <div className="detail-drawer__section">
              <h3 className="detail-drawer__section-title">
                Control Context
              </h3>

              <div className="detail-drawer__field">
                <span className="detail-drawer__field-label">
                  Policy
                </span>

                <span className="detail-drawer__field-value monospace">
                  {selectedRecord.policy ??
                    "--"}
                </span>
              </div>

              <div className="detail-drawer__field">
                <span className="detail-drawer__field-label">
                  Trigger
                </span>

                <span className="detail-drawer__field-value">
                  {triggerLabel(
                    selectedRecord.trigger,
                  )}
                </span>
              </div>

              <div className="detail-drawer__field">
                <span className="detail-drawer__field-label">
                  Verification
                </span>

                <span className="detail-drawer__field-value">
                  {verificationLabel(
                    selectedRecord.verification,
                  )}
                </span>
              </div>
            </div>


            {/* ---------------------------------------------
                Rollback
                --------------------------------------------- */}

            <div className="detail-drawer__section">
              <h3 className="detail-drawer__section-title">
                Rollback
              </h3>

              <div className="remediation-history-page__rollback">
                <RotateCcw
                  size={18}
                  strokeWidth={1.8}
                  aria-hidden="true"
                />

                <div>
                  <span>
                    Rollback performed
                  </span>

                  <strong>
                    {selectedRecord.rollbackPerformed
                      ? "Yes"
                      : "No"}
                  </strong>
                </div>

                {selectedRecord.rollbackExecutionId && (
                  <div>
                    <span>
                      Rollback Execution
                    </span>

                    <strong>
                      {selectedRecord.rollbackExecutionId}
                    </strong>
                  </div>
                )}
              </div>
            </div>


            {/* ---------------------------------------------
                Metadata
                --------------------------------------------- */}

            {selectedRecord.metadata &&
              Object.keys(
                selectedRecord.metadata,
              ).length > 0 && (
              <div className="detail-drawer__section">
                <h3 className="detail-drawer__section-title">
                  Metadata
                </h3>

                {Object.entries(
                  selectedRecord.metadata,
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
                          : String(value)}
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


export default RemediationHistoryPage;
