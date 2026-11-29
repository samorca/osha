import {
  Activity,
  CheckCircle2,
  CircleX,
  Clock3,
  RefreshCw,
  RotateCcw,
  Server,
  ShieldCheck,
  TriangleAlert,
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
import ExecutionExplorer from "@/features/remediation/executions/components/ExecutionExplorer";
import type {
  ExecutionRisk,
  RemediationExecution,
} from "@/features/remediation/executions/components/ExecutionExplorer";
import RemediationNavigation from "@/features/remediation/components/RemediationNavigation";
import type {
  OperationalStatus,
} from "@/components/ui/StatusBadge";

import "./ExecutionsPage.css";

const EXECUTIONS: RemediationExecution[] = [];

const ENVIRONMENT_OPTIONS = [
  { value: "all", label: "All environments" },
];

const RESOURCE_OPTIONS = [
  { value: "all", label: "All resources" },
];

const EXECUTOR_OPTIONS = [
  { value: "all", label: "All executors" },
];

const POLICY_OPTIONS = [
  { value: "all", label: "All policies" },
];

function riskStatus(risk?: ExecutionRisk): OperationalStatus {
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

function riskLabel(risk?: ExecutionRisk): string {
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

function stateLabel(state?: RemediationExecution["state"]): string {
  switch (state) {
    case "queued":
      return "Queued";
    case "preparing":
      return "Preparing";
    case "executing":
      return "Executing";
    case "verifying":
      return "Verifying";
    case "succeeded":
      return "Succeeded";
    case "failed":
      return "Failed";
    case "rolling-back":
      return "Rolling back";
    case "rolled-back":
      return "Rolled back";
    case "cancelled":
      return "Cancelled";
    default:
      return "Unknown";
  }
}

function formatProgress(value?: number | null): string {
  if (value === undefined || value === null || !Number.isFinite(value)) {
    return "--";
  }

  const percentage = value >= 0 && value <= 1 ? value * 100 : value;
  return `${new Intl.NumberFormat(undefined, {
    maximumFractionDigits: 1,
  }).format(percentage)}%`;
}

function verificationLabel(
  state?: RemediationExecution["verificationState"],
): string {
  switch (state) {
    case "pending":
      return "Pending";
    case "running":
      return "Running";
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
  trigger?: RemediationExecution["trigger"],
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
      return "Self-healing";
    default:
      return "Unknown";
  }
}

function formatNumber(value?: number | null): string {
  if (value === undefined || value === null || !Number.isFinite(value)) {
    return "--";
  }

  return new Intl.NumberFormat(undefined).format(value);
}

function formatTimestamp(value?: string): string {
  if (!value) {
    return "--";
  }

  const date = new Date(value);
  if (Number.isNaN(date.getTime())) {
    return value;
  }

  return new Intl.DateTimeFormat(undefined, {
    year: "numeric",
    month: "short",
    day: "2-digit",
    hour: "2-digit",
    minute: "2-digit",
  }).format(date);
}

function ExecutionsPage() {
  const [environmentFilter, setEnvironmentFilter] = useState("all");
  const [resourceFilter, setResourceFilter] = useState("all");
  const [executorFilter, setExecutorFilter] = useState("all");
  const [policyFilter, setPolicyFilter] = useState("all");
  const [selectedExecution, setSelectedExecution] =
    useState<RemediationExecution | null>(null);

  const summary = useMemo(() => {
    return EXECUTIONS.reduce(
      (result, execution) => {
        result.total += 1;
        if (["queued", "preparing", "executing", "verifying"].includes(execution.state ?? "")) {
          result.active += 1;
        }
        if (execution.state === "succeeded") {
          result.succeeded += 1;
        }
        if (execution.state === "failed") {
          result.failed += 1;
        }
        if (execution.state === "rolling-back" || execution.state === "rolled-back") {
          result.rollback += 1;
        }
        return result;
      },
      { total: 0, active: 0, succeeded: 0, failed: 0, rollback: 0 },
    );
  }, []);

  return (
    <ContentArea size="wide" className="executions-page">
      <PageHeader
        eyebrow="Remediation"
        title="Executions"
        description="Inspect execution progress, outcomes, verification, and rollback history."
        status={
          <div className="executions-page__header-status">
            <StatusBadge status="unknown" label="Awaiting data" size="sm" />
            <span>Execution history is not exposed by the current API.</span>
          </div>
        }
        actions={
          <Button
            variant="secondary"
            size="sm"
            disabled
            leftIcon={<RefreshCw size={15} strokeWidth={1.8} />}
          >
            Refresh
          </Button>
        }
      />

      <RemediationNavigation />

      <div className="executions-page__scope">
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
          label="Executor"
          value={executorFilter}
          onChange={(event) =>
            setExecutorFilter(
              event.target.value,
            )
          }
          options={EXECUTOR_OPTIONS}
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

        <div className="executions-page__scope-count">
          <Wrench
            size={14}
            strokeWidth={1.8}
            aria-hidden="true"
          />

          <span>Executions</span>

          <strong>
            {EXECUTIONS.length === 0
              ? "--"
              : summary.total}
          </strong>
        </div>
      </div>


      {/* ===================================================
          Execution Summary
          =================================================== */}

      <ContentSection
        title="Execution Summary"
        description="Current remediation workload, completion state, failures, and rollback activity."
      >
        <ContentGrid columns={4}>
          <StatusCard
            title="Active"
            value={
              EXECUTIONS.length === 0
                ? "--"
                : summary.active
            }
            label="Queued or in progress"
            icon={
              <Activity
                size={16}
                strokeWidth={1.8}
              />
            }
            status="unknown"
            statusLabel="No data"
          />

          <StatusCard
            title="Succeeded"
            value={
              EXECUTIONS.length === 0
                ? "--"
                : summary.succeeded
            }
            label="Completed successfully"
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
              EXECUTIONS.length === 0
                ? "--"
                : summary.failed
            }
            label="Execution failures"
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
            title="Rollback"
            value={
              EXECUTIONS.length === 0
                ? "--"
                : summary.rollback
            }
            label="Rollback activity"
            icon={
              <RotateCcw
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
          Execution Explorer
          =================================================== */}

      <ContentSection
        title="Execution Queue"
        description="Search, filter, and inspect remediation executions and post-action verification."
      >
        <ExecutionExplorer
          executions={EXECUTIONS}
          onExecutionSelect={
            setSelectedExecution
          }
        />
      </ContentSection>


      {/* ===================================================
          Coverage + Runtime
          =================================================== */}

      <ContentSection>
        <ContentGrid columns={12}>
          <Card className="content-span-7">
            <CardHeader
              title="Execution Coverage"
              description="Operational scope represented by remediation execution."
              icon={
                <Server
                  size={16}
                  strokeWidth={1.8}
                />
              }
            />

            <CardContent>
              <div className="executions-page__coverage">
                <div>
                  <span>Recommendations</span>
                  <strong>--</strong>
                </div>

                <div>
                  <span>Approvals</span>
                  <strong>--</strong>
                </div>

                <div>
                  <span>Incidents</span>
                  <strong>--</strong>
                </div>

                <div>
                  <span>Resources</span>
                  <strong>--</strong>
                </div>

                <div>
                  <span>Environments</span>
                  <strong>--</strong>
                </div>

                <div>
                  <span>Policies</span>
                  <strong>--</strong>
                </div>
              </div>
            </CardContent>
          </Card>

          <Card className="content-span-5">
            <CardHeader
              title="Execution Runtime"
              description="Remediation workers, execution queue, and runtime availability."
              icon={
                <Activity
                  size={16}
                  strokeWidth={1.8}
                />
              }
            />

            <CardContent>
              <div className="executions-page__runtime">
                <div>
                  <span>Active Workers</span>
                  <strong>--</strong>
                </div>

                <div>
                  <span>Queue Depth</span>
                  <strong>--</strong>
                </div>

                <div>
                  <span>Last Heartbeat</span>
                  <strong>--</strong>
                </div>

                <div>
                  <span>Runtime Status</span>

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
          Verification
          =================================================== */}

      <ContentSection>
        <ContentGrid columns={12}>
          <Card className="content-span-5">
            <CardHeader
              title="Verification State"
              description="Post-execution checks used to determine remediation success."
              icon={
                <ShieldCheck
                  size={16}
                  strokeWidth={1.8}
                />
              }
            />

            <CardContent>
              <div className="executions-page__verification">
                <div>
                  <span>Pending</span>
                  <strong>--</strong>
                </div>

                <div>
                  <span>Running</span>
                  <strong>--</strong>
                </div>

                <div>
                  <span>Passed</span>
                  <strong>--</strong>
                </div>

                <div>
                  <span>Failed</span>
                  <strong>--</strong>
                </div>
              </div>
            </CardContent>
          </Card>

          <Card className="content-span-7">
            <CardHeader
              title="Execution Activity"
              description="Recent execution starts, transitions, verification, cancellations, failures, and rollbacks."
              icon={
                <Clock3
                  size={16}
                  strokeWidth={1.8}
                />
              }
            />

            <CardContent>
              <EmptyState
                title="No execution activity"
                description="Remediation execution activity will appear here when runtime data is connected."
                icon={
                  <Activity
                    size={24}
                    strokeWidth={1.8}
                  />
                }
                compact
              />
            </CardContent>
          </Card>
        </ContentGrid>
      </ContentSection>


      {/* ===================================================
          Execution Detail
          =================================================== */}

      <DetailDrawer
        open={
          selectedExecution !== null
        }
        title={
          selectedExecution?.recommendationTitle ??
          "Remediation Execution"
        }
        description={
          selectedExecution?.description
        }
        eyebrow={
          selectedExecution?.id ??
          "Execution"
        }
        status={
          selectedExecution ? (
            <StatusBadge
              status={
                selectedExecution.status ??
                riskStatus(
                  selectedExecution.risk,
                )
              }
              label={
                riskLabel(
                  selectedExecution.risk,
                )
              }
              size="sm"
            />
          ) : undefined
        }
        size="lg"
        onClose={() =>
          setSelectedExecution(null)
        }
        footer={
          selectedExecution ? (
            <div className="executions-page__drawer-actions">
              <Button
                variant="secondary"
                size="sm"
                disabled
                leftIcon={
                  <CircleX
                    size={15}
                    strokeWidth={1.8}
                  />
                }
              >
                Cancel
              </Button>

              <Button
                variant="secondary"
                size="sm"
                disabled
                leftIcon={
                  <RotateCcw
                    size={15}
                    strokeWidth={1.8}
                  />
                }
              >
                Roll Back
              </Button>
            </div>
          ) : undefined
        }
      >
        {selectedExecution && (
          <div className="executions-page__detail">

            {/* ---------------------------------------------
                Detail Summary
                --------------------------------------------- */}

            <div className="executions-page__detail-summary">
              <div>
                <span>State</span>

                <strong>
                  {stateLabel(
                    selectedExecution.state,
                  )}
                </strong>
              </div>

              <div>
                <span>Progress</span>

                <strong>
                  {formatProgress(
                    selectedExecution.progress,
                  )}
                </strong>
              </div>

              <div>
                <span>Verification</span>

                <strong>
                  {verificationLabel(
                    selectedExecution.verificationState,
                  )}
                </strong>
              </div>
            </div>


            {/* ---------------------------------------------
                Progress
                --------------------------------------------- */}

            <div className="executions-page__progress-card">
              <div className="executions-page__progress-heading">
                <div>
                  <span>Current Step</span>

                  <strong>
                    {selectedExecution.currentStep ??
                      stateLabel(
                        selectedExecution.state,
                      )}
                  </strong>
                </div>

                <span>
                  {selectedExecution.completedSteps ??
                    0}
                  /
                  {selectedExecution.totalSteps ??
                    "--"}{" "}
                  steps
                </span>
              </div>

              <div className="executions-page__progress-track">
                <div
                  className="executions-page__progress-value"
                  style={{
                    width:
                      selectedExecution.progress !==
                        undefined &&
                      selectedExecution.progress !==
                        null
                        ? `${Math.min(
                            100,
                            Math.max(
                              0,
                              selectedExecution.progress <= 1
                                ? selectedExecution.progress * 100
                                : selectedExecution.progress,
                            ),
                          )}%`
                        : "0%",
                  }}
                />
              </div>
            </div>


            {/* ---------------------------------------------
                Execution Context
                --------------------------------------------- */}

            <div className="detail-drawer__section">
              <h3 className="detail-drawer__section-title">
                Execution Context
              </h3>

              <div className="detail-drawer__field">
                <span className="detail-drawer__field-label">
                  Execution ID
                </span>

                <span className="detail-drawer__field-value monospace">
                  {selectedExecution.id}
                </span>
              </div>

              <div className="detail-drawer__field">
                <span className="detail-drawer__field-label">
                  Recommendation
                </span>

                <span className="detail-drawer__field-value monospace">
                  {selectedExecution.recommendationId}
                </span>
              </div>

              <div className="detail-drawer__field">
                <span className="detail-drawer__field-label">
                  Approval
                </span>

                <span className="detail-drawer__field-value monospace">
                  {selectedExecution.approvalId ??
                    "--"}
                </span>
              </div>

              <div className="detail-drawer__field">
                <span className="detail-drawer__field-label">
                  Incident
                </span>

                <span className="detail-drawer__field-value monospace">
                  {selectedExecution.incidentId ??
                    "--"}
                </span>
              </div>

              <div className="detail-drawer__field">
                <span className="detail-drawer__field-label">
                  Trigger
                </span>

                <span className="detail-drawer__field-value">
                  {triggerLabel(
                    selectedExecution.trigger,
                  )}
                </span>
              </div>

              <div className="detail-drawer__field">
                <span className="detail-drawer__field-label">
                  Executor
                </span>

                <span className="detail-drawer__field-value">
                  {selectedExecution.executor ??
                    "--"}
                </span>
              </div>

              <div className="detail-drawer__field">
                <span className="detail-drawer__field-label">
                  Requested By
                </span>

                <span className="detail-drawer__field-value">
                  {selectedExecution.requestedBy ??
                    "--"}
                </span>
              </div>

              <div className="detail-drawer__field">
                <span className="detail-drawer__field-label">
                  Policy
                </span>

                <span className="detail-drawer__field-value monospace">
                  {selectedExecution.policy ??
                    "--"}
                </span>
              </div>
            </div>


            {/* ---------------------------------------------
                Timing
                --------------------------------------------- */}

            <div className="detail-drawer__section">
              <h3 className="detail-drawer__section-title">
                Execution Timing
              </h3>

              <div className="executions-page__timing">
                <div>
                  <span>Queued</span>

                  <strong>
                    {formatTimestamp(
                      selectedExecution.queuedAt,
                    )}
                  </strong>
                </div>

                <div>
                  <span>Started</span>

                  <strong>
                    {formatTimestamp(
                      selectedExecution.startedAt,
                    )}
                  </strong>
                </div>

                <div>
                  <span>Updated</span>

                  <strong>
                    {formatTimestamp(
                      selectedExecution.updatedAt,
                    )}
                  </strong>
                </div>

                <div>
                  <span>Completed</span>

                  <strong>
                    {formatTimestamp(
                      selectedExecution.completedAt,
                    )}
                  </strong>
                </div>
              </div>
            </div>


            {/* ---------------------------------------------
                Resource
                --------------------------------------------- */}

            <div className="detail-drawer__section">
              <h3 className="detail-drawer__section-title">
                Target Resource
              </h3>

              <div className="executions-page__resource">
                <div className="executions-page__resource-icon">
                  <Server
                    size={18}
                    strokeWidth={1.8}
                    aria-hidden="true"
                  />
                </div>

                <div>
                  <strong>
                    {selectedExecution.resourceName ??
                      selectedExecution.resourceId ??
                      "Unknown resource"}
                  </strong>

                  <span>
                    {selectedExecution.resourceType ??
                      "Resource"}
                  </span>

                  <small>
                    {selectedExecution.environment ??
                      "--"}
                  </small>
                </div>
              </div>
            </div>


            {/* ---------------------------------------------
                Safety Controls
                --------------------------------------------- */}

            <div className="detail-drawer__section">
              <h3 className="detail-drawer__section-title">
                Safety Controls
              </h3>

              <div className="executions-page__safety">
                <div>
                  <RotateCcw
                    size={15}
                    strokeWidth={1.8}
                    aria-hidden="true"
                  />

                  <span>Rollback</span>

                  <strong>
                    {selectedExecution.rollbackAvailable
                      ? "Available"
                      : "Unavailable"}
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
                      selectedExecution.affectedResources,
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
                    {selectedExecution.estimatedDuration ??
                      "--"}
                  </strong>
                </div>

                <div>
                  <ShieldCheck
                    size={15}
                    strokeWidth={1.8}
                    aria-hidden="true"
                  />

                  <span>Verification</span>

                  <strong>
                    {verificationLabel(
                      selectedExecution.verificationState,
                    )}
                  </strong>
                </div>
              </div>
            </div>


            {/* ---------------------------------------------
                Rollback Context
                --------------------------------------------- */}

            {selectedExecution.rollbackExecutionId && (
              <div className="detail-drawer__section">
                <h3 className="detail-drawer__section-title">
                  Rollback Execution
                </h3>

                <div className="detail-drawer__field">
                  <span className="detail-drawer__field-label">
                    Execution ID
                  </span>

                  <span className="detail-drawer__field-value monospace">
                    {selectedExecution.rollbackExecutionId}
                  </span>
                </div>
              </div>
            )}


            {/* ---------------------------------------------
                Warning
                --------------------------------------------- */}

            <div className="executions-page__warning">
              <TriangleAlert
                size={17}
                strokeWidth={1.8}
                aria-hidden="true"
              />

              <div>
                <strong>
                  Validate current execution state before control actions
                </strong>

                <span>
                  Cancellation and rollback should revalidate target identity, execution ownership, authorization policy, rollback readiness, resource locks, and current runtime state on the server.
                </span>
              </div>
            </div>


            {/* ---------------------------------------------
                Metadata
                --------------------------------------------- */}

            {selectedExecution.metadata &&
              Object.keys(
                selectedExecution.metadata,
              ).length > 0 && (
              <div className="detail-drawer__section">
                <h3 className="detail-drawer__section-title">
                  Metadata
                </h3>

                {Object.entries(
                  selectedExecution.metadata,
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


export default ExecutionsPage;
