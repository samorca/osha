import {
  Activity,
  CheckCircle2,
  CircleX,
  Clock3,
  Gauge,
  LockKeyhole,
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

import AutomationNavigation from "@/features/automation/components/AutomationNavigation";

import AutomationRunExplorer from "@/features/automation/runs/components/AutomationRunExplorer";

import type {
  AutomationRun,
  AutomationRunRisk,
  AutomationRunState,
} from "@/features/automation/runs/components/AutomationRunExplorer";

import type {
  OperationalStatus,
} from "@/components/ui/StatusBadge";

import "./AutomationRunsPage.css";


/* =========================================================
   OSHA Console
   Automation Runs
   ========================================================= */

/*
 * Run data remains empty until automation orchestration,
 * authorization, execution, verification, rollback, and
 * audit services are connected.
 *
 * Cancel and rollback mutations remain disabled until the
 * backend validates current state, authorization, ownership,
 * execution locks, target identity, and rollback readiness.
 */
const RUNS: AutomationRun[] = [];


/* =========================================================
   Scope Options
   ========================================================= */

const ENVIRONMENT_OPTIONS = [
  {
    value: "all",
    label: "All environments",
  },
];


const POLICY_OPTIONS = [
  {
    value: "all",
    label: "All policies",
  },
];


const ACTION_OPTIONS = [
  {
    value: "all",
    label: "All actions",
  },
];


const EXECUTOR_OPTIONS = [
  {
    value: "all",
    label: "All executors",
  },
];


/* =========================================================
   Helpers
   ========================================================= */

const ACTIVE_STATES: AutomationRunState[] = [
  "queued",
  "evaluating",
  "awaiting-approval",
  "executing",
  "verifying",
  "rolling-back",
];


function riskStatus(
  risk?: AutomationRunRisk,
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
  risk?: AutomationRunRisk,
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
  state?: AutomationRunState,
): string {
  switch (state) {
    case "queued":
      return "Queued";

    case "evaluating":
      return "Evaluating";

    case "awaiting-approval":
      return "Awaiting Approval";

    case "executing":
      return "Executing";

    case "verifying":
      return "Verifying";

    case "succeeded":
      return "Succeeded";

    case "failed":
      return "Failed";

    case "rolling-back":
      return "Rolling Back";

    case "rolled-back":
      return "Rolled Back";

    case "cancelled":
      return "Cancelled";

    case "blocked":
      return "Blocked";

    default:
      return "Unknown";
  }
}


function modeLabel(
  mode?: AutomationRun["mode"],
): string {
  switch (mode) {
    case "observe":
      return "Observe";

    case "recommend":
      return "Recommend";

    case "approval-required":
      return "Approval Required";

    case "autonomous":
      return "Autonomous";

    default:
      return "Unknown";
  }
}


function triggerLabel(
  trigger?: AutomationRun["trigger"],
): string {
  switch (trigger) {
    case "anomaly":
      return "Anomaly";

    case "incident":
      return "Incident";

    case "prediction":
      return "Prediction";

    case "threshold":
      return "Threshold";

    case "schedule":
      return "Schedule";

    case "event":
      return "Event";

    case "manual":
      return "Manual";

    default:
      return "Unknown";
  }
}


function verificationLabel(
  verification?: AutomationRun["verification"],
): string {
  switch (verification) {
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


function progressValue(
  value?: number | null,
): number {
  if (
    value === undefined ||
    value === null ||
    !Number.isFinite(value)
  ) {
    return 0;
  }

  const result =
    value >= 0 &&
    value <= 1
      ? value * 100
      : value;

  return Math.min(
    100,
    Math.max(0, result),
  );
}


function formatProgress(
  value?: number | null,
): string {
  if (
    value === undefined ||
    value === null ||
    !Number.isFinite(value)
  ) {
    return "--";
  }

  return `${Math.round(
    progressValue(value),
  )}%`;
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
   AutomationRunsPage
   ========================================================= */

export function AutomationRunsPage() {
  const [
    environmentFilter,
    setEnvironmentFilter,
  ] = useState("all");

  const [
    policyFilter,
    setPolicyFilter,
  ] = useState("all");

  const [
    actionFilter,
    setActionFilter,
  ] = useState("all");

  const [
    executorFilter,
    setExecutorFilter,
  ] = useState("all");

  const [
    selectedRun,
    setSelectedRun,
  ] = useState<AutomationRun | null>(
    null,
  );


  const summary =
    useMemo(() => {
      return RUNS.reduce(
        (
          result,
          run,
        ) => {
          const state =
            run.state ??
            "unknown";

          result.total += 1;

          if (
            ACTIVE_STATES.includes(
              state,
            )
          ) {
            result.active += 1;
          }

          if (
            state ===
            "succeeded"
          ) {
            result.succeeded += 1;
          }

          if (
            state ===
              "failed" ||
            state ===
              "blocked"
          ) {
            result.failed += 1;
          }

          if (
            state ===
              "rolling-back" ||
            state ===
              "rolled-back" ||
            run.rollbackPerformed
          ) {
            result.rollback += 1;
          }

          return result;
        },
        {
          total: 0,
          active: 0,
          succeeded: 0,
          failed: 0,
          rollback: 0,
        },
      );
    }, []);


  return (
    <ContentArea
      size="wide"
      className="automation-runs-page"
    >

      {/* ===================================================
          Header
          =================================================== */}

      <PageHeader
        eyebrow="Automation"
        title="Runs"
        description="Monitor policy-driven and self-healing automation runs, approval state, execution progress, verification results, failures, and rollback activity."
        status={
          <div className="automation-runs-page__header-status">
            <StatusBadge
              status="unknown"
              label="Awaiting data"
              size="sm"
            />

            <span>
              Last automation run --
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

      <AutomationNavigation />


      {/* ===================================================
          Scope
          =================================================== */}

      <div className="automation-runs-page__scope">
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
          label="Action"
          value={actionFilter}
          onChange={(event) =>
            setActionFilter(
              event.target.value,
            )
          }
          options={ACTION_OPTIONS}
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

        <div className="automation-runs-page__scope-count">
          <Activity
            size={14}
            strokeWidth={1.8}
            aria-hidden="true"
          />

          <span>
            Runs
          </span>

          <strong>
            {RUNS.length === 0
              ? "--"
              : summary.total}
          </strong>
        </div>
      </div>


      {/* ===================================================
          Summary
          =================================================== */}

      <ContentSection
        title="Run Summary"
        description="Current automation workload, outcomes, and rollback activity."
      >
        <ContentGrid columns={4}>
          <StatusCard
            title="Active"
            value={
              RUNS.length === 0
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
              RUNS.length === 0
                ? "--"
                : summary.succeeded
            }
            label="Successfully verified"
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
            title="Failed or Blocked"
            value={
              RUNS.length === 0
                ? "--"
                : summary.failed
            }
            label="Failed safety or execution"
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
            title="Rollbacks"
            value={
              RUNS.length === 0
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
          Run Explorer
          =================================================== */}

      <ContentSection
        title="Automation Runs"
        description="Search and inspect policy-triggered automation and self-healing runs."
      >
        <AutomationRunExplorer
          runs={RUNS}
          onRunSelect={
            setSelectedRun
          }
        />
      </ContentSection>


      {/* ===================================================
          Runtime
          =================================================== */}

      <ContentSection>
        <ContentGrid columns={12}>
          <Card className="content-span-7">
            <CardHeader
              title="Automation Runtime"
              description="Orchestration workers and execution queue state."
              icon={
                <Server
                  size={16}
                  strokeWidth={1.8}
                />
              }
            />

            <CardContent>
              <div className="automation-runs-page__runtime">
                <div>
                  <span>
                    Active Workers
                  </span>

                  <strong>--</strong>
                </div>

                <div>
                  <span>
                    Queue Depth
                  </span>

                  <strong>--</strong>
                </div>

                <div>
                  <span>
                    Evaluating
                  </span>

                  <strong>--</strong>
                </div>

                <div>
                  <span>
                    Awaiting Approval
                  </span>

                  <strong>--</strong>
                </div>

                <div>
                  <span>
                    Executing
                  </span>

                  <strong>--</strong>
                </div>

                <div>
                  <span>
                    Verifying
                  </span>

                  <strong>--</strong>
                </div>
              </div>
            </CardContent>
          </Card>


          <Card className="content-span-5">
            <CardHeader
              title="Runtime Health"
              description="Automation execution-service availability."
              icon={
                <Gauge
                  size={16}
                  strokeWidth={1.8}
                />
              }
            />

            <CardContent>
              <div className="automation-runs-page__health">
                <div>
                  <span>
                    Orchestrator
                  </span>

                  <StatusBadge
                    status="unknown"
                    label="Unknown"
                    size="sm"
                  />
                </div>

                <div>
                  <span>
                    Execution Service
                  </span>

                  <StatusBadge
                    status="unknown"
                    label="Unknown"
                    size="sm"
                  />
                </div>

                <div>
                  <span>
                    Verification Service
                  </span>

                  <StatusBadge
                    status="unknown"
                    label="Unknown"
                    size="sm"
                  />
                </div>

                <div>
                  <span>
                    Last Heartbeat
                  </span>

                  <strong>--</strong>
                </div>
              </div>
            </CardContent>
          </Card>
        </ContentGrid>
      </ContentSection>


      {/* ===================================================
          Verification + Triggers
          =================================================== */}

      <ContentSection>
        <ContentGrid columns={12}>
          <Card className="content-span-5">
            <CardHeader
              title="Verification Outcomes"
              description="Post-action verification across automation runs."
              icon={
                <ShieldCheck
                  size={16}
                  strokeWidth={1.8}
                />
              }
            />

            <CardContent>
              <div className="automation-runs-page__verification">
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
              title="Trigger Distribution"
              description="Automation runs by operational trigger."
              icon={
                <Wrench
                  size={16}
                  strokeWidth={1.8}
                />
              }
            />

            <CardContent>
              <div className="automation-runs-page__triggers">
                <div>
                  <span>Anomaly</span>
                  <strong>--</strong>
                </div>

                <div>
                  <span>Incident</span>
                  <strong>--</strong>
                </div>

                <div>
                  <span>Prediction</span>
                  <strong>--</strong>
                </div>

                <div>
                  <span>Threshold</span>
                  <strong>--</strong>
                </div>

                <div>
                  <span>Schedule</span>
                  <strong>--</strong>
                </div>

                <div>
                  <span>Manual</span>
                  <strong>--</strong>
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
        title="Runtime Activity"
        description="Recent evaluations, approvals, execution steps, verification, failures, cancellations, and rollbacks."
      >
        <EmptyState
          title="No automation runtime activity"
          description="Automation runtime activity will appear here when orchestration data is connected."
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
          Run Detail
          =================================================== */}

      <DetailDrawer
        open={
          selectedRun !== null
        }
        title={
          selectedRun?.actionName ??
          "Automation Run"
        }
        description={
          selectedRun?.description
        }
        eyebrow={
          selectedRun?.id ??
          "Run"
        }
        status={
          selectedRun ? (
            <StatusBadge
              status={
                selectedRun.status ??
                riskStatus(
                  selectedRun.risk,
                )
              }
              label={
                riskLabel(
                  selectedRun.risk,
                )
              }
              size="sm"
            />
          ) : undefined
        }
        size="lg"
        onClose={() =>
          setSelectedRun(null)
        }
        footer={
          selectedRun ? (
            <div className="automation-runs-page__drawer-actions">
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
        {selectedRun && (
          <div className="automation-runs-page__detail">

            {/* ---------------------------------------------
                Summary
                --------------------------------------------- */}

            <div className="automation-runs-page__detail-summary">
              <div>
                <span>State</span>

                <strong>
                  {stateLabel(
                    selectedRun.state,
                  )}
                </strong>
              </div>

              <div>
                <span>Progress</span>

                <strong>
                  {formatProgress(
                    selectedRun.progress,
                  )}
                </strong>
              </div>

              <div>
                <span>Verification</span>

                <strong>
                  {verificationLabel(
                    selectedRun.verification,
                  )}
                </strong>
              </div>
            </div>


            {/* ---------------------------------------------
                Progress
                --------------------------------------------- */}

            <div className="automation-runs-page__progress-card">
              <div className="automation-runs-page__progress-heading">
                <div>
                  <span>
                    Current Step
                  </span>

                  <strong>
                    {selectedRun.currentStep ??
                      stateLabel(
                        selectedRun.state,
                      )}
                  </strong>
                </div>

                <span>
                  {selectedRun.completedSteps ??
                    0}
                  /
                  {selectedRun.totalSteps ??
                    "--"}{" "}
                  steps
                </span>
              </div>

              <div className="automation-runs-page__progress-track">
                <div
                  className="automation-runs-page__progress-value"
                  style={{
                    width:
                      `${progressValue(
                        selectedRun.progress,
                      )}%`,
                  }}
                />
              </div>
            </div>


            {/* ---------------------------------------------
                Run Context
                --------------------------------------------- */}

            <div className="detail-drawer__section">
              <h3 className="detail-drawer__section-title">
                Run Context
              </h3>

              <div className="detail-drawer__field">
                <span className="detail-drawer__field-label">
                  Run ID
                </span>

                <span className="detail-drawer__field-value monospace">
                  {selectedRun.id}
                </span>
              </div>

              <div className="detail-drawer__field">
                <span className="detail-drawer__field-label">
                  Policy
                </span>

                <span className="detail-drawer__field-value">
                  {selectedRun.policyName ??
                    selectedRun.policyId ??
                    "--"}
                </span>
              </div>

              <div className="detail-drawer__field">
                <span className="detail-drawer__field-label">
                  Action
                </span>

                <span className="detail-drawer__field-value">
                  {selectedRun.actionName}
                </span>
              </div>

              <div className="detail-drawer__field">
                <span className="detail-drawer__field-label">
                  Action ID
                </span>

                <span className="detail-drawer__field-value monospace">
                  {selectedRun.actionId ??
                    "--"}
                </span>
              </div>

              <div className="detail-drawer__field">
                <span className="detail-drawer__field-label">
                  Incident
                </span>

                <span className="detail-drawer__field-value monospace">
                  {selectedRun.incidentId ??
                    "--"}
                </span>
              </div>

              <div className="detail-drawer__field">
                <span className="detail-drawer__field-label">
                  Approval
                </span>

                <span className="detail-drawer__field-value monospace">
                  {selectedRun.approvalId ??
                    "--"}
                </span>
              </div>
            </div>


            {/* ---------------------------------------------
                Execution Authority
                --------------------------------------------- */}

            <div className="detail-drawer__section">
              <h3 className="detail-drawer__section-title">
                Execution Authority
              </h3>

              <div className="automation-runs-page__authority">
                <div>
                  <LockKeyhole
                    size={15}
                    strokeWidth={1.8}
                    aria-hidden="true"
                  />

                  <span>Mode</span>

                  <strong>
                    {modeLabel(
                      selectedRun.mode,
                    )}
                  </strong>
                </div>

                <div>
                  <Activity
                    size={15}
                    strokeWidth={1.8}
                    aria-hidden="true"
                  />

                  <span>Trigger</span>

                  <strong>
                    {triggerLabel(
                      selectedRun.trigger,
                    )}
                  </strong>
                </div>

                <div>
                  <Wrench
                    size={15}
                    strokeWidth={1.8}
                    aria-hidden="true"
                  />

                  <span>Executor</span>

                  <strong>
                    {selectedRun.executor ??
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
                      selectedRun.verification,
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

              <div className="automation-runs-page__resource">
                <div className="automation-runs-page__resource-icon">
                  <Server
                    size={18}
                    strokeWidth={1.8}
                    aria-hidden="true"
                  />
                </div>

                <div>
                  <strong>
                    {selectedRun.resourceName ??
                      selectedRun.resourceId ??
                      "Unknown resource"}
                  </strong>

                  <span>
                    {selectedRun.resourceType ??
                      "Resource"}
                  </span>

                  <small>
                    {selectedRun.environment ??
                      "--"}
                  </small>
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

              <div className="automation-runs-page__timing">
                <div>
                  <span>Started</span>

                  <strong>
                    {formatTimestamp(
                      selectedRun.startedAt,
                    )}
                  </strong>
                </div>

                <div>
                  <span>Updated</span>

                  <strong>
                    {formatTimestamp(
                      selectedRun.updatedAt,
                    )}
                  </strong>
                </div>

                <div>
                  <span>Completed</span>

                  <strong>
                    {formatTimestamp(
                      selectedRun.completedAt,
                    )}
                  </strong>
                </div>

                <div>
                  <span>Duration</span>

                  <strong>
                    {selectedRun.duration ??
                      "--"}
                  </strong>
                </div>
              </div>
            </div>


            {/* ---------------------------------------------
                Rollback
                --------------------------------------------- */}

            <div className="detail-drawer__section">
              <h3 className="detail-drawer__section-title">
                Rollback
              </h3>

              <div className="automation-runs-page__rollback">
                <RotateCcw
                  size={18}
                  strokeWidth={1.8}
                  aria-hidden="true"
                />

                <div>
                  <span>
                    Rollback Available
                  </span>

                  <strong>
                    {selectedRun.rollbackAvailable
                      ? "Yes"
                      : "No"}
                  </strong>
                </div>

                <div>
                  <span>
                    Rollback Performed
                  </span>

                  <strong>
                    {selectedRun.rollbackPerformed
                      ? "Yes"
                      : "No"}
                  </strong>
                </div>

                {selectedRun.rollbackRunId && (
                  <div>
                    <span>
                      Rollback Run
                    </span>

                    <strong>
                      {selectedRun.rollbackRunId}
                    </strong>
                  </div>
                )}
              </div>
            </div>


            {/* ---------------------------------------------
                Notice
                --------------------------------------------- */}

            <div className="automation-runs-page__warning">
              <TriangleAlert
                size={17}
                strokeWidth={1.8}
                aria-hidden="true"
              />

              <div>
                <strong>
                  Runtime controls require current-state validation
                </strong>

                <span>
                  Cancellation and rollback must revalidate the active run state, policy version, authorization, execution ownership, target identity, resource lock, and rollback readiness on the server.
                </span>
              </div>
            </div>


            {/* ---------------------------------------------
                Metadata
                --------------------------------------------- */}

            {selectedRun.metadata &&
              Object.keys(
                selectedRun.metadata,
              ).length > 0 && (
              <div className="detail-drawer__section">
                <h3 className="detail-drawer__section-title">
                  Metadata
                </h3>

                {Object.entries(
                  selectedRun.metadata,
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


export default AutomationRunsPage;
