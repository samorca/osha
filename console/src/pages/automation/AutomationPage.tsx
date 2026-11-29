import {
  Activity,
  Bot,
  BrainCircuit,
  CheckCircle2,
  Clock3,
  Gauge,
  LockKeyhole,
  PauseCircle,
  RefreshCw,
  RotateCcw,
  Server,
  ShieldCheck,
  Sparkles,
  TriangleAlert,
  Workflow,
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

import "./AutomationPage.css";


/* =========================================================
   OSHA Console
   Automation Overview
   ========================================================= */

export type AutomationMode =
  | "disabled"
  | "observe"
  | "recommend"
  | "approval-required"
  | "autonomous";


export type AutomationPolicyState =
  | "active"
  | "paused"
  | "draft"
  | "blocked"
  | "unknown";


export type AutomationRunState =
  | "queued"
  | "running"
  | "verifying"
  | "succeeded"
  | "failed"
  | "rolled-back"
  | "cancelled"
  | "unknown";


export interface AutomationPolicySummary {
  id: string;

  name: string;

  description?: string;

  state?: AutomationPolicyState;

  mode?: AutomationMode;

  environment?: string;

  resourceType?: string;

  actionType?: string;

  riskLevel?: string;

  runs?: number | null;

  successRate?: number | null;

  lastRunAt?: string;
}


export interface AutomationRunSummary {
  id: string;

  policyId?: string;

  policyName?: string;

  action?: string;

  resourceName?: string;

  state?: AutomationRunState;

  startedAt?: string;

  completedAt?: string;

  duration?: string;

  rollbackPerformed?: boolean;
}


/*
 * Automation data remains empty until OSHA's policy,
 * orchestration, self-healing, authorization, execution,
 * verification, and audit APIs are connected.
 */
const POLICIES:
  AutomationPolicySummary[] = [];

const RUNS:
  AutomationRunSummary[] = [];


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
    label: "All resource types",
  },
];


const MODE_OPTIONS = [
  {
    value: "all",
    label: "All automation modes",
  },

  {
    value: "observe",
    label: "Observe",
  },

  {
    value: "recommend",
    label: "Recommend",
  },

  {
    value: "approval-required",
    label: "Approval Required",
  },

  {
    value: "autonomous",
    label: "Autonomous",
  },

  {
    value: "disabled",
    label: "Disabled",
  },
];


/* =========================================================
   Helpers
   ========================================================= */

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
      year: "numeric",
      month: "short",
      day: "2-digit",
      hour: "2-digit",
      minute: "2-digit",
    },
  ).format(date);
}


function modeLabel(
  mode?: AutomationMode,
): string {
  switch (mode) {
    case "disabled":
      return "Disabled";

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


function policyStateLabel(
  state?: AutomationPolicyState,
): string {
  switch (state) {
    case "active":
      return "Active";

    case "paused":
      return "Paused";

    case "draft":
      return "Draft";

    case "blocked":
      return "Blocked";

    default:
      return "Unknown";
  }
}


function runStateLabel(
  state?: AutomationRunState,
): string {
  switch (state) {
    case "queued":
      return "Queued";

    case "running":
      return "Running";

    case "verifying":
      return "Verifying";

    case "succeeded":
      return "Succeeded";

    case "failed":
      return "Failed";

    case "rolled-back":
      return "Rolled Back";

    case "cancelled":
      return "Cancelled";

    default:
      return "Unknown";
  }
}


/* =========================================================
   AutomationPage
   ========================================================= */

export function AutomationPage() {
  const [
    environmentFilter,
    setEnvironmentFilter,
  ] = useState("all");

  const [
    resourceFilter,
    setResourceFilter,
  ] = useState("all");

  const [
    modeFilter,
    setModeFilter,
  ] = useState("all");


  const summary =
    useMemo(() => {
      const policySummary =
        POLICIES.reduce(
          (
            result,
            policy,
          ) => {
            result.total += 1;

            if (
              policy.state ===
              "active"
            ) {
              result.active += 1;
            }

            if (
              policy.state ===
              "paused"
            ) {
              result.paused += 1;
            }

            if (
              policy.mode ===
              "autonomous"
            ) {
              result.autonomous += 1;
            }

            return result;
          },
          {
            total: 0,
            active: 0,
            paused: 0,
            autonomous: 0,
          },
        );


      const runSummary =
        RUNS.reduce(
          (
            result,
            run,
          ) => {
            result.total += 1;

            if (
              run.state ===
                "queued" ||
              run.state ===
                "running" ||
              run.state ===
                "verifying"
            ) {
              result.active += 1;
            }

            if (
              run.state ===
              "succeeded"
            ) {
              result.succeeded += 1;
            }

            if (
              run.state ===
              "failed"
            ) {
              result.failed += 1;
            }

            if (
              run.rollbackPerformed ||
              run.state ===
                "rolled-back"
            ) {
              result.rolledBack += 1;
            }

            return result;
          },
          {
            total: 0,
            active: 0,
            succeeded: 0,
            failed: 0,
            rolledBack: 0,
          },
        );


      return {
        policies:
          policySummary,

        runs:
          runSummary,
      };
    }, []);


  return (
    <ContentArea
      size="wide"
      className="automation-page"
    >

      {/* ===================================================
          Header
          =================================================== */}

      <PageHeader
        eyebrow="Automation"
        title="Self-Healing Automation"
        description="Monitor automation posture, policy coverage, self-healing runs, approvals, safety constraints, verification, and rollback readiness."
        status={
          <div className="automation-page__header-status">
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

      <AutomationNavigation />

      {/* ===================================================
          Scope
          =================================================== */}

      <div className="automation-page__scope">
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
          label="Resource Type"
          value={resourceFilter}
          onChange={(event) =>
            setResourceFilter(
              event.target.value,
            )
          }
          options={
            RESOURCE_OPTIONS
          }
          selectSize="sm"
        />

        <Select
          label="Automation Mode"
          value={modeFilter}
          onChange={(event) =>
            setModeFilter(
              event.target.value,
            )
          }
          options={MODE_OPTIONS}
          selectSize="sm"
        />

        <div className="automation-page__scope-count">
          <Bot
            size={14}
            strokeWidth={1.8}
            aria-hidden="true"
          />

          <span>
            Active Policies
          </span>

          <strong>
            {POLICIES.length === 0
              ? "--"
              : summary.policies.active}
          </strong>
        </div>
      </div>


      {/* ===================================================
          Automation Posture
          =================================================== */}

      <ContentSection
        title="Automation Posture"
        description="Current self-healing policy state and execution activity."
      >
        <ContentGrid columns={4}>
          <StatusCard
            title="Active Policies"
            value={
              POLICIES.length === 0
                ? "--"
                : summary.policies.active
            }
            label="Enabled automation policies"
            icon={
              <Workflow
                size={16}
                strokeWidth={1.8}
              />
            }
            status="unknown"
            statusLabel="No data"
          />

          <StatusCard
            title="Active Runs"
            value={
              RUNS.length === 0
                ? "--"
                : summary.runs.active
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
            title="Successful Runs"
            value={
              RUNS.length === 0
                ? "--"
                : summary.runs.succeeded
            }
            label="Verified successful runs"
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
            title="Rollbacks"
            value={
              RUNS.length === 0
                ? "--"
                : summary.runs.rolledBack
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
          Operating Mode + Runtime
          =================================================== */}

      <ContentSection>
        <ContentGrid columns={12}>
          <Card className="content-span-7">
            <CardHeader
              title="Operating Mode"
              description="Current automation authority and execution boundary."
              icon={
                <Bot
                  size={16}
                  strokeWidth={1.8}
                />
              }
            />

            <CardContent>
              <div className="automation-page__mode">
                <div className="automation-page__mode-primary">
                  <div className="automation-page__mode-icon">
                    <PauseCircle
                      size={22}
                      strokeWidth={1.8}
                      aria-hidden="true"
                    />
                  </div>

                  <div>
                    <span>
                      Current Mode
                    </span>

                    <strong>
                      Disabled
                    </strong>

                  </div>
                </div>

                <div className="automation-page__mode-grid">
                  <div>
                    <span>
                      Autonomous Policies
                    </span>

                    <strong>
                      {POLICIES.length === 0
                        ? "--"
                        : summary.policies.autonomous}
                    </strong>
                  </div>

                  <div>
                    <span>
                      Paused Policies
                    </span>

                    <strong>
                      {POLICIES.length === 0
                        ? "--"
                        : summary.policies.paused}
                    </strong>
                  </div>

                  <div>
                    <span>
                      Approval Required
                    </span>

                    <strong>
                      --
                    </strong>
                  </div>

                  <div>
                    <span>
                      Emergency Stop
                    </span>

                    <StatusBadge
                      status="unknown"
                      label="Unknown"
                      size="sm"
                    />
                  </div>
                </div>
              </div>
            </CardContent>
          </Card>


          <Card className="content-span-5">
            <CardHeader
              title="Automation Runtime"
              description="Self-healing workers, orchestration, and verification state."
              icon={
                <Server
                  size={16}
                  strokeWidth={1.8}
                />
              }
            />

            <CardContent>
              <div className="automation-page__runtime">
                <div>
                  <span>
                    Active Workers
                  </span>

                  <strong>
                    --
                  </strong>
                </div>

                <div>
                  <span>
                    Queue Depth
                  </span>

                  <strong>
                    --
                  </strong>
                </div>

                <div>
                  <span>
                    Last Heartbeat
                  </span>

                  <strong>
                    --
                  </strong>
                </div>

                <div>
                  <span>
                    Runtime Status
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
          Automation Policies
          =================================================== */}

      <ContentSection
        title="Automation Policies"
        description="Policy state, operating authority, target scope, and recent performance."
      >
        {POLICIES.length === 0 ? (
          <EmptyState
            title="No automation policies"
            description="Self-healing and operational automation policies will appear here when policy data is connected."
            icon={
              <Workflow
                size={26}
                strokeWidth={1.8}
              />
            }
            bordered
            size="lg"
          />
        ) : (
          <div className="automation-page__policies">
            {POLICIES.slice(
              0,
              6,
            ).map(
              (policy) => (
                <button
                  key={policy.id}
                  type="button"
                  className="automation-page__policy"
                >
                  <div className="automation-page__policy-heading">
                    <div className="automation-page__policy-icon">
                      <Workflow
                        size={17}
                        strokeWidth={1.8}
                        aria-hidden="true"
                      />
                    </div>

                    <div>
                      <strong>
                        {policy.name}
                      </strong>

                      <span>
                        {policy.description ??
                          policy.id}
                      </span>
                    </div>

                    <StatusBadge
                      status={
                        policy.state ===
                        "active"
                          ? "healthy"
                          : policy.state ===
                            "blocked"
                            ? "critical"
                            : "unknown"
                      }
                      label={
                        policyStateLabel(
                          policy.state,
                        )
                      }
                      size="sm"
                    />
                  </div>

                  <div className="automation-page__policy-meta">
                    <span>
                      Mode{" "}
                      <strong>
                        {modeLabel(
                          policy.mode,
                        )}
                      </strong>
                    </span>

                    <span>
                      Runs{" "}
                      <strong>
                        {formatNumber(
                          policy.runs,
                        )}
                      </strong>
                    </span>

                    <span>
                      Success{" "}
                      <strong>
                        {formatPercent(
                          policy.successRate,
                        )}
                      </strong>
                    </span>

                    <span>
                      Last run{" "}
                      <strong>
                        {formatTimestamp(
                          policy.lastRunAt,
                        )}
                      </strong>
                    </span>
                  </div>
                </button>
              ),
            )}
          </div>
        )}
      </ContentSection>


      {/* ===================================================
          Safety Controls
          =================================================== */}

      <ContentSection>
        <ContentGrid columns={12}>
          <Card className="content-span-7">
            <CardHeader
              title="Safety Controls"
              description="Constraints applied before autonomous or policy-driven execution."
              icon={
                <ShieldCheck
                  size={16}
                  strokeWidth={1.8}
                />
              }
            />

            <CardContent>
              <div className="automation-page__safety">
                <div>
                  <LockKeyhole
                    size={16}
                    strokeWidth={1.8}
                    aria-hidden="true"
                  />

                  <span>
                    Authorization
                  </span>

                  <strong>
                    Unknown
                  </strong>
                </div>

                <div>
                  <Gauge
                    size={16}
                    strokeWidth={1.8}
                    aria-hidden="true"
                  />

                  <span>
                    Blast Radius Limit
                  </span>

                  <strong>
                    --
                  </strong>
                </div>

                <div>
                  <Clock3
                    size={16}
                    strokeWidth={1.8}
                    aria-hidden="true"
                  />

                  <span>
                    Cooldown Enforcement
                  </span>

                  <strong>
                    Unknown
                  </strong>
                </div>

                <div>
                  <RotateCcw
                    size={16}
                    strokeWidth={1.8}
                    aria-hidden="true"
                  />

                  <span>
                    Rollback Required
                  </span>

                  <strong>
                    Unknown
                  </strong>
                </div>

                <div>
                  <ShieldCheck
                    size={16}
                    strokeWidth={1.8}
                    aria-hidden="true"
                  />

                  <span>
                    Verification Required
                  </span>

                  <strong>
                    Unknown
                  </strong>
                </div>

                <div>
                  <TriangleAlert
                    size={16}
                    strokeWidth={1.8}
                    aria-hidden="true"
                  />

                  <span>
                    Emergency Stop
                  </span>

                  <strong>
                    Unknown
                  </strong>
                </div>
              </div>
            </CardContent>
          </Card>


          <Card className="content-span-5">
            <CardHeader
              title="Automation Coverage"
              description="Resources and actions currently governed by automation."
              icon={
                <BrainCircuit
                  size={16}
                  strokeWidth={1.8}
                />
              }
            />

            <CardContent>
              <div className="automation-page__coverage">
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
                    Resource Types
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
                    Action Types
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
                    {POLICIES.length === 0
                      ? "--"
                      : POLICIES.length}
                  </strong>
                </div>

                <div>
                  <span>
                    Runs
                  </span>

                  <strong>
                    {RUNS.length === 0
                      ? "--"
                      : RUNS.length}
                  </strong>
                </div>
              </div>
            </CardContent>
          </Card>
        </ContentGrid>
      </ContentSection>


      {/* ===================================================
          Recent Runs
          =================================================== */}

      <ContentSection
        title="Recent Automation Runs"
        description="Recent policy-triggered and self-healing execution activity."
      >
        {RUNS.length === 0 ? (
          <EmptyState
            title="No automation run data"
            description="Automation runs, verification results, failures, and rollback activity will appear here when runtime data is connected."
            icon={
              <Sparkles
                size={26}
                strokeWidth={1.8}
              />
            }
            bordered
          />
        ) : (
          <div className="automation-page__runs">
            {RUNS.slice(
              0,
              8,
            ).map(
              (run) => (
                <div
                  key={run.id}
                  className="automation-page__run"
                >
                  <div className="automation-page__run-icon">
                    <Wrench
                      size={16}
                      strokeWidth={1.8}
                      aria-hidden="true"
                    />
                  </div>

                  <div className="automation-page__run-copy">
                    <strong>
                      {run.action ??
                        run.policyName ??
                        run.id}
                    </strong>

                    <span>
                      {run.resourceName ??
                        run.policyId ??
                        "--"}
                    </span>
                  </div>

                  <span
                    className={[
                      "automation-page__run-state",
                      `automation-page__run-state--${run.state ?? "unknown"}`,
                    ].join(" ")}
                  >
                    {runStateLabel(
                      run.state,
                    )}
                  </span>

                  <span className="automation-page__run-time">
                    {formatTimestamp(
                      run.startedAt,
                    )}
                  </span>
                </div>
              ),
            )}
          </div>
        )}
      </ContentSection>


      {/* ===================================================
          Guardrail Notice
          =================================================== */}

      <div className="automation-page__guardrail">
        <TriangleAlert
          size={18}
          strokeWidth={1.8}
          aria-hidden="true"
        />

        <div>
          <strong>
            Autonomous execution must remain policy constrained
          </strong>

          <span>
            Every automation run should enforce authorization, target identity, maximum affected scope, cooldown, timeout, rollback readiness, post-action verification, execution locking, and immutable audit records.
          </span>
        </div>
      </div>

    </ContentArea>
  );
}


export default AutomationPage;
