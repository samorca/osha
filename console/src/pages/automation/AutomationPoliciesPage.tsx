import {
  Activity,
  Bot,
  CheckCircle2,
  Clock3,
  Gauge,
  LockKeyhole,
  PauseCircle,
  RefreshCw,
  RotateCcw,
  Server,
  ShieldCheck,
  TriangleAlert,
  Workflow,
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

import AutomationPolicyExplorer from "@/features/automation/policies/components/AutomationPolicyExplorer";

import type {
  AutomationPolicy,
  AutomationPolicyRisk,
} from "@/features/automation/policies/components/AutomationPolicyExplorer";

import type {
  OperationalStatus,
} from "@/components/ui/StatusBadge";

import "./AutomationPoliciesPage.css";


/* =========================================================
   OSHA Console
   Automation Policies
   ========================================================= */


/*
 * Policy data remains empty until OSHA's automation-policy
 * and self-healing services are connected.
 *
 * Policy mutations remain disabled until server-side
 * authorization, validation, versioning, and audit
 * persistence are connected.
 */
const POLICIES:
  AutomationPolicy[] = [];


/* =========================================================
   Scope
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


const OWNER_OPTIONS = [
  {
    value: "all",
    label: "All owners",
  },
];


const ACTION_OPTIONS = [
  {
    value: "all",
    label: "All action types",
  },
];


/* =========================================================
   Helpers
   ========================================================= */

function riskStatus(
  risk?: AutomationPolicyRisk,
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
  risk?: AutomationPolicyRisk,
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


function policyStateLabel(
  state?: AutomationPolicy["state"],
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

    case "archived":
      return "Archived";

    default:
      return "Unknown";
  }
}


function modeLabel(
  mode?: AutomationPolicy["mode"],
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


function triggerLabel(
  trigger?: AutomationPolicy["triggerType"],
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
      return "Other";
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


/* =========================================================
   AutomationPoliciesPage
   ========================================================= */

export function AutomationPoliciesPage() {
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
    actionFilter,
    setActionFilter,
  ] = useState("all");

  const [
    selectedPolicy,
    setSelectedPolicy,
  ] = useState<AutomationPolicy | null>(
    null,
  );


  /* -------------------------------------------------------
     Summary
     ------------------------------------------------------- */

  const summary =
    useMemo(() => {
      return POLICIES.reduce(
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
            policy.mode ===
            "autonomous"
          ) {
            result.autonomous += 1;
          }

          if (
            policy.mode ===
            "approval-required"
          ) {
            result.approvalRequired += 1;
          }

          if (
            policy.state ===
              "blocked" ||
            policy.risk ===
              "critical"
          ) {
            result.attention += 1;
          }

          return result;
        },
        {
          total: 0,
          active: 0,
          autonomous: 0,
          approvalRequired: 0,
          attention: 0,
        },
      );
    }, []);


  return (
    <ContentArea
      size="wide"
      className="automation-policies-page"
    >

      {/* ===================================================
          Header
          =================================================== */}

      <PageHeader
        eyebrow="Automation"
        title="Policies"
        description="Manage self-healing policy posture, triggers, execution authority, target scope, operational risk, safeguards, and historical effectiveness."
        status={
          <div className="automation-policies-page__header-status">
            <StatusBadge
              status="unknown"
              label="Awaiting data"
              size="sm"
            />

            <span>
              Last policy change --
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
                <Workflow
                  size={15}
                  strokeWidth={1.8}
                />
              }
            >
              New Policy
            </Button>
          </>
        }
      />


      {/* ===================================================
          Navigation
          =================================================== */}

      <AutomationNavigation />


      {/* ===================================================
          Scope
          =================================================== */}

      <div className="automation-policies-page__scope">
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
          label="Resource Type"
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

        <div className="automation-policies-page__scope-count">
          <Workflow
            size={14}
            strokeWidth={1.8}
            aria-hidden="true"
          />

          <span>
            Policies
          </span>

          <strong>
            {POLICIES.length === 0
              ? "--"
              : summary.total}
          </strong>
        </div>
      </div>


      {/* ===================================================
          Summary
          =================================================== */}

      <ContentSection
        title="Policy Summary"
        description="Current automation authority, policy state, and operational safety posture."
      >
        <ContentGrid columns={4}>
          <StatusCard
            title="Active"
            value={
              POLICIES.length === 0
                ? "--"
                : summary.active
            }
            label="Enabled automation policies"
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
            title="Autonomous"
            value={
              POLICIES.length === 0
                ? "--"
                : summary.autonomous
            }
            label="Autonomous execution enabled"
            icon={
              <Bot
                size={16}
                strokeWidth={1.8}
              />
            }
            status="unknown"
            statusLabel="No data"
          />

          <StatusCard
            title="Approval Required"
            value={
              POLICIES.length === 0
                ? "--"
                : summary.approvalRequired
            }
            label="Require authorization"
            icon={
              <LockKeyhole
                size={16}
                strokeWidth={1.8}
              />
            }
            status="unknown"
            statusLabel="No data"
          />

          <StatusCard
            title="Needs Attention"
            value={
              POLICIES.length === 0
                ? "--"
                : summary.attention
            }
            label="Blocked or critical risk"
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
        title="Automation Policies"
        description="Search and inspect automation policy definitions and safeguards."
      >
        <AutomationPolicyExplorer
          policies={POLICIES}
          onPolicySelect={
            setSelectedPolicy
          }
        />
      </ContentSection>


      {/* ===================================================
          Authority + Coverage
          =================================================== */}

      <ContentSection>
        <ContentGrid columns={12}>
          <Card className="content-span-7">
            <CardHeader
              title="Execution Authority"
              description="Policy distribution by automation authority level."
              icon={
                <Gauge
                  size={16}
                  strokeWidth={1.8}
                />
              }
            />

            <CardContent>
              <div className="automation-policies-page__authority">
                <div>
                  <span>
                    Observe
                  </span>

                  <strong>
                    --
                  </strong>
                </div>

                <div>
                  <span>
                    Recommend
                  </span>

                  <strong>
                    --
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
                    Autonomous
                  </span>

                  <strong>
                    --
                  </strong>
                </div>

                <div>
                  <span>
                    Disabled
                  </span>

                  <strong>
                    --
                  </strong>
                </div>

                <div>
                  <span>
                    Blocked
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
              title="Policy Coverage"
              description="Infrastructure governed by current automation policy."
              icon={
                <Server
                  size={16}
                  strokeWidth={1.8}
                />
              }
            />

            <CardContent>
              <div className="automation-policies-page__coverage">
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
                    Resource Types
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
                    Owner Teams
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
          Safety + Performance
          =================================================== */}

      <ContentSection>
        <ContentGrid columns={12}>
          <Card className="content-span-5">
            <CardHeader
              title="Policy Safeguards"
              description="Safety requirements applied across automation policies."
              icon={
                <ShieldCheck
                  size={16}
                  strokeWidth={1.8}
                />
              }
            />

            <CardContent>
              <div className="automation-policies-page__safeguards">
                <div>
                  <LockKeyhole
                    size={15}
                    strokeWidth={1.8}
                    aria-hidden="true"
                  />

                  <span>
                    Approval Required
                  </span>

                  <strong>
                    --
                  </strong>
                </div>

                <div>
                  <RotateCcw
                    size={15}
                    strokeWidth={1.8}
                    aria-hidden="true"
                  />

                  <span>
                    Rollback Required
                  </span>

                  <strong>
                    --
                  </strong>
                </div>

                <div>
                  <ShieldCheck
                    size={15}
                    strokeWidth={1.8}
                    aria-hidden="true"
                  />

                  <span>
                    Verification Required
                  </span>

                  <strong>
                    --
                  </strong>
                </div>

                <div>
                  <Gauge
                    size={15}
                    strokeWidth={1.8}
                    aria-hidden="true"
                  />

                  <span>
                    Scope Limited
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
              title="Policy Performance"
              description="Historical automation execution effectiveness."
              icon={
                <Activity
                  size={16}
                  strokeWidth={1.8}
                />
              }
            />

            <CardContent>
              <div className="automation-policies-page__performance">
                <div>
                  <span>
                    Total Runs
                  </span>

                  <strong>
                    --
                  </strong>
                </div>

                <div>
                  <span>
                    Success Rate
                  </span>

                  <strong>
                    --
                  </strong>
                </div>

                <div>
                  <span>
                    Failed Runs
                  </span>

                  <strong>
                    --
                  </strong>
                </div>

                <div>
                  <span>
                    Rollbacks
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
          Policy Activity
          =================================================== */}

      <ContentSection
        title="Policy Activity"
        description="Recent policy changes, activations, pauses, blocks, version changes, and safety updates."
      >
        <EmptyState
          title="No policy activity"
          description="Automation policy activity will appear here when policy and audit data are connected."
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
          Policy Detail
          =================================================== */}

      <DetailDrawer
        open={
          selectedPolicy !== null
        }
        title={
          selectedPolicy?.name ??
          "Automation Policy"
        }
        description={
          selectedPolicy?.description
        }
        eyebrow={
          selectedPolicy?.id ??
          "Policy"
        }
        status={
          selectedPolicy ? (
            <StatusBadge
              status={
                selectedPolicy.status ??
                riskStatus(
                  selectedPolicy.risk,
                )
              }
              label={
                riskLabel(
                  selectedPolicy.risk,
                )
              }
              size="sm"
            />
          ) : undefined
        }
        size="lg"
        onClose={() =>
          setSelectedPolicy(null)
        }
        footer={
          selectedPolicy ? (
            <div className="automation-policies-page__drawer-actions">
              <Button
                variant="secondary"
                size="sm"
                disabled
                leftIcon={
                  <PauseCircle
                    size={15}
                    strokeWidth={1.8}
                  />
                }
              >
                Pause Policy
              </Button>

              <Button
                variant="primary"
                size="sm"
                disabled
                leftIcon={
                  <Workflow
                    size={15}
                    strokeWidth={1.8}
                  />
                }
              >
                Edit Policy
              </Button>
            </div>
          ) : undefined
        }
      >
        {selectedPolicy && (
          <div className="automation-policies-page__detail">

            {/* ---------------------------------------------
                Status
                --------------------------------------------- */}

            <div className="automation-policies-page__detail-summary">
              <div>
                <span>
                  State
                </span>

                <strong>
                  {policyStateLabel(
                    selectedPolicy.state,
                  )}
                </strong>
              </div>

              <div>
                <span>
                  Mode
                </span>

                <strong>
                  {modeLabel(
                    selectedPolicy.mode,
                  )}
                </strong>
              </div>

              <div>
                <span>
                  Success Rate
                </span>

                <strong>
                  {formatPercent(
                    selectedPolicy.successRate,
                  )}
                </strong>
              </div>
            </div>


            {/* ---------------------------------------------
                Policy
                --------------------------------------------- */}

            <div className="detail-drawer__section">
              <h3 className="detail-drawer__section-title">
                Policy
              </h3>

              <div className="detail-drawer__field">
                <span className="detail-drawer__field-label">
                  Policy ID
                </span>

                <span className="detail-drawer__field-value monospace">
                  {selectedPolicy.id}
                </span>
              </div>

              <div className="detail-drawer__field">
                <span className="detail-drawer__field-label">
                  Version
                </span>

                <span className="detail-drawer__field-value monospace">
                  {selectedPolicy.policyVersion ??
                    "--"}
                </span>
              </div>

              <div className="detail-drawer__field">
                <span className="detail-drawer__field-label">
                  Owner
                </span>

                <span className="detail-drawer__field-value">
                  {selectedPolicy.ownerTeam ??
                    "--"}
                </span>
              </div>

              <div className="detail-drawer__field">
                <span className="detail-drawer__field-label">
                  Updated
                </span>

                <span className="detail-drawer__field-value monospace">
                  {formatTimestamp(
                    selectedPolicy.updatedAt,
                  )}
                </span>
              </div>
            </div>


            {/* ---------------------------------------------
                Trigger / Action
                --------------------------------------------- */}

            <div className="detail-drawer__section">
              <h3 className="detail-drawer__section-title">
                Automation Logic
              </h3>

              <div className="automation-policies-page__logic">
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
                      selectedPolicy.triggerType,
                    )}
                  </strong>
                </div>

                <div>
                  <Workflow
                    size={15}
                    strokeWidth={1.8}
                    aria-hidden="true"
                  />

                  <span>
                    Action
                  </span>

                  <strong>
                    {selectedPolicy.actionType ??
                      "--"}
                  </strong>
                </div>

                <div>
                  <Server
                    size={15}
                    strokeWidth={1.8}
                    aria-hidden="true"
                  />

                  <span>
                    Resource Type
                  </span>

                  <strong>
                    {selectedPolicy.resourceType ??
                      "--"}
                  </strong>
                </div>

                <div>
                  <Gauge
                    size={15}
                    strokeWidth={1.8}
                    aria-hidden="true"
                  />

                  <span>
                    Maximum Scope
                  </span>

                  <strong>
                    {selectedPolicy.maxAffectedResources !==
                      undefined &&
                    selectedPolicy.maxAffectedResources !==
                      null
                      ? `${formatNumber(
                          selectedPolicy.maxAffectedResources,
                        )} resources`
                      : "--"}
                  </strong>
                </div>
              </div>
            </div>


            {/* ---------------------------------------------
                Scope
                --------------------------------------------- */}

            <div className="detail-drawer__section">
              <h3 className="detail-drawer__section-title">
                Target Scope
              </h3>

              <div className="automation-policies-page__target">
                <div className="automation-policies-page__target-icon">
                  <Server
                    size={18}
                    strokeWidth={1.8}
                    aria-hidden="true"
                  />
                </div>

                <div>
                  <strong>
                    {selectedPolicy.scope ??
                      selectedPolicy.resourceType ??
                      "Unspecified scope"}
                  </strong>

                  <span>
                    {selectedPolicy.environment ??
                      "All environments"}
                  </span>
                </div>
              </div>
            </div>


            {/* ---------------------------------------------
                Safeguards
                --------------------------------------------- */}

            <div className="detail-drawer__section">
              <h3 className="detail-drawer__section-title">
                Safeguards
              </h3>

              <div className="automation-policies-page__detail-safeguards">
                <div
                  className={
                    selectedPolicy.approvalRequired
                      ? "automation-policies-page__safeguard automation-policies-page__safeguard--enabled"
                      : "automation-policies-page__safeguard"
                  }
                >
                  <LockKeyhole
                    size={15}
                    strokeWidth={1.8}
                    aria-hidden="true"
                  />

                  <span>
                    Approval
                  </span>

                  <strong>
                    {selectedPolicy.approvalRequired
                      ? "Required"
                      : "Not required"}
                  </strong>
                </div>

                <div
                  className={
                    selectedPolicy.rollbackRequired
                      ? "automation-policies-page__safeguard automation-policies-page__safeguard--enabled"
                      : "automation-policies-page__safeguard"
                  }
                >
                  <RotateCcw
                    size={15}
                    strokeWidth={1.8}
                    aria-hidden="true"
                  />

                  <span>
                    Rollback
                  </span>

                  <strong>
                    {selectedPolicy.rollbackRequired
                      ? "Required"
                      : "Not required"}
                  </strong>
                </div>

                <div
                  className={
                    selectedPolicy.verificationRequired
                      ? "automation-policies-page__safeguard automation-policies-page__safeguard--enabled"
                      : "automation-policies-page__safeguard"
                  }
                >
                  <ShieldCheck
                    size={15}
                    strokeWidth={1.8}
                    aria-hidden="true"
                  />

                  <span>
                    Verification
                  </span>

                  <strong>
                    {selectedPolicy.verificationRequired
                      ? "Required"
                      : "Not required"}
                  </strong>
                </div>

                <div
                  className={
                    selectedPolicy.emergencyStopEnabled
                      ? "automation-policies-page__safeguard automation-policies-page__safeguard--enabled"
                      : "automation-policies-page__safeguard"
                  }
                >
                  <TriangleAlert
                    size={15}
                    strokeWidth={1.8}
                    aria-hidden="true"
                  />

                  <span>
                    Emergency Stop
                  </span>

                  <strong>
                    {selectedPolicy.emergencyStopEnabled
                      ? "Enabled"
                      : "Disabled"}
                  </strong>
                </div>
              </div>
            </div>


            {/* ---------------------------------------------
                Runtime Limits
                --------------------------------------------- */}

            <div className="detail-drawer__section">
              <h3 className="detail-drawer__section-title">
                Runtime Limits
              </h3>

              <div className="automation-policies-page__limits">
                <div>
                  <span>
                    Cooldown
                  </span>

                  <strong>
                    {selectedPolicy.cooldown ??
                      "--"}
                  </strong>
                </div>

                <div>
                  <span>
                    Timeout
                  </span>

                  <strong>
                    {selectedPolicy.timeout ??
                      "--"}
                  </strong>
                </div>

                <div>
                  <span>
                    Runs
                  </span>

                  <strong>
                    {formatNumber(
                      selectedPolicy.runs,
                    )}
                  </strong>
                </div>

                <div>
                  <span>
                    Successful
                  </span>

                  <strong>
                    {formatNumber(
                      selectedPolicy.successfulRuns,
                    )}
                  </strong>
                </div>

                <div>
                  <span>
                    Failed
                  </span>

                  <strong>
                    {formatNumber(
                      selectedPolicy.failedRuns,
                    )}
                  </strong>
                </div>

                <div>
                  <span>
                    Last Run
                  </span>

                  <strong>
                    {formatTimestamp(
                      selectedPolicy.lastRunAt,
                    )}
                  </strong>
                </div>
              </div>
            </div>


            {/* ---------------------------------------------
                Enforcement Notice
                --------------------------------------------- */}

            <div className="automation-policies-page__warning">
              <ShieldCheck
                size={17}
                strokeWidth={1.8}
                aria-hidden="true"
              />

              <div>
                <strong>
                  Policy authority must be revalidated at execution time
                </strong>

                <span>
                  The automation runtime should validate the active policy version, target scope, authorization mode, risk controls, cooldown, timeout, rollback readiness, verification requirements, and resource locks immediately before execution.
                </span>
              </div>
            </div>


            {/* ---------------------------------------------
                Metadata
                --------------------------------------------- */}

            {selectedPolicy.metadata &&
              Object.keys(
                selectedPolicy.metadata,
              ).length > 0 && (
              <div className="detail-drawer__section">
                <h3 className="detail-drawer__section-title">
                  Metadata
                </h3>

                {Object.entries(
                  selectedPolicy.metadata,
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


export default AutomationPoliciesPage;
