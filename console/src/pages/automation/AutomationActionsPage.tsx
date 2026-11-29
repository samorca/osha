import {
  Activity,
  CheckCircle2,
  Clock3,
  Gauge,
  LockKeyhole,
  RefreshCw,
  RotateCcw,
  Server,
  ShieldCheck,
  Sparkles,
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

import AutomationActionExplorer from "@/features/automation/actions/components/AutomationActionExplorer";

import type {
  AutomationAction,
  AutomationActionRisk,
} from "@/features/automation/actions/components/AutomationActionExplorer";

import type {
  OperationalStatus,
} from "@/components/ui/StatusBadge";

import "./AutomationActionsPage.css";


/* =========================================================
   OSHA Console
   Automation Actions
   ========================================================= */

const ACTIONS:
  AutomationAction[] = [];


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


const PROVIDER_OPTIONS = [
  {
    value: "all",
    label: "All providers",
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

function riskStatus(
  risk?: AutomationActionRisk,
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
  risk?: AutomationActionRisk,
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
  state?: AutomationAction["state"],
): string {
  switch (state) {
    case "available":
      return "Available";

    case "restricted":
      return "Restricted";

    case "disabled":
      return "Disabled";

    case "deprecated":
      return "Deprecated";

    default:
      return "Unknown";
  }
}


function typeLabel(
  type?: AutomationAction["type"],
): string {
  switch (type) {
    case "restart":
      return "Restart";

    case "scale":
      return "Scale";

    case "failover":
      return "Failover";

    case "rollback":
      return "Rollback";

    case "configuration":
      return "Configuration";

    case "cleanup":
      return "Cleanup";

    case "capacity":
      return "Capacity";

    case "repair":
      return "Repair";

    case "optimization":
      return "Optimization";

    case "quarantine":
      return "Quarantine";

    case "custom":
      return "Custom";

    default:
      return "Unknown";
  }
}


function approvalLabel(
  approval?: AutomationAction["approval"],
): string {
  switch (approval) {
    case "required":
      return "Required";

    case "policy":
      return "Policy";

    case "automatic":
      return "Automatic";

    case "none":
      return "None";

    default:
      return "Unknown";
  }
}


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
   AutomationActionsPage
   ========================================================= */

export function AutomationActionsPage() {
  const [
    environmentFilter,
    setEnvironmentFilter,
  ] = useState("all");

  const [
    resourceFilter,
    setResourceFilter,
  ] = useState("all");

  const [
    providerFilter,
    setProviderFilter,
  ] = useState("all");

  const [
    executorFilter,
    setExecutorFilter,
  ] = useState("all");

  const [
    selectedAction,
    setSelectedAction,
  ] = useState<AutomationAction | null>(
    null,
  );


  const summary =
    useMemo(() => {
      return ACTIONS.reduce(
        (
          result,
          action,
        ) => {
          result.total += 1;

          if (
            action.state ===
            "available"
          ) {
            result.available += 1;
          }

          if (
            action.state ===
            "restricted"
          ) {
            result.restricted += 1;
          }

          if (
            action.approval ===
            "required"
          ) {
            result.approvalRequired += 1;
          }

          if (
            action.risk ===
              "critical" ||
            action.risk ===
              "high"
          ) {
            result.highRisk += 1;
          }

          return result;
        },
        {
          total: 0,
          available: 0,
          restricted: 0,
          approvalRequired: 0,
          highRisk: 0,
        },
      );
    }, []);


  return (
    <ContentArea
      size="wide"
      className="automation-actions-page"
    >
      <PageHeader
        eyebrow="Automation"
        title="Actions"
        description="Inspect automation action capabilities, target scope, execution risk, authorization requirements, rollback support, verification, and historical reliability."
        status={
          <div className="automation-actions-page__header-status">
            <StatusBadge
              status="unknown"
              label="Awaiting data"
              size="sm"
            />

            <span>
              Action registry --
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

      <div className="automation-actions-page__scope">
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
          label="Provider"
          value={providerFilter}
          onChange={(event) =>
            setProviderFilter(
              event.target.value,
            )
          }
          options={PROVIDER_OPTIONS}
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

        <div className="automation-actions-page__scope-count">
          <Wrench
            size={14}
            strokeWidth={1.8}
            aria-hidden="true"
          />

          <span>
            Actions
          </span>

          <strong>
            {ACTIONS.length === 0
              ? "--"
              : summary.total}
          </strong>
        </div>
      </div>


      {/* ===================================================
          Summary
          =================================================== */}

      <ContentSection
        title="Action Summary"
        description="Current automation capabilities and execution constraints."
      >
        <ContentGrid columns={4}>
          <StatusCard
            title="Available"
            value={
              ACTIONS.length === 0
                ? "--"
                : summary.available
            }
            label="Available for policy use"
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
            title="Restricted"
            value={
              ACTIONS.length === 0
                ? "--"
                : summary.restricted
            }
            label="Restricted execution"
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
            title="Approval Required"
            value={
              ACTIONS.length === 0
                ? "--"
                : summary.approvalRequired
            }
            label="Explicit authorization required"
            icon={
              <ShieldCheck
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
              ACTIONS.length === 0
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
        </ContentGrid>
      </ContentSection>


      {/* ===================================================
          Explorer
          =================================================== */}

      <ContentSection
        title="Action Registry"
        description="Search and inspect automation actions available to self-healing policies."
      >
        <AutomationActionExplorer
          actions={ACTIONS}
          onActionSelect={
            setSelectedAction
          }
        />
      </ContentSection>


      {/* ===================================================
          Capability Coverage
          =================================================== */}

      <ContentSection>
        <ContentGrid columns={12}>
          <Card className="content-span-7">
            <CardHeader
              title="Action Coverage"
              description="Automation capability coverage by target and policy."
              icon={
                <Activity
                  size={16}
                  strokeWidth={1.8}
                />
              }
            />

            <CardContent>
              <div className="automation-actions-page__coverage">
                <div>
                  <span>
                    Resource Types
                  </span>
                  <strong>--</strong>
                </div>

                <div>
                  <span>
                    Environments
                  </span>
                  <strong>--</strong>
                </div>

                <div>
                  <span>
                    Providers
                  </span>
                  <strong>--</strong>
                </div>

                <div>
                  <span>
                    Executors
                  </span>
                  <strong>--</strong>
                </div>

                <div>
                  <span>
                    Policies
                  </span>
                  <strong>--</strong>
                </div>

                <div>
                  <span>
                    Executions
                  </span>
                  <strong>--</strong>
                </div>
              </div>
            </CardContent>
          </Card>


          <Card className="content-span-5">
            <CardHeader
              title="Action Types"
              description="Automation action capability distribution."
              icon={
                <Wrench
                  size={16}
                  strokeWidth={1.8}
                />
              }
            />

            <CardContent>
              <div className="automation-actions-page__types">
                <div>
                  <span>Restart</span>
                  <strong>--</strong>
                </div>

                <div>
                  <span>Scale</span>
                  <strong>--</strong>
                </div>

                <div>
                  <span>Failover</span>
                  <strong>--</strong>
                </div>

                <div>
                  <span>Rollback</span>
                  <strong>--</strong>
                </div>

                <div>
                  <span>Repair</span>
                  <strong>--</strong>
                </div>

                <div>
                  <span>Optimization</span>
                  <strong>--</strong>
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
              title="Action Safeguards"
              description="Safety capabilities supported by registered actions."
              icon={
                <ShieldCheck
                  size={16}
                  strokeWidth={1.8}
                />
              }
            />

            <CardContent>
              <div className="automation-actions-page__safeguards">
                <div>
                  <RotateCcw
                    size={15}
                    strokeWidth={1.8}
                    aria-hidden="true"
                  />

                  <span>
                    Rollback Supported
                  </span>

                  <strong>--</strong>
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

                  <strong>--</strong>
                </div>

                <div>
                  <Sparkles
                    size={15}
                    strokeWidth={1.8}
                    aria-hidden="true"
                  />

                  <span>
                    Dry Run Supported
                  </span>

                  <strong>--</strong>
                </div>

                <div>
                  <LockKeyhole
                    size={15}
                    strokeWidth={1.8}
                    aria-hidden="true"
                  />

                  <span>
                    Concurrency Protected
                  </span>

                  <strong>--</strong>
                </div>
              </div>
            </CardContent>
          </Card>


          <Card className="content-span-7">
            <CardHeader
              title="Action Performance"
              description="Historical action execution reliability."
              icon={
                <Gauge
                  size={16}
                  strokeWidth={1.8}
                />
              }
            />

            <CardContent>
              <div className="automation-actions-page__performance">
                <div>
                  <span>
                    Executions
                  </span>
                  <strong>--</strong>
                </div>

                <div>
                  <span>
                    Success Rate
                  </span>
                  <strong>--</strong>
                </div>

                <div>
                  <span>
                    Failed
                  </span>
                  <strong>--</strong>
                </div>

                <div>
                  <span>
                    Last Execution
                  </span>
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
        title="Action Activity"
        description="Recent registry changes, restrictions, executions, failures, and safeguard updates."
      >
        <EmptyState
          title="No action activity"
          description="Automation action activity will appear here when registry and runtime data are connected."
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
          Detail
          =================================================== */}

      <DetailDrawer
        open={
          selectedAction !== null
        }
        title={
          selectedAction?.name ??
          "Automation Action"
        }
        description={
          selectedAction?.description
        }
        eyebrow={
          selectedAction?.id ??
          "Action"
        }
        status={
          selectedAction ? (
            <StatusBadge
              status={
                selectedAction.status ??
                riskStatus(
                  selectedAction.risk,
                )
              }
              label={
                riskLabel(
                  selectedAction.risk,
                )
              }
              size="sm"
            />
          ) : undefined
        }
        size="lg"
        onClose={() =>
          setSelectedAction(null)
        }
      >
        {selectedAction && (
          <div className="automation-actions-page__detail">

            {/* ---------------------------------------------
                Summary
                --------------------------------------------- */}

            <div className="automation-actions-page__detail-summary">
              <div>
                <span>State</span>

                <strong>
                  {stateLabel(
                    selectedAction.state,
                  )}
                </strong>
              </div>

              <div>
                <span>Approval</span>

                <strong>
                  {approvalLabel(
                    selectedAction.approval,
                  )}
                </strong>
              </div>

              <div>
                <span>Success Rate</span>

                <strong>
                  {formatPercent(
                    selectedAction.successRate,
                  )}
                </strong>
              </div>
            </div>


            {/* ---------------------------------------------
                Definition
                --------------------------------------------- */}

            <div className="detail-drawer__section">
              <h3 className="detail-drawer__section-title">
                Action Definition
              </h3>

              <div className="detail-drawer__field">
                <span className="detail-drawer__field-label">
                  Action ID
                </span>

                <span className="detail-drawer__field-value monospace">
                  {selectedAction.id}
                </span>
              </div>

              <div className="detail-drawer__field">
                <span className="detail-drawer__field-label">
                  Type
                </span>

                <span className="detail-drawer__field-value">
                  {typeLabel(
                    selectedAction.type,
                  )}
                </span>
              </div>

              <div className="detail-drawer__field">
                <span className="detail-drawer__field-label">
                  Provider
                </span>

                <span className="detail-drawer__field-value">
                  {selectedAction.provider ??
                    "--"}
                </span>
              </div>

              <div className="detail-drawer__field">
                <span className="detail-drawer__field-label">
                  Executor
                </span>

                <span className="detail-drawer__field-value monospace">
                  {selectedAction.executor ??
                    "--"}
                </span>
              </div>

              <div className="detail-drawer__field">
                <span className="detail-drawer__field-label">
                  Updated
                </span>

                <span className="detail-drawer__field-value monospace">
                  {formatTimestamp(
                    selectedAction.updatedAt,
                  )}
                </span>
              </div>
            </div>


            {/* ---------------------------------------------
                Target
                --------------------------------------------- */}

            <div className="detail-drawer__section">
              <h3 className="detail-drawer__section-title">
                Target Scope
              </h3>

              <div className="automation-actions-page__target">
                <div className="automation-actions-page__target-icon">
                  <Server
                    size={18}
                    strokeWidth={1.8}
                    aria-hidden="true"
                  />
                </div>

                <div>
                  <strong>
                    {selectedAction.scope ??
                      selectedAction.resourceType ??
                      "Unspecified scope"}
                  </strong>

                  <span>
                    {selectedAction.environment ??
                      "All environments"}
                  </span>
                </div>
              </div>
            </div>


            {/* ---------------------------------------------
                Runtime Constraints
                --------------------------------------------- */}

            <div className="detail-drawer__section">
              <h3 className="detail-drawer__section-title">
                Runtime Constraints
              </h3>

              <div className="automation-actions-page__constraints">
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
                    {selectedAction.maxAffectedResources !==
                      undefined &&
                    selectedAction.maxAffectedResources !==
                      null
                      ? `${displayNumber(
                          selectedAction.maxAffectedResources,
                        )} resources`
                      : "--"}
                  </strong>
                </div>

                <div>
                  <Clock3
                    size={15}
                    strokeWidth={1.8}
                    aria-hidden="true"
                  />

                  <span>
                    Timeout
                  </span>

                  <strong>
                    {selectedAction.timeout ??
                      "--"}
                  </strong>
                </div>

                <div>
                  <Clock3
                    size={15}
                    strokeWidth={1.8}
                    aria-hidden="true"
                  />

                  <span>
                    Cooldown
                  </span>

                  <strong>
                    {selectedAction.cooldown ??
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
                    Policy Usage
                  </span>

                  <strong>
                    {displayNumber(
                      selectedAction.policyCount,
                    )}
                  </strong>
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

              <div className="automation-actions-page__detail-safeguards">
                <div
                  className={
                    selectedAction.rollbackSupported
                      ? "automation-actions-page__safeguard automation-actions-page__safeguard--enabled"
                      : "automation-actions-page__safeguard"
                  }
                >
                  <RotateCcw
                    size={15}
                    strokeWidth={1.8}
                    aria-hidden="true"
                  />

                  <span>Rollback</span>

                  <strong>
                    {selectedAction.rollbackSupported
                      ? "Supported"
                      : "Unavailable"}
                  </strong>
                </div>

                <div
                  className={
                    selectedAction.verificationRequired
                      ? "automation-actions-page__safeguard automation-actions-page__safeguard--enabled"
                      : "automation-actions-page__safeguard"
                  }
                >
                  <ShieldCheck
                    size={15}
                    strokeWidth={1.8}
                    aria-hidden="true"
                  />

                  <span>Verification</span>

                  <strong>
                    {selectedAction.verificationRequired
                      ? "Required"
                      : "Optional"}
                  </strong>
                </div>

                <div
                  className={
                    selectedAction.dryRunSupported
                      ? "automation-actions-page__safeguard automation-actions-page__safeguard--enabled"
                      : "automation-actions-page__safeguard"
                  }
                >
                  <Sparkles
                    size={15}
                    strokeWidth={1.8}
                    aria-hidden="true"
                  />

                  <span>Dry Run</span>

                  <strong>
                    {selectedAction.dryRunSupported
                      ? "Supported"
                      : "Unavailable"}
                  </strong>
                </div>

                <div
                  className={
                    selectedAction.concurrencyProtected
                      ? "automation-actions-page__safeguard automation-actions-page__safeguard--enabled"
                      : "automation-actions-page__safeguard"
                  }
                >
                  <LockKeyhole
                    size={15}
                    strokeWidth={1.8}
                    aria-hidden="true"
                  />

                  <span>
                    Concurrency
                  </span>

                  <strong>
                    {selectedAction.concurrencyProtected
                      ? "Protected"
                      : "Unprotected"}
                  </strong>
                </div>
              </div>
            </div>


            {/* ---------------------------------------------
                Execution History
                --------------------------------------------- */}

            <div className="detail-drawer__section">
              <h3 className="detail-drawer__section-title">
                Execution History
              </h3>

              <div className="automation-actions-page__history">
                <div>
                  <span>
                    Executions
                  </span>

                  <strong>
                    {displayNumber(
                      selectedAction.executionCount,
                    )}
                  </strong>
                </div>

                <div>
                  <span>
                    Success Rate
                  </span>

                  <strong>
                    {formatPercent(
                      selectedAction.successRate,
                    )}
                  </strong>
                </div>

                <div>
                  <span>
                    Last Execution
                  </span>

                  <strong>
                    {formatTimestamp(
                      selectedAction.lastExecutedAt,
                    )}
                  </strong>
                </div>
              </div>
            </div>


            {/* ---------------------------------------------
                Enforcement Notice
                --------------------------------------------- */}

            <div className="automation-actions-page__warning">
              <ShieldCheck
                size={17}
                strokeWidth={1.8}
                aria-hidden="true"
              />

              <div>
                <strong>
                  Action availability does not grant execution authority
                </strong>

                <span>
                  The automation runtime must evaluate the active policy, authorization requirement, target scope, current resource identity, concurrency lock, cooldown, rollback support, and verification requirements before execution.
                </span>
              </div>
            </div>


            {/* ---------------------------------------------
                Metadata
                --------------------------------------------- */}

            {selectedAction.metadata &&
              Object.keys(
                selectedAction.metadata,
              ).length > 0 && (
              <div className="detail-drawer__section">
                <h3 className="detail-drawer__section-title">
                  Metadata
                </h3>

                {Object.entries(
                  selectedAction.metadata,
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


export default AutomationActionsPage;
