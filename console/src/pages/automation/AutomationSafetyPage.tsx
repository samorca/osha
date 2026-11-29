import {
  AlertOctagon,
  CheckCircle2,
  Gauge,
  History,
  KeyRound,
  LockKeyhole,
  RefreshCw,
  RotateCcw,
  Server,
  ShieldCheck,
  TriangleAlert,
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

import SafetyControlPanel from "@/features/automation/safety/components/SafetyControlPanel";

import type {
  AutomationSafetyControl,
  AutomationSafetySummary,
  SafetyControlState,
} from "@/features/automation/safety/components/SafetyControlPanel";

import type {
  OperationalStatus,
} from "@/components/ui/StatusBadge";

import "./AutomationSafetyPage.css";


/* =========================================================
   OSHA Console
   Automation Safety
   ========================================================= */


/*
 * Safety state remains undefined until automation policy,
 * authorization, runtime, verification, and audit services
 * are connected.
 *
 * Emergency-stop mutation is intentionally disabled here.
 */
const SAFETY:
  AutomationSafetySummary | undefined =
  undefined;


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


const RESOURCE_OPTIONS = [
  {
    value: "all",
    label: "All resource types",
  },
];


/* =========================================================
   Helpers
   ========================================================= */

function controlStatus(
  state?: SafetyControlState,
): OperationalStatus {
  switch (state) {
    case "enforced":
      return "healthy";

    case "monitoring":
      return "info";

    case "warning":
      return "warning";

    case "violated":
      return "critical";

    default:
      return "unknown";
  }
}


function controlStateLabel(
  state?: SafetyControlState,
): string {
  switch (state) {
    case "enforced":
      return "Enforced";

    case "monitoring":
      return "Monitoring";

    case "warning":
      return "Warning";

    case "violated":
      return "Violated";

    case "disabled":
      return "Disabled";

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


function displayValue(
  value?: string | number | null,
  unit?: string,
): string {
  if (
    value === undefined ||
    value === null ||
    value === ""
  ) {
    return "--";
  }

  const formatted =
    typeof value === "number"
      ? new Intl.NumberFormat(
          undefined,
        ).format(value)
      : value;

  return unit
    ? `${formatted} ${unit}`
    : String(formatted);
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
   AutomationSafetyPage
   ========================================================= */

export function AutomationSafetyPage() {
  const [
    environmentFilter,
    setEnvironmentFilter,
  ] = useState("all");

  const [
    policyFilter,
    setPolicyFilter,
  ] = useState("all");

  const [
    resourceFilter,
    setResourceFilter,
  ] = useState("all");

  const [
    selectedControl,
    setSelectedControl,
  ] = useState<AutomationSafetyControl | null>(
    null,
  );


  const summary =
    useMemo(() => {
      const result = {
        total: 0,
        enforced: 0,
        warning: 0,
        violated: 0,
      };


      for (
        const control of
          SAFETY?.controls ?? []
      ) {
        result.total += 1;

        if (
          control.state ===
          "enforced"
        ) {
          result.enforced += 1;
        }

        if (
          control.state ===
          "warning"
        ) {
          result.warning += 1;
        }

        if (
          control.state ===
          "violated"
        ) {
          result.violated += 1;
        }
      }


      return result;
    }, []);


  return (
    <ContentArea
      size="wide"
      className="automation-safety-page"
    >

      {/* ===================================================
          Header
          =================================================== */}

      <PageHeader
        eyebrow="Automation"
        title="Safety"
        description="Monitor automation authorization, blast-radius limits, concurrency protection, cooldowns, timeouts, rollback readiness, verification, emergency-stop state, and audit enforcement."
        status={
          <div className="automation-safety-page__header-status">
            <StatusBadge
              status={
                SAFETY?.status ??
                "unknown"
              }
              label={
                SAFETY
                  ? "Safety posture"
                  : "Awaiting data"
              }
              size="sm"
            />

            <span>
              Last evaluation{" "}
              {formatTimestamp(
                SAFETY?.lastEvaluationAt,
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
              variant="secondary"
              size="sm"
              disabled
              leftIcon={
                <AlertOctagon
                  size={15}
                  strokeWidth={1.8}
                />
              }
            >
              Emergency Stop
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

      <div className="automation-safety-page__scope">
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

        <div className="automation-safety-page__scope-count">
          <ShieldCheck
            size={14}
            strokeWidth={1.8}
            aria-hidden="true"
          />

          <span>
            Controls
          </span>

          <strong>
            {SAFETY
              ? summary.total
              : "--"}
          </strong>
        </div>
      </div>


      {/* ===================================================
          Safety Summary
          =================================================== */}

      <ContentSection
        title="Safety Posture"
        description="Current automation guardrail enforcement and violation state."
      >
        <ContentGrid columns={4}>
          <StatusCard
            title="Enforced"
            value={
              SAFETY
                ? summary.enforced
                : "--"
            }
            label="Controls actively enforced"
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
            title="Warnings"
            value={
              SAFETY
                ? summary.warning
                : "--"
            }
            label="Controls requiring review"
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
            title="Violations"
            value={
              SAFETY
                ? summary.violated
                : "--"
            }
            label="Active guardrail violations"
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
            title="Blocked Runs"
            value={
              SAFETY
                ? displayNumber(
                    SAFETY.blockedRuns,
                  )
                : "--"
            }
            label="Runs blocked by safety controls"
            icon={
              <LockKeyhole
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
          Main Safety Control Panel
          =================================================== */}

      <ContentSection
        title="Automation Guardrails"
        description="Safety controls evaluated before and during automation execution."
      >
        <SafetyControlPanel
          safety={SAFETY}
          onControlSelect={
            setSelectedControl
          }
        />
      </ContentSection>


      {/* ===================================================
          Enforcement Runtime
          =================================================== */}

      <ContentSection>
        <ContentGrid columns={12}>
          <Card className="content-span-7">
            <CardHeader
              title="Enforcement Runtime"
              description="Safety evaluator, authorization, locking, and verification service state."
              icon={
                <ShieldCheck
                  size={16}
                  strokeWidth={1.8}
                />
              }
            />

            <CardContent>
              <div className="automation-safety-page__runtime">
                <div>
                  <span>
                    Policy Evaluator
                  </span>

                  <StatusBadge
                    status="unknown"
                    label="Unknown"
                    size="sm"
                  />
                </div>

                <div>
                  <span>
                    Authorization
                  </span>

                  <StatusBadge
                    status="unknown"
                    label="Unknown"
                    size="sm"
                  />
                </div>

                <div>
                  <span>
                    Execution Locking
                  </span>

                  <StatusBadge
                    status="unknown"
                    label="Unknown"
                    size="sm"
                  />
                </div>

                <div>
                  <span>
                    Verification
                  </span>

                  <StatusBadge
                    status="unknown"
                    label="Unknown"
                    size="sm"
                  />
                </div>

                <div>
                  <span>
                    Audit Persistence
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

                  <strong>
                    --
                  </strong>
                </div>
              </div>
            </CardContent>
          </Card>


          <Card className="content-span-5">
            <CardHeader
              title="Execution Boundaries"
              description="Global automation execution limits."
              icon={
                <Gauge
                  size={16}
                  strokeWidth={1.8}
                />
              }
            />

            <CardContent>
              <div className="automation-safety-page__boundaries">
                <div>
                  <span>
                    Maximum Scope
                  </span>

                  <strong>
                    {SAFETY
                      ? displayValue(
                          SAFETY.maxAffectedResources,
                          "resources",
                        )
                      : "--"}
                  </strong>
                </div>

                <div>
                  <span>
                    Concurrent Runs
                  </span>

                  <strong>
                    {SAFETY
                      ? displayNumber(
                          SAFETY.maxConcurrentRuns,
                        )
                      : "--"}
                  </strong>
                </div>

                <div>
                  <span>
                    Default Timeout
                  </span>

                  <strong>
                    {SAFETY?.defaultTimeout ??
                      "--"}
                  </strong>
                </div>

                <div>
                  <span>
                    Default Cooldown
                  </span>

                  <strong>
                    {SAFETY?.defaultCooldown ??
                      "--"}
                  </strong>
                </div>
              </div>
            </CardContent>
          </Card>
        </ContentGrid>
      </ContentSection>


      {/* ===================================================
          Required Controls
          =================================================== */}

      <ContentSection>
        <ContentGrid columns={12}>
          <Card className="content-span-5">
            <CardHeader
              title="Policy Requirements"
              description="Automation policies requiring explicit safety controls."
              icon={
                <KeyRound
                  size={16}
                  strokeWidth={1.8}
                />
              }
            />

            <CardContent>
              <div className="automation-safety-page__requirements">
                <div>
                  <KeyRound
                    size={15}
                    strokeWidth={1.8}
                    aria-hidden="true"
                  />

                  <span>
                    Approval Required
                  </span>

                  <strong>
                    {SAFETY
                      ? displayNumber(
                          SAFETY.approvalRequiredPolicies,
                        )
                      : "--"}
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
                    {SAFETY
                      ? displayNumber(
                          SAFETY.rollbackRequiredPolicies,
                        )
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
                    Verification Required
                  </span>

                  <strong>
                    {SAFETY
                      ? displayNumber(
                          SAFETY.verificationRequiredPolicies,
                        )
                      : "--"}
                  </strong>
                </div>

                <div>
                  <Server
                    size={15}
                    strokeWidth={1.8}
                    aria-hidden="true"
                  />

                  <span>
                    Protected Resources
                  </span>

                  <strong>
                    {SAFETY
                      ? displayNumber(
                          SAFETY.protectedResources,
                        )
                      : "--"}
                  </strong>
                </div>
              </div>
            </CardContent>
          </Card>


          <Card className="content-span-7">
            <CardHeader
              title="Safety Violations"
              description="Recent blocked actions, exceeded limits, authorization failures, and guardrail violations."
              icon={
                <TriangleAlert
                  size={16}
                  strokeWidth={1.8}
                />
              }
            />

            <CardContent>
              <EmptyState
                title="No safety violation data"
                description="Blocked runs and automation safety violations will appear here when enforcement data is connected."
                icon={
                  <ShieldCheck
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
          Audit
          =================================================== */}

      <ContentSection
        title="Safety Audit Activity"
        description="Policy evaluations, emergency-stop changes, authorization decisions, guardrail violations, and safety configuration changes."
      >
        <EmptyState
          title="No automation safety audit activity"
          description="Safety audit events will appear here when audit records are connected."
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
          Selected Control
          =================================================== */}

      <DetailDrawer
        open={
          selectedControl !== null
        }
        title={
          selectedControl?.name ??
          "Safety Control"
        }
        description={
          selectedControl?.description
        }
        eyebrow={
          selectedControl?.id ??
          "Guardrail"
        }
        status={
          selectedControl ? (
            <StatusBadge
              status={
                selectedControl.status ??
                controlStatus(
                  selectedControl.state,
                )
              }
              label={
                controlStateLabel(
                  selectedControl.state,
                )
              }
              size="sm"
            />
          ) : undefined
        }
        size="lg"
        onClose={() =>
          setSelectedControl(null)
        }
      >
        {selectedControl && (
          <div className="automation-safety-page__detail">

            <div className="automation-safety-page__detail-summary">
              <div>
                <span>
                  Current
                </span>

                <strong>
                  {displayValue(
                    selectedControl.currentValue,
                    selectedControl.unit,
                  )}
                </strong>
              </div>

              <div>
                <span>
                  Limit
                </span>

                <strong>
                  {displayValue(
                    selectedControl.configuredLimit,
                    selectedControl.unit,
                  )}
                </strong>
              </div>

              <div>
                <span>
                  Policies
                </span>

                <strong>
                  {displayNumber(
                    selectedControl.policyCount,
                  )}
                </strong>
              </div>
            </div>


            <div className="detail-drawer__section">
              <h3 className="detail-drawer__section-title">
                Control
              </h3>

              <div className="detail-drawer__field">
                <span className="detail-drawer__field-label">
                  Control ID
                </span>

                <span className="detail-drawer__field-value monospace">
                  {selectedControl.id}
                </span>
              </div>

              <div className="detail-drawer__field">
                <span className="detail-drawer__field-label">
                  Category
                </span>

                <span className="detail-drawer__field-value">
                  {selectedControl.category ??
                    "Other"}
                </span>
              </div>

              <div className="detail-drawer__field">
                <span className="detail-drawer__field-label">
                  State
                </span>

                <span className="detail-drawer__field-value">
                  {controlStateLabel(
                    selectedControl.state,
                  )}
                </span>
              </div>

              <div className="detail-drawer__field">
                <span className="detail-drawer__field-label">
                  Last Evaluated
                </span>

                <span className="detail-drawer__field-value monospace">
                  {formatTimestamp(
                    selectedControl.lastEvaluatedAt,
                  )}
                </span>
              </div>
            </div>


            <div className="automation-safety-page__drawer-notice">
              <LockKeyhole
                size={17}
                strokeWidth={1.8}
                aria-hidden="true"
              />

              <div>
                <strong>
                  Enforcement boundary
                </strong>

                <span>
                  This UI reports safety state. The execution service must independently validate this control before accepting or continuing an automation run.
                </span>
              </div>
            </div>


            {selectedControl.metadata &&
              Object.keys(
                selectedControl.metadata,
              ).length > 0 && (
              <div className="detail-drawer__section">
                <h3 className="detail-drawer__section-title">
                  Metadata
                </h3>

                {Object.entries(
                  selectedControl.metadata,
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


export default AutomationSafetyPage;
