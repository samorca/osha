import {
  AlertOctagon,
  CheckCircle2,
  Clock3,
  FileCheck2,
  Gavel,
  LockKeyhole,
  RefreshCw,
  Scale,
  ShieldAlert,
  ShieldCheck,
  TriangleAlert,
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
import StatusBadge from "@/components/ui/StatusBadge";

import StatusCard from "@/features/dashboard/components/StatusCard";

import SecurityNavigation from "@/features/security/components/SecurityNavigation";

import SecurityPolicyPanel from "@/features/security/policies/components/SecurityPolicyPanel";

import type {
  SecurityPolicyControlFamily,
  SecurityPolicyDriftState,
  SecurityPolicyEnforcementMode,
  SecurityPolicyEvaluation,
  SecurityPolicyEvaluationResult,
  SecurityPolicyException,
  SecurityPolicyExceptionState,
  SecurityPolicyRecord,
  SecurityPolicyState,
  SecurityPolicySummary,
  SecurityPolicyViolation,
  SecurityPolicyViolationSeverity,
  SecurityPolicyViolationState,
} from "@/features/security/policies/components/SecurityPolicyPanel";

import type {
  OperationalStatus,
} from "@/components/ui/StatusBadge";

import "./SecurityPoliciesPage.css";


/* =========================================================
   OSHA Console
   Security Policies
   ========================================================= */

/*
 * Security policy posture remains empty until policy-engine,
 * configuration, control-evaluation, exception-management,
 * identity, authorization, asset, evidence, and audit
 * services are connected.
 *
 * The browser may display policy state and evidence, but it
 * must never become the policy enforcement authority.
 */
const SECURITY_POLICIES:
  SecurityPolicySummary | undefined =
  undefined;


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


function normalizeRate(
  value?: number | null,
): number | null {
  if (
    value === undefined ||
    value === null ||
    !Number.isFinite(value)
  ) {
    return null;
  }

  return Math.min(
    1,
    Math.max(0, value),
  );
}


function formatRate(
  value?: number | null,
): string {
  const rate =
    normalizeRate(value);

  if (rate === null) {
    return "--";
  }

  return new Intl.NumberFormat(
    undefined,
    {
      style: "percent",
      maximumFractionDigits: 1,
    },
  ).format(rate);
}


function rateWidth(
  value?: number | null,
): string {
  const rate =
    normalizeRate(value);

  return rate === null
    ? "0%"
    : `${rate * 100}%`;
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


function formatDuration(
  value?: number | null,
): string {
  if (
    value === undefined ||
    value === null ||
    !Number.isFinite(value)
  ) {
    return "--";
  }

  if (value >= 60_000) {
    return `${new Intl.NumberFormat(
      undefined,
      {
        maximumFractionDigits: 1,
      },
    ).format(
      value / 60_000,
    )}m`;
  }

  if (value >= 1000) {
    return `${new Intl.NumberFormat(
      undefined,
      {
        maximumFractionDigits: 1,
      },
    ).format(
      value / 1000,
    )}s`;
  }

  return `${Math.round(value)}ms`;
}


function policyStateLabel(
  value?: SecurityPolicyState,
): string {
  switch (value) {
    case "active":
      return "Active";
    case "draft":
      return "Draft";
    case "paused":
      return "Paused";
    case "superseded":
      return "Superseded";
    case "deprecated":
      return "Deprecated";
    case "invalid":
      return "Invalid";
    default:
      return "Unknown";
  }
}


function policyStateStatus(
  value?: SecurityPolicyState,
): OperationalStatus {
  switch (value) {
    case "active":
      return "healthy";
    case "draft":
    case "paused":
      return "warning";
    case "invalid":
      return "critical";
    case "superseded":
    case "deprecated":
      return "info";
    default:
      return "unknown";
  }
}


function enforcementLabel(
  value?: SecurityPolicyEnforcementMode,
): string {
  switch (value) {
    case "enforce":
      return "Enforce";
    case "monitor":
      return "Monitor";
    case "audit":
      return "Audit";
    case "disabled":
      return "Disabled";
    default:
      return "Unknown";
  }
}


function enforcementStatus(
  value?: SecurityPolicyEnforcementMode,
): OperationalStatus {
  switch (value) {
    case "enforce":
      return "healthy";
    case "monitor":
    case "audit":
      return "warning";
    case "disabled":
      return "critical";
    default:
      return "unknown";
  }
}


function controlFamilyLabel(
  value: SecurityPolicyControlFamily,
): string {
  switch (value) {
    case "identity":
      return "Identity";
    case "access":
      return "Access";
    case "authentication":
      return "Authentication";
    case "secrets":
      return "Secrets";
    case "vulnerability":
      return "Vulnerability";
    case "configuration":
      return "Configuration";
    case "network":
      return "Network";
    case "data":
      return "Data";
    case "application":
      return "Application";
    case "cloud":
      return "Cloud";
    case "container":
      return "Container";
    case "model":
      return "Model";
    case "logging":
      return "Logging";
    case "retention":
      return "Retention";
    case "governance":
      return "Governance";
    default:
      return "Other";
  }
}


function evaluationLabel(
  value?: SecurityPolicyEvaluationResult,
): string {
  switch (value) {
    case "pass":
      return "Pass";
    case "fail":
      return "Fail";
    case "error":
      return "Error";
    case "not-applicable":
      return "N/A";
    case "not-evaluated":
      return "Not Evaluated";
    default:
      return "Unknown";
  }
}


function evaluationStatus(
  value?: SecurityPolicyEvaluationResult,
): OperationalStatus {
  switch (value) {
    case "pass":
      return "healthy";
    case "fail":
    case "error":
      return "critical";
    case "not-applicable":
    case "not-evaluated":
      return "info";
    default:
      return "unknown";
  }
}


function driftLabel(
  value?: SecurityPolicyDriftState,
): string {
  switch (value) {
    case "in-sync":
      return "In Sync";
    case "drifted":
      return "Drifted";
    default:
      return "Unknown";
  }
}


function driftStatus(
  value?: SecurityPolicyDriftState,
): OperationalStatus {
  switch (value) {
    case "in-sync":
      return "healthy";
    case "drifted":
      return "critical";
    default:
      return "unknown";
  }
}


function violationSeverityLabel(
  value: SecurityPolicyViolationSeverity,
): string {
  switch (value) {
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


function violationSeverityStatus(
  value: SecurityPolicyViolationSeverity,
): OperationalStatus {
  switch (value) {
    case "critical":
    case "high":
      return "critical";
    case "medium":
      return "warning";
    default:
      return "info";
  }
}


function violationStateLabel(
  value?: SecurityPolicyViolationState,
): string {
  switch (value) {
    case "open":
      return "Open";
    case "investigating":
      return "Investigating";
    case "in-progress":
      return "In Progress";
    case "resolved":
      return "Resolved";
    case "accepted":
      return "Accepted";
    case "suppressed":
      return "Suppressed";
    case "false-positive":
      return "False Positive";
    default:
      return "Unknown";
  }
}


function exceptionLabel(
  value: SecurityPolicyExceptionState,
): string {
  switch (value) {
    case "requested":
      return "Requested";
    case "approved":
      return "Approved";
    case "rejected":
      return "Rejected";
    case "expired":
      return "Expired";
    case "revoked":
      return "Revoked";
    default:
      return "Unknown";
  }
}


function exceptionStatus(
  value: SecurityPolicyExceptionState,
): OperationalStatus {
  switch (value) {
    case "requested":
    case "approved":
      return "warning";
    case "rejected":
    case "expired":
    case "revoked":
      return "critical";
    default:
      return "unknown";
  }
}


function ownerName(
  policy?: SecurityPolicyRecord,
): string {
  return (
    policy?.owner?.displayName ??
    policy?.owner?.team ??
    policy?.owner?.email ??
    "Unassigned"
  );
}


function targetName(
  target?:
    | SecurityPolicyRecord["targets"] extends
        Array<infer Target>
        ? Target
        : never
    | SecurityPolicyViolation["target"]
    | SecurityPolicyEvaluation["target"]
    | SecurityPolicyException["target"],
): string {
  return (
    target?.name ??
    target?.id ??
    "Unknown target"
  );
}


/* =========================================================
   Page
   ========================================================= */

export function SecurityPoliciesPage() {
  const policyRecords =
    SECURITY_POLICIES?.policies ??
    [];

  const violations =
    SECURITY_POLICIES?.violations ??
    [];

  const evaluations =
    SECURITY_POLICIES?.evaluations ??
    [];

  const exceptions =
    SECURITY_POLICIES?.exceptions ??
    [];

  const [
    selectedPolicy,
    setSelectedPolicy,
  ] = useState<SecurityPolicyRecord | null>(
    null,
  );

  const [
    selectedViolation,
    setSelectedViolation,
  ] = useState<SecurityPolicyViolation | null>(
    null,
  );

  const [
    selectedEvaluation,
    setSelectedEvaluation,
  ] = useState<SecurityPolicyEvaluation | null>(
    null,
  );

  const [
    selectedException,
    setSelectedException,
  ] = useState<SecurityPolicyException | null>(
    null,
  );


  const summary =
    useMemo(() => {
      return policyRecords.reduce(
        (
          result,
          policy,
        ) => {
          result.states[
            policy.state ??
            "unknown"
          ] += 1;

          result.enforcement[
            policy.enforcementMode ??
            "unknown"
          ] += 1;

          result.families[
            policy.controlFamily
          ] += 1;


          if (
            policy.driftState ===
            "drifted"
          ) {
            result.drifted += 1;
          }


          if (
            policy.evaluationResult ===
            "pass"
          ) {
            result.passing += 1;
          }


          if (
            policy.evaluationResult ===
            "fail"
          ) {
            result.failing += 1;
          }


          if (
            policy.evaluationResult ===
              "error"
          ) {
            result.errors += 1;
          }


          result.targets +=
            policy.targetCount ??
            0;

          result.compliantTargets +=
            policy.compliantTargets ??
            0;

          result.nonCompliantTargets +=
            policy.nonCompliantTargets ??
            0;

          result.targetErrors +=
            policy.errorTargets ??
            0;

          result.policyExceptions +=
            policy.exceptionCount ??
            0;


          if (
            policy.coverage !==
              undefined &&
            policy.coverage !==
              null &&
            Number.isFinite(
              policy.coverage,
            )
          ) {
            result.coverageTotal +=
              Math.min(
                1,
                Math.max(
                  0,
                  policy.coverage,
                ),
              );

            result.coverageSamples +=
              1;
          }


          return result;
        },
        {
          drifted: 0,
          passing: 0,
          failing: 0,
          errors: 0,
          targets: 0,
          compliantTargets: 0,
          nonCompliantTargets: 0,
          targetErrors: 0,
          policyExceptions: 0,
          coverageTotal: 0,
          coverageSamples: 0,

          states: {
            active: 0,
            draft: 0,
            paused: 0,
            superseded: 0,
            deprecated: 0,
            invalid: 0,
            unknown: 0,
          } satisfies Record<
            SecurityPolicyState,
            number
          >,

          enforcement: {
            enforce: 0,
            monitor: 0,
            audit: 0,
            disabled: 0,
            unknown: 0,
          } satisfies Record<
            SecurityPolicyEnforcementMode,
            number
          >,

          families: {
            identity: 0,
            access: 0,
            authentication: 0,
            secrets: 0,
            vulnerability: 0,
            configuration: 0,
            network: 0,
            data: 0,
            application: 0,
            cloud: 0,
            container: 0,
            model: 0,
            logging: 0,
            retention: 0,
            governance: 0,
            other: 0,
          } satisfies Record<
            SecurityPolicyControlFamily,
            number
          >,
        },
      );
    }, [policyRecords]);


  const violationSummary =
    useMemo(() => {
      return violations.reduce(
        (
          result,
          violation,
        ) => {
          if (
            violation.state ===
              "open" ||
            violation.state ===
              "investigating" ||
            violation.state ===
              "in-progress"
          ) {
            result.open += 1;
          }

          if (
            violation.severity ===
            "critical"
          ) {
            result.critical += 1;
          }

          if (
            violation.severity ===
            "high"
          ) {
            result.high += 1;
          }

          if (
            violation.evidence?.some(
              (evidence) =>
                evidence.verified,
            )
          ) {
            result.verifiedEvidence +=
              1;
          }

          return result;
        },
        {
          open: 0,
          critical: 0,
          high: 0,
          verifiedEvidence: 0,
        },
      );
    }, [violations]);


  const evaluationSummary =
    useMemo(() => {
      return evaluations.reduce(
        (
          result,
          evaluation,
        ) => {
          switch (
            evaluation.result
          ) {
            case "pass":
              result.passed += 1;
              break;

            case "fail":
              result.failed += 1;
              break;

            case "error":
              result.errors += 1;
              break;

            case "not-applicable":
              result.notApplicable +=
                1;
              break;

            case "not-evaluated":
              result.notEvaluated +=
                1;
              break;

            default:
              result.unknown += 1;
              break;
          }

          result.passedRules +=
            evaluation.passedRules ??
            0;

          result.failedRules +=
            evaluation.failedRules ??
            0;

          result.errorRules +=
            evaluation.errorRules ??
            0;

          return result;
        },
        {
          passed: 0,
          failed: 0,
          errors: 0,
          notApplicable: 0,
          notEvaluated: 0,
          unknown: 0,
          passedRules: 0,
          failedRules: 0,
          errorRules: 0,
        },
      );
    }, [evaluations]);


  const exceptionSummary =
    useMemo(() => {
      return exceptions.reduce(
        (
          result,
          exception,
        ) => {
          switch (
            exception.state
          ) {
            case "requested":
              result.requested += 1;
              break;

            case "approved":
              result.approved += 1;
              break;

            case "rejected":
              result.rejected += 1;
              break;

            case "expired":
              result.expired += 1;
              break;

            case "revoked":
              result.revoked += 1;
              break;

            default:
              result.unknown += 1;
              break;
          }

          if (
            exception.compensatingControl
          ) {
            result.compensatingControl +=
              1;
          }

          return result;
        },
        {
          requested: 0,
          approved: 0,
          rejected: 0,
          expired: 0,
          revoked: 0,
          unknown: 0,
          compensatingControl: 0,
        },
      );
    }, [exceptions]);


  const averageCoverage =
    summary.coverageSamples > 0
      ? summary.coverageTotal /
        summary.coverageSamples
      : null;


  const currentCoverage =
    SECURITY_POLICIES?.coverage ??
    averageCoverage;


  return (
    <ContentArea
      size="wide"
      className="security-policies-page"
    >

      {/* ===================================================
          Header
          =================================================== */}

      <PageHeader
        eyebrow="Security"
        title="Policies"
        description="Monitor security-policy state, control coverage, enforcement mode, evaluations, non-compliant targets, violations, drift, exceptions, compensating controls, evidence, and remediation."
        status={
          <div className="security-policies-page__header-status">
            <StatusBadge
              status={
                (
                  SECURITY_POLICIES?.criticalViolations ??
                  violationSummary.critical
                ) > 0 ||
                (
                  SECURITY_POLICIES?.invalidPolicies ??
                  summary.states.invalid
                ) > 0 ||
                (
                  SECURITY_POLICIES?.driftedPolicies ??
                  summary.drifted
                ) > 0
                  ? "warning"
                  : SECURITY_POLICIES
                    ? "healthy"
                    : "unknown"
              }
              label={
                !SECURITY_POLICIES
                  ? "Awaiting data"
                  : (
                      (
                        SECURITY_POLICIES.criticalViolations ??
                        violationSummary.critical
                      ) > 0 ||
                      (
                        SECURITY_POLICIES.invalidPolicies ??
                        summary.states.invalid
                      ) > 0 ||
                      (
                        SECURITY_POLICIES.driftedPolicies ??
                        summary.drifted
                      ) > 0
                    )
                    ? "Policy attention"
                    : "Policy posture"
              }
              size="sm"
              showDot
            />

            <span>
              Last evaluation{" "}
              {formatTimestamp(
                SECURITY_POLICIES?.lastEvaluationAt,
              )}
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


      <SecurityNavigation />


      {/* ===================================================
          Summary
          =================================================== */}

      <ContentSection
        title="Policy Summary"
        description="Active enforcement, critical violations, policy drift, and active exception posture."
      >
        <ContentGrid columns={4}>
          <StatusCard
            title="Enforcing"
            value={
              SECURITY_POLICIES
                ? displayNumber(
                    SECURITY_POLICIES.enforcingPolicies ??
                      summary.enforcement.enforce,
                  )
                : "--"
            }
            label="Policies actively enforcing"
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
            title="Critical Violations"
            value={
              SECURITY_POLICIES
                ? displayNumber(
                    SECURITY_POLICIES.criticalViolations ??
                      violationSummary.critical,
                  )
                : "--"
            }
            label="Critical policy violations"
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
            title="Drifted Policies"
            value={
              SECURITY_POLICIES
                ? displayNumber(
                    SECURITY_POLICIES.driftedPolicies ??
                      summary.drifted,
                  )
                : "--"
            }
            label="Policies with detected drift"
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
            title="Active Exceptions"
            value={
              SECURITY_POLICIES
                ? displayNumber(
                    SECURITY_POLICIES.activeExceptions ??
                      exceptionSummary.approved,
                  )
                : "--"
            }
            label="Approved policy exceptions"
            icon={
              <Scale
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
          Primary Panel
          =================================================== */}

      <ContentSection
        title="Security Policy Management"
        description="Inspect policy inventory, enforcement, control coverage, evaluations, violations, exceptions, evidence, ownership, and current target state."
      >
        <SecurityPolicyPanel
          policies={
            SECURITY_POLICIES
          }
          onPolicySelect={
            setSelectedPolicy
          }
          onViolationSelect={
            setSelectedViolation
          }
          onEvaluationSelect={
            setSelectedEvaluation
          }
          onExceptionSelect={
            setSelectedException
          }
        />
      </ContentSection>


      {/* ===================================================
          Coverage / Enforcement
          =================================================== */}

      <ContentSection>
        <ContentGrid columns={12}>
          <Card className="content-span-5">
            <CardHeader
              title="Control Coverage"
              description="Current evaluated target coverage."
              icon={
                <ShieldCheck
                  size={16}
                  strokeWidth={1.8}
                />
              }
            />

            <CardContent>
              <div className="security-policies-page__coverage">
                <div className="security-policies-page__coverage-heading">
                  <span>
                    Evaluated Coverage
                  </span>

                  <strong>
                    {formatRate(
                      currentCoverage,
                    )}
                  </strong>
                </div>

                <div
                  className="security-policies-page__coverage-track"
                  role="progressbar"
                  aria-label="Security policy coverage"
                  aria-valuemin={0}
                  aria-valuemax={100}
                  aria-valuenow={
                    normalizeRate(
                      currentCoverage,
                    ) !== null
                      ? Math.round(
                          (
                            normalizeRate(
                              currentCoverage,
                            ) ??
                            0
                          ) * 100,
                        )
                      : undefined
                  }
                >
                  <div
                    className="security-policies-page__coverage-value"
                    style={{
                      width:
                        rateWidth(
                          currentCoverage,
                        ),
                    }}
                  />
                </div>

                <div className="security-policies-page__coverage-meta">
                  <div>
                    <span>
                      Targets
                    </span>

                    <strong>
                      {SECURITY_POLICIES
                        ? displayNumber(
                            summary.targets,
                          )
                        : "--"}
                    </strong>
                  </div>

                  <div>
                    <span>
                      Compliant
                    </span>

                    <strong>
                      {SECURITY_POLICIES
                        ? displayNumber(
                            SECURITY_POLICIES.compliantTargets ??
                              summary.compliantTargets,
                          )
                        : "--"}
                    </strong>
                  </div>

                  <div>
                    <span>
                      Non-Compliant
                    </span>

                    <strong>
                      {SECURITY_POLICIES
                        ? displayNumber(
                            SECURITY_POLICIES.nonCompliantTargets ??
                              summary.nonCompliantTargets,
                          )
                        : "--"}
                    </strong>
                  </div>

                  <div>
                    <span>
                      Errors
                    </span>

                    <strong>
                      {SECURITY_POLICIES
                        ? displayNumber(
                            SECURITY_POLICIES.evaluationErrors ??
                              summary.targetErrors,
                          )
                        : "--"}
                    </strong>
                  </div>
                </div>
              </div>
            </CardContent>
          </Card>


          <Card className="content-span-7">
            <CardHeader
              title="Enforcement Modes"
              description="Policies by current enforcement behavior."
              icon={
                <Gavel
                  size={16}
                  strokeWidth={1.8}
                />
              }
            />

            <CardContent>
              <div className="security-policies-page__enforcement">
                <div>
                  <LockKeyhole
                    size={15}
                    strokeWidth={1.8}
                    aria-hidden="true"
                  />

                  <span>
                    Enforce
                  </span>

                  <strong>
                    {SECURITY_POLICIES
                      ? summary.enforcement.enforce
                      : "--"}
                  </strong>
                </div>

                <div>
                  <ShieldAlert
                    size={15}
                    strokeWidth={1.8}
                    aria-hidden="true"
                  />

                  <span>
                    Monitor
                  </span>

                  <strong>
                    {SECURITY_POLICIES
                      ? summary.enforcement.monitor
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
                    Audit
                  </span>

                  <strong>
                    {SECURITY_POLICIES
                      ? summary.enforcement.audit
                      : "--"}
                  </strong>
                </div>

                <div>
                  <XCircle
                    size={15}
                    strokeWidth={1.8}
                    aria-hidden="true"
                  />

                  <span>
                    Disabled
                  </span>

                  <strong>
                    {SECURITY_POLICIES
                      ? summary.enforcement.disabled
                      : "--"}
                  </strong>
                </div>

                <div>
                  <CheckCircle2
                    size={15}
                    strokeWidth={1.8}
                    aria-hidden="true"
                  />

                  <span>
                    Active
                  </span>

                  <strong>
                    {SECURITY_POLICIES
                      ? displayNumber(
                          SECURITY_POLICIES.activePolicies ??
                            summary.states.active,
                        )
                      : "--"}
                  </strong>
                </div>

                <div>
                  <AlertOctagon
                    size={15}
                    strokeWidth={1.8}
                    aria-hidden="true"
                  />

                  <span>
                    Invalid
                  </span>

                  <strong>
                    {SECURITY_POLICIES
                      ? displayNumber(
                          SECURITY_POLICIES.invalidPolicies ??
                            summary.states.invalid,
                        )
                      : "--"}
                  </strong>
                </div>
              </div>
            </CardContent>
          </Card>
        </ContentGrid>
      </ContentSection>


      {/* ===================================================
          Control Families
          =================================================== */}

      <ContentSection>
        <Card>
          <CardHeader
            title="Control Families"
            description="Security policies by control domain."
            icon={
              <ShieldCheck
                size={16}
                strokeWidth={1.8}
              />
            }
          />

          <CardContent>
            <div className="security-policies-page__families">
              <div>
                <span>
                  Identity / Authentication
                </span>

                <strong>
                  {SECURITY_POLICIES
                    ? summary.families.identity +
                      summary.families.authentication
                    : "--"}
                </strong>
              </div>

              <div>
                <span>
                  Access
                </span>

                <strong>
                  {SECURITY_POLICIES
                    ? summary.families.access
                    : "--"}
                </strong>
              </div>

              <div>
                <span>
                  Secrets
                </span>

                <strong>
                  {SECURITY_POLICIES
                    ? summary.families.secrets
                    : "--"}
                </strong>
              </div>

              <div>
                <span>
                  Vulnerability / Configuration
                </span>

                <strong>
                  {SECURITY_POLICIES
                    ? summary.families.vulnerability +
                      summary.families.configuration
                    : "--"}
                </strong>
              </div>

              <div>
                <span>
                  Network / Data
                </span>

                <strong>
                  {SECURITY_POLICIES
                    ? summary.families.network +
                      summary.families.data
                    : "--"}
                </strong>
              </div>

              <div>
                <span>
                  App / Cloud / Container
                </span>

                <strong>
                  {SECURITY_POLICIES
                    ? summary.families.application +
                      summary.families.cloud +
                      summary.families.container
                    : "--"}
                </strong>
              </div>

              <div>
                <span>
                  Model
                </span>

                <strong>
                  {SECURITY_POLICIES
                    ? summary.families.model
                    : "--"}
                </strong>
              </div>

              <div>
                <span>
                  Logging / Retention
                </span>

                <strong>
                  {SECURITY_POLICIES
                    ? summary.families.logging +
                      summary.families.retention
                    : "--"}
                </strong>
              </div>
            </div>
          </CardContent>
        </Card>
      </ContentSection>


      {/* ===================================================
          Evaluations / Violations
          =================================================== */}

      <ContentSection>
        <ContentGrid columns={12}>
          <Card className="content-span-6">
            <CardHeader
              title="Evaluation Outcomes"
              description="Recent policy and rule evaluation results."
              icon={
                <FileCheck2
                  size={16}
                  strokeWidth={1.8}
                />
              }
            />

            <CardContent>
              <div className="security-policies-page__outcomes">
                <div>
                  <span>
                    Passed Evaluations
                  </span>

                  <strong>
                    {SECURITY_POLICIES
                      ? evaluationSummary.passed
                      : "--"}
                  </strong>
                </div>

                <div>
                  <span>
                    Failed Evaluations
                  </span>

                  <strong>
                    {SECURITY_POLICIES
                      ? evaluationSummary.failed
                      : "--"}
                  </strong>
                </div>

                <div>
                  <span>
                    Evaluation Errors
                  </span>

                  <strong>
                    {SECURITY_POLICIES
                      ? evaluationSummary.errors
                      : "--"}
                  </strong>
                </div>

                <div>
                  <span>
                    Passed Rules
                  </span>

                  <strong>
                    {SECURITY_POLICIES
                      ? displayNumber(
                          evaluationSummary.passedRules,
                        )
                      : "--"}
                  </strong>
                </div>

                <div>
                  <span>
                    Failed Rules
                  </span>

                  <strong>
                    {SECURITY_POLICIES
                      ? displayNumber(
                          evaluationSummary.failedRules,
                        )
                      : "--"}
                  </strong>
                </div>

                <div>
                  <span>
                    Rule Errors
                  </span>

                  <strong>
                    {SECURITY_POLICIES
                      ? displayNumber(
                          evaluationSummary.errorRules,
                        )
                      : "--"}
                  </strong>
                </div>
              </div>
            </CardContent>
          </Card>


          <Card className="content-span-6">
            <CardHeader
              title="Violation and Exception Posture"
              description="Open violations, evidence, approvals, and compensating controls."
              icon={
                <TriangleAlert
                  size={16}
                  strokeWidth={1.8}
                />
              }
            />

            <CardContent>
              <div className="security-policies-page__outcomes">
                <div>
                  <span>
                    Open Violations
                  </span>

                  <strong>
                    {SECURITY_POLICIES
                      ? displayNumber(
                          SECURITY_POLICIES.openViolations ??
                            violationSummary.open,
                        )
                      : "--"}
                  </strong>
                </div>

                <div>
                  <span>
                    Critical / High
                  </span>

                  <strong>
                    {SECURITY_POLICIES
                      ? violationSummary.critical +
                        violationSummary.high
                      : "--"}
                  </strong>
                </div>

                <div>
                  <span>
                    Verified Evidence
                  </span>

                  <strong>
                    {SECURITY_POLICIES
                      ? violationSummary.verifiedEvidence
                      : "--"}
                  </strong>
                </div>

                <div>
                  <span>
                    Pending Exceptions
                  </span>

                  <strong>
                    {SECURITY_POLICIES
                      ? exceptionSummary.requested
                      : "--"}
                  </strong>
                </div>

                <div>
                  <span>
                    Approved Exceptions
                  </span>

                  <strong>
                    {SECURITY_POLICIES
                      ? exceptionSummary.approved
                      : "--"}
                  </strong>
                </div>

                <div>
                  <span>
                    Compensating Controls
                  </span>

                  <strong>
                    {SECURITY_POLICIES
                      ? exceptionSummary.compensatingControl
                      : "--"}
                  </strong>
                </div>
              </div>
            </CardContent>
          </Card>
        </ContentGrid>
      </ContentSection>


      {/* ===================================================
          Administration
          =================================================== */}

      <ContentSection
        title="Policy Administration Activity"
        description="Recent policy versions, enforcement changes, evaluations, violations, drift, exceptions, approvals, compensating controls, and remediation."
      >
        <EmptyState
          title="No policy administration activity"
          description="Security-policy administration events will appear here when policy and audit event streams are connected."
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
          "Security Policy"
        }
        description={
          selectedPolicy?.description
        }
        eyebrow={
          selectedPolicy
            ? `${controlFamilyLabel(
                selectedPolicy.controlFamily,
              )} · ${selectedPolicy.id}`
            : "Security Policy"
        }
        status={
          selectedPolicy ? (
            <StatusBadge
              status={
                selectedPolicy.status ??
                policyStateStatus(
                  selectedPolicy.state,
                )
              }
              label={
                policyStateLabel(
                  selectedPolicy.state,
                )
              }
              size="sm"
              showDot
            />
          ) : undefined
        }
        size="lg"
        onClose={() =>
          setSelectedPolicy(null)
        }
      >
        {selectedPolicy && (
          <div className="security-policies-page__detail">

            {/* ---------------------------------------------
                Summary
                --------------------------------------------- */}

            <div className="security-policies-page__detail-summary">
              <div>
                <span>
                  Coverage
                </span>

                <strong>
                  {formatRate(
                    selectedPolicy.coverage,
                  )}
                </strong>
              </div>

              <div>
                <span>
                  Targets
                </span>

                <strong>
                  {displayNumber(
                    selectedPolicy.targetCount,
                  )}
                </strong>
              </div>

              <div>
                <span>
                  Rules
                </span>

                <strong>
                  {displayNumber(
                    selectedPolicy.ruleCount,
                  )}
                </strong>
              </div>
            </div>


            {/* ---------------------------------------------
                Identity
                --------------------------------------------- */}

            <div className="detail-drawer__section">
              <h3 className="detail-drawer__section-title">
                Policy Identity
              </h3>

              <div className="security-policies-page__identity">
                <div className="security-policies-page__identity-icon">
                  <Gavel
                    size={19}
                    strokeWidth={1.8}
                    aria-hidden="true"
                  />
                </div>

                <div>
                  <span>
                    {controlFamilyLabel(
                      selectedPolicy.controlFamily,
                    )}
                  </span>

                  <strong>
                    {selectedPolicy.name}
                  </strong>

                  <small>
                    {selectedPolicy.id}
                  </small>
                </div>

                <StatusBadge
                  status={
                    policyStateStatus(
                      selectedPolicy.state,
                    )
                  }
                  label={
                    policyStateLabel(
                      selectedPolicy.state,
                    )
                  }
                  size="sm"
                />
              </div>
            </div>


            {/* ---------------------------------------------
                Configuration
                --------------------------------------------- */}

            <div className="detail-drawer__section">
              <h3 className="detail-drawer__section-title">
                Policy Configuration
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
                  {selectedPolicy.version ??
                    "--"}
                </span>
              </div>

              <div className="detail-drawer__field">
                <span className="detail-drawer__field-label">
                  Control Family
                </span>

                <span className="detail-drawer__field-value">
                  {controlFamilyLabel(
                    selectedPolicy.controlFamily,
                  )}
                </span>
              </div>

              <div className="detail-drawer__field">
                <span className="detail-drawer__field-label">
                  Framework
                </span>

                <span className="detail-drawer__field-value">
                  {selectedPolicy.framework ??
                    "--"}
                </span>
              </div>

              <div className="detail-drawer__field">
                <span className="detail-drawer__field-label">
                  Control ID
                </span>

                <span className="detail-drawer__field-value monospace">
                  {selectedPolicy.controlId ??
                    "--"}
                </span>
              </div>

              <div className="detail-drawer__field">
                <span className="detail-drawer__field-label">
                  Environment
                </span>

                <span className="detail-drawer__field-value">
                  {selectedPolicy.environment ??
                    "--"}
                </span>
              </div>

              <div className="detail-drawer__field">
                <span className="detail-drawer__field-label">
                  Owner
                </span>

                <span className="detail-drawer__field-value">
                  {ownerName(
                    selectedPolicy,
                  )}
                </span>
              </div>
            </div>


            {/* ---------------------------------------------
                Enforcement
                --------------------------------------------- */}

            <div className="detail-drawer__section">
              <h3 className="detail-drawer__section-title">
                Enforcement and Evaluation
              </h3>

              <div className="security-policies-page__detail-posture">
                <div>
                  <span>
                    Enforcement
                  </span>

                  <StatusBadge
                    status={
                      enforcementStatus(
                        selectedPolicy.enforcementMode,
                      )
                    }
                    label={
                      enforcementLabel(
                        selectedPolicy.enforcementMode,
                      )
                    }
                    size="sm"
                  />
                </div>

                <div>
                  <span>
                    Evaluation
                  </span>

                  <StatusBadge
                    status={
                      evaluationStatus(
                        selectedPolicy.evaluationResult,
                      )
                    }
                    label={
                      evaluationLabel(
                        selectedPolicy.evaluationResult,
                      )
                    }
                    size="sm"
                  />
                </div>

                <div>
                  <span>
                    Drift
                  </span>

                  <StatusBadge
                    status={
                      driftStatus(
                        selectedPolicy.driftState,
                      )
                    }
                    label={
                      driftLabel(
                        selectedPolicy.driftState,
                      )
                    }
                    size="sm"
                  />
                </div>

                <div>
                  <span>
                    Exceptions
                  </span>

                  <strong>
                    {displayNumber(
                      selectedPolicy.exceptionCount,
                    )}
                  </strong>
                </div>
              </div>
            </div>


            {/* ---------------------------------------------
                Policy Coverage
                --------------------------------------------- */}

            <div className="detail-drawer__section">
              <h3 className="detail-drawer__section-title">
                Target Coverage
              </h3>

              <div className="security-policies-page__policy-coverage">
                <div className="security-policies-page__coverage-heading">
                  <span>
                    Evaluated Coverage
                  </span>

                  <strong>
                    {formatRate(
                      selectedPolicy.coverage,
                    )}
                  </strong>
                </div>

                <div className="security-policies-page__coverage-track">
                  <div
                    className="security-policies-page__coverage-value"
                    style={{
                      width:
                        rateWidth(
                          selectedPolicy.coverage,
                        ),
                    }}
                  />
                </div>
              </div>

              <div className="security-policies-page__detail-posture">
                <div>
                  <span>
                    Targets
                  </span>

                  <strong>
                    {displayNumber(
                      selectedPolicy.targetCount,
                    )}
                  </strong>
                </div>

                <div>
                  <span>
                    Compliant
                  </span>

                  <strong>
                    {displayNumber(
                      selectedPolicy.compliantTargets,
                    )}
                  </strong>
                </div>

                <div>
                  <span>
                    Non-Compliant
                  </span>

                  <strong>
                    {displayNumber(
                      selectedPolicy.nonCompliantTargets,
                    )}
                  </strong>
                </div>

                <div>
                  <span>
                    Errors
                  </span>

                  <strong>
                    {displayNumber(
                      selectedPolicy.errorTargets,
                    )}
                  </strong>
                </div>
              </div>
            </div>


            {/* ---------------------------------------------
                Targets
                --------------------------------------------- */}

            <div className="detail-drawer__section">
              <h3 className="detail-drawer__section-title">
                Targets
              </h3>

              {selectedPolicy.targets?.length ? (
                <div className="security-policies-page__targets">
                  {selectedPolicy.targets.map(
                    (
                      target,
                      index,
                    ) => (
                      <div
                        key={`${target.id ?? target.name ?? "target"}:${index}`}
                      >
                        <ShieldCheck
                          size={15}
                          strokeWidth={1.8}
                          aria-hidden="true"
                        />

                        <div>
                          <strong>
                            {targetName(
                              target,
                            )}
                          </strong>

                          <span>
                            {target.type ??
                              "Unknown type"}
                            {target.environment
                              ? ` · ${target.environment}`
                              : ""}
                            {target.region
                              ? ` · ${target.region}`
                              : ""}
                          </span>
                        </div>
                      </div>
                    ),
                  )}
                </div>
              ) : (
                <span className="security-policies-page__unknown">
                  No policy targets were recorded.
                </span>
              )}
            </div>


            {/* ---------------------------------------------
                Timing
                --------------------------------------------- */}

            <div className="detail-drawer__section">
              <h3 className="detail-drawer__section-title">
                Evaluation Timing
              </h3>

              <div className="security-policies-page__timing">
                <div>
                  <span>
                    Last Evaluated
                  </span>

                  <strong>
                    {formatTimestamp(
                      selectedPolicy.lastEvaluatedAt,
                    )}
                  </strong>
                </div>

                <div>
                  <span>
                    Next Evaluation
                  </span>

                  <strong>
                    {formatTimestamp(
                      selectedPolicy.nextEvaluationAt,
                    )}
                  </strong>
                </div>

                <div>
                  <span>
                    Last Updated
                  </span>

                  <strong>
                    {formatTimestamp(
                      selectedPolicy.updatedAt,
                    )}
                  </strong>
                </div>
              </div>
            </div>


            {/* ---------------------------------------------
                Boundary
                --------------------------------------------- */}

            <div className="security-policies-page__notice">
              <ShieldCheck
                size={17}
                strokeWidth={1.8}
                aria-hidden="true"
              />

              <div>
                <strong>
                  Displayed policy state is not an enforcement decision
                </strong>

                <span>
                  Protected operations must evaluate the current server-side policy version, authoritative target state, identity and authorization context, exception validity, compensating controls, and current evaluation result. Cached or historical policy state must never independently authorize access.
                </span>
              </div>
            </div>

          </div>
        )}
      </DetailDrawer>


      {/* ===================================================
          Violation Detail
          =================================================== */}

      <DetailDrawer
        open={
          selectedViolation !== null
        }
        title={
          selectedViolation?.title ??
          "Policy Violation"
        }
        description={
          selectedViolation?.description
        }
        eyebrow={
          selectedViolation
            ? `${selectedViolation.policyName ?? selectedViolation.policyId} · ${selectedViolation.id}`
            : "Policy Violation"
        }
        status={
          selectedViolation ? (
            <StatusBadge
              status={
                selectedViolation.status ??
                violationSeverityStatus(
                  selectedViolation.severity,
                )
              }
              label={
                violationSeverityLabel(
                  selectedViolation.severity,
                )
              }
              size="sm"
              showDot
            />
          ) : undefined
        }
        size="lg"
        onClose={() =>
          setSelectedViolation(null)
        }
      >
        {selectedViolation && (
          <div className="security-policies-page__detail">

            <div className="security-policies-page__violation-hero">
              <div className="security-policies-page__violation-icon">
                <AlertOctagon
                  size={20}
                  strokeWidth={1.8}
                  aria-hidden="true"
                />
              </div>

              <div>
                <span>
                  {violationStateLabel(
                    selectedViolation.state,
                  )}
                </span>

                <strong>
                  {selectedViolation.title}
                </strong>

                <small>
                  {selectedViolation.id}
                </small>
              </div>

              <StatusBadge
                status={
                  violationSeverityStatus(
                    selectedViolation.severity,
                  )
                }
                label={
                  violationSeverityLabel(
                    selectedViolation.severity,
                  )
                }
                size="sm"
              />
            </div>


            <div className="detail-drawer__section">
              <h3 className="detail-drawer__section-title">
                Violation Details
              </h3>

              <div className="detail-drawer__field">
                <span className="detail-drawer__field-label">
                  Policy
                </span>

                <span className="detail-drawer__field-value">
                  {selectedViolation.policyName ??
                    selectedViolation.policyId}
                </span>
              </div>

              <div className="detail-drawer__field">
                <span className="detail-drawer__field-label">
                  Rule ID
                </span>

                <span className="detail-drawer__field-value monospace">
                  {selectedViolation.ruleId ??
                    "--"}
                </span>
              </div>

              <div className="detail-drawer__field">
                <span className="detail-drawer__field-label">
                  Target
                </span>

                <span className="detail-drawer__field-value">
                  {targetName(
                    selectedViolation.target,
                  )}
                </span>
              </div>

              <div className="detail-drawer__field">
                <span className="detail-drawer__field-label">
                  Owner
                </span>

                <span className="detail-drawer__field-value">
                  {selectedViolation.owner ??
                    "--"}
                </span>
              </div>

              <div className="detail-drawer__field">
                <span className="detail-drawer__field-label">
                  Source
                </span>

                <span className="detail-drawer__field-value">
                  {selectedViolation.source ??
                    "--"}
                </span>
              </div>

              <div className="detail-drawer__field">
                <span className="detail-drawer__field-label">
                  Detected
                </span>

                <span className="detail-drawer__field-value monospace">
                  {formatTimestamp(
                    selectedViolation.detectedAt,
                  )}
                </span>
              </div>

              <div className="detail-drawer__field">
                <span className="detail-drawer__field-label">
                  Last Seen
                </span>

                <span className="detail-drawer__field-value monospace">
                  {formatTimestamp(
                    selectedViolation.lastSeenAt,
                  )}
                </span>
              </div>

              <div className="detail-drawer__field">
                <span className="detail-drawer__field-label">
                  Due
                </span>

                <span className="detail-drawer__field-value monospace">
                  {formatTimestamp(
                    selectedViolation.dueAt,
                  )}
                </span>
              </div>
            </div>


            {(selectedViolation.expected ||
              selectedViolation.observed) && (
              <div className="detail-drawer__section">
                <h3 className="detail-drawer__section-title">
                  Expected and Observed
                </h3>

                <div className="security-policies-page__comparison">
                  <div>
                    <span>
                      Expected
                    </span>

                    <code>
                      {selectedViolation.expected ??
                        "--"}
                    </code>
                  </div>

                  <div>
                    <span>
                      Observed
                    </span>

                    <code>
                      {selectedViolation.observed ??
                        "--"}
                    </code>
                  </div>
                </div>
              </div>
            )}


            {selectedViolation.remediation && (
              <div className="security-policies-page__recommendation">
                <ShieldCheck
                  size={17}
                  strokeWidth={1.8}
                  aria-hidden="true"
                />

                <div>
                  <strong>
                    Remediation
                  </strong>

                  <span>
                    {selectedViolation.remediation}
                  </span>
                </div>
              </div>
            )}


            <div className="detail-drawer__section">
              <h3 className="detail-drawer__section-title">
                Evidence
              </h3>

              {selectedViolation.evidence?.length ? (
                <div className="security-policies-page__evidence-list">
                  {selectedViolation.evidence.map(
                    (evidence) => (
                      <div
                        key={evidence.id}
                        className="security-policies-page__evidence-item"
                      >
                        <FileCheck2
                          size={15}
                          strokeWidth={1.8}
                          aria-hidden="true"
                        />

                        <div>
                          <strong>
                            {evidence.name ??
                              evidence.id}
                          </strong>

                          <span>
                            {evidence.type}
                          </span>

                          <small>
                            {evidence.reference ??
                              "--"}
                          </small>
                        </div>

                        <StatusBadge
                          status={
                            evidence.verified
                              ? "healthy"
                              : "warning"
                          }
                          label={
                            evidence.verified
                              ? "Verified"
                              : "Unverified"
                          }
                          size="sm"
                        />
                      </div>
                    ),
                  )}
                </div>
              ) : (
                <span className="security-policies-page__unknown">
                  No violation evidence was recorded.
                </span>
              )}
            </div>


            <div className="security-policies-page__notice">
              <ShieldCheck
                size={17}
                strokeWidth={1.8}
                aria-hidden="true"
              />

              <div>
                <strong>
                  Violation resolution requires a current evaluation
                </strong>

                <span>
                  Ticket closure, configuration intent, or a previous pass must not independently resolve a policy violation. The policy service should re-evaluate the authoritative target state and record verified evidence before marking the violation resolved.
                </span>
              </div>
            </div>

          </div>
        )}
      </DetailDrawer>


      {/* ===================================================
          Evaluation Detail
          =================================================== */}

      <DetailDrawer
        open={
          selectedEvaluation !== null
        }
        title={
          selectedEvaluation?.policyName ??
          selectedEvaluation?.policyId ??
          "Policy Evaluation"
        }
        description={
          selectedEvaluation
            ? `Evaluation for ${targetName(
                selectedEvaluation.target,
              )}`
            : undefined
        }
        eyebrow={
          selectedEvaluation
            ? `Evaluation · ${selectedEvaluation.id}`
            : "Policy Evaluation"
        }
        status={
          selectedEvaluation ? (
            <StatusBadge
              status={
                selectedEvaluation.status ??
                evaluationStatus(
                  selectedEvaluation.result,
                )
              }
              label={
                evaluationLabel(
                  selectedEvaluation.result,
                )
              }
              size="sm"
              showDot
            />
          ) : undefined
        }
        size="md"
        onClose={() =>
          setSelectedEvaluation(null)
        }
      >
        {selectedEvaluation && (
          <div className="security-policies-page__detail">

            <div className="security-policies-page__evaluation-hero">
              <div className="security-policies-page__evaluation-icon">
                {selectedEvaluation.result ===
                "pass" ? (
                  <CheckCircle2
                    size={20}
                    strokeWidth={1.8}
                    aria-hidden="true"
                  />
                ) : (
                  <XCircle
                    size={20}
                    strokeWidth={1.8}
                    aria-hidden="true"
                  />
                )}
              </div>

              <div>
                <span>
                  {selectedEvaluation.policyName ??
                    selectedEvaluation.policyId}
                </span>

                <strong>
                  {targetName(
                    selectedEvaluation.target,
                  )}
                </strong>

                <small>
                  {selectedEvaluation.id}
                </small>
              </div>

              <StatusBadge
                status={
                  evaluationStatus(
                    selectedEvaluation.result,
                  )
                }
                label={
                  evaluationLabel(
                    selectedEvaluation.result,
                  )
                }
                size="sm"
              />
            </div>


            <div className="security-policies-page__detail-posture">
              <div>
                <span>
                  Passed Rules
                </span>

                <strong>
                  {displayNumber(
                    selectedEvaluation.passedRules,
                  )}
                </strong>
              </div>

              <div>
                <span>
                  Failed Rules
                </span>

                <strong>
                  {displayNumber(
                    selectedEvaluation.failedRules,
                  )}
                </strong>
              </div>

              <div>
                <span>
                  Errors
                </span>

                <strong>
                  {displayNumber(
                    selectedEvaluation.errorRules,
                  )}
                </strong>
              </div>

              <div>
                <span>
                  Duration
                </span>

                <strong>
                  {formatDuration(
                    selectedEvaluation.durationMs,
                  )}
                </strong>
              </div>
            </div>


            <div className="detail-drawer__section">
              <h3 className="detail-drawer__section-title">
                Evaluation Context
              </h3>

              <div className="detail-drawer__field">
                <span className="detail-drawer__field-label">
                  Policy ID
                </span>

                <span className="detail-drawer__field-value monospace">
                  {selectedEvaluation.policyId}
                </span>
              </div>

              <div className="detail-drawer__field">
                <span className="detail-drawer__field-label">
                  Target
                </span>

                <span className="detail-drawer__field-value">
                  {targetName(
                    selectedEvaluation.target,
                  )}
                </span>
              </div>

              <div className="detail-drawer__field">
                <span className="detail-drawer__field-label">
                  Evaluated
                </span>

                <span className="detail-drawer__field-value monospace">
                  {formatTimestamp(
                    selectedEvaluation.evaluatedAt,
                  )}
                </span>
              </div>

              <div className="detail-drawer__field">
                <span className="detail-drawer__field-label">
                  Correlation ID
                </span>

                <span className="detail-drawer__field-value monospace">
                  {selectedEvaluation.correlationId ??
                    "--"}
                </span>
              </div>
            </div>


            <div className="detail-drawer__section">
              <h3 className="detail-drawer__section-title">
                Evidence
              </h3>

              {selectedEvaluation.evidence?.length ? (
                <div className="security-policies-page__evidence-list">
                  {selectedEvaluation.evidence.map(
                    (evidence) => (
                      <div
                        key={evidence.id}
                        className="security-policies-page__evidence-item"
                      >
                        <FileCheck2
                          size={15}
                          strokeWidth={1.8}
                          aria-hidden="true"
                        />

                        <div>
                          <strong>
                            {evidence.name ??
                              evidence.id}
                          </strong>

                          <span>
                            {evidence.type}
                          </span>

                          <small>
                            {evidence.reference ??
                              "--"}
                          </small>
                        </div>

                        <StatusBadge
                          status={
                            evidence.verified
                              ? "healthy"
                              : "warning"
                          }
                          label={
                            evidence.verified
                              ? "Verified"
                              : "Unverified"
                          }
                          size="sm"
                        />
                      </div>
                    ),
                  )}
                </div>
              ) : (
                <span className="security-policies-page__unknown">
                  No evaluation evidence was recorded.
                </span>
              )}
            </div>


            <div className="security-policies-page__notice">
              <ShieldCheck
                size={17}
                strokeWidth={1.8}
                aria-hidden="true"
              />

              <div>
                <strong>
                  Evaluation results are point-in-time evidence
                </strong>

                <span>
                  A prior pass does not authorize future operations or prove the target remains compliant. Enforcement should evaluate the current policy version and authoritative target state at the time of the protected action.
                </span>
              </div>
            </div>

          </div>
        )}
      </DetailDrawer>


      {/* ===================================================
          Exception Detail
          =================================================== */}

      <DetailDrawer
        open={
          selectedException !== null
        }
        title={
          selectedException?.policyName ??
          selectedException?.policyId ??
          "Policy Exception"
        }
        description={
          selectedException?.reason
        }
        eyebrow={
          selectedException
            ? `Exception · ${selectedException.id}`
            : "Policy Exception"
        }
        status={
          selectedException ? (
            <StatusBadge
              status={
                exceptionStatus(
                  selectedException.state,
                )
              }
              label={
                exceptionLabel(
                  selectedException.state,
                )
              }
              size="sm"
              showDot
            />
          ) : undefined
        }
        size="md"
        onClose={() =>
          setSelectedException(null)
        }
      >
        {selectedException && (
          <div className="security-policies-page__detail">

            <div className="security-policies-page__exception-hero">
              <div className="security-policies-page__exception-icon">
                <Scale
                  size={20}
                  strokeWidth={1.8}
                  aria-hidden="true"
                />
              </div>

              <div>
                <span>
                  {selectedException.policyName ??
                    selectedException.policyId}
                </span>

                <strong>
                  {targetName(
                    selectedException.target,
                  )}
                </strong>

                <small>
                  {selectedException.id}
                </small>
              </div>

              <StatusBadge
                status={
                  exceptionStatus(
                    selectedException.state,
                  )
                }
                label={
                  exceptionLabel(
                    selectedException.state,
                  )
                }
                size="sm"
              />
            </div>


            <div className="detail-drawer__section">
              <h3 className="detail-drawer__section-title">
                Exception Details
              </h3>

              <div className="detail-drawer__field">
                <span className="detail-drawer__field-label">
                  Policy ID
                </span>

                <span className="detail-drawer__field-value monospace">
                  {selectedException.policyId}
                </span>
              </div>

              <div className="detail-drawer__field">
                <span className="detail-drawer__field-label">
                  Target
                </span>

                <span className="detail-drawer__field-value">
                  {targetName(
                    selectedException.target,
                  )}
                </span>
              </div>

              <div className="detail-drawer__field">
                <span className="detail-drawer__field-label">
                  Owner
                </span>

                <span className="detail-drawer__field-value">
                  {selectedException.owner ??
                    "--"}
                </span>
              </div>

              <div className="detail-drawer__field">
                <span className="detail-drawer__field-label">
                  Requested By
                </span>

                <span className="detail-drawer__field-value">
                  {selectedException.requestedBy ??
                    "--"}
                </span>
              </div>

              <div className="detail-drawer__field">
                <span className="detail-drawer__field-label">
                  Approved By
                </span>

                <span className="detail-drawer__field-value">
                  {selectedException.approvedBy ??
                    "--"}
                </span>
              </div>

              <div className="detail-drawer__field">
                <span className="detail-drawer__field-label">
                  Requested
                </span>

                <span className="detail-drawer__field-value monospace">
                  {formatTimestamp(
                    selectedException.requestedAt,
                  )}
                </span>
              </div>

              <div className="detail-drawer__field">
                <span className="detail-drawer__field-label">
                  Approved
                </span>

                <span className="detail-drawer__field-value monospace">
                  {formatTimestamp(
                    selectedException.approvedAt,
                  )}
                </span>
              </div>

              <div className="detail-drawer__field">
                <span className="detail-drawer__field-label">
                  Expires
                </span>

                <span className="detail-drawer__field-value monospace">
                  {formatTimestamp(
                    selectedException.expiresAt,
                  )}
                </span>
              </div>

              <div className="detail-drawer__field">
                <span className="detail-drawer__field-label">
                  Revoked
                </span>

                <span className="detail-drawer__field-value monospace">
                  {formatTimestamp(
                    selectedException.revokedAt,
                  )}
                </span>
              </div>
            </div>


            {selectedException.compensatingControl && (
              <div className="security-policies-page__recommendation">
                <ShieldCheck
                  size={17}
                  strokeWidth={1.8}
                  aria-hidden="true"
                />

                <div>
                  <strong>
                    Compensating Control
                  </strong>

                  <span>
                    {selectedException.compensatingControl}
                  </span>
                </div>
              </div>
            )}


            <div className="security-policies-page__notice">
              <Scale
                size={17}
                strokeWidth={1.8}
                aria-hidden="true"
              />

              <div>
                <strong>
                  Exceptions must remain explicit and time-bounded
                </strong>

                <span>
                  An exception should apply only to its authorized policy, target, scope, approver, compensating controls, and validity period. Expired, revoked, rejected, or displayed exceptions must not bypass current server-side enforcement.
                </span>
              </div>
            </div>

          </div>
        )}
      </DetailDrawer>

    </ContentArea>
  );
}


export default SecurityPoliciesPage;
