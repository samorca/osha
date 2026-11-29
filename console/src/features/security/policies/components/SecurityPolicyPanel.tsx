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

import Card, {
  CardContent,
  CardHeader,
} from "@/components/ui/Card";

import EmptyState from "@/components/ui/EmptyState";
import StatusBadge from "@/components/ui/StatusBadge";

import type {
  OperationalStatus,
} from "@/components/ui/StatusBadge";

import "./SecurityPolicyPanel.css";


/* =========================================================
   OSHA Console
   Security Policy Panel
   ========================================================= */

export type SecurityPolicyHealth =
  | "healthy"
  | "warning"
  | "critical"
  | "unknown";


export type SecurityPolicyState =
  | "active"
  | "draft"
  | "paused"
  | "superseded"
  | "deprecated"
  | "invalid"
  | "unknown";


export type SecurityPolicyEnforcementMode =
  | "enforce"
  | "monitor"
  | "audit"
  | "disabled"
  | "unknown";


export type SecurityPolicyControlFamily =
  | "identity"
  | "access"
  | "authentication"
  | "secrets"
  | "vulnerability"
  | "configuration"
  | "network"
  | "data"
  | "application"
  | "cloud"
  | "container"
  | "model"
  | "logging"
  | "retention"
  | "governance"
  | "other";


export type SecurityPolicyEvaluationResult =
  | "pass"
  | "fail"
  | "error"
  | "not-applicable"
  | "not-evaluated"
  | "unknown";


export type SecurityPolicyViolationSeverity =
  | "critical"
  | "high"
  | "medium"
  | "low"
  | "info";


export type SecurityPolicyViolationState =
  | "open"
  | "investigating"
  | "in-progress"
  | "resolved"
  | "accepted"
  | "suppressed"
  | "false-positive"
  | "unknown";


export type SecurityPolicyExceptionState =
  | "requested"
  | "approved"
  | "rejected"
  | "expired"
  | "revoked"
  | "unknown";


export type SecurityPolicyDriftState =
  | "in-sync"
  | "drifted"
  | "unknown";


/* =========================================================
   Models
   ========================================================= */

export interface SecurityPolicyOwner {
  id?: string;

  displayName?: string;

  email?: string;

  team?: string;
}


export interface SecurityPolicyTarget {
  id?: string;

  name?: string;

  type?: string;

  environment?: string;

  provider?: string;

  region?: string;

  namespace?: string;

  accountId?: string;

  subscriptionId?: string;
}


export interface SecurityPolicyEvidence {
  id: string;

  type:
    | "evaluation"
    | "configuration"
    | "audit-event"
    | "identity"
    | "scan"
    | "telemetry"
    | "document"
    | "other";

  name?: string;

  reference?: string;

  verified?: boolean;

  redacted?: boolean;
}


export interface SecurityPolicyRecord {
  id: string;

  name: string;

  description?: string;

  version?: string;

  state?: SecurityPolicyState;

  enforcementMode?: SecurityPolicyEnforcementMode;

  status?: OperationalStatus;

  controlFamily: SecurityPolicyControlFamily;

  owner?: SecurityPolicyOwner;

  environment?: string;

  framework?: string;

  controlId?: string;

  ruleCount?: number | null;

  targetCount?: number | null;

  compliantTargets?: number | null;

  nonCompliantTargets?: number | null;

  errorTargets?: number | null;

  exceptionCount?: number | null;

  coverage?: number | null;

  driftState?: SecurityPolicyDriftState;

  evaluationResult?: SecurityPolicyEvaluationResult;

  lastEvaluatedAt?: string;

  nextEvaluationAt?: string;

  updatedAt?: string;

  targets?: SecurityPolicyTarget[];
}


export interface SecurityPolicyViolation {
  id: string;

  policyId: string;

  policyName?: string;

  title: string;

  description?: string;

  severity: SecurityPolicyViolationSeverity;

  state?: SecurityPolicyViolationState;

  status?: OperationalStatus;

  target?: SecurityPolicyTarget;

  owner?: string;

  ruleId?: string;

  expected?: string;

  observed?: string;

  source?: string;

  detectedAt?: string;

  lastSeenAt?: string;

  dueAt?: string;

  remediation?: string;

  evidence?: SecurityPolicyEvidence[];

  incidentId?: string;

  ticketId?: string;
}


export interface SecurityPolicyEvaluation {
  id: string;

  policyId: string;

  policyName?: string;

  result: SecurityPolicyEvaluationResult;

  status?: OperationalStatus;

  target?: SecurityPolicyTarget;

  evaluatedAt: string;

  durationMs?: number | null;

  passedRules?: number | null;

  failedRules?: number | null;

  errorRules?: number | null;

  evidence?: SecurityPolicyEvidence[];

  correlationId?: string;
}


export interface SecurityPolicyException {
  id: string;

  policyId: string;

  policyName?: string;

  state: SecurityPolicyExceptionState;

  target?: SecurityPolicyTarget;

  requestedBy?: string;

  approvedBy?: string;

  owner?: string;

  reason?: string;

  compensatingControl?: string;

  requestedAt?: string;

  approvedAt?: string;

  expiresAt?: string;

  revokedAt?: string;
}


export interface SecurityPolicySummary {
  status?: OperationalStatus;

  health?: SecurityPolicyHealth;

  totalPolicies?: number | null;

  activePolicies?: number | null;

  enforcingPolicies?: number | null;

  monitoringPolicies?: number | null;

  invalidPolicies?: number | null;

  compliantTargets?: number | null;

  nonCompliantTargets?: number | null;

  evaluationErrors?: number | null;

  coverage?: number | null;

  openViolations?: number | null;

  criticalViolations?: number | null;

  driftedPolicies?: number | null;

  activeExceptions?: number | null;

  expiringExceptions?: number | null;

  evaluations24h?: number | null;

  failedEvaluations24h?: number | null;

  lastEvaluationAt?: string;

  policies?: SecurityPolicyRecord[];

  violations?: SecurityPolicyViolation[];

  evaluations?: SecurityPolicyEvaluation[];

  exceptions?: SecurityPolicyException[];
}


export interface SecurityPolicyPanelProps {
  policies?: SecurityPolicySummary;

  loading?: boolean;

  title?: string;

  description?: string;

  onPolicySelect?: (
    policy: SecurityPolicyRecord,
  ) => void;

  onViolationSelect?: (
    violation: SecurityPolicyViolation,
  ) => void;

  onEvaluationSelect?: (
    evaluation: SecurityPolicyEvaluation,
  ) => void;

  onExceptionSelect?: (
    exception: SecurityPolicyException,
  ) => void;

  className?: string;
}


/* =========================================================
   Formatting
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


/* =========================================================
   Labels
   ========================================================= */

function healthLabel(
  value?: SecurityPolicyHealth,
): string {
  switch (value) {
    case "healthy":
      return "Healthy";
    case "warning":
      return "Warning";
    case "critical":
      return "Critical";
    default:
      return "Unknown";
  }
}


function healthStatus(
  value?: SecurityPolicyHealth,
): OperationalStatus {
  switch (value) {
    case "healthy":
      return "healthy";
    case "warning":
      return "warning";
    case "critical":
      return "critical";
    default:
      return "unknown";
  }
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
    case "approved":
      return "warning";
    case "requested":
      return "warning";
    case "rejected":
    case "expired":
    case "revoked":
      return "critical";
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


function ownerName(
  owner?: SecurityPolicyOwner,
): string {
  return (
    owner?.displayName ??
    owner?.team ??
    owner?.email ??
    "Unassigned"
  );
}


function targetName(
  target?: SecurityPolicyTarget,
): string {
  return (
    target?.name ??
    target?.id ??
    "Unknown target"
  );
}


/* =========================================================
   Loading
   ========================================================= */

function PolicySkeleton() {
  return (
    <div
      className="security-policy-panel__policy security-policy-panel__policy--loading"
      aria-hidden="true"
    >
      <div className="security-policy-panel__skeleton-icon" />

      <div className="security-policy-panel__skeleton-copy">
        <div className="security-policy-panel__skeleton security-policy-panel__skeleton--title" />

        <div className="security-policy-panel__skeleton security-policy-panel__skeleton--description" />

        <div className="security-policy-panel__skeleton security-policy-panel__skeleton--metadata" />
      </div>
    </div>
  );
}


/* =========================================================
   SecurityPolicyPanel
   ========================================================= */

export function SecurityPolicyPanel({
  policies,
  loading = false,
  title = "Security Policies",
  description = "Security policy enforcement, evaluation coverage, violations, drift, exceptions, evidence, ownership, and remediation posture.",
  onPolicySelect,
  onViolationSelect,
  onEvaluationSelect,
  onExceptionSelect,
  className,
}: SecurityPolicyPanelProps) {
  const policyRecords =
    policies?.policies ??
    [];

  const violations =
    policies?.violations ??
    [];

  const evaluations =
    policies?.evaluations ??
    [];

  const exceptions =
    policies?.exceptions ??
    [];

  const classes = [
    "security-policy-panel",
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
                policies?.status ??
                healthStatus(
                  policies?.health,
                )
              }
              label={
                policies
                  ? healthLabel(
                      policies.health,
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
          className="security-policy-panel__content"
          aria-busy={loading}
        >
          {loading && (
            <span
              className="security-policy-panel__sr-only"
              role="status"
            >
              Loading security policy data.
            </span>
          )}


          {/* =================================================
              Summary
              ================================================= */}

          <div className="security-policy-panel__summary">
            <div>
              <Gavel
                size={16}
                strokeWidth={1.8}
                aria-hidden="true"
              />

              <span>
                Policies
              </span>

              <strong>
                {loading
                  ? "--"
                  : displayNumber(
                      policies?.totalPolicies,
                    )}
              </strong>
            </div>

            <div className="security-policy-panel__summary--healthy">
              <ShieldCheck
                size={16}
                strokeWidth={1.8}
                aria-hidden="true"
              />

              <span>
                Enforcing
              </span>

              <strong>
                {loading
                  ? "--"
                  : displayNumber(
                      policies?.enforcingPolicies,
                    )}
              </strong>
            </div>

            <div className="security-policy-panel__summary--warning">
              <TriangleAlert
                size={16}
                strokeWidth={1.8}
                aria-hidden="true"
              />

              <span>
                Drifted
              </span>

              <strong>
                {loading
                  ? "--"
                  : displayNumber(
                      policies?.driftedPolicies,
                    )}
              </strong>
            </div>

            <div className="security-policy-panel__summary--critical">
              <AlertOctagon
                size={16}
                strokeWidth={1.8}
                aria-hidden="true"
              />

              <span>
                Critical Violations
              </span>

              <strong>
                {loading
                  ? "--"
                  : displayNumber(
                      policies?.criticalViolations,
                    )}
              </strong>
            </div>
          </div>


          {/* =================================================
              Coverage
              ================================================= */}

          <div className="security-policy-panel__section">
            <div className="security-policy-panel__section-heading">
              <div>
                <h4>
                  Policy Coverage
                </h4>

                <span>
                  Evaluated target coverage across current security policies.
                </span>
              </div>
            </div>

            <div className="security-policy-panel__coverage">
              <div className="security-policy-panel__coverage-heading">
                <span>
                  <ShieldCheck
                    size={14}
                    strokeWidth={1.8}
                    aria-hidden="true"
                  />

                  Evaluated Coverage
                </span>

                <strong>
                  {formatRate(
                    policies?.coverage,
                  )}
                </strong>
              </div>

              <div
                className="security-policy-panel__coverage-track"
                role="progressbar"
                aria-label="Security policy coverage"
                aria-valuemin={0}
                aria-valuemax={100}
                aria-valuenow={
                  normalizeRate(
                    policies?.coverage,
                  ) !== null
                    ? Math.round(
                        (
                          normalizeRate(
                            policies?.coverage,
                          ) ??
                          0
                        ) * 100,
                      )
                    : undefined
                }
              >
                <div
                  className="security-policy-panel__coverage-value"
                  style={{
                    width:
                      rateWidth(
                        policies?.coverage,
                      ),
                  }}
                />
              </div>
            </div>
          </div>


          {/* =================================================
              Enforcement
              ================================================= */}

          <div className="security-policy-panel__section">
            <div className="security-policy-panel__section-heading">
              <div>
                <h4>
                  Enforcement Posture
                </h4>

                <span>
                  Active enforcement, monitoring, invalid policies, and exceptions.
                </span>
              </div>
            </div>

            <div className="security-policy-panel__posture">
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
                  {displayNumber(
                    policies?.activePolicies,
                  )}
                </strong>
              </div>

              <div>
                <LockKeyhole
                  size={15}
                  strokeWidth={1.8}
                  aria-hidden="true"
                />

                <span>
                  Enforcing
                </span>

                <strong>
                  {displayNumber(
                    policies?.enforcingPolicies,
                  )}
                </strong>
              </div>

              <div>
                <ShieldAlert
                  size={15}
                  strokeWidth={1.8}
                  aria-hidden="true"
                />

                <span>
                  Monitoring
                </span>

                <strong>
                  {displayNumber(
                    policies?.monitoringPolicies,
                  )}
                </strong>
              </div>

              <div>
                <XCircle
                  size={15}
                  strokeWidth={1.8}
                  aria-hidden="true"
                />

                <span>
                  Invalid
                </span>

                <strong>
                  {displayNumber(
                    policies?.invalidPolicies,
                  )}
                </strong>
              </div>

              <div>
                <Scale
                  size={15}
                  strokeWidth={1.8}
                  aria-hidden="true"
                />

                <span>
                  Active Exceptions
                </span>

                <strong>
                  {displayNumber(
                    policies?.activeExceptions,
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
                  Expiring Exceptions
                </span>

                <strong>
                  {displayNumber(
                    policies?.expiringExceptions,
                  )}
                </strong>
              </div>
            </div>
          </div>


          {/* =================================================
              Evaluation
              ================================================= */}

          <div className="security-policy-panel__section">
            <div className="security-policy-panel__section-heading">
              <div>
                <h4>
                  Evaluation Posture
                </h4>

                <span>
                  Target compliance, evaluation errors, and recent evaluation volume.
                </span>
              </div>
            </div>

            <div className="security-policy-panel__evaluations-summary">
              <div>
                <CheckCircle2
                  size={15}
                  strokeWidth={1.8}
                  aria-hidden="true"
                />

                <span>
                  Compliant Targets
                </span>

                <strong>
                  {displayNumber(
                    policies?.compliantTargets,
                  )}
                </strong>
              </div>

              <div>
                <XCircle
                  size={15}
                  strokeWidth={1.8}
                  aria-hidden="true"
                />

                <span>
                  Non-Compliant
                </span>

                <strong>
                  {displayNumber(
                    policies?.nonCompliantTargets,
                  )}
                </strong>
              </div>

              <div>
                <AlertOctagon
                  size={15}
                  strokeWidth={1.8}
                  aria-hidden="true"
                />

                <span>
                  Evaluation Errors
                </span>

                <strong>
                  {displayNumber(
                    policies?.evaluationErrors,
                  )}
                </strong>
              </div>

              <div>
                <RefreshCw
                  size={15}
                  strokeWidth={1.8}
                  aria-hidden="true"
                />

                <span>
                  Evaluations 24h
                </span>

                <strong>
                  {displayNumber(
                    policies?.evaluations24h,
                  )}
                </strong>
              </div>

              <div>
                <TriangleAlert
                  size={15}
                  strokeWidth={1.8}
                  aria-hidden="true"
                />

                <span>
                  Failed 24h
                </span>

                <strong>
                  {displayNumber(
                    policies?.failedEvaluations24h,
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
                  Last Evaluation
                </span>

                <strong>
                  {formatTimestamp(
                    policies?.lastEvaluationAt,
                  )}
                </strong>
              </div>
            </div>
          </div>


          {/* =================================================
              Policy Inventory
              ================================================= */}

          <div className="security-policy-panel__section">
            <div className="security-policy-panel__section-heading">
              <div>
                <h4>
                  Policy Inventory
                </h4>

                <span>
                  Policy version, control family, enforcement, coverage, drift, ownership, and evaluation state.
                </span>
              </div>

              {!loading && (
                <strong>
                  {policyRecords.length}
                </strong>
              )}
            </div>


            {loading ? (
              <div className="security-policy-panel__policies">
                {Array.from({
                  length: 4,
                }).map((_, index) => (
                  <PolicySkeleton
                    key={index}
                  />
                ))}
              </div>
            ) : policyRecords.length === 0 ? (
              <EmptyState
                title="No security policies"
                description="Security policies will appear here when policy engines, configuration systems, and compliance evaluators are connected."
                icon={
                  <Gavel
                    size={25}
                    strokeWidth={1.8}
                  />
                }
                compact
              />
            ) : (
              <div className="security-policy-panel__policies">
                {policyRecords.map(
                  (policy) => (
                    <button
                      key={policy.id}
                      type="button"
                      className={[
                        "security-policy-panel__policy",
                        `security-policy-panel__policy--${policy.state ?? "unknown"}`,
                      ].join(" ")}
                      onClick={() =>
                        onPolicySelect?.(
                          policy,
                        )
                      }
                    >
                      <div className="security-policy-panel__policy-icon">
                        {policy.evaluationResult ===
                        "pass" ? (
                          <ShieldCheck
                            size={18}
                            strokeWidth={1.8}
                            aria-hidden="true"
                          />
                        ) : policy.evaluationResult ===
                            "fail" ||
                          policy.state ===
                            "invalid" ? (
                          <AlertOctagon
                            size={18}
                            strokeWidth={1.8}
                            aria-hidden="true"
                          />
                        ) : (
                          <Gavel
                            size={18}
                            strokeWidth={1.8}
                            aria-hidden="true"
                          />
                        )}
                      </div>

                      <div className="security-policy-panel__policy-copy">
                        <div className="security-policy-panel__policy-heading">
                          <div>
                            <span>
                              {controlFamilyLabel(
                                policy.controlFamily,
                              )}
                              {" · "}
                              {policy.version
                                ? `v${policy.version}`
                                : "Version unknown"}
                            </span>

                            <strong>
                              {policy.name}
                            </strong>
                          </div>

                          <StatusBadge
                            status={
                              policy.status ??
                              policyStateStatus(
                                policy.state,
                              )
                            }
                            label={
                              policyStateLabel(
                                policy.state,
                              )
                            }
                            size="sm"
                            showDot
                          />
                        </div>

                        <p>
                          {policy.description ??
                            "Security policy"}
                        </p>

                        <div className="security-policy-panel__policy-meta">
                          <span>
                            Owner{" "}
                            <strong>
                              {ownerName(
                                policy.owner,
                              )}
                            </strong>
                          </span>

                          <span>
                            Rules{" "}
                            <strong>
                              {displayNumber(
                                policy.ruleCount,
                              )}
                            </strong>
                          </span>

                          <span>
                            Targets{" "}
                            <strong>
                              {displayNumber(
                                policy.targetCount,
                              )}
                            </strong>
                          </span>

                          <span>
                            Updated{" "}
                            <strong>
                              {formatTimestamp(
                                policy.updatedAt,
                              )}
                            </strong>
                          </span>
                        </div>

                        <div className="security-policy-panel__policy-badges">
                          <StatusBadge
                            status={
                              enforcementStatus(
                                policy.enforcementMode,
                              )
                            }
                            label={
                              enforcementLabel(
                                policy.enforcementMode,
                              )
                            }
                            size="sm"
                          />

                          <StatusBadge
                            status={
                              evaluationStatus(
                                policy.evaluationResult,
                              )
                            }
                            label={
                              evaluationLabel(
                                policy.evaluationResult,
                              )
                            }
                            size="sm"
                          />

                          <StatusBadge
                            status={
                              driftStatus(
                                policy.driftState,
                              )
                            }
                            label={
                              driftLabel(
                                policy.driftState,
                              )
                            }
                            size="sm"
                          />
                        </div>

                        <div className="security-policy-panel__policy-coverage">
                          <div className="security-policy-panel__policy-coverage-heading">
                            <span>
                              Coverage
                            </span>

                            <strong>
                              {formatRate(
                                policy.coverage,
                              )}
                            </strong>
                          </div>

                          <div className="security-policy-panel__policy-coverage-track">
                            <div
                              className="security-policy-panel__policy-coverage-value"
                              style={{
                                width:
                                  rateWidth(
                                    policy.coverage,
                                  ),
                              }}
                            />
                          </div>
                        </div>
                      </div>
                    </button>
                  ),
                )}
              </div>
            )}
          </div>


          {/* =================================================
              Violations
              ================================================= */}

          <div className="security-policy-panel__section">
            <div className="security-policy-panel__section-heading">
              <div>
                <h4>
                  Policy Violations
                </h4>

                <span>
                  Open policy failures, non-compliant targets, expected state, observed state, and remediation.
                </span>
              </div>

              {!loading && (
                <strong>
                  {violations.length}
                </strong>
              )}
            </div>


            {!loading &&
            violations.length === 0 ? (
              policies ? (
                <div className="security-policy-panel__clear">
                  <CheckCircle2
                    size={20}
                    strokeWidth={1.8}
                    aria-hidden="true"
                  />

                  <div>
                    <strong>
                      No policy violations
                    </strong>

                    <span>
                      No security-policy violations are currently reported.
                    </span>
                  </div>
                </div>
              ) : (
                <EmptyState
                  title="Policy violations unavailable"
                  description="Policy violations will appear here when policy evaluation is connected."
                  icon={
                    <ShieldAlert
                      size={24}
                      strokeWidth={1.8}
                    />
                  }
                  compact
                />
              )
            ) : !loading ? (
              <div className="security-policy-panel__violations">
                {violations.map(
                  (violation) => (
                    <button
                      key={violation.id}
                      type="button"
                      className={[
                        "security-policy-panel__violation",
                        `security-policy-panel__violation--${violation.severity}`,
                      ].join(" ")}
                      onClick={() =>
                        onViolationSelect?.(
                          violation,
                        )
                      }
                    >
                      <div className="security-policy-panel__violation-icon">
                        {violation.severity ===
                          "critical" ||
                        violation.severity ===
                          "high" ? (
                          <AlertOctagon
                            size={17}
                            strokeWidth={1.8}
                            aria-hidden="true"
                          />
                        ) : (
                          <TriangleAlert
                            size={17}
                            strokeWidth={1.8}
                            aria-hidden="true"
                          />
                        )}
                      </div>

                      <div className="security-policy-panel__violation-copy">
                        <div className="security-policy-panel__violation-heading">
                          <div>
                            <span>
                              {violationStateLabel(
                                violation.state,
                              )}
                            </span>

                            <strong>
                              {violation.title}
                            </strong>
                          </div>

                          <StatusBadge
                            status={
                              violation.status ??
                              violationSeverityStatus(
                                violation.severity,
                              )
                            }
                            label={
                              violationSeverityLabel(
                                violation.severity,
                              )
                            }
                            size="sm"
                            showDot
                          />
                        </div>

                        {violation.description && (
                          <p>
                            {violation.description}
                          </p>
                        )}

                        <div className="security-policy-panel__violation-meta">
                          <span>
                            Policy{" "}
                            <strong>
                              {violation.policyName ??
                                violation.policyId}
                            </strong>
                          </span>

                          <span>
                            Target{" "}
                            <strong>
                              {targetName(
                                violation.target,
                              )}
                            </strong>
                          </span>

                          <span>
                            Owner{" "}
                            <strong>
                              {violation.owner ??
                                "--"}
                            </strong>
                          </span>

                          <span>
                            Due{" "}
                            <strong>
                              {formatTimestamp(
                                violation.dueAt,
                              )}
                            </strong>
                          </span>
                        </div>

                        {(violation.expected ||
                          violation.observed) && (
                          <div className="security-policy-panel__comparison">
                            <div>
                              <span>
                                Expected
                              </span>

                              <code>
                                {violation.expected ??
                                  "--"}
                              </code>
                            </div>

                            <div>
                              <span>
                                Observed
                              </span>

                              <code>
                                {violation.observed ??
                                  "--"}
                              </code>
                            </div>
                          </div>
                        )}
                      </div>
                    </button>
                  ),
                )}
              </div>
            ) : null}
          </div>


          {/* =================================================
              Recent Evaluations
              ================================================= */}

          <div className="security-policy-panel__section">
            <div className="security-policy-panel__section-heading">
              <div>
                <h4>
                  Recent Evaluations
                </h4>

                <span>
                  Policy evaluation result, target, rule counts, duration, evidence, and correlation.
                </span>
              </div>

              {!loading && (
                <strong>
                  {evaluations.length}
                </strong>
              )}
            </div>


            {!loading &&
            evaluations.length === 0 ? (
              <EmptyState
                title="No policy evaluations"
                description="Recent policy evaluations will appear here when evaluation services are connected."
                icon={
                  <FileCheck2
                    size={24}
                    strokeWidth={1.8}
                  />
                }
                compact
              />
            ) : !loading ? (
              <div className="security-policy-panel__evaluation-list">
                {evaluations.map(
                  (evaluation) => (
                    <button
                      key={evaluation.id}
                      type="button"
                      className={[
                        "security-policy-panel__evaluation",
                        `security-policy-panel__evaluation--${evaluation.result}`,
                      ].join(" ")}
                      onClick={() =>
                        onEvaluationSelect?.(
                          evaluation,
                        )
                      }
                    >
                      <div className="security-policy-panel__evaluation-icon">
                        {evaluation.result ===
                        "pass" ? (
                          <CheckCircle2
                            size={17}
                            strokeWidth={1.8}
                            aria-hidden="true"
                          />
                        ) : evaluation.result ===
                            "fail" ||
                          evaluation.result ===
                            "error" ? (
                          <XCircle
                            size={17}
                            strokeWidth={1.8}
                            aria-hidden="true"
                          />
                        ) : (
                          <FileCheck2
                            size={17}
                            strokeWidth={1.8}
                            aria-hidden="true"
                          />
                        )}
                      </div>

                      <div className="security-policy-panel__evaluation-copy">
                        <div className="security-policy-panel__evaluation-heading">
                          <div>
                            <span>
                              {evaluation.policyName ??
                                evaluation.policyId}
                            </span>

                            <strong>
                              {targetName(
                                evaluation.target,
                              )}
                            </strong>
                          </div>

                          <StatusBadge
                            status={
                              evaluation.status ??
                              evaluationStatus(
                                evaluation.result,
                              )
                            }
                            label={
                              evaluationLabel(
                                evaluation.result,
                              )
                            }
                            size="sm"
                          />
                        </div>

                        <div className="security-policy-panel__evaluation-meta">
                          <span>
                            Passed{" "}
                            <strong>
                              {displayNumber(
                                evaluation.passedRules,
                              )}
                            </strong>
                          </span>

                          <span>
                            Failed{" "}
                            <strong>
                              {displayNumber(
                                evaluation.failedRules,
                              )}
                            </strong>
                          </span>

                          <span>
                            Errors{" "}
                            <strong>
                              {displayNumber(
                                evaluation.errorRules,
                              )}
                            </strong>
                          </span>

                          <span>
                            Duration{" "}
                            <strong>
                              {formatDuration(
                                evaluation.durationMs,
                              )}
                            </strong>
                          </span>

                          <span>
                            {formatTimestamp(
                              evaluation.evaluatedAt,
                            )}
                          </span>
                        </div>
                      </div>
                    </button>
                  ),
                )}
              </div>
            ) : null}
          </div>


          {/* =================================================
              Exceptions
              ================================================= */}

          <div className="security-policy-panel__section">
            <div className="security-policy-panel__section-heading">
              <div>
                <h4>
                  Policy Exceptions
                </h4>

                <span>
                  Time-bounded exceptions, approval authority, compensating controls, and expiry.
                </span>
              </div>

              {!loading && (
                <strong>
                  {exceptions.length}
                </strong>
              )}
            </div>


            {!loading &&
            exceptions.length === 0 ? (
              <EmptyState
                title="No policy exceptions"
                description="Approved and pending policy exceptions will appear here when exception management is connected."
                icon={
                  <Scale
                    size={24}
                    strokeWidth={1.8}
                  />
                }
                compact
              />
            ) : !loading ? (
              <div className="security-policy-panel__exceptions">
                {exceptions.map(
                  (exception) => (
                    <button
                      key={exception.id}
                      type="button"
                      className={[
                        "security-policy-panel__exception",
                        `security-policy-panel__exception--${exception.state}`,
                      ].join(" ")}
                      onClick={() =>
                        onExceptionSelect?.(
                          exception,
                        )
                      }
                    >
                      <div className="security-policy-panel__exception-heading">
                        <div>
                          <span>
                            {exception.policyName ??
                              exception.policyId}
                          </span>

                          <strong>
                            {targetName(
                              exception.target,
                            )}
                          </strong>
                        </div>

                        <StatusBadge
                          status={
                            exceptionStatus(
                              exception.state,
                            )
                          }
                          label={
                            exceptionLabel(
                              exception.state,
                            )
                          }
                          size="sm"
                          showDot
                        />
                      </div>

                      {exception.reason && (
                        <p>
                          {exception.reason}
                        </p>
                      )}

                      <div className="security-policy-panel__exception-meta">
                        <span>
                          Requested By{" "}
                          <strong>
                            {exception.requestedBy ??
                              "--"}
                          </strong>
                        </span>

                        <span>
                          Approved By{" "}
                          <strong>
                            {exception.approvedBy ??
                              "--"}
                          </strong>
                        </span>

                        <span>
                          Expires{" "}
                          <strong>
                            {formatTimestamp(
                              exception.expiresAt,
                            )}
                          </strong>
                        </span>
                      </div>

                      {exception.compensatingControl && (
                        <div className="security-policy-panel__compensating-control">
                          <ShieldCheck
                            size={12}
                            strokeWidth={1.8}
                            aria-hidden="true"
                          />

                          <span>
                            {exception.compensatingControl}
                          </span>
                        </div>
                      )}
                    </button>
                  ),
                )}
              </div>
            ) : null}
          </div>


          {/* =================================================
              Enforcement Boundary
              ================================================= */}

          {policies && (
            <div className="security-policy-panel__notice">
              <ShieldCheck
                size={16}
                strokeWidth={1.8}
                aria-hidden="true"
              />

              <div>
                <strong>
                  Security policy enforcement must remain server-authoritative
                </strong>

                <span>
                  The console may display policy state and evaluation evidence, but enforcement must use the current server-side policy version, target state, identity and authorization context, exception validity, compensating controls, and authoritative evaluation result. A displayed pass, exemption, or previous evaluation must never independently authorize an operation.
                </span>
              </div>
            </div>
          )}

        </div>
      </CardContent>
    </Card>
  );
}


export default SecurityPolicyPanel;
