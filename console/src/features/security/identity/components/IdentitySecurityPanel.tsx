import {
  AlertOctagon,
  Bot,
  CheckCircle2,
  Clock3,
  Fingerprint,
  KeyRound,
  LockKeyhole,
  Server,
  ShieldAlert,
  ShieldCheck,
  TriangleAlert,
  User,
  UserCheck,
  UserMinus,
  Users,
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

import "./IdentitySecurityPanel.css";


/* =========================================================
   OSHA Console
   Identity Security Panel
   ========================================================= */

export type IdentitySecurityHealth =
  | "healthy"
  | "warning"
  | "critical"
  | "unknown";


export type SecurityIdentityType =
  | "user"
  | "service"
  | "workload"
  | "automation"
  | "api-client"
  | "managed-identity"
  | "system"
  | "unknown";


export type IdentityRiskLevel =
  | "critical"
  | "high"
  | "medium"
  | "low"
  | "none"
  | "unknown";


export type IdentityFindingSeverity =
  | "critical"
  | "high"
  | "medium"
  | "low"
  | "info";


export type IdentityFindingState =
  | "open"
  | "investigating"
  | "in-progress"
  | "resolved"
  | "accepted"
  | "suppressed"
  | "false-positive"
  | "unknown";


export type IdentityFindingType =
  | "risky-sign-in"
  | "compromised-identity"
  | "excessive-privilege"
  | "dormant-account"
  | "stale-credential"
  | "missing-mfa"
  | "weak-authentication"
  | "conditional-access-gap"
  | "privileged-account"
  | "service-identity"
  | "workload-identity"
  | "other";


export type IdentityAuthenticationStrength =
  | "phishing-resistant"
  | "strong"
  | "standard"
  | "weak"
  | "unknown";


export type IdentityCredentialType =
  | "password"
  | "passkey"
  | "certificate"
  | "client-secret"
  | "api-key"
  | "managed-identity"
  | "federated-identity"
  | "service-account"
  | "other";


/* =========================================================
   Data Models
   ========================================================= */

export interface IdentitySecuritySubject {
  id: string;

  displayName?: string;

  email?: string;

  type: SecurityIdentityType;

  tenantId?: string;

  department?: string;

  team?: string;

  environment?: string;

  privileged?: boolean;

  enabled?: boolean;

  riskLevel?: IdentityRiskLevel;

  lastSignInAt?: string;

  lastCredentialRotationAt?: string;

  credentialAgeDays?: number | null;

  authenticationStrength?: IdentityAuthenticationStrength;

  mfaEnabled?: boolean;

  phishingResistantMfa?: boolean;

  conditionalAccessCovered?: boolean;
}


export interface IdentitySecurityFinding {
  id: string;

  type: IdentityFindingType;

  title: string;

  description?: string;

  severity: IdentityFindingSeverity;

  state?: IdentityFindingState;

  status?: OperationalStatus;

  identity?: IdentitySecuritySubject;

  owner?: string;

  source?: string;

  policyId?: string;

  roleName?: string;

  resourceName?: string;

  credentialType?: IdentityCredentialType;

  detectedAt?: string;

  lastSeenAt?: string;

  dueAt?: string;

  recommendation?: string;

  incidentId?: string;

  ticketId?: string;
}


export interface IdentityRiskEvent {
  id: string;

  identity: IdentitySecuritySubject;

  riskLevel: IdentityRiskLevel;

  reason: string;

  source?: string;

  ipAddress?: string;

  location?: string;

  authenticationMethod?: string;

  blocked?: boolean;

  occurredAt: string;
}


export interface IdentitySecuritySummary {
  status?: OperationalStatus;

  health?: IdentitySecurityHealth;

  totalIdentities?: number | null;

  activeIdentities?: number | null;

  disabledIdentities?: number | null;

  dormantIdentities?: number | null;

  privilegedIdentities?: number | null;

  serviceIdentities?: number | null;

  workloadIdentities?: number | null;

  managedIdentities?: number | null;

  riskyIdentities?: number | null;

  compromisedIdentities?: number | null;

  excessivePrivilegeIdentities?: number | null;

  mfaCoverage?: number | null;

  privilegedMfaCoverage?: number | null;

  phishingResistantCoverage?: number | null;

  conditionalAccessCoverage?: number | null;

  passwordlessCoverage?: number | null;

  staleCredentials?: number | null;

  expiringCredentials?: number | null;

  credentialsOver90Days?: number | null;

  riskySignIns?: number | null;

  blockedSignIns?: number | null;

  openFindings?: number | null;

  criticalFindings?: number | null;

  lastEvaluationAt?: string;

  identities?: IdentitySecuritySubject[];

  findings?: IdentitySecurityFinding[];

  riskEvents?: IdentityRiskEvent[];
}


export interface IdentitySecurityPanelProps {
  identity?: IdentitySecuritySummary;

  loading?: boolean;

  title?: string;

  description?: string;

  onIdentitySelect?: (
    identity: IdentitySecuritySubject,
  ) => void;

  onFindingSelect?: (
    finding: IdentitySecurityFinding,
  ) => void;

  onRiskEventSelect?: (
    event: IdentityRiskEvent,
  ) => void;

  className?: string;
}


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


function healthLabel(
  health?: IdentitySecurityHealth,
): string {
  switch (health) {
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
  health?: IdentitySecurityHealth,
): OperationalStatus {
  switch (health) {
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


function identityTypeLabel(
  type: SecurityIdentityType,
): string {
  switch (type) {
    case "user":
      return "User";
    case "service":
      return "Service";
    case "workload":
      return "Workload";
    case "automation":
      return "Automation";
    case "api-client":
      return "API Client";
    case "managed-identity":
      return "Managed Identity";
    case "system":
      return "System";
    default:
      return "Unknown";
  }
}


function riskLabel(
  risk?: IdentityRiskLevel,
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
    case "none":
      return "No Risk";
    default:
      return "Unknown";
  }
}


function riskStatus(
  risk?: IdentityRiskLevel,
): OperationalStatus {
  switch (risk) {
    case "critical":
    case "high":
      return "critical";
    case "medium":
      return "warning";
    case "low":
      return "info";
    case "none":
      return "healthy";
    default:
      return "unknown";
  }
}


function findingSeverityLabel(
  severity: IdentityFindingSeverity,
): string {
  switch (severity) {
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


function findingSeverityStatus(
  severity: IdentityFindingSeverity,
): OperationalStatus {
  switch (severity) {
    case "critical":
    case "high":
      return "critical";
    case "medium":
      return "warning";
    default:
      return "info";
  }
}


function findingStateLabel(
  state?: IdentityFindingState,
): string {
  switch (state) {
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


function authStrengthLabel(
  strength?: IdentityAuthenticationStrength,
): string {
  switch (strength) {
    case "phishing-resistant":
      return "Phishing Resistant";
    case "strong":
      return "Strong";
    case "standard":
      return "Standard";
    case "weak":
      return "Weak";
    default:
      return "Unknown";
  }
}


function identityName(
  identity?: IdentitySecuritySubject,
): string {
  return (
    identity?.displayName ??
    identity?.email ??
    identity?.id ??
    "Unknown identity"
  );
}


/* =========================================================
   Loading
   ========================================================= */

function IdentitySkeleton() {
  return (
    <div
      className="identity-security-panel__identity identity-security-panel__identity--loading"
      aria-hidden="true"
    >
      <div className="identity-security-panel__skeleton-icon" />

      <div className="identity-security-panel__skeleton-copy">
        <div className="identity-security-panel__skeleton identity-security-panel__skeleton--title" />

        <div className="identity-security-panel__skeleton identity-security-panel__skeleton--description" />

        <div className="identity-security-panel__skeleton identity-security-panel__skeleton--metadata" />
      </div>
    </div>
  );
}


/* =========================================================
   IdentitySecurityPanel
   ========================================================= */

export function IdentitySecurityPanel({
  identity,
  loading = false,
  title = "Identity Security",
  description = "Identity risk, privileged access, authentication strength, dormant accounts, service identities, credentials, conditional access, and identity findings.",
  onIdentitySelect,
  onFindingSelect,
  onRiskEventSelect,
  className,
}: IdentitySecurityPanelProps) {
  const identities =
    identity?.identities ??
    [];

  const findings =
    identity?.findings ??
    [];

  const riskEvents =
    identity?.riskEvents ??
    [];

  const classes = [
    "identity-security-panel",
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
          <UserCheck
            size={16}
            strokeWidth={1.8}
          />
        }
        action={
          !loading ? (
            <StatusBadge
              status={
                identity?.status ??
                healthStatus(
                  identity?.health,
                )
              }
              label={
                identity
                  ? healthLabel(
                      identity.health,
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
          className="identity-security-panel__content"
          aria-busy={loading}
        >
          {loading && (
            <span
              className="identity-security-panel__sr-only"
              role="status"
            >
              Loading identity security data.
            </span>
          )}


          {/* =================================================
              Summary
              ================================================= */}

          <div className="identity-security-panel__summary">
            <div>
              <Users
                size={16}
                strokeWidth={1.8}
                aria-hidden="true"
              />

              <span>
                Identities
              </span>

              <strong>
                {loading
                  ? "--"
                  : displayNumber(
                      identity?.totalIdentities,
                    )}
              </strong>
            </div>

            <div className="identity-security-panel__summary--privileged">
              <ShieldAlert
                size={16}
                strokeWidth={1.8}
                aria-hidden="true"
              />

              <span>
                Privileged
              </span>

              <strong>
                {loading
                  ? "--"
                  : displayNumber(
                      identity?.privilegedIdentities,
                    )}
              </strong>
            </div>

            <div className="identity-security-panel__summary--warning">
              <TriangleAlert
                size={16}
                strokeWidth={1.8}
                aria-hidden="true"
              />

              <span>
                Risky
              </span>

              <strong>
                {loading
                  ? "--"
                  : displayNumber(
                      identity?.riskyIdentities,
                    )}
              </strong>
            </div>

            <div className="identity-security-panel__summary--critical">
              <AlertOctagon
                size={16}
                strokeWidth={1.8}
                aria-hidden="true"
              />

              <span>
                Compromised
              </span>

              <strong>
                {loading
                  ? "--"
                  : displayNumber(
                      identity?.compromisedIdentities,
                    )}
              </strong>
            </div>
          </div>


          {/* =================================================
              Identity Inventory
              ================================================= */}

          <div className="identity-security-panel__section">
            <div className="identity-security-panel__section-heading">
              <div>
                <h4>
                  Identity Inventory
                </h4>

                <span>
                  Active, dormant, privileged, service, workload, and managed identities.
                </span>
              </div>
            </div>

            <div className="identity-security-panel__inventory">
              <div>
                <User
                  size={15}
                  strokeWidth={1.8}
                  aria-hidden="true"
                />

                <span>
                  Active
                </span>

                <strong>
                  {displayNumber(
                    identity?.activeIdentities,
                  )}
                </strong>
              </div>

              <div>
                <UserMinus
                  size={15}
                  strokeWidth={1.8}
                  aria-hidden="true"
                />

                <span>
                  Dormant
                </span>

                <strong>
                  {displayNumber(
                    identity?.dormantIdentities,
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
                  Service
                </span>

                <strong>
                  {displayNumber(
                    identity?.serviceIdentities,
                  )}
                </strong>
              </div>

              <div>
                <Bot
                  size={15}
                  strokeWidth={1.8}
                  aria-hidden="true"
                />

                <span>
                  Workload
                </span>

                <strong>
                  {displayNumber(
                    identity?.workloadIdentities,
                  )}
                </strong>
              </div>

              <div>
                <ShieldCheck
                  size={15}
                  strokeWidth={1.8}
                  aria-hidden="true"
                />

                <span>
                  Managed
                </span>

                <strong>
                  {displayNumber(
                    identity?.managedIdentities,
                  )}
                </strong>
              </div>

              <div>
                <UserMinus
                  size={15}
                  strokeWidth={1.8}
                  aria-hidden="true"
                />

                <span>
                  Disabled
                </span>

                <strong>
                  {displayNumber(
                    identity?.disabledIdentities,
                  )}
                </strong>
              </div>
            </div>
          </div>


          {/* =================================================
              Authentication Assurance
              ================================================= */}

          <div className="identity-security-panel__section">
            <div className="identity-security-panel__section-heading">
              <div>
                <h4>
                  Authentication Assurance
                </h4>

                <span>
                  MFA, phishing-resistant authentication, passwordless adoption, and conditional-access coverage.
                </span>
              </div>
            </div>

            <div className="identity-security-panel__assurance">
              <div>
                <div className="identity-security-panel__assurance-heading">
                  <span>
                    <ShieldCheck
                      size={14}
                      strokeWidth={1.8}
                      aria-hidden="true"
                    />

                    MFA Coverage
                  </span>

                  <strong>
                    {formatRate(
                      identity?.mfaCoverage,
                    )}
                  </strong>
                </div>

                <div className="identity-security-panel__assurance-track">
                  <div
                    className="identity-security-panel__assurance-value"
                    style={{
                      width:
                        rateWidth(
                          identity?.mfaCoverage,
                        ),
                    }}
                  />
                </div>
              </div>

              <div>
                <div className="identity-security-panel__assurance-heading">
                  <span>
                    <ShieldAlert
                      size={14}
                      strokeWidth={1.8}
                      aria-hidden="true"
                    />

                    Privileged MFA
                  </span>

                  <strong>
                    {formatRate(
                      identity?.privilegedMfaCoverage,
                    )}
                  </strong>
                </div>

                <div className="identity-security-panel__assurance-track">
                  <div
                    className="identity-security-panel__assurance-value"
                    style={{
                      width:
                        rateWidth(
                          identity?.privilegedMfaCoverage,
                        ),
                    }}
                  />
                </div>
              </div>

              <div>
                <div className="identity-security-panel__assurance-heading">
                  <span>
                    <Fingerprint
                      size={14}
                      strokeWidth={1.8}
                      aria-hidden="true"
                    />

                    Phishing Resistant
                  </span>

                  <strong>
                    {formatRate(
                      identity?.phishingResistantCoverage,
                    )}
                  </strong>
                </div>

                <div className="identity-security-panel__assurance-track">
                  <div
                    className="identity-security-panel__assurance-value"
                    style={{
                      width:
                        rateWidth(
                          identity?.phishingResistantCoverage,
                        ),
                    }}
                  />
                </div>
              </div>

              <div>
                <div className="identity-security-panel__assurance-heading">
                  <span>
                    <LockKeyhole
                      size={14}
                      strokeWidth={1.8}
                      aria-hidden="true"
                    />

                    Conditional Access
                  </span>

                  <strong>
                    {formatRate(
                      identity?.conditionalAccessCoverage,
                    )}
                  </strong>
                </div>

                <div className="identity-security-panel__assurance-track">
                  <div
                    className="identity-security-panel__assurance-value"
                    style={{
                      width:
                        rateWidth(
                          identity?.conditionalAccessCoverage,
                        ),
                    }}
                  />
                </div>
              </div>
            </div>
          </div>


          {/* =================================================
              Credential Posture
              ================================================= */}

          <div className="identity-security-panel__section">
            <div className="identity-security-panel__section-heading">
              <div>
                <h4>
                  Credential Posture
                </h4>

                <span>
                  Stale, expiring, long-lived, and passwordless credential posture.
                </span>
              </div>
            </div>

            <div className="identity-security-panel__credentials">
              <div>
                <KeyRound
                  size={15}
                  strokeWidth={1.8}
                  aria-hidden="true"
                />

                <span>
                  Stale Credentials
                </span>

                <strong>
                  {displayNumber(
                    identity?.staleCredentials,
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
                  Expiring
                </span>

                <strong>
                  {displayNumber(
                    identity?.expiringCredentials,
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
                  Over 90 Days
                </span>

                <strong>
                  {displayNumber(
                    identity?.credentialsOver90Days,
                  )}
                </strong>
              </div>

              <div>
                <Fingerprint
                  size={15}
                  strokeWidth={1.8}
                  aria-hidden="true"
                />

                <span>
                  Passwordless
                </span>

                <strong>
                  {formatRate(
                    identity?.passwordlessCoverage,
                  )}
                </strong>
              </div>
            </div>
          </div>


          {/* =================================================
              Sign-in Risk
              ================================================= */}

          <div className="identity-security-panel__section">
            <div className="identity-security-panel__section-heading">
              <div>
                <h4>
                  Sign-In Risk
                </h4>

                <span>
                  Risky authentication activity and blocked sign-ins.
                </span>
              </div>
            </div>

            <div className="identity-security-panel__risk-summary">
              <div>
                <TriangleAlert
                  size={15}
                  strokeWidth={1.8}
                  aria-hidden="true"
                />

                <span>
                  Risky Sign-Ins
                </span>

                <strong>
                  {displayNumber(
                    identity?.riskySignIns,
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
                  Blocked Sign-Ins
                </span>

                <strong>
                  {displayNumber(
                    identity?.blockedSignIns,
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
                  Excessive Privilege
                </span>

                <strong>
                  {displayNumber(
                    identity?.excessivePrivilegeIdentities,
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
                  Critical Findings
                </span>

                <strong>
                  {displayNumber(
                    identity?.criticalFindings,
                  )}
                </strong>
              </div>
            </div>
          </div>


          {/* =================================================
              Identity Inventory Detail
              ================================================= */}

          <div className="identity-security-panel__section">
            <div className="identity-security-panel__section-heading">
              <div>
                <h4>
                  Identity Risk Inventory
                </h4>

                <span>
                  Identity risk, authentication strength, privilege, credential age, and last activity.
                </span>
              </div>

              {!loading && (
                <strong>
                  {identities.length}
                </strong>
              )}
            </div>


            {loading ? (
              <div className="identity-security-panel__identities">
                {Array.from({
                  length: 4,
                }).map((_, index) => (
                  <IdentitySkeleton
                    key={index}
                  />
                ))}
              </div>
            ) : identities.length === 0 ? (
              <EmptyState
                title="No identity inventory"
                description="User, privileged, service, workload, automation, API-client, and managed identities will appear here when identity-security sources are connected."
                icon={
                  <UserCheck
                    size={25}
                    strokeWidth={1.8}
                  />
                }
                compact
              />
            ) : (
              <div className="identity-security-panel__identities">
                {identities.map(
                  (subject) => (
                    <button
                      key={subject.id}
                      type="button"
                      className={[
                        "identity-security-panel__identity",
                        `identity-security-panel__identity--${subject.riskLevel ?? "unknown"}`,
                      ].join(" ")}
                      onClick={() =>
                        onIdentitySelect?.(
                          subject,
                        )
                      }
                    >
                      <div className="identity-security-panel__identity-icon">
                        {subject.type ===
                          "workload" ||
                        subject.type ===
                          "automation" ? (
                          <Bot
                            size={18}
                            strokeWidth={1.8}
                            aria-hidden="true"
                          />
                        ) : subject.type ===
                            "service" ||
                          subject.type ===
                            "managed-identity" ? (
                          <Server
                            size={18}
                            strokeWidth={1.8}
                            aria-hidden="true"
                          />
                        ) : (
                          <User
                            size={18}
                            strokeWidth={1.8}
                            aria-hidden="true"
                          />
                        )}
                      </div>

                      <div className="identity-security-panel__identity-copy">
                        <div className="identity-security-panel__identity-heading">
                          <div>
                            <span>
                              {identityTypeLabel(
                                subject.type,
                              )}
                            </span>

                            <strong>
                              {identityName(
                                subject,
                              )}
                            </strong>
                          </div>

                          <StatusBadge
                            status={
                              riskStatus(
                                subject.riskLevel,
                              )
                            }
                            label={
                              riskLabel(
                                subject.riskLevel,
                              )
                            }
                            size="sm"
                            showDot
                          />
                        </div>

                        <div className="identity-security-panel__identity-meta">
                          <span>
                            Auth{" "}
                            <strong>
                              {authStrengthLabel(
                                subject.authenticationStrength,
                              )}
                            </strong>
                          </span>

                          <span>
                            MFA{" "}
                            <strong>
                              {subject.mfaEnabled
                                ? "Enabled"
                                : "Not enabled"}
                            </strong>
                          </span>

                          <span>
                            Last Sign-In{" "}
                            <strong>
                              {formatTimestamp(
                                subject.lastSignInAt,
                              )}
                            </strong>
                          </span>

                          <span>
                            Credential Age{" "}
                            <strong>
                              {subject.credentialAgeDays ===
                                undefined ||
                              subject.credentialAgeDays ===
                                null
                                ? "--"
                                : `${subject.credentialAgeDays}d`}
                            </strong>
                          </span>
                        </div>

                        <div className="identity-security-panel__identity-badges">
                          {subject.privileged && (
                            <StatusBadge
                              status="warning"
                              label="Privileged"
                              size="sm"
                            />
                          )}

                          <StatusBadge
                            status={
                              subject.conditionalAccessCovered
                                ? "healthy"
                                : "warning"
                            }
                            label={
                              subject.conditionalAccessCovered
                                ? "Conditional Access"
                                : "CA Gap"
                            }
                            size="sm"
                          />

                          {subject.phishingResistantMfa && (
                            <StatusBadge
                              status="healthy"
                              label="Phishing Resistant"
                              size="sm"
                            />
                          )}
                        </div>
                      </div>
                    </button>
                  ),
                )}
              </div>
            )}
          </div>


          {/* =================================================
              Risk Events
              ================================================= */}

          <div className="identity-security-panel__section">
            <div className="identity-security-panel__section-heading">
              <div>
                <h4>
                  Risk Events
                </h4>

                <span>
                  Recent risky identity and authentication activity.
                </span>
              </div>

              {!loading && (
                <strong>
                  {riskEvents.length}
                </strong>
              )}
            </div>


            {!loading &&
            riskEvents.length === 0 ? (
              <EmptyState
                title="No identity risk events"
                description="Risky sign-ins and identity-risk signals will appear here when identity protection telemetry is connected."
                icon={
                  <ShieldCheck
                    size={24}
                    strokeWidth={1.8}
                  />
                }
                compact
              />
            ) : !loading ? (
              <div className="identity-security-panel__risk-events">
                {riskEvents.map(
                  (event) => (
                    <button
                      key={event.id}
                      type="button"
                      className={[
                        "identity-security-panel__risk-event",
                        `identity-security-panel__risk-event--${event.riskLevel}`,
                      ].join(" ")}
                      onClick={() =>
                        onRiskEventSelect?.(
                          event,
                        )
                      }
                    >
                      <div className="identity-security-panel__risk-event-icon">
                        {event.blocked ? (
                          <XCircle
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

                      <div className="identity-security-panel__risk-event-copy">
                        <div className="identity-security-panel__risk-event-heading">
                          <div>
                            <span>
                              {identityTypeLabel(
                                event.identity.type,
                              )}
                            </span>

                            <strong>
                              {identityName(
                                event.identity,
                              )}
                            </strong>
                          </div>

                          <StatusBadge
                            status={
                              riskStatus(
                                event.riskLevel,
                              )
                            }
                            label={
                              riskLabel(
                                event.riskLevel,
                              )
                            }
                            size="sm"
                          />
                        </div>

                        <p>
                          {event.reason}
                        </p>

                        <div className="identity-security-panel__risk-event-meta">
                          <span>
                            Source{" "}
                            <strong>
                              {event.source ??
                                "--"}
                            </strong>
                          </span>

                          <span>
                            Location{" "}
                            <strong>
                              {event.location ??
                                "--"}
                            </strong>
                          </span>

                          <span>
                            Blocked{" "}
                            <strong>
                              {event.blocked
                                ? "Yes"
                                : "No"}
                            </strong>
                          </span>

                          <span>
                            {formatTimestamp(
                              event.occurredAt,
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
              Findings
              ================================================= */}

          <div className="identity-security-panel__section">
            <div className="identity-security-panel__section-heading">
              <div>
                <h4>
                  Identity Findings
                </h4>

                <span>
                  Authentication, privilege, credential, dormancy, and conditional-access risks.
                </span>
              </div>

              {!loading && (
                <strong>
                  {findings.length}
                </strong>
              )}
            </div>


            {!loading &&
            findings.length === 0 ? (
              identity ? (
                <div className="identity-security-panel__clear">
                  <CheckCircle2
                    size={20}
                    strokeWidth={1.8}
                    aria-hidden="true"
                  />

                  <div>
                    <strong>
                      No identity findings
                    </strong>

                    <span>
                      No identity-security findings are currently reported.
                    </span>
                  </div>
                </div>
              ) : (
                <EmptyState
                  title="Identity findings unavailable"
                  description="Identity-security findings will appear here when identity analysis is connected."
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
              <div className="identity-security-panel__findings">
                {findings.map(
                  (finding) => (
                    <button
                      key={finding.id}
                      type="button"
                      className={[
                        "identity-security-panel__finding",
                        `identity-security-panel__finding--${finding.severity}`,
                      ].join(" ")}
                      onClick={() =>
                        onFindingSelect?.(
                          finding,
                        )
                      }
                    >
                      <div className="identity-security-panel__finding-icon">
                        {finding.severity ===
                          "critical" ||
                        finding.severity ===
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

                      <div className="identity-security-panel__finding-copy">
                        <div className="identity-security-panel__finding-heading">
                          <div>
                            <span>
                              {findingStateLabel(
                                finding.state,
                              )}
                            </span>

                            <strong>
                              {finding.title}
                            </strong>
                          </div>

                          <StatusBadge
                            status={
                              finding.status ??
                              findingSeverityStatus(
                                finding.severity,
                              )
                            }
                            label={
                              findingSeverityLabel(
                                finding.severity,
                              )
                            }
                            size="sm"
                            showDot
                          />
                        </div>

                        {finding.description && (
                          <p>
                            {finding.description}
                          </p>
                        )}

                        <div className="identity-security-panel__finding-meta">
                          <span>
                            Identity{" "}
                            <strong>
                              {identityName(
                                finding.identity,
                              )}
                            </strong>
                          </span>

                          {finding.owner && (
                            <span>
                              Owner{" "}
                              <strong>
                                {finding.owner}
                              </strong>
                            </span>
                          )}

                          <span>
                            Detected{" "}
                            <strong>
                              {formatTimestamp(
                                finding.detectedAt,
                              )}
                            </strong>
                          </span>

                          <span>
                            Due{" "}
                            <strong>
                              {formatTimestamp(
                                finding.dueAt,
                              )}
                            </strong>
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
              Enforcement Notice
              ================================================= */}

          {identity && (
            <div className="identity-security-panel__notice">
              <ShieldCheck
                size={16}
                strokeWidth={1.8}
                aria-hidden="true"
              />

              <div>
                <strong>
                  Identity security must remain policy-authoritative
                </strong>

                <span>
                  Authentication and authorization decisions must use current identity state, MFA strength, conditional-access policy, credential status, privilege, risk signals, session context, and revocation state. Historical sign-in success or a displayed entitlement must never bypass current policy evaluation. Raw passwords, tokens, private keys, MFA seeds, and secret values must never be returned to this component.
                </span>
              </div>
            </div>
          )}

        </div>
      </CardContent>
    </Card>
  );
}


export default IdentitySecurityPanel;
