import {
  AlertOctagon,
  Bot,
  CheckCircle2,
  Clock3,
  KeyRound,
  LockKeyhole,
  Server,
  ShieldAlert,
  ShieldCheck,
  TriangleAlert,
  User,
  UserCheck,
  UserMinus,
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

import "./AccessAuditPanel.css";


/* =========================================================
   OSHA Console
   Access Audit Panel
   ========================================================= */

export type AccessAuditHealth =
  | "healthy"
  | "warning"
  | "critical"
  | "unknown";


export type AccessIdentityType =
  | "user"
  | "service"
  | "workload"
  | "automation"
  | "api-client"
  | "system"
  | "unknown";


export type AccessAuthenticationMethod =
  | "password"
  | "mfa"
  | "passkey"
  | "certificate"
  | "api-key"
  | "bearer-token"
  | "managed-identity"
  | "workload-identity"
  | "service-account"
  | "oauth"
  | "sso"
  | "unknown";


export type AccessEventType =
  | "authentication"
  | "authorization"
  | "grant"
  | "revocation"
  | "role-assignment"
  | "role-removal"
  | "credential-use"
  | "credential-rotation"
  | "session-start"
  | "session-end"
  | "privilege-elevation"
  | "impersonation"
  | "access-review"
  | "other";


export type AccessEventOutcome =
  | "success"
  | "failure"
  | "denied"
  | "partial"
  | "cancelled"
  | "unknown";


export type AccessFindingSeverity =
  | "critical"
  | "high"
  | "medium"
  | "low"
  | "info";


export type AccessFindingState =
  | "open"
  | "investigating"
  | "accepted"
  | "resolved"
  | "waived"
  | "unknown";


export type AccessReviewState =
  | "pending"
  | "approved"
  | "revoked"
  | "expired"
  | "not-required"
  | "unknown";


/* =========================================================
   Data Models
   ========================================================= */

export interface AccessAuditEvent {
  id: string;

  type: AccessEventType;

  action: string;

  summary?: string;

  identityId?: string;

  identityName?: string;

  identityType: AccessIdentityType;

  authenticationMethod?: AccessAuthenticationMethod;

  outcome?: AccessEventOutcome;

  status?: OperationalStatus;

  privileged?: boolean;

  resourceId?: string;

  resourceName?: string;

  resourceType?: string;

  roleName?: string;

  policyId?: string;

  environment?: string;

  sourceIp?: string;

  userAgent?: string;

  sessionId?: string;

  correlationId?: string;

  reason?: string;

  occurredAt: string;
}


export interface AccessAuditFinding {
  id: string;

  title: string;

  description?: string;

  severity: AccessFindingSeverity;

  state?: AccessFindingState;

  identityId?: string;

  identityName?: string;

  identityType?: AccessIdentityType;

  resourceId?: string;

  resourceName?: string;

  owner?: string;

  recommendation?: string;

  detectedAt?: string;

  dueAt?: string;
}


export interface AccessReviewRecord {
  id: string;

  identityId?: string;

  identityName?: string;

  identityType?: AccessIdentityType;

  resourceId?: string;

  resourceName?: string;

  roleName?: string;

  reviewer?: string;

  reviewerTeam?: string;

  state?: AccessReviewState;

  required?: boolean;

  privileged?: boolean;

  decision?: string;

  requestedAt?: string;

  decidedAt?: string;

  expiresAt?: string;
}


export interface AccessAuditSummary {
  status?: OperationalStatus;

  health?: AccessAuditHealth;

  totalEvents?: number | null;

  successfulAuthentications?: number | null;

  failedAuthentications?: number | null;

  deniedRequests?: number | null;

  activeSessions?: number | null;

  privilegedSessions?: number | null;

  activeIdentities?: number | null;

  dormantIdentities?: number | null;

  serviceIdentities?: number | null;

  workloadIdentities?: number | null;

  credentialsExpiring?: number | null;

  staleCredentials?: number | null;

  pendingReviews?: number | null;

  overdueReviews?: number | null;

  openFindings?: number | null;

  criticalFindings?: number | null;

  mfaCoverage?: number | null;

  privilegedMfaCoverage?: number | null;

  managedIdentityCoverage?: number | null;

  lastAccessEventAt?: string;

  lastReviewAt?: string;

  events?: AccessAuditEvent[];

  findings?: AccessAuditFinding[];

  reviews?: AccessReviewRecord[];
}


export interface AccessAuditPanelProps {
  access?: AccessAuditSummary;

  loading?: boolean;

  title?: string;

  description?: string;

  onEventSelect?: (
    event: AccessAuditEvent,
  ) => void;

  onFindingSelect?: (
    finding: AccessAuditFinding,
  ) => void;

  onReviewSelect?: (
    review: AccessReviewRecord,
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
  const ratio =
    normalizeRate(value);

  if (ratio === null) {
    return "--";
  }

  return new Intl.NumberFormat(
    undefined,
    {
      style: "percent",
      maximumFractionDigits: 1,
    },
  ).format(ratio);
}


function rateWidth(
  value?: number | null,
): string {
  const ratio =
    normalizeRate(value);

  return ratio === null
    ? "0%"
    : `${ratio * 100}%`;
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


function healthLabel(
  health?: AccessAuditHealth,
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
  health?: AccessAuditHealth,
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
  type?: AccessIdentityType,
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

    case "system":
      return "System";

    default:
      return "Unknown";
  }
}


function authenticationMethodLabel(
  method?: AccessAuthenticationMethod,
): string {
  switch (method) {
    case "password":
      return "Password";

    case "mfa":
      return "MFA";

    case "passkey":
      return "Passkey";

    case "certificate":
      return "Certificate";

    case "api-key":
      return "API Key";

    case "bearer-token":
      return "Bearer Token";

    case "managed-identity":
      return "Managed Identity";

    case "workload-identity":
      return "Workload Identity";

    case "service-account":
      return "Service Account";

    case "oauth":
      return "OAuth";

    case "sso":
      return "SSO";

    default:
      return "Unknown";
  }
}


function eventTypeLabel(
  type: AccessEventType,
): string {
  switch (type) {
    case "authentication":
      return "Authentication";

    case "authorization":
      return "Authorization";

    case "grant":
      return "Access Grant";

    case "revocation":
      return "Access Revocation";

    case "role-assignment":
      return "Role Assignment";

    case "role-removal":
      return "Role Removal";

    case "credential-use":
      return "Credential Use";

    case "credential-rotation":
      return "Credential Rotation";

    case "session-start":
      return "Session Start";

    case "session-end":
      return "Session End";

    case "privilege-elevation":
      return "Privilege Elevation";

    case "impersonation":
      return "Impersonation";

    case "access-review":
      return "Access Review";

    default:
      return "Other";
  }
}


function outcomeLabel(
  outcome?: AccessEventOutcome,
): string {
  switch (outcome) {
    case "success":
      return "Success";

    case "failure":
      return "Failure";

    case "denied":
      return "Denied";

    case "partial":
      return "Partial";

    case "cancelled":
      return "Cancelled";

    default:
      return "Unknown";
  }
}


function outcomeStatus(
  outcome?: AccessEventOutcome,
): OperationalStatus {
  switch (outcome) {
    case "success":
      return "healthy";

    case "partial":
      return "warning";

    case "failure":
    case "denied":
      return "critical";

    case "cancelled":
      return "info";

    default:
      return "unknown";
  }
}


function severityLabel(
  severity: AccessFindingSeverity,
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


function severityStatus(
  severity: AccessFindingSeverity,
): OperationalStatus {
  switch (severity) {
    case "critical":
    case "high":
      return "critical";

    case "medium":
      return "warning";

    case "low":
    case "info":
      return "info";
  }
}


function findingStateLabel(
  state?: AccessFindingState,
): string {
  switch (state) {
    case "open":
      return "Open";

    case "investigating":
      return "Investigating";

    case "accepted":
      return "Accepted";

    case "resolved":
      return "Resolved";

    case "waived":
      return "Waived";

    default:
      return "Unknown";
  }
}


function reviewLabel(
  state?: AccessReviewState,
): string {
  switch (state) {
    case "pending":
      return "Pending";

    case "approved":
      return "Approved";

    case "revoked":
      return "Revoked";

    case "expired":
      return "Expired";

    case "not-required":
      return "Not Required";

    default:
      return "Unknown";
  }
}


function reviewStatus(
  state?: AccessReviewState,
): OperationalStatus {
  switch (state) {
    case "approved":
      return "healthy";

    case "pending":
      return "warning";

    case "revoked":
    case "expired":
      return "critical";

    case "not-required":
      return "info";

    default:
      return "unknown";
  }
}


function identityName(
  value: {
    identityName?: string;
    identityId?: string;
  },
): string {
  return (
    value.identityName ??
    value.identityId ??
    "Unknown identity"
  );
}


/* =========================================================
   Loading
   ========================================================= */

function AccessSkeleton() {
  return (
    <div
      className="access-audit-panel__event access-audit-panel__event--loading"
      aria-hidden="true"
    >
      <div className="access-audit-panel__skeleton-icon" />

      <div className="access-audit-panel__skeleton-copy">
        <div className="access-audit-panel__skeleton access-audit-panel__skeleton--title" />

        <div className="access-audit-panel__skeleton access-audit-panel__skeleton--description" />

        <div className="access-audit-panel__skeleton access-audit-panel__skeleton--metadata" />
      </div>
    </div>
  );
}


/* =========================================================
   AccessAuditPanel
   ========================================================= */

export function AccessAuditPanel({
  access,
  loading = false,
  title = "Access Audit",
  description = "Authentication activity, access decisions, privileged sessions, identities, credentials, reviews, and high-risk access findings.",
  onEventSelect,
  onFindingSelect,
  onReviewSelect,
  className,
}: AccessAuditPanelProps) {
  const events =
    access?.events ??
    [];

  const findings =
    access?.findings ??
    [];

  const reviews =
    access?.reviews ??
    [];

  const classes = [
    "access-audit-panel",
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
          <LockKeyhole
            size={16}
            strokeWidth={1.8}
          />
        }
        action={
          !loading ? (
            <StatusBadge
              status={
                access?.status ??
                healthStatus(
                  access?.health,
                )
              }
              label={
                access
                  ? healthLabel(
                      access.health,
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
          className="access-audit-panel__content"
          aria-busy={loading}
        >
          {loading && (
            <span
              className="access-audit-panel__sr-only"
              role="status"
            >
              Loading access audit data.
            </span>
          )}


          {/* =================================================
              Summary
              ================================================= */}

          <div className="access-audit-panel__summary">
            <div>
              <KeyRound
                size={16}
                strokeWidth={1.8}
                aria-hidden="true"
              />

              <span>
                Access Events
              </span>

              <strong>
                {loading
                  ? "--"
                  : displayNumber(
                      access?.totalEvents,
                    )}
              </strong>
            </div>

            <div className="access-audit-panel__summary--healthy">
              <CheckCircle2
                size={16}
                strokeWidth={1.8}
                aria-hidden="true"
              />

              <span>
                Successful Auth
              </span>

              <strong>
                {loading
                  ? "--"
                  : displayNumber(
                      access?.successfulAuthentications,
                    )}
              </strong>
            </div>

            <div className="access-audit-panel__summary--warning">
              <TriangleAlert
                size={16}
                strokeWidth={1.8}
                aria-hidden="true"
              />

              <span>
                Failed Auth
              </span>

              <strong>
                {loading
                  ? "--"
                  : displayNumber(
                      access?.failedAuthentications,
                    )}
              </strong>
            </div>

            <div className="access-audit-panel__summary--critical">
              <XCircle
                size={16}
                strokeWidth={1.8}
                aria-hidden="true"
              />

              <span>
                Denied Requests
              </span>

              <strong>
                {loading
                  ? "--"
                  : displayNumber(
                      access?.deniedRequests,
                    )}
              </strong>
            </div>
          </div>


          {/* =================================================
              Sessions
              ================================================= */}

          <div className="access-audit-panel__section">
            <div className="access-audit-panel__section-heading">
              <div>
                <h4>
                  Session Posture
                </h4>

                <span>
                  Active sessions, elevated privileges, and recent access activity.
                </span>
              </div>
            </div>

            <div className="access-audit-panel__sessions">
              <div>
                <UserCheck
                  size={15}
                  strokeWidth={1.8}
                  aria-hidden="true"
                />

                <span>
                  Active Sessions
                </span>

                <strong>
                  {displayNumber(
                    access?.activeSessions,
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
                  Privileged Sessions
                </span>

                <strong>
                  {displayNumber(
                    access?.privilegedSessions,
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
                  Last Access Event
                </span>

                <strong>
                  {formatTimestamp(
                    access?.lastAccessEventAt,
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
                  Last Review
                </span>

                <strong>
                  {formatTimestamp(
                    access?.lastReviewAt,
                  )}
                </strong>
              </div>
            </div>
          </div>


          {/* =================================================
              Identity Inventory
              ================================================= */}

          <div className="access-audit-panel__section">
            <div className="access-audit-panel__section-heading">
              <div>
                <h4>
                  Identity Inventory
                </h4>

                <span>
                  Active, dormant, service, and workload identities.
                </span>
              </div>
            </div>

            <div className="access-audit-panel__identities">
              <div>
                <User
                  size={15}
                  strokeWidth={1.8}
                  aria-hidden="true"
                />

                <span>
                  Active Identities
                </span>

                <strong>
                  {displayNumber(
                    access?.activeIdentities,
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
                  Dormant Identities
                </span>

                <strong>
                  {displayNumber(
                    access?.dormantIdentities,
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
                  Service Identities
                </span>

                <strong>
                  {displayNumber(
                    access?.serviceIdentities,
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
                  Workload Identities
                </span>

                <strong>
                  {displayNumber(
                    access?.workloadIdentities,
                  )}
                </strong>
              </div>
            </div>
          </div>


          {/* =================================================
              Assurance
              ================================================= */}

          <div className="access-audit-panel__section">
            <div className="access-audit-panel__section-heading">
              <div>
                <h4>
                  Authentication Assurance
                </h4>

                <span>
                  MFA and managed-identity coverage.
                </span>
              </div>
            </div>

            <div className="access-audit-panel__assurance">
              <div>
                <div className="access-audit-panel__assurance-heading">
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
                      access?.mfaCoverage,
                    )}
                  </strong>
                </div>

                <div className="access-audit-panel__assurance-track">
                  <div
                    className="access-audit-panel__assurance-value"
                    style={{
                      width:
                        rateWidth(
                          access?.mfaCoverage,
                        ),
                    }}
                  />
                </div>
              </div>

              <div>
                <div className="access-audit-panel__assurance-heading">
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
                      access?.privilegedMfaCoverage,
                    )}
                  </strong>
                </div>

                <div className="access-audit-panel__assurance-track">
                  <div
                    className="access-audit-panel__assurance-value"
                    style={{
                      width:
                        rateWidth(
                          access?.privilegedMfaCoverage,
                        ),
                    }}
                  />
                </div>
              </div>

              <div>
                <div className="access-audit-panel__assurance-heading">
                  <span>
                    <Bot
                      size={14}
                      strokeWidth={1.8}
                      aria-hidden="true"
                    />

                    Managed Identity
                  </span>

                  <strong>
                    {formatRate(
                      access?.managedIdentityCoverage,
                    )}
                  </strong>
                </div>

                <div className="access-audit-panel__assurance-track">
                  <div
                    className="access-audit-panel__assurance-value"
                    style={{
                      width:
                        rateWidth(
                          access?.managedIdentityCoverage,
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

          <div className="access-audit-panel__section">
            <div className="access-audit-panel__section-heading">
              <div>
                <h4>
                  Credential Posture
                </h4>

                <span>
                  Credential expiration and staleness requiring attention.
                </span>
              </div>
            </div>

            <div className="access-audit-panel__credentials">
              <div>
                <KeyRound
                  size={15}
                  strokeWidth={1.8}
                  aria-hidden="true"
                />

                <span>
                  Expiring Credentials
                </span>

                <strong>
                  {displayNumber(
                    access?.credentialsExpiring,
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
                  Stale Credentials
                </span>

                <strong>
                  {displayNumber(
                    access?.staleCredentials,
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
                  Pending Reviews
                </span>

                <strong>
                  {displayNumber(
                    access?.pendingReviews,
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
                  Overdue Reviews
                </span>

                <strong>
                  {displayNumber(
                    access?.overdueReviews,
                  )}
                </strong>
              </div>
            </div>
          </div>


          {/* =================================================
              Recent Access Events
              ================================================= */}

          <div className="access-audit-panel__section">
            <div className="access-audit-panel__section-heading">
              <div>
                <h4>
                  Recent Access Events
                </h4>

                <span>
                  Authentication, authorization, privilege, role, credential, and session activity.
                </span>
              </div>

              {!loading && (
                <strong>
                  {events.length}
                </strong>
              )}
            </div>


            {loading ? (
              <div className="access-audit-panel__events">
                {Array.from({
                  length: 4,
                }).map((_, index) => (
                  <AccessSkeleton
                    key={index}
                  />
                ))}
              </div>
            ) : events.length === 0 ? (
              <EmptyState
                title="No access events"
                description="Authentication, authorization, role, credential, privilege, and session events will appear here when access audit data is connected."
                icon={
                  <LockKeyhole
                    size={25}
                    strokeWidth={1.8}
                  />
                }
                compact
              />
            ) : (
              <div className="access-audit-panel__events">
                {events.map(
                  (event) => (
                    <button
                      key={event.id}
                      type="button"
                      className={[
                        "access-audit-panel__event",
                        `access-audit-panel__event--${event.outcome ?? "unknown"}`,
                      ].join(" ")}
                      onClick={() =>
                        onEventSelect?.(
                          event,
                        )
                      }
                      aria-label={[
                        event.action,
                        identityName(event),
                        eventTypeLabel(
                          event.type,
                        ),
                        outcomeLabel(
                          event.outcome,
                        ),
                      ].join(", ")}
                    >
                      <div className="access-audit-panel__event-icon">
                        {event.outcome ===
                        "success" ? (
                          <CheckCircle2
                            size={17}
                            strokeWidth={1.8}
                            aria-hidden="true"
                          />
                        ) : event.outcome ===
                            "failure" ||
                          event.outcome ===
                            "denied" ? (
                          <XCircle
                            size={17}
                            strokeWidth={1.8}
                            aria-hidden="true"
                          />
                        ) : (
                          <KeyRound
                            size={17}
                            strokeWidth={1.8}
                            aria-hidden="true"
                          />
                        )}
                      </div>

                      <div className="access-audit-panel__event-copy">
                        <div className="access-audit-panel__event-heading">
                          <div>
                            <span>
                              {eventTypeLabel(
                                event.type,
                              )}
                            </span>

                            <strong>
                              {event.action}
                            </strong>
                          </div>

                          <StatusBadge
                            status={
                              event.status ??
                              outcomeStatus(
                                event.outcome,
                              )
                            }
                            label={
                              outcomeLabel(
                                event.outcome,
                              )
                            }
                            size="sm"
                            showDot
                          />
                        </div>

                        <p>
                          {event.summary ??
                            identityName(
                              event,
                            )}
                        </p>

                        <div className="access-audit-panel__event-meta">
                          <span>
                            Identity{" "}
                            <strong>
                              {identityName(
                                event,
                              )}
                            </strong>
                          </span>

                          <span>
                            Type{" "}
                            <strong>
                              {identityTypeLabel(
                                event.identityType,
                              )}
                            </strong>
                          </span>

                          <span>
                            Authentication{" "}
                            <strong>
                              {authenticationMethodLabel(
                                event.authenticationMethod,
                              )}
                            </strong>
                          </span>

                          {event.resourceName ||
                          event.resourceId ? (
                            <span>
                              Resource{" "}
                              <strong>
                                {event.resourceName ??
                                  event.resourceId}
                              </strong>
                            </span>
                          ) : null}

                          {event.privileged && (
                            <span className="access-audit-panel__privileged">
                              Privileged
                            </span>
                          )}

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
            )}
          </div>


          {/* =================================================
              Access Reviews
              ================================================= */}

          <div className="access-audit-panel__section">
            <div className="access-audit-panel__section-heading">
              <div>
                <h4>
                  Access Reviews
                </h4>

                <span>
                  Required access certification and revocation decisions.
                </span>
              </div>

              {!loading && (
                <strong>
                  {reviews.length}
                </strong>
              )}
            </div>


            {!loading &&
            reviews.length === 0 ? (
              <EmptyState
                title="No access reviews"
                description="Identity, role, privileged-access, and resource certification reviews will appear here when access-review workflows are connected."
                icon={
                  <UserCheck
                    size={24}
                    strokeWidth={1.8}
                  />
                }
                compact
              />
            ) : !loading ? (
              <div className="access-audit-panel__reviews">
                {reviews.map(
                  (review) => (
                    <button
                      key={review.id}
                      type="button"
                      className={[
                        "access-audit-panel__review",
                        `access-audit-panel__review--${review.state ?? "unknown"}`,
                      ].join(" ")}
                      onClick={() =>
                        onReviewSelect?.(
                          review,
                        )
                      }
                      aria-label={[
                        identityName(review),
                        review.roleName,
                        reviewLabel(
                          review.state,
                        ),
                      ]
                        .filter(Boolean)
                        .join(", ")}
                    >
                      <div className="access-audit-panel__review-heading">
                        <div>
                          <span>
                            {review.privileged
                              ? "Privileged access"
                              : "Access review"}
                          </span>

                          <strong>
                            {identityName(
                              review,
                            )}
                          </strong>
                        </div>

                        <StatusBadge
                          status={
                            reviewStatus(
                              review.state,
                            )
                          }
                          label={
                            reviewLabel(
                              review.state,
                            )
                          }
                          size="sm"
                        />
                      </div>

                      <div className="access-audit-panel__review-meta">
                        <span>
                          Role{" "}
                          <strong>
                            {review.roleName ??
                              "--"}
                          </strong>
                        </span>

                        <span>
                          Resource{" "}
                          <strong>
                            {review.resourceName ??
                              review.resourceId ??
                              "--"}
                          </strong>
                        </span>

                        <span>
                          Reviewer{" "}
                          <strong>
                            {review.reviewer ??
                              review.reviewerTeam ??
                              "--"}
                          </strong>
                        </span>
                      </div>

                      <small>
                        Requested{" "}
                        {formatTimestamp(
                          review.requestedAt,
                        )}
                      </small>
                    </button>
                  ),
                )}
              </div>
            ) : null}
          </div>


          {/* =================================================
              Findings
              ================================================= */}

          <div className="access-audit-panel__section">
            <div className="access-audit-panel__section-heading">
              <div>
                <h4>
                  Access Findings
                </h4>

                <span>
                  Privileged access, credential, identity, and authorization risks.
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
              access ? (
                <div className="access-audit-panel__clear">
                  <CheckCircle2
                    size={20}
                    strokeWidth={1.8}
                    aria-hidden="true"
                  />

                  <div>
                    <strong>
                      No access findings
                    </strong>

                    <span>
                      No open access-risk findings are currently reported.
                    </span>
                  </div>
                </div>
              ) : (
                <EmptyState
                  title="Access findings unavailable"
                  description="High-risk access findings will appear here when identity and authorization analysis is connected."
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
              <div className="access-audit-panel__findings">
                {findings.map(
                  (finding) => (
                    <button
                      key={finding.id}
                      type="button"
                      className={[
                        "access-audit-panel__finding",
                        `access-audit-panel__finding--${finding.severity}`,
                      ].join(" ")}
                      onClick={() =>
                        onFindingSelect?.(
                          finding,
                        )
                      }
                      aria-label={[
                        finding.title,
                        `${severityLabel(
                          finding.severity,
                        )} severity`,
                        findingStateLabel(
                          finding.state,
                        ),
                      ].join(", ")}
                    >
                      <div className="access-audit-panel__finding-icon">
                        {finding.severity ===
                          "critical" ||
                        finding.severity ===
                          "high" ? (
                          <AlertOctagon
                            size={16}
                            strokeWidth={1.8}
                            aria-hidden="true"
                          />
                        ) : (
                          <TriangleAlert
                            size={16}
                            strokeWidth={1.8}
                            aria-hidden="true"
                          />
                        )}
                      </div>

                      <div className="access-audit-panel__finding-copy">
                        <div className="access-audit-panel__finding-heading">
                          <div>
                            <strong>
                              {finding.title}
                            </strong>

                            <span>
                              {findingStateLabel(
                                finding.state,
                              )}
                            </span>
                          </div>

                          <StatusBadge
                            status={
                              severityStatus(
                                finding.severity,
                              )
                            }
                            label={
                              severityLabel(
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

                        <div className="access-audit-panel__finding-meta">
                          <span>
                            Identity{" "}
                            <strong>
                              {identityName(
                                finding,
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

          {access && (
            <div className="access-audit-panel__notice">
              <ShieldCheck
                size={16}
                strokeWidth={1.8}
                aria-hidden="true"
              />

              <div>
                <strong>
                  Access controls must remain server-authoritative
                </strong>

                <span>
                  Authentication, authorization, role assignment, privilege elevation, credential rotation, session termination, review decisions, and revocation must validate current identity status, policy, entitlement, reviewer authority, session context, and audit requirements. Browser filters and displayed findings are not authorization boundaries.
                </span>
              </div>
            </div>
          )}

        </div>
      </CardContent>
    </Card>
  );
}


export default AccessAuditPanel;
