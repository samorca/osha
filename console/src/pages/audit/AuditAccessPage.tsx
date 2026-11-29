import {
  AlertOctagon,
  Bot,
  Clock3,
  KeyRound,
  LockKeyhole,
  RefreshCw,
  Server,
  ShieldAlert,
  ShieldCheck,
  TriangleAlert,
  User,
  UserCheck,
  UserMinus,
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
import Select from "@/components/ui/Select";
import StatusBadge from "@/components/ui/StatusBadge";

import StatusCard from "@/features/dashboard/components/StatusCard";

import AuditNavigation from "@/features/audit/components/AuditNavigation";

import AccessAuditPanel from "@/features/audit/access/components/AccessAuditPanel";

import type {
  AccessAuditEvent,
  AccessAuditFinding,
  AccessAuditSummary,
  AccessAuthenticationMethod,
  AccessEventOutcome,
  AccessFindingSeverity,
  AccessIdentityType,
  AccessReviewRecord,
  AccessReviewState,
} from "@/features/audit/access/components/AccessAuditPanel";

import type {
  OperationalStatus,
} from "@/components/ui/StatusBadge";

import "./AuditAccessPage.css";


/* =========================================================
   OSHA Console
   Audit Access
   ========================================================= */

/*
 * Access-audit data remains empty until authentication,
 * authorization, identity, session, credential, entitlement,
 * access-review, and audit APIs are connected.
 *
 * Credential values, bearer tokens, cookies, passwords,
 * private keys, MFA secrets, and unrestricted authentication
 * payloads must never be returned to this page.
 */
const ACCESS_AUDIT:
  AccessAuditSummary | undefined =
  undefined;


/* =========================================================
   Scope Types
   ========================================================= */

type IdentityFilter =
  | AccessIdentityType
  | "all";


type AuthenticationFilter =
  | AccessAuthenticationMethod
  | "all";


type OutcomeFilter =
  | AccessEventOutcome
  | "all";


type ReviewFilter =
  | AccessReviewState
  | "all";


/* =========================================================
   Scope Options
   ========================================================= */

const ENVIRONMENT_OPTIONS = [
  {
    value: "all",
    label: "All environments",
  },
];


const IDENTITY_OPTIONS = [
  {
    value: "all",
    label: "All identity types",
  },
  {
    value: "user",
    label: "User",
  },
  {
    value: "service",
    label: "Service",
  },
  {
    value: "workload",
    label: "Workload",
  },
  {
    value: "automation",
    label: "Automation",
  },
  {
    value: "api-client",
    label: "API Client",
  },
  {
    value: "system",
    label: "System",
  },
  {
    value: "unknown",
    label: "Unknown",
  },
];


const AUTHENTICATION_OPTIONS = [
  {
    value: "all",
    label: "All authentication methods",
  },
  {
    value: "password",
    label: "Password",
  },
  {
    value: "mfa",
    label: "MFA",
  },
  {
    value: "passkey",
    label: "Passkey",
  },
  {
    value: "certificate",
    label: "Certificate",
  },
  {
    value: "api-key",
    label: "API Key",
  },
  {
    value: "bearer-token",
    label: "Bearer Token",
  },
  {
    value: "managed-identity",
    label: "Managed Identity",
  },
  {
    value: "workload-identity",
    label: "Workload Identity",
  },
  {
    value: "service-account",
    label: "Service Account",
  },
  {
    value: "oauth",
    label: "OAuth",
  },
  {
    value: "sso",
    label: "SSO",
  },
  {
    value: "unknown",
    label: "Unknown",
  },
];


const OUTCOME_OPTIONS = [
  {
    value: "all",
    label: "All outcomes",
  },
  {
    value: "success",
    label: "Success",
  },
  {
    value: "failure",
    label: "Failure",
  },
  {
    value: "denied",
    label: "Denied",
  },
  {
    value: "partial",
    label: "Partial",
  },
  {
    value: "cancelled",
    label: "Cancelled",
  },
  {
    value: "unknown",
    label: "Unknown",
  },
];


const REVIEW_OPTIONS = [
  {
    value: "all",
    label: "All review states",
  },
  {
    value: "pending",
    label: "Pending",
  },
  {
    value: "approved",
    label: "Approved",
  },
  {
    value: "revoked",
    label: "Revoked",
  },
  {
    value: "expired",
    label: "Expired",
  },
  {
    value: "not-required",
    label: "Not Required",
  },
  {
    value: "unknown",
    label: "Unknown",
  },
];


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


function formatRate(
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
    {
      style: "percent",
      maximumFractionDigits: 1,
    },
  ).format(
    Math.min(
      1,
      Math.max(0, value),
    ),
  );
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


function authMethodLabel(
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


function booleanLabel(
  value?: boolean,
): string {
  if (value === true) {
    return "Yes";
  }

  if (value === false) {
    return "No";
  }

  return "Unknown";
}


/* =========================================================
   AuditAccessPage
   ========================================================= */

export function AuditAccessPage() {
  const events =
    ACCESS_AUDIT?.events ??
    [];

  const reviews =
    ACCESS_AUDIT?.reviews ??
    [];

  const findings =
    ACCESS_AUDIT?.findings ??
    [];

  const [
    environmentFilter,
    setEnvironmentFilter,
  ] = useState("all");

  const [
    identityFilter,
    setIdentityFilter,
  ] = useState<IdentityFilter>(
    "all",
  );

  const [
    authenticationFilter,
    setAuthenticationFilter,
  ] = useState<AuthenticationFilter>(
    "all",
  );

  const [
    outcomeFilter,
    setOutcomeFilter,
  ] = useState<OutcomeFilter>(
    "all",
  );

  const [
    reviewFilter,
    setReviewFilter,
  ] = useState<ReviewFilter>(
    "all",
  );

  const [
    selectedEvent,
    setSelectedEvent,
  ] = useState<AccessAuditEvent | null>(
    null,
  );

  const [
    selectedReview,
    setSelectedReview,
  ] = useState<AccessReviewRecord | null>(
    null,
  );

  const [
    selectedFinding,
    setSelectedFinding,
  ] = useState<AccessAuditFinding | null>(
    null,
  );


  const filteredEvents =
    useMemo(() => {
      return events.filter(
        (event) => {
          const matchesEnvironment =
            environmentFilter === "all" ||
            event.environment ===
              environmentFilter;

          const matchesIdentity =
            identityFilter === "all" ||
            event.identityType ===
              identityFilter;

          const matchesAuthentication =
            authenticationFilter === "all" ||
            event.authenticationMethod ===
              authenticationFilter;

          const matchesOutcome =
            outcomeFilter === "all" ||
            event.outcome ===
              outcomeFilter;

          return (
            matchesEnvironment &&
            matchesIdentity &&
            matchesAuthentication &&
            matchesOutcome
          );
        },
      );
    }, [
      events,
      environmentFilter,
      identityFilter,
      authenticationFilter,
      outcomeFilter,
    ]);


  const filteredReviews =
    useMemo(() => {
      return reviews.filter(
        (review) => {
          const matchesIdentity =
            identityFilter === "all" ||
            review.identityType ===
              identityFilter;

          const matchesReview =
            reviewFilter === "all" ||
            review.state ===
              reviewFilter;

          return (
            matchesIdentity &&
            matchesReview
          );
        },
      );
    }, [
      reviews,
      identityFilter,
      reviewFilter,
    ]);


  const filteredFindings =
    useMemo(() => {
      return findings.filter(
        (finding) =>
          identityFilter === "all" ||
          finding.identityType ===
            identityFilter,
      );
    }, [
      findings,
      identityFilter,
    ]);


  const filteredAccess =
    useMemo<AccessAuditSummary | undefined>(
      () => {
        if (!ACCESS_AUDIT) {
          return undefined;
        }

        return {
          ...ACCESS_AUDIT,

          totalEvents:
            filteredEvents.length,

          successfulAuthentications:
            filteredEvents.filter(
              (event) =>
                event.type ===
                  "authentication" &&
                event.outcome ===
                  "success",
            ).length,

          failedAuthentications:
            filteredEvents.filter(
              (event) =>
                event.type ===
                  "authentication" &&
                event.outcome ===
                  "failure",
            ).length,

          deniedRequests:
            filteredEvents.filter(
              (event) =>
                event.outcome ===
                "denied",
            ).length,

          pendingReviews:
            filteredReviews.filter(
              (review) =>
                review.state ===
                "pending",
            ).length,

          openFindings:
            filteredFindings.filter(
              (finding) =>
                finding.state ===
                  "open" ||
                finding.state ===
                  "investigating",
            ).length,

          criticalFindings:
            filteredFindings.filter(
              (finding) =>
                finding.state !==
                  "resolved" &&
                (
                  finding.severity ===
                    "critical" ||
                  finding.severity ===
                    "high"
                ),
            ).length,

          events:
            filteredEvents,

          reviews:
            filteredReviews,

          findings:
            filteredFindings,
        };
      },
      [
        filteredEvents,
        filteredReviews,
        filteredFindings,
      ],
    );


  const distribution =
    useMemo(() => {
      return filteredEvents.reduce(
        (
          result,
          event,
        ) => {
          result.identity[
            event.identityType
          ] += 1;

          result.authentication[
            event.authenticationMethod ??
              "unknown"
          ] += 1;

          if (event.privileged) {
            result.privileged += 1;
          }

          if (
            event.outcome ===
            "denied"
          ) {
            result.denied += 1;
          }

          if (
            event.outcome ===
            "failure"
          ) {
            result.failure += 1;
          }

          return result;
        },
        {
          privileged: 0,

          denied: 0,

          failure: 0,

          identity: {
            user: 0,
            service: 0,
            workload: 0,
            automation: 0,
            "api-client": 0,
            system: 0,
            unknown: 0,
          } satisfies Record<
            AccessIdentityType,
            number
          >,

          authentication: {
            password: 0,
            mfa: 0,
            passkey: 0,
            certificate: 0,
            "api-key": 0,
            "bearer-token": 0,
            "managed-identity": 0,
            "workload-identity": 0,
            "service-account": 0,
            oauth: 0,
            sso: 0,
            unknown: 0,
          } satisfies Record<
            AccessAuthenticationMethod,
            number
          >,
        },
      );
    }, [filteredEvents]);


  return (
    <ContentArea
      size="wide"
      className="audit-access-page"
    >

      {/* ===================================================
          Header
          =================================================== */}

      <PageHeader
        eyebrow="Audit"
        title="Access"
        description="Inspect authentication, authorization, privileged access, sessions, identities, credentials, access reviews, denials, and high-risk identity findings."
        status={
          <div className="audit-access-page__header-status">
            <StatusBadge
              status={
                ACCESS_AUDIT?.status ??
                "unknown"
              }
              label={
                ACCESS_AUDIT
                  ? "Access posture"
                  : "Awaiting data"
              }
              size="sm"
              showDot
            />

            <span>
              Last access event{" "}
              {formatTimestamp(
                ACCESS_AUDIT?.lastAccessEventAt,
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


      {/* ===================================================
          Navigation
          =================================================== */}

      <AuditNavigation />


      {/* ===================================================
          Scope
          =================================================== */}

      <div className="audit-access-page__scope">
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
          label="Identity Type"
          value={identityFilter}
          onChange={(event) =>
            setIdentityFilter(
              event.target.value as IdentityFilter,
            )
          }
          options={IDENTITY_OPTIONS}
          selectSize="sm"
        />

        <Select
          label="Authentication"
          value={authenticationFilter}
          onChange={(event) =>
            setAuthenticationFilter(
              event.target.value as AuthenticationFilter,
            )
          }
          options={
            AUTHENTICATION_OPTIONS
          }
          selectSize="sm"
        />

        <Select
          label="Outcome"
          value={outcomeFilter}
          onChange={(event) =>
            setOutcomeFilter(
              event.target.value as OutcomeFilter,
            )
          }
          options={OUTCOME_OPTIONS}
          selectSize="sm"
        />

        <Select
          label="Review State"
          value={reviewFilter}
          onChange={(event) =>
            setReviewFilter(
              event.target.value as ReviewFilter,
            )
          }
          options={REVIEW_OPTIONS}
          selectSize="sm"
        />

        <div className="audit-access-page__scope-count">
          <KeyRound
            size={14}
            strokeWidth={1.8}
            aria-hidden="true"
          />

          <span>
            Events
          </span>

          <strong>
            {ACCESS_AUDIT
              ? filteredEvents.length
              : "--"}
          </strong>
        </div>
      </div>


      {/* ===================================================
          Summary
          =================================================== */}

      <ContentSection
        title="Access Summary"
        description="Authentication, denial, privileged-access, and review posture in the current scope."
      >
        <ContentGrid columns={4}>
          <StatusCard
            title="Access Events"
            value={
              ACCESS_AUDIT
                ? filteredEvents.length
                : "--"
            }
            label="Events in current scope"
            icon={
              <KeyRound
                size={16}
                strokeWidth={1.8}
              />
            }
            status="unknown"
            statusLabel="No data"
          />

          <StatusCard
            title="Denied Requests"
            value={
              ACCESS_AUDIT
                ? distribution.denied
                : "--"
            }
            label="Authorization denials"
            icon={
              <XCircle
                size={16}
                strokeWidth={1.8}
              />
            }
            status="unknown"
            statusLabel="No data"
          />

          <StatusCard
            title="Privileged Events"
            value={
              ACCESS_AUDIT
                ? distribution.privileged
                : "--"
            }
            label="Privileged access activity"
            icon={
              <ShieldAlert
                size={16}
                strokeWidth={1.8}
              />
            }
            status="unknown"
            statusLabel="No data"
          />

          <StatusCard
            title="High-Risk Findings"
            value={
              filteredAccess
                ? displayNumber(
                    filteredAccess.criticalFindings,
                  )
                : "--"
            }
            label="Critical or high findings"
            icon={
              <AlertOctagon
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
          Access Panel
          =================================================== */}

      <ContentSection
        title="Access Audit"
        description="Authentication, authorization, session, identity, credential, review, and access-risk evidence."
      >
        <AccessAuditPanel
          access={filteredAccess}
          onEventSelect={
            setSelectedEvent
          }
          onFindingSelect={
            setSelectedFinding
          }
          onReviewSelect={
            setSelectedReview
          }
        />
      </ContentSection>


      {/* ===================================================
          Identity / Authentication Distribution
          =================================================== */}

      <ContentSection>
        <ContentGrid columns={12}>
          <Card className="content-span-6">
            <CardHeader
              title="Identity Types"
              description="Access activity by identity authority."
              icon={
                <User
                  size={16}
                  strokeWidth={1.8}
                />
              }
            />

            <CardContent>
              <div className="audit-access-page__identity-types">
                <div>
                  <User
                    size={15}
                    strokeWidth={1.8}
                    aria-hidden="true"
                  />

                  <span>
                    Users
                  </span>

                  <strong>
                    {ACCESS_AUDIT
                      ? distribution.identity.user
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
                    Services
                  </span>

                  <strong>
                    {ACCESS_AUDIT
                      ? distribution.identity.service
                      : "--"}
                  </strong>
                </div>

                <div>
                  <Bot
                    size={15}
                    strokeWidth={1.8}
                    aria-hidden="true"
                  />

                  <span>
                    Workloads
                  </span>

                  <strong>
                    {ACCESS_AUDIT
                      ? distribution.identity.workload
                      : "--"}
                  </strong>
                </div>

                <div>
                  <Bot
                    size={15}
                    strokeWidth={1.8}
                    aria-hidden="true"
                  />

                  <span>
                    Automation
                  </span>

                  <strong>
                    {ACCESS_AUDIT
                      ? distribution.identity.automation
                      : "--"}
                  </strong>
                </div>

                <div>
                  <KeyRound
                    size={15}
                    strokeWidth={1.8}
                    aria-hidden="true"
                  />

                  <span>
                    API Clients
                  </span>

                  <strong>
                    {ACCESS_AUDIT
                      ? distribution.identity[
                          "api-client"
                        ]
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
                    System / Unknown
                  </span>

                  <strong>
                    {ACCESS_AUDIT
                      ? distribution.identity.system +
                        distribution.identity.unknown
                      : "--"}
                  </strong>
                </div>
              </div>
            </CardContent>
          </Card>


          <Card className="content-span-6">
            <CardHeader
              title="Authentication Methods"
              description="Observed authentication mechanisms."
              icon={
                <LockKeyhole
                  size={16}
                  strokeWidth={1.8}
                />
              }
            />

            <CardContent>
              <div className="audit-access-page__auth-methods">
                <div>
                  <span>
                    MFA / Passkey
                  </span>

                  <strong>
                    {ACCESS_AUDIT
                      ? distribution.authentication.mfa +
                        distribution.authentication.passkey
                      : "--"}
                  </strong>
                </div>

                <div>
                  <span>
                    SSO / OAuth
                  </span>

                  <strong>
                    {ACCESS_AUDIT
                      ? distribution.authentication.sso +
                        distribution.authentication.oauth
                      : "--"}
                  </strong>
                </div>

                <div>
                  <span>
                    Managed / Workload Identity
                  </span>

                  <strong>
                    {ACCESS_AUDIT
                      ? distribution.authentication[
                          "managed-identity"
                        ] +
                        distribution.authentication[
                          "workload-identity"
                        ]
                      : "--"}
                  </strong>
                </div>

                <div>
                  <span>
                    Certificate
                  </span>

                  <strong>
                    {ACCESS_AUDIT
                      ? distribution.authentication.certificate
                      : "--"}
                  </strong>
                </div>

                <div>
                  <span>
                    Password
                  </span>

                  <strong>
                    {ACCESS_AUDIT
                      ? distribution.authentication.password
                      : "--"}
                  </strong>
                </div>

                <div>
                  <span>
                    API Key / Token
                  </span>

                  <strong>
                    {ACCESS_AUDIT
                      ? distribution.authentication[
                          "api-key"
                        ] +
                        distribution.authentication[
                          "bearer-token"
                        ]
                      : "--"}
                  </strong>
                </div>
              </div>
            </CardContent>
          </Card>
        </ContentGrid>
      </ContentSection>


      {/* ===================================================
          Identity Inventory / Credentials
          =================================================== */}

      <ContentSection>
        <ContentGrid columns={12}>
          <Card className="content-span-7">
            <CardHeader
              title="Identity Posture"
              description="Active, dormant, service, and workload identity inventory."
              icon={
                <UserCheck
                  size={16}
                  strokeWidth={1.8}
                />
              }
            />

            <CardContent>
              <div className="audit-access-page__posture">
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
                      ACCESS_AUDIT?.activeIdentities,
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
                      ACCESS_AUDIT?.dormantIdentities,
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
                      ACCESS_AUDIT?.serviceIdentities,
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
                      ACCESS_AUDIT?.workloadIdentities,
                    )}
                  </strong>
                </div>
              </div>
            </CardContent>
          </Card>


          <Card className="content-span-5">
            <CardHeader
              title="Credential Posture"
              description="Credentials requiring rotation or remediation."
              icon={
                <KeyRound
                  size={16}
                  strokeWidth={1.8}
                />
              }
            />

            <CardContent>
              <div className="audit-access-page__credentials">
                <div>
                  <span>
                    Expiring
                  </span>

                  <strong>
                    {displayNumber(
                      ACCESS_AUDIT?.credentialsExpiring,
                    )}
                  </strong>
                </div>

                <div>
                  <span>
                    Stale
                  </span>

                  <strong>
                    {displayNumber(
                      ACCESS_AUDIT?.staleCredentials,
                    )}
                  </strong>
                </div>

                <div>
                  <span>
                    MFA Coverage
                  </span>

                  <strong>
                    {formatRate(
                      ACCESS_AUDIT?.mfaCoverage,
                    )}
                  </strong>
                </div>

                <div>
                  <span>
                    Privileged MFA
                  </span>

                  <strong>
                    {formatRate(
                      ACCESS_AUDIT?.privilegedMfaCoverage,
                    )}
                  </strong>
                </div>
              </div>
            </CardContent>
          </Card>
        </ContentGrid>
      </ContentSection>


      {/* ===================================================
          Review Posture
          =================================================== */}

      <ContentSection>
        <ContentGrid columns={12}>
          <Card className="content-span-6">
            <CardHeader
              title="Access Reviews"
              description="Certification and revocation workflow posture."
              icon={
                <UserCheck
                  size={16}
                  strokeWidth={1.8}
                />
              }
            />

            <CardContent>
              <div className="audit-access-page__reviews">
                <div>
                  <span>
                    Pending
                  </span>

                  <strong>
                    {filteredAccess
                      ? displayNumber(
                          filteredAccess.pendingReviews,
                        )
                      : "--"}
                  </strong>
                </div>

                <div>
                  <span>
                    Overdue
                  </span>

                  <strong>
                    {displayNumber(
                      ACCESS_AUDIT?.overdueReviews,
                    )}
                  </strong>
                </div>

                <div>
                  <span>
                    Approved
                  </span>

                  <strong>
                    {ACCESS_AUDIT
                      ? filteredReviews.filter(
                          (review) =>
                            review.state ===
                            "approved",
                        ).length
                      : "--"}
                  </strong>
                </div>

                <div>
                  <span>
                    Revoked / Expired
                  </span>

                  <strong>
                    {ACCESS_AUDIT
                      ? filteredReviews.filter(
                          (review) =>
                            review.state ===
                              "revoked" ||
                            review.state ===
                              "expired",
                        ).length
                      : "--"}
                  </strong>
                </div>
              </div>
            </CardContent>
          </Card>


          <Card className="content-span-6">
            <CardHeader
              title="Access Risk"
              description="Failed authentication, denial, and finding posture."
              icon={
                <ShieldAlert
                  size={16}
                  strokeWidth={1.8}
                />
              }
            />

            <CardContent>
              <div className="audit-access-page__risk">
                <div>
                  <TriangleAlert
                    size={15}
                    strokeWidth={1.8}
                    aria-hidden="true"
                  />

                  <span>
                    Failed Events
                  </span>

                  <strong>
                    {ACCESS_AUDIT
                      ? distribution.failure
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
                    Denied Events
                  </span>

                  <strong>
                    {ACCESS_AUDIT
                      ? distribution.denied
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
                    Open Findings
                  </span>

                  <strong>
                    {displayNumber(
                      filteredAccess?.openFindings,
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
                    High-Risk Findings
                  </span>

                  <strong>
                    {displayNumber(
                      filteredAccess?.criticalFindings,
                    )}
                  </strong>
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
        title="Access Administration Activity"
        description="Recent entitlement, credential, identity, role, privilege, and access-review administration."
      >
        <EmptyState
          title="No access administration activity"
          description="Access-administration events will appear here when identity governance and audit event streams are connected."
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
          Event Detail
          =================================================== */}

      <DetailDrawer
        open={
          selectedEvent !== null
        }
        title={
          selectedEvent?.action ??
          "Access Event"
        }
        description={
          selectedEvent?.summary
        }
        eyebrow={
          selectedEvent
            ? `${identityTypeLabel(
                selectedEvent.identityType,
              )} · ${selectedEvent.id}`
            : "Access Event"
        }
        status={
          selectedEvent ? (
            <StatusBadge
              status={
                selectedEvent.status ??
                outcomeStatus(
                  selectedEvent.outcome,
                )
              }
              label={
                outcomeLabel(
                  selectedEvent.outcome,
                )
              }
              size="sm"
              showDot
            />
          ) : undefined
        }
        size="lg"
        onClose={() =>
          setSelectedEvent(null)
        }
      >
        {selectedEvent && (
          <div className="audit-access-page__detail">

            <div className="audit-access-page__detail-summary">
              <div>
                <span>
                  Outcome
                </span>

                <strong>
                  {outcomeLabel(
                    selectedEvent.outcome,
                  )}
                </strong>
              </div>

              <div>
                <span>
                  Identity
                </span>

                <strong>
                  {identityName(
                    selectedEvent,
                  )}
                </strong>
              </div>

              <div>
                <span>
                  Occurred
                </span>

                <strong>
                  {formatTimestamp(
                    selectedEvent.occurredAt,
                  )}
                </strong>
              </div>
            </div>


            {/* ---------------------------------------------
                Event
                --------------------------------------------- */}

            <div className="detail-drawer__section">
              <h3 className="detail-drawer__section-title">
                Access Event
              </h3>

              <div className="audit-access-page__identity">
                <div className="audit-access-page__identity-icon">
                  <KeyRound
                    size={19}
                    strokeWidth={1.8}
                    aria-hidden="true"
                  />
                </div>

                <div>
                  <span>
                    {authMethodLabel(
                      selectedEvent.authenticationMethod,
                    )}
                  </span>

                  <strong>
                    {selectedEvent.action}
                  </strong>

                  <small>
                    {selectedEvent.id}
                  </small>
                </div>

                <StatusBadge
                  status={
                    outcomeStatus(
                      selectedEvent.outcome,
                    )
                  }
                  label={
                    outcomeLabel(
                      selectedEvent.outcome,
                    )
                  }
                  size="sm"
                />
              </div>
            </div>


            {/* ---------------------------------------------
                Identity
                --------------------------------------------- */}

            <div className="detail-drawer__section">
              <h3 className="detail-drawer__section-title">
                Identity
              </h3>

              <div className="detail-drawer__field">
                <span className="detail-drawer__field-label">
                  Identity
                </span>

                <span className="detail-drawer__field-value">
                  {identityName(
                    selectedEvent,
                  )}
                </span>
              </div>

              <div className="detail-drawer__field">
                <span className="detail-drawer__field-label">
                  Identity ID
                </span>

                <span className="detail-drawer__field-value monospace">
                  {selectedEvent.identityId ??
                    "--"}
                </span>
              </div>

              <div className="detail-drawer__field">
                <span className="detail-drawer__field-label">
                  Type
                </span>

                <span className="detail-drawer__field-value">
                  {identityTypeLabel(
                    selectedEvent.identityType,
                  )}
                </span>
              </div>

              <div className="detail-drawer__field">
                <span className="detail-drawer__field-label">
                  Authentication
                </span>

                <span className="detail-drawer__field-value">
                  {authMethodLabel(
                    selectedEvent.authenticationMethod,
                  )}
                </span>
              </div>

              <div className="detail-drawer__field">
                <span className="detail-drawer__field-label">
                  Privileged
                </span>

                <span className="detail-drawer__field-value">
                  {booleanLabel(
                    selectedEvent.privileged,
                  )}
                </span>
              </div>
            </div>


            {/* ---------------------------------------------
                Resource / Entitlement
                --------------------------------------------- */}

            <div className="detail-drawer__section">
              <h3 className="detail-drawer__section-title">
                Resource and Entitlement
              </h3>

              <div className="detail-drawer__field">
                <span className="detail-drawer__field-label">
                  Resource ID
                </span>

                <span className="detail-drawer__field-value monospace">
                  {selectedEvent.resourceId ??
                    "--"}
                </span>
              </div>

              <div className="detail-drawer__field">
                <span className="detail-drawer__field-label">
                  Resource Name
                </span>

                <span className="detail-drawer__field-value">
                  {selectedEvent.resourceName ??
                    "--"}
                </span>
              </div>

              <div className="detail-drawer__field">
                <span className="detail-drawer__field-label">
                  Resource Type
                </span>

                <span className="detail-drawer__field-value">
                  {selectedEvent.resourceType ??
                    "--"}
                </span>
              </div>

              <div className="detail-drawer__field">
                <span className="detail-drawer__field-label">
                  Role
                </span>

                <span className="detail-drawer__field-value">
                  {selectedEvent.roleName ??
                    "--"}
                </span>
              </div>

              <div className="detail-drawer__field">
                <span className="detail-drawer__field-label">
                  Policy
                </span>

                <span className="detail-drawer__field-value monospace">
                  {selectedEvent.policyId ??
                    "--"}
                </span>
              </div>

              <div className="detail-drawer__field">
                <span className="detail-drawer__field-label">
                  Environment
                </span>

                <span className="detail-drawer__field-value">
                  {selectedEvent.environment ??
                    "--"}
                </span>
              </div>
            </div>


            {/* ---------------------------------------------
                Session / Correlation
                --------------------------------------------- */}

            <div className="detail-drawer__section">
              <h3 className="detail-drawer__section-title">
                Session and Correlation
              </h3>

              <div className="detail-drawer__field">
                <span className="detail-drawer__field-label">
                  Session ID
                </span>

                <span className="detail-drawer__field-value monospace">
                  {selectedEvent.sessionId ??
                    "--"}
                </span>
              </div>

              <div className="detail-drawer__field">
                <span className="detail-drawer__field-label">
                  Correlation ID
                </span>

                <span className="detail-drawer__field-value monospace">
                  {selectedEvent.correlationId ??
                    "--"}
                </span>
              </div>

              <div className="detail-drawer__field">
                <span className="detail-drawer__field-label">
                  Source IP
                </span>

                <span className="detail-drawer__field-value monospace">
                  {selectedEvent.sourceIp ??
                    "--"}
                </span>
              </div>

              <div className="detail-drawer__field">
                <span className="detail-drawer__field-label">
                  User Agent
                </span>

                <span className="detail-drawer__field-value">
                  {selectedEvent.userAgent ??
                    "--"}
                </span>
              </div>
            </div>


            {selectedEvent.reason && (
              <div className="audit-access-page__reason">
                <ShieldCheck
                  size={17}
                  strokeWidth={1.8}
                  aria-hidden="true"
                />

                <div>
                  <strong>
                    Recorded Reason
                  </strong>

                  <span>
                    {selectedEvent.reason}
                  </span>
                </div>
              </div>
            )}


            <div className="audit-access-page__notice">
              <ShieldCheck
                size={17}
                strokeWidth={1.8}
                aria-hidden="true"
              />

              <div>
                <strong>
                  Access evidence must not become an authorization mechanism
                </strong>

                <span>
                  Current authorization must always be evaluated by the identity and policy services. Historical access success, an existing session, or a displayed entitlement must never bypass current policy, revocation, authentication, or privilege checks.
                </span>
              </div>
            </div>

          </div>
        )}
      </DetailDrawer>


      {/* ===================================================
          Review Detail
          =================================================== */}

      <DetailDrawer
        open={
          selectedReview !== null
        }
        title={
          selectedReview
            ? `${identityName(
                selectedReview,
              )} access review`
            : "Access Review"
        }
        description={
          selectedReview?.decision
        }
        eyebrow={
          selectedReview?.privileged
            ? "Privileged Access Review"
            : "Access Review"
        }
        status={
          selectedReview ? (
            <StatusBadge
              status={
                reviewStatus(
                  selectedReview.state,
                )
              }
              label={
                reviewLabel(
                  selectedReview.state,
                )
              }
              size="sm"
              showDot
            />
          ) : undefined
        }
        size="md"
        onClose={() =>
          setSelectedReview(null)
        }
      >
        {selectedReview && (
          <div className="audit-access-page__detail">

            <div className="audit-access-page__review-hero">
              <div className="audit-access-page__review-icon">
                <UserCheck
                  size={20}
                  strokeWidth={1.8}
                  aria-hidden="true"
                />
              </div>

              <div>
                <span>
                  {identityTypeLabel(
                    selectedReview.identityType,
                  )}
                </span>

                <strong>
                  {identityName(
                    selectedReview,
                  )}
                </strong>

                <small>
                  {selectedReview.id}
                </small>
              </div>

              <StatusBadge
                status={
                  reviewStatus(
                    selectedReview.state,
                  )
                }
                label={
                  reviewLabel(
                    selectedReview.state,
                  )
                }
                size="sm"
              />
            </div>


            <div className="detail-drawer__section">
              <h3 className="detail-drawer__section-title">
                Access
              </h3>

              <div className="detail-drawer__field">
                <span className="detail-drawer__field-label">
                  Identity ID
                </span>

                <span className="detail-drawer__field-value monospace">
                  {selectedReview.identityId ??
                    "--"}
                </span>
              </div>

              <div className="detail-drawer__field">
                <span className="detail-drawer__field-label">
                  Resource
                </span>

                <span className="detail-drawer__field-value">
                  {selectedReview.resourceName ??
                    selectedReview.resourceId ??
                    "--"}
                </span>
              </div>

              <div className="detail-drawer__field">
                <span className="detail-drawer__field-label">
                  Role
                </span>

                <span className="detail-drawer__field-value">
                  {selectedReview.roleName ??
                    "--"}
                </span>
              </div>

              <div className="detail-drawer__field">
                <span className="detail-drawer__field-label">
                  Privileged
                </span>

                <span className="detail-drawer__field-value">
                  {booleanLabel(
                    selectedReview.privileged,
                  )}
                </span>
              </div>

              <div className="detail-drawer__field">
                <span className="detail-drawer__field-label">
                  Required
                </span>

                <span className="detail-drawer__field-value">
                  {booleanLabel(
                    selectedReview.required,
                  )}
                </span>
              </div>
            </div>


            <div className="detail-drawer__section">
              <h3 className="detail-drawer__section-title">
                Reviewer
              </h3>

              <div className="detail-drawer__field">
                <span className="detail-drawer__field-label">
                  Reviewer
                </span>

                <span className="detail-drawer__field-value">
                  {selectedReview.reviewer ??
                    "--"}
                </span>
              </div>

              <div className="detail-drawer__field">
                <span className="detail-drawer__field-label">
                  Reviewer Team
                </span>

                <span className="detail-drawer__field-value">
                  {selectedReview.reviewerTeam ??
                    "--"}
                </span>
              </div>

              <div className="detail-drawer__field">
                <span className="detail-drawer__field-label">
                  Requested
                </span>

                <span className="detail-drawer__field-value monospace">
                  {formatTimestamp(
                    selectedReview.requestedAt,
                  )}
                </span>
              </div>

              <div className="detail-drawer__field">
                <span className="detail-drawer__field-label">
                  Decided
                </span>

                <span className="detail-drawer__field-value monospace">
                  {formatTimestamp(
                    selectedReview.decidedAt,
                  )}
                </span>
              </div>

              <div className="detail-drawer__field">
                <span className="detail-drawer__field-label">
                  Expires
                </span>

                <span className="detail-drawer__field-value monospace">
                  {formatTimestamp(
                    selectedReview.expiresAt,
                  )}
                </span>
              </div>
            </div>


            {selectedReview.decision && (
              <div className="audit-access-page__decision">
                <UserCheck
                  size={17}
                  strokeWidth={1.8}
                  aria-hidden="true"
                />

                <div>
                  <strong>
                    Review Decision
                  </strong>

                  <span>
                    {selectedReview.decision}
                  </span>
                </div>
              </div>
            )}


            <div className="audit-access-page__notice">
              <ShieldCheck
                size={17}
                strokeWidth={1.8}
                aria-hidden="true"
              />

              <div>
                <strong>
                  Review decisions must be attributable and auditable
                </strong>

                <span>
                  Access certification and revocation should record reviewer authority, identity, entitlement, resource, decision, rationale, timestamp, expiration, and the resulting authorization change.
                </span>
              </div>
            </div>

          </div>
        )}
      </DetailDrawer>


      {/* ===================================================
          Finding Detail
          =================================================== */}

      <DetailDrawer
        open={
          selectedFinding !== null
        }
        title={
          selectedFinding?.title ??
          "Access Finding"
        }
        description={
          selectedFinding?.description
        }
        eyebrow={
          selectedFinding
            ? `${severityLabel(
                selectedFinding.severity,
              )} access finding`
            : "Access Finding"
        }
        status={
          selectedFinding ? (
            <StatusBadge
              status={
                severityStatus(
                  selectedFinding.severity,
                )
              }
              label={
                severityLabel(
                  selectedFinding.severity,
                )
              }
              size="sm"
              showDot
            />
          ) : undefined
        }
        size="md"
        onClose={() =>
          setSelectedFinding(null)
        }
      >
        {selectedFinding && (
          <div className="audit-access-page__detail">

            <div className="audit-access-page__finding-hero">
              <div className="audit-access-page__finding-icon">
                {selectedFinding.severity ===
                  "critical" ||
                selectedFinding.severity ===
                  "high" ? (
                  <AlertOctagon
                    size={20}
                    strokeWidth={1.8}
                    aria-hidden="true"
                  />
                ) : (
                  <TriangleAlert
                    size={20}
                    strokeWidth={1.8}
                    aria-hidden="true"
                  />
                )}
              </div>

              <div>
                <span>
                  Access Finding
                </span>

                <strong>
                  {selectedFinding.title}
                </strong>

                <small>
                  {selectedFinding.id}
                </small>
              </div>

              <StatusBadge
                status={
                  severityStatus(
                    selectedFinding.severity,
                  )
                }
                label={
                  severityLabel(
                    selectedFinding.severity,
                  )
                }
                size="sm"
              />
            </div>


            <div className="detail-drawer__section">
              <h3 className="detail-drawer__section-title">
                Finding Details
              </h3>

              <div className="detail-drawer__field">
                <span className="detail-drawer__field-label">
                  Identity
                </span>

                <span className="detail-drawer__field-value">
                  {identityName(
                    selectedFinding,
                  )}
                </span>
              </div>

              <div className="detail-drawer__field">
                <span className="detail-drawer__field-label">
                  Identity Type
                </span>

                <span className="detail-drawer__field-value">
                  {identityTypeLabel(
                    selectedFinding.identityType,
                  )}
                </span>
              </div>

              <div className="detail-drawer__field">
                <span className="detail-drawer__field-label">
                  Resource
                </span>

                <span className="detail-drawer__field-value">
                  {selectedFinding.resourceName ??
                    selectedFinding.resourceId ??
                    "--"}
                </span>
              </div>

              <div className="detail-drawer__field">
                <span className="detail-drawer__field-label">
                  Owner
                </span>

                <span className="detail-drawer__field-value">
                  {selectedFinding.owner ??
                    "--"}
                </span>
              </div>

              <div className="detail-drawer__field">
                <span className="detail-drawer__field-label">
                  Detected
                </span>

                <span className="detail-drawer__field-value monospace">
                  {formatTimestamp(
                    selectedFinding.detectedAt,
                  )}
                </span>
              </div>

              <div className="detail-drawer__field">
                <span className="detail-drawer__field-label">
                  Due
                </span>

                <span className="detail-drawer__field-value monospace">
                  {formatTimestamp(
                    selectedFinding.dueAt,
                  )}
                </span>
              </div>
            </div>


            {selectedFinding.recommendation && (
              <div className="audit-access-page__recommendation">
                <ShieldCheck
                  size={17}
                  strokeWidth={1.8}
                  aria-hidden="true"
                />

                <div>
                  <strong>
                    Recommendation
                  </strong>

                  <span>
                    {selectedFinding.recommendation}
                  </span>
                </div>
              </div>
            )}


            <div className="audit-access-page__notice">
              <ShieldCheck
                size={17}
                strokeWidth={1.8}
                aria-hidden="true"
              />

              <div>
                <strong>
                  Finding remediation must revalidate current access state
                </strong>

                <span>
                  Remediation should use the current identity, entitlement, policy, credential, session, and resource state. Historical findings are evidence and must not directly grant, revoke, or modify access.
                </span>
              </div>
            </div>

          </div>
        )}
      </DetailDrawer>

    </ContentArea>
  );
}


export default AuditAccessPage;
