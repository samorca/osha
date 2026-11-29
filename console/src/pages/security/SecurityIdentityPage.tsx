import {
  AlertOctagon,
  Bot,
  Clock3,
  Fingerprint,
  KeyRound,
  LockKeyhole,
  RefreshCw,
  Server,
  ShieldAlert,
  ShieldCheck,
  TriangleAlert,
  User,
  UserCheck,
  Users,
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

import IdentitySecurityPanel from "@/features/security/identity/components/IdentitySecurityPanel";

import type {
  IdentityFindingSeverity,
  IdentityFindingState,
  IdentityRiskEvent,
  IdentityRiskLevel,
  IdentitySecurityFinding,
  IdentitySecuritySubject,
  IdentitySecuritySummary,
  SecurityIdentityType,
} from "@/features/security/identity/components/IdentitySecurityPanel";

import type {
  OperationalStatus,
} from "@/components/ui/StatusBadge";

import "./SecurityIdentityPage.css";


/* =========================================================
   OSHA Console
   Security Identity
   ========================================================= */

/*
 * Identity posture remains empty until directory,
 * authentication, identity-protection, privilege,
 * conditional-access, credential, session, and security
 * services are connected.
 *
 * Raw passwords, session tokens, bearer tokens, MFA seeds,
 * private keys, client secrets, recovery codes, and other
 * usable credentials must never be returned to this page.
 */
const IDENTITY_SECURITY:
  IdentitySecuritySummary | undefined =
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


function identityTypeLabel(
  value?: SecurityIdentityType,
): string {
  switch (value) {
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
  value?: IdentityRiskLevel,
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
    case "none":
      return "No Risk";
    default:
      return "Unknown";
  }
}


function riskStatus(
  value?: IdentityRiskLevel,
): OperationalStatus {
  switch (value) {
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
  value: IdentityFindingSeverity,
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


function findingSeverityStatus(
  value: IdentityFindingSeverity,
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


function findingStateLabel(
  value?: IdentityFindingState,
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


function authStrengthLabel(
  value?: IdentitySecuritySubject["authenticationStrength"],
): string {
  switch (value) {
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


function credentialTypeLabel(
  value?: IdentitySecurityFinding["credentialType"],
): string {
  switch (value) {
    case "password":
      return "Password";
    case "passkey":
      return "Passkey";
    case "certificate":
      return "Certificate";
    case "client-secret":
      return "Client Secret";
    case "api-key":
      return "API Key";
    case "managed-identity":
      return "Managed Identity";
    case "federated-identity":
      return "Federated Identity";
    case "service-account":
      return "Service Account";
    case "other":
      return "Other";
    default:
      return "Unknown";
  }
}


function identityName(
  value?: IdentitySecuritySubject,
): string {
  return (
    value?.displayName ??
    value?.email ??
    value?.id ??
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
   SecurityIdentityPage
   ========================================================= */

export function SecurityIdentityPage() {
  const identities =
    IDENTITY_SECURITY?.identities ??
    [];

  const findings =
    IDENTITY_SECURITY?.findings ??
    [];

  const riskEvents =
    IDENTITY_SECURITY?.riskEvents ??
    [];

  const [
    selectedIdentity,
    setSelectedIdentity,
  ] = useState<IdentitySecuritySubject | null>(
    null,
  );

  const [
    selectedRiskEvent,
    setSelectedRiskEvent,
  ] = useState<IdentityRiskEvent | null>(
    null,
  );

  const [
    selectedFinding,
    setSelectedFinding,
  ] = useState<IdentitySecurityFinding | null>(
    null,
  );


  const summary =
    useMemo(() => {
      return identities.reduce(
        (
          result,
          identity,
        ) => {
          result.types[
            identity.type
          ] += 1;


          if (identity.privileged) {
            result.privileged += 1;
          }


          if (
            identity.enabled ===
            false
          ) {
            result.disabled += 1;
          } else {
            result.enabled += 1;
          }


          if (
            identity.mfaEnabled
          ) {
            result.mfa += 1;
          }


          if (
            identity.phishingResistantMfa
          ) {
            result.phishingResistant +=
              1;
          }


          if (
            identity.conditionalAccessCovered
          ) {
            result.conditionalAccess +=
              1;
          }


          if (
            identity.riskLevel ===
              "critical" ||
            identity.riskLevel ===
              "high" ||
            identity.riskLevel ===
              "medium"
          ) {
            result.risky += 1;
          }


          if (
            identity.authenticationStrength ===
            "weak"
          ) {
            result.weakAuthentication +=
              1;
          }


          if (
            identity.credentialAgeDays !==
              undefined &&
            identity.credentialAgeDays !==
              null &&
            Number.isFinite(
              identity.credentialAgeDays,
            ) &&
            identity.credentialAgeDays >
              90
          ) {
            result.oldCredential +=
              1;
          }


          return result;
        },
        {
          privileged: 0,
          disabled: 0,
          enabled: 0,
          mfa: 0,
          phishingResistant: 0,
          conditionalAccess: 0,
          risky: 0,
          weakAuthentication: 0,
          oldCredential: 0,

          types: {
            user: 0,
            service: 0,
            workload: 0,
            automation: 0,
            "api-client": 0,
            "managed-identity": 0,
            system: 0,
            unknown: 0,
          } satisfies Record<
            SecurityIdentityType,
            number
          >,
        },
      );
    }, [identities]);


  const findingSummary =
    useMemo(() => {
      return findings.reduce(
        (
          result,
          finding,
        ) => {
          if (
            finding.state ===
              "open" ||
            finding.state ===
              "investigating" ||
            finding.state ===
              "in-progress"
          ) {
            result.open += 1;
          }


          if (
            finding.severity ===
              "critical" ||
            finding.severity ===
              "high"
          ) {
            result.highRisk += 1;
          }


          if (
            finding.type ===
            "excessive-privilege"
          ) {
            result.excessivePrivilege +=
              1;
          }


          if (
            finding.type ===
            "dormant-account"
          ) {
            result.dormant += 1;
          }


          if (
            finding.type ===
            "stale-credential"
          ) {
            result.credential += 1;
          }


          if (
            finding.type ===
              "missing-mfa" ||
            finding.type ===
              "weak-authentication"
          ) {
            result.authentication +=
              1;
          }


          return result;
        },
        {
          open: 0,
          highRisk: 0,
          excessivePrivilege: 0,
          dormant: 0,
          credential: 0,
          authentication: 0,
        },
      );
    }, [findings]);


  const riskSummary =
    useMemo(() => {
      return riskEvents.reduce(
        (
          result,
          event,
        ) => {
          if (event.blocked) {
            result.blocked += 1;
          }

          if (
            event.riskLevel ===
            "critical"
          ) {
            result.critical += 1;
          }

          if (
            event.riskLevel ===
            "high"
          ) {
            result.high += 1;
          }

          return result;
        },
        {
          blocked: 0,
          critical: 0,
          high: 0,
        },
      );
    }, [riskEvents]);


  return (
    <ContentArea
      size="wide"
      className="security-identity-page"
    >

      {/* ===================================================
          Header
          =================================================== */}

      <PageHeader
        eyebrow="Security"
        title="Identity"
        description="Monitor privileged identities, MFA and passkey posture, authentication strength, conditional access, risky sign-ins, service and workload identities, credential age, dormant identities, and excessive privilege."
        status={
          <div className="security-identity-page__header-status">
            <StatusBadge
              status={
                (
                  IDENTITY_SECURITY?.criticalFindings ??
                  findingSummary.highRisk
                ) > 0 ||
                (
                  IDENTITY_SECURITY?.compromisedIdentities ??
                  0
                ) > 0
                  ? "warning"
                  : IDENTITY_SECURITY
                    ? "healthy"
                    : "unknown"
              }
              label={
                IDENTITY_SECURITY
                  ? (
                      (
                        IDENTITY_SECURITY.criticalFindings ??
                        findingSummary.highRisk
                      ) > 0
                        ? "Identity attention"
                        : "Identity posture"
                    )
                  : "Awaiting data"
              }
              size="sm"
              showDot
            />

            <span>
              Last evaluation{" "}
              {formatTimestamp(
                IDENTITY_SECURITY?.lastEvaluationAt,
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
        title="Identity Summary"
        description="Privileged identity, active risk, stale credential, and open identity-finding posture."
      >
        <ContentGrid columns={4}>
          <StatusCard
            title="Privileged"
            value={
              IDENTITY_SECURITY
                ? displayNumber(
                    IDENTITY_SECURITY.privilegedIdentities ??
                      summary.privileged,
                  )
                : "--"
            }
            label="Privileged identities"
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
            title="Risky Identities"
            value={
              IDENTITY_SECURITY
                ? displayNumber(
                    IDENTITY_SECURITY.riskyIdentities ??
                      summary.risky,
                  )
                : "--"
            }
            label="Identities with active risk"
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
            title="Stale Credentials"
            value={
              IDENTITY_SECURITY
                ? displayNumber(
                    IDENTITY_SECURITY.staleCredentials,
                  )
                : "--"
            }
            label="Credentials requiring rotation"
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
            title="Open Findings"
            value={
              IDENTITY_SECURITY
                ? displayNumber(
                    IDENTITY_SECURITY.openFindings ??
                      findingSummary.open,
                  )
                : "--"
            }
            label="Identity-security findings"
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
          Primary Panel
          =================================================== */}

      <ContentSection
        title="Identity Security"
        description="Identity inventory, authentication assurance, credential posture, risky sign-ins, and security findings."
      >
        <IdentitySecurityPanel
          identity={
            IDENTITY_SECURITY
          }
          onIdentitySelect={
            setSelectedIdentity
          }
          onRiskEventSelect={
            setSelectedRiskEvent
          }
          onFindingSelect={
            setSelectedFinding
          }
        />
      </ContentSection>


      {/* ===================================================
          Identity Types
          =================================================== */}

      <ContentSection>
        <ContentGrid columns={12}>
          <Card className="content-span-7">
            <CardHeader
              title="Identity Types"
              description="Security inventory by identity authority."
              icon={
                <Users
                  size={16}
                  strokeWidth={1.8}
                />
              }
            />

            <CardContent>
              <div className="security-identity-page__types">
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
                    {IDENTITY_SECURITY
                      ? summary.types.user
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
                    {IDENTITY_SECURITY
                      ? summary.types.service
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
                    {IDENTITY_SECURITY
                      ? summary.types.workload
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
                    {IDENTITY_SECURITY
                      ? summary.types.automation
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
                    {IDENTITY_SECURITY
                      ? summary.types[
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
                    Managed
                  </span>

                  <strong>
                    {IDENTITY_SECURITY
                      ? summary.types[
                          "managed-identity"
                        ]
                      : "--"}
                  </strong>
                </div>
              </div>
            </CardContent>
          </Card>


          <Card className="content-span-5">
            <CardHeader
              title="Identity State"
              description="Enabled, disabled, privilege, and credential-age posture."
              icon={
                <UserCheck
                  size={16}
                  strokeWidth={1.8}
                />
              }
            />

            <CardContent>
              <div className="security-identity-page__posture">
                <div>
                  <span>
                    Enabled
                  </span>

                  <strong>
                    {IDENTITY_SECURITY
                      ? summary.enabled
                      : "--"}
                  </strong>
                </div>

                <div>
                  <span>
                    Disabled
                  </span>

                  <strong>
                    {IDENTITY_SECURITY
                      ? summary.disabled
                      : "--"}
                  </strong>
                </div>

                <div>
                  <span>
                    Privileged
                  </span>

                  <strong>
                    {IDENTITY_SECURITY
                      ? summary.privileged
                      : "--"}
                  </strong>
                </div>

                <div>
                  <span>
                    Credentials &gt; 90d
                  </span>

                  <strong>
                    {IDENTITY_SECURITY
                      ? summary.oldCredential
                      : "--"}
                  </strong>
                </div>
              </div>
            </CardContent>
          </Card>
        </ContentGrid>
      </ContentSection>


      {/* ===================================================
          Assurance
          =================================================== */}

      <ContentSection>
        <Card>
          <CardHeader
            title="Authentication Assurance"
            description="MFA, privileged MFA, phishing-resistant authentication, passwordless adoption, and conditional-access coverage."
            icon={
              <Fingerprint
                size={16}
                strokeWidth={1.8}
              />
            }
          />

          <CardContent>
            <div className="security-identity-page__assurance">
              <div>
                <div className="security-identity-page__assurance-heading">
                  <span>
                    MFA Coverage
                  </span>

                  <strong>
                    {formatRate(
                      IDENTITY_SECURITY?.mfaCoverage,
                    )}
                  </strong>
                </div>

                <div className="security-identity-page__assurance-track">
                  <div
                    className="security-identity-page__assurance-value"
                    style={{
                      width:
                        rateWidth(
                          IDENTITY_SECURITY?.mfaCoverage,
                        ),
                    }}
                  />
                </div>
              </div>

              <div>
                <div className="security-identity-page__assurance-heading">
                  <span>
                    Privileged MFA
                  </span>

                  <strong>
                    {formatRate(
                      IDENTITY_SECURITY?.privilegedMfaCoverage,
                    )}
                  </strong>
                </div>

                <div className="security-identity-page__assurance-track">
                  <div
                    className="security-identity-page__assurance-value"
                    style={{
                      width:
                        rateWidth(
                          IDENTITY_SECURITY?.privilegedMfaCoverage,
                        ),
                    }}
                  />
                </div>
              </div>

              <div>
                <div className="security-identity-page__assurance-heading">
                  <span>
                    Phishing Resistant
                  </span>

                  <strong>
                    {formatRate(
                      IDENTITY_SECURITY?.phishingResistantCoverage,
                    )}
                  </strong>
                </div>

                <div className="security-identity-page__assurance-track">
                  <div
                    className="security-identity-page__assurance-value"
                    style={{
                      width:
                        rateWidth(
                          IDENTITY_SECURITY?.phishingResistantCoverage,
                        ),
                    }}
                  />
                </div>
              </div>

              <div>
                <div className="security-identity-page__assurance-heading">
                  <span>
                    Conditional Access
                  </span>

                  <strong>
                    {formatRate(
                      IDENTITY_SECURITY?.conditionalAccessCoverage,
                    )}
                  </strong>
                </div>

                <div className="security-identity-page__assurance-track">
                  <div
                    className="security-identity-page__assurance-value"
                    style={{
                      width:
                        rateWidth(
                          IDENTITY_SECURITY?.conditionalAccessCoverage,
                        ),
                    }}
                  />
                </div>
              </div>
            </div>
          </CardContent>
        </Card>
      </ContentSection>


      {/* ===================================================
          Risks / Findings
          =================================================== */}

      <ContentSection>
        <ContentGrid columns={12}>
          <Card className="content-span-6">
            <CardHeader
              title="Sign-In Risk"
              description="Risk event and blocking posture."
              icon={
                <TriangleAlert
                  size={16}
                  strokeWidth={1.8}
                />
              }
            />

            <CardContent>
              <div className="security-identity-page__risk">
                <div>
                  <span>
                    Risk Events
                  </span>

                  <strong>
                    {IDENTITY_SECURITY
                      ? riskEvents.length
                      : "--"}
                  </strong>
                </div>

                <div>
                  <span>
                    Critical
                  </span>

                  <strong>
                    {IDENTITY_SECURITY
                      ? riskSummary.critical
                      : "--"}
                  </strong>
                </div>

                <div>
                  <span>
                    High
                  </span>

                  <strong>
                    {IDENTITY_SECURITY
                      ? riskSummary.high
                      : "--"}
                  </strong>
                </div>

                <div>
                  <span>
                    Blocked
                  </span>

                  <strong>
                    {IDENTITY_SECURITY
                      ? displayNumber(
                          IDENTITY_SECURITY.blockedSignIns ??
                            riskSummary.blocked,
                        )
                      : "--"}
                  </strong>
                </div>
              </div>
            </CardContent>
          </Card>


          <Card className="content-span-6">
            <CardHeader
              title="Finding Types"
              description="Identity-security risks requiring remediation."
              icon={
                <ShieldAlert
                  size={16}
                  strokeWidth={1.8}
                />
              }
            />

            <CardContent>
              <div className="security-identity-page__risk">
                <div>
                  <span>
                    Excessive Privilege
                  </span>

                  <strong>
                    {IDENTITY_SECURITY
                      ? findingSummary.excessivePrivilege
                      : "--"}
                  </strong>
                </div>

                <div>
                  <span>
                    Dormant Accounts
                  </span>

                  <strong>
                    {IDENTITY_SECURITY
                      ? findingSummary.dormant
                      : "--"}
                  </strong>
                </div>

                <div>
                  <span>
                    Credential Risks
                  </span>

                  <strong>
                    {IDENTITY_SECURITY
                      ? findingSummary.credential
                      : "--"}
                  </strong>
                </div>

                <div>
                  <span>
                    Authentication Gaps
                  </span>

                  <strong>
                    {IDENTITY_SECURITY
                      ? findingSummary.authentication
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
        title="Identity Administration Activity"
        description="Recent privilege, account, credential, MFA, conditional-access, service-identity, risk, and remediation changes."
      >
        <EmptyState
          title="No identity administration activity"
          description="Identity-security administration events will appear here when identity and audit event streams are connected."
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
          Identity Detail
          =================================================== */}

      <DetailDrawer
        open={
          selectedIdentity !== null
        }
        title={
          selectedIdentity
            ? identityName(
                selectedIdentity,
              )
            : "Identity"
        }
        description={
          selectedIdentity?.email
        }
        eyebrow={
          selectedIdentity
            ? `${identityTypeLabel(
                selectedIdentity.type,
              )} · ${selectedIdentity.id}`
            : "Identity"
        }
        status={
          selectedIdentity ? (
            <StatusBadge
              status={
                riskStatus(
                  selectedIdentity.riskLevel,
                )
              }
              label={
                riskLabel(
                  selectedIdentity.riskLevel,
                )
              }
              size="sm"
              showDot
            />
          ) : undefined
        }
        size="lg"
        onClose={() =>
          setSelectedIdentity(null)
        }
      >
        {selectedIdentity && (
          <div className="security-identity-page__detail">

            <div className="security-identity-page__detail-summary">
              <div>
                <span>
                  Type
                </span>

                <strong>
                  {identityTypeLabel(
                    selectedIdentity.type,
                  )}
                </strong>
              </div>

              <div>
                <span>
                  Privileged
                </span>

                <strong>
                  {booleanLabel(
                    selectedIdentity.privileged,
                  )}
                </strong>
              </div>

              <div>
                <span>
                  Credential Age
                </span>

                <strong>
                  {selectedIdentity.credentialAgeDays ===
                    undefined ||
                  selectedIdentity.credentialAgeDays ===
                    null
                    ? "--"
                    : `${selectedIdentity.credentialAgeDays}d`}
                </strong>
              </div>
            </div>


            <div className="detail-drawer__section">
              <h3 className="detail-drawer__section-title">
                Identity
              </h3>

              <div className="security-identity-page__identity">
                <div className="security-identity-page__identity-icon">
                  {selectedIdentity.type ===
                    "workload" ||
                  selectedIdentity.type ===
                    "automation" ? (
                    <Bot
                      size={19}
                      strokeWidth={1.8}
                      aria-hidden="true"
                    />
                  ) : selectedIdentity.type ===
                      "service" ||
                    selectedIdentity.type ===
                      "managed-identity" ? (
                    <Server
                      size={19}
                      strokeWidth={1.8}
                      aria-hidden="true"
                    />
                  ) : (
                    <User
                      size={19}
                      strokeWidth={1.8}
                      aria-hidden="true"
                    />
                  )}
                </div>

                <div>
                  <span>
                    {identityTypeLabel(
                      selectedIdentity.type,
                    )}
                  </span>

                  <strong>
                    {identityName(
                      selectedIdentity,
                    )}
                  </strong>

                  <small>
                    {selectedIdentity.id}
                  </small>
                </div>

                <StatusBadge
                  status={
                    selectedIdentity.enabled ===
                    false
                      ? "warning"
                      : "healthy"
                  }
                  label={
                    selectedIdentity.enabled ===
                    false
                      ? "Disabled"
                      : "Enabled"
                  }
                  size="sm"
                />
              </div>
            </div>


            <div className="detail-drawer__section">
              <h3 className="detail-drawer__section-title">
                Directory Context
              </h3>

              <div className="detail-drawer__field">
                <span className="detail-drawer__field-label">
                  Identity ID
                </span>

                <span className="detail-drawer__field-value monospace">
                  {selectedIdentity.id}
                </span>
              </div>

              <div className="detail-drawer__field">
                <span className="detail-drawer__field-label">
                  Email
                </span>

                <span className="detail-drawer__field-value">
                  {selectedIdentity.email ??
                    "--"}
                </span>
              </div>

              <div className="detail-drawer__field">
                <span className="detail-drawer__field-label">
                  Tenant ID
                </span>

                <span className="detail-drawer__field-value monospace">
                  {selectedIdentity.tenantId ??
                    "--"}
                </span>
              </div>

              <div className="detail-drawer__field">
                <span className="detail-drawer__field-label">
                  Department
                </span>

                <span className="detail-drawer__field-value">
                  {selectedIdentity.department ??
                    "--"}
                </span>
              </div>

              <div className="detail-drawer__field">
                <span className="detail-drawer__field-label">
                  Team
                </span>

                <span className="detail-drawer__field-value">
                  {selectedIdentity.team ??
                    "--"}
                </span>
              </div>

              <div className="detail-drawer__field">
                <span className="detail-drawer__field-label">
                  Environment
                </span>

                <span className="detail-drawer__field-value">
                  {selectedIdentity.environment ??
                    "--"}
                </span>
              </div>
            </div>


            <div className="detail-drawer__section">
              <h3 className="detail-drawer__section-title">
                Authentication
              </h3>

              <div className="security-identity-page__detail-posture">
                <div>
                  <span>
                    Strength
                  </span>

                  <strong>
                    {authStrengthLabel(
                      selectedIdentity.authenticationStrength,
                    )}
                  </strong>
                </div>

                <div>
                  <span>
                    MFA
                  </span>

                  <strong>
                    {booleanLabel(
                      selectedIdentity.mfaEnabled,
                    )}
                  </strong>
                </div>

                <div>
                  <span>
                    Phishing Resistant
                  </span>

                  <strong>
                    {booleanLabel(
                      selectedIdentity.phishingResistantMfa,
                    )}
                  </strong>
                </div>

                <div>
                  <span>
                    Conditional Access
                  </span>

                  <strong>
                    {booleanLabel(
                      selectedIdentity.conditionalAccessCovered,
                    )}
                  </strong>
                </div>
              </div>
            </div>


            <div className="detail-drawer__section">
              <h3 className="detail-drawer__section-title">
                Activity and Credentials
              </h3>

              <div className="detail-drawer__field">
                <span className="detail-drawer__field-label">
                  Last Sign-In
                </span>

                <span className="detail-drawer__field-value monospace">
                  {formatTimestamp(
                    selectedIdentity.lastSignInAt,
                  )}
                </span>
              </div>

              <div className="detail-drawer__field">
                <span className="detail-drawer__field-label">
                  Last Credential Rotation
                </span>

                <span className="detail-drawer__field-value monospace">
                  {formatTimestamp(
                    selectedIdentity.lastCredentialRotationAt,
                  )}
                </span>
              </div>
            </div>


            <div className="security-identity-page__notice">
              <ShieldCheck
                size={17}
                strokeWidth={1.8}
                aria-hidden="true"
              />

              <div>
                <strong>
                  Identity display state is not authorization
                </strong>

                <span>
                  Current authorization must be evaluated against authoritative identity state, authentication strength, session context, risk, privilege, credential status, conditional-access policy, revocation, and resource policy at the time of every protected operation.
                </span>
              </div>
            </div>

          </div>
        )}
      </DetailDrawer>


      {/* ===================================================
          Risk Event Detail
          =================================================== */}

      <DetailDrawer
        open={
          selectedRiskEvent !== null
        }
        title={
          selectedRiskEvent
            ? identityName(
                selectedRiskEvent.identity,
              )
            : "Identity Risk Event"
        }
        description={
          selectedRiskEvent?.reason
        }
        eyebrow={
          selectedRiskEvent
            ? `Risk Event · ${selectedRiskEvent.id}`
            : "Identity Risk Event"
        }
        status={
          selectedRiskEvent ? (
            <StatusBadge
              status={
                riskStatus(
                  selectedRiskEvent.riskLevel,
                )
              }
              label={
                riskLabel(
                  selectedRiskEvent.riskLevel,
                )
              }
              size="sm"
              showDot
            />
          ) : undefined
        }
        size="md"
        onClose={() =>
          setSelectedRiskEvent(null)
        }
      >
        {selectedRiskEvent && (
          <div className="security-identity-page__detail">

            <div className="security-identity-page__risk-hero">
              <div className="security-identity-page__risk-icon">
                {selectedRiskEvent.blocked ? (
                  <XCircle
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
                  {identityTypeLabel(
                    selectedRiskEvent.identity.type,
                  )}
                </span>

                <strong>
                  {identityName(
                    selectedRiskEvent.identity,
                  )}
                </strong>

                <small>
                  {selectedRiskEvent.id}
                </small>
              </div>

              <StatusBadge
                status={
                  selectedRiskEvent.blocked
                    ? "healthy"
                    : riskStatus(
                        selectedRiskEvent.riskLevel,
                      )
                }
                label={
                  selectedRiskEvent.blocked
                    ? "Blocked"
                    : riskLabel(
                        selectedRiskEvent.riskLevel,
                      )
                }
                size="sm"
              />
            </div>


            <div className="detail-drawer__section">
              <h3 className="detail-drawer__section-title">
                Risk Signal
              </h3>

              <div className="detail-drawer__field">
                <span className="detail-drawer__field-label">
                  Reason
                </span>

                <span className="detail-drawer__field-value">
                  {selectedRiskEvent.reason}
                </span>
              </div>

              <div className="detail-drawer__field">
                <span className="detail-drawer__field-label">
                  Source
                </span>

                <span className="detail-drawer__field-value">
                  {selectedRiskEvent.source ??
                    "--"}
                </span>
              </div>

              <div className="detail-drawer__field">
                <span className="detail-drawer__field-label">
                  Authentication Method
                </span>

                <span className="detail-drawer__field-value">
                  {selectedRiskEvent.authenticationMethod ??
                    "--"}
                </span>
              </div>

              <div className="detail-drawer__field">
                <span className="detail-drawer__field-label">
                  Source IP
                </span>

                <span className="detail-drawer__field-value monospace">
                  {selectedRiskEvent.ipAddress ??
                    "--"}
                </span>
              </div>

              <div className="detail-drawer__field">
                <span className="detail-drawer__field-label">
                  Location
                </span>

                <span className="detail-drawer__field-value">
                  {selectedRiskEvent.location ??
                    "--"}
                </span>
              </div>

              <div className="detail-drawer__field">
                <span className="detail-drawer__field-label">
                  Occurred
                </span>

                <span className="detail-drawer__field-value monospace">
                  {formatTimestamp(
                    selectedRiskEvent.occurredAt,
                  )}
                </span>
              </div>
            </div>


            <div className="security-identity-page__notice">
              <ShieldCheck
                size={17}
                strokeWidth={1.8}
                aria-hidden="true"
              />

              <div>
                <strong>
                  Risk signals must be evaluated in current context
                </strong>

                <span>
                  A historical risky or successful sign-in must not independently authorize, deny, or clear future access. Current authentication, session, identity, device, network, conditional-access, and revocation state must be evaluated by authoritative services.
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
          "Identity Finding"
        }
        description={
          selectedFinding?.description
        }
        eyebrow={
          selectedFinding
            ? `${findingSeverityLabel(
                selectedFinding.severity,
              )} identity finding`
            : "Identity Finding"
        }
        status={
          selectedFinding ? (
            <StatusBadge
              status={
                selectedFinding.status ??
                findingSeverityStatus(
                  selectedFinding.severity,
                )
              }
              label={
                findingSeverityLabel(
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
          <div className="security-identity-page__detail">

            <div className="security-identity-page__finding-hero">
              <div className="security-identity-page__finding-icon">
                <AlertOctagon
                  size={20}
                  strokeWidth={1.8}
                  aria-hidden="true"
                />
              </div>

              <div>
                <span>
                  {findingStateLabel(
                    selectedFinding.state,
                  )}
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
                  findingSeverityStatus(
                    selectedFinding.severity,
                  )
                }
                label={
                  findingSeverityLabel(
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
                    selectedFinding.identity,
                  )}
                </span>
              </div>

              <div className="detail-drawer__field">
                <span className="detail-drawer__field-label">
                  Identity Type
                </span>

                <span className="detail-drawer__field-value">
                  {identityTypeLabel(
                    selectedFinding.identity?.type,
                  )}
                </span>
              </div>

              <div className="detail-drawer__field">
                <span className="detail-drawer__field-label">
                  Credential Type
                </span>

                <span className="detail-drawer__field-value">
                  {credentialTypeLabel(
                    selectedFinding.credentialType,
                  )}
                </span>
              </div>

              <div className="detail-drawer__field">
                <span className="detail-drawer__field-label">
                  Role
                </span>

                <span className="detail-drawer__field-value">
                  {selectedFinding.roleName ??
                    "--"}
                </span>
              </div>

              <div className="detail-drawer__field">
                <span className="detail-drawer__field-label">
                  Resource
                </span>

                <span className="detail-drawer__field-value">
                  {selectedFinding.resourceName ??
                    "--"}
                </span>
              </div>

              <div className="detail-drawer__field">
                <span className="detail-drawer__field-label">
                  Source
                </span>

                <span className="detail-drawer__field-value">
                  {selectedFinding.source ??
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
              <div className="security-identity-page__recommendation">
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


            <div className="security-identity-page__notice">
              <LockKeyhole
                size={17}
                strokeWidth={1.8}
                aria-hidden="true"
              />

              <div>
                <strong>
                  Finding remediation must revalidate authorization state
                </strong>

                <span>
                  Removing a role, rotating a credential, enabling MFA, or disabling an account must be verified by authoritative identity and policy services before the finding is considered resolved. The browser must never receive reusable credential material.
                </span>
              </div>
            </div>

          </div>
        )}
      </DetailDrawer>

    </ContentArea>
  );
}


export default SecurityIdentityPage;
