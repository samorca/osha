import {
  AlertOctagon,
  Bug,
  Clock3,
  FileWarning,
  KeyRound,
  LockKeyhole,
  RefreshCw,
  ShieldAlert,
  ShieldCheck,
  TriangleAlert,
  UserCheck,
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

import SecurityFindingExplorer, {
  formatSecurityTimestamp,
  securityAssetTypeLabel,
  securityEvidenceLabel,
  securityEvidenceStatus,
  securityExploitabilityLabel,
  securityExploitabilityStatus,
  securityFindingCategoryLabel,
  securityFindingSeverityLabel,
  securitySeverityStatus,
  securityFindingStateLabel,
  securityStateStatus,
  securitySlaLabel,
  securitySlaStatus,
} from "@/features/security/findings/components/SecurityFindingExplorer";

import type {
  SecurityFindingRecord,
} from "@/features/security/findings/components/SecurityFindingExplorer";

import VulnerabilityPanel from "@/features/security/vulnerabilities/components/VulnerabilityPanel";

import type {
  VulnerabilityRecord,
  VulnerabilitySummary,
} from "@/features/security/vulnerabilities/components/VulnerabilityPanel";

import IdentitySecurityPanel from "@/features/security/identity/components/IdentitySecurityPanel";

import type {
  IdentityRiskEvent,
  IdentitySecurityFinding,
  IdentitySecuritySubject,
  IdentitySecuritySummary,
} from "@/features/security/identity/components/IdentitySecurityPanel";

import SecretsSecurityPanel from "@/features/security/secrets/components/SecretsSecurityPanel";

import type {
  SecuritySecretFinding,
  SecuritySecretReference,
  SecuritySecretRotationEvent,
  SecretsSecuritySummary,
} from "@/features/security/secrets/components/SecretsSecurityPanel";

import SecurityPolicyPanel from "@/features/security/policies/components/SecurityPolicyPanel";

import type {
  SecurityPolicyEvaluation,
  SecurityPolicyException,
  SecurityPolicyRecord,
  SecurityPolicySummary,
  SecurityPolicyViolation,
} from "@/features/security/policies/components/SecurityPolicyPanel";

import "./SecurityPage.css";


/* =========================================================
   OSHA Console
   Security Overview
   ========================================================= */

/*
 * All security collections remain empty until the relevant
 * vulnerability, identity, secret-management, policy,
 * detection, asset, and telemetry APIs are connected.
 *
 * The browser is a presentation boundary, not an
 * authorization or enforcement boundary.
 *
 * Never return raw passwords, bearer tokens, API keys,
 * private keys, connection strings, MFA seeds, signing keys,
 * encryption keys, or other reusable credentials to this
 * page.
 */
const SECURITY_FINDINGS:
  SecurityFindingRecord[] = [];


const VULNERABILITIES:
  VulnerabilitySummary | undefined =
  undefined;


const IDENTITY_SECURITY:
  IdentitySecuritySummary | undefined =
  undefined;


const SECRETS_SECURITY:
  SecretsSecuritySummary | undefined =
  undefined;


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


function formatScore(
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
      maximumFractionDigits: 1,
    },
  ).format(value);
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


function formatMetadataValue(
  value: string | number | boolean | null,
): string {
  if (value === null) {
    return "null";
  }

  return String(value);
}


/* =========================================================
   SecurityPage
   ========================================================= */

export function SecurityPage() {
  const [
    selectedFinding,
    setSelectedFinding,
  ] = useState<SecurityFindingRecord | null>(
    null,
  );


  const findingSummary =
    useMemo(() => {
      return SECURITY_FINDINGS.reduce(
        (
          result,
          finding,
        ) => {
          result.total += 1;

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
            "critical"
          ) {
            result.critical += 1;
          }

          if (
            finding.severity ===
            "high"
          ) {
            result.high += 1;
          }

          if (
            finding.exploitability ===
            "exploited"
          ) {
            result.exploited += 1;
          }

          if (
            finding.knownExploited
          ) {
            result.knownExploited +=
              1;
          }

          if (
            finding.internetExposed ||
            finding.asset?.internetExposed
          ) {
            result.internetExposed +=
              1;
          }

          if (
            finding.slaState ===
            "overdue"
          ) {
            result.overdue += 1;
          }

          if (
            finding.evidenceState ===
            "verified"
          ) {
            result.verified += 1;
          }

          if (
            finding.evidenceState ===
              "invalid" ||
            finding.evidenceState ===
              "unverified"
          ) {
            result.evidenceAttention +=
              1;
          }

          return result;
        },
        {
          total: 0,
          open: 0,
          critical: 0,
          high: 0,
          exploited: 0,
          knownExploited: 0,
          internetExposed: 0,
          overdue: 0,
          verified: 0,
          evidenceAttention: 0,
        },
      );
    }, []);


  const hasSecurityData =
    SECURITY_FINDINGS.length > 0 ||
    Boolean(VULNERABILITIES) ||
    Boolean(IDENTITY_SECURITY) ||
    Boolean(SECRETS_SECURITY) ||
    Boolean(SECURITY_POLICIES);


  const attentionCount =
    findingSummary.critical +
    findingSummary.high +
    (
      VULNERABILITIES?.criticalVulnerabilities ??
      0
    ) +
    (
      IDENTITY_SECURITY?.criticalFindings ??
      0
    ) +
    (
      SECRETS_SECURITY?.criticalFindings ??
      0
    ) +
    (
      SECURITY_POLICIES?.criticalViolations ??
      0
    );


  /* =======================================================
     Child Selection Hooks

     Overview keeps the canonical finding drawer local.
     Specialized resource details belong on their dedicated
     Security pages, so these callbacks are intentionally
     placeholders until cross-page navigation is connected.
     ======================================================= */

  function handleVulnerabilitySelect(
    _vulnerability: VulnerabilityRecord,
  ) {
    /*
     * Replace with navigation to SecurityVulnerabilitiesPage
     * using a server-authorized vulnerability identifier.
     */
  }


  function handleIdentitySelect(
    _identity: IdentitySecuritySubject,
  ) {
    /*
     * Replace with navigation to SecurityIdentityPage.
     */
  }


  function handleIdentityFindingSelect(
    _finding: IdentitySecurityFinding,
  ) {
    /*
     * Replace with normalized Security finding navigation.
     */
  }


  function handleIdentityRiskEvent(
    _event: IdentityRiskEvent,
  ) {
    /*
     * Replace with identity risk-event detail navigation.
     */
  }


  function handleSecretSelect(
    _secret: SecuritySecretReference,
  ) {
    /*
     * Replace with navigation to SecuritySecretsPage.
     * Never request a secret value for this interaction.
     */
  }


  function handleSecretFindingSelect(
    _finding: SecuritySecretFinding,
  ) {
    /*
     * Replace with normalized Security finding navigation.
     */
  }


  function handleSecretRotationSelect(
    _event: SecuritySecretRotationEvent,
  ) {
    /*
     * Replace with secret lifecycle evidence navigation.
     */
  }


  function handlePolicySelect(
    _policy: SecurityPolicyRecord,
  ) {
    /*
     * Replace with SecurityPoliciesPage navigation.
     */
  }


  function handlePolicyViolationSelect(
    _violation: SecurityPolicyViolation,
  ) {
    /*
     * Replace with normalized Security finding navigation.
     */
  }


  function handlePolicyEvaluationSelect(
    _evaluation: SecurityPolicyEvaluation,
  ) {
    /*
     * Replace with policy evaluation detail navigation.
     */
  }


  function handlePolicyExceptionSelect(
    _exception: SecurityPolicyException,
  ) {
    /*
     * Replace with policy exception detail navigation.
     */
  }


  return (
    <ContentArea
      size="wide"
      className="security-page"
    >

      {/* ===================================================
          Header
          =================================================== */}

      <PageHeader
        eyebrow="Security"
        title="Security"
        description="Monitor security findings, vulnerabilities, identity risk, secret posture, policy enforcement, exposure, remediation, and current control effectiveness."
        status={
          <div className="security-page__header-status">
            <StatusBadge
              status={
                attentionCount > 0
                  ? "warning"
                  : hasSecurityData
                    ? "healthy"
                    : "unknown"
              }
              label={
                !hasSecurityData
                  ? "Awaiting data"
                  : attentionCount > 0
                    ? "Security attention"
                    : "Security posture"
              }
              size="sm"
              showDot
            />

            <span>
              Findings{" "}
              {SECURITY_FINDINGS.length > 0
                ? displayNumber(
                    SECURITY_FINDINGS.length,
                  )
                : "--"}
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

      <SecurityNavigation />


      {/* ===================================================
          Security Summary
          =================================================== */}

      <ContentSection
        title="Security Summary"
        description="Current critical findings, exploited vulnerabilities, identity risk, and exposed-secret posture."
      >
        <ContentGrid columns={4}>
          <StatusCard
            title="Critical Findings"
            value={
              hasSecurityData
                ? findingSummary.critical +
                  (
                    VULNERABILITIES?.criticalVulnerabilities ??
                    0
                  )
                : "--"
            }
            label="Critical security findings"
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
            title="Known Exploited"
            value={
              VULNERABILITIES
                ? displayNumber(
                    VULNERABILITIES.knownExploited,
                  )
                : (
                    SECURITY_FINDINGS.length >
                    0
                  )
                  ? findingSummary.knownExploited
                  : "--"
            }
            label="Known exploited vulnerabilities"
            icon={
              <Bug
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
              displayNumber(
                IDENTITY_SECURITY?.riskyIdentities,
              )
            }
            label="Identities with active risk"
            icon={
              <UserCheck
                size={16}
                strokeWidth={1.8}
              />
            }
            status="unknown"
            statusLabel="No data"
          />

          <StatusCard
            title="Exposed Secrets"
            value={
              displayNumber(
                SECRETS_SECURITY?.exposedSecrets,
              )
            }
            label="Confirmed exposed credentials"
            icon={
              <KeyRound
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
          Finding Explorer
          =================================================== */}

      <ContentSection
        title="Security Findings"
        description="Search vulnerability, configuration, identity, secret, network, cloud, application, policy, and exposure findings."
      >
        <SecurityFindingExplorer
          findings={SECURITY_FINDINGS}
          onFindingSelect={
            setSelectedFinding
          }
        />
      </ContentSection>


      {/* ===================================================
          Risk Posture
          =================================================== */}

      <ContentSection>
        <ContentGrid columns={12}>
          <Card className="content-span-7">
            <CardHeader
              title="Finding Posture"
              description="Open, exploited, exposed, overdue, and evidence-verification posture."
              icon={
                <ShieldAlert
                  size={16}
                  strokeWidth={1.8}
                />
              }
            />

            <CardContent>
              <div className="security-page__finding-posture">
                <div>
                  <FileWarning
                    size={15}
                    strokeWidth={1.8}
                    aria-hidden="true"
                  />

                  <span>
                    Open
                  </span>

                  <strong>
                    {SECURITY_FINDINGS.length
                      ? findingSummary.open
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
                    Critical / High
                  </span>

                  <strong>
                    {SECURITY_FINDINGS.length
                      ? findingSummary.critical +
                        findingSummary.high
                      : "--"}
                  </strong>
                </div>

                <div>
                  <Bug
                    size={15}
                    strokeWidth={1.8}
                    aria-hidden="true"
                  />

                  <span>
                    Exploited
                  </span>

                  <strong>
                    {SECURITY_FINDINGS.length
                      ? findingSummary.exploited
                      : "--"}
                  </strong>
                </div>

                <div>
                  <TriangleAlert
                    size={15}
                    strokeWidth={1.8}
                    aria-hidden="true"
                  />

                  <span>
                    Internet Exposed
                  </span>

                  <strong>
                    {SECURITY_FINDINGS.length
                      ? findingSummary.internetExposed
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
                    Overdue
                  </span>

                  <strong>
                    {SECURITY_FINDINGS.length
                      ? findingSummary.overdue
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
                    Verified Evidence
                  </span>

                  <strong>
                    {SECURITY_FINDINGS.length
                      ? findingSummary.verified
                      : "--"}
                  </strong>
                </div>
              </div>
            </CardContent>
          </Card>


          <Card className="content-span-5">
            <CardHeader
              title="Control Posture"
              description="Identity, secret, policy, and vulnerability control attention."
              icon={
                <ShieldCheck
                  size={16}
                  strokeWidth={1.8}
                />
              }
            />

            <CardContent>
              <div className="security-page__control-posture">
                <div>
                  <span>
                    Vulnerability Overdue
                  </span>

                  <strong>
                    {displayNumber(
                      VULNERABILITIES?.overdue,
                    )}
                  </strong>
                </div>

                <div>
                  <span>
                    Identity Findings
                  </span>

                  <strong>
                    {displayNumber(
                      IDENTITY_SECURITY?.openFindings,
                    )}
                  </strong>
                </div>

                <div>
                  <span>
                    Secret Findings
                  </span>

                  <strong>
                    {displayNumber(
                      SECRETS_SECURITY?.openFindings,
                    )}
                  </strong>
                </div>

                <div>
                  <span>
                    Policy Violations
                  </span>

                  <strong>
                    {displayNumber(
                      SECURITY_POLICIES?.openViolations,
                    )}
                  </strong>
                </div>

                <div>
                  <span>
                    Drifted Policies
                  </span>

                  <strong>
                    {displayNumber(
                      SECURITY_POLICIES?.driftedPolicies,
                    )}
                  </strong>
                </div>

                <div>
                  <span>
                    Evidence Attention
                  </span>

                  <strong>
                    {SECURITY_FINDINGS.length
                      ? findingSummary.evidenceAttention
                      : "--"}
                  </strong>
                </div>
              </div>
            </CardContent>
          </Card>
        </ContentGrid>
      </ContentSection>


      {/* ===================================================
          Vulnerability
          =================================================== */}

      <ContentSection
        title="Vulnerability Security"
        description="CVE and package exposure, exploitability, reachability, patch availability, remediation SLA, affected assets, and exceptions."
      >
        <VulnerabilityPanel
          vulnerabilities={
            VULNERABILITIES
          }
          onVulnerabilitySelect={
            handleVulnerabilitySelect
          }
        />
      </ContentSection>


      {/* ===================================================
          Identity
          =================================================== */}

      <ContentSection
        title="Identity Security"
        description="Privileged identities, risk, MFA strength, conditional access, credentials, dormant identities, and risky sign-ins."
      >
        <IdentitySecurityPanel
          identity={
            IDENTITY_SECURITY
          }
          onIdentitySelect={
            handleIdentitySelect
          }
          onFindingSelect={
            handleIdentityFindingSelect
          }
          onRiskEventSelect={
            handleIdentityRiskEvent
          }
        />
      </ContentSection>


      {/* ===================================================
          Secrets
          =================================================== */}

      <ContentSection
        title="Secrets Security"
        description="Secret reference inventory, exposure, vault posture, credential age, expiration, rotation, revocation, and remediation."
      >
        <SecretsSecurityPanel
          secrets={
            SECRETS_SECURITY
          }
          onSecretSelect={
            handleSecretSelect
          }
          onFindingSelect={
            handleSecretFindingSelect
          }
          onRotationSelect={
            handleSecretRotationSelect
          }
        />
      </ContentSection>


      {/* ===================================================
          Policies
          =================================================== */}

      <ContentSection
        title="Security Policies"
        description="Policy enforcement, evaluation coverage, violations, drift, exceptions, evidence, and current control effectiveness."
      >
        <SecurityPolicyPanel
          policies={
            SECURITY_POLICIES
          }
          onPolicySelect={
            handlePolicySelect
          }
          onViolationSelect={
            handlePolicyViolationSelect
          }
          onEvaluationSelect={
            handlePolicyEvaluationSelect
          }
          onExceptionSelect={
            handlePolicyExceptionSelect
          }
        />
      </ContentSection>


      {/* ===================================================
          Security Boundaries
          =================================================== */}

      <ContentSection>
        <Card>
          <CardHeader
            title="Security Boundaries"
            description="Security controls that must remain authoritative outside the browser."
            icon={
              <LockKeyhole
                size={16}
                strokeWidth={1.8}
              />
            }
          />

          <CardContent>
            <div className="security-page__boundaries">
              <div>
                <ShieldCheck
                  size={15}
                  strokeWidth={1.8}
                  aria-hidden="true"
                />

                <span>
                  Authorization
                </span>

                <strong>
                  Server enforced
                </strong>
              </div>

              <div>
                <LockKeyhole
                  size={15}
                  strokeWidth={1.8}
                  aria-hidden="true"
                />

                <span>
                  Secret Values
                </span>

                <strong>
                  Never returned
                </strong>
              </div>

              <div>
                <Bug
                  size={15}
                  strokeWidth={1.8}
                  aria-hidden="true"
                />

                <span>
                  Finding Resolution
                </span>

                <strong>
                  Revalidated
                </strong>
              </div>

              <div>
                <UserCheck
                  size={15}
                  strokeWidth={1.8}
                  aria-hidden="true"
                />

                <span>
                  Identity State
                </span>

                <strong>
                  Current state
                </strong>
              </div>

              <div>
                <FileWarning
                  size={15}
                  strokeWidth={1.8}
                  aria-hidden="true"
                />

                <span>
                  Policy Enforcement
                </span>

                <strong>
                  Current version
                </strong>
              </div>

              <div>
                <ShieldCheck
                  size={15}
                  strokeWidth={1.8}
                  aria-hidden="true"
                />

                <span>
                  Evidence
                </span>

                <strong>
                  Authorization filtered
                </strong>
              </div>
            </div>
          </CardContent>
        </Card>
      </ContentSection>


      {/* ===================================================
          Administration Activity
          =================================================== */}

      <ContentSection
        title="Security Administration Activity"
        description="Recent security policy, finding, vulnerability, identity, secret, exception, remediation, and control changes."
      >
        <EmptyState
          title="No security administration activity"
          description="Security administration events will appear here when security and audit event streams are connected."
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
          Finding Detail
          =================================================== */}

      <DetailDrawer
        open={
          selectedFinding !== null
        }
        title={
          selectedFinding?.title ??
          "Security Finding"
        }
        description={
          selectedFinding?.description
        }
        eyebrow={
          selectedFinding
            ? `${securityFindingCategoryLabel(
                selectedFinding.category,
              )} · ${selectedFinding.id}`
            : "Security Finding"
        }
        status={
          selectedFinding ? (
            <StatusBadge
              status={
                selectedFinding.status ??
                securitySeverityStatus(
                  selectedFinding.severity,
                )
              }
              label={
                securityFindingSeverityLabel(
                  selectedFinding.severity,
                )
              }
              size="sm"
              showDot
            />
          ) : undefined
        }
        size="lg"
        onClose={() =>
          setSelectedFinding(null)
        }
      >
        {selectedFinding && (
          <div className="security-page__detail">

            {/* ---------------------------------------------
                Summary
                --------------------------------------------- */}

            <div className="security-page__detail-summary">
              <div>
                <span>
                  Risk
                </span>

                <strong>
                  {formatScore(
                    selectedFinding.riskScore,
                  )}
                </strong>
              </div>

              <div>
                <span>
                  CVSS
                </span>

                <strong>
                  {formatScore(
                    selectedFinding.cvssScore,
                  )}
                </strong>
              </div>

              <div>
                <span>
                  Last Seen
                </span>

                <strong>
                  {formatSecurityTimestamp(
                    selectedFinding.lastSeenAt ??
                      selectedFinding.firstSeenAt,
                  )}
                </strong>
              </div>
            </div>


            {/* ---------------------------------------------
                Finding Identity
                --------------------------------------------- */}

            <div className="detail-drawer__section">
              <h3 className="detail-drawer__section-title">
                Finding Identity
              </h3>

              <div className="security-page__identity">
                <div className="security-page__identity-icon">
                  <ShieldAlert
                    size={19}
                    strokeWidth={1.8}
                    aria-hidden="true"
                  />
                </div>

                <div>
                  <span>
                    {securityFindingCategoryLabel(
                      selectedFinding.category,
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
                    securityStateStatus(
                      selectedFinding.state,
                    )
                  }
                  label={
                    securityFindingStateLabel(
                      selectedFinding.state,
                    )
                  }
                  size="sm"
                />
              </div>
            </div>


            {/* ---------------------------------------------
                Finding Properties
                --------------------------------------------- */}

            <div className="detail-drawer__section">
              <h3 className="detail-drawer__section-title">
                Finding Properties
              </h3>

              <div className="detail-drawer__field">
                <span className="detail-drawer__field-label">
                  Finding ID
                </span>

                <span className="detail-drawer__field-value monospace">
                  {selectedFinding.id}
                </span>
              </div>

              <div className="detail-drawer__field">
                <span className="detail-drawer__field-label">
                  Category
                </span>

                <span className="detail-drawer__field-value">
                  {securityFindingCategoryLabel(
                    selectedFinding.category,
                  )}
                </span>
              </div>

              <div className="detail-drawer__field">
                <span className="detail-drawer__field-label">
                  Severity
                </span>

                <span className="detail-drawer__field-value">
                  {securityFindingSeverityLabel(
                    selectedFinding.severity,
                  )}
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
                  Source Finding ID
                </span>

                <span className="detail-drawer__field-value monospace">
                  {selectedFinding.sourceFindingId ??
                    "--"}
                </span>
              </div>

              <div className="detail-drawer__field">
                <span className="detail-drawer__field-label">
                  Detector
                </span>

                <span className="detail-drawer__field-value">
                  {selectedFinding.detector ??
                    "--"}
                </span>
              </div>

              <div className="detail-drawer__field">
                <span className="detail-drawer__field-label">
                  Rule ID
                </span>

                <span className="detail-drawer__field-value monospace">
                  {selectedFinding.ruleId ??
                    "--"}
                </span>
              </div>

              <div className="detail-drawer__field">
                <span className="detail-drawer__field-label">
                  Policy ID
                </span>

                <span className="detail-drawer__field-value monospace">
                  {selectedFinding.policyId ??
                    "--"}
                </span>
              </div>
            </div>


            {/* ---------------------------------------------
                Asset
                --------------------------------------------- */}

            <div className="detail-drawer__section">
              <h3 className="detail-drawer__section-title">
                Asset
              </h3>

              <div className="detail-drawer__field">
                <span className="detail-drawer__field-label">
                  Name
                </span>

                <span className="detail-drawer__field-value">
                  {selectedFinding.asset?.name ??
                    "--"}
                </span>
              </div>

              <div className="detail-drawer__field">
                <span className="detail-drawer__field-label">
                  Asset ID
                </span>

                <span className="detail-drawer__field-value monospace">
                  {selectedFinding.asset?.id ??
                    "--"}
                </span>
              </div>

              <div className="detail-drawer__field">
                <span className="detail-drawer__field-label">
                  Type
                </span>

                <span className="detail-drawer__field-value">
                  {securityAssetTypeLabel(
                    selectedFinding.asset?.type,
                  )}
                </span>
              </div>

              <div className="detail-drawer__field">
                <span className="detail-drawer__field-label">
                  Environment
                </span>

                <span className="detail-drawer__field-value">
                  {selectedFinding.asset?.environment ??
                    "--"}
                </span>
              </div>

              <div className="detail-drawer__field">
                <span className="detail-drawer__field-label">
                  Provider
                </span>

                <span className="detail-drawer__field-value">
                  {selectedFinding.asset?.provider ??
                    "--"}
                </span>
              </div>

              <div className="detail-drawer__field">
                <span className="detail-drawer__field-label">
                  Region
                </span>

                <span className="detail-drawer__field-value">
                  {selectedFinding.asset?.region ??
                    "--"}
                </span>
              </div>
            </div>


            {/* ---------------------------------------------
                Owner
                --------------------------------------------- */}

            <div className="detail-drawer__section">
              <h3 className="detail-drawer__section-title">
                Ownership
              </h3>

              <div className="detail-drawer__field">
                <span className="detail-drawer__field-label">
                  Owner
                </span>

                <span className="detail-drawer__field-value">
                  {selectedFinding.owner?.displayName ??
                    selectedFinding.owner?.email ??
                    "--"}
                </span>
              </div>

              <div className="detail-drawer__field">
                <span className="detail-drawer__field-label">
                  Team
                </span>

                <span className="detail-drawer__field-value">
                  {selectedFinding.owner?.team ??
                    "--"}
                </span>
              </div>

              <div className="detail-drawer__field">
                <span className="detail-drawer__field-label">
                  Ticket
                </span>

                <span className="detail-drawer__field-value monospace">
                  {selectedFinding.ticketId ??
                    "--"}
                </span>
              </div>

              <div className="detail-drawer__field">
                <span className="detail-drawer__field-label">
                  Incident
                </span>

                <span className="detail-drawer__field-value monospace">
                  {selectedFinding.incidentId ??
                    "--"}
                </span>
              </div>
            </div>


            {/* ---------------------------------------------
                Exposure
                --------------------------------------------- */}

            <div className="detail-drawer__section">
              <h3 className="detail-drawer__section-title">
                Exposure and Exploitability
              </h3>

              <div className="security-page__detail-posture">
                <div>
                  <span>
                    Exploitability
                  </span>

                  <StatusBadge
                    status={
                      securityExploitabilityStatus(
                        selectedFinding.exploitability,
                      )
                    }
                    label={
                      securityExploitabilityLabel(
                        selectedFinding.exploitability,
                      )
                    }
                    size="sm"
                  />
                </div>

                <div>
                  <span>
                    Known Exploited
                  </span>

                  <strong>
                    {booleanLabel(
                      selectedFinding.knownExploited,
                    )}
                  </strong>
                </div>

                <div>
                  <span>
                    Public Exploit
                  </span>

                  <strong>
                    {booleanLabel(
                      selectedFinding.publicExploitAvailable,
                    )}
                  </strong>
                </div>

                <div>
                  <span>
                    Reachable
                  </span>

                  <strong>
                    {booleanLabel(
                      selectedFinding.reachable,
                    )}
                  </strong>
                </div>

                <div>
                  <span>
                    Internet Exposed
                  </span>

                  <strong>
                    {booleanLabel(
                      selectedFinding.internetExposed ??
                        selectedFinding.asset?.internetExposed,
                    )}
                  </strong>
                </div>

                <div>
                  <span>
                    Privileged Asset
                  </span>

                  <strong>
                    {booleanLabel(
                      selectedFinding.privilegedAsset,
                    )}
                  </strong>
                </div>
              </div>
            </div>


            {/* ---------------------------------------------
                Software
                --------------------------------------------- */}

            {(selectedFinding.affectedPackage ||
              selectedFinding.affectedVersion ||
              selectedFinding.fixedVersion) && (
              <div className="detail-drawer__section">
                <h3 className="detail-drawer__section-title">
                  Affected Software
                </h3>

                <div className="detail-drawer__field">
                  <span className="detail-drawer__field-label">
                    Package
                  </span>

                  <span className="detail-drawer__field-value monospace">
                    {selectedFinding.affectedPackage ??
                      "--"}
                  </span>
                </div>

                <div className="detail-drawer__field">
                  <span className="detail-drawer__field-label">
                    Affected Version
                  </span>

                  <span className="detail-drawer__field-value monospace">
                    {selectedFinding.affectedVersion ??
                      "--"}
                  </span>
                </div>

                <div className="detail-drawer__field">
                  <span className="detail-drawer__field-label">
                    Fixed Version
                  </span>

                  <span className="detail-drawer__field-value monospace">
                    {selectedFinding.fixedVersion ??
                      "--"}
                  </span>
                </div>
              </div>
            )}


            {/* ---------------------------------------------
                Identifiers
                --------------------------------------------- */}

            <div className="detail-drawer__section">
              <h3 className="detail-drawer__section-title">
                Identifiers
              </h3>

              {selectedFinding.identifiers?.length ? (
                <div className="security-page__identifiers">
                  {selectedFinding.identifiers.map(
                    (
                      identifier,
                      index,
                    ) => (
                      <div
                        key={`${identifier.type}:${identifier.value}:${index}`}
                      >
                        <span>
                          {identifier.type.toUpperCase()}
                        </span>

                        <strong>
                          {identifier.value}
                        </strong>
                      </div>
                    ),
                  )}
                </div>
              ) : (
                <span className="security-page__unknown">
                  No standardized identifiers were recorded.
                </span>
              )}
            </div>


            {/* ---------------------------------------------
                SLA / Timing
                --------------------------------------------- */}

            <div className="detail-drawer__section">
              <h3 className="detail-drawer__section-title">
                Remediation and Timing
              </h3>

              <div className="security-page__detail-posture">
                <div>
                  <span>
                    SLA
                  </span>

                  <StatusBadge
                    status={
                      securitySlaStatus(
                        selectedFinding.slaState,
                      )
                    }
                    label={
                      securitySlaLabel(
                        selectedFinding.slaState,
                      )
                    }
                    size="sm"
                  />
                </div>

                <div>
                  <span>
                    Due
                  </span>

                  <strong>
                    {formatSecurityTimestamp(
                      selectedFinding.dueAt,
                    )}
                  </strong>
                </div>

                <div>
                  <span>
                    First Seen
                  </span>

                  <strong>
                    {formatSecurityTimestamp(
                      selectedFinding.firstSeenAt,
                    )}
                  </strong>
                </div>

                <div>
                  <span>
                    Last Seen
                  </span>

                  <strong>
                    {formatSecurityTimestamp(
                      selectedFinding.lastSeenAt,
                    )}
                  </strong>
                </div>
              </div>
            </div>


            {/* ---------------------------------------------
                Remediation
                --------------------------------------------- */}

            {selectedFinding.remediation && (
              <div className="security-page__remediation">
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
                    {selectedFinding.remediation}
                  </span>
                </div>
              </div>
            )}


            {/* ---------------------------------------------
                Evidence
                --------------------------------------------- */}

            <div className="detail-drawer__section">
              <h3 className="detail-drawer__section-title">
                Evidence
              </h3>

              <div className="security-page__evidence-posture">
                <span>
                  Evidence State
                </span>

                <StatusBadge
                  status={
                    securityEvidenceStatus(
                      selectedFinding.evidenceState,
                    )
                  }
                  label={
                    securityEvidenceLabel(
                      selectedFinding.evidenceState,
                    )
                  }
                  size="sm"
                />
              </div>

              {selectedFinding.evidence?.length ? (
                <div className="security-page__evidence-list">
                  {selectedFinding.evidence.map(
                    (evidence) => (
                      <div
                        key={evidence.id}
                        className="security-page__evidence-item"
                      >
                        <FileWarning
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
                <span className="security-page__unknown">
                  No finding evidence is available.
                </span>
              )}
            </div>


            {/* ---------------------------------------------
                Correlation
                --------------------------------------------- */}

            <div className="detail-drawer__section">
              <h3 className="detail-drawer__section-title">
                Correlation
              </h3>

              <div className="detail-drawer__field">
                <span className="detail-drawer__field-label">
                  Correlation ID
                </span>

                <span className="detail-drawer__field-value monospace">
                  {selectedFinding.correlationId ??
                    "--"}
                </span>
              </div>
            </div>


            {/* ---------------------------------------------
                Metadata
                --------------------------------------------- */}

            {selectedFinding.metadata &&
              Object.keys(
                selectedFinding.metadata,
              ).length > 0 && (
              <div className="detail-drawer__section">
                <h3 className="detail-drawer__section-title">
                  Redacted Metadata
                </h3>

                {Object.entries(
                  selectedFinding.metadata,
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
                        {formatMetadataValue(
                          value,
                        )}
                      </span>
                    </div>
                  ),
                )}
              </div>
            )}


            {/* ---------------------------------------------
                Security Boundary
                --------------------------------------------- */}

            <div className="security-page__notice">
              <ShieldCheck
                size={17}
                strokeWidth={1.8}
                aria-hidden="true"
              />

              <div>
                <strong>
                  Finding state is evidence, not an authorization decision
                </strong>

                <span>
                  Security actions must use current server-side identity, asset, vulnerability, secret, policy, exception, and authorization state. Resolution should require authoritative remediation validation or rescan evidence rather than trusting client-side state or historical findings.
                </span>
              </div>
            </div>

          </div>
        )}
      </DetailDrawer>

    </ContentArea>
  );
}


export default SecurityPage;
