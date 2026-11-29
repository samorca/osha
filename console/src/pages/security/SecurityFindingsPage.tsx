import {
  AlertOctagon,
  Bug,
  Clock3,
  Cloud,
  Database,
  FileCheck2,
  FileWarning,
  KeyRound,
  Network,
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
  securityFindingStateLabel,
  securitySeverityStatus,
  securityStateStatus,
  securitySlaLabel,
  securitySlaStatus,
} from "@/features/security/findings/components/SecurityFindingExplorer";

import type {
  SecurityFindingCategory,
  SecurityFindingRecord,
  SecurityFindingSeverity,
} from "@/features/security/findings/components/SecurityFindingExplorer";

import "./SecurityFindingsPage.css";


/* =========================================================
   OSHA Console
   Security Findings
   ========================================================= */

/*
 * Finding data remains empty until vulnerability,
 * configuration, identity, secrets, cloud, application,
 * network, policy, asset, and detection APIs are connected.
 *
 * Visibility, suppression, acceptance, assignment, and
 * remediation state must be server-authorized.
 */
const SECURITY_FINDINGS:
  SecurityFindingRecord[] = [];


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
   SecurityFindingsPage
   ========================================================= */

export function SecurityFindingsPage() {
  const [
    selectedFinding,
    setSelectedFinding,
  ] = useState<SecurityFindingRecord | null>(
    null,
  );


  const summary =
    useMemo(() => {
      return SECURITY_FINDINGS.reduce(
        (
          result,
          finding,
        ) => {
          const severity =
            finding.severity ??
            "unknown";

          result.total += 1;

          result.severity[
            severity
          ] += 1;

          result.categories[
            finding.category
          ] += 1;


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
            finding.state ===
            "resolved"
          ) {
            result.resolved += 1;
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
            finding.publicExploitAvailable
          ) {
            result.publicExploit +=
              1;
          }


          if (
            finding.reachable
          ) {
            result.reachable += 1;
          }


          if (
            finding.internetExposed ||
            finding.asset?.internetExposed
          ) {
            result.internetExposed +=
              1;
          }


          if (
            finding.privilegedAsset
          ) {
            result.privileged += 1;
          }


          if (
            finding.slaState ===
            "overdue"
          ) {
            result.overdue += 1;
          }


          if (
            finding.slaState ===
            "due-soon"
          ) {
            result.dueSoon += 1;
          }


          if (
            finding.owner
          ) {
            result.assigned += 1;
          } else {
            result.unassigned +=
              1;
          }


          if (
            finding.evidenceState ===
            "verified"
          ) {
            result.verifiedEvidence +=
              1;
          }


          if (
            finding.evidenceState ===
              "unverified" ||
            finding.evidenceState ===
              "invalid"
          ) {
            result.evidenceAttention +=
              1;
          }


          if (
            finding.riskScore !==
              undefined &&
            finding.riskScore !==
              null &&
            Number.isFinite(
              finding.riskScore,
            )
          ) {
            result.riskScoreTotal +=
              finding.riskScore;

            result.riskScoreSamples +=
              1;
          }


          return result;
        },
        {
          total: 0,

          open: 0,

          resolved: 0,

          exploited: 0,

          knownExploited: 0,

          publicExploit: 0,

          reachable: 0,

          internetExposed: 0,

          privileged: 0,

          overdue: 0,

          dueSoon: 0,

          assigned: 0,

          unassigned: 0,

          verifiedEvidence: 0,

          evidenceAttention: 0,

          riskScoreTotal: 0,

          riskScoreSamples: 0,

          severity: {
            critical: 0,
            high: 0,
            medium: 0,
            low: 0,
            info: 0,
            unknown: 0,
          } satisfies Record<
            SecurityFindingSeverity,
            number
          >,

          categories: {
            vulnerability: 0,
            misconfiguration: 0,
            identity: 0,
            secret: 0,
            malware: 0,
            network: 0,
            "data-exposure": 0,
            policy: 0,
            container: 0,
            cloud: 0,
            application: 0,
            model: 0,
            other: 0,
          } satisfies Record<
            SecurityFindingCategory,
            number
          >,
        },
      );
    }, []);


  const averageRiskScore =
    summary.riskScoreSamples > 0
      ? summary.riskScoreTotal /
        summary.riskScoreSamples
      : null;


  return (
    <ContentArea
      size="wide"
      className="security-findings-page"
    >

      {/* ===================================================
          Header
          =================================================== */}

      <PageHeader
        eyebrow="Security"
        title="Findings"
        description="Investigate security findings across vulnerabilities, configuration, identities, secrets, applications, networks, cloud resources, data exposure, containers, models, and policy controls."
        status={
          <div className="security-findings-page__header-status">
            <StatusBadge
              status={
                summary.severity.critical >
                  0 ||
                summary.exploited > 0 ||
                summary.overdue > 0
                  ? "warning"
                  : SECURITY_FINDINGS.length >
                      0
                    ? "healthy"
                    : "unknown"
              }
              label={
                SECURITY_FINDINGS.length ===
                0
                  ? "Awaiting data"
                  : summary.severity.critical >
                        0 ||
                      summary.exploited >
                        0 ||
                      summary.overdue > 0
                    ? "Security attention"
                    : "Finding posture"
              }
              size="sm"
              showDot
            />

            <span>
              Findings{" "}
              {SECURITY_FINDINGS.length
                ? displayNumber(
                    summary.total,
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


      <SecurityNavigation />


      {/* ===================================================
          Summary
          =================================================== */}

      <ContentSection
        title="Finding Summary"
        description="Open risk, critical severity, active exploitation, and remediation SLA posture."
      >
        <ContentGrid columns={4}>
          <StatusCard
            title="Open Findings"
            value={
              SECURITY_FINDINGS.length
                ? summary.open
                : "--"
            }
            label="Open or actively investigated"
            icon={
              <FileWarning
                size={16}
                strokeWidth={1.8}
              />
            }
            status="unknown"
            statusLabel="No data"
          />

          <StatusCard
            title="Critical"
            value={
              SECURITY_FINDINGS.length
                ? summary.severity.critical
                : "--"
            }
            label="Critical severity findings"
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
            title="Exploited"
            value={
              SECURITY_FINDINGS.length
                ? summary.exploited
                : "--"
            }
            label="Active exploitation reported"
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
            title="Overdue"
            value={
              SECURITY_FINDINGS.length
                ? summary.overdue
                : "--"
            }
            label="Past remediation SLA"
            icon={
              <Clock3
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
        title="Finding Inventory"
        description="Search and filter severity, category, asset, exploitability, state, ownership, remediation SLA, evidence, identifiers, packages, policies, and detection sources."
      >
        <SecurityFindingExplorer
          findings={SECURITY_FINDINGS}
          onFindingSelect={
            setSelectedFinding
          }
        />
      </ContentSection>


      {/* ===================================================
          Severity / Category
          =================================================== */}

      <ContentSection>
        <ContentGrid columns={12}>
          <Card className="content-span-5">
            <CardHeader
              title="Severity Distribution"
              description="Findings by assigned severity."
              icon={
                <AlertOctagon
                  size={16}
                  strokeWidth={1.8}
                />
              }
            />

            <CardContent>
              <div className="security-findings-page__severity">
                <div>
                  <span>
                    Critical
                  </span>

                  <strong>
                    {SECURITY_FINDINGS.length
                      ? summary.severity.critical
                      : "--"}
                  </strong>
                </div>

                <div>
                  <span>
                    High
                  </span>

                  <strong>
                    {SECURITY_FINDINGS.length
                      ? summary.severity.high
                      : "--"}
                  </strong>
                </div>

                <div>
                  <span>
                    Medium
                  </span>

                  <strong>
                    {SECURITY_FINDINGS.length
                      ? summary.severity.medium
                      : "--"}
                  </strong>
                </div>

                <div>
                  <span>
                    Low / Info
                  </span>

                  <strong>
                    {SECURITY_FINDINGS.length
                      ? summary.severity.low +
                        summary.severity.info
                      : "--"}
                  </strong>
                </div>
              </div>
            </CardContent>
          </Card>


          <Card className="content-span-7">
            <CardHeader
              title="Finding Categories"
              description="Findings by security domain."
              icon={
                <ShieldAlert
                  size={16}
                  strokeWidth={1.8}
                />
              }
            />

            <CardContent>
              <div className="security-findings-page__categories">
                <div>
                  <Bug
                    size={15}
                    strokeWidth={1.8}
                    aria-hidden="true"
                  />

                  <span>
                    Vulnerabilities
                  </span>

                  <strong>
                    {SECURITY_FINDINGS.length
                      ? summary.categories.vulnerability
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
                    Misconfiguration
                  </span>

                  <strong>
                    {SECURITY_FINDINGS.length
                      ? summary.categories.misconfiguration
                      : "--"}
                  </strong>
                </div>

                <div>
                  <UserCheck
                    size={15}
                    strokeWidth={1.8}
                    aria-hidden="true"
                  />

                  <span>
                    Identity
                  </span>

                  <strong>
                    {SECURITY_FINDINGS.length
                      ? summary.categories.identity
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
                    Secrets
                  </span>

                  <strong>
                    {SECURITY_FINDINGS.length
                      ? summary.categories.secret
                      : "--"}
                  </strong>
                </div>

                <div>
                  <Cloud
                    size={15}
                    strokeWidth={1.8}
                    aria-hidden="true"
                  />

                  <span>
                    Cloud / Container
                  </span>

                  <strong>
                    {SECURITY_FINDINGS.length
                      ? summary.categories.cloud +
                        summary.categories.container
                      : "--"}
                  </strong>
                </div>

                <div>
                  <Network
                    size={15}
                    strokeWidth={1.8}
                    aria-hidden="true"
                  />

                  <span>
                    Network
                  </span>

                  <strong>
                    {SECURITY_FINDINGS.length
                      ? summary.categories.network
                      : "--"}
                  </strong>
                </div>

                <div>
                  <Database
                    size={15}
                    strokeWidth={1.8}
                    aria-hidden="true"
                  />

                  <span>
                    Data Exposure
                  </span>

                  <strong>
                    {SECURITY_FINDINGS.length
                      ? summary.categories[
                          "data-exposure"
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
                    Policy / Other
                  </span>

                  <strong>
                    {SECURITY_FINDINGS.length
                      ? summary.categories.policy +
                        summary.categories.other
                      : "--"}
                  </strong>
                </div>
              </div>
            </CardContent>
          </Card>
        </ContentGrid>
      </ContentSection>


      {/* ===================================================
          Exploitation / SLA
          =================================================== */}

      <ContentSection>
        <ContentGrid columns={12}>
          <Card className="content-span-6">
            <CardHeader
              title="Exposure and Exploitability"
              description="Known exploitation, public exploits, reachability, and exposed assets."
              icon={
                <Bug
                  size={16}
                  strokeWidth={1.8}
                />
              }
            />

            <CardContent>
              <div className="security-findings-page__risk">
                <div>
                  <AlertOctagon
                    size={15}
                    strokeWidth={1.8}
                    aria-hidden="true"
                  />

                  <span>
                    Known Exploited
                  </span>

                  <strong>
                    {SECURITY_FINDINGS.length
                      ? summary.knownExploited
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
                    Public Exploit
                  </span>

                  <strong>
                    {SECURITY_FINDINGS.length
                      ? summary.publicExploit
                      : "--"}
                  </strong>
                </div>

                <div>
                  <Network
                    size={15}
                    strokeWidth={1.8}
                    aria-hidden="true"
                  />

                  <span>
                    Reachable
                  </span>

                  <strong>
                    {SECURITY_FINDINGS.length
                      ? summary.reachable
                      : "--"}
                  </strong>
                </div>

                <div>
                  <Cloud
                    size={15}
                    strokeWidth={1.8}
                    aria-hidden="true"
                  />

                  <span>
                    Internet Exposed
                  </span>

                  <strong>
                    {SECURITY_FINDINGS.length
                      ? summary.internetExposed
                      : "--"}
                  </strong>
                </div>

                <div>
                  <UserCheck
                    size={15}
                    strokeWidth={1.8}
                    aria-hidden="true"
                  />

                  <span>
                    Privileged Assets
                  </span>

                  <strong>
                    {SECURITY_FINDINGS.length
                      ? summary.privileged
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
                    Average Risk
                  </span>

                  <strong>
                    {formatScore(
                      averageRiskScore,
                    )}
                  </strong>
                </div>
              </div>
            </CardContent>
          </Card>


          <Card className="content-span-6">
            <CardHeader
              title="Remediation SLA"
              description="Due-date, assignment, and evidence posture."
              icon={
                <Clock3
                  size={16}
                  strokeWidth={1.8}
                />
              }
            />

            <CardContent>
              <div className="security-findings-page__sla">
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
                      ? summary.overdue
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
                    Due Soon
                  </span>

                  <strong>
                    {SECURITY_FINDINGS.length
                      ? summary.dueSoon
                      : "--"}
                  </strong>
                </div>

                <div>
                  <UserCheck
                    size={15}
                    strokeWidth={1.8}
                    aria-hidden="true"
                  />

                  <span>
                    Assigned
                  </span>

                  <strong>
                    {SECURITY_FINDINGS.length
                      ? summary.assigned
                      : "--"}
                  </strong>
                </div>

                <div>
                  <FileWarning
                    size={15}
                    strokeWidth={1.8}
                    aria-hidden="true"
                  />

                  <span>
                    Unassigned
                  </span>

                  <strong>
                    {SECURITY_FINDINGS.length
                      ? summary.unassigned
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
                    Verified Evidence
                  </span>

                  <strong>
                    {SECURITY_FINDINGS.length
                      ? summary.verifiedEvidence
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
                    Evidence Attention
                  </span>

                  <strong>
                    {SECURITY_FINDINGS.length
                      ? summary.evidenceAttention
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
        title="Finding Administration Activity"
        description="Recent assignments, severity changes, suppressions, risk acceptance, remediation, evidence updates, ticket correlation, and resolution validation."
      >
        <EmptyState
          title="No finding administration activity"
          description="Finding administration events will appear here when security and audit event streams are connected."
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
          <div className="security-findings-page__detail">

            {/* ---------------------------------------------
                Summary
                --------------------------------------------- */}

            <div className="security-findings-page__detail-summary">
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
                  State
                </span>

                <strong>
                  {securityFindingStateLabel(
                    selectedFinding.state,
                  )}
                </strong>
              </div>
            </div>


            {/* ---------------------------------------------
                Identity
                --------------------------------------------- */}

            <div className="detail-drawer__section">
              <h3 className="detail-drawer__section-title">
                Finding Identity
              </h3>

              <div className="security-findings-page__identity">
                <div className="security-findings-page__identity-icon">
                  <FileWarning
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
                Detection
                --------------------------------------------- */}

            <div className="detail-drawer__section">
              <h3 className="detail-drawer__section-title">
                Detection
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
                Affected Asset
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
                Exposure
                --------------------------------------------- */}

            <div className="detail-drawer__section">
              <h3 className="detail-drawer__section-title">
                Exposure
              </h3>

              <div className="security-findings-page__detail-posture">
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
                <div className="security-findings-page__identifiers">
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
                <span className="security-findings-page__unknown">
                  No standardized identifiers were recorded.
                </span>
              )}
            </div>


            {/* ---------------------------------------------
                Ownership
                --------------------------------------------- */}

            <div className="detail-drawer__section">
              <h3 className="detail-drawer__section-title">
                Ownership and Correlation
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
                Remediation SLA
                --------------------------------------------- */}

            <div className="detail-drawer__section">
              <h3 className="detail-drawer__section-title">
                Remediation SLA
              </h3>

              <div className="security-findings-page__detail-posture">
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

                <div>
                  <span>
                    Resolved
                  </span>

                  <strong>
                    {formatSecurityTimestamp(
                      selectedFinding.resolvedAt,
                    )}
                  </strong>
                </div>
              </div>
            </div>


            {/* ---------------------------------------------
                Remediation
                --------------------------------------------- */}

            {selectedFinding.remediation && (
              <div className="security-findings-page__remediation">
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

              <div className="security-findings-page__evidence-state">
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
                <div className="security-findings-page__evidence-list">
                  {selectedFinding.evidence.map(
                    (evidence) => (
                      <div
                        key={evidence.id}
                        className="security-findings-page__evidence-item"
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
                <span className="security-findings-page__unknown">
                  No evidence references were recorded.
                </span>
              )}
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
                Boundary
                --------------------------------------------- */}

            <div className="security-findings-page__notice">
              <ShieldCheck
                size={17}
                strokeWidth={1.8}
                aria-hidden="true"
              />

              <div>
                <strong>
                  Finding resolution requires authoritative validation
                </strong>

                <span>
                  A finding should only transition to resolved after the authoritative security service confirms remediation or receives verified rescan evidence. Client-side state, ticket closure, risk acceptance, suppression, or a historical clean result must not independently prove the exposure no longer exists.
                </span>
              </div>
            </div>

          </div>
        )}
      </DetailDrawer>

    </ContentArea>
  );
}


export default SecurityFindingsPage;
