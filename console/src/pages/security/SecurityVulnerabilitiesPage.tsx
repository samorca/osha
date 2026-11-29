import {
  AlertOctagon,
  Bug,
  CheckCircle2,
  Clock3,
  Code2,
  Globe2,
  PackageCheck,
  PackageX,
  RefreshCw,
  Server,
  ShieldAlert,
  ShieldCheck,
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
import StatusBadge from "@/components/ui/StatusBadge";

import StatusCard from "@/features/dashboard/components/StatusCard";

import SecurityNavigation from "@/features/security/components/SecurityNavigation";

import VulnerabilityPanel from "@/features/security/vulnerabilities/components/VulnerabilityPanel";

import type {
  VulnerabilityAsset,
  VulnerabilityExceptionState,
  VulnerabilityExploitability,
  VulnerabilityPatchState,
  VulnerabilityRecord,
  VulnerabilitySeverity,
  VulnerabilitySlaState,
  VulnerabilityState,
  VulnerabilitySummary,
} from "@/features/security/vulnerabilities/components/VulnerabilityPanel";

import type {
  OperationalStatus,
} from "@/components/ui/StatusBadge";

import "./SecurityVulnerabilitiesPage.css";


/* =========================================================
   OSHA Console
   Security Vulnerabilities
   ========================================================= */

/*
 * Vulnerability posture remains empty until vulnerability
 * scanners, package/image inventories, asset management,
 * exploit intelligence, patch management, and remediation
 * services are connected.
 *
 * Vulnerability resolution must be confirmed by an
 * authoritative rescan or equivalent server-side evidence.
 */
const VULNERABILITIES:
  VulnerabilitySummary | undefined =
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


function severityLabel(
  value?: VulnerabilitySeverity,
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
    default:
      return "Unknown";
  }
}


function severityStatus(
  value?: VulnerabilitySeverity,
): OperationalStatus {
  switch (value) {
    case "critical":
    case "high":
      return "critical";
    case "medium":
      return "warning";
    case "low":
    case "info":
      return "info";
    default:
      return "unknown";
  }
}


function stateLabel(
  value?: VulnerabilityState,
): string {
  switch (value) {
    case "open":
      return "Open";
    case "triaged":
      return "Triaged";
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


function stateStatus(
  value?: VulnerabilityState,
): OperationalStatus {
  switch (value) {
    case "resolved":
      return "healthy";
    case "triaged":
    case "in-progress":
      return "warning";
    case "open":
      return "critical";
    case "accepted":
    case "suppressed":
    case "false-positive":
      return "info";
    default:
      return "unknown";
  }
}


function exploitabilityLabel(
  value?: VulnerabilityExploitability,
): string {
  switch (value) {
    case "exploited":
      return "Exploited";
    case "likely":
      return "Likely";
    case "possible":
      return "Possible";
    case "unlikely":
      return "Unlikely";
    case "not-applicable":
      return "N/A";
    default:
      return "Unknown";
  }
}


function exploitabilityStatus(
  value?: VulnerabilityExploitability,
): OperationalStatus {
  switch (value) {
    case "exploited":
      return "critical";
    case "likely":
      return "warning";
    case "possible":
    case "unlikely":
    case "not-applicable":
      return "info";
    default:
      return "unknown";
  }
}


function patchLabel(
  value?: VulnerabilityPatchState,
): string {
  switch (value) {
    case "available":
      return "Available";
    case "not-available":
      return "Unavailable";
    case "scheduled":
      return "Scheduled";
    case "in-progress":
      return "In Progress";
    case "patched":
      return "Patched";
    case "mitigated":
      return "Mitigated";
    case "not-applicable":
      return "N/A";
    default:
      return "Unknown";
  }
}


function patchStatus(
  value?: VulnerabilityPatchState,
): OperationalStatus {
  switch (value) {
    case "patched":
    case "mitigated":
      return "healthy";
    case "available":
    case "scheduled":
    case "in-progress":
      return "warning";
    case "not-available":
      return "critical";
    case "not-applicable":
      return "info";
    default:
      return "unknown";
  }
}


function slaLabel(
  value?: VulnerabilitySlaState,
): string {
  switch (value) {
    case "within-sla":
      return "Within SLA";
    case "due-soon":
      return "Due Soon";
    case "overdue":
      return "Overdue";
    case "not-applicable":
      return "N/A";
    default:
      return "Unknown";
  }
}


function slaStatus(
  value?: VulnerabilitySlaState,
): OperationalStatus {
  switch (value) {
    case "within-sla":
      return "healthy";
    case "due-soon":
      return "warning";
    case "overdue":
      return "critical";
    case "not-applicable":
      return "info";
    default:
      return "unknown";
  }
}


function exceptionLabel(
  value?: VulnerabilityExceptionState,
): string {
  switch (value) {
    case "none":
      return "None";
    case "requested":
      return "Requested";
    case "approved":
      return "Approved";
    case "expired":
      return "Expired";
    case "rejected":
      return "Rejected";
    default:
      return "Unknown";
  }
}


function exceptionStatus(
  value?: VulnerabilityExceptionState,
): OperationalStatus {
  switch (value) {
    case "none":
      return "healthy";
    case "requested":
      return "warning";
    case "approved":
      return "info";
    case "expired":
    case "rejected":
      return "critical";
    default:
      return "unknown";
  }
}


function assetName(
  asset?: VulnerabilityAsset,
): string {
  return (
    asset?.name ??
    asset?.id ??
    "Unknown asset"
  );
}


function ownerName(
  vulnerability: VulnerabilityRecord,
): string {
  return (
    vulnerability.owner?.displayName ??
    vulnerability.owner?.team ??
    vulnerability.owner?.email ??
    "Unassigned"
  );
}


/* =========================================================
   Page
   ========================================================= */

export function SecurityVulnerabilitiesPage() {
  const records =
    VULNERABILITIES?.vulnerabilities ??
    [];

  const [
    selectedVulnerability,
    setSelectedVulnerability,
  ] = useState<VulnerabilityRecord | null>(
    null,
  );


  const summary =
    useMemo(() => {
      return records.reduce(
        (
          result,
          vulnerability,
        ) => {
          const severity =
            vulnerability.severity ??
            "unknown";

          result.total += 1;

          result.severity[
            severity
          ] += 1;


          if (
            vulnerability.state ===
              "open" ||
            vulnerability.state ===
              "triaged" ||
            vulnerability.state ===
              "in-progress"
          ) {
            result.open += 1;
          }


          if (
            vulnerability.state ===
            "resolved"
          ) {
            result.resolved += 1;
          }


          if (
            vulnerability.exploitability ===
            "exploited"
          ) {
            result.exploited += 1;
          }


          if (
            vulnerability.knownExploited
          ) {
            result.knownExploited +=
              1;
          }


          if (
            vulnerability.publicExploitAvailable
          ) {
            result.publicExploit +=
              1;
          }


          if (
            vulnerability.reachable
          ) {
            result.reachable += 1;
          }


          if (
            vulnerability.internetExposed
          ) {
            result.internetExposed +=
              1;
          }


          if (
            vulnerability.patchState ===
            "available"
          ) {
            result.patchAvailable +=
              1;
          }


          if (
            vulnerability.patchState ===
              "patched" ||
            vulnerability.patchState ===
              "mitigated"
          ) {
            result.remediated += 1;
          } else {
            result.unpatched += 1;
          }


          if (
            vulnerability.slaState ===
            "overdue"
          ) {
            result.overdue += 1;
          }


          if (
            vulnerability.slaState ===
            "due-soon"
          ) {
            result.dueSoon += 1;
          }


          if (
            vulnerability.exceptionState &&
            vulnerability.exceptionState !==
              "none"
          ) {
            result.exceptions += 1;
          }


          for (
            const asset of
            vulnerability.assets ??
            []
          ) {
            result.assets += 1;

            if (
              asset.criticality ===
                "critical" ||
              asset.criticality ===
                "high"
            ) {
              result.criticalAssets +=
                1;
            }

            if (
              asset.internetExposed
            ) {
              result.exposedAssets +=
                1;
            }

            if (
              asset.privileged
            ) {
              result.privilegedAssets +=
                1;
            }
          }


          if (
            vulnerability.cvssScore !==
              undefined &&
            vulnerability.cvssScore !==
              null &&
            Number.isFinite(
              vulnerability.cvssScore,
            )
          ) {
            result.cvssTotal +=
              vulnerability.cvssScore;

            result.cvssSamples +=
              1;
          }


          if (
            vulnerability.riskScore !==
              undefined &&
            vulnerability.riskScore !==
              null &&
            Number.isFinite(
              vulnerability.riskScore,
            )
          ) {
            result.riskTotal +=
              vulnerability.riskScore;

            result.riskSamples +=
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
          patchAvailable: 0,
          remediated: 0,
          unpatched: 0,
          overdue: 0,
          dueSoon: 0,
          exceptions: 0,
          assets: 0,
          criticalAssets: 0,
          exposedAssets: 0,
          privilegedAssets: 0,
          cvssTotal: 0,
          cvssSamples: 0,
          riskTotal: 0,
          riskSamples: 0,

          severity: {
            critical: 0,
            high: 0,
            medium: 0,
            low: 0,
            info: 0,
            unknown: 0,
          } satisfies Record<
            VulnerabilitySeverity,
            number
          >,
        },
      );
    }, [records]);


  const averageCvss =
    summary.cvssSamples > 0
      ? summary.cvssTotal /
        summary.cvssSamples
      : null;


  const averageRisk =
    summary.riskSamples > 0
      ? summary.riskTotal /
        summary.riskSamples
      : null;


  return (
    <ContentArea
      size="wide"
      className="security-vulnerabilities-page"
    >

      {/* ===================================================
          Header
          =================================================== */}

      <PageHeader
        eyebrow="Security"
        title="Vulnerabilities"
        description="Prioritize software and infrastructure vulnerabilities using severity, exploit intelligence, known exploitation, reachability, internet exposure, asset criticality, patch availability, remediation SLA, and exception state."
        status={
          <div className="security-vulnerabilities-page__header-status">
            <StatusBadge
              status={
                summary.severity.critical >
                  0 ||
                summary.knownExploited >
                  0 ||
                summary.overdue > 0
                  ? "warning"
                  : VULNERABILITIES
                    ? "healthy"
                    : "unknown"
              }
              label={
                !VULNERABILITIES
                  ? "Awaiting data"
                  : summary.severity.critical >
                        0 ||
                      summary.knownExploited >
                        0 ||
                      summary.overdue > 0
                    ? "Vulnerability attention"
                    : "Vulnerability posture"
              }
              size="sm"
              showDot
            />

            <span>
              Last scan{" "}
              {formatTimestamp(
                VULNERABILITIES?.lastScanAt,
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
          Summary Cards
          =================================================== */}

      <ContentSection
        title="Vulnerability Summary"
        description="Critical exposure, known exploitation, unpatched vulnerabilities, and overdue remediation."
      >
        <ContentGrid columns={4}>
          <StatusCard
            title="Critical"
            value={
              VULNERABILITIES
                ? displayNumber(
                    VULNERABILITIES.criticalVulnerabilities ??
                      summary.severity.critical,
                  )
                : "--"
            }
            label="Critical vulnerabilities"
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
                    VULNERABILITIES.knownExploited ??
                      summary.knownExploited,
                  )
                : "--"
            }
            label="Known exploitation reported"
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
            title="Unpatched"
            value={
              VULNERABILITIES
                ? displayNumber(
                    VULNERABILITIES.unpatched ??
                      summary.unpatched,
                  )
                : "--"
            }
            label="Not patched or mitigated"
            icon={
              <PackageX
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
              VULNERABILITIES
                ? displayNumber(
                    VULNERABILITIES.overdue ??
                      summary.overdue,
                  )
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
          Primary Panel
          =================================================== */}

      <ContentSection
        title="Vulnerability Inventory"
        description="Inspect vulnerability identifiers, affected packages, exposure, exploitability, patch state, ownership, remediation SLA, and exceptions."
      >
        <VulnerabilityPanel
          vulnerabilities={
            VULNERABILITIES
          }
          onVulnerabilitySelect={
            setSelectedVulnerability
          }
        />
      </ContentSection>


      {/* ===================================================
          Severity / Risk
          =================================================== */}

      <ContentSection>
        <ContentGrid columns={12}>
          <Card className="content-span-6">
            <CardHeader
              title="Severity Distribution"
              description="Vulnerabilities by assigned severity."
              icon={
                <AlertOctagon
                  size={16}
                  strokeWidth={1.8}
                />
              }
            />

            <CardContent>
              <div className="security-vulnerabilities-page__severity">
                <div>
                  <span>
                    Critical
                  </span>

                  <strong>
                    {VULNERABILITIES
                      ? displayNumber(
                          VULNERABILITIES.criticalVulnerabilities ??
                            summary.severity.critical,
                        )
                      : "--"}
                  </strong>
                </div>

                <div>
                  <span>
                    High
                  </span>

                  <strong>
                    {VULNERABILITIES
                      ? displayNumber(
                          VULNERABILITIES.highVulnerabilities ??
                            summary.severity.high,
                        )
                      : "--"}
                  </strong>
                </div>

                <div>
                  <span>
                    Medium
                  </span>

                  <strong>
                    {VULNERABILITIES
                      ? displayNumber(
                          VULNERABILITIES.mediumVulnerabilities ??
                            summary.severity.medium,
                        )
                      : "--"}
                  </strong>
                </div>

                <div>
                  <span>
                    Low
                  </span>

                  <strong>
                    {VULNERABILITIES
                      ? displayNumber(
                          VULNERABILITIES.lowVulnerabilities ??
                            summary.severity.low,
                        )
                      : "--"}
                  </strong>
                </div>
              </div>
            </CardContent>
          </Card>


          <Card className="content-span-6">
            <CardHeader
              title="Risk Scoring"
              description="Base vulnerability severity and environment-specific risk."
              icon={
                <ShieldAlert
                  size={16}
                  strokeWidth={1.8}
                />
              }
            />

            <CardContent>
              <div className="security-vulnerabilities-page__scoring">
                <div>
                  <span>
                    Average CVSS
                  </span>

                  <strong>
                    {VULNERABILITIES
                      ? formatScore(
                          VULNERABILITIES.averageCvss ??
                            averageCvss,
                        )
                      : "--"}
                  </strong>
                </div>

                <div>
                  <span>
                    Average Risk
                  </span>

                  <strong>
                    {VULNERABILITIES
                      ? formatScore(
                          VULNERABILITIES.averageRisk ??
                            averageRisk,
                        )
                      : "--"}
                  </strong>
                </div>

                <div>
                  <span>
                    Open
                  </span>

                  <strong>
                    {VULNERABILITIES
                      ? summary.open
                      : "--"}
                  </strong>
                </div>

                <div>
                  <span>
                    Resolved
                  </span>

                  <strong>
                    {VULNERABILITIES
                      ? summary.resolved
                      : "--"}
                  </strong>
                </div>
              </div>
            </CardContent>
          </Card>
        </ContentGrid>
      </ContentSection>


      {/* ===================================================
          Attack Surface
          =================================================== */}

      <ContentSection>
        <Card>
          <CardHeader
            title="Attack Surface"
            description="Exploitation, reachability, internet exposure, and affected critical assets."
            icon={
              <Globe2
                size={16}
                strokeWidth={1.8}
              />
            }
          />

          <CardContent>
            <div className="security-vulnerabilities-page__attack-surface">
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
                  {VULNERABILITIES
                    ? displayNumber(
                        VULNERABILITIES.knownExploited ??
                          summary.knownExploited,
                      )
                    : "--"}
                </strong>
              </div>

              <div>
                <Code2
                  size={15}
                  strokeWidth={1.8}
                  aria-hidden="true"
                />

                <span>
                  Public Exploit
                </span>

                <strong>
                  {VULNERABILITIES
                    ? displayNumber(
                        VULNERABILITIES.publicExploitAvailable ??
                          summary.publicExploit,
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
                  Reachable
                </span>

                <strong>
                  {VULNERABILITIES
                    ? displayNumber(
                        VULNERABILITIES.reachable ??
                          summary.reachable,
                      )
                    : "--"}
                </strong>
              </div>

              <div>
                <Globe2
                  size={15}
                  strokeWidth={1.8}
                  aria-hidden="true"
                />

                <span>
                  Internet Exposed
                </span>

                <strong>
                  {VULNERABILITIES
                    ? displayNumber(
                        VULNERABILITIES.internetExposed ??
                          summary.internetExposed,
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
                  Affected Assets
                </span>

                <strong>
                  {VULNERABILITIES
                    ? displayNumber(
                        VULNERABILITIES.affectedAssets ??
                          summary.assets,
                      )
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
                  Critical Assets
                </span>

                <strong>
                  {VULNERABILITIES
                    ? displayNumber(
                        VULNERABILITIES.criticalAssetsAffected ??
                          summary.criticalAssets,
                      )
                    : "--"}
                </strong>
              </div>
            </div>
          </CardContent>
        </Card>
      </ContentSection>


      {/* ===================================================
          Remediation / Exceptions
          =================================================== */}

      <ContentSection>
        <ContentGrid columns={12}>
          <Card className="content-span-7">
            <CardHeader
              title="Patch and Remediation"
              description="Fix availability and remediation progress."
              icon={
                <Wrench
                  size={16}
                  strokeWidth={1.8}
                />
              }
            />

            <CardContent>
              <div className="security-vulnerabilities-page__remediation">
                <div>
                  <PackageCheck
                    size={15}
                    strokeWidth={1.8}
                    aria-hidden="true"
                  />

                  <span>
                    Patch Available
                  </span>

                  <strong>
                    {VULNERABILITIES
                      ? displayNumber(
                          VULNERABILITIES.patchAvailable ??
                            summary.patchAvailable,
                        )
                      : "--"}
                  </strong>
                </div>

                <div>
                  <PackageX
                    size={15}
                    strokeWidth={1.8}
                    aria-hidden="true"
                  />

                  <span>
                    Unpatched
                  </span>

                  <strong>
                    {VULNERABILITIES
                      ? displayNumber(
                          VULNERABILITIES.unpatched ??
                            summary.unpatched,
                        )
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
                    Patched / Mitigated
                  </span>

                  <strong>
                    {VULNERABILITIES
                      ? summary.remediated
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
                    Due Soon
                  </span>

                  <strong>
                    {VULNERABILITIES
                      ? summary.dueSoon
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
                    Overdue
                  </span>

                  <strong>
                    {VULNERABILITIES
                      ? displayNumber(
                          VULNERABILITIES.overdue ??
                            summary.overdue,
                        )
                      : "--"}
                  </strong>
                </div>

                <div>
                  <RefreshCw
                    size={15}
                    strokeWidth={1.8}
                    aria-hidden="true"
                  />

                  <span>
                    Last Scan
                  </span>

                  <strong>
                    {formatTimestamp(
                      VULNERABILITIES?.lastScanAt,
                    )}
                  </strong>
                </div>
              </div>
            </CardContent>
          </Card>


          <Card className="content-span-5">
            <CardHeader
              title="Exceptions"
              description="Risk exceptions and compensating remediation posture."
              icon={
                <ShieldAlert
                  size={16}
                  strokeWidth={1.8}
                />
              }
            />

            <CardContent>
              <div className="security-vulnerabilities-page__exceptions">
                <div>
                  <span>
                    Exceptions
                  </span>

                  <strong>
                    {VULNERABILITIES
                      ? displayNumber(
                          VULNERABILITIES.exceptions ??
                            summary.exceptions,
                        )
                      : "--"}
                  </strong>
                </div>

                <div>
                  <span>
                    Exposed Assets
                  </span>

                  <strong>
                    {VULNERABILITIES
                      ? summary.exposedAssets
                      : "--"}
                  </strong>
                </div>

                <div>
                  <span>
                    Privileged Assets
                  </span>

                  <strong>
                    {VULNERABILITIES
                      ? summary.privilegedAssets
                      : "--"}
                  </strong>
                </div>

                <div>
                  <span>
                    Exploited
                  </span>

                  <strong>
                    {VULNERABILITIES
                      ? summary.exploited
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
        title="Vulnerability Administration Activity"
        description="Recent scanner results, severity changes, exploit-intelligence updates, remediation assignments, patch activity, exceptions, and rescan validation."
      >
        <EmptyState
          title="No vulnerability administration activity"
          description="Vulnerability administration events will appear here when vulnerability and audit event streams are connected."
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
          selectedVulnerability !==
          null
        }
        title={
          selectedVulnerability?.title ??
          "Vulnerability"
        }
        description={
          selectedVulnerability?.description
        }
        eyebrow={
          selectedVulnerability
            ? `${
                selectedVulnerability.identifiers?.find(
                  (identifier) =>
                    identifier.type ===
                    "cve",
                )?.value ??
                selectedVulnerability.id
              }`
            : "Vulnerability"
        }
        status={
          selectedVulnerability ? (
            <StatusBadge
              status={
                selectedVulnerability.status ??
                severityStatus(
                  selectedVulnerability.severity,
                )
              }
              label={
                severityLabel(
                  selectedVulnerability.severity,
                )
              }
              size="sm"
              showDot
            />
          ) : undefined
        }
        size="lg"
        onClose={() =>
          setSelectedVulnerability(
            null,
          )
        }
      >
        {selectedVulnerability && (
          <div className="security-vulnerabilities-page__detail">

            {/* ---------------------------------------------
                Summary
                --------------------------------------------- */}

            <div className="security-vulnerabilities-page__detail-summary">
              <div>
                <span>
                  CVSS
                </span>

                <strong>
                  {formatScore(
                    selectedVulnerability.cvssScore,
                  )}
                </strong>
              </div>

              <div>
                <span>
                  Risk
                </span>

                <strong>
                  {formatScore(
                    selectedVulnerability.riskScore,
                  )}
                </strong>
              </div>

              <div>
                <span>
                  Assets
                </span>

                <strong>
                  {displayNumber(
                    selectedVulnerability.assets?.length,
                  )}
                </strong>
              </div>
            </div>


            {/* ---------------------------------------------
                Identity
                --------------------------------------------- */}

            <div className="detail-drawer__section">
              <h3 className="detail-drawer__section-title">
                Vulnerability Identity
              </h3>

              <div className="security-vulnerabilities-page__identity">
                <div className="security-vulnerabilities-page__identity-icon">
                  <Bug
                    size={19}
                    strokeWidth={1.8}
                    aria-hidden="true"
                  />
                </div>

                <div>
                  <span>
                    {selectedVulnerability.affectedPackage ??
                      "Vulnerability"}
                  </span>

                  <strong>
                    {selectedVulnerability.title}
                  </strong>

                  <small>
                    {selectedVulnerability.id}
                  </small>
                </div>

                <StatusBadge
                  status={
                    stateStatus(
                      selectedVulnerability.state,
                    )
                  }
                  label={
                    stateLabel(
                      selectedVulnerability.state,
                    )
                  }
                  size="sm"
                />
              </div>
            </div>


            {/* ---------------------------------------------
                Identifiers
                --------------------------------------------- */}

            <div className="detail-drawer__section">
              <h3 className="detail-drawer__section-title">
                Identifiers and Scoring
              </h3>

              <div className="detail-drawer__field">
                <span className="detail-drawer__field-label">
                  CVSS Score
                </span>

                <span className="detail-drawer__field-value monospace">
                  {formatScore(
                    selectedVulnerability.cvssScore,
                  )}
                </span>
              </div>

              <div className="detail-drawer__field">
                <span className="detail-drawer__field-label">
                  CVSS Vector
                </span>

                <span className="detail-drawer__field-value monospace">
                  {selectedVulnerability.cvssVector ??
                    "--"}
                </span>
              </div>

              <div className="detail-drawer__field">
                <span className="detail-drawer__field-label">
                  Risk Score
                </span>

                <span className="detail-drawer__field-value monospace">
                  {formatScore(
                    selectedVulnerability.riskScore,
                  )}
                </span>
              </div>

              {selectedVulnerability.identifiers?.length ? (
                <div className="security-vulnerabilities-page__identifiers">
                  {selectedVulnerability.identifiers.map(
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
                <span className="security-vulnerabilities-page__unknown">
                  No standardized vulnerability identifiers were recorded.
                </span>
              )}
            </div>


            {/* ---------------------------------------------
                Exploitation
                --------------------------------------------- */}

            <div className="detail-drawer__section">
              <h3 className="detail-drawer__section-title">
                Exploitation and Exposure
              </h3>

              <div className="security-vulnerabilities-page__detail-posture">
                <div>
                  <span>
                    Exploitability
                  </span>

                  <StatusBadge
                    status={
                      exploitabilityStatus(
                        selectedVulnerability.exploitability,
                      )
                    }
                    label={
                      exploitabilityLabel(
                        selectedVulnerability.exploitability,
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
                      selectedVulnerability.knownExploited,
                    )}
                  </strong>
                </div>

                <div>
                  <span>
                    Public Exploit
                  </span>

                  <strong>
                    {booleanLabel(
                      selectedVulnerability.publicExploitAvailable,
                    )}
                  </strong>
                </div>

                <div>
                  <span>
                    Reachable
                  </span>

                  <strong>
                    {booleanLabel(
                      selectedVulnerability.reachable,
                    )}
                  </strong>
                </div>

                <div>
                  <span>
                    Internet Exposed
                  </span>

                  <strong>
                    {booleanLabel(
                      selectedVulnerability.internetExposed,
                    )}
                  </strong>
                </div>
              </div>
            </div>


            {/* ---------------------------------------------
                Software
                --------------------------------------------- */}

            <div className="detail-drawer__section">
              <h3 className="detail-drawer__section-title">
                Affected Software
              </h3>

              <div className="detail-drawer__field">
                <span className="detail-drawer__field-label">
                  Package
                </span>

                <span className="detail-drawer__field-value monospace">
                  {selectedVulnerability.affectedPackage ??
                    "--"}
                </span>
              </div>

              <div className="detail-drawer__field">
                <span className="detail-drawer__field-label">
                  Ecosystem
                </span>

                <span className="detail-drawer__field-value">
                  {selectedVulnerability.packageEcosystem ??
                    "--"}
                </span>
              </div>

              <div className="detail-drawer__field">
                <span className="detail-drawer__field-label">
                  Affected Version
                </span>

                <span className="detail-drawer__field-value monospace">
                  {selectedVulnerability.affectedVersion ??
                    "--"}
                </span>
              </div>

              <div className="detail-drawer__field">
                <span className="detail-drawer__field-label">
                  Fixed Version
                </span>

                <span className="detail-drawer__field-value monospace">
                  {selectedVulnerability.fixedVersion ??
                    "--"}
                </span>
              </div>

              <div className="security-vulnerabilities-page__patch">
                <span>
                  Patch State
                </span>

                <StatusBadge
                  status={
                    patchStatus(
                      selectedVulnerability.patchState,
                    )
                  }
                  label={
                    patchLabel(
                      selectedVulnerability.patchState,
                    )
                  }
                  size="sm"
                />
              </div>
            </div>


            {/* ---------------------------------------------
                Affected Assets
                --------------------------------------------- */}

            <div className="detail-drawer__section">
              <h3 className="detail-drawer__section-title">
                Affected Assets
              </h3>

              {selectedVulnerability.assets?.length ? (
                <div className="security-vulnerabilities-page__assets">
                  {selectedVulnerability.assets.map(
                    (
                      asset,
                      index,
                    ) => (
                      <div
                        key={`${asset.id ?? asset.name ?? "asset"}:${index}`}
                        className="security-vulnerabilities-page__asset"
                      >
                        <Server
                          size={15}
                          strokeWidth={1.8}
                          aria-hidden="true"
                        />

                        <div>
                          <strong>
                            {assetName(
                              asset,
                            )}
                          </strong>

                          <span>
                            {asset.type ??
                              "Unknown type"}
                            {asset.environment
                              ? ` · ${asset.environment}`
                              : ""}
                            {asset.region
                              ? ` · ${asset.region}`
                              : ""}
                          </span>
                        </div>

                        <StatusBadge
                          status={
                            asset.criticality ===
                              "critical" ||
                            asset.criticality ===
                              "high"
                              ? "critical"
                              : asset.criticality ===
                                  "medium"
                                ? "warning"
                                : asset.criticality ===
                                    "low"
                                  ? "info"
                                  : "unknown"
                          }
                          label={
                            asset.criticality
                              ? `${asset.criticality} criticality`
                              : "Unknown criticality"
                          }
                          size="sm"
                        />
                      </div>
                    ),
                  )}
                </div>
              ) : (
                <span className="security-vulnerabilities-page__unknown">
                  No affected assets were recorded.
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
                  {ownerName(
                    selectedVulnerability,
                  )}
                </span>
              </div>

              <div className="detail-drawer__field">
                <span className="detail-drawer__field-label">
                  Source
                </span>

                <span className="detail-drawer__field-value">
                  {selectedVulnerability.source ??
                    "--"}
                </span>
              </div>

              <div className="detail-drawer__field">
                <span className="detail-drawer__field-label">
                  Source Finding ID
                </span>

                <span className="detail-drawer__field-value monospace">
                  {selectedVulnerability.sourceFindingId ??
                    "--"}
                </span>
              </div>

              <div className="detail-drawer__field">
                <span className="detail-drawer__field-label">
                  Ticket
                </span>

                <span className="detail-drawer__field-value monospace">
                  {selectedVulnerability.ticketId ??
                    "--"}
                </span>
              </div>

              <div className="detail-drawer__field">
                <span className="detail-drawer__field-label">
                  Incident
                </span>

                <span className="detail-drawer__field-value monospace">
                  {selectedVulnerability.incidentId ??
                    "--"}
                </span>
              </div>
            </div>


            {/* ---------------------------------------------
                SLA
                --------------------------------------------- */}

            <div className="detail-drawer__section">
              <h3 className="detail-drawer__section-title">
                Remediation SLA
              </h3>

              <div className="security-vulnerabilities-page__detail-posture">
                <div>
                  <span>
                    SLA
                  </span>

                  <StatusBadge
                    status={
                      slaStatus(
                        selectedVulnerability.slaState,
                      )
                    }
                    label={
                      slaLabel(
                        selectedVulnerability.slaState,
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
                    {formatTimestamp(
                      selectedVulnerability.dueAt,
                    )}
                  </strong>
                </div>

                <div>
                  <span>
                    First Seen
                  </span>

                  <strong>
                    {formatTimestamp(
                      selectedVulnerability.firstSeenAt,
                    )}
                  </strong>
                </div>

                <div>
                  <span>
                    Last Seen
                  </span>

                  <strong>
                    {formatTimestamp(
                      selectedVulnerability.lastSeenAt,
                    )}
                  </strong>
                </div>

                <div>
                  <span>
                    Resolved
                  </span>

                  <strong>
                    {formatTimestamp(
                      selectedVulnerability.resolvedAt,
                    )}
                  </strong>
                </div>
              </div>
            </div>


            {/* ---------------------------------------------
                Exception
                --------------------------------------------- */}

            <div className="detail-drawer__section">
              <h3 className="detail-drawer__section-title">
                Exception
              </h3>

              <div className="security-vulnerabilities-page__exception-state">
                <span>
                  Exception State
                </span>

                <StatusBadge
                  status={
                    exceptionStatus(
                      selectedVulnerability.exceptionState,
                    )
                  }
                  label={
                    exceptionLabel(
                      selectedVulnerability.exceptionState,
                    )
                  }
                  size="sm"
                />
              </div>

              {selectedVulnerability.exceptionReason && (
                <div className="security-vulnerabilities-page__exception-reason">
                  <ShieldAlert
                    size={16}
                    strokeWidth={1.8}
                    aria-hidden="true"
                  />

                  <div>
                    <strong>
                      Exception Rationale
                    </strong>

                    <span>
                      {selectedVulnerability.exceptionReason}
                    </span>

                    <small>
                      Expires{" "}
                      {formatTimestamp(
                        selectedVulnerability.exceptionExpiresAt,
                      )}
                    </small>
                  </div>
                </div>
              )}
            </div>


            {/* ---------------------------------------------
                Remediation
                --------------------------------------------- */}

            {selectedVulnerability.remediation && (
              <div className="security-vulnerabilities-page__remediation-callout">
                <Wrench
                  size={17}
                  strokeWidth={1.8}
                  aria-hidden="true"
                />

                <div>
                  <strong>
                    Remediation
                  </strong>

                  <span>
                    {selectedVulnerability.remediation}
                  </span>
                </div>
              </div>
            )}


            {/* ---------------------------------------------
                Security Boundary
                --------------------------------------------- */}

            <div className="security-vulnerabilities-page__notice">
              <ShieldCheck
                size={17}
                strokeWidth={1.8}
                aria-hidden="true"
              />

              <div>
                <strong>
                  Patch deployment does not by itself prove remediation
                </strong>

                <span>
                  Vulnerabilities should transition to resolved only after authoritative validation confirms the affected version, package or asset state, exploit path, compensating controls, and rescan evidence. Exceptions must remain time-bounded and separately authorized.
                </span>
              </div>
            </div>

          </div>
        )}
      </DetailDrawer>

    </ContentArea>
  );
}


export default SecurityVulnerabilitiesPage;
