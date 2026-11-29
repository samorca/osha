import {
  AlertOctagon,
  Clock3,
  Database,
  FileKey2,
  GitBranch,
  KeyRound,
  LockKeyhole,
  RefreshCw,
  Server,
  ShieldAlert,
  ShieldCheck,
  TriangleAlert,
  Vault,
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

import SecretsSecurityPanel from "@/features/security/secrets/components/SecretsSecurityPanel";

import type {
  SecuritySecretExposure,
  SecuritySecretFinding,
  SecuritySecretFindingSeverity,
  SecuritySecretFindingState,
  SecuritySecretReference,
  SecuritySecretRisk,
  SecuritySecretRotationEvent,
  SecuritySecretRotationState,
  SecuritySecretState,
  SecuritySecretStorage,
  SecuritySecretType,
  SecretsSecuritySummary,
} from "@/features/security/secrets/components/SecretsSecurityPanel";

import type {
  OperationalStatus,
} from "@/components/ui/StatusBadge";

import "./SecuritySecretsPage.css";


/* =========================================================
   OSHA Console
   Security Secrets
   ========================================================= */

/*
 * Secret posture remains empty until vault, cloud secret,
 * repository scanning, configuration, credential inventory,
 * rotation, revocation, and audit services are connected.
 *
 * This page models reference metadata only.
 *
 * Never return passwords, API-key values, access tokens,
 * client-secret values, private keys, signing/encryption
 * keys, connection strings, SSH private keys, webhook
 * values, recovery material, or other usable credentials.
 */
const SECRETS_SECURITY:
  SecretsSecuritySummary | undefined =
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


function formatDays(
  value?: number | null,
): string {
  if (
    value === undefined ||
    value === null ||
    !Number.isFinite(value)
  ) {
    return "--";
  }

  return `${displayNumber(
    value,
  )}d`;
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


function secretTypeLabel(
  value?: SecuritySecretType,
): string {
  switch (value) {
    case "api-key":
      return "API Key";
    case "client-secret":
      return "Client Secret";
    case "password":
      return "Password";
    case "certificate":
      return "Certificate";
    case "private-key":
      return "Private Key";
    case "connection-string":
      return "Connection String";
    case "access-token":
      return "Access Token";
    case "ssh-key":
      return "SSH Key";
    case "signing-key":
      return "Signing Key";
    case "encryption-key":
      return "Encryption Key";
    case "webhook-secret":
      return "Webhook Secret";
    case "other":
      return "Other";
    default:
      return "Unknown";
  }
}


function stateLabel(
  value?: SecuritySecretState,
): string {
  switch (value) {
    case "active":
      return "Active";
    case "rotating":
      return "Rotating";
    case "revoked":
      return "Revoked";
    case "expired":
      return "Expired";
    case "disabled":
      return "Disabled";
    default:
      return "Unknown";
  }
}


function stateStatus(
  value?: SecuritySecretState,
): OperationalStatus {
  switch (value) {
    case "active":
      return "healthy";
    case "rotating":
      return "warning";
    case "expired":
      return "critical";
    case "revoked":
    case "disabled":
      return "info";
    default:
      return "unknown";
  }
}


function storageLabel(
  value?: SecuritySecretStorage,
): string {
  switch (value) {
    case "vault":
      return "Vault";
    case "managed-service":
      return "Managed Service";
    case "environment":
      return "Environment";
    case "configuration":
      return "Configuration";
    case "repository":
      return "Repository";
    case "database":
      return "Database";
    case "filesystem":
      return "Filesystem";
    case "memory":
      return "Memory";
    default:
      return "Unknown";
  }
}


function exposureLabel(
  value?: SecuritySecretExposure,
): string {
  switch (value) {
    case "none":
      return "No Exposure";
    case "suspected":
      return "Suspected";
    case "confirmed":
      return "Confirmed";
    case "historical":
      return "Historical";
    default:
      return "Unknown";
  }
}


function exposureStatus(
  value?: SecuritySecretExposure,
): OperationalStatus {
  switch (value) {
    case "none":
      return "healthy";
    case "suspected":
    case "historical":
      return "warning";
    case "confirmed":
      return "critical";
    default:
      return "unknown";
  }
}


function riskLabel(
  value?: SecuritySecretRisk,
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
  value?: SecuritySecretRisk,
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


function rotationLabel(
  value?: SecuritySecretRotationState,
): string {
  switch (value) {
    case "current":
      return "Current";
    case "due-soon":
      return "Due Soon";
    case "overdue":
      return "Overdue";
    case "rotating":
      return "Rotating";
    case "not-required":
      return "N/A";
    default:
      return "Unknown";
  }
}


function rotationStatus(
  value?: SecuritySecretRotationState,
): OperationalStatus {
  switch (value) {
    case "current":
      return "healthy";
    case "due-soon":
    case "rotating":
      return "warning";
    case "overdue":
      return "critical";
    case "not-required":
      return "info";
    default:
      return "unknown";
  }
}


function findingSeverityLabel(
  value: SecuritySecretFindingSeverity,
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
  value: SecuritySecretFindingSeverity,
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
  value?: SecuritySecretFindingState,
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


function rotationEventLabel(
  value: SecuritySecretRotationEvent["state"],
): string {
  switch (value) {
    case "requested":
      return "Requested";
    case "rotating":
      return "Rotating";
    case "completed":
      return "Completed";
    case "failed":
      return "Failed";
    case "cancelled":
      return "Cancelled";
    default:
      return "Unknown";
  }
}


function rotationEventStatus(
  value: SecuritySecretRotationEvent["state"],
): OperationalStatus {
  switch (value) {
    case "completed":
      return "healthy";
    case "requested":
    case "rotating":
      return "warning";
    case "failed":
      return "critical";
    case "cancelled":
      return "info";
    default:
      return "unknown";
  }
}


function ownerName(
  secret?: SecuritySecretReference,
): string {
  return (
    secret?.owner?.displayName ??
    secret?.owner?.team ??
    secret?.owner?.email ??
    "Unassigned"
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
   Page
   ========================================================= */

export function SecuritySecretsPage() {
  const secretRecords =
    SECRETS_SECURITY?.secrets ??
    [];

  const findings =
    SECRETS_SECURITY?.findings ??
    [];

  const rotationEvents =
    SECRETS_SECURITY?.rotationEvents ??
    [];

  const [
    selectedSecret,
    setSelectedSecret,
  ] = useState<SecuritySecretReference | null>(
    null,
  );

  const [
    selectedRotation,
    setSelectedRotation,
  ] = useState<SecuritySecretRotationEvent | null>(
    null,
  );

  const [
    selectedFinding,
    setSelectedFinding,
  ] = useState<SecuritySecretFinding | null>(
    null,
  );


  const summary =
    useMemo(() => {
      return secretRecords.reduce(
        (
          result,
          secret,
        ) => {
          result.types[
            secret.type
          ] += 1;

          result.storage[
            secret.storage ??
            "unknown"
          ] += 1;


          if (secret.managed) {
            result.managed += 1;
          } else {
            result.unmanaged += 1;
          }


          if (
            secret.exposure ===
            "confirmed"
          ) {
            result.exposed += 1;
          }


          if (
            secret.exposure ===
            "suspected"
          ) {
            result.suspected += 1;
          }


          if (
            secret.rotationState ===
            "overdue"
          ) {
            result.rotationOverdue +=
              1;
          }


          if (
            secret.rotationState ===
            "due-soon"
          ) {
            result.rotationDueSoon +=
              1;
          }


          if (
            secret.state ===
            "expired"
          ) {
            result.expired += 1;
          }


          if (
            secret.automaticRotation
          ) {
            result.automaticRotation +=
              1;
          }


          if (
            secret.encryptedAtRest
          ) {
            result.encrypted += 1;
          }


          if (
            secret.accessRestricted
          ) {
            result.restricted += 1;
          }


          if (
            secret.leastPrivilege
          ) {
            result.leastPrivilege +=
              1;
          }


          if (
            secret.externallyAccessible
          ) {
            result.external += 1;
          }


          if (
            secret.ageDays !==
              undefined &&
            secret.ageDays !==
              null &&
            Number.isFinite(
              secret.ageDays,
            )
          ) {
            result.ageTotal +=
              secret.ageDays;

            result.ageSamples +=
              1;
          }


          return result;
        },
        {
          managed: 0,
          unmanaged: 0,
          exposed: 0,
          suspected: 0,
          rotationOverdue: 0,
          rotationDueSoon: 0,
          expired: 0,
          automaticRotation: 0,
          encrypted: 0,
          restricted: 0,
          leastPrivilege: 0,
          external: 0,
          ageTotal: 0,
          ageSamples: 0,

          types: {
            "api-key": 0,
            "client-secret": 0,
            password: 0,
            certificate: 0,
            "private-key": 0,
            "connection-string": 0,
            "access-token": 0,
            "ssh-key": 0,
            "signing-key": 0,
            "encryption-key": 0,
            "webhook-secret": 0,
            other: 0,
          } satisfies Record<
            SecuritySecretType,
            number
          >,

          storage: {
            vault: 0,
            "managed-service": 0,
            environment: 0,
            configuration: 0,
            repository: 0,
            database: 0,
            filesystem: 0,
            memory: 0,
            unknown: 0,
          } satisfies Record<
            SecuritySecretStorage,
            number
          >,
        },
      );
    }, [secretRecords]);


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
            finding.rotationRequired
          ) {
            result.rotationRequired +=
              1;
          }

          if (
            finding.revocationRequired
          ) {
            result.revocationRequired +=
              1;
          }

          return result;
        },
        {
          open: 0,
          highRisk: 0,
          rotationRequired: 0,
          revocationRequired: 0,
        },
      );
    }, [findings]);


  const rotationSummary =
    useMemo(() => {
      return rotationEvents.reduce(
        (
          result,
          event,
        ) => {
          switch (event.state) {
            case "completed":
              result.completed += 1;
              break;

            case "failed":
              result.failed += 1;
              break;

            case "requested":
            case "rotating":
              result.inProgress +=
                1;
              break;
          }

          if (
            event.verified
          ) {
            result.verified += 1;
          }

          return result;
        },
        {
          completed: 0,
          failed: 0,
          inProgress: 0,
          verified: 0,
        },
      );
    }, [rotationEvents]);


  const averageAge =
    summary.ageSamples > 0
      ? summary.ageTotal /
        summary.ageSamples
      : null;


  return (
    <ContentArea
      size="wide"
      className="security-secrets-page"
    >

      {/* ===================================================
          Header
          =================================================== */}

      <PageHeader
        eyebrow="Security"
        title="Secrets"
        description="Monitor secret reference metadata, vault posture, credential exposure, ownership, storage, usage, age, expiration, rotation, revocation, and remediation without exposing credential values."
        status={
          <div className="security-secrets-page__header-status">
            <StatusBadge
              status={
                (
                  SECRETS_SECURITY?.criticalFindings ??
                  findingSummary.highRisk
                ) > 0 ||
                (
                  SECRETS_SECURITY?.exposedSecrets ??
                  summary.exposed
                ) > 0
                  ? "warning"
                  : SECRETS_SECURITY
                    ? "healthy"
                    : "unknown"
              }
              label={
                !SECRETS_SECURITY
                  ? "Awaiting data"
                  : (
                      (
                        SECRETS_SECURITY.criticalFindings ??
                        findingSummary.highRisk
                      ) > 0 ||
                      (
                        SECRETS_SECURITY.exposedSecrets ??
                        summary.exposed
                      ) > 0
                    )
                    ? "Secret attention"
                    : "Secret posture"
              }
              size="sm"
              showDot
            />

            <span>
              Last scan{" "}
              {formatTimestamp(
                SECRETS_SECURITY?.lastScanAt,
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
        title="Secret Summary"
        description="Confirmed exposure, unmanaged secrets, overdue rotation, and critical finding posture."
      >
        <ContentGrid columns={4}>
          <StatusCard
            title="Exposed"
            value={
              SECRETS_SECURITY
                ? displayNumber(
                    SECRETS_SECURITY.exposedSecrets ??
                      summary.exposed,
                  )
                : "--"
            }
            label="Confirmed exposed credentials"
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
            title="Unmanaged"
            value={
              SECRETS_SECURITY
                ? displayNumber(
                    SECRETS_SECURITY.unmanagedSecrets ??
                      summary.unmanaged,
                  )
                : "--"
            }
            label="Outside managed secret stores"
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
            title="Rotation Overdue"
            value={
              SECRETS_SECURITY
                ? displayNumber(
                    SECRETS_SECURITY.rotationOverdue ??
                      summary.rotationOverdue,
                  )
                : "--"
            }
            label="Rotation policy overdue"
            icon={
              <Clock3
                size={16}
                strokeWidth={1.8}
              />
            }
            status="unknown"
            statusLabel="No data"
          />

          <StatusCard
            title="Critical Findings"
            value={
              SECRETS_SECURITY
                ? displayNumber(
                    SECRETS_SECURITY.criticalFindings ??
                      findingSummary.highRisk,
                  )
                : "--"
            }
            label="Critical or high findings"
            icon={
              <TriangleAlert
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
        title="Secrets Security"
        description="Inspect secret references, storage posture, exposure, ownership, lifecycle, rotation, revocation evidence, and findings."
      >
        <SecretsSecurityPanel
          secrets={
            SECRETS_SECURITY
          }
          onSecretSelect={
            setSelectedSecret
          }
          onRotationSelect={
            setSelectedRotation
          }
          onFindingSelect={
            setSelectedFinding
          }
        />
      </ContentSection>


      {/* ===================================================
          Secret Types / Storage
          =================================================== */}

      <ContentSection>
        <ContentGrid columns={12}>
          <Card className="content-span-7">
            <CardHeader
              title="Secret Types"
              description="Credential references by security-sensitive type."
              icon={
                <KeyRound
                  size={16}
                  strokeWidth={1.8}
                />
              }
            />

            <CardContent>
              <div className="security-secrets-page__types">
                <div>
                  <KeyRound
                    size={15}
                    strokeWidth={1.8}
                    aria-hidden="true"
                  />

                  <span>
                    API Keys
                  </span>

                  <strong>
                    {SECRETS_SECURITY
                      ? summary.types[
                          "api-key"
                        ]
                      : "--"}
                  </strong>
                </div>

                <div>
                  <LockKeyhole
                    size={15}
                    strokeWidth={1.8}
                    aria-hidden="true"
                  />

                  <span>
                    Client Secrets
                  </span>

                  <strong>
                    {SECRETS_SECURITY
                      ? summary.types[
                          "client-secret"
                        ]
                      : "--"}
                  </strong>
                </div>

                <div>
                  <FileKey2
                    size={15}
                    strokeWidth={1.8}
                    aria-hidden="true"
                  />

                  <span>
                    Certificates / Keys
                  </span>

                  <strong>
                    {SECRETS_SECURITY
                      ? summary.types.certificate +
                        summary.types[
                          "private-key"
                        ] +
                        summary.types[
                          "ssh-key"
                        ]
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
                    Connection Strings
                  </span>

                  <strong>
                    {SECRETS_SECURITY
                      ? summary.types[
                          "connection-string"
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
                    Signing / Encryption
                  </span>

                  <strong>
                    {SECRETS_SECURITY
                      ? summary.types[
                          "signing-key"
                        ] +
                        summary.types[
                          "encryption-key"
                        ]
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
                    Other
                  </span>

                  <strong>
                    {SECRETS_SECURITY
                      ? summary.types.password +
                        summary.types[
                          "access-token"
                        ] +
                        summary.types[
                          "webhook-secret"
                        ] +
                        summary.types.other
                      : "--"}
                  </strong>
                </div>
              </div>
            </CardContent>
          </Card>


          <Card className="content-span-5">
            <CardHeader
              title="Storage Posture"
              description="Where credential references are managed."
              icon={
                <Vault
                  size={16}
                  strokeWidth={1.8}
                />
              }
            />

            <CardContent>
              <div className="security-secrets-page__storage">
                <div>
                  <span>
                    Vault
                  </span>

                  <strong>
                    {SECRETS_SECURITY
                      ? summary.storage.vault
                      : "--"}
                  </strong>
                </div>

                <div>
                  <span>
                    Managed Service
                  </span>

                  <strong>
                    {SECRETS_SECURITY
                      ? summary.storage[
                          "managed-service"
                        ]
                      : "--"}
                  </strong>
                </div>

                <div>
                  <span>
                    Repository / Config
                  </span>

                  <strong>
                    {SECRETS_SECURITY
                      ? summary.storage.repository +
                        summary.storage.configuration
                      : "--"}
                  </strong>
                </div>

                <div>
                  <span>
                    Environment
                  </span>

                  <strong>
                    {SECRETS_SECURITY
                      ? summary.storage.environment
                      : "--"}
                  </strong>
                </div>

                <div>
                  <span>
                    Database / Filesystem
                  </span>

                  <strong>
                    {SECRETS_SECURITY
                      ? summary.storage.database +
                        summary.storage.filesystem
                      : "--"}
                  </strong>
                </div>

                <div>
                  <span>
                    Unknown
                  </span>

                  <strong>
                    {SECRETS_SECURITY
                      ? summary.storage.unknown
                      : "--"}
                  </strong>
                </div>
              </div>
            </CardContent>
          </Card>
        </ContentGrid>
      </ContentSection>


      {/* ===================================================
          Security Controls
          =================================================== */}

      <ContentSection>
        <Card>
          <CardHeader
            title="Secret Control Posture"
            description="Managed storage, encryption, restricted access, least privilege, external accessibility, and automated rotation."
            icon={
              <ShieldCheck
                size={16}
                strokeWidth={1.8}
              />
            }
          />

          <CardContent>
            <div className="security-secrets-page__controls">
              <div>
                <Vault
                  size={15}
                  strokeWidth={1.8}
                  aria-hidden="true"
                />

                <span>
                  Managed
                </span>

                <strong>
                  {SECRETS_SECURITY
                    ? summary.managed
                    : "--"}
                </strong>
              </div>

              <div>
                <LockKeyhole
                  size={15}
                  strokeWidth={1.8}
                  aria-hidden="true"
                />

                <span>
                  Encrypted at Rest
                </span>

                <strong>
                  {SECRETS_SECURITY
                    ? summary.encrypted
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
                  Restricted Access
                </span>

                <strong>
                  {SECRETS_SECURITY
                    ? summary.restricted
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
                  Least Privilege
                </span>

                <strong>
                  {SECRETS_SECURITY
                    ? summary.leastPrivilege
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
                  Automatic Rotation
                </span>

                <strong>
                  {SECRETS_SECURITY
                    ? displayNumber(
                        SECRETS_SECURITY.automaticRotation ??
                          summary.automaticRotation,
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
                  Externally Accessible
                </span>

                <strong>
                  {SECRETS_SECURITY
                    ? displayNumber(
                        SECRETS_SECURITY.externallyAccessibleSecrets ??
                          summary.external,
                      )
                    : "--"}
                </strong>
              </div>
            </div>
          </CardContent>
        </Card>
      </ContentSection>


      {/* ===================================================
          Lifecycle
          =================================================== */}

      <ContentSection>
        <ContentGrid columns={12}>
          <Card className="content-span-6">
            <CardHeader
              title="Lifecycle"
              description="Secret age, expiry, and rotation posture."
              icon={
                <Clock3
                  size={16}
                  strokeWidth={1.8}
                />
              }
            />

            <CardContent>
              <div className="security-secrets-page__lifecycle">
                <div>
                  <span>
                    Average Age
                  </span>

                  <strong>
                    {SECRETS_SECURITY
                      ? formatDays(
                          SECRETS_SECURITY.averageAgeDays ??
                            averageAge,
                        )
                      : "--"}
                  </strong>
                </div>

                <div>
                  <span>
                    Expired
                  </span>

                  <strong>
                    {SECRETS_SECURITY
                      ? displayNumber(
                          SECRETS_SECURITY.expiredSecrets ??
                            summary.expired,
                        )
                      : "--"}
                  </strong>
                </div>

                <div>
                  <span>
                    Due Soon
                  </span>

                  <strong>
                    {SECRETS_SECURITY
                      ? summary.rotationDueSoon
                      : "--"}
                  </strong>
                </div>

                <div>
                  <span>
                    Rotation Overdue
                  </span>

                  <strong>
                    {SECRETS_SECURITY
                      ? displayNumber(
                          SECRETS_SECURITY.rotationOverdue ??
                            summary.rotationOverdue,
                        )
                      : "--"}
                  </strong>
                </div>
              </div>
            </CardContent>
          </Card>


          <Card className="content-span-6">
            <CardHeader
              title="Rotation Evidence"
              description="Rotation completion and verification posture."
              icon={
                <RefreshCw
                  size={16}
                  strokeWidth={1.8}
                />
              }
            />

            <CardContent>
              <div className="security-secrets-page__lifecycle">
                <div>
                  <span>
                    In Progress
                  </span>

                  <strong>
                    {SECRETS_SECURITY
                      ? rotationSummary.inProgress
                      : "--"}
                  </strong>
                </div>

                <div>
                  <span>
                    Completed
                  </span>

                  <strong>
                    {SECRETS_SECURITY
                      ? rotationSummary.completed
                      : "--"}
                  </strong>
                </div>

                <div>
                  <span>
                    Verified
                  </span>

                  <strong>
                    {SECRETS_SECURITY
                      ? rotationSummary.verified
                      : "--"}
                  </strong>
                </div>

                <div>
                  <span>
                    Failed
                  </span>

                  <strong>
                    {SECRETS_SECURITY
                      ? displayNumber(
                          SECRETS_SECURITY.rotationFailures ??
                            rotationSummary.failed,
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
          Administration
          =================================================== */}

      <ContentSection
        title="Secret Administration Activity"
        description="Recent creation, storage movement, ownership, rotation, revocation, expiry, exposure, remediation, and verification changes."
      >
        <EmptyState
          title="No secret administration activity"
          description="Secret administration events will appear here when secret-management and audit streams are connected."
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
          Secret Detail
          =================================================== */}

      <DetailDrawer
        open={
          selectedSecret !== null
        }
        title={
          selectedSecret?.name ??
          "Secret Reference"
        }
        description={
          selectedSecret
            ? `${secretTypeLabel(
                selectedSecret.type,
              )} reference metadata`
            : undefined
        }
        eyebrow={
          selectedSecret
            ? `${storageLabel(
                selectedSecret.storage,
              )} · ${selectedSecret.id}`
            : "Secret Reference"
        }
        status={
          selectedSecret ? (
            <StatusBadge
              status={
                selectedSecret.status ??
                riskStatus(
                  selectedSecret.risk,
                )
              }
              label={
                riskLabel(
                  selectedSecret.risk,
                )
              }
              size="sm"
              showDot
            />
          ) : undefined
        }
        size="lg"
        onClose={() =>
          setSelectedSecret(null)
        }
      >
        {selectedSecret && (
          <div className="security-secrets-page__detail">

            <div className="security-secrets-page__detail-summary">
              <div>
                <span>
                  Age
                </span>

                <strong>
                  {formatDays(
                    selectedSecret.ageDays,
                  )}
                </strong>
              </div>

              <div>
                <span>
                  Usage
                </span>

                <strong>
                  {displayNumber(
                    selectedSecret.usageCount,
                  )}
                </strong>
              </div>

              <div>
                <span>
                  Expires
                </span>

                <strong>
                  {formatTimestamp(
                    selectedSecret.expiresAt,
                  )}
                </strong>
              </div>
            </div>


            <div className="detail-drawer__section">
              <h3 className="detail-drawer__section-title">
                Secret Reference
              </h3>

              <div className="security-secrets-page__identity">
                <div className="security-secrets-page__identity-icon">
                  {selectedSecret.storage ===
                  "vault" ? (
                    <Vault
                      size={19}
                      strokeWidth={1.8}
                      aria-hidden="true"
                    />
                  ) : (
                    <KeyRound
                      size={19}
                      strokeWidth={1.8}
                      aria-hidden="true"
                    />
                  )}
                </div>

                <div>
                  <span>
                    {secretTypeLabel(
                      selectedSecret.type,
                    )}
                  </span>

                  <strong>
                    {selectedSecret.name}
                  </strong>

                  <small>
                    {selectedSecret.id}
                  </small>
                </div>

                <StatusBadge
                  status={
                    stateStatus(
                      selectedSecret.state,
                    )
                  }
                  label={
                    stateLabel(
                      selectedSecret.state,
                    )
                  }
                  size="sm"
                />
              </div>
            </div>


            <div className="detail-drawer__section">
              <h3 className="detail-drawer__section-title">
                Reference Metadata
              </h3>

              <div className="detail-drawer__field">
                <span className="detail-drawer__field-label">
                  Reference ID
                </span>

                <span className="detail-drawer__field-value monospace">
                  {selectedSecret.id}
                </span>
              </div>

              <div className="detail-drawer__field">
                <span className="detail-drawer__field-label">
                  Type
                </span>

                <span className="detail-drawer__field-value">
                  {secretTypeLabel(
                    selectedSecret.type,
                  )}
                </span>
              </div>

              <div className="detail-drawer__field">
                <span className="detail-drawer__field-label">
                  Provider
                </span>

                <span className="detail-drawer__field-value">
                  {selectedSecret.provider ??
                    "--"}
                </span>
              </div>

              <div className="detail-drawer__field">
                <span className="detail-drawer__field-label">
                  Storage
                </span>

                <span className="detail-drawer__field-value">
                  {storageLabel(
                    selectedSecret.storage,
                  )}
                </span>
              </div>

              <div className="detail-drawer__field">
                <span className="detail-drawer__field-label">
                  Vault
                </span>

                <span className="detail-drawer__field-value">
                  {selectedSecret.vaultName ??
                    selectedSecret.vaultId ??
                    "--"}
                </span>
              </div>

              <div className="detail-drawer__field">
                <span className="detail-drawer__field-label">
                  Version
                </span>

                <span className="detail-drawer__field-value monospace">
                  {selectedSecret.version ??
                    "--"}
                </span>
              </div>

              <div className="detail-drawer__field">
                <span className="detail-drawer__field-label">
                  Fingerprint
                </span>

                <span className="detail-drawer__field-value monospace">
                  {selectedSecret.fingerprint ??
                    "--"}
                </span>
              </div>

              <div className="detail-drawer__field">
                <span className="detail-drawer__field-label">
                  Environment
                </span>

                <span className="detail-drawer__field-value">
                  {selectedSecret.environment ??
                    "--"}
                </span>
              </div>
            </div>


            <div className="detail-drawer__section">
              <h3 className="detail-drawer__section-title">
                Ownership and Scope
              </h3>

              <div className="detail-drawer__field">
                <span className="detail-drawer__field-label">
                  Owner
                </span>

                <span className="detail-drawer__field-value">
                  {ownerName(
                    selectedSecret,
                  )}
                </span>
              </div>

              <div className="detail-drawer__field">
                <span className="detail-drawer__field-label">
                  Scope
                </span>

                <span className="detail-drawer__field-value">
                  {selectedSecret.scope ??
                    "--"}
                </span>
              </div>

              <div className="detail-drawer__field">
                <span className="detail-drawer__field-label">
                  Resource
                </span>

                <span className="detail-drawer__field-value">
                  {selectedSecret.resourceName ??
                    selectedSecret.resourceId ??
                    "--"}
                </span>
              </div>

              <div className="detail-drawer__field">
                <span className="detail-drawer__field-label">
                  Service
                </span>

                <span className="detail-drawer__field-value">
                  {selectedSecret.serviceName ??
                    "--"}
                </span>
              </div>
            </div>


            <div className="detail-drawer__section">
              <h3 className="detail-drawer__section-title">
                Security Posture
              </h3>

              <div className="security-secrets-page__detail-posture">
                <div>
                  <span>
                    Exposure
                  </span>

                  <StatusBadge
                    status={
                      exposureStatus(
                        selectedSecret.exposure,
                      )
                    }
                    label={
                      exposureLabel(
                        selectedSecret.exposure,
                      )
                    }
                    size="sm"
                  />
                </div>

                <div>
                  <span>
                    Rotation
                  </span>

                  <StatusBadge
                    status={
                      rotationStatus(
                        selectedSecret.rotationState,
                      )
                    }
                    label={
                      rotationLabel(
                        selectedSecret.rotationState,
                      )
                    }
                    size="sm"
                  />
                </div>

                <div>
                  <span>
                    Managed
                  </span>

                  <strong>
                    {booleanLabel(
                      selectedSecret.managed,
                    )}
                  </strong>
                </div>

                <div>
                  <span>
                    Encrypted at Rest
                  </span>

                  <strong>
                    {booleanLabel(
                      selectedSecret.encryptedAtRest,
                    )}
                  </strong>
                </div>

                <div>
                  <span>
                    Restricted Access
                  </span>

                  <strong>
                    {booleanLabel(
                      selectedSecret.accessRestricted,
                    )}
                  </strong>
                </div>

                <div>
                  <span>
                    Least Privilege
                  </span>

                  <strong>
                    {booleanLabel(
                      selectedSecret.leastPrivilege,
                    )}
                  </strong>
                </div>

                <div>
                  <span>
                    Automatic Rotation
                  </span>

                  <strong>
                    {booleanLabel(
                      selectedSecret.automaticRotation,
                    )}
                  </strong>
                </div>

                <div>
                  <span>
                    External Access
                  </span>

                  <strong>
                    {booleanLabel(
                      selectedSecret.externallyAccessible,
                    )}
                  </strong>
                </div>
              </div>
            </div>


            <div className="detail-drawer__section">
              <h3 className="detail-drawer__section-title">
                Lifecycle
              </h3>

              <div className="security-secrets-page__timing">
                <div>
                  <span>
                    Created
                  </span>

                  <strong>
                    {formatTimestamp(
                      selectedSecret.createdAt,
                    )}
                  </strong>
                </div>

                <div>
                  <span>
                    Last Rotated
                  </span>

                  <strong>
                    {formatTimestamp(
                      selectedSecret.lastRotatedAt,
                    )}
                  </strong>
                </div>

                <div>
                  <span>
                    Last Used
                  </span>

                  <strong>
                    {formatTimestamp(
                      selectedSecret.lastUsedAt,
                    )}
                  </strong>
                </div>

                <div>
                  <span>
                    Expires
                  </span>

                  <strong>
                    {formatTimestamp(
                      selectedSecret.expiresAt,
                    )}
                  </strong>
                </div>

                <div>
                  <span>
                    Revoked
                  </span>

                  <strong>
                    {formatTimestamp(
                      selectedSecret.revokedAt,
                    )}
                  </strong>
                </div>

                <div>
                  <span>
                    Rotation Interval
                  </span>

                  <strong>
                    {formatDays(
                      selectedSecret.rotationIntervalDays,
                    )}
                  </strong>
                </div>
              </div>
            </div>


            {(selectedSecret.repository ||
              selectedSecret.path) && (
              <div className="detail-drawer__section">
                <h3 className="detail-drawer__section-title">
                  Reference Location
                </h3>

                <div className="security-secrets-page__location">
                  <GitBranch
                    size={16}
                    strokeWidth={1.8}
                    aria-hidden="true"
                  />

                  <div>
                    <strong>
                      {selectedSecret.repository ??
                        "Reference location"}
                    </strong>

                    <span>
                      {selectedSecret.path ??
                        "--"}
                    </span>

                    <small>
                      {selectedSecret.branch ??
                        "--"}
                      {selectedSecret.commitId
                        ? ` · ${selectedSecret.commitId}`
                        : ""}
                    </small>
                  </div>
                </div>
              </div>
            )}


            <div className="security-secrets-page__notice">
              <LockKeyhole
                size={17}
                strokeWidth={1.8}
                aria-hidden="true"
              />

              <div>
                <strong>
                  This page must never retrieve the secret value
                </strong>

                <span>
                  Secret inspection should stop at authorized reference metadata and security posture. Rotation, revocation, validation, and access must execute through authoritative secret-management services without exposing passwords, tokens, private keys, connection strings, or other reusable credential material to the browser.
                </span>
              </div>
            </div>

          </div>
        )}
      </DetailDrawer>


      {/* ===================================================
          Rotation Detail
          =================================================== */}

      <DetailDrawer
        open={
          selectedRotation !== null
        }
        title={
          selectedRotation?.secret.name ??
          "Secret Rotation"
        }
        description={
          selectedRotation?.reason
        }
        eyebrow={
          selectedRotation
            ? `Rotation · ${selectedRotation.id}`
            : "Secret Rotation"
        }
        status={
          selectedRotation ? (
            <StatusBadge
              status={
                rotationEventStatus(
                  selectedRotation.state,
                )
              }
              label={
                rotationEventLabel(
                  selectedRotation.state,
                )
              }
              size="sm"
              showDot
            />
          ) : undefined
        }
        size="md"
        onClose={() =>
          setSelectedRotation(null)
        }
      >
        {selectedRotation && (
          <div className="security-secrets-page__detail">

            <div className="security-secrets-page__rotation-hero">
              <div className="security-secrets-page__rotation-icon">
                <RefreshCw
                  size={20}
                  strokeWidth={1.8}
                  aria-hidden="true"
                />
              </div>

              <div>
                <span>
                  {secretTypeLabel(
                    selectedRotation.secret.type,
                  )}
                </span>

                <strong>
                  {selectedRotation.secret.name}
                </strong>

                <small>
                  {selectedRotation.id}
                </small>
              </div>

              <StatusBadge
                status={
                  rotationEventStatus(
                    selectedRotation.state,
                  )
                }
                label={
                  rotationEventLabel(
                    selectedRotation.state,
                  )
                }
                size="sm"
              />
            </div>


            <div className="detail-drawer__section">
              <h3 className="detail-drawer__section-title">
                Rotation Evidence
              </h3>

              <div className="detail-drawer__field">
                <span className="detail-drawer__field-label">
                  Actor
                </span>

                <span className="detail-drawer__field-value">
                  {selectedRotation.actor ??
                    "--"}
                </span>
              </div>

              <div className="detail-drawer__field">
                <span className="detail-drawer__field-label">
                  Old Version
                </span>

                <span className="detail-drawer__field-value monospace">
                  {selectedRotation.oldVersion ??
                    "--"}
                </span>
              </div>

              <div className="detail-drawer__field">
                <span className="detail-drawer__field-label">
                  New Version
                </span>

                <span className="detail-drawer__field-value monospace">
                  {selectedRotation.newVersion ??
                    "--"}
                </span>
              </div>

              <div className="detail-drawer__field">
                <span className="detail-drawer__field-label">
                  Requested
                </span>

                <span className="detail-drawer__field-value monospace">
                  {formatTimestamp(
                    selectedRotation.requestedAt,
                  )}
                </span>
              </div>

              <div className="detail-drawer__field">
                <span className="detail-drawer__field-label">
                  Completed
                </span>

                <span className="detail-drawer__field-value monospace">
                  {formatTimestamp(
                    selectedRotation.completedAt,
                  )}
                </span>
              </div>

              <div className="detail-drawer__field">
                <span className="detail-drawer__field-label">
                  Verification
                </span>

                <span className="detail-drawer__field-value monospace">
                  {formatTimestamp(
                    selectedRotation.verificationAt,
                  )}
                </span>
              </div>

              <div className="detail-drawer__field">
                <span className="detail-drawer__field-label">
                  Verified
                </span>

                <span className="detail-drawer__field-value">
                  {booleanLabel(
                    selectedRotation.verified,
                  )}
                </span>
              </div>
            </div>


            {selectedRotation.error && (
              <div className="security-secrets-page__error">
                <XCircle
                  size={17}
                  strokeWidth={1.8}
                  aria-hidden="true"
                />

                <div>
                  <strong>
                    Rotation Error
                  </strong>

                  <span>
                    {selectedRotation.error}
                  </span>
                </div>
              </div>
            )}


            <div className="security-secrets-page__notice">
              <ShieldCheck
                size={17}
                strokeWidth={1.8}
                aria-hidden="true"
              />

              <div>
                <strong>
                  Rotation completion requires verification
                </strong>

                <span>
                  A new version identifier alone does not prove successful rotation. The authoritative service should verify deployment, consumer adoption, old-version revocation, access policy, and service health before closing the rotation event.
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
          "Secret Finding"
        }
        description={
          selectedFinding?.description
        }
        eyebrow={
          selectedFinding
            ? `${findingSeverityLabel(
                selectedFinding.severity,
              )} secret finding`
            : "Secret Finding"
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
          <div className="security-secrets-page__detail">

            <div className="security-secrets-page__finding-hero">
              <div className="security-secrets-page__finding-icon">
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
                  Secret Reference
                </span>

                <span className="detail-drawer__field-value">
                  {selectedFinding.secret?.name ??
                    "--"}
                </span>
              </div>

              <div className="detail-drawer__field">
                <span className="detail-drawer__field-label">
                  Secret Type
                </span>

                <span className="detail-drawer__field-value">
                  {secretTypeLabel(
                    selectedFinding.secret?.type,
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
                  Owner
                </span>

                <span className="detail-drawer__field-value">
                  {selectedFinding.owner ??
                    "--"}
                </span>
              </div>

              <div className="detail-drawer__field">
                <span className="detail-drawer__field-label">
                  Rotation Required
                </span>

                <span className="detail-drawer__field-value">
                  {booleanLabel(
                    selectedFinding.rotationRequired,
                  )}
                </span>
              </div>

              <div className="detail-drawer__field">
                <span className="detail-drawer__field-label">
                  Revocation Required
                </span>

                <span className="detail-drawer__field-value">
                  {booleanLabel(
                    selectedFinding.revocationRequired,
                  )}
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
              <div className="security-secrets-page__recommendation">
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


            <div className="security-secrets-page__notice">
              <LockKeyhole
                size={17}
                strokeWidth={1.8}
                aria-hidden="true"
              />

              <div>
                <strong>
                  Exposure remediation must rotate and revoke through the secret authority
                </strong>

                <span>
                  Removing an exposed string from source control or configuration does not invalidate a credential that has already been disclosed. The authoritative secret-management service should rotate or revoke the credential and verify all dependent consumers before the finding is resolved.
                </span>
              </div>
            </div>

          </div>
        )}
      </DetailDrawer>

    </ContentArea>
  );
}


export default SecuritySecretsPage;
