import {
  AlertOctagon,
  CheckCircle2,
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

import Card, {
  CardContent,
  CardHeader,
} from "@/components/ui/Card";

import EmptyState from "@/components/ui/EmptyState";
import StatusBadge from "@/components/ui/StatusBadge";

import type {
  OperationalStatus,
} from "@/components/ui/StatusBadge";

import "./SecretsSecurityPanel.css";


/* =========================================================
   OSHA Console
   Secrets Security Panel
   ========================================================= */

export type SecretsSecurityHealth =
  | "healthy"
  | "warning"
  | "critical"
  | "unknown";


export type SecuritySecretType =
  | "api-key"
  | "client-secret"
  | "password"
  | "certificate"
  | "private-key"
  | "connection-string"
  | "access-token"
  | "ssh-key"
  | "signing-key"
  | "encryption-key"
  | "webhook-secret"
  | "other";


export type SecuritySecretState =
  | "active"
  | "rotating"
  | "revoked"
  | "expired"
  | "disabled"
  | "unknown";


export type SecuritySecretStorage =
  | "vault"
  | "managed-service"
  | "environment"
  | "configuration"
  | "repository"
  | "database"
  | "filesystem"
  | "memory"
  | "unknown";


export type SecuritySecretExposure =
  | "none"
  | "suspected"
  | "confirmed"
  | "historical"
  | "unknown";


export type SecuritySecretRisk =
  | "critical"
  | "high"
  | "medium"
  | "low"
  | "none"
  | "unknown";


export type SecuritySecretFindingSeverity =
  | "critical"
  | "high"
  | "medium"
  | "low"
  | "info";


export type SecuritySecretFindingState =
  | "open"
  | "investigating"
  | "in-progress"
  | "resolved"
  | "accepted"
  | "suppressed"
  | "false-positive"
  | "unknown";


export type SecuritySecretFindingType =
  | "exposed-secret"
  | "hardcoded-secret"
  | "stale-secret"
  | "expired-secret"
  | "unmanaged-secret"
  | "overprivileged-secret"
  | "unused-secret"
  | "missing-rotation"
  | "weak-storage"
  | "unverified-revocation"
  | "other";


export type SecuritySecretRotationState =
  | "current"
  | "due-soon"
  | "overdue"
  | "rotating"
  | "not-required"
  | "unknown";


/* =========================================================
   Models
   ========================================================= */

export interface SecuritySecretOwner {
  id?: string;

  displayName?: string;

  email?: string;

  team?: string;
}


export interface SecuritySecretReference {
  /*
   * This model intentionally contains no secretValue,
   * token, password, privateKey, connectionString, or
   * equivalent recoverable credential material.
   */

  id: string;

  name: string;

  type: SecuritySecretType;

  state?: SecuritySecretState;

  risk?: SecuritySecretRisk;

  status?: OperationalStatus;

  provider?: string;

  storage?: SecuritySecretStorage;

  vaultId?: string;

  vaultName?: string;

  environment?: string;

  owner?: SecuritySecretOwner;

  scope?: string;

  resourceId?: string;

  resourceName?: string;

  serviceName?: string;

  credentialId?: string;

  keyId?: string;

  fingerprint?: string;

  version?: string;

  exposure?: SecuritySecretExposure;

  exposureSource?: string;

  repository?: string;

  path?: string;

  branch?: string;

  commitId?: string;

  rotationState?: SecuritySecretRotationState;

  rotationIntervalDays?: number | null;

  ageDays?: number | null;

  createdAt?: string;

  lastRotatedAt?: string;

  lastUsedAt?: string;

  expiresAt?: string;

  revokedAt?: string;

  usageCount?: number | null;

  managed?: boolean;

  encryptedAtRest?: boolean;

  accessRestricted?: boolean;

  automaticRotation?: boolean;

  leastPrivilege?: boolean;

  externallyAccessible?: boolean;

  tags?: string[];
}


export interface SecuritySecretFinding {
  id: string;

  type: SecuritySecretFindingType;

  title: string;

  description?: string;

  severity: SecuritySecretFindingSeverity;

  state?: SecuritySecretFindingState;

  status?: OperationalStatus;

  secret?: SecuritySecretReference;

  source?: string;

  owner?: string;

  detectedAt?: string;

  lastSeenAt?: string;

  dueAt?: string;

  recommendation?: string;

  rotationRequired?: boolean;

  revocationRequired?: boolean;

  incidentId?: string;

  ticketId?: string;
}


export interface SecuritySecretRotationEvent {
  id: string;

  secret: SecuritySecretReference;

  state:
    | "requested"
    | "rotating"
    | "completed"
    | "failed"
    | "cancelled"
    | "unknown";

  actor?: string;

  reason?: string;

  oldVersion?: string;

  newVersion?: string;

  requestedAt?: string;

  completedAt?: string;

  verificationAt?: string;

  verified?: boolean;

  error?: string;
}


export interface SecretsSecuritySummary {
  status?: OperationalStatus;

  health?: SecretsSecurityHealth;

  totalSecrets?: number | null;

  activeSecrets?: number | null;

  managedSecrets?: number | null;

  unmanagedSecrets?: number | null;

  exposedSecrets?: number | null;

  suspectedExposures?: number | null;

  staleSecrets?: number | null;

  expiredSecrets?: number | null;

  expiringSecrets?: number | null;

  unusedSecrets?: number | null;

  rotationOverdue?: number | null;

  automaticRotation?: number | null;

  vaultBackedSecrets?: number | null;

  weakStorageSecrets?: number | null;

  overprivilegedSecrets?: number | null;

  externallyAccessibleSecrets?: number | null;

  openFindings?: number | null;

  criticalFindings?: number | null;

  rotationFailures?: number | null;

  averageAgeDays?: number | null;

  lastScanAt?: string;

  lastRotationAt?: string;

  secrets?: SecuritySecretReference[];

  findings?: SecuritySecretFinding[];

  rotationEvents?: SecuritySecretRotationEvent[];
}


export interface SecretsSecurityPanelProps {
  secrets?: SecretsSecuritySummary;

  loading?: boolean;

  title?: string;

  description?: string;

  onSecretSelect?: (
    secret: SecuritySecretReference,
  ) => void;

  onFindingSelect?: (
    finding: SecuritySecretFinding,
  ) => void;

  onRotationSelect?: (
    event: SecuritySecretRotationEvent,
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

  return `${displayNumber(value)}d`;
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


/* =========================================================
   Labels
   ========================================================= */

function healthLabel(
  value?: SecretsSecurityHealth,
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
  value?: SecretsSecurityHealth,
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


function secretTypeLabel(
  value: SecuritySecretType,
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
    default:
      return "Other";
  }
}


function secretStateLabel(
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


function secretStateStatus(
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
  owner?: SecuritySecretOwner,
): string {
  return (
    owner?.displayName ??
    owner?.team ??
    owner?.email ??
    "Unassigned"
  );
}


/* =========================================================
   Loading
   ========================================================= */

function SecretSkeleton() {
  return (
    <div
      className="secrets-security-panel__secret secrets-security-panel__secret--loading"
      aria-hidden="true"
    >
      <div className="secrets-security-panel__skeleton-icon" />

      <div className="secrets-security-panel__skeleton-copy">
        <div className="secrets-security-panel__skeleton secrets-security-panel__skeleton--title" />

        <div className="secrets-security-panel__skeleton secrets-security-panel__skeleton--description" />

        <div className="secrets-security-panel__skeleton secrets-security-panel__skeleton--metadata" />
      </div>
    </div>
  );
}


/* =========================================================
   SecretsSecurityPanel
   ========================================================= */

export function SecretsSecurityPanel({
  secrets,
  loading = false,
  title = "Secrets Security",
  description = "Secret inventory metadata, exposure, storage posture, ownership, usage, expiration, rotation, revocation, and remediation findings.",
  onSecretSelect,
  onFindingSelect,
  onRotationSelect,
  className,
}: SecretsSecurityPanelProps) {
  const secretRecords =
    secrets?.secrets ??
    [];

  const findings =
    secrets?.findings ??
    [];

  const rotations =
    secrets?.rotationEvents ??
    [];

  const classes = [
    "secrets-security-panel",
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
          <Vault
            size={16}
            strokeWidth={1.8}
          />
        }
        action={
          !loading ? (
            <StatusBadge
              status={
                secrets?.status ??
                healthStatus(
                  secrets?.health,
                )
              }
              label={
                secrets
                  ? healthLabel(
                      secrets.health,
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
          className="secrets-security-panel__content"
          aria-busy={loading}
        >
          {loading && (
            <span
              className="secrets-security-panel__sr-only"
              role="status"
            >
              Loading secrets security data.
            </span>
          )}


          {/* =================================================
              Summary
              ================================================= */}

          <div className="secrets-security-panel__summary">
            <div>
              <KeyRound
                size={16}
                strokeWidth={1.8}
                aria-hidden="true"
              />

              <span>
                Secrets
              </span>

              <strong>
                {loading
                  ? "--"
                  : displayNumber(
                      secrets?.totalSecrets,
                    )}
              </strong>
            </div>

            <div className="secrets-security-panel__summary--managed">
              <Vault
                size={16}
                strokeWidth={1.8}
                aria-hidden="true"
              />

              <span>
                Managed
              </span>

              <strong>
                {loading
                  ? "--"
                  : displayNumber(
                      secrets?.managedSecrets,
                    )}
              </strong>
            </div>

            <div className="secrets-security-panel__summary--warning">
              <TriangleAlert
                size={16}
                strokeWidth={1.8}
                aria-hidden="true"
              />

              <span>
                Rotation Overdue
              </span>

              <strong>
                {loading
                  ? "--"
                  : displayNumber(
                      secrets?.rotationOverdue,
                    )}
              </strong>
            </div>

            <div className="secrets-security-panel__summary--critical">
              <AlertOctagon
                size={16}
                strokeWidth={1.8}
                aria-hidden="true"
              />

              <span>
                Exposed
              </span>

              <strong>
                {loading
                  ? "--"
                  : displayNumber(
                      secrets?.exposedSecrets,
                    )}
              </strong>
            </div>
          </div>


          {/* =================================================
              Inventory Posture
              ================================================= */}

          <div className="secrets-security-panel__section">
            <div className="secrets-security-panel__section-heading">
              <div>
                <h4>
                  Secret Inventory
                </h4>

                <span>
                  Managed, unmanaged, stale, expired, and unused credential references.
                </span>
              </div>
            </div>

            <div className="secrets-security-panel__inventory">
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
                    secrets?.activeSecrets,
                  )}
                </strong>
              </div>

              <div>
                <Vault
                  size={15}
                  strokeWidth={1.8}
                  aria-hidden="true"
                />

                <span>
                  Vault Backed
                </span>

                <strong>
                  {displayNumber(
                    secrets?.vaultBackedSecrets,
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
                  Unmanaged
                </span>

                <strong>
                  {displayNumber(
                    secrets?.unmanagedSecrets,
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
                  Stale
                </span>

                <strong>
                  {displayNumber(
                    secrets?.staleSecrets,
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
                  Expired
                </span>

                <strong>
                  {displayNumber(
                    secrets?.expiredSecrets,
                  )}
                </strong>
              </div>

              <div>
                <KeyRound
                  size={15}
                  strokeWidth={1.8}
                  aria-hidden="true"
                />

                <span>
                  Unused
                </span>

                <strong>
                  {displayNumber(
                    secrets?.unusedSecrets,
                  )}
                </strong>
              </div>
            </div>
          </div>


          {/* =================================================
              Exposure
              ================================================= */}

          <div className="secrets-security-panel__section">
            <div className="secrets-security-panel__section-heading">
              <div>
                <h4>
                  Exposure Posture
                </h4>

                <span>
                  Confirmed or suspected exposure, weak storage, excessive privilege, and external accessibility.
                </span>
              </div>
            </div>

            <div className="secrets-security-panel__exposure">
              <div>
                <AlertOctagon
                  size={15}
                  strokeWidth={1.8}
                  aria-hidden="true"
                />

                <span>
                  Confirmed Exposed
                </span>

                <strong>
                  {displayNumber(
                    secrets?.exposedSecrets,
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
                  Suspected
                </span>

                <strong>
                  {displayNumber(
                    secrets?.suspectedExposures,
                  )}
                </strong>
              </div>

              <div>
                <FileKey2
                  size={15}
                  strokeWidth={1.8}
                  aria-hidden="true"
                />

                <span>
                  Weak Storage
                </span>

                <strong>
                  {displayNumber(
                    secrets?.weakStorageSecrets,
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
                  Overprivileged
                </span>

                <strong>
                  {displayNumber(
                    secrets?.overprivilegedSecrets,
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
                  Externally Accessible
                </span>

                <strong>
                  {displayNumber(
                    secrets?.externallyAccessibleSecrets,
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
                    secrets?.criticalFindings,
                  )}
                </strong>
              </div>
            </div>
          </div>


          {/* =================================================
              Rotation
              ================================================= */}

          <div className="secrets-security-panel__section">
            <div className="secrets-security-panel__section-heading">
              <div>
                <h4>
                  Rotation Posture
                </h4>

                <span>
                  Expiration, rotation age, automation, and failed rotation activity.
                </span>
              </div>
            </div>

            <div className="secrets-security-panel__rotation-summary">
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
                    secrets?.expiringSecrets,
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
                  Rotation Overdue
                </span>

                <strong>
                  {displayNumber(
                    secrets?.rotationOverdue,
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
                  Automatic Rotation
                </span>

                <strong>
                  {displayNumber(
                    secrets?.automaticRotation,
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
                  Rotation Failures
                </span>

                <strong>
                  {displayNumber(
                    secrets?.rotationFailures,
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
                  Average Age
                </span>

                <strong>
                  {formatDays(
                    secrets?.averageAgeDays,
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
                  Last Rotation
                </span>

                <strong>
                  {formatTimestamp(
                    secrets?.lastRotationAt,
                  )}
                </strong>
              </div>
            </div>
          </div>


          {/* =================================================
              Secret References
              ================================================= */}

          <div className="secrets-security-panel__section">
            <div className="secrets-security-panel__section-heading">
              <div>
                <h4>
                  Secret References
                </h4>

                <span>
                  Secret metadata, ownership, storage, exposure, rotation, usage, and expiry. Values are intentionally excluded.
                </span>
              </div>

              {!loading && (
                <strong>
                  {secretRecords.length}
                </strong>
              )}
            </div>


            {loading ? (
              <div className="secrets-security-panel__secrets">
                {Array.from({
                  length: 4,
                }).map((_, index) => (
                  <SecretSkeleton
                    key={index}
                  />
                ))}
              </div>
            ) : secretRecords.length === 0 ? (
              <EmptyState
                title="No secret inventory"
                description="Secret reference metadata will appear here when vault, cloud, repository, configuration, and credential inventory sources are connected."
                icon={
                  <Vault
                    size={25}
                    strokeWidth={1.8}
                  />
                }
                compact
              />
            ) : (
              <div className="secrets-security-panel__secrets">
                {secretRecords.map(
                  (secret) => (
                    <button
                      key={secret.id}
                      type="button"
                      className={[
                        "secrets-security-panel__secret",
                        `secrets-security-panel__secret--${secret.risk ?? "unknown"}`,
                      ].join(" ")}
                      onClick={() =>
                        onSecretSelect?.(
                          secret,
                        )
                      }
                    >
                      <div className="secrets-security-panel__secret-icon">
                        {secret.exposure ===
                        "confirmed" ? (
                          <AlertOctagon
                            size={18}
                            strokeWidth={1.8}
                            aria-hidden="true"
                          />
                        ) : secret.storage ===
                          "vault" ? (
                          <Vault
                            size={18}
                            strokeWidth={1.8}
                            aria-hidden="true"
                          />
                        ) : (
                          <KeyRound
                            size={18}
                            strokeWidth={1.8}
                            aria-hidden="true"
                          />
                        )}
                      </div>

                      <div className="secrets-security-panel__secret-copy">
                        <div className="secrets-security-panel__secret-heading">
                          <div>
                            <span>
                              {secretTypeLabel(
                                secret.type,
                              )}
                              {" · "}
                              {storageLabel(
                                secret.storage,
                              )}
                            </span>

                            <strong>
                              {secret.name}
                            </strong>
                          </div>

                          <StatusBadge
                            status={
                              secret.status ??
                              riskStatus(
                                secret.risk,
                              )
                            }
                            label={
                              riskLabel(
                                secret.risk,
                              )
                            }
                            size="sm"
                            showDot
                          />
                        </div>

                        <div className="secrets-security-panel__secret-meta">
                          <span>
                            Owner{" "}
                            <strong>
                              {ownerName(
                                secret.owner,
                              )}
                            </strong>
                          </span>

                          <span>
                            Provider{" "}
                            <strong>
                              {secret.provider ??
                                "--"}
                            </strong>
                          </span>

                          <span>
                            Environment{" "}
                            <strong>
                              {secret.environment ??
                                "--"}
                            </strong>
                          </span>

                          <span>
                            Age{" "}
                            <strong>
                              {formatDays(
                                secret.ageDays,
                              )}
                            </strong>
                          </span>
                        </div>

                        <div className="secrets-security-panel__secret-badges">
                          <StatusBadge
                            status={
                              secretStateStatus(
                                secret.state,
                              )
                            }
                            label={
                              secretStateLabel(
                                secret.state,
                              )
                            }
                            size="sm"
                          />

                          <StatusBadge
                            status={
                              exposureStatus(
                                secret.exposure,
                              )
                            }
                            label={
                              exposureLabel(
                                secret.exposure,
                              )
                            }
                            size="sm"
                          />

                          <StatusBadge
                            status={
                              rotationStatus(
                                secret.rotationState,
                              )
                            }
                            label={
                              rotationLabel(
                                secret.rotationState,
                              )
                            }
                            size="sm"
                          />

                          {secret.managed && (
                            <StatusBadge
                              status="healthy"
                              label="Managed"
                              size="sm"
                            />
                          )}
                        </div>

                        <div className="secrets-security-panel__reference">
                          {secret.repository ? (
                            <GitBranch
                              size={12}
                              strokeWidth={1.8}
                              aria-hidden="true"
                            />
                          ) : secret.storage ===
                            "database" ? (
                            <Database
                              size={12}
                              strokeWidth={1.8}
                              aria-hidden="true"
                            />
                          ) : (
                            <LockKeyhole
                              size={12}
                              strokeWidth={1.8}
                              aria-hidden="true"
                            />
                          )}

                          <span>
                            {secret.vaultName ??
                              secret.repository ??
                              secret.resourceName ??
                              secret.scope ??
                              "Reference metadata only"}

                            {secret.path
                              ? ` · ${secret.path}`
                              : ""}
                          </span>
                        </div>

                        <div className="secrets-security-panel__secret-footer">
                          <span>
                            Rotated{" "}
                            {formatTimestamp(
                              secret.lastRotatedAt,
                            )}
                          </span>

                          <span>
                            Last used{" "}
                            {formatTimestamp(
                              secret.lastUsedAt,
                            )}
                          </span>

                          <span>
                            Expires{" "}
                            {formatTimestamp(
                              secret.expiresAt,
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
              Rotation Events
              ================================================= */}

          <div className="secrets-security-panel__section">
            <div className="secrets-security-panel__section-heading">
              <div>
                <h4>
                  Rotation and Revocation Activity
                </h4>

                <span>
                  Secret-version changes and verification without exposing credential material.
                </span>
              </div>

              {!loading && (
                <strong>
                  {rotations.length}
                </strong>
              )}
            </div>


            {!loading &&
            rotations.length === 0 ? (
              <EmptyState
                title="No rotation activity"
                description="Rotation and revocation evidence will appear here when secret lifecycle services are connected."
                icon={
                  <RefreshCw
                    size={24}
                    strokeWidth={1.8}
                  />
                }
                compact
              />
            ) : !loading ? (
              <div className="secrets-security-panel__rotations">
                {rotations.map(
                  (event) => (
                    <button
                      key={event.id}
                      type="button"
                      className={[
                        "secrets-security-panel__rotation",
                        `secrets-security-panel__rotation--${event.state}`,
                      ].join(" ")}
                      onClick={() =>
                        onRotationSelect?.(
                          event,
                        )
                      }
                    >
                      <div className="secrets-security-panel__rotation-icon">
                        {event.state ===
                        "completed" ? (
                          <CheckCircle2
                            size={17}
                            strokeWidth={1.8}
                            aria-hidden="true"
                          />
                        ) : event.state ===
                          "failed" ? (
                          <XCircle
                            size={17}
                            strokeWidth={1.8}
                            aria-hidden="true"
                          />
                        ) : (
                          <RefreshCw
                            size={17}
                            strokeWidth={1.8}
                            aria-hidden="true"
                          />
                        )}
                      </div>

                      <div className="secrets-security-panel__rotation-copy">
                        <div className="secrets-security-panel__rotation-heading">
                          <div>
                            <span>
                              {secretTypeLabel(
                                event.secret.type,
                              )}
                            </span>

                            <strong>
                              {event.secret.name}
                            </strong>
                          </div>

                          <StatusBadge
                            status={
                              rotationEventStatus(
                                event.state,
                              )
                            }
                            label={
                              rotationEventLabel(
                                event.state,
                              )
                            }
                            size="sm"
                          />
                        </div>

                        {event.reason && (
                          <p>
                            {event.reason}
                          </p>
                        )}

                        <div className="secrets-security-panel__rotation-meta">
                          <span>
                            Actor{" "}
                            <strong>
                              {event.actor ??
                                "--"}
                            </strong>
                          </span>

                          <span>
                            Version{" "}
                            <strong>
                              {event.oldVersion ??
                                "--"}
                              {" → "}
                              {event.newVersion ??
                                "--"}
                            </strong>
                          </span>

                          <span>
                            Verified{" "}
                            <strong>
                              {event.verified
                                ? "Yes"
                                : "No"}
                            </strong>
                          </span>

                          <span>
                            Completed{" "}
                            <strong>
                              {formatTimestamp(
                                event.completedAt,
                              )}
                            </strong>
                          </span>
                        </div>

                        {event.error && (
                          <div className="secrets-security-panel__rotation-error">
                            <TriangleAlert
                              size={12}
                              strokeWidth={1.8}
                              aria-hidden="true"
                            />

                            <span>
                              {event.error}
                            </span>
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
              Findings
              ================================================= */}

          <div className="secrets-security-panel__section">
            <div className="secrets-security-panel__section-heading">
              <div>
                <h4>
                  Secret Findings
                </h4>

                <span>
                  Exposure, storage, lifecycle, privilege, usage, and revocation risks.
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
              secrets ? (
                <div className="secrets-security-panel__clear">
                  <CheckCircle2
                    size={20}
                    strokeWidth={1.8}
                    aria-hidden="true"
                  />

                  <div>
                    <strong>
                      No secret findings
                    </strong>

                    <span>
                      No secret-security findings are currently reported.
                    </span>
                  </div>
                </div>
              ) : (
                <EmptyState
                  title="Secret findings unavailable"
                  description="Secret exposure and lifecycle findings will appear here when scanning and secret inventory sources are connected."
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
              <div className="secrets-security-panel__findings">
                {findings.map(
                  (finding) => (
                    <button
                      key={finding.id}
                      type="button"
                      className={[
                        "secrets-security-panel__finding",
                        `secrets-security-panel__finding--${finding.severity}`,
                      ].join(" ")}
                      onClick={() =>
                        onFindingSelect?.(
                          finding,
                        )
                      }
                    >
                      <div className="secrets-security-panel__finding-icon">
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

                      <div className="secrets-security-panel__finding-copy">
                        <div className="secrets-security-panel__finding-heading">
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

                        <div className="secrets-security-panel__finding-meta">
                          <span>
                            Secret{" "}
                            <strong>
                              {finding.secret?.name ??
                                "--"}
                            </strong>
                          </span>

                          <span>
                            Source{" "}
                            <strong>
                              {finding.source ??
                                "--"}
                            </strong>
                          </span>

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

          {secrets && (
            <div className="secrets-security-panel__notice">
              <ShieldCheck
                size={16}
                strokeWidth={1.8}
                aria-hidden="true"
              />

              <div>
                <strong>
                  Secret values must never enter the security console
                </strong>

                <span>
                  This component should receive reference metadata and security posture only. Secret values, passwords, access tokens, private keys, signing keys, connection strings, recovery material, and reusable credentials must remain inside approved secret-management boundaries. Exposure response should rotate or revoke credentials through authoritative backend services and verify remediation before resolving findings.
                </span>
              </div>
            </div>
          )}

        </div>
      </CardContent>
    </Card>
  );
}


export default SecretsSecurityPanel;
