import {
  AlertOctagon,
  Archive,
  CheckCircle2,
  Clock3,
  Database,
  FileCheck2,
  HardDrive,
  Layers3,
  LockKeyhole,
  Scale,
  ShieldCheck,
  Snowflake,
  Trash2,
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

import "./AuditRetentionPanel.css";


/* =========================================================
   OSHA Console
   Audit Retention Panel
   ========================================================= */

export type AuditRetentionHealth =
  | "healthy"
  | "warning"
  | "critical"
  | "unknown";


export type AuditRetentionPolicyState =
  | "active"
  | "draft"
  | "paused"
  | "expired"
  | "superseded"
  | "invalid"
  | "unknown";


export type AuditStorageTier =
  | "hot"
  | "warm"
  | "cold"
  | "archive"
  | "immutable"
  | "unknown";


export type AuditLegalHoldState =
  | "active"
  | "pending"
  | "released"
  | "expired"
  | "failed"
  | "unknown";


export type AuditDeletionState =
  | "scheduled"
  | "held"
  | "processing"
  | "completed"
  | "failed"
  | "cancelled"
  | "unknown";


export type AuditRetentionExceptionSeverity =
  | "critical"
  | "high"
  | "medium"
  | "low"
  | "info";


export type AuditRetentionExceptionState =
  | "open"
  | "investigating"
  | "accepted"
  | "resolved"
  | "waived"
  | "unknown";


/* =========================================================
   Data Models
   ========================================================= */

export interface AuditRetentionPolicy {
  id: string;

  name: string;

  description?: string;

  state?: AuditRetentionPolicyState;

  status?: OperationalStatus;

  eventCategory?: string;

  environment?: string;

  tenantId?: string;

  retentionDays?: number | null;

  minimumRetentionDays?: number | null;

  maximumRetentionDays?: number | null;

  storageTier?: AuditStorageTier;

  immutableStorage?: boolean;

  legalHoldOverridesDeletion?: boolean;

  deletionEnabled?: boolean;

  deletionEvidenceRequired?: boolean;

  policyVersion?: string;

  owner?: string;

  recordCount?: number | null;

  storageBytes?: number | null;

  oldestRecordAt?: string;

  newestRecordAt?: string;

  lastEvaluatedAt?: string;

  nextEvaluationAt?: string;
}


export interface AuditLegalHold {
  id: string;

  name: string;

  description?: string;

  state?: AuditLegalHoldState;

  status?: OperationalStatus;

  caseId?: string;

  scope?: string;

  owner?: string;

  requestedBy?: string;

  approvedBy?: string;

  recordCount?: number | null;

  storageBytes?: number | null;

  appliedAt?: string;

  expiresAt?: string;

  releasedAt?: string;

  reason?: string;
}


export interface AuditDeletionRecord {
  id: string;

  policyId?: string;

  policyName?: string;

  state?: AuditDeletionState;

  status?: OperationalStatus;

  scope?: string;

  eventCategory?: string;

  recordCount?: number | null;

  storageBytes?: number | null;

  legalHoldBlockedCount?: number | null;

  evidenceId?: string;

  evidenceDigest?: string;

  requestedAt?: string;

  scheduledAt?: string;

  startedAt?: string;

  completedAt?: string;

  error?: string;
}


export interface AuditRetentionException {
  id: string;

  title: string;

  description?: string;

  severity: AuditRetentionExceptionSeverity;

  state?: AuditRetentionExceptionState;

  policyId?: string;

  legalHoldId?: string;

  owner?: string;

  recommendation?: string;

  detectedAt?: string;

  dueAt?: string;
}


export interface AuditRetentionSummary {
  status?: OperationalStatus;

  health?: AuditRetentionHealth;

  totalPolicies?: number | null;

  activePolicies?: number | null;

  invalidPolicies?: number | null;

  retainedRecords?: number | null;

  retainedBytes?: number | null;

  hotStorageBytes?: number | null;

  warmStorageBytes?: number | null;

  coldStorageBytes?: number | null;

  archiveStorageBytes?: number | null;

  immutableStorageBytes?: number | null;

  activeLegalHolds?: number | null;

  heldRecords?: number | null;

  heldBytes?: number | null;

  pendingDeletionRecords?: number | null;

  pendingDeletionBytes?: number | null;

  completedDeletions?: number | null;

  failedDeletions?: number | null;

  openExceptions?: number | null;

  criticalExceptions?: number | null;

  oldestRecordAt?: string;

  newestRecordAt?: string;

  lastPolicyEvaluationAt?: string;

  lastDeletionAt?: string;

  policies?: AuditRetentionPolicy[];

  legalHolds?: AuditLegalHold[];

  deletions?: AuditDeletionRecord[];

  exceptions?: AuditRetentionException[];
}


export interface AuditRetentionPanelProps {
  retention?: AuditRetentionSummary;

  loading?: boolean;

  title?: string;

  description?: string;

  onPolicySelect?: (
    policy: AuditRetentionPolicy,
  ) => void;

  onLegalHoldSelect?: (
    legalHold: AuditLegalHold,
  ) => void;

  onDeletionSelect?: (
    deletion: AuditDeletionRecord,
  ) => void;

  onExceptionSelect?: (
    exception: AuditRetentionException,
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


function formatBytes(
  value?: number | null,
): string {
  if (
    value === undefined ||
    value === null ||
    !Number.isFinite(value)
  ) {
    return "--";
  }

  const units = [
    "B",
    "KB",
    "MB",
    "GB",
    "TB",
    "PB",
    "EB",
  ];

  let size =
    Math.max(0, value);

  let index = 0;


  while (
    size >= 1024 &&
    index < units.length - 1
  ) {
    size /= 1024;
    index += 1;
  }


  return `${new Intl.NumberFormat(
    undefined,
    {
      maximumFractionDigits:
        index === 0
          ? 0
          : 2,
    },
  ).format(size)} ${units[index]}`;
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

  return `${displayNumber(value)} days`;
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
  health?: AuditRetentionHealth,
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
  health?: AuditRetentionHealth,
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


function policyStateLabel(
  state?: AuditRetentionPolicyState,
): string {
  switch (state) {
    case "active":
      return "Active";

    case "draft":
      return "Draft";

    case "paused":
      return "Paused";

    case "expired":
      return "Expired";

    case "superseded":
      return "Superseded";

    case "invalid":
      return "Invalid";

    default:
      return "Unknown";
  }
}


function policyStateStatus(
  state?: AuditRetentionPolicyState,
): OperationalStatus {
  switch (state) {
    case "active":
      return "healthy";

    case "draft":
    case "paused":
      return "warning";

    case "invalid":
      return "critical";

    case "expired":
    case "superseded":
      return "info";

    default:
      return "unknown";
  }
}


function storageTierLabel(
  tier?: AuditStorageTier,
): string {
  switch (tier) {
    case "hot":
      return "Hot";

    case "warm":
      return "Warm";

    case "cold":
      return "Cold";

    case "archive":
      return "Archive";

    case "immutable":
      return "Immutable";

    default:
      return "Unknown";
  }
}


function legalHoldStateLabel(
  state?: AuditLegalHoldState,
): string {
  switch (state) {
    case "active":
      return "Active";

    case "pending":
      return "Pending";

    case "released":
      return "Released";

    case "expired":
      return "Expired";

    case "failed":
      return "Failed";

    default:
      return "Unknown";
  }
}


function legalHoldStatus(
  state?: AuditLegalHoldState,
): OperationalStatus {
  switch (state) {
    case "active":
      return "healthy";

    case "pending":
      return "warning";

    case "failed":
      return "critical";

    case "released":
    case "expired":
      return "info";

    default:
      return "unknown";
  }
}


function deletionStateLabel(
  state?: AuditDeletionState,
): string {
  switch (state) {
    case "scheduled":
      return "Scheduled";

    case "held":
      return "Held";

    case "processing":
      return "Processing";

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


function deletionStatus(
  state?: AuditDeletionState,
): OperationalStatus {
  switch (state) {
    case "completed":
      return "healthy";

    case "scheduled":
    case "processing":
      return "info";

    case "held":
      return "warning";

    case "failed":
      return "critical";

    case "cancelled":
      return "warning";

    default:
      return "unknown";
  }
}


function severityLabel(
  severity: AuditRetentionExceptionSeverity,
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
  severity: AuditRetentionExceptionSeverity,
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


function exceptionStateLabel(
  state?: AuditRetentionExceptionState,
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


/* =========================================================
   Loading
   ========================================================= */

function RetentionSkeleton() {
  return (
    <div
      className="audit-retention-panel__policy audit-retention-panel__policy--loading"
      aria-hidden="true"
    >
      <div className="audit-retention-panel__skeleton-icon" />

      <div className="audit-retention-panel__skeleton-copy">
        <div className="audit-retention-panel__skeleton audit-retention-panel__skeleton--title" />

        <div className="audit-retention-panel__skeleton audit-retention-panel__skeleton--description" />

        <div className="audit-retention-panel__skeleton audit-retention-panel__skeleton--metadata" />
      </div>
    </div>
  );
}


/* =========================================================
   AuditRetentionPanel
   ========================================================= */

export function AuditRetentionPanel({
  retention,
  loading = false,
  title = "Audit Retention",
  description = "Retention policies, legal holds, immutable storage, storage tiers, record age, pending deletion, deletion evidence, and policy exceptions.",
  onPolicySelect,
  onLegalHoldSelect,
  onDeletionSelect,
  onExceptionSelect,
  className,
}: AuditRetentionPanelProps) {
  const policies =
    retention?.policies ??
    [];

  const legalHolds =
    retention?.legalHolds ??
    [];

  const deletions =
    retention?.deletions ??
    [];

  const exceptions =
    retention?.exceptions ??
    [];

  const classes = [
    "audit-retention-panel",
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
          <Archive
            size={16}
            strokeWidth={1.8}
          />
        }
        action={
          !loading ? (
            <StatusBadge
              status={
                retention?.status ??
                healthStatus(
                  retention?.health,
                )
              }
              label={
                retention
                  ? healthLabel(
                      retention.health,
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
          className="audit-retention-panel__content"
          aria-busy={loading}
        >
          {loading && (
            <span
              className="audit-retention-panel__sr-only"
              role="status"
            >
              Loading audit retention data.
            </span>
          )}


          {/* =================================================
              Summary
              ================================================= */}

          <div className="audit-retention-panel__summary">
            <div>
              <Archive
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
                      retention?.totalPolicies,
                    )}
              </strong>
            </div>

            <div className="audit-retention-panel__summary--healthy">
              <CheckCircle2
                size={16}
                strokeWidth={1.8}
                aria-hidden="true"
              />

              <span>
                Active Policies
              </span>

              <strong>
                {loading
                  ? "--"
                  : displayNumber(
                      retention?.activePolicies,
                    )}
              </strong>
            </div>

            <div className="audit-retention-panel__summary--hold">
              <LockKeyhole
                size={16}
                strokeWidth={1.8}
                aria-hidden="true"
              />

              <span>
                Legal Holds
              </span>

              <strong>
                {loading
                  ? "--"
                  : displayNumber(
                      retention?.activeLegalHolds,
                    )}
              </strong>
            </div>

            <div className="audit-retention-panel__summary--critical">
              <AlertOctagon
                size={16}
                strokeWidth={1.8}
                aria-hidden="true"
              />

              <span>
                Exceptions
              </span>

              <strong>
                {loading
                  ? "--"
                  : displayNumber(
                      retention?.openExceptions,
                    )}
              </strong>
            </div>
          </div>


          {/* =================================================
              Retained Data
              ================================================= */}

          <div className="audit-retention-panel__section">
            <div className="audit-retention-panel__section-heading">
              <div>
                <h4>
                  Retained Audit Data
                </h4>

                <span>
                  Retained records, storage volume, and record-age boundaries.
                </span>
              </div>
            </div>

            <div className="audit-retention-panel__inventory">
              <div>
                <FileCheck2
                  size={15}
                  strokeWidth={1.8}
                  aria-hidden="true"
                />

                <span>
                  Retained Records
                </span>

                <strong>
                  {displayNumber(
                    retention?.retainedRecords,
                  )}
                </strong>
              </div>

              <div>
                <HardDrive
                  size={15}
                  strokeWidth={1.8}
                  aria-hidden="true"
                />

                <span>
                  Retained Storage
                </span>

                <strong>
                  {formatBytes(
                    retention?.retainedBytes,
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
                  Oldest Record
                </span>

                <strong>
                  {formatTimestamp(
                    retention?.oldestRecordAt,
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
                  Newest Record
                </span>

                <strong>
                  {formatTimestamp(
                    retention?.newestRecordAt,
                  )}
                </strong>
              </div>
            </div>
          </div>


          {/* =================================================
              Storage Tiers
              ================================================= */}

          <div className="audit-retention-panel__section">
            <div className="audit-retention-panel__section-heading">
              <div>
                <h4>
                  Storage Tiers
                </h4>

                <span>
                  Audit data distribution across operational and archival storage.
                </span>
              </div>
            </div>

            <div className="audit-retention-panel__tiers">
              <div>
                <Database
                  size={15}
                  strokeWidth={1.8}
                  aria-hidden="true"
                />

                <span>
                  Hot
                </span>

                <strong>
                  {formatBytes(
                    retention?.hotStorageBytes,
                  )}
                </strong>
              </div>

              <div>
                <Layers3
                  size={15}
                  strokeWidth={1.8}
                  aria-hidden="true"
                />

                <span>
                  Warm
                </span>

                <strong>
                  {formatBytes(
                    retention?.warmStorageBytes,
                  )}
                </strong>
              </div>

              <div>
                <Snowflake
                  size={15}
                  strokeWidth={1.8}
                  aria-hidden="true"
                />

                <span>
                  Cold
                </span>

                <strong>
                  {formatBytes(
                    retention?.coldStorageBytes,
                  )}
                </strong>
              </div>

              <div>
                <Archive
                  size={15}
                  strokeWidth={1.8}
                  aria-hidden="true"
                />

                <span>
                  Archive
                </span>

                <strong>
                  {formatBytes(
                    retention?.archiveStorageBytes,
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
                  Immutable
                </span>

                <strong>
                  {formatBytes(
                    retention?.immutableStorageBytes,
                  )}
                </strong>
              </div>
            </div>
          </div>


          {/* =================================================
              Deletion Posture
              ================================================= */}

          <div className="audit-retention-panel__section">
            <div className="audit-retention-panel__section-heading">
              <div>
                <h4>
                  Deletion Posture
                </h4>

                <span>
                  Records eligible for deletion, completed deletion jobs, and failures.
                </span>
              </div>
            </div>

            <div className="audit-retention-panel__deletion-summary">
              <div>
                <Trash2
                  size={15}
                  strokeWidth={1.8}
                  aria-hidden="true"
                />

                <span>
                  Pending Records
                </span>

                <strong>
                  {displayNumber(
                    retention?.pendingDeletionRecords,
                  )}
                </strong>
              </div>

              <div>
                <HardDrive
                  size={15}
                  strokeWidth={1.8}
                  aria-hidden="true"
                />

                <span>
                  Pending Storage
                </span>

                <strong>
                  {formatBytes(
                    retention?.pendingDeletionBytes,
                  )}
                </strong>
              </div>

              <div>
                <CheckCircle2
                  size={15}
                  strokeWidth={1.8}
                  aria-hidden="true"
                />

                <span>
                  Completed Jobs
                </span>

                <strong>
                  {displayNumber(
                    retention?.completedDeletions,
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
                  Failed Jobs
                </span>

                <strong>
                  {displayNumber(
                    retention?.failedDeletions,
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
                  Last Deletion
                </span>

                <strong>
                  {formatTimestamp(
                    retention?.lastDeletionAt,
                  )}
                </strong>
              </div>
            </div>
          </div>


          {/* =================================================
              Retention Policies
              ================================================= */}

          <div className="audit-retention-panel__section">
            <div className="audit-retention-panel__section-heading">
              <div>
                <h4>
                  Retention Policies
                </h4>

                <span>
                  Retention duration, storage tier, immutability, and deletion controls.
                </span>
              </div>

              {!loading && (
                <strong>
                  {policies.length}
                </strong>
              )}
            </div>


            {loading ? (
              <div className="audit-retention-panel__policies">
                {Array.from({
                  length: 4,
                }).map((_, index) => (
                  <RetentionSkeleton
                    key={index}
                  />
                ))}
              </div>
            ) : policies.length === 0 ? (
              <EmptyState
                title="No retention policies"
                description="Audit retention policies will appear here when the retention service is connected."
                icon={
                  <Archive
                    size={25}
                    strokeWidth={1.8}
                  />
                }
                compact
              />
            ) : (
              <div className="audit-retention-panel__policies">
                {policies.map(
                  (policy) => (
                    <button
                      key={policy.id}
                      type="button"
                      className={[
                        "audit-retention-panel__policy",
                        `audit-retention-panel__policy--${policy.state ?? "unknown"}`,
                      ].join(" ")}
                      onClick={() =>
                        onPolicySelect?.(
                          policy,
                        )
                      }
                      aria-label={[
                        policy.name,
                        policyStateLabel(
                          policy.state,
                        ),
                        formatDays(
                          policy.retentionDays,
                        ),
                        storageTierLabel(
                          policy.storageTier,
                        ),
                      ].join(", ")}
                    >
                      <div className="audit-retention-panel__policy-icon">
                        {policy.state ===
                        "active" ? (
                          <CheckCircle2
                            size={17}
                            strokeWidth={1.8}
                            aria-hidden="true"
                          />
                        ) : policy.state ===
                          "invalid" ? (
                          <XCircle
                            size={17}
                            strokeWidth={1.8}
                            aria-hidden="true"
                          />
                        ) : (
                          <Archive
                            size={17}
                            strokeWidth={1.8}
                            aria-hidden="true"
                          />
                        )}
                      </div>

                      <div className="audit-retention-panel__policy-copy">
                        <div className="audit-retention-panel__policy-heading">
                          <div>
                            <span>
                              {policy.eventCategory ??
                                "All audit events"}
                              {" · "}
                              {storageTierLabel(
                                policy.storageTier,
                              )}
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
                            `${formatDays(
                              policy.retentionDays,
                            )} retention policy`}
                        </p>

                        <div className="audit-retention-panel__policy-meta">
                          <span>
                            Version{" "}
                            <strong>
                              {policy.policyVersion ??
                                "--"}
                            </strong>
                          </span>

                          <span>
                            Retention{" "}
                            <strong>
                              {formatDays(
                                policy.retentionDays,
                              )}
                            </strong>
                          </span>

                          <span>
                            Records{" "}
                            <strong>
                              {displayNumber(
                                policy.recordCount,
                              )}
                            </strong>
                          </span>

                          <span>
                            Storage{" "}
                            <strong>
                              {formatBytes(
                                policy.storageBytes,
                              )}
                            </strong>
                          </span>

                          {policy.owner && (
                            <span>
                              Owner{" "}
                              <strong>
                                {policy.owner}
                              </strong>
                            </span>
                          )}
                        </div>

                        <div className="audit-retention-panel__policy-controls">
                          <StatusBadge
                            status={
                              policy.immutableStorage
                                ? "healthy"
                                : "warning"
                            }
                            label={
                              policy.immutableStorage
                                ? "Immutable"
                                : "Mutable"
                            }
                            size="sm"
                          />

                          <StatusBadge
                            status={
                              policy.legalHoldOverridesDeletion
                                ? "healthy"
                                : "warning"
                            }
                            label={
                              policy.legalHoldOverridesDeletion
                                ? "Hold protected"
                                : "Hold protection unknown"
                            }
                            size="sm"
                          />

                          <StatusBadge
                            status={
                              policy.deletionEvidenceRequired
                                ? "healthy"
                                : "info"
                            }
                            label={
                              policy.deletionEvidenceRequired
                                ? "Deletion evidence"
                                : "Evidence not required"
                            }
                            size="sm"
                          />
                        </div>
                      </div>
                    </button>
                  ),
                )}
              </div>
            )}
          </div>


          {/* =================================================
              Legal Holds
              ================================================= */}

          <div className="audit-retention-panel__section">
            <div className="audit-retention-panel__section-heading">
              <div>
                <h4>
                  Legal Holds
                </h4>

                <span>
                  Preservation directives that override normal deletion schedules.
                </span>
              </div>

              {!loading && (
                <strong>
                  {legalHolds.length}
                </strong>
              )}
            </div>


            {!loading &&
            legalHolds.length === 0 ? (
              <EmptyState
                title="No legal holds"
                description="Legal and investigative preservation holds will appear here when hold management is connected."
                icon={
                  <Scale
                    size={24}
                    strokeWidth={1.8}
                  />
                }
                compact
              />
            ) : !loading ? (
              <div className="audit-retention-panel__holds">
                {legalHolds.map(
                  (legalHold) => (
                    <button
                      key={legalHold.id}
                      type="button"
                      className={[
                        "audit-retention-panel__hold",
                        `audit-retention-panel__hold--${legalHold.state ?? "unknown"}`,
                      ].join(" ")}
                      onClick={() =>
                        onLegalHoldSelect?.(
                          legalHold,
                        )
                      }
                    >
                      <div className="audit-retention-panel__hold-heading">
                        <div>
                          <span>
                            {legalHold.caseId
                              ? `Case ${legalHold.caseId}`
                              : "Legal hold"}
                          </span>

                          <strong>
                            {legalHold.name}
                          </strong>
                        </div>

                        <StatusBadge
                          status={
                            legalHold.status ??
                            legalHoldStatus(
                              legalHold.state,
                            )
                          }
                          label={
                            legalHoldStateLabel(
                              legalHold.state,
                            )
                          }
                          size="sm"
                          showDot
                        />
                      </div>

                      {legalHold.description && (
                        <p>
                          {legalHold.description}
                        </p>
                      )}

                      <div className="audit-retention-panel__hold-meta">
                        <span>
                          Records{" "}
                          <strong>
                            {displayNumber(
                              legalHold.recordCount,
                            )}
                          </strong>
                        </span>

                        <span>
                          Storage{" "}
                          <strong>
                            {formatBytes(
                              legalHold.storageBytes,
                            )}
                          </strong>
                        </span>

                        <span>
                          Owner{" "}
                          <strong>
                            {legalHold.owner ??
                              "--"}
                          </strong>
                        </span>

                        <span>
                          Expires{" "}
                          <strong>
                            {formatTimestamp(
                              legalHold.expiresAt,
                            )}
                          </strong>
                        </span>
                      </div>
                    </button>
                  ),
                )}
              </div>
            ) : null}
          </div>


          {/* =================================================
              Deletion Evidence
              ================================================= */}

          <div className="audit-retention-panel__section">
            <div className="audit-retention-panel__section-heading">
              <div>
                <h4>
                  Deletion Evidence
                </h4>

                <span>
                  Scheduled deletion, hold exclusions, completion, and evidence digests.
                </span>
              </div>

              {!loading && (
                <strong>
                  {deletions.length}
                </strong>
              )}
            </div>


            {!loading &&
            deletions.length === 0 ? (
              <EmptyState
                title="No deletion activity"
                description="Retention-driven deletion jobs and evidence will appear here when deletion processing is connected."
                icon={
                  <Trash2
                    size={24}
                    strokeWidth={1.8}
                  />
                }
                compact
              />
            ) : !loading ? (
              <div className="audit-retention-panel__deletions">
                {deletions.map(
                  (deletion) => (
                    <button
                      key={deletion.id}
                      type="button"
                      className={[
                        "audit-retention-panel__deletion",
                        `audit-retention-panel__deletion--${deletion.state ?? "unknown"}`,
                      ].join(" ")}
                      onClick={() =>
                        onDeletionSelect?.(
                          deletion,
                        )
                      }
                    >
                      <div className="audit-retention-panel__deletion-icon">
                        {deletion.state ===
                        "completed" ? (
                          <CheckCircle2
                            size={16}
                            strokeWidth={1.8}
                            aria-hidden="true"
                          />
                        ) : deletion.state ===
                          "failed" ? (
                          <XCircle
                            size={16}
                            strokeWidth={1.8}
                            aria-hidden="true"
                          />
                        ) : deletion.state ===
                          "held" ? (
                          <LockKeyhole
                            size={16}
                            strokeWidth={1.8}
                            aria-hidden="true"
                          />
                        ) : (
                          <Trash2
                            size={16}
                            strokeWidth={1.8}
                            aria-hidden="true"
                          />
                        )}
                      </div>

                      <div className="audit-retention-panel__deletion-copy">
                        <div className="audit-retention-panel__deletion-heading">
                          <div>
                            <span>
                              {deletion.eventCategory ??
                                deletion.scope ??
                                "Audit records"}
                            </span>

                            <strong>
                              {deletion.policyName ??
                                deletion.policyId ??
                                deletion.id}
                            </strong>
                          </div>

                          <StatusBadge
                            status={
                              deletion.status ??
                              deletionStatus(
                                deletion.state,
                              )
                            }
                            label={
                              deletionStateLabel(
                                deletion.state,
                              )
                            }
                            size="sm"
                          />
                        </div>

                        <div className="audit-retention-panel__deletion-meta">
                          <span>
                            Records{" "}
                            <strong>
                              {displayNumber(
                                deletion.recordCount,
                              )}
                            </strong>
                          </span>

                          <span>
                            Storage{" "}
                            <strong>
                              {formatBytes(
                                deletion.storageBytes,
                              )}
                            </strong>
                          </span>

                          <span>
                            Held{" "}
                            <strong>
                              {displayNumber(
                                deletion.legalHoldBlockedCount,
                              )}
                            </strong>
                          </span>

                          <span>
                            Completed{" "}
                            <strong>
                              {formatTimestamp(
                                deletion.completedAt,
                              )}
                            </strong>
                          </span>
                        </div>

                        {deletion.evidenceId && (
                          <div className="audit-retention-panel__deletion-evidence">
                            <FileCheck2
                              size={12}
                              strokeWidth={1.8}
                              aria-hidden="true"
                            />

                            <span>
                              Evidence{" "}
                              <strong>
                                {deletion.evidenceId}
                              </strong>
                            </span>
                          </div>
                        )}

                        {deletion.error && (
                          <div className="audit-retention-panel__deletion-error">
                            <TriangleAlert
                              size={12}
                              strokeWidth={1.8}
                              aria-hidden="true"
                            />

                            <span>
                              {deletion.error}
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
              Exceptions
              ================================================= */}

          <div className="audit-retention-panel__section">
            <div className="audit-retention-panel__section-heading">
              <div>
                <h4>
                  Retention Exceptions
                </h4>

                <span>
                  Invalid policies, missing protection, deletion failures, and custody risks.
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
              retention ? (
                <div className="audit-retention-panel__clear">
                  <CheckCircle2
                    size={20}
                    strokeWidth={1.8}
                    aria-hidden="true"
                  />

                  <div>
                    <strong>
                      No retention exceptions
                    </strong>

                    <span>
                      No open audit-retention exceptions are currently reported.
                    </span>
                  </div>
                </div>
              ) : (
                <EmptyState
                  title="Retention exceptions unavailable"
                  description="Retention-policy and deletion exceptions will appear here when retention analysis is connected."
                  icon={
                    <AlertOctagon
                      size={24}
                      strokeWidth={1.8}
                    />
                  }
                  compact
                />
              )
            ) : !loading ? (
              <div className="audit-retention-panel__exceptions">
                {exceptions.map(
                  (exception) => (
                    <button
                      key={exception.id}
                      type="button"
                      className={[
                        "audit-retention-panel__exception",
                        `audit-retention-panel__exception--${exception.severity}`,
                      ].join(" ")}
                      onClick={() =>
                        onExceptionSelect?.(
                          exception,
                        )
                      }
                    >
                      <div className="audit-retention-panel__exception-icon">
                        {exception.severity ===
                          "critical" ||
                        exception.severity ===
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

                      <div className="audit-retention-panel__exception-copy">
                        <div className="audit-retention-panel__exception-heading">
                          <div>
                            <strong>
                              {exception.title}
                            </strong>

                            <span>
                              {exceptionStateLabel(
                                exception.state,
                              )}
                            </span>
                          </div>

                          <StatusBadge
                            status={
                              severityStatus(
                                exception.severity,
                              )
                            }
                            label={
                              severityLabel(
                                exception.severity,
                              )
                            }
                            size="sm"
                            showDot
                          />
                        </div>

                        {exception.description && (
                          <p>
                            {exception.description}
                          </p>
                        )}

                        <div className="audit-retention-panel__exception-meta">
                          {exception.policyId && (
                            <span>
                              Policy{" "}
                              <strong>
                                {exception.policyId}
                              </strong>
                            </span>
                          )}

                          {exception.legalHoldId && (
                            <span>
                              Hold{" "}
                              <strong>
                                {exception.legalHoldId}
                              </strong>
                            </span>
                          )}

                          {exception.owner && (
                            <span>
                              Owner{" "}
                              <strong>
                                {exception.owner}
                              </strong>
                            </span>
                          )}

                          <span>
                            Detected{" "}
                            <strong>
                              {formatTimestamp(
                                exception.detectedAt,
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

          {retention && (
            <div className="audit-retention-panel__notice">
              <ShieldCheck
                size={16}
                strokeWidth={1.8}
                aria-hidden="true"
              />

              <div>
                <strong>
                  Retention and deletion must remain server-authoritative
                </strong>

                <span>
                  Policy evaluation and deletion must revalidate tenant scope, record category, minimum retention, legal holds, immutable-storage commitments, regulatory requirements, policy version, authorization, deletion evidence, and audit history. UI state must never bypass a hold or directly delete audit evidence.
                </span>
              </div>
            </div>
          )}

        </div>
      </CardContent>
    </Card>
  );
}


export default AuditRetentionPanel;
