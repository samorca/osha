import {
  AlertOctagon,
  Archive,
  CheckCircle2,
  Clock3,
  Download,
  FileArchive,
  FileCheck2,
  FileOutput,
  LoaderCircle,
  LockKeyhole,
  ShieldCheck,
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

import "./AuditExportPanel.css";


/* =========================================================
   OSHA Console
   Audit Export Panel
   ========================================================= */

export type AuditExportState =
  | "requested"
  | "authorizing"
  | "queued"
  | "generating"
  | "ready"
  | "downloaded"
  | "expired"
  | "cancelled"
  | "failed"
  | "unknown";


export type AuditExportFormat =
  | "csv"
  | "json"
  | "jsonl"
  | "parquet"
  | "pdf"
  | "zip"
  | "signed-bundle"
  | "other";


export type AuditExportScope =
  | "events"
  | "access"
  | "decisions"
  | "complete-audit"
  | "evidence"
  | "custom";


export type AuditExportIntegrityState =
  | "verified"
  | "unverified"
  | "invalid"
  | "not-generated"
  | "unknown";


export type AuditExportAuthorizationState =
  | "pending"
  | "authorized"
  | "denied"
  | "expired"
  | "not-required"
  | "unknown";


export type AuditExportRedactionState =
  | "complete"
  | "partial"
  | "failed"
  | "not-required"
  | "unknown";


/* =========================================================
   Models
   ========================================================= */

export interface AuditExportRequester {
  id?: string;

  displayName?: string;

  email?: string;

  type?:
    | "user"
    | "service"
    | "automation"
    | "system"
    | "unknown";
}


export interface AuditExportManifest {
  id?: string;

  version?: string;

  recordCount?: number | null;

  fileCount?: number | null;

  digestAlgorithm?: string;

  digest?: string;

  signatureAlgorithm?: string;

  signatureId?: string;

  signedAt?: string;

  verifiedAt?: string;
}


export interface AuditExportRecord {
  id: string;

  name: string;

  description?: string;

  state?: AuditExportState;

  status?: OperationalStatus;

  format: AuditExportFormat;

  scope: AuditExportScope;

  requester: AuditExportRequester;

  authorizationState?: AuditExportAuthorizationState;

  authorizedBy?: string;

  authorizationReason?: string;

  redactionState?: AuditExportRedactionState;

  integrityState?: AuditExportIntegrityState;

  querySummary?: string;

  environment?: string;

  tenantId?: string;

  dateRangeStart?: string;

  dateRangeEnd?: string;

  recordCount?: number | null;

  fileCount?: number | null;

  sizeBytes?: number | null;

  progress?: number | null;

  downloadCount?: number | null;

  maximumDownloads?: number | null;

  encrypted?: boolean;

  passwordProtected?: boolean;

  legalHoldIncluded?: boolean;

  manifest?: AuditExportManifest;

  requestedAt?: string;

  authorizedAt?: string;

  startedAt?: string;

  completedAt?: string;

  downloadedAt?: string;

  expiresAt?: string;

  error?: string;
}


export interface AuditExportSummary {
  status?: OperationalStatus;

  totalExports?: number | null;

  pendingExports?: number | null;

  generatingExports?: number | null;

  readyExports?: number | null;

  failedExports?: number | null;

  expiredExports?: number | null;

  exportedRecords?: number | null;

  exportedBytes?: number | null;

  verifiedExports?: number | null;

  unverifiedExports?: number | null;

  deniedRequests?: number | null;

  redactionFailures?: number | null;

  lastExportAt?: string;

  exports?: AuditExportRecord[];
}


export interface AuditExportPanelProps {
  exports?: AuditExportSummary;

  loading?: boolean;

  title?: string;

  description?: string;

  onExportSelect?: (
    auditExport: AuditExportRecord,
  ) => void;

  onDownload?: (
    auditExport: AuditExportRecord,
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


function normalizeProgress(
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


function formatProgress(
  value?: number | null,
): string {
  const progress =
    normalizeProgress(value);

  if (progress === null) {
    return "--";
  }

  return new Intl.NumberFormat(
    undefined,
    {
      style: "percent",
      maximumFractionDigits: 0,
    },
  ).format(progress);
}


function progressWidth(
  value?: number | null,
): string {
  const progress =
    normalizeProgress(value);

  return progress === null
    ? "0%"
    : `${progress * 100}%`;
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


function exportStateLabel(
  state?: AuditExportState,
): string {
  switch (state) {
    case "requested":
      return "Requested";

    case "authorizing":
      return "Authorizing";

    case "queued":
      return "Queued";

    case "generating":
      return "Generating";

    case "ready":
      return "Ready";

    case "downloaded":
      return "Downloaded";

    case "expired":
      return "Expired";

    case "cancelled":
      return "Cancelled";

    case "failed":
      return "Failed";

    default:
      return "Unknown";
  }
}


function exportStateStatus(
  state?: AuditExportState,
): OperationalStatus {
  switch (state) {
    case "ready":
    case "downloaded":
      return "healthy";

    case "requested":
    case "authorizing":
    case "queued":
    case "generating":
      return "info";

    case "expired":
    case "cancelled":
      return "warning";

    case "failed":
      return "critical";

    default:
      return "unknown";
  }
}


function formatLabel(
  format: AuditExportFormat,
): string {
  switch (format) {
    case "csv":
      return "CSV";

    case "json":
      return "JSON";

    case "jsonl":
      return "JSON Lines";

    case "parquet":
      return "Parquet";

    case "pdf":
      return "PDF";

    case "zip":
      return "ZIP";

    case "signed-bundle":
      return "Signed Bundle";

    default:
      return "Other";
  }
}


function scopeLabel(
  scope: AuditExportScope,
): string {
  switch (scope) {
    case "events":
      return "Audit Events";

    case "access":
      return "Access Audit";

    case "decisions":
      return "Decision Audit";

    case "complete-audit":
      return "Complete Audit";

    case "evidence":
      return "Evidence Package";

    default:
      return "Custom";
  }
}


function authorizationLabel(
  state?: AuditExportAuthorizationState,
): string {
  switch (state) {
    case "pending":
      return "Pending";

    case "authorized":
      return "Authorized";

    case "denied":
      return "Denied";

    case "expired":
      return "Expired";

    case "not-required":
      return "Not Required";

    default:
      return "Unknown";
  }
}


function authorizationStatus(
  state?: AuditExportAuthorizationState,
): OperationalStatus {
  switch (state) {
    case "authorized":
      return "healthy";

    case "pending":
      return "warning";

    case "denied":
    case "expired":
      return "critical";

    case "not-required":
      return "info";

    default:
      return "unknown";
  }
}


function integrityLabel(
  state?: AuditExportIntegrityState,
): string {
  switch (state) {
    case "verified":
      return "Verified";

    case "unverified":
      return "Unverified";

    case "invalid":
      return "Invalid";

    case "not-generated":
      return "Not Generated";

    default:
      return "Unknown";
  }
}


function integrityStatus(
  state?: AuditExportIntegrityState,
): OperationalStatus {
  switch (state) {
    case "verified":
      return "healthy";

    case "unverified":
      return "warning";

    case "invalid":
      return "critical";

    case "not-generated":
      return "info";

    default:
      return "unknown";
  }
}


function redactionLabel(
  state?: AuditExportRedactionState,
): string {
  switch (state) {
    case "complete":
      return "Complete";

    case "partial":
      return "Partial";

    case "failed":
      return "Failed";

    case "not-required":
      return "Not Required";

    default:
      return "Unknown";
  }
}


function redactionStatus(
  state?: AuditExportRedactionState,
): OperationalStatus {
  switch (state) {
    case "complete":
      return "healthy";

    case "partial":
      return "warning";

    case "failed":
      return "critical";

    case "not-required":
      return "info";

    default:
      return "unknown";
  }
}


function requesterName(
  requester: AuditExportRequester,
): string {
  return (
    requester.displayName ??
    requester.email ??
    requester.id ??
    "Unknown requester"
  );
}


function canDownload(
  auditExport: AuditExportRecord,
): boolean {
  return (
    (
      auditExport.state === "ready" ||
      auditExport.state === "downloaded"
    ) &&
    auditExport.authorizationState !==
      "denied" &&
    auditExport.integrityState !==
      "invalid"
  );
}


/* =========================================================
   Loading
   ========================================================= */

function ExportSkeleton() {
  return (
    <div
      className="audit-export-panel__export audit-export-panel__export--loading"
      aria-hidden="true"
    >
      <div className="audit-export-panel__skeleton-icon" />

      <div className="audit-export-panel__skeleton-copy">
        <div className="audit-export-panel__skeleton audit-export-panel__skeleton--title" />

        <div className="audit-export-panel__skeleton audit-export-panel__skeleton--description" />

        <div className="audit-export-panel__skeleton audit-export-panel__skeleton--metadata" />
      </div>
    </div>
  );
}


/* =========================================================
   AuditExportPanel
   ========================================================= */

export function AuditExportPanel({
  exports,
  loading = false,
  title = "Audit Exports",
  description = "Authorized audit export requests, generation progress, redaction, evidence manifests, integrity verification, expiration, and download activity.",
  onExportSelect,
  onDownload,
  className,
}: AuditExportPanelProps) {
  const exportRecords =
    exports?.exports ??
    [];

  const classes = [
    "audit-export-panel",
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
          <FileOutput
            size={16}
            strokeWidth={1.8}
          />
        }
        action={
          !loading ? (
            <StatusBadge
              status={
                exports?.status ??
                "unknown"
              }
              label={
                exports
                  ? "Export posture"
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
          className="audit-export-panel__content"
          aria-busy={loading}
        >
          {loading && (
            <span
              className="audit-export-panel__sr-only"
              role="status"
            >
              Loading audit exports.
            </span>
          )}


          {/* =================================================
              Summary
              ================================================= */}

          <div className="audit-export-panel__summary">
            <div>
              <FileOutput
                size={16}
                strokeWidth={1.8}
                aria-hidden="true"
              />

              <span>
                Exports
              </span>

              <strong>
                {loading
                  ? "--"
                  : displayNumber(
                      exports?.totalExports,
                    )}
              </strong>
            </div>

            <div className="audit-export-panel__summary--pending">
              <Clock3
                size={16}
                strokeWidth={1.8}
                aria-hidden="true"
              />

              <span>
                Pending
              </span>

              <strong>
                {loading
                  ? "--"
                  : displayNumber(
                      exports?.pendingExports,
                    )}
              </strong>
            </div>

            <div className="audit-export-panel__summary--healthy">
              <CheckCircle2
                size={16}
                strokeWidth={1.8}
                aria-hidden="true"
              />

              <span>
                Ready
              </span>

              <strong>
                {loading
                  ? "--"
                  : displayNumber(
                      exports?.readyExports,
                    )}
              </strong>
            </div>

            <div className="audit-export-panel__summary--critical">
              <XCircle
                size={16}
                strokeWidth={1.8}
                aria-hidden="true"
              />

              <span>
                Failed
              </span>

              <strong>
                {loading
                  ? "--"
                  : displayNumber(
                      exports?.failedExports,
                    )}
              </strong>
            </div>
          </div>


          {/* =================================================
              Export Volume
              ================================================= */}

          <div className="audit-export-panel__section">
            <div className="audit-export-panel__section-heading">
              <div>
                <h4>
                  Export Volume
                </h4>

                <span>
                  Exported records, evidence size, verification, and recent activity.
                </span>
              </div>
            </div>

            <div className="audit-export-panel__volume">
              <div>
                <FileCheck2
                  size={15}
                  strokeWidth={1.8}
                  aria-hidden="true"
                />

                <span>
                  Exported Records
                </span>

                <strong>
                  {displayNumber(
                    exports?.exportedRecords,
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
                  Exported Size
                </span>

                <strong>
                  {formatBytes(
                    exports?.exportedBytes,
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
                  Verified Exports
                </span>

                <strong>
                  {displayNumber(
                    exports?.verifiedExports,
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
                  Last Export
                </span>

                <strong>
                  {formatTimestamp(
                    exports?.lastExportAt,
                  )}
                </strong>
              </div>
            </div>
          </div>


          {/* =================================================
              Risk Posture
              ================================================= */}

          <div className="audit-export-panel__section">
            <div className="audit-export-panel__section-heading">
              <div>
                <h4>
                  Export Risk Posture
                </h4>

                <span>
                  Authorization, redaction, verification, and expiration exceptions.
                </span>
              </div>
            </div>

            <div className="audit-export-panel__risks">
              <div>
                <LoaderCircle
                  size={15}
                  strokeWidth={1.8}
                  aria-hidden="true"
                />

                <span>
                  Generating
                </span>

                <strong>
                  {displayNumber(
                    exports?.generatingExports,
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
                  Denied Requests
                </span>

                <strong>
                  {displayNumber(
                    exports?.deniedRequests,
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
                  Redaction Failures
                </span>

                <strong>
                  {displayNumber(
                    exports?.redactionFailures,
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
                  Unverified
                </span>

                <strong>
                  {displayNumber(
                    exports?.unverifiedExports,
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
                  Expired
                </span>

                <strong>
                  {displayNumber(
                    exports?.expiredExports,
                  )}
                </strong>
              </div>
            </div>
          </div>


          {/* =================================================
              Export Requests
              ================================================= */}

          <div className="audit-export-panel__section">
            <div className="audit-export-panel__section-heading">
              <div>
                <h4>
                  Export Requests
                </h4>

                <span>
                  Authorized audit exports, evidence packages, and generation status.
                </span>
              </div>

              {!loading && (
                <strong
                  role="status"
                  aria-live="polite"
                  aria-atomic="true"
                >
                  <span className="audit-export-panel__sr-only">
                    Audit exports:{" "}
                  </span>

                  {exportRecords.length}
                </strong>
              )}
            </div>


            {loading ? (
              <div className="audit-export-panel__exports">
                {Array.from({
                  length: 4,
                }).map((_, index) => (
                  <ExportSkeleton
                    key={index}
                  />
                ))}
              </div>
            ) : exportRecords.length === 0 ? (
              <EmptyState
                title="No audit exports"
                description="Authorized audit exports and evidence packages will appear here when the export service is connected."
                icon={
                  <FileOutput
                    size={25}
                    strokeWidth={1.8}
                  />
                }
                compact
              />
            ) : (
              <div className="audit-export-panel__exports">
                {exportRecords.map(
                  (auditExport) => (
                    <div
                      key={auditExport.id}
                      className={[
                        "audit-export-panel__export",
                        `audit-export-panel__export--${auditExport.state ?? "unknown"}`,
                      ].join(" ")}
                    >
                      <button
                        type="button"
                        className="audit-export-panel__export-main"
                        aria-label={[
                          auditExport.name,
                          scopeLabel(
                            auditExport.scope,
                          ),
                          formatLabel(
                            auditExport.format,
                          ),
                          exportStateLabel(
                            auditExport.state,
                          ),
                        ].join(", ")}
                        onClick={() =>
                          onExportSelect?.(
                            auditExport,
                          )
                        }
                      >
                        <div className="audit-export-panel__export-icon">
                          {auditExport.state ===
                            "ready" ||
                          auditExport.state ===
                            "downloaded" ? (
                            <CheckCircle2
                              size={17}
                              strokeWidth={1.8}
                              aria-hidden="true"
                            />
                          ) : auditExport.state ===
                            "failed" ? (
                            <XCircle
                              size={17}
                              strokeWidth={1.8}
                              aria-hidden="true"
                            />
                          ) : auditExport.state ===
                              "generating" ||
                            auditExport.state ===
                              "queued" ? (
                            <LoaderCircle
                              size={17}
                              strokeWidth={1.8}
                              aria-hidden="true"
                            />
                          ) : (
                            <FileArchive
                              size={17}
                              strokeWidth={1.8}
                              aria-hidden="true"
                            />
                          )}
                        </div>

                        <div className="audit-export-panel__export-copy">
                          <div className="audit-export-panel__export-heading">
                            <div>
                              <span>
                                {scopeLabel(
                                  auditExport.scope,
                                )}
                                {" · "}
                                {formatLabel(
                                  auditExport.format,
                                )}
                              </span>

                              <strong>
                                {auditExport.name}
                              </strong>
                            </div>

                            <StatusBadge
                              status={
                                auditExport.status ??
                                exportStateStatus(
                                  auditExport.state,
                                )
                              }
                              label={
                                exportStateLabel(
                                  auditExport.state,
                                )
                              }
                              size="sm"
                              showDot
                            />
                          </div>

                          <p>
                            {auditExport.description ??
                              auditExport.querySummary ??
                              "Audit export request"}
                          </p>

                          <div className="audit-export-panel__export-meta">
                            <span>
                              Requester{" "}
                              <strong>
                                {requesterName(
                                  auditExport.requester,
                                )}
                              </strong>
                            </span>

                            <span>
                              Records{" "}
                              <strong>
                                {displayNumber(
                                  auditExport.recordCount,
                                )}
                              </strong>
                            </span>

                            <span>
                              Size{" "}
                              <strong>
                                {formatBytes(
                                  auditExport.sizeBytes,
                                )}
                              </strong>
                            </span>

                            <span>
                              Requested{" "}
                              <strong>
                                {formatTimestamp(
                                  auditExport.requestedAt,
                                )}
                              </strong>
                            </span>
                          </div>

                          <div className="audit-export-panel__badges">
                            <StatusBadge
                              status={
                                authorizationStatus(
                                  auditExport.authorizationState,
                                )
                              }
                              label={
                                authorizationLabel(
                                  auditExport.authorizationState,
                                )
                              }
                              size="sm"
                            />

                            <StatusBadge
                              status={
                                redactionStatus(
                                  auditExport.redactionState,
                                )
                              }
                              label={`Redaction: ${redactionLabel(
                                auditExport.redactionState,
                              )}`}
                              size="sm"
                            />

                            <StatusBadge
                              status={
                                integrityStatus(
                                  auditExport.integrityState,
                                )
                              }
                              label={
                                integrityLabel(
                                  auditExport.integrityState,
                                )
                              }
                              size="sm"
                            />
                          </div>

                          {(
                            auditExport.state ===
                              "requested" ||
                            auditExport.state ===
                              "authorizing" ||
                            auditExport.state ===
                              "queued" ||
                            auditExport.state ===
                              "generating"
                          ) && (
                            <div className="audit-export-panel__progress">
                              <div className="audit-export-panel__progress-heading">
                                <span>
                                  Generation Progress
                                </span>

                                <strong>
                                  {formatProgress(
                                    auditExport.progress,
                                  )}
                                </strong>
                              </div>

                              <div
                                className="audit-export-panel__progress-track"
                                role="progressbar"
                                aria-label={`${auditExport.name} generation progress`}
                                aria-valuemin={0}
                                aria-valuemax={100}
                                aria-valuenow={
                                  normalizeProgress(
                                    auditExport.progress,
                                  ) !== null
                                    ? Math.round(
                                        (
                                          normalizeProgress(
                                            auditExport.progress,
                                          ) ??
                                          0
                                        ) * 100,
                                      )
                                    : undefined
                                }
                              >
                                <div
                                  className="audit-export-panel__progress-value"
                                  style={{
                                    width:
                                      progressWidth(
                                        auditExport.progress,
                                      ),
                                  }}
                                />
                              </div>
                            </div>
                          )}

                          {auditExport.error && (
                            <div className="audit-export-panel__export-error">
                              <TriangleAlert
                                size={12}
                                strokeWidth={1.8}
                                aria-hidden="true"
                              />

                              <span>
                                {auditExport.error}
                              </span>
                            </div>
                          )}
                        </div>
                      </button>

                      <div className="audit-export-panel__export-actions">
                        <button
                          type="button"
                          className="audit-export-panel__download"
                          disabled={
                            !canDownload(
                              auditExport,
                            )
                          }
                          aria-label={`Download ${auditExport.name}`}
                          onClick={() =>
                            onDownload?.(
                              auditExport,
                            )
                          }
                        >
                          <Download
                            size={14}
                            strokeWidth={1.8}
                            aria-hidden="true"
                          />

                          <span>
                            Download
                          </span>
                        </button>

                        <span>
                          Expires{" "}
                          {formatTimestamp(
                            auditExport.expiresAt,
                          )}
                        </span>
                      </div>
                    </div>
                  ),
                )}
              </div>
            )}
          </div>


          {/* =================================================
              Enforcement Notice
              ================================================= */}

          {exports && (
            <div className="audit-export-panel__notice">
              <ShieldCheck
                size={16}
                strokeWidth={1.8}
                aria-hidden="true"
              />

              <div>
                <strong>
                  Export authorization and custody must remain server-controlled
                </strong>

                <span>
                  Export generation and download must revalidate requester authorization, tenant and query scope, redaction policy, legal holds, retention, record limits, expiration, download limits, encryption, manifest integrity, digest, and signature. Download URLs should be short-lived, scoped, single-purpose, and excluded from audit metadata.
                </span>
              </div>
            </div>
          )}

        </div>
      </CardContent>
    </Card>
  );
}


export default AuditExportPanel;
