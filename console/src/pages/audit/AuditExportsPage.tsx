import {
  Archive,
  CheckCircle2,
  Clock3,
  Download,
  FileCheck2,
  FileOutput,
  LockKeyhole,
  RefreshCw,
  ShieldCheck,
  TriangleAlert,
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

import AuditExportPanel from "@/features/audit/exports/components/AuditExportPanel";

import type {
  AuditExportAuthorizationState,
  AuditExportFormat,
  AuditExportIntegrityState,
  AuditExportRecord,
  AuditExportRedactionState,
  AuditExportScope,
  AuditExportState,
  AuditExportSummary,
} from "@/features/audit/exports/components/AuditExportPanel";

import type {
  OperationalStatus,
} from "@/components/ui/StatusBadge";

import "./AuditExportsPage.css";


/* =========================================================
   OSHA Console
   Audit Exports
   ========================================================= */

/*
 * Export data remains empty until the audit export,
 * authorization, redaction, evidence-manifest, signing,
 * storage, and download-audit APIs are connected.
 *
 * Download URLs, encryption keys, signing keys, passwords,
 * storage credentials, and bearer tokens must never appear
 * in page data or audit-export metadata.
 */
const AUDIT_EXPORTS:
  AuditExportSummary | undefined =
  undefined;


/* =========================================================
   Scope Types
   ========================================================= */

type ScopeFilter =
  | AuditExportScope
  | "all";

type FormatFilter =
  | AuditExportFormat
  | "all";

type StateFilter =
  | AuditExportState
  | "all";

type AuthorizationFilter =
  | AuditExportAuthorizationState
  | "all";

type IntegrityFilter =
  | AuditExportIntegrityState
  | "all";


/* =========================================================
   Options
   ========================================================= */

const SCOPE_OPTIONS = [
  ["all", "All scopes"],
  ["events", "Audit Events"],
  ["access", "Access Audit"],
  ["decisions", "Decision Audit"],
  ["complete-audit", "Complete Audit"],
  ["evidence", "Evidence Package"],
  ["custom", "Custom"],
].map(([value, label]) => ({
  value,
  label,
}));


const FORMAT_OPTIONS = [
  ["all", "All formats"],
  ["csv", "CSV"],
  ["json", "JSON"],
  ["jsonl", "JSON Lines"],
  ["parquet", "Parquet"],
  ["pdf", "PDF"],
  ["zip", "ZIP"],
  ["signed-bundle", "Signed Bundle"],
  ["other", "Other"],
].map(([value, label]) => ({
  value,
  label,
}));


const STATE_OPTIONS = [
  ["all", "All states"],
  ["requested", "Requested"],
  ["authorizing", "Authorizing"],
  ["queued", "Queued"],
  ["generating", "Generating"],
  ["ready", "Ready"],
  ["downloaded", "Downloaded"],
  ["expired", "Expired"],
  ["cancelled", "Cancelled"],
  ["failed", "Failed"],
  ["unknown", "Unknown"],
].map(([value, label]) => ({
  value,
  label,
}));


const AUTHORIZATION_OPTIONS = [
  ["all", "All authorization states"],
  ["pending", "Pending"],
  ["authorized", "Authorized"],
  ["denied", "Denied"],
  ["expired", "Expired"],
  ["not-required", "Not Required"],
  ["unknown", "Unknown"],
].map(([value, label]) => ({
  value,
  label,
}));


const INTEGRITY_OPTIONS = [
  ["all", "All integrity states"],
  ["verified", "Verified"],
  ["unverified", "Unverified"],
  ["invalid", "Invalid"],
  ["not-generated", "Not Generated"],
  ["unknown", "Unknown"],
].map(([value, label]) => ({
  value,
  label,
}));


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


function stateLabel(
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


function stateStatus(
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
  auditExport: AuditExportRecord,
): string {
  return (
    auditExport.requester.displayName ??
    auditExport.requester.email ??
    auditExport.requester.id ??
    "Unknown requester"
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

export function AuditExportsPage() {
  const allExports =
    AUDIT_EXPORTS?.exports ??
    [];

  const [
    scopeFilter,
    setScopeFilter,
  ] = useState<ScopeFilter>(
    "all",
  );

  const [
    formatFilter,
    setFormatFilter,
  ] = useState<FormatFilter>(
    "all",
  );

  const [
    stateFilter,
    setStateFilter,
  ] = useState<StateFilter>(
    "all",
  );

  const [
    authorizationFilter,
    setAuthorizationFilter,
  ] = useState<AuthorizationFilter>(
    "all",
  );

  const [
    integrityFilter,
    setIntegrityFilter,
  ] = useState<IntegrityFilter>(
    "all",
  );

  const [
    selectedExport,
    setSelectedExport,
  ] = useState<AuditExportRecord | null>(
    null,
  );


  const exportRecords =
    useMemo(() => {
      return allExports.filter(
        (auditExport) =>
          (
            scopeFilter === "all" ||
            auditExport.scope ===
              scopeFilter
          ) &&
          (
            formatFilter === "all" ||
            auditExport.format ===
              formatFilter
          ) &&
          (
            stateFilter === "all" ||
            (
              auditExport.state ??
              "unknown"
            ) === stateFilter
          ) &&
          (
            authorizationFilter === "all" ||
            (
              auditExport.authorizationState ??
              "unknown"
            ) ===
              authorizationFilter
          ) &&
          (
            integrityFilter === "all" ||
            (
              auditExport.integrityState ??
              "unknown"
            ) === integrityFilter
          ),
      );
    }, [
      allExports,
      scopeFilter,
      formatFilter,
      stateFilter,
      authorizationFilter,
      integrityFilter,
    ]);


  const stats =
    useMemo(() => {
      const result = {
        total: exportRecords.length,

        pending: 0,

        generating: 0,

        ready: 0,

        downloaded: 0,

        failed: 0,

        expired: 0,

        authorized: 0,

        denied: 0,

        verified: 0,

        integrityAttention: 0,

        redactionAttention: 0,

        encrypted: 0,

        legalHoldIncluded: 0,

        records: 0,

        bytes: 0,

        downloads: 0,

        scopes: {
          events: 0,
          access: 0,
          decisions: 0,
          "complete-audit": 0,
          evidence: 0,
          custom: 0,
        } satisfies Record<
          AuditExportScope,
          number
        >,

        formats: {
          csv: 0,
          json: 0,
          jsonl: 0,
          parquet: 0,
          pdf: 0,
          zip: 0,
          "signed-bundle": 0,
          other: 0,
        } satisfies Record<
          AuditExportFormat,
          number
        >,
      };


      for (
        const auditExport of
        exportRecords
      ) {
        result.scopes[
          auditExport.scope
        ] += 1;

        result.formats[
          auditExport.format
        ] += 1;


        switch (
          auditExport.state ??
          "unknown"
        ) {
          case "requested":
          case "authorizing":
          case "queued":
            result.pending += 1;
            break;

          case "generating":
            result.generating += 1;
            break;

          case "ready":
            result.ready += 1;
            break;

          case "downloaded":
            result.downloaded += 1;
            break;

          case "failed":
            result.failed += 1;
            break;

          case "expired":
            result.expired += 1;
            break;
        }


        if (
          auditExport.authorizationState ===
          "authorized"
        ) {
          result.authorized += 1;
        }

        if (
          auditExport.authorizationState ===
          "denied"
        ) {
          result.denied += 1;
        }


        if (
          auditExport.integrityState ===
          "verified"
        ) {
          result.verified += 1;
        }

        if (
          auditExport.integrityState ===
            "unverified" ||
          auditExport.integrityState ===
            "invalid"
        ) {
          result.integrityAttention +=
            1;
        }


        if (
          auditExport.redactionState ===
            "partial" ||
          auditExport.redactionState ===
            "failed"
        ) {
          result.redactionAttention +=
            1;
        }


        if (auditExport.encrypted) {
          result.encrypted += 1;
        }


        if (
          auditExport.legalHoldIncluded
        ) {
          result.legalHoldIncluded +=
            1;
        }


        result.records +=
          auditExport.recordCount ??
          0;

        result.bytes +=
          auditExport.sizeBytes ??
          0;

        result.downloads +=
          auditExport.downloadCount ??
          0;
      }


      return result;
    }, [exportRecords]);


  const filteredSummary =
    useMemo<AuditExportSummary | undefined>(
      () => {
        if (!AUDIT_EXPORTS) {
          return undefined;
        }

        return {
          ...AUDIT_EXPORTS,

          totalExports:
            stats.total,

          pendingExports:
            stats.pending,

          generatingExports:
            stats.generating,

          readyExports:
            stats.ready,

          failedExports:
            stats.failed,

          expiredExports:
            stats.expired,

          exportedRecords:
            stats.records,

          exportedBytes:
            stats.bytes,

          verifiedExports:
            stats.verified,

          unverifiedExports:
            stats.integrityAttention,

          deniedRequests:
            stats.denied,

          redactionFailures:
            stats.redactionAttention,

          exports:
            exportRecords,
        };
      },
      [
        exportRecords,
        stats,
      ],
    );


  function handleDownload(
    _auditExport: AuditExportRecord,
  ) {
    /*
     * Replace with a server-authorized download flow.
     * The server should revalidate caller authorization,
     * scope, expiration, download limits, integrity, and
     * evidence custody before issuing a short-lived URL.
     */
  }


  return (
    <ContentArea
      size="wide"
      className="audit-exports-page"
    >

      {/* ===================================================
          Header
          =================================================== */}

      <PageHeader
        eyebrow="Audit"
        title="Exports"
        description="Manage authorized audit evidence exports, generation progress, redaction, manifests, cryptographic integrity, encryption, expiration, download limits, and chain of custody."
        status={
          <div className="audit-exports-page__header-status">
            <StatusBadge
              status={
                stats.failed > 0 ||
                stats.integrityAttention > 0 ||
                stats.redactionAttention > 0
                  ? "warning"
                  : AUDIT_EXPORTS
                    ? "healthy"
                    : "unknown"
              }
              label={
                AUDIT_EXPORTS
                  ? "Export posture"
                  : "Awaiting data"
              }
              size="sm"
              showDot
            />

            <span>
              Last export{" "}
              {formatTimestamp(
                AUDIT_EXPORTS?.lastExportAt,
              )}
            </span>
          </div>
        }
        actions={
          <>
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

            <Button
              variant="primary"
              size="sm"
              disabled
              leftIcon={
                <FileOutput
                  size={15}
                  strokeWidth={1.8}
                />
              }
            >
              Create Export
            </Button>
          </>
        }
      />


      <AuditNavigation />


      {/* ===================================================
          Scope
          =================================================== */}

      <div className="audit-exports-page__scope">
        <Select
          label="Scope"
          value={scopeFilter}
          onChange={(event) =>
            setScopeFilter(
              event.target.value as ScopeFilter,
            )
          }
          options={SCOPE_OPTIONS}
          selectSize="sm"
        />

        <Select
          label="Format"
          value={formatFilter}
          onChange={(event) =>
            setFormatFilter(
              event.target.value as FormatFilter,
            )
          }
          options={FORMAT_OPTIONS}
          selectSize="sm"
        />

        <Select
          label="State"
          value={stateFilter}
          onChange={(event) =>
            setStateFilter(
              event.target.value as StateFilter,
            )
          }
          options={STATE_OPTIONS}
          selectSize="sm"
        />

        <Select
          label="Authorization"
          value={authorizationFilter}
          onChange={(event) =>
            setAuthorizationFilter(
              event.target.value as AuthorizationFilter,
            )
          }
          options={
            AUTHORIZATION_OPTIONS
          }
          selectSize="sm"
        />

        <Select
          label="Integrity"
          value={integrityFilter}
          onChange={(event) =>
            setIntegrityFilter(
              event.target.value as IntegrityFilter,
            )
          }
          options={INTEGRITY_OPTIONS}
          selectSize="sm"
        />

        <div className="audit-exports-page__scope-count">
          <FileOutput
            size={14}
            strokeWidth={1.8}
            aria-hidden="true"
          />

          <span>
            Exports
          </span>

          <strong>
            {AUDIT_EXPORTS
              ? exportRecords.length
              : "--"}
          </strong>
        </div>
      </div>


      {/* ===================================================
          Summary
          =================================================== */}

      <ContentSection
        title="Export Summary"
        description="Current export volume, ready artifacts, failures, and evidence-integrity posture."
      >
        <ContentGrid columns={4}>
          <StatusCard
            title="Exports"
            value={
              AUDIT_EXPORTS
                ? stats.total
                : "--"
            }
            label="Exports in current scope"
            icon={
              <FileOutput
                size={16}
                strokeWidth={1.8}
              />
            }
            status="unknown"
            statusLabel="No data"
          />

          <StatusCard
            title="Ready"
            value={
              AUDIT_EXPORTS
                ? stats.ready
                : "--"
            }
            label="Artifacts ready for retrieval"
            icon={
              <CheckCircle2
                size={16}
                strokeWidth={1.8}
              />
            }
            status="unknown"
            statusLabel="No data"
          />

          <StatusCard
            title="Failed"
            value={
              AUDIT_EXPORTS
                ? stats.failed
                : "--"
            }
            label="Failed export jobs"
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
            title="Integrity Attention"
            value={
              AUDIT_EXPORTS
                ? stats.integrityAttention
                : "--"
            }
            label="Unverified or invalid exports"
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
          Export Panel
          =================================================== */}

      <ContentSection
        title="Export Inventory"
        description="Inspect authorized export requests, evidence bundles, generation status, redaction, integrity, expiration, and downloads."
      >
        <AuditExportPanel
          exports={filteredSummary}
          onExportSelect={
            setSelectedExport
          }
          onDownload={
            handleDownload
          }
        />
      </ContentSection>


      {/* ===================================================
          Scope / Formats
          =================================================== */}

      <ContentSection>
        <ContentGrid columns={12}>
          <Card className="content-span-7">
            <CardHeader
              title="Export Scopes"
              description="Exports by evidence scope."
              icon={
                <Archive
                  size={16}
                  strokeWidth={1.8}
                />
              }
            />

            <CardContent>
              <div className="audit-exports-page__scopes">
                <div>
                  <FileCheck2
                    size={15}
                    strokeWidth={1.8}
                  />

                  <span>
                    Audit Events
                  </span>

                  <strong>
                    {AUDIT_EXPORTS
                      ? stats.scopes.events
                      : "--"}
                  </strong>
                </div>

                <div>
                  <LockKeyhole
                    size={15}
                    strokeWidth={1.8}
                  />

                  <span>
                    Access
                  </span>

                  <strong>
                    {AUDIT_EXPORTS
                      ? stats.scopes.access
                      : "--"}
                  </strong>
                </div>

                <div>
                  <ShieldCheck
                    size={15}
                    strokeWidth={1.8}
                  />

                  <span>
                    Decisions
                  </span>

                  <strong>
                    {AUDIT_EXPORTS
                      ? stats.scopes.decisions
                      : "--"}
                  </strong>
                </div>

                <div>
                  <Archive
                    size={15}
                    strokeWidth={1.8}
                  />

                  <span>
                    Complete Audit
                  </span>

                  <strong>
                    {AUDIT_EXPORTS
                      ? stats.scopes[
                          "complete-audit"
                        ]
                      : "--"}
                  </strong>
                </div>

                <div>
                  <FileCheck2
                    size={15}
                    strokeWidth={1.8}
                  />

                  <span>
                    Evidence
                  </span>

                  <strong>
                    {AUDIT_EXPORTS
                      ? stats.scopes.evidence
                      : "--"}
                  </strong>
                </div>

                <div>
                  <FileOutput
                    size={15}
                    strokeWidth={1.8}
                  />

                  <span>
                    Custom
                  </span>

                  <strong>
                    {AUDIT_EXPORTS
                      ? stats.scopes.custom
                      : "--"}
                  </strong>
                </div>
              </div>
            </CardContent>
          </Card>


          <Card className="content-span-5">
            <CardHeader
              title="Export Formats"
              description="Generated artifacts by file format."
              icon={
                <FileOutput
                  size={16}
                  strokeWidth={1.8}
                />
              }
            />

            <CardContent>
              <div className="audit-exports-page__formats">
                <div>
                  <span>
                    CSV / JSON / JSONL
                  </span>

                  <strong>
                    {AUDIT_EXPORTS
                      ? stats.formats.csv +
                        stats.formats.json +
                        stats.formats.jsonl
                      : "--"}
                  </strong>
                </div>

                <div>
                  <span>
                    Parquet
                  </span>

                  <strong>
                    {AUDIT_EXPORTS
                      ? stats.formats.parquet
                      : "--"}
                  </strong>
                </div>

                <div>
                  <span>
                    PDF
                  </span>

                  <strong>
                    {AUDIT_EXPORTS
                      ? stats.formats.pdf
                      : "--"}
                  </strong>
                </div>

                <div>
                  <span>
                    ZIP
                  </span>

                  <strong>
                    {AUDIT_EXPORTS
                      ? stats.formats.zip
                      : "--"}
                  </strong>
                </div>

                <div>
                  <span>
                    Signed Bundle
                  </span>

                  <strong>
                    {AUDIT_EXPORTS
                      ? stats.formats[
                          "signed-bundle"
                        ]
                      : "--"}
                  </strong>
                </div>

                <div>
                  <span>
                    Other
                  </span>

                  <strong>
                    {AUDIT_EXPORTS
                      ? stats.formats.other
                      : "--"}
                  </strong>
                </div>
              </div>
            </CardContent>
          </Card>
        </ContentGrid>
      </ContentSection>


      {/* ===================================================
          Custody
          =================================================== */}

      <ContentSection>
        <ContentGrid columns={12}>
          <Card className="content-span-6">
            <CardHeader
              title="Authorization and Redaction"
              description="Export authorization and protected-field handling."
              icon={
                <LockKeyhole
                  size={16}
                  strokeWidth={1.8}
                />
              }
            />

            <CardContent>
              <div className="audit-exports-page__posture">
                <div>
                  <span>
                    Authorized
                  </span>

                  <strong>
                    {AUDIT_EXPORTS
                      ? stats.authorized
                      : "--"}
                  </strong>
                </div>

                <div>
                  <span>
                    Denied
                  </span>

                  <strong>
                    {AUDIT_EXPORTS
                      ? stats.denied
                      : "--"}
                  </strong>
                </div>

                <div>
                  <span>
                    Redaction Attention
                  </span>

                  <strong>
                    {AUDIT_EXPORTS
                      ? stats.redactionAttention
                      : "--"}
                  </strong>
                </div>

                <div>
                  <span>
                    Encrypted
                  </span>

                  <strong>
                    {AUDIT_EXPORTS
                      ? stats.encrypted
                      : "--"}
                  </strong>
                </div>
              </div>
            </CardContent>
          </Card>


          <Card className="content-span-6">
            <CardHeader
              title="Evidence Custody"
              description="Manifest verification, legal-hold inclusion, and retrieval activity."
              icon={
                <ShieldCheck
                  size={16}
                  strokeWidth={1.8}
                />
              }
            />

            <CardContent>
              <div className="audit-exports-page__posture">
                <div>
                  <span>
                    Verified
                  </span>

                  <strong>
                    {AUDIT_EXPORTS
                      ? stats.verified
                      : "--"}
                  </strong>
                </div>

                <div>
                  <span>
                    Records Exported
                  </span>

                  <strong>
                    {AUDIT_EXPORTS
                      ? displayNumber(
                          stats.records,
                        )
                      : "--"}
                  </strong>
                </div>

                <div>
                  <span>
                    Artifact Size
                  </span>

                  <strong>
                    {AUDIT_EXPORTS
                      ? formatBytes(
                          stats.bytes,
                        )
                      : "--"}
                  </strong>
                </div>

                <div>
                  <span>
                    Downloads
                  </span>

                  <strong>
                    {AUDIT_EXPORTS
                      ? stats.downloads
                      : "--"}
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
        title="Export Administration Activity"
        description="Recent export requests, authorizations, redaction changes, generation events, verification, downloads, expiration, and revocation."
      >
        <EmptyState
          title="No export administration activity"
          description="Audit export administration events will appear here when the export and audit event streams are connected."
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
          Export Detail
          =================================================== */}

      <DetailDrawer
        open={
          selectedExport !== null
        }
        title={
          selectedExport?.name ??
          "Audit Export"
        }
        description={
          selectedExport?.description ??
          selectedExport?.querySummary
        }
        eyebrow={
          selectedExport
            ? `${scopeLabel(
                selectedExport.scope,
              )} · ${formatLabel(
                selectedExport.format,
              )}`
            : "Audit Export"
        }
        status={
          selectedExport ? (
            <StatusBadge
              status={
                selectedExport.status ??
                stateStatus(
                  selectedExport.state,
                )
              }
              label={
                stateLabel(
                  selectedExport.state,
                )
              }
              size="sm"
              showDot
            />
          ) : undefined
        }
        size="lg"
        onClose={() =>
          setSelectedExport(null)
        }
      >
        {selectedExport && (
          <div className="audit-exports-page__detail">

            {/* ---------------------------------------------
                Summary
                --------------------------------------------- */}

            <div className="audit-exports-page__detail-summary">
              <div>
                <span>
                  Records
                </span>

                <strong>
                  {displayNumber(
                    selectedExport.recordCount,
                  )}
                </strong>
              </div>

              <div>
                <span>
                  Size
                </span>

                <strong>
                  {formatBytes(
                    selectedExport.sizeBytes,
                  )}
                </strong>
              </div>

              <div>
                <span>
                  Downloads
                </span>

                <strong>
                  {displayNumber(
                    selectedExport.downloadCount,
                  )}
                </strong>
              </div>
            </div>


            {/* ---------------------------------------------
                Export Identity
                --------------------------------------------- */}

            <div className="detail-drawer__section">
              <h3 className="detail-drawer__section-title">
                Export Identity
              </h3>

              <div className="audit-exports-page__identity">
                <div className="audit-exports-page__identity-icon">
                  <FileOutput
                    size={19}
                    strokeWidth={1.8}
                  />
                </div>

                <div>
                  <span>
                    {scopeLabel(
                      selectedExport.scope,
                    )}
                  </span>

                  <strong>
                    {selectedExport.name}
                  </strong>

                  <small>
                    {selectedExport.id}
                  </small>
                </div>

                <StatusBadge
                  status={
                    stateStatus(
                      selectedExport.state,
                    )
                  }
                  label={
                    stateLabel(
                      selectedExport.state,
                    )
                  }
                  size="sm"
                />
              </div>
            </div>


            {/* ---------------------------------------------
                Request
                --------------------------------------------- */}

            <div className="detail-drawer__section">
              <h3 className="detail-drawer__section-title">
                Request
              </h3>

              <div className="detail-drawer__field">
                <span className="detail-drawer__field-label">
                  Requester
                </span>

                <span className="detail-drawer__field-value">
                  {requesterName(
                    selectedExport,
                  )}
                </span>
              </div>

              <div className="detail-drawer__field">
                <span className="detail-drawer__field-label">
                  Requester ID
                </span>

                <span className="detail-drawer__field-value monospace">
                  {selectedExport.requester.id ??
                    "--"}
                </span>
              </div>

              <div className="detail-drawer__field">
                <span className="detail-drawer__field-label">
                  Scope
                </span>

                <span className="detail-drawer__field-value">
                  {scopeLabel(
                    selectedExport.scope,
                  )}
                </span>
              </div>

              <div className="detail-drawer__field">
                <span className="detail-drawer__field-label">
                  Format
                </span>

                <span className="detail-drawer__field-value">
                  {formatLabel(
                    selectedExport.format,
                  )}
                </span>
              </div>

              <div className="detail-drawer__field">
                <span className="detail-drawer__field-label">
                  Environment
                </span>

                <span className="detail-drawer__field-value">
                  {selectedExport.environment ??
                    "--"}
                </span>
              </div>

              <div className="detail-drawer__field">
                <span className="detail-drawer__field-label">
                  Tenant ID
                </span>

                <span className="detail-drawer__field-value monospace">
                  {selectedExport.tenantId ??
                    "--"}
                </span>
              </div>
            </div>


            {/* ---------------------------------------------
                Query Scope
                --------------------------------------------- */}

            <div className="detail-drawer__section">
              <h3 className="detail-drawer__section-title">
                Query Scope
              </h3>

              <div className="detail-drawer__field">
                <span className="detail-drawer__field-label">
                  From
                </span>

                <span className="detail-drawer__field-value monospace">
                  {formatTimestamp(
                    selectedExport.dateRangeStart,
                  )}
                </span>
              </div>

              <div className="detail-drawer__field">
                <span className="detail-drawer__field-label">
                  To
                </span>

                <span className="detail-drawer__field-value monospace">
                  {formatTimestamp(
                    selectedExport.dateRangeEnd,
                  )}
                </span>
              </div>

              {selectedExport.querySummary && (
                <div className="audit-exports-page__query">
                  <span>
                    Query Summary
                  </span>

                  <strong>
                    {selectedExport.querySummary}
                  </strong>
                </div>
              )}
            </div>


            {/* ---------------------------------------------
                Security
                --------------------------------------------- */}

            <div className="detail-drawer__section">
              <h3 className="detail-drawer__section-title">
                Authorization and Security
              </h3>

              <div className="audit-exports-page__detail-posture">
                <div>
                  <span>
                    Authorization
                  </span>

                  <StatusBadge
                    status={
                      authorizationStatus(
                        selectedExport.authorizationState,
                      )
                    }
                    label={
                      authorizationLabel(
                        selectedExport.authorizationState,
                      )
                    }
                    size="sm"
                  />
                </div>

                <div>
                  <span>
                    Redaction
                  </span>

                  <StatusBadge
                    status={
                      redactionStatus(
                        selectedExport.redactionState,
                      )
                    }
                    label={
                      redactionLabel(
                        selectedExport.redactionState,
                      )
                    }
                    size="sm"
                  />
                </div>

                <div>
                  <span>
                    Encrypted
                  </span>

                  <strong>
                    {booleanLabel(
                      selectedExport.encrypted,
                    )}
                  </strong>
                </div>

                <div>
                  <span>
                    Password Protected
                  </span>

                  <strong>
                    {booleanLabel(
                      selectedExport.passwordProtected,
                    )}
                  </strong>
                </div>

                <div>
                  <span>
                    Legal Hold Included
                  </span>

                  <strong>
                    {booleanLabel(
                      selectedExport.legalHoldIncluded,
                    )}
                  </strong>
                </div>

                <div>
                  <span>
                    Maximum Downloads
                  </span>

                  <strong>
                    {displayNumber(
                      selectedExport.maximumDownloads,
                    )}
                  </strong>
                </div>
              </div>
            </div>


            {/* ---------------------------------------------
                Manifest
                --------------------------------------------- */}

            <div className="detail-drawer__section">
              <h3 className="detail-drawer__section-title">
                Evidence Manifest
              </h3>

              <div className="audit-exports-page__detail-posture">
                <div>
                  <span>
                    Integrity
                  </span>

                  <StatusBadge
                    status={
                      integrityStatus(
                        selectedExport.integrityState,
                      )
                    }
                    label={
                      integrityLabel(
                        selectedExport.integrityState,
                      )
                    }
                    size="sm"
                  />
                </div>

                <div>
                  <span>
                    Manifest ID
                  </span>

                  <strong>
                    {selectedExport.manifest?.id ??
                      "--"}
                  </strong>
                </div>

                <div>
                  <span>
                    Manifest Version
                  </span>

                  <strong>
                    {selectedExport.manifest?.version ??
                      "--"}
                  </strong>
                </div>

                <div>
                  <span>
                    Files
                  </span>

                  <strong>
                    {displayNumber(
                      selectedExport.manifest?.fileCount,
                    )}
                  </strong>
                </div>
              </div>

              {selectedExport.manifest?.digest && (
                <div className="audit-exports-page__digest">
                  <span>
                    {selectedExport.manifest.digestAlgorithm ??
                      "Digest"}
                  </span>

                  <strong>
                    {selectedExport.manifest.digest}
                  </strong>
                </div>
              )}

              {selectedExport.manifest?.signatureId && (
                <div className="audit-exports-page__digest">
                  <span>
                    Signature
                  </span>

                  <strong>
                    {selectedExport.manifest.signatureId}
                  </strong>
                </div>
              )}
            </div>


            {/* ---------------------------------------------
                Timing
                --------------------------------------------- */}

            <div className="detail-drawer__section">
              <h3 className="detail-drawer__section-title">
                Timing and Custody
              </h3>

              <div className="audit-exports-page__timing">
                <div>
                  <span>
                    Requested
                  </span>

                  <strong>
                    {formatTimestamp(
                      selectedExport.requestedAt,
                    )}
                  </strong>
                </div>

                <div>
                  <span>
                    Authorized
                  </span>

                  <strong>
                    {formatTimestamp(
                      selectedExport.authorizedAt,
                    )}
                  </strong>
                </div>

                <div>
                  <span>
                    Completed
                  </span>

                  <strong>
                    {formatTimestamp(
                      selectedExport.completedAt,
                    )}
                  </strong>
                </div>

                <div>
                  <span>
                    Last Download
                  </span>

                  <strong>
                    {formatTimestamp(
                      selectedExport.downloadedAt,
                    )}
                  </strong>
                </div>

                <div>
                  <span>
                    Expires
                  </span>

                  <strong>
                    {formatTimestamp(
                      selectedExport.expiresAt,
                    )}
                  </strong>
                </div>
              </div>
            </div>


            {/* ---------------------------------------------
                Error
                --------------------------------------------- */}

            {selectedExport.error && (
              <div className="audit-exports-page__error">
                <TriangleAlert
                  size={17}
                  strokeWidth={1.8}
                />

                <div>
                  <strong>
                    Export Error
                  </strong>

                  <span>
                    {selectedExport.error}
                  </span>
                </div>
              </div>
            )}


            {/* ---------------------------------------------
                Download
                --------------------------------------------- */}

            <div className="audit-exports-page__download">
              <Download
                size={17}
                strokeWidth={1.8}
              />

              <div>
                <strong>
                  Evidence retrieval is server-authorized
                </strong>

                <span>
                  Downloads must use short-lived, scope-limited URLs issued only after the current caller, export state, expiration, limits, integrity, retention, and custody requirements are revalidated.
                </span>
              </div>
            </div>


            {/* ---------------------------------------------
                Enforcement
                --------------------------------------------- */}

            <div className="audit-exports-page__notice">
              <ShieldCheck
                size={17}
                strokeWidth={1.8}
              />

              <div>
                <strong>
                  Export files are evidence packages
                </strong>

                <span>
                  Export generation must preserve authorization, redaction policy, exact query scope, record counts, manifest digest, signing identity, encryption state, expiration, download history, and audit correlation. The browser must never receive signing keys, encryption keys, credentials, or reusable storage URLs.
                </span>
              </div>
            </div>

          </div>
        )}
      </DetailDrawer>

    </ContentArea>
  );
}


export default AuditExportsPage;
