import {
  AlertOctagon,
  Archive,
  CheckCircle2,
  Clock3,
  Database,
  FileCheck2,
  HardDrive,
  LockKeyhole,
  RefreshCw,
  Scale,
  ShieldCheck,
  Snowflake,
  Trash2,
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

import AuditRetentionPanel from "@/features/audit/retention/components/AuditRetentionPanel";

import type {
  AuditDeletionRecord,
  AuditDeletionState,
  AuditLegalHold,
  AuditLegalHoldState,
  AuditRetentionException,
  AuditRetentionExceptionSeverity,
  AuditRetentionExceptionState,
  AuditRetentionPolicy,
  AuditRetentionPolicyState,
  AuditRetentionSummary,
  AuditStorageTier,
} from "@/features/audit/retention/components/AuditRetentionPanel";

import type {
  OperationalStatus,
} from "@/components/ui/StatusBadge";

import "./AuditRetentionPage.css";


/* =========================================================
   OSHA Console
   Audit Retention
   ========================================================= */

/*
 * Retention data remains empty until audit-retention,
 * immutable-storage, legal-hold, policy-evaluation,
 * deletion, evidence, and audit APIs are connected.
 *
 * The browser must never directly authorize or execute
 * deletion of canonical audit evidence.
 */
const AUDIT_RETENTION:
  AuditRetentionSummary | undefined =
  undefined;


/* =========================================================
   Filter Types
   ========================================================= */

type PolicyStateFilter =
  | AuditRetentionPolicyState
  | "all";


type StorageTierFilter =
  | AuditStorageTier
  | "all";


type HoldStateFilter =
  | AuditLegalHoldState
  | "all";


type DeletionStateFilter =
  | AuditDeletionState
  | "all";


type ExceptionSeverityFilter =
  | AuditRetentionExceptionSeverity
  | "all";


/* =========================================================
   Options
   ========================================================= */

const POLICY_STATE_OPTIONS = [
  ["all", "All policy states"],
  ["active", "Active"],
  ["draft", "Draft"],
  ["paused", "Paused"],
  ["expired", "Expired"],
  ["superseded", "Superseded"],
  ["invalid", "Invalid"],
  ["unknown", "Unknown"],
].map(([value, label]) => ({
  value,
  label,
}));


const STORAGE_TIER_OPTIONS = [
  ["all", "All storage tiers"],
  ["hot", "Hot"],
  ["warm", "Warm"],
  ["cold", "Cold"],
  ["archive", "Archive"],
  ["immutable", "Immutable"],
  ["unknown", "Unknown"],
].map(([value, label]) => ({
  value,
  label,
}));


const HOLD_STATE_OPTIONS = [
  ["all", "All legal hold states"],
  ["active", "Active"],
  ["pending", "Pending"],
  ["released", "Released"],
  ["expired", "Expired"],
  ["failed", "Failed"],
  ["unknown", "Unknown"],
].map(([value, label]) => ({
  value,
  label,
}));


const DELETION_STATE_OPTIONS = [
  ["all", "All deletion states"],
  ["scheduled", "Scheduled"],
  ["held", "Held"],
  ["processing", "Processing"],
  ["completed", "Completed"],
  ["failed", "Failed"],
  ["cancelled", "Cancelled"],
  ["unknown", "Unknown"],
].map(([value, label]) => ({
  value,
  label,
}));


const EXCEPTION_OPTIONS = [
  ["all", "All exception severities"],
  ["critical", "Critical"],
  ["high", "High"],
  ["medium", "Medium"],
  ["low", "Low"],
  ["info", "Info"],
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

  return `${displayNumber(
    value,
  )} days`;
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
  state?: AuditStorageTier,
): string {
  switch (state) {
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


function holdStateLabel(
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


function holdStateStatus(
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


function deletionStateStatus(
  state?: AuditDeletionState,
): OperationalStatus {
  switch (state) {
    case "completed":
      return "healthy";
    case "scheduled":
    case "processing":
      return "info";
    case "held":
    case "cancelled":
      return "warning";
    case "failed":
      return "critical";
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
    default:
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

export function AuditRetentionPage() {
  const allPolicies =
    AUDIT_RETENTION?.policies ??
    [];

  const allHolds =
    AUDIT_RETENTION?.legalHolds ??
    [];

  const allDeletions =
    AUDIT_RETENTION?.deletions ??
    [];

  const allExceptions =
    AUDIT_RETENTION?.exceptions ??
    [];

  const [
    policyStateFilter,
    setPolicyStateFilter,
  ] = useState<PolicyStateFilter>(
    "all",
  );

  const [
    storageTierFilter,
    setStorageTierFilter,
  ] = useState<StorageTierFilter>(
    "all",
  );

  const [
    holdStateFilter,
    setHoldStateFilter,
  ] = useState<HoldStateFilter>(
    "all",
  );

  const [
    deletionStateFilter,
    setDeletionStateFilter,
  ] = useState<DeletionStateFilter>(
    "all",
  );

  const [
    exceptionFilter,
    setExceptionFilter,
  ] = useState<ExceptionSeverityFilter>(
    "all",
  );

  const [
    selectedPolicy,
    setSelectedPolicy,
  ] = useState<AuditRetentionPolicy | null>(
    null,
  );

  const [
    selectedHold,
    setSelectedHold,
  ] = useState<AuditLegalHold | null>(
    null,
  );

  const [
    selectedDeletion,
    setSelectedDeletion,
  ] = useState<AuditDeletionRecord | null>(
    null,
  );

  const [
    selectedException,
    setSelectedException,
  ] = useState<AuditRetentionException | null>(
    null,
  );


  const policies =
    useMemo(() => {
      return allPolicies.filter(
        (policy) =>
          (
            policyStateFilter ===
              "all" ||
            (
              policy.state ??
              "unknown"
            ) === policyStateFilter
          ) &&
          (
            storageTierFilter ===
              "all" ||
            (
              policy.storageTier ??
              "unknown"
            ) === storageTierFilter
          ),
      );
    }, [
      allPolicies,
      policyStateFilter,
      storageTierFilter,
    ]);


  const holds =
    useMemo(() => {
      return allHolds.filter(
        (hold) =>
          holdStateFilter === "all" ||
          (
            hold.state ??
            "unknown"
          ) === holdStateFilter,
      );
    }, [
      allHolds,
      holdStateFilter,
    ]);


  const deletions =
    useMemo(() => {
      return allDeletions.filter(
        (deletion) =>
          deletionStateFilter ===
            "all" ||
          (
            deletion.state ??
            "unknown"
          ) === deletionStateFilter,
      );
    }, [
      allDeletions,
      deletionStateFilter,
    ]);


  const exceptions =
    useMemo(() => {
      return allExceptions.filter(
        (exception) =>
          exceptionFilter === "all" ||
          exception.severity ===
            exceptionFilter,
      );
    }, [
      allExceptions,
      exceptionFilter,
    ]);


  const stats =
    useMemo(() => {
      const result = {
        activePolicies: 0,
        invalidPolicies: 0,
        immutablePolicies: 0,

        retainedRecords: 0,
        retainedBytes: 0,

        activeHolds: 0,
        heldRecords: 0,
        heldBytes: 0,

        scheduledDeletions: 0,
        heldDeletions: 0,
        processingDeletions: 0,
        completedDeletions: 0,
        failedDeletions: 0,

        openExceptions: 0,
        criticalExceptions: 0,

        tiers: {
          hot: 0,
          warm: 0,
          cold: 0,
          archive: 0,
          immutable: 0,
          unknown: 0,
        } satisfies Record<
          AuditStorageTier,
          number
        >,
      };


      for (const policy of policies) {
        if (
          policy.state ===
          "active"
        ) {
          result.activePolicies += 1;
        }

        if (
          policy.state ===
          "invalid"
        ) {
          result.invalidPolicies += 1;
        }

        if (
          policy.immutableStorage
        ) {
          result.immutablePolicies +=
            1;
        }

        result.retainedRecords +=
          policy.recordCount ??
          0;

        result.retainedBytes +=
          policy.storageBytes ??
          0;

        result.tiers[
          policy.storageTier ??
          "unknown"
        ] += 1;
      }


      for (const hold of holds) {
        if (
          hold.state === "active"
        ) {
          result.activeHolds +=
            1;

          result.heldRecords +=
            hold.recordCount ??
            0;

          result.heldBytes +=
            hold.storageBytes ??
            0;
        }
      }


      for (
        const deletion of
        deletions
      ) {
        switch (
          deletion.state ??
          "unknown"
        ) {
          case "scheduled":
            result.scheduledDeletions +=
              1;
            break;

          case "held":
            result.heldDeletions +=
              1;
            break;

          case "processing":
            result.processingDeletions +=
              1;
            break;

          case "completed":
            result.completedDeletions +=
              1;
            break;

          case "failed":
            result.failedDeletions +=
              1;
            break;
        }
      }


      for (
        const exception of
        exceptions
      ) {
        if (
          exception.state ===
            "open" ||
          exception.state ===
            "investigating"
        ) {
          result.openExceptions +=
            1;
        }

        if (
          exception.state !==
            "resolved" &&
          (
            exception.severity ===
              "critical" ||
            exception.severity ===
              "high"
          )
        ) {
          result.criticalExceptions +=
            1;
        }
      }


      return result;
    }, [
      policies,
      holds,
      deletions,
      exceptions,
    ]);


  const filteredRetention =
    useMemo<AuditRetentionSummary | undefined>(
      () => {
        if (!AUDIT_RETENTION) {
          return undefined;
        }

        return {
          ...AUDIT_RETENTION,

          totalPolicies:
            policies.length,

          activePolicies:
            stats.activePolicies,

          invalidPolicies:
            stats.invalidPolicies,

          retainedRecords:
            stats.retainedRecords,

          retainedBytes:
            stats.retainedBytes,

          activeLegalHolds:
            stats.activeHolds,

          heldRecords:
            stats.heldRecords,

          heldBytes:
            stats.heldBytes,

          completedDeletions:
            stats.completedDeletions,

          failedDeletions:
            stats.failedDeletions,

          openExceptions:
            stats.openExceptions,

          criticalExceptions:
            stats.criticalExceptions,

          policies,

          legalHolds:
            holds,

          deletions,

          exceptions,
        };
      },
      [
        policies,
        holds,
        deletions,
        exceptions,
        stats,
      ],
    );


  return (
    <ContentArea
      size="wide"
      className="audit-retention-page"
    >

      {/* ===================================================
          Header
          =================================================== */}

      <PageHeader
        eyebrow="Audit"
        title="Retention"
        description="Monitor audit retention policies, immutable storage, legal holds, record age, archival tiers, deletion eligibility, deletion evidence, and custody exceptions."
        status={
          <div className="audit-retention-page__header-status">
            <StatusBadge
              status={
                stats.invalidPolicies >
                  0 ||
                stats.failedDeletions >
                  0 ||
                stats.criticalExceptions >
                  0
                  ? "warning"
                  : AUDIT_RETENTION
                    ? "healthy"
                    : "unknown"
              }
              label={
                AUDIT_RETENTION
                  ? "Retention posture"
                  : "Awaiting data"
              }
              size="sm"
              showDot
            />

            <span>
              Last evaluation{" "}
              {formatTimestamp(
                AUDIT_RETENTION?.lastPolicyEvaluationAt,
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


      <AuditNavigation />


      {/* ===================================================
          Scope
          =================================================== */}

      <div className="audit-retention-page__scope">
        <Select
          label="Policy State"
          value={policyStateFilter}
          onChange={(event) =>
            setPolicyStateFilter(
              event.target.value as PolicyStateFilter,
            )
          }
          options={POLICY_STATE_OPTIONS}
          selectSize="sm"
        />

        <Select
          label="Storage Tier"
          value={storageTierFilter}
          onChange={(event) =>
            setStorageTierFilter(
              event.target.value as StorageTierFilter,
            )
          }
          options={STORAGE_TIER_OPTIONS}
          selectSize="sm"
        />

        <Select
          label="Legal Hold"
          value={holdStateFilter}
          onChange={(event) =>
            setHoldStateFilter(
              event.target.value as HoldStateFilter,
            )
          }
          options={HOLD_STATE_OPTIONS}
          selectSize="sm"
        />

        <Select
          label="Deletion State"
          value={deletionStateFilter}
          onChange={(event) =>
            setDeletionStateFilter(
              event.target.value as DeletionStateFilter,
            )
          }
          options={DELETION_STATE_OPTIONS}
          selectSize="sm"
        />

        <Select
          label="Exception Severity"
          value={exceptionFilter}
          onChange={(event) =>
            setExceptionFilter(
              event.target.value as ExceptionSeverityFilter,
            )
          }
          options={EXCEPTION_OPTIONS}
          selectSize="sm"
        />

        <div className="audit-retention-page__scope-count">
          <Archive
            size={14}
            strokeWidth={1.8}
            aria-hidden="true"
          />

          <span>
            Policies
          </span>

          <strong>
            {AUDIT_RETENTION
              ? policies.length
              : "--"}
          </strong>
        </div>
      </div>


      {/* ===================================================
          Summary
          =================================================== */}

      <ContentSection
        title="Retention Summary"
        description="Current retention policies, legal holds, deletion failures, and custody exceptions."
      >
        <ContentGrid columns={4}>
          <StatusCard
            title="Active Policies"
            value={
              AUDIT_RETENTION
                ? stats.activePolicies
                : "--"
            }
            label="Retention policies enforced"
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
            title="Legal Holds"
            value={
              AUDIT_RETENTION
                ? stats.activeHolds
                : "--"
            }
            label="Active preservation holds"
            icon={
              <Scale
                size={16}
                strokeWidth={1.8}
              />
            }
            status="unknown"
            statusLabel="No data"
          />

          <StatusCard
            title="Failed Deletions"
            value={
              AUDIT_RETENTION
                ? stats.failedDeletions
                : "--"
            }
            label="Deletion jobs requiring review"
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
            title="High-Risk Exceptions"
            value={
              AUDIT_RETENTION
                ? stats.criticalExceptions
                : "--"
            }
            label="Critical or high exceptions"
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
          Shared Retention Panel
          =================================================== */}

      <ContentSection
        title="Retention and Custody"
        description="Inspect retention policy, legal hold, deletion, evidence, immutable-storage, and exception posture."
      >
        <AuditRetentionPanel
          retention={filteredRetention}
          onPolicySelect={
            setSelectedPolicy
          }
          onLegalHoldSelect={
            setSelectedHold
          }
          onDeletionSelect={
            setSelectedDeletion
          }
          onExceptionSelect={
            setSelectedException
          }
        />
      </ContentSection>


      {/* ===================================================
          Storage
          =================================================== */}

      <ContentSection>
        <ContentGrid columns={12}>
          <Card className="content-span-7">
            <CardHeader
              title="Storage Tiers"
              description="Retention policies by storage tier."
              icon={
                <HardDrive
                  size={16}
                  strokeWidth={1.8}
                />
              }
            />

            <CardContent>
              <div className="audit-retention-page__tiers">
                <div>
                  <Database
                    size={15}
                    strokeWidth={1.8}
                  />

                  <span>
                    Hot
                  </span>

                  <strong>
                    {AUDIT_RETENTION
                      ? stats.tiers.hot
                      : "--"}
                  </strong>
                </div>

                <div>
                  <HardDrive
                    size={15}
                    strokeWidth={1.8}
                  />

                  <span>
                    Warm
                  </span>

                  <strong>
                    {AUDIT_RETENTION
                      ? stats.tiers.warm
                      : "--"}
                  </strong>
                </div>

                <div>
                  <Snowflake
                    size={15}
                    strokeWidth={1.8}
                  />

                  <span>
                    Cold
                  </span>

                  <strong>
                    {AUDIT_RETENTION
                      ? stats.tiers.cold
                      : "--"}
                  </strong>
                </div>

                <div>
                  <Archive
                    size={15}
                    strokeWidth={1.8}
                  />

                  <span>
                    Archive
                  </span>

                  <strong>
                    {AUDIT_RETENTION
                      ? stats.tiers.archive
                      : "--"}
                  </strong>
                </div>

                <div>
                  <LockKeyhole
                    size={15}
                    strokeWidth={1.8}
                  />

                  <span>
                    Immutable
                  </span>

                  <strong>
                    {AUDIT_RETENTION
                      ? stats.tiers.immutable
                      : "--"}
                  </strong>
                </div>

                <div>
                  <TriangleAlert
                    size={15}
                    strokeWidth={1.8}
                  />

                  <span>
                    Unknown
                  </span>

                  <strong>
                    {AUDIT_RETENTION
                      ? stats.tiers.unknown
                      : "--"}
                  </strong>
                </div>
              </div>
            </CardContent>
          </Card>


          <Card className="content-span-5">
            <CardHeader
              title="Retained Evidence"
              description="Record and storage volume in the current scope."
              icon={
                <FileCheck2
                  size={16}
                  strokeWidth={1.8}
                />
              }
            />

            <CardContent>
              <div className="audit-retention-page__posture">
                <div>
                  <span>
                    Records
                  </span>

                  <strong>
                    {AUDIT_RETENTION
                      ? displayNumber(
                          stats.retainedRecords,
                        )
                      : "--"}
                  </strong>
                </div>

                <div>
                  <span>
                    Storage
                  </span>

                  <strong>
                    {AUDIT_RETENTION
                      ? formatBytes(
                          stats.retainedBytes,
                        )
                      : "--"}
                  </strong>
                </div>

                <div>
                  <span>
                    Immutable Policies
                  </span>

                  <strong>
                    {AUDIT_RETENTION
                      ? stats.immutablePolicies
                      : "--"}
                  </strong>
                </div>

                <div>
                  <span>
                    Invalid Policies
                  </span>

                  <strong>
                    {AUDIT_RETENTION
                      ? stats.invalidPolicies
                      : "--"}
                  </strong>
                </div>
              </div>
            </CardContent>
          </Card>
        </ContentGrid>
      </ContentSection>


      {/* ===================================================
          Holds and Deletions
          =================================================== */}

      <ContentSection>
        <ContentGrid columns={12}>
          <Card className="content-span-6">
            <CardHeader
              title="Legal Hold Coverage"
              description="Evidence protected from normal deletion."
              icon={
                <Scale
                  size={16}
                  strokeWidth={1.8}
                />
              }
            />

            <CardContent>
              <div className="audit-retention-page__posture">
                <div>
                  <span>
                    Active Holds
                  </span>

                  <strong>
                    {AUDIT_RETENTION
                      ? stats.activeHolds
                      : "--"}
                  </strong>
                </div>

                <div>
                  <span>
                    Held Records
                  </span>

                  <strong>
                    {AUDIT_RETENTION
                      ? displayNumber(
                          stats.heldRecords,
                        )
                      : "--"}
                  </strong>
                </div>

                <div>
                  <span>
                    Held Storage
                  </span>

                  <strong>
                    {AUDIT_RETENTION
                      ? formatBytes(
                          stats.heldBytes,
                        )
                      : "--"}
                  </strong>
                </div>

                <div>
                  <span>
                    Hold Overrides
                  </span>

                  <strong>
                    Required
                  </strong>
                </div>
              </div>
            </CardContent>
          </Card>


          <Card className="content-span-6">
            <CardHeader
              title="Deletion Jobs"
              description="Retention-driven deletion execution."
              icon={
                <Trash2
                  size={16}
                  strokeWidth={1.8}
                />
              }
            />

            <CardContent>
              <div className="audit-retention-page__posture">
                <div>
                  <span>
                    Scheduled
                  </span>

                  <strong>
                    {AUDIT_RETENTION
                      ? stats.scheduledDeletions
                      : "--"}
                  </strong>
                </div>

                <div>
                  <span>
                    Held
                  </span>

                  <strong>
                    {AUDIT_RETENTION
                      ? stats.heldDeletions
                      : "--"}
                  </strong>
                </div>

                <div>
                  <span>
                    Processing
                  </span>

                  <strong>
                    {AUDIT_RETENTION
                      ? stats.processingDeletions
                      : "--"}
                  </strong>
                </div>

                <div>
                  <span>
                    Completed / Failed
                  </span>

                  <strong>
                    {AUDIT_RETENTION
                      ? `${stats.completedDeletions} / ${stats.failedDeletions}`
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
        title="Retention Administration Activity"
        description="Recent policy changes, legal holds, releases, storage movement, deletion jobs, evidence generation, and exceptions."
      >
        <EmptyState
          title="No retention administration activity"
          description="Retention administration events will appear here when retention and audit event streams are connected."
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
          Policy Detail
          =================================================== */}

      <DetailDrawer
        open={
          selectedPolicy !== null
        }
        title={
          selectedPolicy?.name ??
          "Retention Policy"
        }
        description={
          selectedPolicy?.description
        }
        eyebrow={
          selectedPolicy
            ? `${storageTierLabel(
                selectedPolicy.storageTier,
              )} · ${selectedPolicy.id}`
            : "Retention Policy"
        }
        status={
          selectedPolicy ? (
            <StatusBadge
              status={
                selectedPolicy.status ??
                policyStateStatus(
                  selectedPolicy.state,
                )
              }
              label={
                policyStateLabel(
                  selectedPolicy.state,
                )
              }
              size="sm"
              showDot
            />
          ) : undefined
        }
        size="lg"
        onClose={() =>
          setSelectedPolicy(null)
        }
      >
        {selectedPolicy && (
          <div className="audit-retention-page__detail">

            <div className="audit-retention-page__detail-summary">
              <div>
                <span>
                  Retention
                </span>

                <strong>
                  {formatDays(
                    selectedPolicy.retentionDays,
                  )}
                </strong>
              </div>

              <div>
                <span>
                  Records
                </span>

                <strong>
                  {displayNumber(
                    selectedPolicy.recordCount,
                  )}
                </strong>
              </div>

              <div>
                <span>
                  Storage
                </span>

                <strong>
                  {formatBytes(
                    selectedPolicy.storageBytes,
                  )}
                </strong>
              </div>
            </div>


            <div className="detail-drawer__section">
              <h3 className="detail-drawer__section-title">
                Policy Identity
              </h3>

              <div className="audit-retention-page__identity">
                <div className="audit-retention-page__identity-icon">
                  <Archive
                    size={19}
                    strokeWidth={1.8}
                  />
                </div>

                <div>
                  <span>
                    {selectedPolicy.eventCategory ??
                      "All audit events"}
                  </span>

                  <strong>
                    {selectedPolicy.name}
                  </strong>

                  <small>
                    {selectedPolicy.id}
                  </small>
                </div>

                <StatusBadge
                  status={
                    policyStateStatus(
                      selectedPolicy.state,
                    )
                  }
                  label={
                    policyStateLabel(
                      selectedPolicy.state,
                    )
                  }
                  size="sm"
                />
              </div>
            </div>


            <div className="detail-drawer__section">
              <h3 className="detail-drawer__section-title">
                Retention Rules
              </h3>

              <div className="detail-drawer__field">
                <span className="detail-drawer__field-label">
                  Version
                </span>

                <span className="detail-drawer__field-value monospace">
                  {selectedPolicy.policyVersion ??
                    "--"}
                </span>
              </div>

              <div className="detail-drawer__field">
                <span className="detail-drawer__field-label">
                  Retention
                </span>

                <span className="detail-drawer__field-value">
                  {formatDays(
                    selectedPolicy.retentionDays,
                  )}
                </span>
              </div>

              <div className="detail-drawer__field">
                <span className="detail-drawer__field-label">
                  Minimum
                </span>

                <span className="detail-drawer__field-value">
                  {formatDays(
                    selectedPolicy.minimumRetentionDays,
                  )}
                </span>
              </div>

              <div className="detail-drawer__field">
                <span className="detail-drawer__field-label">
                  Maximum
                </span>

                <span className="detail-drawer__field-value">
                  {formatDays(
                    selectedPolicy.maximumRetentionDays,
                  )}
                </span>
              </div>

              <div className="detail-drawer__field">
                <span className="detail-drawer__field-label">
                  Storage Tier
                </span>

                <span className="detail-drawer__field-value">
                  {storageTierLabel(
                    selectedPolicy.storageTier,
                  )}
                </span>
              </div>

              <div className="detail-drawer__field">
                <span className="detail-drawer__field-label">
                  Owner
                </span>

                <span className="detail-drawer__field-value">
                  {selectedPolicy.owner ??
                    "--"}
                </span>
              </div>
            </div>


            <div className="detail-drawer__section">
              <h3 className="detail-drawer__section-title">
                Enforcement
              </h3>

              <div className="audit-retention-page__detail-posture">
                <div>
                  <span>
                    Immutable Storage
                  </span>

                  <strong>
                    {booleanLabel(
                      selectedPolicy.immutableStorage,
                    )}
                  </strong>
                </div>

                <div>
                  <span>
                    Hold Overrides Deletion
                  </span>

                  <strong>
                    {booleanLabel(
                      selectedPolicy.legalHoldOverridesDeletion,
                    )}
                  </strong>
                </div>

                <div>
                  <span>
                    Deletion Enabled
                  </span>

                  <strong>
                    {booleanLabel(
                      selectedPolicy.deletionEnabled,
                    )}
                  </strong>
                </div>

                <div>
                  <span>
                    Deletion Evidence
                  </span>

                  <strong>
                    {booleanLabel(
                      selectedPolicy.deletionEvidenceRequired,
                    )}
                  </strong>
                </div>
              </div>
            </div>


            <div className="detail-drawer__section">
              <h3 className="detail-drawer__section-title">
                Record Age
              </h3>

              <div className="audit-retention-page__timing">
                <div>
                  <span>
                    Oldest Record
                  </span>

                  <strong>
                    {formatTimestamp(
                      selectedPolicy.oldestRecordAt,
                    )}
                  </strong>
                </div>

                <div>
                  <span>
                    Newest Record
                  </span>

                  <strong>
                    {formatTimestamp(
                      selectedPolicy.newestRecordAt,
                    )}
                  </strong>
                </div>

                <div>
                  <span>
                    Last Evaluated
                  </span>

                  <strong>
                    {formatTimestamp(
                      selectedPolicy.lastEvaluatedAt,
                    )}
                  </strong>
                </div>

                <div>
                  <span>
                    Next Evaluation
                  </span>

                  <strong>
                    {formatTimestamp(
                      selectedPolicy.nextEvaluationAt,
                    )}
                  </strong>
                </div>
              </div>
            </div>


            <div className="audit-retention-page__notice">
              <ShieldCheck
                size={17}
                strokeWidth={1.8}
              />

              <div>
                <strong>
                  Retention changes must not shorten protected evidence custody retroactively
                </strong>

                <span>
                  The retention service must validate minimum retention, immutable-storage commitments, legal holds, regulatory requirements, policy version, authorization, and deletion evidence before changing or deleting canonical audit records.
                </span>
              </div>
            </div>

          </div>
        )}
      </DetailDrawer>


      {/* ===================================================
          Legal Hold Detail
          =================================================== */}

      <DetailDrawer
        open={
          selectedHold !== null
        }
        title={
          selectedHold?.name ??
          "Legal Hold"
        }
        description={
          selectedHold?.description
        }
        eyebrow={
          selectedHold?.caseId
            ? `Legal Hold · ${selectedHold.caseId}`
            : "Legal Hold"
        }
        status={
          selectedHold ? (
            <StatusBadge
              status={
                selectedHold.status ??
                holdStateStatus(
                  selectedHold.state,
                )
              }
              label={
                holdStateLabel(
                  selectedHold.state,
                )
              }
              size="sm"
              showDot
            />
          ) : undefined
        }
        size="md"
        onClose={() =>
          setSelectedHold(null)
        }
      >
        {selectedHold && (
          <div className="audit-retention-page__detail">

            <div className="audit-retention-page__hold-hero">
              <div className="audit-retention-page__hold-icon">
                <Scale
                  size={20}
                  strokeWidth={1.8}
                />
              </div>

              <div>
                <span>
                  Preservation Hold
                </span>

                <strong>
                  {selectedHold.name}
                </strong>

                <small>
                  {selectedHold.id}
                </small>
              </div>

              <StatusBadge
                status={
                  holdStateStatus(
                    selectedHold.state,
                  )
                }
                label={
                  holdStateLabel(
                    selectedHold.state,
                  )
                }
                size="sm"
              />
            </div>


            <div className="detail-drawer__section">
              <h3 className="detail-drawer__section-title">
                Hold Details
              </h3>

              <div className="detail-drawer__field">
                <span className="detail-drawer__field-label">
                  Case ID
                </span>

                <span className="detail-drawer__field-value monospace">
                  {selectedHold.caseId ??
                    "--"}
                </span>
              </div>

              <div className="detail-drawer__field">
                <span className="detail-drawer__field-label">
                  Scope
                </span>

                <span className="detail-drawer__field-value">
                  {selectedHold.scope ??
                    "--"}
                </span>
              </div>

              <div className="detail-drawer__field">
                <span className="detail-drawer__field-label">
                  Owner
                </span>

                <span className="detail-drawer__field-value">
                  {selectedHold.owner ??
                    "--"}
                </span>
              </div>

              <div className="detail-drawer__field">
                <span className="detail-drawer__field-label">
                  Requested By
                </span>

                <span className="detail-drawer__field-value">
                  {selectedHold.requestedBy ??
                    "--"}
                </span>
              </div>

              <div className="detail-drawer__field">
                <span className="detail-drawer__field-label">
                  Approved By
                </span>

                <span className="detail-drawer__field-value">
                  {selectedHold.approvedBy ??
                    "--"}
                </span>
              </div>
            </div>


            <div className="audit-retention-page__detail-posture">
              <div>
                <span>
                  Records
                </span>

                <strong>
                  {displayNumber(
                    selectedHold.recordCount,
                  )}
                </strong>
              </div>

              <div>
                <span>
                  Storage
                </span>

                <strong>
                  {formatBytes(
                    selectedHold.storageBytes,
                  )}
                </strong>
              </div>

              <div>
                <span>
                  Applied
                </span>

                <strong>
                  {formatTimestamp(
                    selectedHold.appliedAt,
                  )}
                </strong>
              </div>

              <div>
                <span>
                  Expires
                </span>

                <strong>
                  {formatTimestamp(
                    selectedHold.expiresAt,
                  )}
                </strong>
              </div>
            </div>


            {selectedHold.reason && (
              <div className="audit-retention-page__callout">
                <Scale
                  size={17}
                  strokeWidth={1.8}
                />

                <div>
                  <strong>
                    Hold Reason
                  </strong>

                  <span>
                    {selectedHold.reason}
                  </span>
                </div>
              </div>
            )}


            <div className="audit-retention-page__notice">
              <LockKeyhole
                size={17}
                strokeWidth={1.8}
              />

              <div>
                <strong>
                  Active legal holds override normal deletion
                </strong>

                <span>
                  Held records must remain protected until an authorized release is recorded and the retention service re-evaluates every affected record against current policy and other active holds.
                </span>
              </div>
            </div>

          </div>
        )}
      </DetailDrawer>


      {/* ===================================================
          Deletion Detail
          =================================================== */}

      <DetailDrawer
        open={
          selectedDeletion !== null
        }
        title={
          selectedDeletion?.policyName ??
          "Deletion Job"
        }
        description={
          selectedDeletion?.scope
        }
        eyebrow={
          selectedDeletion
            ? `Deletion · ${selectedDeletion.id}`
            : "Deletion Job"
        }
        status={
          selectedDeletion ? (
            <StatusBadge
              status={
                selectedDeletion.status ??
                deletionStateStatus(
                  selectedDeletion.state,
                )
              }
              label={
                deletionStateLabel(
                  selectedDeletion.state,
                )
              }
              size="sm"
              showDot
            />
          ) : undefined
        }
        size="md"
        onClose={() =>
          setSelectedDeletion(null)
        }
      >
        {selectedDeletion && (
          <div className="audit-retention-page__detail">

            <div className="audit-retention-page__deletion-hero">
              <div className="audit-retention-page__deletion-icon">
                <Trash2
                  size={20}
                  strokeWidth={1.8}
                />
              </div>

              <div>
                <span>
                  Retention Deletion
                </span>

                <strong>
                  {selectedDeletion.policyName ??
                    selectedDeletion.policyId ??
                    selectedDeletion.id}
                </strong>

                <small>
                  {selectedDeletion.id}
                </small>
              </div>

              <StatusBadge
                status={
                  deletionStateStatus(
                    selectedDeletion.state,
                  )
                }
                label={
                  deletionStateLabel(
                    selectedDeletion.state,
                  )
                }
                size="sm"
              />
            </div>


            <div className="audit-retention-page__detail-posture">
              <div>
                <span>
                  Records
                </span>

                <strong>
                  {displayNumber(
                    selectedDeletion.recordCount,
                  )}
                </strong>
              </div>

              <div>
                <span>
                  Storage
                </span>

                <strong>
                  {formatBytes(
                    selectedDeletion.storageBytes,
                  )}
                </strong>
              </div>

              <div>
                <span>
                  Hold Exclusions
                </span>

                <strong>
                  {displayNumber(
                    selectedDeletion.legalHoldBlockedCount,
                  )}
                </strong>
              </div>

              <div>
                <span>
                  Category
                </span>

                <strong>
                  {selectedDeletion.eventCategory ??
                    "--"}
                </strong>
              </div>
            </div>


            <div className="detail-drawer__section">
              <h3 className="detail-drawer__section-title">
                Timing
              </h3>

              <div className="audit-retention-page__timing">
                <div>
                  <span>
                    Requested
                  </span>

                  <strong>
                    {formatTimestamp(
                      selectedDeletion.requestedAt,
                    )}
                  </strong>
                </div>

                <div>
                  <span>
                    Scheduled
                  </span>

                  <strong>
                    {formatTimestamp(
                      selectedDeletion.scheduledAt,
                    )}
                  </strong>
                </div>

                <div>
                  <span>
                    Started
                  </span>

                  <strong>
                    {formatTimestamp(
                      selectedDeletion.startedAt,
                    )}
                  </strong>
                </div>

                <div>
                  <span>
                    Completed
                  </span>

                  <strong>
                    {formatTimestamp(
                      selectedDeletion.completedAt,
                    )}
                  </strong>
                </div>
              </div>
            </div>


            {selectedDeletion.evidenceId && (
              <div className="audit-retention-page__evidence">
                <FileCheck2
                  size={17}
                  strokeWidth={1.8}
                />

                <div>
                  <strong>
                    Deletion Evidence
                  </strong>

                  <span>
                    {selectedDeletion.evidenceId}
                  </span>

                  {selectedDeletion.evidenceDigest && (
                    <code>
                      {selectedDeletion.evidenceDigest}
                    </code>
                  )}
                </div>
              </div>
            )}


            {selectedDeletion.error && (
              <div className="audit-retention-page__error">
                <TriangleAlert
                  size={17}
                  strokeWidth={1.8}
                />

                <div>
                  <strong>
                    Deletion Error
                  </strong>

                  <span>
                    {selectedDeletion.error}
                  </span>
                </div>
              </div>
            )}


            <div className="audit-retention-page__notice">
              <ShieldCheck
                size={17}
                strokeWidth={1.8}
              />

              <div>
                <strong>
                  Deletion requires current policy evaluation and evidence
                </strong>

                <span>
                  A deletion job must revalidate retention eligibility, legal holds, immutable-storage guarantees, authorization, record scope, and deletion evidence immediately before destructive processing.
                </span>
              </div>
            </div>

          </div>
        )}
      </DetailDrawer>


      {/* ===================================================
          Exception Detail
          =================================================== */}

      <DetailDrawer
        open={
          selectedException !== null
        }
        title={
          selectedException?.title ??
          "Retention Exception"
        }
        description={
          selectedException?.description
        }
        eyebrow={
          selectedException
            ? `${severityLabel(
                selectedException.severity,
              )} retention exception`
            : "Retention Exception"
        }
        status={
          selectedException ? (
            <StatusBadge
              status={
                severityStatus(
                  selectedException.severity,
                )
              }
              label={
                severityLabel(
                  selectedException.severity,
                )
              }
              size="sm"
              showDot
            />
          ) : undefined
        }
        size="md"
        onClose={() =>
          setSelectedException(null)
        }
      >
        {selectedException && (
          <div className="audit-retention-page__detail">

            <div className="audit-retention-page__exception-hero">
              <div className="audit-retention-page__exception-icon">
                <AlertOctagon
                  size={20}
                  strokeWidth={1.8}
                />
              </div>

              <div>
                <span>
                  {exceptionStateLabel(
                    selectedException.state,
                  )}
                </span>

                <strong>
                  {selectedException.title}
                </strong>

                <small>
                  {selectedException.id}
                </small>
              </div>

              <StatusBadge
                status={
                  severityStatus(
                    selectedException.severity,
                  )
                }
                label={
                  severityLabel(
                    selectedException.severity,
                  )
                }
                size="sm"
              />
            </div>


            <div className="detail-drawer__section">
              <h3 className="detail-drawer__section-title">
                Exception Details
              </h3>

              <div className="detail-drawer__field">
                <span className="detail-drawer__field-label">
                  State
                </span>

                <span className="detail-drawer__field-value">
                  {exceptionStateLabel(
                    selectedException.state,
                  )}
                </span>
              </div>

              <div className="detail-drawer__field">
                <span className="detail-drawer__field-label">
                  Policy
                </span>

                <span className="detail-drawer__field-value monospace">
                  {selectedException.policyId ??
                    "--"}
                </span>
              </div>

              <div className="detail-drawer__field">
                <span className="detail-drawer__field-label">
                  Legal Hold
                </span>

                <span className="detail-drawer__field-value monospace">
                  {selectedException.legalHoldId ??
                    "--"}
                </span>
              </div>

              <div className="detail-drawer__field">
                <span className="detail-drawer__field-label">
                  Owner
                </span>

                <span className="detail-drawer__field-value">
                  {selectedException.owner ??
                    "--"}
                </span>
              </div>

              <div className="detail-drawer__field">
                <span className="detail-drawer__field-label">
                  Detected
                </span>

                <span className="detail-drawer__field-value monospace">
                  {formatTimestamp(
                    selectedException.detectedAt,
                  )}
                </span>
              </div>

              <div className="detail-drawer__field">
                <span className="detail-drawer__field-label">
                  Due
                </span>

                <span className="detail-drawer__field-value monospace">
                  {formatTimestamp(
                    selectedException.dueAt,
                  )}
                </span>
              </div>
            </div>


            {selectedException.recommendation && (
              <div className="audit-retention-page__callout">
                <ShieldCheck
                  size={17}
                  strokeWidth={1.8}
                />

                <div>
                  <strong>
                    Recommendation
                  </strong>

                  <span>
                    {selectedException.recommendation}
                  </span>
                </div>
              </div>
            )}


            <div className="audit-retention-page__notice">
              <ShieldCheck
                size={17}
                strokeWidth={1.8}
              />

              <div>
                <strong>
                  Exceptions do not bypass retention safeguards
                </strong>

                <span>
                  Acceptance or waiver must be separately authorized and audited. A retention exception must never implicitly release a legal hold, disable immutable storage, or authorize deletion.
                </span>
              </div>
            </div>

          </div>
        )}
      </DetailDrawer>

    </ContentArea>
  );
}


export default AuditRetentionPage;
