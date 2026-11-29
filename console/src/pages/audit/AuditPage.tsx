import {
  Activity,
  AlertOctagon,
  Archive,
  CheckCircle2,
  Clock3,
  FileCheck2,
  FileOutput,
  Gavel,
  KeyRound,
  RefreshCw,
  ShieldCheck,
  TriangleAlert,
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

import AuditEventExplorer, {
  auditActorTypeLabel,
  auditCategoryLabel,
  auditIntegrityLabel,
  auditIntegrityStatus,
  auditOutcomeLabel,
  auditOutcomeStatus,
  auditResourceTypeLabel,
  auditSeverityLabel,
  auditSeverityStatus,
  formatAuditTimestamp,
} from "@/features/audit/events/components/AuditEventExplorer";

import type {
  AuditEventRecord,
} from "@/features/audit/events/components/AuditEventExplorer";

import AccessAuditPanel from "@/features/audit/access/components/AccessAuditPanel";

import type {
  AccessAuditEvent,
  AccessAuditFinding,
  AccessAuditSummary,
  AccessReviewRecord,
} from "@/features/audit/access/components/AccessAuditPanel";

import DecisionAuditExplorer, {
  decisionIntegrityLabel,
  decisionIntegrityStatus,
  decisionOutcomeLabel,
  decisionOutcomeStatus,
  decisionReviewLabel,
  decisionReviewStatus,
  decisionRiskLabel,
  decisionRiskStatus,
  decisionStateLabel,
  decisionTypeLabel,
  formatDecisionTimestamp,
} from "@/features/audit/decisions/components/DecisionAuditExplorer";

import type {
  DecisionAuditRecord,
} from "@/features/audit/decisions/components/DecisionAuditExplorer";

import AuditExportPanel from "@/features/audit/exports/components/AuditExportPanel";

import type {
  AuditExportRecord,
  AuditExportSummary,
} from "@/features/audit/exports/components/AuditExportPanel";

import AuditRetentionPanel from "@/features/audit/retention/components/AuditRetentionPanel";

import type {
  AuditDeletionRecord,
  AuditLegalHold,
  AuditRetentionException,
  AuditRetentionPolicy,
  AuditRetentionSummary,
} from "@/features/audit/retention/components/AuditRetentionPanel";

import "./AuditPage.css";


/* =========================================================
   OSHA Console
   Audit Overview
   ========================================================= */

/*
 * Audit data remains empty until the event-ledger, identity,
 * decision, export, retention, legal-hold, evidence, and
 * integrity-verification APIs are connected.
 *
 * The browser must never receive credentials, secret values,
 * private keys, raw tokens, unrestricted sensitive prompts,
 * or unredacted protected payloads in audit metadata.
 */
const AUDIT_EVENTS:
  AuditEventRecord[] = [];


const ACCESS_AUDIT:
  AccessAuditSummary | undefined =
  undefined;


const AUDIT_DECISIONS:
  DecisionAuditRecord[] = [];


const AUDIT_EXPORTS:
  AuditExportSummary | undefined =
  undefined;


const AUDIT_RETENTION:
  AuditRetentionSummary | undefined =
  undefined;


/* =========================================================
   Scope
   ========================================================= */

const ENVIRONMENT_OPTIONS = [
  {
    value: "all",
    label: "All environments",
  },
];


const SOURCE_OPTIONS = [
  {
    value: "all",
    label: "All sources",
  },
];


const CATEGORY_OPTIONS = [
  {
    value: "all",
    label: "All categories",
  },
  {
    value: "authentication",
    label: "Authentication",
  },
  {
    value: "authorization",
    label: "Authorization",
  },
  {
    value: "access",
    label: "Access",
  },
  {
    value: "configuration",
    label: "Configuration",
  },
  {
    value: "deployment",
    label: "Deployment",
  },
  {
    value: "model",
    label: "Model",
  },
  {
    value: "automation",
    label: "Automation",
  },
  {
    value: "governance",
    label: "Governance",
  },
  {
    value: "export",
    label: "Export",
  },
  {
    value: "retention",
    label: "Retention",
  },
  {
    value: "security",
    label: "Security",
  },
];


const INTEGRITY_OPTIONS = [
  {
    value: "all",
    label: "All integrity states",
  },
  {
    value: "verified",
    label: "Verified",
  },
  {
    value: "unverified",
    label: "Unverified",
  },
  {
    value: "invalid",
    label: "Invalid",
  },
  {
    value: "not-applicable",
    label: "Not Applicable",
  },
];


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
   AuditPage
   ========================================================= */

export function AuditPage() {
  const [
    environmentFilter,
    setEnvironmentFilter,
  ] = useState("all");

  const [
    sourceFilter,
    setSourceFilter,
  ] = useState("all");

  const [
    categoryFilter,
    setCategoryFilter,
  ] = useState("all");

  const [
    integrityFilter,
    setIntegrityFilter,
  ] = useState("all");

  const [
    selectedEvent,
    setSelectedEvent,
  ] = useState<AuditEventRecord | null>(
    null,
  );

  const [
    selectedDecision,
    setSelectedDecision,
  ] = useState<DecisionAuditRecord | null>(
    null,
  );


  const filteredEvents =
    useMemo(() => {
      return AUDIT_EVENTS.filter(
        (event) => {
          const matchesEnvironment =
            environmentFilter === "all" ||
            event.environment ===
              environmentFilter;

          const matchesSource =
            sourceFilter === "all" ||
            event.source ===
              sourceFilter ||
            event.sourceService ===
              sourceFilter;

          const matchesCategory =
            categoryFilter === "all" ||
            event.category ===
              categoryFilter;

          const matchesIntegrity =
            integrityFilter === "all" ||
            event.integrityState ===
              integrityFilter;

          return (
            matchesEnvironment &&
            matchesSource &&
            matchesCategory &&
            matchesIntegrity
          );
        },
      );
    }, [
      environmentFilter,
      sourceFilter,
      categoryFilter,
      integrityFilter,
    ]);


  const eventSummary =
    useMemo(() => {
      return filteredEvents.reduce(
        (
          result,
          event,
        ) => {
          result.total += 1;

          if (
            event.outcome ===
            "success"
          ) {
            result.success += 1;
          }

          if (
            event.outcome ===
              "failure" ||
            event.outcome ===
              "denied"
          ) {
            result.failed += 1;
          }

          if (
            event.severity ===
              "critical" ||
            event.severity ===
              "high"
          ) {
            result.highRisk += 1;
          }

          if (
            event.integrityState ===
            "verified"
          ) {
            result.verified += 1;
          }

          if (
            event.integrityState ===
              "invalid" ||
            event.integrityState ===
              "unverified"
          ) {
            result.integrityAttention +=
              1;
          }

          return result;
        },
        {
          total: 0,
          success: 0,
          failed: 0,
          highRisk: 0,
          verified: 0,
          integrityAttention: 0,
        },
      );
    }, [filteredEvents]);


  function handleAccessEvent(
    _event: AccessAuditEvent,
  ) {
    /*
     * Replace with access-event detail navigation when access
     * audit records are linked to canonical ledger events.
     */
  }


  function handleAccessFinding(
    _finding: AccessAuditFinding,
  ) {
    /*
     * Replace with access-finding detail navigation.
     */
  }


  function handleAccessReview(
    _review: AccessReviewRecord,
  ) {
    /*
     * Replace with access-review detail navigation.
     */
  }


  function handleExportSelect(
    _auditExport: AuditExportRecord,
  ) {
    /*
     * Replace with export-detail navigation or a detail drawer.
     */
  }


  function handleExportDownload(
    _auditExport: AuditExportRecord,
  ) {
    /*
     * Download requires a server-issued, short-lived,
     * scope-limited URL after authorization revalidation.
     */
  }


  function handleRetentionPolicy(
    _policy: AuditRetentionPolicy,
  ) {
    /*
     * Replace with retention-policy detail navigation.
     */
  }


  function handleLegalHold(
    _legalHold: AuditLegalHold,
  ) {
    /*
     * Replace with legal-hold detail navigation.
     */
  }


  function handleDeletion(
    _deletion: AuditDeletionRecord,
  ) {
    /*
     * Replace with deletion-evidence detail navigation.
     */
  }


  function handleRetentionException(
    _exception: AuditRetentionException,
  ) {
    /*
     * Replace with retention-exception detail navigation.
     */
  }


  return (
    <ContentArea
      size="wide"
      className="audit-page"
    >

      {/* ===================================================
          Header
          =================================================== */}

      <PageHeader
        eyebrow="Audit"
        title="Audit"
        description="Monitor the append-only event ledger, identity access, policy and model decisions, evidence exports, integrity verification, retention, legal holds, and deletion custody."
        status={
          <div className="audit-page__header-status">
            <StatusBadge
              status="unknown"
              label={
                AUDIT_EVENTS.length === 0
                  ? "Awaiting data"
                  : "Audit posture"
              }
              size="sm"
              showDot
            />

            <span>
              Last event{" "}
              {formatAuditTimestamp(
                filteredEvents[0]?.occurredAt,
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


      {/* ===================================================
          Navigation
          =================================================== */}

      <AuditNavigation />


      {/* ===================================================
          Scope
          =================================================== */}

      <div className="audit-page__scope">
        <Select
          label="Environment"
          value={environmentFilter}
          onChange={(event) =>
            setEnvironmentFilter(
              event.target.value,
            )
          }
          options={ENVIRONMENT_OPTIONS}
          selectSize="sm"
        />

        <Select
          label="Source"
          value={sourceFilter}
          onChange={(event) =>
            setSourceFilter(
              event.target.value,
            )
          }
          options={SOURCE_OPTIONS}
          selectSize="sm"
        />

        <Select
          label="Category"
          value={categoryFilter}
          onChange={(event) =>
            setCategoryFilter(
              event.target.value,
            )
          }
          options={CATEGORY_OPTIONS}
          selectSize="sm"
        />

        <Select
          label="Integrity"
          value={integrityFilter}
          onChange={(event) =>
            setIntegrityFilter(
              event.target.value,
            )
          }
          options={INTEGRITY_OPTIONS}
          selectSize="sm"
        />

        <div className="audit-page__scope-count">
          <FileCheck2
            size={14}
            strokeWidth={1.8}
            aria-hidden="true"
          />

          <span>
            Events
          </span>

          <strong>
            {AUDIT_EVENTS.length === 0
              ? "--"
              : filteredEvents.length}
          </strong>
        </div>
      </div>


      {/* ===================================================
          Summary
          =================================================== */}

      <ContentSection
        title="Audit Summary"
        description="Current ledger volume, high-risk activity, integrity posture, and access exceptions."
      >
        <ContentGrid columns={4}>
          <StatusCard
            title="Audit Events"
            value={
              AUDIT_EVENTS.length === 0
                ? "--"
                : eventSummary.total
            }
            label="Matching append-only events"
            icon={
              <FileCheck2
                size={16}
                strokeWidth={1.8}
              />
            }
            status="unknown"
            statusLabel="No data"
          />

          <StatusCard
            title="High-Risk Events"
            value={
              AUDIT_EVENTS.length === 0
                ? "--"
                : eventSummary.highRisk
            }
            label="Critical or high severity"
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
            title="Denied Access"
            value={
              ACCESS_AUDIT
                ? displayNumber(
                    ACCESS_AUDIT.deniedRequests,
                  )
                : "--"
            }
            label="Rejected authorization attempts"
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
            title="Integrity Attention"
            value={
              AUDIT_EVENTS.length === 0
                ? "--"
                : eventSummary.integrityAttention
            }
            label="Unverified or invalid events"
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
          Event Ledger
          =================================================== */}

      <ContentSection
        title="Audit Event Ledger"
        description="Search and inspect server-timestamped audit events, actors, resources, outcomes, severity, sources, correlation identifiers, changes, and integrity state."
      >
        <AuditEventExplorer
          events={filteredEvents}
          onEventSelect={
            setSelectedEvent
          }
        />
      </ContentSection>


      {/* ===================================================
          Ledger Posture
          =================================================== */}

      <ContentSection>
        <ContentGrid columns={12}>
          <Card className="content-span-7">
            <CardHeader
              title="Event Outcomes"
              description="Audit events by recorded outcome."
              icon={
                <Activity
                  size={16}
                  strokeWidth={1.8}
                />
              }
            />

            <CardContent>
              <div className="audit-page__outcomes">
                <div>
                  <span>
                    Successful
                  </span>

                  <strong>
                    {AUDIT_EVENTS.length === 0
                      ? "--"
                      : eventSummary.success}
                  </strong>
                </div>

                <div>
                  <span>
                    Failed / Denied
                  </span>

                  <strong>
                    {AUDIT_EVENTS.length === 0
                      ? "--"
                      : eventSummary.failed}
                  </strong>
                </div>

                <div>
                  <span>
                    Partial
                  </span>

                  <strong>--</strong>
                </div>

                <div>
                  <span>
                    Cancelled
                  </span>

                  <strong>--</strong>
                </div>

                <div>
                  <span>
                    Unknown
                  </span>

                  <strong>--</strong>
                </div>

                <div>
                  <span>
                    Total
                  </span>

                  <strong>
                    {AUDIT_EVENTS.length === 0
                      ? "--"
                      : eventSummary.total}
                  </strong>
                </div>
              </div>
            </CardContent>
          </Card>


          <Card className="content-span-5">
            <CardHeader
              title="Ledger Integrity"
              description="Digest and signature verification posture."
              icon={
                <ShieldCheck
                  size={16}
                  strokeWidth={1.8}
                />
              }
            />

            <CardContent>
              <div className="audit-page__integrity">
                <div>
                  <span>
                    Verified
                  </span>

                  <strong>
                    {AUDIT_EVENTS.length === 0
                      ? "--"
                      : eventSummary.verified}
                  </strong>
                </div>

                <div>
                  <span>
                    Unverified
                  </span>

                  <strong>--</strong>
                </div>

                <div>
                  <span>
                    Invalid
                  </span>

                  <strong>--</strong>
                </div>

                <div>
                  <span>
                    Not Applicable
                  </span>

                  <strong>--</strong>
                </div>
              </div>
            </CardContent>
          </Card>
        </ContentGrid>
      </ContentSection>


      {/* ===================================================
          Access
          =================================================== */}

      <ContentSection
        title="Access Audit"
        description="Authentication, authorization, privileged sessions, identities, credentials, reviews, and high-risk access findings."
      >
        <AccessAuditPanel
          access={ACCESS_AUDIT}
          onEventSelect={
            handleAccessEvent
          }
          onFindingSelect={
            handleAccessFinding
          }
          onReviewSelect={
            handleAccessReview
          }
        />
      </ContentSection>


      {/* ===================================================
          Decisions
          =================================================== */}

      <ContentSection
        title="Decision Audit"
        description="Policy, authorization, model-assisted, automated, human-review, and override decisions with rationale, confidence, evidence, and integrity."
      >
        <DecisionAuditExplorer
          decisions={AUDIT_DECISIONS}
          onDecisionSelect={
            setSelectedDecision
          }
        />
      </ContentSection>


      {/* ===================================================
          Decision Posture
          =================================================== */}

      <ContentSection>
        <ContentGrid columns={12}>
          <Card className="content-span-7">
            <CardHeader
              title="Decision Types"
              description="Audited outcomes by decision authority."
              icon={
                <Gavel
                  size={16}
                  strokeWidth={1.8}
                />
              }
            />

            <CardContent>
              <div className="audit-page__decisions">
                <div>
                  <span>
                    Authorization
                  </span>

                  <strong>--</strong>
                </div>

                <div>
                  <span>
                    Policy
                  </span>

                  <strong>--</strong>
                </div>

                <div>
                  <span>
                    Model
                  </span>

                  <strong>--</strong>
                </div>

                <div>
                  <span>
                    Automation
                  </span>

                  <strong>--</strong>
                </div>

                <div>
                  <span>
                    Human Approval
                  </span>

                  <strong>--</strong>
                </div>

                <div>
                  <span>
                    Overrides
                  </span>

                  <strong>--</strong>
                </div>
              </div>
            </CardContent>
          </Card>


          <Card className="content-span-5">
            <CardHeader
              title="Review Posture"
              description="Human-review and override status."
              icon={
                <CheckCircle2
                  size={16}
                  strokeWidth={1.8}
                />
              }
            />

            <CardContent>
              <div className="audit-page__reviews">
                <div>
                  <span>
                    Pending Reviews
                  </span>

                  <strong>--</strong>
                </div>

                <div>
                  <span>
                    Approved
                  </span>

                  <strong>--</strong>
                </div>

                <div>
                  <span>
                    Rejected
                  </span>

                  <strong>--</strong>
                </div>

                <div>
                  <span>
                    Expired
                  </span>

                  <strong>--</strong>
                </div>
              </div>
            </CardContent>
          </Card>
        </ContentGrid>
      </ContentSection>


      {/* ===================================================
          Exports
          =================================================== */}

      <ContentSection
        title="Audit Exports"
        description="Authorized evidence exports, generation progress, redaction, manifests, integrity verification, expiration, and downloads."
      >
        <AuditExportPanel
          exports={AUDIT_EXPORTS}
          onExportSelect={
            handleExportSelect
          }
          onDownload={
            handleExportDownload
          }
        />
      </ContentSection>


      {/* ===================================================
          Retention
          =================================================== */}

      <ContentSection
        title="Retention and Custody"
        description="Retention policies, legal holds, immutable storage, deletion evidence, archive posture, and policy exceptions."
      >
        <AuditRetentionPanel
          retention={AUDIT_RETENTION}
          onPolicySelect={
            handleRetentionPolicy
          }
          onLegalHoldSelect={
            handleLegalHold
          }
          onDeletionSelect={
            handleDeletion
          }
          onExceptionSelect={
            handleRetentionException
          }
        />
      </ContentSection>


      {/* ===================================================
          Custody Summary
          =================================================== */}

      <ContentSection>
        <ContentGrid columns={12}>
          <Card className="content-span-7">
            <CardHeader
              title="Evidence Custody"
              description="Export, retention, legal-hold, and immutable-storage posture."
              icon={
                <Archive
                  size={16}
                  strokeWidth={1.8}
                />
              }
            />

            <CardContent>
              <div className="audit-page__custody">
                <div>
                  <FileOutput
                    size={15}
                    strokeWidth={1.8}
                    aria-hidden="true"
                  />

                  <span>
                    Ready Exports
                  </span>

                  <strong>
                    {displayNumber(
                      AUDIT_EXPORTS?.readyExports,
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
                      AUDIT_EXPORTS?.verifiedExports,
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
                    Retained Records
                  </span>

                  <strong>
                    {displayNumber(
                      AUDIT_RETENTION?.retainedRecords,
                    )}
                  </strong>
                </div>

                <div>
                  <Activity
                    size={15}
                    strokeWidth={1.8}
                    aria-hidden="true"
                  />

                  <span>
                    Retained Storage
                  </span>

                  <strong>
                    {formatBytes(
                      AUDIT_RETENTION?.retainedBytes,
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
                    Active Legal Holds
                  </span>

                  <strong>
                    {displayNumber(
                      AUDIT_RETENTION?.activeLegalHolds,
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
                    Custody Exceptions
                  </span>

                  <strong>
                    {displayNumber(
                      AUDIT_RETENTION?.openExceptions,
                    )}
                  </strong>
                </div>
              </div>
            </CardContent>
          </Card>


          <Card className="content-span-5">
            <CardHeader
              title="Audit Boundaries"
              description="Server-controlled audit protections."
              icon={
                <ShieldCheck
                  size={16}
                  strokeWidth={1.8}
                />
              }
            />

            <CardContent>
              <div className="audit-page__boundaries">
                <div>
                  <span>
                    Append-Only Ledger
                  </span>

                  <strong>
                    Required
                  </strong>
                </div>

                <div>
                  <span>
                    Server Timestamps
                  </span>

                  <strong>
                    Required
                  </strong>
                </div>

                <div>
                  <span>
                    Payload Redaction
                  </span>

                  <strong>
                    Required
                  </strong>
                </div>

                <div>
                  <span>
                    Export Authorization
                  </span>

                  <strong>
                    Required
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
        title="Audit Administration Activity"
        description="Recent ledger, export, retention, legal-hold, policy, verification, and administrative changes."
      >
        <EmptyState
          title="No audit administration activity"
          description="Audit administration events will appear here when the audit ledger and administrative event stream are connected."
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
          Event Detail
          =================================================== */}

      <DetailDrawer
        open={
          selectedEvent !== null
        }
        title={
          selectedEvent?.action ??
          "Audit Event"
        }
        description={
          selectedEvent?.summary
        }
        eyebrow={
          selectedEvent
            ? `${auditCategoryLabel(
                selectedEvent.category,
              )} · ${selectedEvent.id}`
            : "Audit Event"
        }
        status={
          selectedEvent ? (
            <StatusBadge
              status={
                selectedEvent.status ??
                auditSeverityStatus(
                  selectedEvent.severity,
                )
              }
              label={
                auditSeverityLabel(
                  selectedEvent.severity,
                )
              }
              size="sm"
              showDot
            />
          ) : undefined
        }
        size="lg"
        onClose={() =>
          setSelectedEvent(null)
        }
      >
        {selectedEvent && (
          <div className="audit-page__detail">

            {/* ---------------------------------------------
                Event Summary
                --------------------------------------------- */}

            <div className="audit-page__detail-summary">
              <div>
                <span>
                  Outcome
                </span>

                <strong>
                  {auditOutcomeLabel(
                    selectedEvent.outcome,
                  )}
                </strong>
              </div>

              <div>
                <span>
                  Actor
                </span>

                <strong>
                  {selectedEvent.actor.displayName ??
                    selectedEvent.actor.email ??
                    selectedEvent.actor.id ??
                    "Unknown"}
                </strong>
              </div>

              <div>
                <span>
                  Occurred
                </span>

                <strong>
                  {formatAuditTimestamp(
                    selectedEvent.occurredAt,
                  )}
                </strong>
              </div>
            </div>


            {/* ---------------------------------------------
                Event Identity
                --------------------------------------------- */}

            <div className="detail-drawer__section">
              <h3 className="detail-drawer__section-title">
                Event
              </h3>

              <div className="audit-page__identity">
                <div className="audit-page__identity-icon">
                  <FileCheck2
                    size={19}
                    strokeWidth={1.8}
                    aria-hidden="true"
                  />
                </div>

                <div>
                  <span>
                    {auditCategoryLabel(
                      selectedEvent.category,
                    )}
                  </span>

                  <strong>
                    {selectedEvent.action}
                  </strong>

                  <small>
                    {selectedEvent.id}
                  </small>
                </div>

                <StatusBadge
                  status={
                    auditOutcomeStatus(
                      selectedEvent.outcome,
                    )
                  }
                  label={
                    auditOutcomeLabel(
                      selectedEvent.outcome,
                    )
                  }
                  size="sm"
                />
              </div>
            </div>


            {/* ---------------------------------------------
                Event Properties
                --------------------------------------------- */}

            <div className="detail-drawer__section">
              <h3 className="detail-drawer__section-title">
                Event Properties
              </h3>

              <div className="detail-drawer__field">
                <span className="detail-drawer__field-label">
                  Event ID
                </span>

                <span className="detail-drawer__field-value monospace">
                  {selectedEvent.id}
                </span>
              </div>

              <div className="detail-drawer__field">
                <span className="detail-drawer__field-label">
                  Event Type
                </span>

                <span className="detail-drawer__field-value monospace">
                  {selectedEvent.eventType}
                </span>
              </div>

              <div className="detail-drawer__field">
                <span className="detail-drawer__field-label">
                  Category
                </span>

                <span className="detail-drawer__field-value">
                  {auditCategoryLabel(
                    selectedEvent.category,
                  )}
                </span>
              </div>

              <div className="detail-drawer__field">
                <span className="detail-drawer__field-label">
                  Severity
                </span>

                <span className="detail-drawer__field-value">
                  {auditSeverityLabel(
                    selectedEvent.severity,
                  )}
                </span>
              </div>

              <div className="detail-drawer__field">
                <span className="detail-drawer__field-label">
                  Source
                </span>

                <span className="detail-drawer__field-value">
                  {selectedEvent.sourceService ??
                    selectedEvent.source ??
                    "--"}
                </span>
              </div>

              <div className="detail-drawer__field">
                <span className="detail-drawer__field-label">
                  Environment
                </span>

                <span className="detail-drawer__field-value">
                  {selectedEvent.environment ??
                    "--"}
                </span>
              </div>

              <div className="detail-drawer__field">
                <span className="detail-drawer__field-label">
                  Region
                </span>

                <span className="detail-drawer__field-value">
                  {selectedEvent.region ??
                    "--"}
                </span>
              </div>
            </div>


            {/* ---------------------------------------------
                Actor
                --------------------------------------------- */}

            <div className="detail-drawer__section">
              <h3 className="detail-drawer__section-title">
                Actor
              </h3>

              <div className="detail-drawer__field">
                <span className="detail-drawer__field-label">
                  Display Name
                </span>

                <span className="detail-drawer__field-value">
                  {selectedEvent.actor.displayName ??
                    "--"}
                </span>
              </div>

              <div className="detail-drawer__field">
                <span className="detail-drawer__field-label">
                  Actor ID
                </span>

                <span className="detail-drawer__field-value monospace">
                  {selectedEvent.actor.id ??
                    "--"}
                </span>
              </div>

              <div className="detail-drawer__field">
                <span className="detail-drawer__field-label">
                  Actor Type
                </span>

                <span className="detail-drawer__field-value">
                  {auditActorTypeLabel(
                    selectedEvent.actor.type,
                  )}
                </span>
              </div>

              <div className="detail-drawer__field">
                <span className="detail-drawer__field-label">
                  Email
                </span>

                <span className="detail-drawer__field-value">
                  {selectedEvent.actor.email ??
                    "--"}
                </span>
              </div>

              <div className="detail-drawer__field">
                <span className="detail-drawer__field-label">
                  IP Address
                </span>

                <span className="detail-drawer__field-value monospace">
                  {selectedEvent.actor.ipAddress ??
                    "--"}
                </span>
              </div>

              <div className="detail-drawer__field">
                <span className="detail-drawer__field-label">
                  Tenant ID
                </span>

                <span className="detail-drawer__field-value monospace">
                  {selectedEvent.actor.tenantId ??
                    "--"}
                </span>
              </div>
            </div>


            {/* ---------------------------------------------
                Resource
                --------------------------------------------- */}

            <div className="detail-drawer__section">
              <h3 className="detail-drawer__section-title">
                Resource
              </h3>

              <div className="detail-drawer__field">
                <span className="detail-drawer__field-label">
                  Resource ID
                </span>

                <span className="detail-drawer__field-value monospace">
                  {selectedEvent.resource?.id ??
                    "--"}
                </span>
              </div>

              <div className="detail-drawer__field">
                <span className="detail-drawer__field-label">
                  Resource Name
                </span>

                <span className="detail-drawer__field-value">
                  {selectedEvent.resource?.name ??
                    "--"}
                </span>
              </div>

              <div className="detail-drawer__field">
                <span className="detail-drawer__field-label">
                  Resource Type
                </span>

                <span className="detail-drawer__field-value">
                  {auditResourceTypeLabel(
                    selectedEvent.resource?.type,
                  )}
                </span>
              </div>

              <div className="detail-drawer__field">
                <span className="detail-drawer__field-label">
                  Namespace
                </span>

                <span className="detail-drawer__field-value monospace">
                  {selectedEvent.resource?.namespace ??
                    "--"}
                </span>
              </div>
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
                  {selectedEvent.correlationId ??
                    "--"}
                </span>
              </div>

              <div className="detail-drawer__field">
                <span className="detail-drawer__field-label">
                  Trace ID
                </span>

                <span className="detail-drawer__field-value monospace">
                  {selectedEvent.traceId ??
                    "--"}
                </span>
              </div>

              <div className="detail-drawer__field">
                <span className="detail-drawer__field-label">
                  Request ID
                </span>

                <span className="detail-drawer__field-value monospace">
                  {selectedEvent.requestId ??
                    "--"}
                </span>
              </div>

              <div className="detail-drawer__field">
                <span className="detail-drawer__field-label">
                  Session ID
                </span>

                <span className="detail-drawer__field-value monospace">
                  {selectedEvent.sessionId ??
                    "--"}
                </span>
              </div>

              <div className="detail-drawer__field">
                <span className="detail-drawer__field-label">
                  Policy ID
                </span>

                <span className="detail-drawer__field-value monospace">
                  {selectedEvent.policyId ??
                    "--"}
                </span>
              </div>

              <div className="detail-drawer__field">
                <span className="detail-drawer__field-label">
                  Decision ID
                </span>

                <span className="detail-drawer__field-value monospace">
                  {selectedEvent.decisionId ??
                    "--"}
                </span>
              </div>
            </div>


            {/* ---------------------------------------------
                Changes
                --------------------------------------------- */}

            <div className="detail-drawer__section">
              <h3 className="detail-drawer__section-title">
                Changes
              </h3>

              {selectedEvent.changes &&
              selectedEvent.changes.length >
                0 ? (
                <div className="audit-page__changes">
                  {selectedEvent.changes.map(
                    (
                      change,
                      index,
                    ) => (
                      <div
                        key={`${change.field}:${index}`}
                        className="audit-page__change"
                      >
                        <strong>
                          {change.field}
                        </strong>

                        <div>
                          <span>
                            Before
                          </span>

                          <code>
                            {change.redacted
                              ? "[REDACTED]"
                              : change.before ===
                                  undefined
                                ? "--"
                                : String(
                                    change.before,
                                  )}
                          </code>
                        </div>

                        <div>
                          <span>
                            After
                          </span>

                          <code>
                            {change.redacted
                              ? "[REDACTED]"
                              : change.after ===
                                  undefined
                                ? "--"
                                : String(
                                    change.after,
                                  )}
                          </code>
                        </div>
                      </div>
                    ),
                  )}
                </div>
              ) : (
                <span className="audit-page__unknown">
                  No field-level changes were recorded.
                </span>
              )}
            </div>


            {/* ---------------------------------------------
                Integrity
                --------------------------------------------- */}

            <div className="detail-drawer__section">
              <h3 className="detail-drawer__section-title">
                Integrity and Timing
              </h3>

              <div className="audit-page__integrity-detail">
                <div>
                  <span>
                    Integrity
                  </span>

                  <StatusBadge
                    status={
                      auditIntegrityStatus(
                        selectedEvent.integrityState,
                      )
                    }
                    label={
                      auditIntegrityLabel(
                        selectedEvent.integrityState,
                      )
                    }
                    size="sm"
                  />
                </div>

                <div>
                  <span>
                    Occurred
                  </span>

                  <strong>
                    {formatAuditTimestamp(
                      selectedEvent.occurredAt,
                    )}
                  </strong>
                </div>

                <div>
                  <span>
                    Received
                  </span>

                  <strong>
                    {formatAuditTimestamp(
                      selectedEvent.receivedAt,
                    )}
                  </strong>
                </div>
              </div>

              {selectedEvent.integrityDigest && (
                <div className="audit-page__digest">
                  <span>
                    Integrity Digest
                  </span>

                  <strong>
                    {selectedEvent.integrityDigest}
                  </strong>
                </div>
              )}
            </div>


            {/* ---------------------------------------------
                Reason
                --------------------------------------------- */}

            {selectedEvent.reason && (
              <div className="audit-page__reason">
                <Gavel
                  size={17}
                  strokeWidth={1.8}
                  aria-hidden="true"
                />

                <div>
                  <strong>
                    Reason
                  </strong>

                  <span>
                    {selectedEvent.reason}
                  </span>
                </div>
              </div>
            )}


            {/* ---------------------------------------------
                Enforcement
                --------------------------------------------- */}

            <div className="audit-page__notice">
              <ShieldCheck
                size={17}
                strokeWidth={1.8}
                aria-hidden="true"
              />

              <div>
                <strong>
                  Audit records are append-only evidence
                </strong>

                <span>
                  Event visibility, protected-field redaction, integrity verification, export scope, retention, and legal-hold enforcement must be controlled by the audit service. The UI must not alter, delete, or reinterpret canonical audit evidence.
                </span>
              </div>
            </div>


            {/* ---------------------------------------------
                Metadata
                --------------------------------------------- */}

            {selectedEvent.metadata &&
              Object.keys(
                selectedEvent.metadata,
              ).length > 0 && (
              <div className="detail-drawer__section">
                <h3 className="detail-drawer__section-title">
                  Redacted Metadata
                </h3>

                {Object.entries(
                  selectedEvent.metadata,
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

          </div>
        )}
      </DetailDrawer>


      {/* ===================================================
          Decision Detail
          =================================================== */}

      <DetailDrawer
        open={
          selectedDecision !== null
        }
        title={
          selectedDecision?.action ??
          "Audited Decision"
        }
        description={
          selectedDecision?.summary
        }
        eyebrow={
          selectedDecision
            ? `${decisionTypeLabel(
                selectedDecision.decisionType,
              )} · ${selectedDecision.id}`
            : "Audited Decision"
        }
        status={
          selectedDecision ? (
            <StatusBadge
              status={
                selectedDecision.status ??
                decisionOutcomeStatus(
                  selectedDecision.outcome,
                )
              }
              label={
                decisionOutcomeLabel(
                  selectedDecision.outcome,
                )
              }
              size="sm"
              showDot
            />
          ) : undefined
        }
        size="lg"
        onClose={() =>
          setSelectedDecision(null)
        }
      >
        {selectedDecision && (
          <div className="audit-page__detail">

            <div className="audit-page__detail-summary">
              <div>
                <span>
                  State
                </span>

                <strong>
                  {decisionStateLabel(
                    selectedDecision.state,
                  )}
                </strong>
              </div>

              <div>
                <span>
                  Risk
                </span>

                <strong>
                  {decisionRiskLabel(
                    selectedDecision.risk,
                  )}
                </strong>
              </div>

              <div>
                <span>
                  Decided
                </span>

                <strong>
                  {formatDecisionTimestamp(
                    selectedDecision.decidedAt,
                  )}
                </strong>
              </div>
            </div>


            <div className="detail-drawer__section">
              <h3 className="detail-drawer__section-title">
                Decision
              </h3>

              <div className="audit-page__identity">
                <div className="audit-page__identity-icon">
                  <Gavel
                    size={19}
                    strokeWidth={1.8}
                    aria-hidden="true"
                  />
                </div>

                <div>
                  <span>
                    {decisionTypeLabel(
                      selectedDecision.decisionType,
                    )}
                  </span>

                  <strong>
                    {selectedDecision.action}
                  </strong>

                  <small>
                    {selectedDecision.id}
                  </small>
                </div>

                <StatusBadge
                  status={
                    decisionRiskStatus(
                      selectedDecision.risk,
                    )
                  }
                  label={
                    decisionRiskLabel(
                      selectedDecision.risk,
                    )
                  }
                  size="sm"
                />
              </div>
            </div>


            <div className="detail-drawer__section">
              <h3 className="detail-drawer__section-title">
                Authority
              </h3>

              <div className="detail-drawer__field">
                <span className="detail-drawer__field-label">
                  Actor
                </span>

                <span className="detail-drawer__field-value">
                  {selectedDecision.actor.displayName ??
                    selectedDecision.actor.email ??
                    selectedDecision.actor.id ??
                    "--"}
                </span>
              </div>

              <div className="detail-drawer__field">
                <span className="detail-drawer__field-label">
                  Actor Type
                </span>

                <span className="detail-drawer__field-value">
                  {selectedDecision.actor.type}
                </span>
              </div>

              <div className="detail-drawer__field">
                <span className="detail-drawer__field-label">
                  Policy
                </span>

                <span className="detail-drawer__field-value monospace">
                  {selectedDecision.policyId ??
                    "--"}
                  {selectedDecision.policyVersion
                    ? `:${selectedDecision.policyVersion}`
                    : ""}
                </span>
              </div>

              <div className="detail-drawer__field">
                <span className="detail-drawer__field-label">
                  Rule
                </span>

                <span className="detail-drawer__field-value monospace">
                  {selectedDecision.ruleId ??
                    "--"}
                </span>
              </div>

              <div className="detail-drawer__field">
                <span className="detail-drawer__field-label">
                  Model
                </span>

                <span className="detail-drawer__field-value monospace">
                  {selectedDecision.modelId ??
                    "--"}
                  {selectedDecision.modelVersion
                    ? `:${selectedDecision.modelVersion}`
                    : ""}
                </span>
              </div>
            </div>


            <div className="detail-drawer__section">
              <h3 className="detail-drawer__section-title">
                Review and Integrity
              </h3>

              <div className="audit-page__decision-posture">
                <div>
                  <span>
                    Human Review Required
                  </span>

                  <strong>
                    {booleanLabel(
                      selectedDecision.humanReviewRequired,
                    )}
                  </strong>
                </div>

                <div>
                  <span>
                    Review State
                  </span>

                  <StatusBadge
                    status={
                      decisionReviewStatus(
                        selectedDecision.reviewState,
                      )
                    }
                    label={
                      decisionReviewLabel(
                        selectedDecision.reviewState,
                      )
                    }
                    size="sm"
                  />
                </div>

                <div>
                  <span>
                    Integrity
                  </span>

                  <StatusBadge
                    status={
                      decisionIntegrityStatus(
                        selectedDecision.integrityState,
                      )
                    }
                    label={
                      decisionIntegrityLabel(
                        selectedDecision.integrityState,
                      )
                    }
                    size="sm"
                  />
                </div>

                <div>
                  <span>
                    Override Recorded
                  </span>

                  <strong>
                    {selectedDecision.override
                      ? "Yes"
                      : "No"}
                  </strong>
                </div>
              </div>
            </div>


            {selectedDecision.recommendation && (
              <div className="audit-page__decision-text">
                <strong>
                  Recommendation
                </strong>

                <span>
                  {selectedDecision.recommendation}
                </span>
              </div>
            )}


            {selectedDecision.rationale && (
              <div className="audit-page__decision-text">
                <strong>
                  Rationale
                </strong>

                <span>
                  {selectedDecision.rationale}
                </span>
              </div>
            )}


            <div className="audit-page__notice">
              <ShieldCheck
                size={17}
                strokeWidth={1.8}
                aria-hidden="true"
              />

              <div>
                <strong>
                  Recommendation and final decision are distinct records
                </strong>

                <span>
                  The decision service must preserve the exact policy or model version, evidence, confidence, rationale, human review, override, final outcome, integrity digest, timestamp, and correlation identifiers.
                </span>
              </div>
            </div>

          </div>
        )}
      </DetailDrawer>

    </ContentArea>
  );
}


export default AuditPage;
