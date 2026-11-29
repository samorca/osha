import {
  Activity,
  AlertOctagon,
  Bot,
  CheckCircle2,
  Clock3,
  FileCheck2,
  KeyRound,
  RefreshCw,
  Server,
  ShieldAlert,
  ShieldCheck,
  TriangleAlert,
  User,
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
  AuditActorType,
  AuditEventCategory,
  AuditEventIntegrityState,
  AuditEventRecord,
} from "@/features/audit/events/components/AuditEventExplorer";

import "./AuditEventsPage.css";


/* =========================================================
   OSHA Console
   Audit Events
   ========================================================= */

/*
 * Event data remains empty until the append-only audit
 * ledger, integrity-verification, identity-resolution, and
 * audit-query APIs are connected.
 *
 * Query responses must already be authorization-filtered and
 * redacted by the audit service before reaching the browser.
 */
const AUDIT_EVENTS:
  AuditEventRecord[] = [];


/* =========================================================
   Scope Types
   ========================================================= */

type CategoryScope =
  | AuditEventCategory
  | "all";


type ActorScope =
  | AuditActorType
  | "all";


type IntegrityScope =
  | AuditEventIntegrityState
  | "all";


/* =========================================================
   Scope Options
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
    value: "data",
    label: "Data",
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
    value: "incident",
    label: "Incident",
  },
  {
    value: "remediation",
    label: "Remediation",
  },
  {
    value: "integration",
    label: "Integration",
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
    value: "administration",
    label: "Administration",
  },
  {
    value: "security",
    label: "Security",
  },
  {
    value: "other",
    label: "Other",
  },
];


const ACTOR_OPTIONS = [
  {
    value: "all",
    label: "All actor types",
  },
  {
    value: "user",
    label: "User",
  },
  {
    value: "service",
    label: "Service",
  },
  {
    value: "workload",
    label: "Workload",
  },
  {
    value: "automation",
    label: "Automation",
  },
  {
    value: "system",
    label: "System",
  },
  {
    value: "api-client",
    label: "API Client",
  },
  {
    value: "unknown",
    label: "Unknown",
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
  {
    value: "unknown",
    label: "Unknown",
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


function formatMetadataValue(
  value: string | number | boolean | null,
): string {
  if (value === null) {
    return "null";
  }

  return String(value);
}


function timestampValue(
  value?: string,
): number {
  if (!value) {
    return 0;
  }

  const result =
    new Date(value).getTime();

  return Number.isFinite(result)
    ? result
    : 0;
}


function ingestionDelayMs(
  event: AuditEventRecord,
): number | null {
  const occurred =
    timestampValue(
      event.occurredAt,
    );

  const received =
    timestampValue(
      event.receivedAt,
    );

  if (
    occurred === 0 ||
    received === 0
  ) {
    return null;
  }

  return Math.max(
    0,
    received - occurred,
  );
}


function formatDurationMs(
  value?: number | null,
): string {
  if (
    value === undefined ||
    value === null ||
    !Number.isFinite(value)
  ) {
    return "--";
  }

  if (value >= 60_000) {
    return `${new Intl.NumberFormat(
      undefined,
      {
        maximumFractionDigits: 1,
      },
    ).format(
      value / 60_000,
    )}m`;
  }

  if (value >= 1000) {
    return `${new Intl.NumberFormat(
      undefined,
      {
        maximumFractionDigits: 1,
      },
    ).format(
      value / 1000,
    )}s`;
  }

  return `${Math.round(value)}ms`;
}


/* =========================================================
   AuditEventsPage
   ========================================================= */

export function AuditEventsPage() {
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
  ] = useState<CategoryScope>(
    "all",
  );

  const [
    actorFilter,
    setActorFilter,
  ] = useState<ActorScope>(
    "all",
  );

  const [
    integrityFilter,
    setIntegrityFilter,
  ] = useState<IntegrityScope>(
    "all",
  );

  const [
    selectedEvent,
    setSelectedEvent,
  ] = useState<AuditEventRecord | null>(
    null,
  );


  const filteredEvents =
    useMemo(() => {
      return AUDIT_EVENTS.filter(
        (event) => {
          const integrity =
            event.integrityState ??
            "unknown";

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

          const matchesActor =
            actorFilter === "all" ||
            event.actor.type ===
              actorFilter;

          const matchesIntegrity =
            integrityFilter === "all" ||
            integrity ===
              integrityFilter;

          return (
            matchesEnvironment &&
            matchesSource &&
            matchesCategory &&
            matchesActor &&
            matchesIntegrity
          );
        },
      );
    }, [
      environmentFilter,
      sourceFilter,
      categoryFilter,
      actorFilter,
      integrityFilter,
    ]);


  const summary =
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
            event.outcome ===
            "partial"
          ) {
            result.partial += 1;
          }

          if (
            event.outcome ===
            "cancelled"
          ) {
            result.cancelled += 1;
          }

          if (
            event.severity ===
            "critical"
          ) {
            result.critical += 1;
          }

          if (
            event.severity ===
            "high"
          ) {
            result.high += 1;
          }

          switch (
            event.integrityState ??
            "unknown"
          ) {
            case "verified":
              result.verified += 1;
              break;

            case "unverified":
              result.unverified += 1;
              break;

            case "invalid":
              result.invalid += 1;
              break;

            case "not-applicable":
              result.notApplicable +=
                1;
              break;

            default:
              result.unknownIntegrity +=
                1;
              break;
          }


          const delay =
            ingestionDelayMs(
              event,
            );

          if (delay !== null) {
            result.ingestionTotal +=
              delay;

            result.ingestionSamples +=
              1;

            result.maxIngestionDelay =
              Math.max(
                result.maxIngestionDelay,
                delay,
              );
          }


          result.categories[
            event.category
          ] += 1;

          result.actors[
            event.actor.type
          ] += 1;


          return result;
        },
        {
          total: 0,

          success: 0,

          failed: 0,

          partial: 0,

          cancelled: 0,

          critical: 0,

          high: 0,

          verified: 0,

          unverified: 0,

          invalid: 0,

          notApplicable: 0,

          unknownIntegrity: 0,

          ingestionTotal: 0,

          ingestionSamples: 0,

          maxIngestionDelay: 0,

          categories: {
            authentication: 0,
            authorization: 0,
            access: 0,
            configuration: 0,
            data: 0,
            deployment: 0,
            model: 0,
            automation: 0,
            incident: 0,
            remediation: 0,
            integration: 0,
            governance: 0,
            export: 0,
            retention: 0,
            administration: 0,
            security: 0,
            other: 0,
          } satisfies Record<
            AuditEventCategory,
            number
          >,

          actors: {
            user: 0,
            service: 0,
            workload: 0,
            automation: 0,
            system: 0,
            "api-client": 0,
            unknown: 0,
          } satisfies Record<
            AuditActorType,
            number
          >,
        },
      );
    }, [filteredEvents]);


  const averageIngestionDelay =
    summary.ingestionSamples > 0
      ? summary.ingestionTotal /
        summary.ingestionSamples
      : null;


  const integrityAttention =
    summary.unverified +
    summary.invalid;


  return (
    <ContentArea
      size="wide"
      className="audit-events-page"
    >

      {/* ===================================================
          Header
          =================================================== */}

      <PageHeader
        eyebrow="Audit"
        title="Events"
        description="Inspect the canonical append-only audit ledger, including actors, resources, outcomes, severity, correlation identifiers, field-level changes, ingestion timing, and evidence integrity."
        status={
          <div className="audit-events-page__header-status">
            <StatusBadge
              status={
                integrityAttention > 0
                  ? "warning"
                  : AUDIT_EVENTS.length >
                      0
                    ? "healthy"
                    : "unknown"
              }
              label={
                AUDIT_EVENTS.length ===
                0
                  ? "Awaiting data"
                  : integrityAttention >
                      0
                    ? "Integrity attention"
                    : "Ledger healthy"
              }
              size="sm"
              showDot
            />

            <span>
              Events{" "}
              {AUDIT_EVENTS.length === 0
                ? "--"
                : displayNumber(
                    filteredEvents.length,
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


      {/* ===================================================
          Navigation
          =================================================== */}

      <AuditNavigation />


      {/* ===================================================
          Scope
          =================================================== */}

      <div className="audit-events-page__scope">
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
              event.target.value as CategoryScope,
            )
          }
          options={CATEGORY_OPTIONS}
          selectSize="sm"
        />

        <Select
          label="Actor Type"
          value={actorFilter}
          onChange={(event) =>
            setActorFilter(
              event.target.value as ActorScope,
            )
          }
          options={ACTOR_OPTIONS}
          selectSize="sm"
        />

        <Select
          label="Integrity"
          value={integrityFilter}
          onChange={(event) =>
            setIntegrityFilter(
              event.target.value as IntegrityScope,
            )
          }
          options={INTEGRITY_OPTIONS}
          selectSize="sm"
        />

        <div className="audit-events-page__scope-count">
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
        title="Event Summary"
        description="Volume, unsuccessful operations, high-severity activity, and ledger integrity."
      >
        <ContentGrid columns={4}>
          <StatusCard
            title="Events"
            value={
              AUDIT_EVENTS.length === 0
                ? "--"
                : summary.total
            }
            label="Events in current scope"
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
            title="Failed or Denied"
            value={
              AUDIT_EVENTS.length === 0
                ? "--"
                : summary.failed
            }
            label="Unsuccessful operations"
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
            title="Critical or High"
            value={
              AUDIT_EVENTS.length === 0
                ? "--"
                : summary.critical +
                  summary.high
            }
            label="High-severity audit events"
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
            title="Integrity Attention"
            value={
              AUDIT_EVENTS.length === 0
                ? "--"
                : integrityAttention
            }
            label="Unverified or invalid events"
            icon={
              <ShieldAlert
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
        title="Event Ledger"
        description="Search and filter event identity, action, actor, resource, outcome, severity, source, integrity, and correlation data."
      >
        <AuditEventExplorer
          events={filteredEvents}
          onEventSelect={
            setSelectedEvent
          }
        />
      </ContentSection>


      {/* ===================================================
          Categories / Actors
          =================================================== */}

      <ContentSection>
        <ContentGrid columns={12}>
          <Card className="content-span-7">
            <CardHeader
              title="Event Categories"
              description="Audit events by operational category."
              icon={
                <Activity
                  size={16}
                  strokeWidth={1.8}
                />
              }
            />

            <CardContent>
              <div className="audit-events-page__categories">
                <div>
                  <KeyRound
                    size={15}
                    strokeWidth={1.8}
                    aria-hidden="true"
                  />

                  <span>
                    Authentication
                  </span>

                  <strong>
                    {AUDIT_EVENTS.length ===
                    0
                      ? "--"
                      : summary.categories.authentication}
                  </strong>
                </div>

                <div>
                  <ShieldCheck
                    size={15}
                    strokeWidth={1.8}
                    aria-hidden="true"
                  />

                  <span>
                    Authorization / Access
                  </span>

                  <strong>
                    {AUDIT_EVENTS.length ===
                    0
                      ? "--"
                      : summary.categories.authorization +
                        summary.categories.access}
                  </strong>
                </div>

                <div>
                  <Server
                    size={15}
                    strokeWidth={1.8}
                    aria-hidden="true"
                  />

                  <span>
                    Deployment / Model
                  </span>

                  <strong>
                    {AUDIT_EVENTS.length ===
                    0
                      ? "--"
                      : summary.categories.deployment +
                        summary.categories.model}
                  </strong>
                </div>

                <div>
                  <Bot
                    size={15}
                    strokeWidth={1.8}
                    aria-hidden="true"
                  />

                  <span>
                    Automation / Remediation
                  </span>

                  <strong>
                    {AUDIT_EVENTS.length ===
                    0
                      ? "--"
                      : summary.categories.automation +
                        summary.categories.remediation}
                  </strong>
                </div>

                <div>
                  <ShieldAlert
                    size={15}
                    strokeWidth={1.8}
                    aria-hidden="true"
                  />

                  <span>
                    Security / Governance
                  </span>

                  <strong>
                    {AUDIT_EVENTS.length ===
                    0
                      ? "--"
                      : summary.categories.security +
                        summary.categories.governance}
                  </strong>
                </div>

                <div>
                  <FileCheck2
                    size={15}
                    strokeWidth={1.8}
                    aria-hidden="true"
                  />

                  <span>
                    Export / Retention
                  </span>

                  <strong>
                    {AUDIT_EVENTS.length ===
                    0
                      ? "--"
                      : summary.categories.export +
                        summary.categories.retention}
                  </strong>
                </div>
              </div>
            </CardContent>
          </Card>


          <Card className="content-span-5">
            <CardHeader
              title="Actor Types"
              description="Event activity by audited actor identity."
              icon={
                <User
                  size={16}
                  strokeWidth={1.8}
                />
              }
            />

            <CardContent>
              <div className="audit-events-page__actors">
                <div>
                  <span>
                    Users
                  </span>

                  <strong>
                    {AUDIT_EVENTS.length ===
                    0
                      ? "--"
                      : summary.actors.user}
                  </strong>
                </div>

                <div>
                  <span>
                    Services
                  </span>

                  <strong>
                    {AUDIT_EVENTS.length ===
                    0
                      ? "--"
                      : summary.actors.service}
                  </strong>
                </div>

                <div>
                  <span>
                    Workloads
                  </span>

                  <strong>
                    {AUDIT_EVENTS.length ===
                    0
                      ? "--"
                      : summary.actors.workload}
                  </strong>
                </div>

                <div>
                  <span>
                    Automation
                  </span>

                  <strong>
                    {AUDIT_EVENTS.length ===
                    0
                      ? "--"
                      : summary.actors.automation}
                  </strong>
                </div>

                <div>
                  <span>
                    API Clients
                  </span>

                  <strong>
                    {AUDIT_EVENTS.length ===
                    0
                      ? "--"
                      : summary.actors[
                          "api-client"
                        ]}
                  </strong>
                </div>

                <div>
                  <span>
                    System / Unknown
                  </span>

                  <strong>
                    {AUDIT_EVENTS.length ===
                    0
                      ? "--"
                      : summary.actors.system +
                        summary.actors.unknown}
                  </strong>
                </div>
              </div>
            </CardContent>
          </Card>
        </ContentGrid>
      </ContentSection>


      {/* ===================================================
          Outcomes / Integrity
          =================================================== */}

      <ContentSection>
        <ContentGrid columns={12}>
          <Card className="content-span-6">
            <CardHeader
              title="Outcome Posture"
              description="Successful, partial, cancelled, and unsuccessful operations."
              icon={
                <CheckCircle2
                  size={16}
                  strokeWidth={1.8}
                />
              }
            />

            <CardContent>
              <div className="audit-events-page__outcomes">
                <div>
                  <span>
                    Successful
                  </span>

                  <strong>
                    {AUDIT_EVENTS.length ===
                    0
                      ? "--"
                      : summary.success}
                  </strong>
                </div>

                <div>
                  <span>
                    Failure / Denied
                  </span>

                  <strong>
                    {AUDIT_EVENTS.length ===
                    0
                      ? "--"
                      : summary.failed}
                  </strong>
                </div>

                <div>
                  <span>
                    Partial
                  </span>

                  <strong>
                    {AUDIT_EVENTS.length ===
                    0
                      ? "--"
                      : summary.partial}
                  </strong>
                </div>

                <div>
                  <span>
                    Cancelled
                  </span>

                  <strong>
                    {AUDIT_EVENTS.length ===
                    0
                      ? "--"
                      : summary.cancelled}
                  </strong>
                </div>
              </div>
            </CardContent>
          </Card>


          <Card className="content-span-6">
            <CardHeader
              title="Integrity Posture"
              description="Ledger evidence verification state."
              icon={
                <ShieldCheck
                  size={16}
                  strokeWidth={1.8}
                />
              }
            />

            <CardContent>
              <div className="audit-events-page__integrity">
                <div>
                  <span>
                    Verified
                  </span>

                  <strong>
                    {AUDIT_EVENTS.length ===
                    0
                      ? "--"
                      : summary.verified}
                  </strong>
                </div>

                <div>
                  <span>
                    Unverified
                  </span>

                  <strong>
                    {AUDIT_EVENTS.length ===
                    0
                      ? "--"
                      : summary.unverified}
                  </strong>
                </div>

                <div>
                  <span>
                    Invalid
                  </span>

                  <strong>
                    {AUDIT_EVENTS.length ===
                    0
                      ? "--"
                      : summary.invalid}
                  </strong>
                </div>

                <div>
                  <span>
                    N/A / Unknown
                  </span>

                  <strong>
                    {AUDIT_EVENTS.length ===
                    0
                      ? "--"
                      : summary.notApplicable +
                        summary.unknownIntegrity}
                  </strong>
                </div>
              </div>
            </CardContent>
          </Card>
        </ContentGrid>
      </ContentSection>


      {/* ===================================================
          Ingestion
          =================================================== */}

      <ContentSection>
        <Card>
          <CardHeader
            title="Ledger Ingestion"
            description="Delay between the authoritative event timestamp and receipt by the audit ledger."
            icon={
              <Clock3
                size={16}
                strokeWidth={1.8}
              />
            }
          />

          <CardContent>
            <div className="audit-events-page__ingestion">
              <div>
                <Activity
                  size={15}
                  strokeWidth={1.8}
                  aria-hidden="true"
                />

                <span>
                  Events Measured
                </span>

                <strong>
                  {AUDIT_EVENTS.length ===
                  0
                    ? "--"
                    : displayNumber(
                        summary.ingestionSamples,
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
                  Average Delay
                </span>

                <strong>
                  {formatDurationMs(
                    averageIngestionDelay,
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
                  Maximum Delay
                </span>

                <strong>
                  {AUDIT_EVENTS.length ===
                  0
                    ? "--"
                    : formatDurationMs(
                        summary.maxIngestionDelay,
                      )}
                </strong>
              </div>
            </div>
          </CardContent>
        </Card>
      </ContentSection>


      {/* ===================================================
          Ledger Alerts
          =================================================== */}

      <ContentSection
        title="Ledger Alerts"
        description="Integrity failures, ingestion gaps, synchronization issues, and other audit-ledger exceptions."
      >
        <EmptyState
          title="No ledger alerts"
          description="Audit-ledger integrity and ingestion alerts will appear here when validation and monitoring services are connected."
          icon={
            <ShieldCheck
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
          <div className="audit-events-page__detail">

            {/* ---------------------------------------------
                Detail Summary
                --------------------------------------------- */}

            <div className="audit-events-page__detail-summary">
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
                  Integrity
                </span>

                <strong>
                  {auditIntegrityLabel(
                    selectedEvent.integrityState,
                  )}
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
                Event Identity
              </h3>

              <div className="audit-events-page__identity">
                <div className="audit-events-page__identity-icon">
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
                  User Agent
                </span>

                <span className="detail-drawer__field-value">
                  {selectedEvent.actor.userAgent ??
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
                  Environment
                </span>

                <span className="detail-drawer__field-value">
                  {selectedEvent.resource?.environment ??
                    "--"}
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

              <div className="detail-drawer__field">
                <span className="detail-drawer__field-label">
                  Provider
                </span>

                <span className="detail-drawer__field-value">
                  {selectedEvent.resource?.provider ??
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
                Recorded Changes
                --------------------------------------------- */}

            <div className="detail-drawer__section">
              <h3 className="detail-drawer__section-title">
                Recorded Changes
              </h3>

              {selectedEvent.changes &&
              selectedEvent.changes.length >
                0 ? (
                <div className="audit-events-page__changes">
                  {selectedEvent.changes.map(
                    (
                      change,
                      index,
                    ) => (
                      <div
                        key={`${change.field}:${index}`}
                        className="audit-events-page__change"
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
                <span className="audit-events-page__unknown">
                  No field-level changes were recorded.
                </span>
              )}
            </div>


            {/* ---------------------------------------------
                Integrity and Ingestion
                --------------------------------------------- */}

            <div className="detail-drawer__section">
              <h3 className="detail-drawer__section-title">
                Integrity and Ingestion
              </h3>

              <div className="audit-events-page__detail-integrity">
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

                <div>
                  <span>
                    Ingestion Delay
                  </span>

                  <strong>
                    {formatDurationMs(
                      ingestionDelayMs(
                        selectedEvent,
                      ),
                    )}
                  </strong>
                </div>
              </div>

              {selectedEvent.integrityDigest && (
                <div className="audit-events-page__digest">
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
              <div className="audit-events-page__reason">
                <Activity
                  size={17}
                  strokeWidth={1.8}
                  aria-hidden="true"
                />

                <div>
                  <strong>
                    Recorded Reason
                  </strong>

                  <span>
                    {selectedEvent.reason}
                  </span>
                </div>
              </div>
            )}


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


            {/* ---------------------------------------------
                Enforcement Notice
                --------------------------------------------- */}

            <div className="audit-events-page__notice">
              <ShieldCheck
                size={17}
                strokeWidth={1.8}
                aria-hidden="true"
              />

              <div>
                <strong>
                  The ledger is evidence, not editable application state
                </strong>

                <span>
                  Audit events must remain append-only, server-timestamped, authorization-filtered, integrity-verifiable, and retention-controlled. Corrections should produce new audit events rather than modifying existing evidence.
                </span>
              </div>
            </div>

          </div>
        )}
      </DetailDrawer>

    </ContentArea>
  );
}


export default AuditEventsPage;
