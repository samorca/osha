import {
  Activity,
  Bot,
  CheckCircle2,
  ChevronRight,
  CircleOff,
  Clock3,
  Cpu,
  FileCheck2,
  KeyRound,
  LockKeyhole,
  Search as SearchIcon,
  Server,
  ShieldAlert,
  ShieldCheck,
  TriangleAlert,
  User,
  UserCheck,
  XCircle,
} from "lucide-react";

import {
  useMemo,
  useState,
} from "react";

import type {
  LucideIcon,
} from "lucide-react";

import EmptyState from "@/components/ui/EmptyState";
import Search from "@/components/ui/Search";
import Select from "@/components/ui/Select";
import StatusBadge from "@/components/ui/StatusBadge";

import type {
  OperationalStatus,
} from "@/components/ui/StatusBadge";

import "./AuditEventExplorer.css";


/* =========================================================
   OSHA Console
   Audit Event Explorer
   ========================================================= */

export type AuditActorType =
  | "user"
  | "service"
  | "workload"
  | "automation"
  | "system"
  | "api-client"
  | "unknown";


export type AuditEventCategory =
  | "authentication"
  | "authorization"
  | "access"
  | "configuration"
  | "data"
  | "deployment"
  | "model"
  | "automation"
  | "incident"
  | "remediation"
  | "integration"
  | "governance"
  | "export"
  | "retention"
  | "administration"
  | "security"
  | "other";


export type AuditEventOutcome =
  | "success"
  | "failure"
  | "denied"
  | "partial"
  | "cancelled"
  | "unknown";


export type AuditEventSeverity =
  | "critical"
  | "high"
  | "medium"
  | "low"
  | "info"
  | "unknown";


export type AuditEventIntegrityState =
  | "verified"
  | "unverified"
  | "invalid"
  | "not-applicable"
  | "unknown";


export type AuditResourceType =
  | "user"
  | "role"
  | "policy"
  | "credential"
  | "source"
  | "model"
  | "deployment"
  | "evaluation"
  | "endpoint"
  | "incident"
  | "remediation"
  | "workflow"
  | "integration"
  | "export"
  | "retention-policy"
  | "configuration"
  | "other";


export interface AuditActor {
  id?: string;

  displayName?: string;

  type: AuditActorType;

  email?: string;

  servicePrincipalId?: string;

  workloadId?: string;

  automationId?: string;

  ipAddress?: string;

  userAgent?: string;

  tenantId?: string;
}


export interface AuditResource {
  id?: string;

  name?: string;

  type: AuditResourceType;

  environment?: string;

  namespace?: string;

  provider?: string;
}


export interface AuditChange {
  field: string;

  before?: string | number | boolean | null;

  after?: string | number | boolean | null;

  redacted?: boolean;
}


export interface AuditEventRecord {
  id: string;

  eventType: string;

  action: string;

  summary?: string;

  category: AuditEventCategory;

  outcome?: AuditEventOutcome;

  severity?: AuditEventSeverity;

  status?: OperationalStatus;

  actor: AuditActor;

  resource?: AuditResource;

  source?: string;

  sourceService?: string;

  environment?: string;

  region?: string;

  correlationId?: string;

  traceId?: string;

  sessionId?: string;

  requestId?: string;

  policyId?: string;

  decisionId?: string;

  reason?: string;

  changes?: AuditChange[];

  integrityState?: AuditEventIntegrityState;

  integrityDigest?: string;

  occurredAt: string;

  receivedAt?: string;

  metadata?: Record<
    string,
    string | number | boolean | null
  >;
}


type AuditCategoryFilter =
  | AuditEventCategory
  | "all";


type AuditOutcomeFilter =
  | AuditEventOutcome
  | "all";


type AuditSeverityFilter =
  | AuditEventSeverity
  | "all";


type AuditActorFilter =
  | AuditActorType
  | "all";


type AuditIntegrityFilter =
  | AuditEventIntegrityState
  | "all";


type AuditEventOrder =
  | "newest"
  | "oldest"
  | "severity"
  | "category"
  | "actor";


export interface AuditEventExplorerProps {
  events?: AuditEventRecord[];

  loading?: boolean;

  initialCategory?: AuditCategoryFilter;

  initialOutcome?: AuditOutcomeFilter;

  onEventSelect?: (
    event: AuditEventRecord,
  ) => void;

  className?: string;
}


/* =========================================================
   Options
   ========================================================= */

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


const OUTCOME_OPTIONS = [
  {
    value: "all",
    label: "All outcomes",
  },
  {
    value: "success",
    label: "Success",
  },
  {
    value: "failure",
    label: "Failure",
  },
  {
    value: "denied",
    label: "Denied",
  },
  {
    value: "partial",
    label: "Partial",
  },
  {
    value: "cancelled",
    label: "Cancelled",
  },
  {
    value: "unknown",
    label: "Unknown",
  },
];


const SEVERITY_OPTIONS = [
  {
    value: "all",
    label: "All severities",
  },
  {
    value: "critical",
    label: "Critical",
  },
  {
    value: "high",
    label: "High",
  },
  {
    value: "medium",
    label: "Medium",
  },
  {
    value: "low",
    label: "Low",
  },
  {
    value: "info",
    label: "Info",
  },
  {
    value: "unknown",
    label: "Unknown",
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


const ORDER_OPTIONS = [
  {
    value: "newest",
    label: "Newest first",
  },
  {
    value: "oldest",
    label: "Oldest first",
  },
  {
    value: "severity",
    label: "Highest severity",
  },
  {
    value: "category",
    label: "Category",
  },
  {
    value: "actor",
    label: "Actor",
  },
];


/* =========================================================
   Priority
   ========================================================= */

const SEVERITY_PRIORITY:
  Record<
    AuditEventSeverity,
    number
  > = {
    critical: 5,
    high: 4,
    medium: 3,
    low: 2,
    info: 1,
    unknown: 0,
  };


/* =========================================================
   Labels
   ========================================================= */

export function auditCategoryLabel(
  category: AuditEventCategory,
): string {
  switch (category) {
    case "authentication":
      return "Authentication";

    case "authorization":
      return "Authorization";

    case "access":
      return "Access";

    case "configuration":
      return "Configuration";

    case "data":
      return "Data";

    case "deployment":
      return "Deployment";

    case "model":
      return "Model";

    case "automation":
      return "Automation";

    case "incident":
      return "Incident";

    case "remediation":
      return "Remediation";

    case "integration":
      return "Integration";

    case "governance":
      return "Governance";

    case "export":
      return "Export";

    case "retention":
      return "Retention";

    case "administration":
      return "Administration";

    case "security":
      return "Security";

    default:
      return "Other";
  }
}


export function auditOutcomeLabel(
  outcome?: AuditEventOutcome,
): string {
  switch (outcome) {
    case "success":
      return "Success";

    case "failure":
      return "Failure";

    case "denied":
      return "Denied";

    case "partial":
      return "Partial";

    case "cancelled":
      return "Cancelled";

    default:
      return "Unknown";
  }
}


export function auditSeverityLabel(
  severity?: AuditEventSeverity,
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

    default:
      return "Unknown";
  }
}


export function auditActorTypeLabel(
  type: AuditActorType,
): string {
  switch (type) {
    case "user":
      return "User";

    case "service":
      return "Service";

    case "workload":
      return "Workload";

    case "automation":
      return "Automation";

    case "system":
      return "System";

    case "api-client":
      return "API Client";

    default:
      return "Unknown";
  }
}


export function auditIntegrityLabel(
  state?: AuditEventIntegrityState,
): string {
  switch (state) {
    case "verified":
      return "Verified";

    case "unverified":
      return "Unverified";

    case "invalid":
      return "Invalid";

    case "not-applicable":
      return "N/A";

    default:
      return "Unknown";
  }
}


export function auditResourceTypeLabel(
  type?: AuditResourceType,
): string {
  switch (type) {
    case "user":
      return "User";

    case "role":
      return "Role";

    case "policy":
      return "Policy";

    case "credential":
      return "Credential";

    case "source":
      return "Source";

    case "model":
      return "Model";

    case "deployment":
      return "Deployment";

    case "evaluation":
      return "Evaluation";

    case "endpoint":
      return "Endpoint";

    case "incident":
      return "Incident";

    case "remediation":
      return "Remediation";

    case "workflow":
      return "Workflow";

    case "integration":
      return "Integration";

    case "export":
      return "Export";

    case "retention-policy":
      return "Retention Policy";

    case "configuration":
      return "Configuration";

    default:
      return "Other";
  }
}


/* =========================================================
   Status Helpers
   ========================================================= */

export function auditOutcomeStatus(
  outcome?: AuditEventOutcome,
): OperationalStatus {
  switch (outcome) {
    case "success":
      return "healthy";

    case "partial":
      return "warning";

    case "failure":
    case "denied":
      return "critical";

    case "cancelled":
      return "info";

    default:
      return "unknown";
  }
}


export function auditSeverityStatus(
  severity?: AuditEventSeverity,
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

    default:
      return "unknown";
  }
}


export function auditIntegrityStatus(
  state?: AuditEventIntegrityState,
): OperationalStatus {
  switch (state) {
    case "verified":
      return "healthy";

    case "unverified":
      return "warning";

    case "invalid":
      return "critical";

    case "not-applicable":
      return "info";

    default:
      return "unknown";
  }
}


/* =========================================================
   Icon Helpers
   ========================================================= */

function actorIcon(
  type: AuditActorType,
): LucideIcon {
  switch (type) {
    case "user":
      return User;

    case "service":
      return Server;

    case "workload":
      return Cpu;

    case "automation":
      return Bot;

    case "system":
      return Activity;

    case "api-client":
      return KeyRound;

    default:
      return CircleOff;
  }
}


function categoryIcon(
  category: AuditEventCategory,
): LucideIcon {
  switch (category) {
    case "authentication":
      return KeyRound;

    case "authorization":
    case "access":
      return LockKeyhole;

    case "security":
      return ShieldAlert;

    case "governance":
      return UserCheck;

    case "export":
    case "retention":
      return FileCheck2;

    case "automation":
      return Bot;

    case "deployment":
    case "model":
      return Server;

    default:
      return Activity;
  }
}


function outcomeIcon(
  outcome?: AuditEventOutcome,
): LucideIcon {
  switch (outcome) {
    case "success":
      return CheckCircle2;

    case "failure":
    case "denied":
      return XCircle;

    case "partial":
      return TriangleAlert;

    case "cancelled":
      return CircleOff;

    default:
      return Activity;
  }
}


/* =========================================================
   Formatting
   ========================================================= */

export function formatAuditTimestamp(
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


function timestampValue(
  value?: string,
): number {
  if (!value) {
    return 0;
  }

  const timestamp =
    new Date(value).getTime();

  return Number.isFinite(
    timestamp,
  )
    ? timestamp
    : 0;
}


function actorName(
  actor: AuditActor,
): string {
  return (
    actor.displayName ??
    actor.email ??
    actor.id ??
    "Unknown actor"
  );
}


function resourceName(
  resource?: AuditResource,
): string {
  return (
    resource?.name ??
    resource?.id ??
    "No resource"
  );
}


/* =========================================================
   Loading
   ========================================================= */

function AuditEventSkeleton() {
  return (
    <div
      className="audit-event-explorer__item audit-event-explorer__item--loading"
      aria-hidden="true"
    >
      <div className="audit-event-explorer__skeleton-icon" />

      <div className="audit-event-explorer__skeleton-copy">
        <div className="audit-event-explorer__skeleton audit-event-explorer__skeleton--title" />

        <div className="audit-event-explorer__skeleton audit-event-explorer__skeleton--description" />

        <div className="audit-event-explorer__skeleton audit-event-explorer__skeleton--metadata" />
      </div>

      <div className="audit-event-explorer__skeleton audit-event-explorer__skeleton--value" />
    </div>
  );
}


/* =========================================================
   AuditEventExplorer
   ========================================================= */

export function AuditEventExplorer({
  events = [],
  loading = false,
  initialCategory = "all",
  initialOutcome = "all",
  onEventSelect,
  className,
}: AuditEventExplorerProps) {
  const [
    query,
    setQuery,
  ] = useState("");

  const [
    categoryFilter,
    setCategoryFilter,
  ] = useState<AuditCategoryFilter>(
    initialCategory,
  );

  const [
    outcomeFilter,
    setOutcomeFilter,
  ] = useState<AuditOutcomeFilter>(
    initialOutcome,
  );

  const [
    severityFilter,
    setSeverityFilter,
  ] = useState<AuditSeverityFilter>(
    "all",
  );

  const [
    actorFilter,
    setActorFilter,
  ] = useState<AuditActorFilter>(
    "all",
  );

  const [
    integrityFilter,
    setIntegrityFilter,
  ] = useState<AuditIntegrityFilter>(
    "all",
  );

  const [
    order,
    setOrder,
  ] = useState<AuditEventOrder>(
    "newest",
  );


  const filteredEvents =
    useMemo(() => {
      const search =
        query
          .trim()
          .toLowerCase();


      return [...events]
        .filter((event) => {
          const outcome =
            event.outcome ??
            "unknown";

          const severity =
            event.severity ??
            "unknown";

          const integrity =
            event.integrityState ??
            "unknown";


          const matchesCategory =
            categoryFilter === "all" ||
            event.category ===
              categoryFilter;


          const matchesOutcome =
            outcomeFilter === "all" ||
            outcome ===
              outcomeFilter;


          const matchesSeverity =
            severityFilter === "all" ||
            severity ===
              severityFilter;


          const matchesActor =
            actorFilter === "all" ||
            event.actor.type ===
              actorFilter;


          const matchesIntegrity =
            integrityFilter === "all" ||
            integrity ===
              integrityFilter;


          const matchesSearch =
            search.length === 0 ||
            event.id
              .toLowerCase()
              .includes(search) ||
            event.eventType
              .toLowerCase()
              .includes(search) ||
            event.action
              .toLowerCase()
              .includes(search) ||
            event.summary
              ?.toLowerCase()
              .includes(search) ||
            event.reason
              ?.toLowerCase()
              .includes(search) ||
            actorName(event.actor)
              .toLowerCase()
              .includes(search) ||
            event.actor.id
              ?.toLowerCase()
              .includes(search) ||
            event.actor.email
              ?.toLowerCase()
              .includes(search) ||
            resourceName(
              event.resource,
            )
              .toLowerCase()
              .includes(search) ||
            event.resource?.id
              ?.toLowerCase()
              .includes(search) ||
            event.source
              ?.toLowerCase()
              .includes(search) ||
            event.sourceService
              ?.toLowerCase()
              .includes(search) ||
            event.correlationId
              ?.toLowerCase()
              .includes(search) ||
            event.traceId
              ?.toLowerCase()
              .includes(search) ||
            event.requestId
              ?.toLowerCase()
              .includes(search) ||
            event.policyId
              ?.toLowerCase()
              .includes(search) ||
            event.decisionId
              ?.toLowerCase()
              .includes(search);


          return (
            matchesCategory &&
            matchesOutcome &&
            matchesSeverity &&
            matchesActor &&
            matchesIntegrity &&
            matchesSearch
          );
        })
        .sort((left, right) => {
          if (order === "oldest") {
            return (
              timestampValue(
                left.occurredAt,
              ) -
              timestampValue(
                right.occurredAt,
              )
            );
          }


          if (order === "severity") {
            return (
              SEVERITY_PRIORITY[
                right.severity ??
                  "unknown"
              ] -
              SEVERITY_PRIORITY[
                left.severity ??
                  "unknown"
              ]
            );
          }


          if (order === "category") {
            return auditCategoryLabel(
              left.category,
            ).localeCompare(
              auditCategoryLabel(
                right.category,
              ),
            );
          }


          if (order === "actor") {
            return actorName(
              left.actor,
            ).localeCompare(
              actorName(
                right.actor,
              ),
            );
          }


          return (
            timestampValue(
              right.occurredAt,
            ) -
            timestampValue(
              left.occurredAt,
            )
          );
        });
    }, [
      events,
      query,
      categoryFilter,
      outcomeFilter,
      severityFilter,
      actorFilter,
      integrityFilter,
      order,
    ]);


  const classes = [
    "audit-event-explorer",
  ];

  if (className) {
    classes.push(className);
  }


  return (
    <div
      className={classes.join(" ")}
      aria-busy={loading}
    >
      {loading && (
        <span
          className="audit-event-explorer__sr-only"
          role="status"
        >
          Loading audit events.
        </span>
      )}


      {/* ===================================================
          Controls
          =================================================== */}

      <div className="audit-event-explorer__controls">
        <div className="audit-event-explorer__search">
          <Search
            value={query}
            onValueChange={setQuery}
            placeholder="Search events, actions, actors, resources, sources, correlation IDs, trace IDs, policies, or decisions..."
            fullWidth
            clearable
          />
        </div>

        <Select
          aria-label="Audit event category"
          value={categoryFilter}
          onChange={(event) =>
            setCategoryFilter(
              event.target.value as AuditCategoryFilter,
            )
          }
          options={CATEGORY_OPTIONS}
          selectSize="sm"
        />

        <Select
          aria-label="Audit event outcome"
          value={outcomeFilter}
          onChange={(event) =>
            setOutcomeFilter(
              event.target.value as AuditOutcomeFilter,
            )
          }
          options={OUTCOME_OPTIONS}
          selectSize="sm"
        />

        <Select
          aria-label="Audit event severity"
          value={severityFilter}
          onChange={(event) =>
            setSeverityFilter(
              event.target.value as AuditSeverityFilter,
            )
          }
          options={SEVERITY_OPTIONS}
          selectSize="sm"
        />

        <Select
          aria-label="Audit actor type"
          value={actorFilter}
          onChange={(event) =>
            setActorFilter(
              event.target.value as AuditActorFilter,
            )
          }
          options={ACTOR_OPTIONS}
          selectSize="sm"
        />

        <Select
          aria-label="Audit event integrity"
          value={integrityFilter}
          onChange={(event) =>
            setIntegrityFilter(
              event.target.value as AuditIntegrityFilter,
            )
          }
          options={INTEGRITY_OPTIONS}
          selectSize="sm"
        />

        <Select
          aria-label="Audit event ordering"
          value={order}
          onChange={(event) =>
            setOrder(
              event.target.value as AuditEventOrder,
            )
          }
          options={ORDER_OPTIONS}
          selectSize="sm"
        />

        <div
          className="audit-event-explorer__context"
          role="status"
          aria-live="polite"
          aria-atomic="true"
        >
          <SearchIcon
            size={14}
            strokeWidth={1.8}
            aria-hidden="true"
          />

          <strong>
            <span className="audit-event-explorer__sr-only">
              Matching audit events:{" "}
            </span>

            {loading
              ? "Loading"
              : filteredEvents.length}
          </strong>
        </div>
      </div>


      {/* ===================================================
          Visual Header
          =================================================== */}

      <div
        className="audit-event-explorer__header"
        aria-hidden="true"
      >
        <span>Event</span>
        <span>Actor</span>
        <span>Resource</span>
        <span>Outcome</span>
        <span>Severity</span>
        <span>Source</span>
        <span>Integrity</span>
        <span>Occurred</span>
        <span />
      </div>


      {/* ===================================================
          Event List
          =================================================== */}

      <div
        className="audit-event-explorer__list"
        aria-label="Audit events"
      >
        {loading ? (
          Array.from({
            length: 10,
          }).map((_, index) => (
            <AuditEventSkeleton
              key={index}
            />
          ))
        ) : filteredEvents.length ===
          0 ? (
          <div className="audit-event-explorer__empty">
            <EmptyState
              title={
                events.length === 0
                  ? "No audit events"
                  : "No matching audit events"
              }
              description={
                events.length === 0
                  ? "Authentication, access, configuration, deployment, model, automation, governance, export, retention, and administrative events will appear here when the audit ledger is connected."
                  : "No audit events match the current search and filter selection."
              }
              icon={
                <FileCheck2
                  size={26}
                  strokeWidth={1.8}
                />
              }
              size="lg"
            />
          </div>
        ) : (
          filteredEvents.map(
            (event) => {
              const severity =
                event.severity ??
                "unknown";

              const outcome =
                event.outcome ??
                "unknown";

              const integrity =
                event.integrityState ??
                "unknown";

              const CategoryIcon =
                categoryIcon(
                  event.category,
                );

              const ActorIcon =
                actorIcon(
                  event.actor.type,
                );

              const OutcomeIcon =
                outcomeIcon(outcome);


              return (
                <button
                  key={event.id}
                  type="button"
                  className={[
                    "audit-event-explorer__item",
                    `audit-event-explorer__item--${severity}`,
                  ].join(" ")}
                  aria-label={[
                    event.action,
                    auditCategoryLabel(
                      event.category,
                    ),
                    actorName(
                      event.actor,
                    ),
                    auditOutcomeLabel(
                      outcome,
                    ),
                    `${auditSeverityLabel(
                      severity,
                    )} severity`,
                    formatAuditTimestamp(
                      event.occurredAt,
                    ),
                  ].join(", ")}
                  onClick={() =>
                    onEventSelect?.(
                      event,
                    )
                  }
                >

                  {/* ----------------------------------------
                      Event
                      ---------------------------------------- */}

                  <div className="audit-event-explorer__identity">
                    <div
                      className={[
                        "audit-event-explorer__icon",
                        `audit-event-explorer__icon--${event.category}`,
                      ].join(" ")}
                    >
                      <CategoryIcon
                        size={17}
                        strokeWidth={1.8}
                        aria-hidden="true"
                      />
                    </div>

                    <div className="audit-event-explorer__identity-copy">
                      <div className="audit-event-explorer__title-row">
                        <span className="audit-event-explorer__category">
                          {auditCategoryLabel(
                            event.category,
                          )}
                        </span>

                        <strong>
                          {event.action}
                        </strong>
                      </div>

                      <span className="audit-event-explorer__description">
                        {event.summary ??
                          event.eventType}
                      </span>

                      <div className="audit-event-explorer__identity-meta">
                        <span>
                          Event{" "}
                          <strong>
                            {event.id}
                          </strong>
                        </span>

                        {event.correlationId && (
                          <span>
                            Correlation{" "}
                            <strong>
                              {event.correlationId}
                            </strong>
                          </span>
                        )}

                        {event.environment && (
                          <span>
                            Environment{" "}
                            <strong>
                              {event.environment}
                            </strong>
                          </span>
                        )}

                        {event.changes &&
                          event.changes.length >
                            0 && (
                          <span>
                            Changes{" "}
                            <strong>
                              {event.changes.length}
                            </strong>
                          </span>
                        )}
                      </div>
                    </div>
                  </div>


                  {/* ----------------------------------------
                      Actor
                      ---------------------------------------- */}

                  <div className="audit-event-explorer__actor">
                    <ActorIcon
                      size={13}
                      strokeWidth={1.8}
                      aria-hidden="true"
                    />

                    <div>
                      <span>
                        {actorName(
                          event.actor,
                        )}
                      </span>

                      <small>
                        {auditActorTypeLabel(
                          event.actor.type,
                        )}
                      </small>
                    </div>
                  </div>


                  {/* ----------------------------------------
                      Resource
                      ---------------------------------------- */}

                  <div className="audit-event-explorer__resource">
                    <span>
                      {resourceName(
                        event.resource,
                      )}
                    </span>

                    <small>
                      {auditResourceTypeLabel(
                        event.resource?.type,
                      )}
                    </small>
                  </div>


                  {/* ----------------------------------------
                      Outcome
                      ---------------------------------------- */}

                  <span
                    className={[
                      "audit-event-explorer__outcome",
                      `audit-event-explorer__outcome--${outcome}`,
                    ].join(" ")}
                  >
                    <OutcomeIcon
                      size={11}
                      strokeWidth={1.8}
                      aria-hidden="true"
                    />

                    {auditOutcomeLabel(
                      outcome,
                    )}
                  </span>


                  {/* ----------------------------------------
                      Severity
                      ---------------------------------------- */}

                  <StatusBadge
                    status={
                      event.status ??
                      auditSeverityStatus(
                        severity,
                      )
                    }
                    label={
                      auditSeverityLabel(
                        severity,
                      )
                    }
                    size="sm"
                    showDot
                  />


                  {/* ----------------------------------------
                      Source
                      ---------------------------------------- */}

                  <div className="audit-event-explorer__source">
                    <span>
                      {event.sourceService ??
                        event.source ??
                        "--"}
                    </span>

                    <small>
                      {event.region ??
                        event.environment ??
                        "--"}
                    </small>
                  </div>


                  {/* ----------------------------------------
                      Integrity
                      ---------------------------------------- */}

                  <StatusBadge
                    status={
                      auditIntegrityStatus(
                        integrity,
                      )
                    }
                    label={
                      auditIntegrityLabel(
                        integrity,
                      )
                    }
                    size="sm"
                  />


                  {/* ----------------------------------------
                      Timestamp
                      ---------------------------------------- */}

                  <span className="audit-event-explorer__timestamp">
                    <Clock3
                      size={11}
                      strokeWidth={1.8}
                      aria-hidden="true"
                    />

                    <span className="audit-event-explorer__sr-only">
                      Occurred at:{" "}
                    </span>

                    {formatAuditTimestamp(
                      event.occurredAt,
                    )}
                  </span>


                  <ChevronRight
                    className="audit-event-explorer__chevron"
                    size={15}
                    strokeWidth={1.8}
                    aria-hidden="true"
                  />
                </button>
              );
            },
          )
        )}
      </div>


      {/* ===================================================
          Integrity Notice
          =================================================== */}

      {events.length > 0 && (
        <div className="audit-event-explorer__notice">
          <ShieldCheck
            size={14}
            strokeWidth={1.8}
            aria-hidden="true"
          />

          <span>
            Audit records must be append-only and server-timestamped. Query filters, event visibility, export scope, redaction, legal holds, retention, digest verification, and evidence access must be enforced by the audit service. Browser-visible metadata must never contain credentials, tokens, private keys, secret values, or unrestricted sensitive payloads.
          </span>
        </div>
      )}
    </div>
  );
}


export default AuditEventExplorer;
