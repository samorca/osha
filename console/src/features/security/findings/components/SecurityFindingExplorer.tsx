import {
  AlertOctagon,
  Bug,
  ChevronRight,
  CircleOff,
  Clock3,
  Cloud,
  Code2,
  Database,
  KeyRound,
  Laptop,
  Network,
  Search as SearchIcon,
  Server,
  ShieldAlert,
  ShieldCheck,
  UserCheck,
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

import "./SecurityFindingExplorer.css";


/* =========================================================
   OSHA Console
   Security Finding Explorer
   ========================================================= */

export type SecurityFindingSeverity =
  | "critical"
  | "high"
  | "medium"
  | "low"
  | "info"
  | "unknown";


export type SecurityFindingState =
  | "open"
  | "investigating"
  | "in-progress"
  | "resolved"
  | "accepted"
  | "suppressed"
  | "false-positive"
  | "unknown";


export type SecurityFindingCategory =
  | "vulnerability"
  | "misconfiguration"
  | "identity"
  | "secret"
  | "malware"
  | "network"
  | "data-exposure"
  | "policy"
  | "container"
  | "cloud"
  | "application"
  | "model"
  | "other";


export type SecurityAssetType =
  | "host"
  | "virtual-machine"
  | "container"
  | "cluster"
  | "application"
  | "repository"
  | "identity"
  | "credential"
  | "database"
  | "storage"
  | "network"
  | "cloud-resource"
  | "model"
  | "endpoint"
  | "other";


export type SecurityFindingExploitability =
  | "exploited"
  | "likely"
  | "possible"
  | "unlikely"
  | "not-applicable"
  | "unknown";


export type SecurityFindingSlaState =
  | "within-sla"
  | "due-soon"
  | "overdue"
  | "not-applicable"
  | "unknown";


export type SecurityFindingEvidenceState =
  | "verified"
  | "unverified"
  | "invalid"
  | "not-available"
  | "unknown";


/* =========================================================
   Models
   ========================================================= */

export interface SecurityFindingAsset {
  id?: string;

  name?: string;

  type: SecurityAssetType;

  environment?: string;

  region?: string;

  namespace?: string;

  provider?: string;

  accountId?: string;

  subscriptionId?: string;

  resourceGroup?: string;

  internetExposed?: boolean;
}


export interface SecurityFindingOwner {
  id?: string;

  displayName?: string;

  email?: string;

  team?: string;
}


export interface SecurityFindingIdentifier {
  type:
    | "cve"
    | "cwe"
    | "ghsa"
    | "advisory"
    | "rule"
    | "policy"
    | "other";

  value: string;

  url?: string;
}


export interface SecurityFindingEvidence {
  id: string;

  type:
    | "scan"
    | "telemetry"
    | "configuration"
    | "package"
    | "image"
    | "network"
    | "identity"
    | "audit-event"
    | "document"
    | "other";

  name?: string;

  reference?: string;

  verified?: boolean;

  redacted?: boolean;
}


export interface SecurityFindingRecord {
  id: string;

  title: string;

  description?: string;

  category: SecurityFindingCategory;

  severity?: SecurityFindingSeverity;

  state?: SecurityFindingState;

  status?: OperationalStatus;

  asset?: SecurityFindingAsset;

  owner?: SecurityFindingOwner;

  source?: string;

  sourceFindingId?: string;

  detector?: string;

  ruleId?: string;

  policyId?: string;

  identifiers?: SecurityFindingIdentifier[];

  cvssScore?: number | null;

  riskScore?: number | null;

  exploitability?: SecurityFindingExploitability;

  knownExploited?: boolean;

  publicExploitAvailable?: boolean;

  reachable?: boolean;

  internetExposed?: boolean;

  privilegedAsset?: boolean;

  affectedPackage?: string;

  affectedVersion?: string;

  fixedVersion?: string;

  remediation?: string;

  remediationUrl?: string;

  slaState?: SecurityFindingSlaState;

  dueAt?: string;

  firstSeenAt: string;

  lastSeenAt?: string;

  resolvedAt?: string;

  evidenceState?: SecurityFindingEvidenceState;

  evidence?: SecurityFindingEvidence[];

  correlationId?: string;

  incidentId?: string;

  ticketId?: string;

  tags?: string[];

  metadata?: Record<
    string,
    string | number | boolean | null
  >;
}


type CategoryFilter =
  | SecurityFindingCategory
  | "all";


type SeverityFilter =
  | SecurityFindingSeverity
  | "all";


type StateFilter =
  | SecurityFindingState
  | "all";


type ExploitabilityFilter =
  | SecurityFindingExploitability
  | "all";


type SlaFilter =
  | SecurityFindingSlaState
  | "all";


type FindingOrder =
  | "risk"
  | "newest"
  | "oldest"
  | "severity"
  | "due-date"
  | "asset";


export interface SecurityFindingExplorerProps {
  findings?: SecurityFindingRecord[];

  loading?: boolean;

  initialCategory?: CategoryFilter;

  initialSeverity?: SeverityFilter;

  initialState?: StateFilter;

  onFindingSelect?: (
    finding: SecurityFindingRecord,
  ) => void;

  className?: string;
}


/* =========================================================
   Options
   ========================================================= */

const CATEGORY_OPTIONS = [
  ["all", "All categories"],
  ["vulnerability", "Vulnerability"],
  ["misconfiguration", "Misconfiguration"],
  ["identity", "Identity"],
  ["secret", "Secret"],
  ["malware", "Malware"],
  ["network", "Network"],
  ["data-exposure", "Data Exposure"],
  ["policy", "Policy"],
  ["container", "Container"],
  ["cloud", "Cloud"],
  ["application", "Application"],
  ["model", "Model"],
  ["other", "Other"],
].map(([value, label]) => ({
  value,
  label,
}));


const SEVERITY_OPTIONS = [
  ["all", "All severities"],
  ["critical", "Critical"],
  ["high", "High"],
  ["medium", "Medium"],
  ["low", "Low"],
  ["info", "Info"],
  ["unknown", "Unknown"],
].map(([value, label]) => ({
  value,
  label,
}));


const STATE_OPTIONS = [
  ["all", "All states"],
  ["open", "Open"],
  ["investigating", "Investigating"],
  ["in-progress", "In Progress"],
  ["resolved", "Resolved"],
  ["accepted", "Accepted"],
  ["suppressed", "Suppressed"],
  ["false-positive", "False Positive"],
  ["unknown", "Unknown"],
].map(([value, label]) => ({
  value,
  label,
}));


const EXPLOITABILITY_OPTIONS = [
  ["all", "All exploitability"],
  ["exploited", "Exploited"],
  ["likely", "Likely"],
  ["possible", "Possible"],
  ["unlikely", "Unlikely"],
  ["not-applicable", "Not Applicable"],
  ["unknown", "Unknown"],
].map(([value, label]) => ({
  value,
  label,
}));


const SLA_OPTIONS = [
  ["all", "All SLA states"],
  ["within-sla", "Within SLA"],
  ["due-soon", "Due Soon"],
  ["overdue", "Overdue"],
  ["not-applicable", "Not Applicable"],
  ["unknown", "Unknown"],
].map(([value, label]) => ({
  value,
  label,
}));


const ORDER_OPTIONS = [
  ["risk", "Highest risk"],
  ["newest", "Newest first"],
  ["oldest", "Oldest first"],
  ["severity", "Highest severity"],
  ["due-date", "Due date"],
  ["asset", "Asset"],
].map(([value, label]) => ({
  value,
  label,
}));


const SEVERITY_PRIORITY:
  Record<
    SecurityFindingSeverity,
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
   Public Labels
   ========================================================= */

export function securityFindingCategoryLabel(
  category: SecurityFindingCategory,
): string {
  switch (category) {
    case "vulnerability":
      return "Vulnerability";
    case "misconfiguration":
      return "Misconfiguration";
    case "identity":
      return "Identity";
    case "secret":
      return "Secret";
    case "malware":
      return "Malware";
    case "network":
      return "Network";
    case "data-exposure":
      return "Data Exposure";
    case "policy":
      return "Policy";
    case "container":
      return "Container";
    case "cloud":
      return "Cloud";
    case "application":
      return "Application";
    case "model":
      return "Model";
    default:
      return "Other";
  }
}


export function securityFindingSeverityLabel(
  severity?: SecurityFindingSeverity,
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


export function securityFindingStateLabel(
  state?: SecurityFindingState,
): string {
  switch (state) {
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


export function securityAssetTypeLabel(
  type?: SecurityAssetType,
): string {
  switch (type) {
    case "host":
      return "Host";
    case "virtual-machine":
      return "Virtual Machine";
    case "container":
      return "Container";
    case "cluster":
      return "Cluster";
    case "application":
      return "Application";
    case "repository":
      return "Repository";
    case "identity":
      return "Identity";
    case "credential":
      return "Credential";
    case "database":
      return "Database";
    case "storage":
      return "Storage";
    case "network":
      return "Network";
    case "cloud-resource":
      return "Cloud Resource";
    case "model":
      return "Model";
    case "endpoint":
      return "Endpoint";
    default:
      return "Other";
  }
}


export function securityExploitabilityLabel(
  value?: SecurityFindingExploitability,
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


export function securitySlaLabel(
  state?: SecurityFindingSlaState,
): string {
  switch (state) {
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


export function securityEvidenceLabel(
  state?: SecurityFindingEvidenceState,
): string {
  switch (state) {
    case "verified":
      return "Verified";
    case "unverified":
      return "Unverified";
    case "invalid":
      return "Invalid";
    case "not-available":
      return "Unavailable";
    default:
      return "Unknown";
  }
}


/* =========================================================
   Status Helpers
   ========================================================= */

export function securitySeverityStatus(
  severity?: SecurityFindingSeverity,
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


export function securityStateStatus(
  state?: SecurityFindingState,
): OperationalStatus {
  switch (state) {
    case "resolved":
      return "healthy";
    case "investigating":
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


export function securityExploitabilityStatus(
  value?: SecurityFindingExploitability,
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


export function securitySlaStatus(
  state?: SecurityFindingSlaState,
): OperationalStatus {
  switch (state) {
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


export function securityEvidenceStatus(
  state?: SecurityFindingEvidenceState,
): OperationalStatus {
  switch (state) {
    case "verified":
      return "healthy";
    case "unverified":
      return "warning";
    case "invalid":
      return "critical";
    case "not-available":
      return "info";
    default:
      return "unknown";
  }
}


/* =========================================================
   Internal Helpers
   ========================================================= */

function categoryIcon(
  category: SecurityFindingCategory,
): LucideIcon {
  switch (category) {
    case "vulnerability":
      return Bug;
    case "identity":
      return UserCheck;
    case "secret":
      return KeyRound;
    case "network":
      return Network;
    case "data-exposure":
      return Database;
    case "container":
      return Server;
    case "cloud":
      return Cloud;
    case "application":
      return Code2;
    case "malware":
      return AlertOctagon;
    default:
      return ShieldAlert;
  }
}


function assetIcon(
  type?: SecurityAssetType,
): LucideIcon {
  switch (type) {
    case "host":
    case "virtual-machine":
      return Laptop;
    case "container":
    case "cluster":
    case "endpoint":
      return Server;
    case "application":
    case "repository":
      return Code2;
    case "identity":
      return UserCheck;
    case "credential":
      return KeyRound;
    case "database":
    case "storage":
      return Database;
    case "network":
      return Network;
    case "cloud-resource":
      return Cloud;
    default:
      return CircleOff;
  }
}


export function formatSecurityTimestamp(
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


function numericValue(
  value?: number | null,
  fallback = -1,
): number {
  return (
    value !== undefined &&
    value !== null &&
    Number.isFinite(value)
  )
    ? value
    : fallback;
}


function assetName(
  finding: SecurityFindingRecord,
): string {
  return (
    finding.asset?.name ??
    finding.asset?.id ??
    "No asset"
  );
}


function ownerName(
  finding: SecurityFindingRecord,
): string {
  return (
    finding.owner?.displayName ??
    finding.owner?.team ??
    finding.owner?.email ??
    "Unassigned"
  );
}


function primaryIdentifier(
  finding: SecurityFindingRecord,
): SecurityFindingIdentifier | undefined {
  return finding.identifiers?.find(
    (identifier) =>
      identifier.type === "cve",
  ) ?? finding.identifiers?.[0];
}


function riskDisplay(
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


/* =========================================================
   Loading
   ========================================================= */

function SecurityFindingSkeleton() {
  return (
    <div
      className="security-finding-explorer__item security-finding-explorer__item--loading"
      aria-hidden="true"
    >
      <div className="security-finding-explorer__skeleton-icon" />

      <div className="security-finding-explorer__skeleton-copy">
        <div className="security-finding-explorer__skeleton security-finding-explorer__skeleton--title" />

        <div className="security-finding-explorer__skeleton security-finding-explorer__skeleton--description" />

        <div className="security-finding-explorer__skeleton security-finding-explorer__skeleton--metadata" />
      </div>

      <div className="security-finding-explorer__skeleton security-finding-explorer__skeleton--value" />
    </div>
  );
}


/* =========================================================
   Explorer
   ========================================================= */

export function SecurityFindingExplorer({
  findings = [],
  loading = false,
  initialCategory = "all",
  initialSeverity = "all",
  initialState = "all",
  onFindingSelect,
  className,
}: SecurityFindingExplorerProps) {
  const [
    query,
    setQuery,
  ] = useState("");

  const [
    categoryFilter,
    setCategoryFilter,
  ] = useState<CategoryFilter>(
    initialCategory,
  );

  const [
    severityFilter,
    setSeverityFilter,
  ] = useState<SeverityFilter>(
    initialSeverity,
  );

  const [
    stateFilter,
    setStateFilter,
  ] = useState<StateFilter>(
    initialState,
  );

  const [
    exploitabilityFilter,
    setExploitabilityFilter,
  ] = useState<ExploitabilityFilter>(
    "all",
  );

  const [
    slaFilter,
    setSlaFilter,
  ] = useState<SlaFilter>(
    "all",
  );

  const [
    order,
    setOrder,
  ] = useState<FindingOrder>(
    "risk",
  );


  const filteredFindings =
    useMemo(() => {
      const search =
        query
          .trim()
          .toLowerCase();


      return [...findings]
        .filter((finding) => {
          const severity =
            finding.severity ??
            "unknown";

          const state =
            finding.state ??
            "unknown";

          const exploitability =
            finding.exploitability ??
            "unknown";

          const sla =
            finding.slaState ??
            "unknown";

          const identifiers =
            finding.identifiers
              ?.map(
                (identifier) =>
                  identifier.value,
              )
              .join(" ") ??
            "";

          const tags =
            finding.tags?.join(" ") ??
            "";


          const matchesSearch =
            search.length === 0 ||
            finding.id
              .toLowerCase()
              .includes(search) ||
            finding.title
              .toLowerCase()
              .includes(search) ||
            finding.description
              ?.toLowerCase()
              .includes(search) ||
            assetName(finding)
              .toLowerCase()
              .includes(search) ||
            finding.asset?.id
              ?.toLowerCase()
              .includes(search) ||
            ownerName(finding)
              .toLowerCase()
              .includes(search) ||
            finding.source
              ?.toLowerCase()
              .includes(search) ||
            finding.detector
              ?.toLowerCase()
              .includes(search) ||
            finding.ruleId
              ?.toLowerCase()
              .includes(search) ||
            finding.policyId
              ?.toLowerCase()
              .includes(search) ||
            finding.affectedPackage
              ?.toLowerCase()
              .includes(search) ||
            identifiers
              .toLowerCase()
              .includes(search) ||
            tags
              .toLowerCase()
              .includes(search);


          return (
            (
              categoryFilter === "all" ||
              finding.category ===
                categoryFilter
            ) &&
            (
              severityFilter === "all" ||
              severity ===
                severityFilter
            ) &&
            (
              stateFilter === "all" ||
              state ===
                stateFilter
            ) &&
            (
              exploitabilityFilter ===
                "all" ||
              exploitability ===
                exploitabilityFilter
            ) &&
            (
              slaFilter === "all" ||
              sla === slaFilter
            ) &&
            matchesSearch
          );
        })
        .sort((left, right) => {
          if (order === "newest") {
            return (
              timestampValue(
                right.firstSeenAt,
              ) -
              timestampValue(
                left.firstSeenAt,
              )
            );
          }

          if (order === "oldest") {
            return (
              timestampValue(
                left.firstSeenAt,
              ) -
              timestampValue(
                right.firstSeenAt,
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

          if (order === "due-date") {
            const leftDue =
              left.dueAt
                ? timestampValue(
                    left.dueAt,
                  )
                : Number.MAX_SAFE_INTEGER;

            const rightDue =
              right.dueAt
                ? timestampValue(
                    right.dueAt,
                  )
                : Number.MAX_SAFE_INTEGER;

            return leftDue - rightDue;
          }

          if (order === "asset") {
            return assetName(
              left,
            ).localeCompare(
              assetName(right),
            );
          }

          return (
            numericValue(
              right.riskScore,
              numericValue(
                right.cvssScore,
              ),
            ) -
            numericValue(
              left.riskScore,
              numericValue(
                left.cvssScore,
              ),
            )
          );
        });
    }, [
      findings,
      query,
      categoryFilter,
      severityFilter,
      stateFilter,
      exploitabilityFilter,
      slaFilter,
      order,
    ]);


  const classes = [
    "security-finding-explorer",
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
          className="security-finding-explorer__sr-only"
          role="status"
        >
          Loading security findings.
        </span>
      )}


      {/* ===================================================
          Controls
          =================================================== */}

      <div className="security-finding-explorer__controls">
        <div className="security-finding-explorer__search">
          <Search
            value={query}
            onValueChange={setQuery}
            placeholder="Search findings, assets, owners, CVEs, CWEs, packages, rules, policies, sources, or tags..."
            fullWidth
            clearable
          />
        </div>

        <Select
          aria-label="Finding category"
          value={categoryFilter}
          onChange={(event) =>
            setCategoryFilter(
              event.target.value as CategoryFilter,
            )
          }
          options={CATEGORY_OPTIONS}
          selectSize="sm"
        />

        <Select
          aria-label="Finding severity"
          value={severityFilter}
          onChange={(event) =>
            setSeverityFilter(
              event.target.value as SeverityFilter,
            )
          }
          options={SEVERITY_OPTIONS}
          selectSize="sm"
        />

        <Select
          aria-label="Finding state"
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
          aria-label="Finding exploitability"
          value={exploitabilityFilter}
          onChange={(event) =>
            setExploitabilityFilter(
              event.target.value as ExploitabilityFilter,
            )
          }
          options={
            EXPLOITABILITY_OPTIONS
          }
          selectSize="sm"
        />

        <Select
          aria-label="Finding remediation SLA"
          value={slaFilter}
          onChange={(event) =>
            setSlaFilter(
              event.target.value as SlaFilter,
            )
          }
          options={SLA_OPTIONS}
          selectSize="sm"
        />

        <Select
          aria-label="Finding ordering"
          value={order}
          onChange={(event) =>
            setOrder(
              event.target.value as FindingOrder,
            )
          }
          options={ORDER_OPTIONS}
          selectSize="sm"
        />

        <div
          className="security-finding-explorer__context"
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
            <span className="security-finding-explorer__sr-only">
              Matching findings:{" "}
            </span>

            {loading
              ? "Loading"
              : filteredFindings.length}
          </strong>
        </div>
      </div>


      {/* ===================================================
          Header
          =================================================== */}

      <div
        className="security-finding-explorer__header"
        aria-hidden="true"
      >
        <span>Finding</span>
        <span>Asset</span>
        <span>Severity</span>
        <span>Risk</span>
        <span>Exploitability</span>
        <span>State</span>
        <span>Owner</span>
        <span>SLA</span>
        <span>Last Seen</span>
        <span />
      </div>


      {/* ===================================================
          Findings
          =================================================== */}

      <div
        className="security-finding-explorer__list"
        aria-label="Security findings"
      >
        {loading ? (
          Array.from({
            length: 10,
          }).map((_, index) => (
            <SecurityFindingSkeleton
              key={index}
            />
          ))
        ) : filteredFindings.length ===
          0 ? (
          <div className="security-finding-explorer__empty">
            <EmptyState
              title={
                findings.length === 0
                  ? "No security findings"
                  : "No matching findings"
              }
              description={
                findings.length === 0
                  ? "Vulnerability, configuration, identity, secret, network, cloud, application, and policy findings will appear here when security detection sources are connected."
                  : "No findings match the current search and filter selection."
              }
              icon={
                <ShieldCheck
                  size={26}
                  strokeWidth={1.8}
                />
              }
              size="lg"
            />
          </div>
        ) : (
          filteredFindings.map(
            (finding) => {
              const severity =
                finding.severity ??
                "unknown";

              const state =
                finding.state ??
                "unknown";

              const identifier =
                primaryIdentifier(
                  finding,
                );

              const FindingIcon =
                categoryIcon(
                  finding.category,
                );

              const AssetIcon =
                assetIcon(
                  finding.asset?.type,
                );


              return (
                <button
                  key={finding.id}
                  type="button"
                  className={[
                    "security-finding-explorer__item",
                    `security-finding-explorer__item--${severity}`,
                  ].join(" ")}
                  aria-label={[
                    finding.title,
                    securityFindingCategoryLabel(
                      finding.category,
                    ),
                    securityFindingSeverityLabel(
                      severity,
                    ),
                    assetName(finding),
                    securityFindingStateLabel(
                      state,
                    ),
                  ].join(", ")}
                  onClick={() =>
                    onFindingSelect?.(
                      finding,
                    )
                  }
                >

                  {/* Finding */}

                  <div className="security-finding-explorer__identity">
                    <div
                      className={[
                        "security-finding-explorer__icon",
                        `security-finding-explorer__icon--${finding.category}`,
                      ].join(" ")}
                    >
                      <FindingIcon
                        size={17}
                        strokeWidth={1.8}
                        aria-hidden="true"
                      />
                    </div>

                    <div className="security-finding-explorer__identity-copy">
                      <div className="security-finding-explorer__title-row">
                        <span className="security-finding-explorer__category">
                          {securityFindingCategoryLabel(
                            finding.category,
                          )}
                        </span>

                        <strong>
                          {finding.title}
                        </strong>
                      </div>

                      <span className="security-finding-explorer__description">
                        {finding.description ??
                          finding.source ??
                          "Security finding"}
                      </span>

                      <div className="security-finding-explorer__identity-meta">
                        <span>
                          Finding{" "}
                          <strong>
                            {finding.id}
                          </strong>
                        </span>

                        {identifier && (
                          <span>
                            Identifier{" "}
                            <strong>
                              {identifier.value}
                            </strong>
                          </span>
                        )}

                        {finding.affectedPackage && (
                          <span>
                            Package{" "}
                            <strong>
                              {finding.affectedPackage}
                            </strong>
                          </span>
                        )}

                        {finding.knownExploited && (
                          <span className="security-finding-explorer__known-exploited">
                            Known exploited
                          </span>
                        )}
                      </div>
                    </div>
                  </div>


                  {/* Asset */}

                  <div className="security-finding-explorer__asset">
                    <AssetIcon
                      size={13}
                      strokeWidth={1.8}
                      aria-hidden="true"
                    />

                    <div>
                      <span>
                        {assetName(
                          finding,
                        )}
                      </span>

                      <small>
                        {securityAssetTypeLabel(
                          finding.asset?.type,
                        )}
                      </small>
                    </div>
                  </div>


                  {/* Severity */}

                  <StatusBadge
                    status={
                      finding.status ??
                      securitySeverityStatus(
                        severity,
                      )
                    }
                    label={
                      securityFindingSeverityLabel(
                        severity,
                      )
                    }
                    size="sm"
                    showDot
                  />


                  {/* Risk */}

                  <div className="security-finding-explorer__risk">
                    <strong>
                      {riskDisplay(
                        finding.riskScore,
                      )}
                    </strong>

                    <span>
                      CVSS{" "}
                      {riskDisplay(
                        finding.cvssScore,
                      )}
                    </span>
                  </div>


                  {/* Exploitability */}

                  <StatusBadge
                    status={
                      securityExploitabilityStatus(
                        finding.exploitability,
                      )
                    }
                    label={
                      securityExploitabilityLabel(
                        finding.exploitability,
                      )
                    }
                    size="sm"
                  />


                  {/* State */}

                  <StatusBadge
                    status={
                      securityStateStatus(
                        state,
                      )
                    }
                    label={
                      securityFindingStateLabel(
                        state,
                      )
                    }
                    size="sm"
                  />


                  {/* Owner */}

                  <div className="security-finding-explorer__owner">
                    <span>
                      {ownerName(
                        finding,
                      )}
                    </span>

                    <small>
                      {finding.owner?.team ??
                        "No team"}
                    </small>
                  </div>


                  {/* SLA */}

                  <div className="security-finding-explorer__sla">
                    <StatusBadge
                      status={
                        securitySlaStatus(
                          finding.slaState,
                        )
                      }
                      label={
                        securitySlaLabel(
                          finding.slaState,
                        )
                      }
                      size="sm"
                    />

                    <small>
                      {formatSecurityTimestamp(
                        finding.dueAt,
                      )}
                    </small>
                  </div>


                  {/* Last Seen */}

                  <span className="security-finding-explorer__timestamp">
                    <Clock3
                      size={11}
                      strokeWidth={1.8}
                      aria-hidden="true"
                    />

                    {formatSecurityTimestamp(
                      finding.lastSeenAt ??
                        finding.firstSeenAt,
                    )}
                  </span>


                  <ChevronRight
                    className="security-finding-explorer__chevron"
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
          Notice
          =================================================== */}

      {findings.length > 0 && (
        <div className="security-finding-explorer__notice">
          <ShieldCheck
            size={14}
            strokeWidth={1.8}
            aria-hidden="true"
          />

          <span>
            Finding visibility, risk calculation, suppression, acceptance, remediation state, asset authorization, evidence access, and SLA enforcement must remain server-controlled. A finding displayed as resolved or accepted must not independently prove that the underlying exposure no longer exists.
          </span>
        </div>
      )}
    </div>
  );
}


export default SecurityFindingExplorer;
