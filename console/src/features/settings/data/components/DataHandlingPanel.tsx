import {
  AlertOctagon,
  Archive,
  CheckCircle2,
  Database,
  Download,
  EyeOff,
  FileLock2,
  Filter,
  KeyRound,
  Search,
  ShieldCheck,
  TriangleAlert,
  XCircle,
} from "lucide-react";

import type {
  LucideIcon,
} from "lucide-react";

import Button from "@/components/ui/Button";
import EmptyState from "@/components/ui/EmptyState";
import StatusBadge from "@/components/ui/StatusBadge";

import type {
  OperationalStatus,
} from "@/components/ui/StatusBadge";

import "./DataHandlingPanel.css";


/* =========================================================
   OSHA Console
   Data Handling Panel
   ========================================================= */

export type DataClassification =
  | "public"
  | "internal"
  | "confidential"
  | "restricted"
  | "regulated"
  | "unknown";


export type DataTreatment =
  | "allow"
  | "mask"
  | "redact"
  | "hash"
  | "tokenize"
  | "drop"
  | "block"
  | "review"
  | "unknown";


export type DataRuleState =
  | "active"
  | "draft"
  | "disabled"
  | "invalid"
  | "superseded"
  | "unknown";


export type DataRuleScope =
  | "ingestion"
  | "storage"
  | "indexing"
  | "display"
  | "export"
  | "audit"
  | "all";


export type DataDetectorType =
  | "built-in"
  | "regex"
  | "schema"
  | "dictionary"
  | "classifier"
  | "provider"
  | "custom";


export type DataPolicyEffect =
  | "immediate"
  | "future-data"
  | "next-ingestion"
  | "next-index"
  | "restart-required"
  | "unknown";


export type DataLocationType =
  | "primary"
  | "search-index"
  | "archive"
  | "backup"
  | "export"
  | "cache"
  | "unknown";


export type DataLocationState =
  | "active"
  | "read-only"
  | "degraded"
  | "unavailable"
  | "disabled"
  | "unknown";


export type DataExportFormat =
  | "csv"
  | "json"
  | "jsonl"
  | "parquet"
  | "pdf"
  | "archive"
  | "other";


/* =========================================================
   Models
   ========================================================= */

export interface DataHandlingRule {
  id: string;

  name: string;

  description?: string;

  fieldPattern?: string;

  dataType?: string;

  classification: DataClassification;

  treatment: DataTreatment;

  state: DataRuleState;

  status?: OperationalStatus;

  scopes: DataRuleScope[];

  detectorType?: DataDetectorType;

  priority: number;

  enabled: boolean;

  required?: boolean;

  managed?: boolean;

  readOnly?: boolean;

  effectiveFrom?: string;

  effect?: DataPolicyEffect;

  matchCount24h?: number | null;

  blockedCount24h?: number | null;

  updatedAt?: string;

  updatedBy?: string;

  validationError?: string;
}


export interface ProhibitedDataType {
  id: string;

  name: string;

  description?: string;

  treatment:
    | "block"
    | "drop"
    | "redact";

  enabled: boolean;

  managed?: boolean;

  matchCount24h?: number | null;

  lastDetectedAt?: string;
}


export interface DataStorageLocation {
  id: string;

  name: string;

  type: DataLocationType;

  state: DataLocationState;

  status?: OperationalStatus;

  provider?: string;

  region?: string;

  jurisdiction?: string;

  encryptedAtRest?: boolean;

  customerManagedKey?: boolean;

  indexed?: boolean;

  immutable?: boolean;

  retentionDays?: number | null;

  lastVerifiedAt?: string;

  error?: string;
}


export interface DataExportControl {
  enabled: boolean;

  allowedFormats?: DataExportFormat[];

  maximumRows?: number | null;

  maximumSizeMb?: number | null;

  requireReason?: boolean;

  requireApproval?: boolean;

  watermark?: boolean;

  redactRestrictedData?: boolean;

  includeAuditManifest?: boolean;

  expirationHours?: number | null;
}


export interface DataHandlingSummary {
  status?: OperationalStatus;

  totalRules?: number | null;

  activeRules?: number | null;

  invalidRules?: number | null;

  managedRules?: number | null;

  redactionRules?: number | null;

  blockedTypes?: number | null;

  matches24h?: number | null;

  blocked24h?: number | null;

  exports24h?: number | null;

  deniedExports24h?: number | null;

  indexedFields?: number | null;

  excludedFields?: number | null;

  lastEvaluationAt?: string;

  policyVersion?: string | number;

  effect?: DataPolicyEffect;

  rules?: DataHandlingRule[];

  prohibitedTypes?: ProhibitedDataType[];

  storageLocations?: DataStorageLocation[];

  exportControl?: DataExportControl;
}


export interface DataHandlingPanelProps {
  data?: DataHandlingSummary;

  loading?: boolean;

  title?: string;

  description?: string;

  onRuleSelect?: (
    rule: DataHandlingRule,
  ) => void;

  onRuleToggle?: (
    rule: DataHandlingRule,
    enabled: boolean,
  ) => void;

  onRuleMove?: (
    rule: DataHandlingRule,
    direction: "up" | "down",
  ) => void;

  onCreateRule?: () => void;

  onStorageSelect?: (
    location: DataStorageLocation,
  ) => void;

  onExportControlSelect?: (
    control: DataExportControl,
  ) => void;

  className?: string;
}


/* =========================================================
   Labels
   ========================================================= */

export function dataClassificationLabel(
  value: DataClassification,
): string {
  switch (value) {
    case "public":
      return "Public";

    case "internal":
      return "Internal";

    case "confidential":
      return "Confidential";

    case "restricted":
      return "Restricted";

    case "regulated":
      return "Regulated";

    default:
      return "Unknown";
  }
}


export function dataClassificationStatus(
  value: DataClassification,
): OperationalStatus {
  switch (value) {
    case "public":
      return "healthy";

    case "internal":
      return "info";

    case "confidential":
      return "warning";

    case "restricted":
    case "regulated":
      return "critical";

    default:
      return "unknown";
  }
}


export function dataTreatmentLabel(
  value: DataTreatment,
): string {
  switch (value) {
    case "allow":
      return "Allow";

    case "mask":
      return "Mask";

    case "redact":
      return "Redact";

    case "hash":
      return "Hash";

    case "tokenize":
      return "Tokenize";

    case "drop":
      return "Drop";

    case "block":
      return "Block";

    case "review":
      return "Review";

    default:
      return "Unknown";
  }
}


export function dataTreatmentStatus(
  value: DataTreatment,
): OperationalStatus {
  switch (value) {
    case "allow":
      return "healthy";

    case "mask":
    case "redact":
    case "hash":
    case "tokenize":
      return "info";

    case "review":
      return "warning";

    case "drop":
    case "block":
      return "critical";

    default:
      return "unknown";
  }
}


export function dataRuleStateLabel(
  value: DataRuleState,
): string {
  switch (value) {
    case "active":
      return "Active";

    case "draft":
      return "Draft";

    case "disabled":
      return "Disabled";

    case "invalid":
      return "Invalid";

    case "superseded":
      return "Superseded";

    default:
      return "Unknown";
  }
}


export function dataRuleStateStatus(
  value: DataRuleState,
): OperationalStatus {
  switch (value) {
    case "active":
      return "healthy";

    case "draft":
      return "warning";

    case "invalid":
      return "critical";

    case "disabled":
    case "superseded":
      return "info";

    default:
      return "unknown";
  }
}


export function dataScopeLabel(
  value: DataRuleScope,
): string {
  switch (value) {
    case "ingestion":
      return "Ingestion";

    case "storage":
      return "Storage";

    case "indexing":
      return "Indexing";

    case "display":
      return "Display";

    case "export":
      return "Export";

    case "audit":
      return "Audit";

    case "all":
      return "All";
  }
}


export function dataEffectLabel(
  value?: DataPolicyEffect,
): string {
  switch (value) {
    case "immediate":
      return "Immediate";

    case "future-data":
      return "Future Data";

    case "next-ingestion":
      return "Next Ingestion";

    case "next-index":
      return "Next Index";

    case "restart-required":
      return "Restart Required";

    default:
      return "Unknown";
  }
}


export function dataLocationTypeLabel(
  value: DataLocationType,
): string {
  switch (value) {
    case "primary":
      return "Primary Storage";

    case "search-index":
      return "Search Index";

    case "archive":
      return "Archive";

    case "backup":
      return "Backup";

    case "export":
      return "Export Storage";

    case "cache":
      return "Cache";

    default:
      return "Unknown";
  }
}


export function dataLocationStateLabel(
  value: DataLocationState,
): string {
  switch (value) {
    case "active":
      return "Active";

    case "read-only":
      return "Read Only";

    case "degraded":
      return "Degraded";

    case "unavailable":
      return "Unavailable";

    case "disabled":
      return "Disabled";

    default:
      return "Unknown";
  }
}


export function dataLocationStateStatus(
  value: DataLocationState,
): OperationalStatus {
  switch (value) {
    case "active":
      return "healthy";

    case "read-only":
    case "degraded":
      return "warning";

    case "unavailable":
      return "critical";

    case "disabled":
      return "info";

    default:
      return "unknown";
  }
}


/* =========================================================
   Helpers
   ========================================================= */

function treatmentIcon(
  treatment: DataTreatment,
): LucideIcon {
  switch (treatment) {
    case "mask":
    case "redact":
      return EyeOff;

    case "hash":
    case "tokenize":
      return FileLock2;

    case "drop":
    case "block":
      return XCircle;

    case "review":
      return TriangleAlert;

    case "allow":
      return CheckCircle2;

    default:
      return Filter;
  }
}


function storageIcon(
  type: DataLocationType,
): LucideIcon {
  switch (type) {
    case "archive":
    case "backup":
      return Archive;

    case "search-index":
      return Search;

    case "export":
      return Download;

    default:
      return Database;
  }
}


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
   Loading
   ========================================================= */

function DataRuleSkeleton() {
  return (
    <div
      className="data-handling-panel__rule data-handling-panel__rule--loading"
      aria-hidden="true"
    >
      <div className="data-handling-panel__skeleton-order" />

      <div className="data-handling-panel__skeleton-icon" />

      <div className="data-handling-panel__skeleton-copy">
        <div className="data-handling-panel__skeleton data-handling-panel__skeleton--title" />

        <div className="data-handling-panel__skeleton data-handling-panel__skeleton--description" />

        <div className="data-handling-panel__skeleton data-handling-panel__skeleton--metadata" />
      </div>
    </div>
  );
}


/* =========================================================
   DataHandlingPanel
   ========================================================= */

export function DataHandlingPanel({
  data,
  loading = false,
  title = "Data Handling",
  description = "Control ingestion, classification, field-level treatment, prohibited material, storage, indexing, exports, and effective-policy behavior.",
  onRuleSelect,
  onRuleToggle,
  onRuleMove,
  onCreateRule,
  onStorageSelect,
  onExportControlSelect,
  className,
}: DataHandlingPanelProps) {
  const rules =
    [...(
      data?.rules ??
      []
    )].sort(
      (left, right) =>
        left.priority -
        right.priority,
    );

  const prohibitedTypes =
    data?.prohibitedTypes ??
    [];

  const storageLocations =
    data?.storageLocations ??
    [];

  const exportControl =
    data?.exportControl;


  const classes = [
    "data-handling-panel",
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
          className="data-handling-panel__sr-only"
          role="status"
        >
          Loading data handling configuration.
        </span>
      )}


      {/* =================================================
          Header
          ================================================= */}

      <div className="data-handling-panel__header">
        <div className="data-handling-panel__heading">
          <div
            className="data-handling-panel__heading-icon"
            aria-hidden="true"
          >
            <FileLock2
              size={17}
              strokeWidth={1.8}
            />
          </div>

          <div>
            <h3>
              {title}
            </h3>

            <p>
              {description}
            </p>
          </div>
        </div>


        {onCreateRule && (
          <Button
            type="button"
            variant="primary"
            size="sm"
            disabled={loading}
            onClick={onCreateRule}
            leftIcon={
              <Filter
                size={14}
                strokeWidth={1.8}
              />
            }
          >
            Create rule
          </Button>
        )}
      </div>


      {/* =================================================
          Summary
          ================================================= */}

      <div className="data-handling-panel__summary">
        <div>
          <Filter
            size={15}
            strokeWidth={1.8}
            aria-hidden="true"
          />

          <span>
            Active Rules
          </span>

          <strong>
            {loading
              ? "--"
              : displayNumber(
                  data?.activeRules,
                )}
          </strong>
        </div>

        <div>
          <EyeOff
            size={15}
            strokeWidth={1.8}
            aria-hidden="true"
          />

          <span>
            Redaction Rules
          </span>

          <strong>
            {loading
              ? "--"
              : displayNumber(
                  data?.redactionRules,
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
            Blocked 24h
          </span>

          <strong>
            {loading
              ? "--"
              : displayNumber(
                  data?.blocked24h,
                )}
          </strong>
        </div>

        <div>
          <Download
            size={15}
            strokeWidth={1.8}
            aria-hidden="true"
          />

          <span>
            Exports 24h
          </span>

          <strong>
            {loading
              ? "--"
              : displayNumber(
                  data?.exports24h,
                )}
          </strong>
        </div>
      </div>


      {/* =================================================
          Effective Policy
          ================================================= */}

      <div className="data-handling-panel__policy-state">
        <div>
          <span>
            Policy Version
          </span>

          <strong>
            {data?.policyVersion ??
              "--"}
          </strong>
        </div>

        <div>
          <span>
            Change Effect
          </span>

          <strong>
            {dataEffectLabel(
              data?.effect,
            )}
          </strong>
        </div>

        <div>
          <span>
            Last Evaluation
          </span>

          <strong>
            {formatTimestamp(
              data?.lastEvaluationAt,
            )}
          </strong>
        </div>
      </div>


      {/* =================================================
          Rules
          ================================================= */}

      <div className="data-handling-panel__section">
        <div className="data-handling-panel__section-heading">
          <div>
            <h4>
              Ordered Handling Rules
            </h4>

            <span>
              Rules are evaluated by ascending priority. The first authoritative matching rule determines the configured treatment unless backend policy specifies composition.
            </span>
          </div>

          {!loading && (
            <strong>
              {rules.length}
            </strong>
          )}
        </div>


        {loading ? (
          <div className="data-handling-panel__rules">
            {Array.from({
              length: 4,
            }).map((_, index) => (
              <DataRuleSkeleton
                key={index}
              />
            ))}
          </div>
        ) : rules.length === 0 ? (
          <EmptyState
            title="No data-handling rules"
            description="Create rules for classification, masking, redaction, hashing, tokenization, blocking, dropping, review, indexing, display, and export behavior."
            icon={
              <FileLock2
                size={24}
                strokeWidth={1.8}
              />
            }
            compact
          />
        ) : (
          <div className="data-handling-panel__rules">
            {rules.map(
              (
                rule,
                index,
              ) => {
                const Icon =
                  treatmentIcon(
                    rule.treatment,
                  );


                return (
                  <article
                    key={rule.id}
                    className={[
                      "data-handling-panel__rule",
                      `data-handling-panel__rule--${rule.state}`,
                      rule.enabled
                        ? "data-handling-panel__rule--enabled"
                        : "data-handling-panel__rule--disabled",
                    ].join(" ")}
                  >
                    {/* =====================================
                        Priority
                        ===================================== */}

                    <div className="data-handling-panel__rule-order">
                      <strong>
                        {rule.priority}
                      </strong>

                      <button
                        type="button"
                        aria-label={`Move ${rule.name} earlier`}
                        disabled={
                          index === 0 ||
                          rule.readOnly ||
                          !onRuleMove
                        }
                        onClick={() =>
                          onRuleMove?.(
                            rule,
                            "up",
                          )
                        }
                      >
                        ↑
                      </button>

                      <button
                        type="button"
                        aria-label={`Move ${rule.name} later`}
                        disabled={
                          index ===
                            rules.length -
                              1 ||
                          rule.readOnly ||
                          !onRuleMove
                        }
                        onClick={() =>
                          onRuleMove?.(
                            rule,
                            "down",
                          )
                        }
                      >
                        ↓
                      </button>
                    </div>


                    {/* =====================================
                        Treatment Icon
                        ===================================== */}

                    <div
                      className="data-handling-panel__rule-icon"
                      aria-hidden="true"
                    >
                      <Icon
                        size={17}
                        strokeWidth={1.8}
                      />
                    </div>


                    {/* =====================================
                        Rule Copy
                        ===================================== */}

                    <button
                      type="button"
                      className="data-handling-panel__rule-copy"
                      onClick={() =>
                        onRuleSelect?.(
                          rule,
                        )
                      }
                    >
                      <div className="data-handling-panel__rule-heading">
                        <div>
                          <span>
                            {rule.fieldPattern ??
                              rule.dataType ??
                              "All matching fields"}
                          </span>

                          <strong>
                            {rule.name}
                          </strong>
                        </div>

                        <StatusBadge
                          status={
                            rule.status ??
                            dataRuleStateStatus(
                              rule.state,
                            )
                          }
                          label={
                            dataRuleStateLabel(
                              rule.state,
                            )
                          }
                          size="sm"
                          showDot
                        />
                      </div>


                      {rule.description && (
                        <p>
                          {rule.description}
                        </p>
                      )}


                      <div className="data-handling-panel__rule-badges">
                        <StatusBadge
                          status={
                            dataClassificationStatus(
                              rule.classification,
                            )
                          }
                          label={
                            dataClassificationLabel(
                              rule.classification,
                            )
                          }
                          size="sm"
                        />

                        <StatusBadge
                          status={
                            dataTreatmentStatus(
                              rule.treatment,
                            )
                          }
                          label={
                            dataTreatmentLabel(
                              rule.treatment,
                            )
                          }
                          size="sm"
                        />

                        {rule.managed && (
                          <StatusBadge
                            status="info"
                            label="Managed"
                            size="sm"
                          />
                        )}

                        {rule.required && (
                          <StatusBadge
                            status="warning"
                            label="Required"
                            size="sm"
                          />
                        )}
                      </div>


                      <div className="data-handling-panel__rule-scopes">
                        {rule.scopes.map(
                          (scope) => (
                            <span
                              key={`${rule.id}:${scope}`}
                            >
                              {dataScopeLabel(
                                scope,
                              )}
                            </span>
                          ),
                        )}
                      </div>


                      <div className="data-handling-panel__rule-meta">
                        <span>
                          Matches 24h{" "}
                          <strong>
                            {displayNumber(
                              rule.matchCount24h,
                            )}
                          </strong>
                        </span>

                        <span>
                          Blocked 24h{" "}
                          <strong>
                            {displayNumber(
                              rule.blockedCount24h,
                            )}
                          </strong>
                        </span>

                        <span>
                          Effect{" "}
                          <strong>
                            {dataEffectLabel(
                              rule.effect,
                            )}
                          </strong>
                        </span>

                        <span>
                          Updated{" "}
                          <strong>
                            {formatTimestamp(
                              rule.updatedAt,
                            )}
                          </strong>
                        </span>
                      </div>


                      {rule.validationError && (
                        <div className="data-handling-panel__rule-error">
                          <TriangleAlert
                            size={13}
                            strokeWidth={1.8}
                            aria-hidden="true"
                          />

                          <span>
                            {rule.validationError}
                          </span>
                        </div>
                      )}
                    </button>


                    {/* =====================================
                        Enabled State
                        ===================================== */}

                    <button
                      type="button"
                      className="data-handling-panel__rule-toggle"
                      aria-label={
                        rule.enabled
                          ? `Disable ${rule.name}`
                          : `Enable ${rule.name}`
                      }
                      aria-pressed={
                        rule.enabled
                      }
                      disabled={
                        rule.readOnly ||
                        rule.required ||
                        !onRuleToggle
                      }
                      onClick={() =>
                        onRuleToggle?.(
                          rule,
                          !rule.enabled,
                        )
                      }
                    >
                      {rule.enabled ? (
                        <CheckCircle2
                          size={17}
                          strokeWidth={1.8}
                          aria-hidden="true"
                        />
                      ) : (
                        <XCircle
                          size={17}
                          strokeWidth={1.8}
                          aria-hidden="true"
                        />
                      )}

                      <span>
                        {rule.enabled
                          ? "Enabled"
                          : "Disabled"}
                      </span>
                    </button>
                  </article>
                );
              },
            )}
          </div>
        )}
      </div>


      {/* =================================================
          Prohibited Material
          ================================================= */}

      <div className="data-handling-panel__section">
        <div className="data-handling-panel__section-heading">
          <div>
            <h4>
              Prohibited Material
            </h4>

            <span>
              Credential and recovery material that must be blocked, dropped, or irreversibly redacted before persistence.
            </span>
          </div>

          {!loading && (
            <strong>
              {prohibitedTypes.length}
            </strong>
          )}
        </div>


        {!loading &&
        prohibitedTypes.length === 0 ? (
          <EmptyState
            title="No prohibited-data definitions"
            description="Prohibited credential, private-key, token, password, recovery, and secret-value definitions will appear here when data-protection policy is configured."
            icon={
              <KeyRound
                size={24}
                strokeWidth={1.8}
              />
            }
            compact
          />
        ) : !loading ? (
          <div className="data-handling-panel__prohibited">
            {prohibitedTypes.map(
              (item) => (
                <article
                  key={item.id}
                  className={[
                    "data-handling-panel__prohibited-item",
                    item.enabled
                      ? "data-handling-panel__prohibited-item--enabled"
                      : "data-handling-panel__prohibited-item--disabled",
                  ].join(" ")}
                >
                  <div className="data-handling-panel__prohibited-icon">
                    <AlertOctagon
                      size={16}
                      strokeWidth={1.8}
                      aria-hidden="true"
                    />
                  </div>

                  <div>
                    <span>
                      {item.treatment.toUpperCase()}
                    </span>

                    <strong>
                      {item.name}
                    </strong>

                    {item.description && (
                      <p>
                        {item.description}
                      </p>
                    )}
                  </div>

                  <StatusBadge
                    status={
                      item.enabled
                        ? "critical"
                        : "unknown"
                    }
                    label={
                      item.enabled
                        ? "Enforced"
                        : "Disabled"
                    }
                    size="sm"
                    showDot
                  />

                  <div className="data-handling-panel__prohibited-meta">
                    <span>
                      Matches 24h{" "}
                      <strong>
                        {displayNumber(
                          item.matchCount24h,
                        )}
                      </strong>
                    </span>

                    <span>
                      Last detected{" "}
                      <strong>
                        {formatTimestamp(
                          item.lastDetectedAt,
                        )}
                      </strong>
                    </span>
                  </div>
                </article>
              ),
            )}
          </div>
        ) : null}
      </div>


      {/* =================================================
          Storage
          ================================================= */}

      <div className="data-handling-panel__section">
        <div className="data-handling-panel__section-heading">
          <div>
            <h4>
              Storage and Indexing
            </h4>

            <span>
              Authorized storage locations, regions, encryption, immutable state, indexing, and retention metadata.
            </span>
          </div>

          {!loading && (
            <strong>
              {storageLocations.length}
            </strong>
          )}
        </div>


        {!loading &&
        storageLocations.length === 0 ? (
          <EmptyState
            title="No data locations"
            description="Primary storage, indexes, archives, backups, caches, and export locations will appear here when storage configuration is connected."
            icon={
              <Database
                size={24}
                strokeWidth={1.8}
              />
            }
            compact
          />
        ) : !loading ? (
          <div className="data-handling-panel__locations">
            {storageLocations.map(
              (location) => {
                const Icon =
                  storageIcon(
                    location.type,
                  );

                return (
                  <button
                    key={location.id}
                    type="button"
                    className={[
                      "data-handling-panel__location",
                      `data-handling-panel__location--${location.state}`,
                    ].join(" ")}
                    onClick={() =>
                      onStorageSelect?.(
                        location,
                      )
                    }
                  >
                    <div className="data-handling-panel__location-icon">
                      <Icon
                        size={17}
                        strokeWidth={1.8}
                        aria-hidden="true"
                      />
                    </div>

                    <div className="data-handling-panel__location-copy">
                      <div className="data-handling-panel__location-heading">
                        <div>
                          <span>
                            {dataLocationTypeLabel(
                              location.type,
                            )}
                          </span>

                          <strong>
                            {location.name}
                          </strong>
                        </div>

                        <StatusBadge
                          status={
                            location.status ??
                            dataLocationStateStatus(
                              location.state,
                            )
                          }
                          label={
                            dataLocationStateLabel(
                              location.state,
                            )
                          }
                          size="sm"
                          showDot
                        />
                      </div>

                      <div className="data-handling-panel__location-meta">
                        <span>
                          Provider{" "}
                          <strong>
                            {location.provider ??
                              "--"}
                          </strong>
                        </span>

                        <span>
                          Region{" "}
                          <strong>
                            {location.region ??
                              "--"}
                          </strong>
                        </span>

                        <span>
                          Jurisdiction{" "}
                          <strong>
                            {location.jurisdiction ??
                              "--"}
                          </strong>
                        </span>

                        <span>
                          Retention{" "}
                          <strong>
                            {location.retentionDays ===
                              undefined ||
                            location.retentionDays ===
                              null
                              ? "--"
                              : `${location.retentionDays}d`}
                          </strong>
                        </span>
                      </div>

                      <div className="data-handling-panel__location-badges">
                        <StatusBadge
                          status={
                            location.encryptedAtRest
                              ? "healthy"
                              : "critical"
                          }
                          label={
                            location.encryptedAtRest
                              ? "Encrypted"
                              : "Encryption unknown"
                          }
                          size="sm"
                        />

                        <StatusBadge
                          status={
                            location.indexed
                              ? "info"
                              : "unknown"
                          }
                          label={
                            location.indexed
                              ? "Indexed"
                              : "Not indexed"
                          }
                          size="sm"
                        />

                        {location.immutable && (
                          <StatusBadge
                            status="healthy"
                            label="Immutable"
                            size="sm"
                          />
                        )}

                        {location.customerManagedKey && (
                          <StatusBadge
                            status="info"
                            label="Customer-managed key"
                            size="sm"
                          />
                        )}
                      </div>

                      {location.error && (
                        <div className="data-handling-panel__location-error">
                          <TriangleAlert
                            size={13}
                            strokeWidth={1.8}
                            aria-hidden="true"
                          />

                          <span>
                            {location.error}
                          </span>
                        </div>
                      )}
                    </div>
                  </button>
                );
              },
            )}
          </div>
        ) : null}
      </div>


      {/* =================================================
          Exports
          ================================================= */}

      <div className="data-handling-panel__section">
        <div className="data-handling-panel__section-heading">
          <div>
            <h4>
              Export Controls
            </h4>

            <span>
              Export availability, limits, approvals, redaction, watermarking, manifests, and expiration.
            </span>
          </div>
        </div>


        {!loading &&
        !exportControl ? (
          <EmptyState
            title="Export controls unavailable"
            description="Export-control posture will appear here when export policy is configured."
            icon={
              <Download
                size={24}
                strokeWidth={1.8}
              />
            }
            compact
          />
        ) : !loading &&
          exportControl ? (
          <button
            type="button"
            className={[
              "data-handling-panel__export",
              exportControl.enabled
                ? "data-handling-panel__export--enabled"
                : "data-handling-panel__export--disabled",
            ].join(" ")}
            onClick={() =>
              onExportControlSelect?.(
                exportControl,
              )
            }
          >
            <div className="data-handling-panel__export-icon">
              <Download
                size={18}
                strokeWidth={1.8}
                aria-hidden="true"
              />
            </div>

            <div className="data-handling-panel__export-copy">
              <div className="data-handling-panel__export-heading">
                <div>
                  <span>
                    Export Policy
                  </span>

                  <strong>
                    Controlled data export
                  </strong>
                </div>

                <StatusBadge
                  status={
                    exportControl.enabled
                      ? "healthy"
                      : "unknown"
                  }
                  label={
                    exportControl.enabled
                      ? "Enabled"
                      : "Disabled"
                  }
                  size="sm"
                  showDot
                />
              </div>

              <div className="data-handling-panel__export-meta">
                <span>
                  Formats{" "}
                  <strong>
                    {exportControl.allowedFormats?.length
                      ? exportControl.allowedFormats
                          .map(
                            (format) =>
                              format.toUpperCase(),
                          )
                          .join(", ")
                      : "--"}
                  </strong>
                </span>

                <span>
                  Maximum Rows{" "}
                  <strong>
                    {displayNumber(
                      exportControl.maximumRows,
                    )}
                  </strong>
                </span>

                <span>
                  Maximum Size{" "}
                  <strong>
                    {exportControl.maximumSizeMb ===
                      undefined ||
                    exportControl.maximumSizeMb ===
                      null
                      ? "--"
                      : `${displayNumber(
                          exportControl.maximumSizeMb,
                        )} MB`}
                  </strong>
                </span>

                <span>
                  Expires{" "}
                  <strong>
                    {exportControl.expirationHours ===
                      undefined ||
                    exportControl.expirationHours ===
                      null
                      ? "--"
                      : `${exportControl.expirationHours}h`}
                  </strong>
                </span>
              </div>

              <div className="data-handling-panel__export-badges">
                <StatusBadge
                  status={
                    exportControl.requireReason
                      ? "healthy"
                      : "warning"
                  }
                  label={
                    exportControl.requireReason
                      ? "Reason required"
                      : "Reason optional"
                  }
                  size="sm"
                />

                <StatusBadge
                  status={
                    exportControl.requireApproval
                      ? "healthy"
                      : "warning"
                  }
                  label={
                    exportControl.requireApproval
                      ? "Approval required"
                      : "No approval"
                  }
                  size="sm"
                />

                <StatusBadge
                  status={
                    exportControl.redactRestrictedData
                      ? "healthy"
                      : "critical"
                  }
                  label={
                    exportControl.redactRestrictedData
                      ? "Restricted data redacted"
                      : "Redaction disabled"
                  }
                  size="sm"
                />

                {exportControl.watermark && (
                  <StatusBadge
                    status="info"
                    label="Watermarked"
                    size="sm"
                  />
                )}

                {exportControl.includeAuditManifest && (
                  <StatusBadge
                    status="info"
                    label="Audit manifest"
                    size="sm"
                  />
                )}
              </div>
            </div>
          </button>
        ) : null}
      </div>


      {/* =================================================
          Boundary
          ================================================= */}

      {data && (
        <div className="data-handling-panel__notice">
          <ShieldCheck
            size={14}
            strokeWidth={1.8}
            aria-hidden="true"
          />

          <span>
            Client-side masking is not data protection. Ingestion, blocking, redaction, encryption, indexing exclusions, export authorization, retention, and audit evidence must be enforced by authoritative backend services before sensitive data reaches unauthorized storage or recipients.
          </span>
        </div>
      )}
    </div>
  );
}


export default DataHandlingPanel;
