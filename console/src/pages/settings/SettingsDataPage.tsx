import {
  Archive,
  Database,
  Download,
  EyeOff,
  FileLock2,
  Filter,
  LockKeyhole,
  RefreshCw,
  Search,
  ShieldCheck,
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

import StatusBadge from "@/components/ui/StatusBadge";

import DataHandlingPanel from "@/features/settings/data/components/DataHandlingPanel";

import type {
  DataClassification,
  DataExportControl,
  DataHandlingRule,
  DataHandlingSummary,
  DataPolicyEffect,
  DataStorageLocation,
  DataTreatment,
} from "@/features/settings/data/components/DataHandlingPanel";

import {
  dataClassificationLabel,
  dataClassificationStatus,
  dataEffectLabel,
  dataLocationStateLabel,
  dataLocationStateStatus,
  dataLocationTypeLabel,
  dataRuleStateLabel,
  dataRuleStateStatus,
  dataScopeLabel,
  dataTreatmentLabel,
  dataTreatmentStatus,
} from "@/features/settings/data/components/DataHandlingPanel";

import SettingsChangeNotice from "@/features/settings/components/SettingsChangeNotice";
import SettingsField from "@/features/settings/components/SettingsField";
import SettingsNavigation from "@/features/settings/components/SettingsNavigation";
import SettingsSaveBar from "@/features/settings/components/SettingsSaveBar";
import SettingsSection from "@/features/settings/components/SettingsSection";

import "./SettingsDataPage.css";


/* =========================================================
   OSHA Console
   Data Settings
   ========================================================= */

type DefaultIndexingMode =
  | "allow"
  | "exclude-restricted"
  | "explicit-only";


type DefaultExportPolicy =
  | "disabled"
  | "controlled"
  | "approved-only";


interface DataPolicyDefaults {
  version: number;

  ingestionEnabled: boolean;

  defaultClassification:
    DataClassification;

  unknownFieldTreatment:
    DataTreatment;

  prohibitedMaterialBlocking:
    boolean;

  redactBeforePersistence:
    boolean;

  redactBeforeLogging:
    boolean;

  redactBeforeExport:
    boolean;

  indexingMode:
    DefaultIndexingMode;

  indexConfidentialData:
    boolean;

  indexRestrictedData:
    boolean;

  defaultRetentionDays: number;

  archiveAfterDays: number;

  exportPolicy:
    DefaultExportPolicy;

  exportReasonRequired: boolean;

  exportApprovalRequired: boolean;

  exportExpirationHours: number;

  maximumExportRows: number;

  maximumExportSizeMb: number;

  includeAuditManifest: boolean;

  effect:
    DataPolicyEffect;
}


/* =========================================================
   Authoritative Placeholders
   ========================================================= */

const DATA_POLICY_DEFAULTS:
  DataPolicyDefaults = {
  version: 1,

  ingestionEnabled: true,

  defaultClassification:
    "internal",

  unknownFieldTreatment:
    "review",

  prohibitedMaterialBlocking:
    true,

  redactBeforePersistence:
    true,

  redactBeforeLogging:
    true,

  redactBeforeExport:
    true,

  indexingMode:
    "exclude-restricted",

  indexConfidentialData:
    true,

  indexRestrictedData:
    false,

  defaultRetentionDays:
    365,

  archiveAfterDays:
    90,

  exportPolicy:
    "controlled",

  exportReasonRequired:
    true,

  exportApprovalRequired:
    false,

  exportExpirationHours:
    24,

  maximumExportRows:
    100_000,

  maximumExportSizeMb:
    250,

  includeAuditManifest:
    true,

  effect:
    "future-data",
};


/*
 * Replace with the authoritative data-handling summary.
 *
 * The model contains policy definitions and aggregate
 * metadata only. It must never include examples of matched
 * passwords, tokens, private keys, connection strings,
 * recovery codes, or other sensitive values.
 */
const DATA_HANDLING:
  DataHandlingSummary | undefined =
  undefined;


/* =========================================================
   Options
   ========================================================= */

const CLASSIFICATION_OPTIONS: Array<{
  value: DataClassification;
  label: string;
}> = [
  {
    value: "public",
    label: "Public",
  },
  {
    value: "internal",
    label: "Internal",
  },
  {
    value: "confidential",
    label: "Confidential",
  },
  {
    value: "restricted",
    label: "Restricted",
  },
  {
    value: "regulated",
    label: "Regulated",
  },
  {
    value: "unknown",
    label: "Unknown",
  },
];


const TREATMENT_OPTIONS: Array<{
  value: DataTreatment;
  label: string;
}> = [
  {
    value: "allow",
    label: "Allow",
  },
  {
    value: "mask",
    label: "Mask",
  },
  {
    value: "redact",
    label: "Redact",
  },
  {
    value: "hash",
    label: "Hash",
  },
  {
    value: "tokenize",
    label: "Tokenize",
  },
  {
    value: "drop",
    label: "Drop",
  },
  {
    value: "block",
    label: "Block",
  },
  {
    value: "review",
    label: "Review",
  },
];


const INDEXING_OPTIONS: Array<{
  value: DefaultIndexingMode;
  label: string;
}> = [
  {
    value: "allow",
    label: "Allow unless excluded",
  },
  {
    value: "exclude-restricted",
    label: "Exclude restricted data",
  },
  {
    value: "explicit-only",
    label: "Index explicitly approved fields only",
  },
];


const EXPORT_POLICY_OPTIONS: Array<{
  value: DefaultExportPolicy;
  label: string;
}> = [
  {
    value: "disabled",
    label: "Disabled",
  },
  {
    value: "controlled",
    label: "Controlled",
  },
  {
    value: "approved-only",
    label: "Approval required",
  },
];


const EFFECT_OPTIONS: Array<{
  value: DataPolicyEffect;
  label: string;
}> = [
  {
    value: "immediate",
    label: "Immediate",
  },
  {
    value: "future-data",
    label: "Future data only",
  },
  {
    value: "next-ingestion",
    label: "Next ingestion",
  },
  {
    value: "next-index",
    label: "Next indexing cycle",
  },
  {
    value: "restart-required",
    label: "Service restart required",
  },
];


/* =========================================================
   Helpers
   ========================================================= */

function cloneDefaults(
  value: DataPolicyDefaults,
): DataPolicyDefaults {
  return {
    ...value,
  };
}


function defaultsEqual(
  left: DataPolicyDefaults,
  right: DataPolicyDefaults,
): boolean {
  return (
    JSON.stringify(left) ===
    JSON.stringify(right)
  );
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
   SettingsDataPage
   ========================================================= */

export function SettingsDataPage() {
  const [
    authoritativeDefaults,
    setAuthoritativeDefaults,
  ] = useState<DataPolicyDefaults>(
    () =>
      cloneDefaults(
        DATA_POLICY_DEFAULTS,
      ),
  );

  const [
    draft,
    setDraft,
  ] = useState<DataPolicyDefaults>(
    () =>
      cloneDefaults(
        DATA_POLICY_DEFAULTS,
      ),
  );

  const [
    handling,
    setHandling,
  ] = useState<
    DataHandlingSummary | undefined
  >(
    DATA_HANDLING,
  );

  const [
    selectedRule,
    setSelectedRule,
  ] = useState<
    DataHandlingRule | null
  >(null);

  const [
    selectedStorage,
    setSelectedStorage,
  ] = useState<
    DataStorageLocation | null
  >(null);

  const [
    selectedExport,
    setSelectedExport,
  ] = useState<
    DataExportControl | null
  >(null);

  const [
    saving,
    setSaving,
  ] = useState(false);

  const [
    saved,
    setSaved,
  ] = useState(false);

  const [
    saveError,
    setSaveError,
  ] = useState<
    string | null
  >(null);

  const [
    conflict,
    setConflict,
  ] = useState(false);


  /* =======================================================
     Validation
     ======================================================= */

  const errors =
    useMemo(() => {
      return {
        retention:
          draft.defaultRetentionDays <
            1 ||
          draft.defaultRetentionDays >
            3650
            ? "Default retention must be between 1 and 3,650 days."
            : undefined,

        archive:
          draft.archiveAfterDays <
            0 ||
          draft.archiveAfterDays >
            draft.defaultRetentionDays
            ? "Archive timing must be between 0 and the retention period."
            : undefined,

        exportExpiration:
          draft.exportExpirationHours <
            1 ||
          draft.exportExpirationHours >
            720
            ? "Export expiration must be between 1 and 720 hours."
            : undefined,

        maximumRows:
          draft.maximumExportRows <
            1 ||
          draft.maximumExportRows >
            10_000_000
            ? "Maximum export rows must be between 1 and 10,000,000."
            : undefined,

        maximumSize:
          draft.maximumExportSizeMb <
            1 ||
          draft.maximumExportSizeMb >
            10_240
            ? "Maximum export size must be between 1 and 10,240 MB."
            : undefined,
      };
    }, [draft]);


  const hasErrors =
    Object.values(
      errors,
    ).some(Boolean);


  const dirty =
    !defaultsEqual(
      draft,
      authoritativeDefaults,
    );


  /* =======================================================
     Summary
     ======================================================= */

  const summary =
    useMemo(() => {
      const rules =
        handling?.rules ??
        [];

      const locations =
        handling?.storageLocations ??
        [];

      return {
        rules:
          handling?.activeRules ??
          rules.filter(
            (rule) =>
              rule.enabled &&
              rule.state === "active",
          ).length,

        redaction:
          handling?.redactionRules ??
          rules.filter(
            (rule) =>
              rule.enabled &&
              (
                rule.treatment ===
                  "redact" ||
                rule.treatment ===
                  "mask"
              ),
          ).length,

        blocked:
          handling?.blocked24h ??
          0,

        locations:
          locations.filter(
            (location) =>
              location.state ===
                "active" ||
              location.state ===
                "read-only",
          ).length,

        invalid:
          handling?.invalidRules ??
          rules.filter(
            (rule) =>
              rule.state ===
              "invalid",
          ).length,
      };
    }, [handling]);


  /* =======================================================
     Draft Updates
     ======================================================= */

  function beginEdit() {
    setSaved(false);
    setSaveError(null);
    setConflict(false);
  }


  function updateDraft<
    Key extends keyof DataPolicyDefaults,
  >(
    key: Key,
    value: DataPolicyDefaults[Key],
  ) {
    beginEdit();

    setDraft(
      (current) => ({
        ...current,
        [key]: value,
      }),
    );
  }


  /* =======================================================
     Rule Actions
     ======================================================= */

  function handleRuleToggle(
    rule: DataHandlingRule,
    enabled: boolean,
  ) {
    if (!handling) {
      return;
    }

    const nextRules =
      handling.rules?.map(
        (candidate) =>
          candidate.id === rule.id
            ? {
                ...candidate,
                enabled,
              }
            : candidate,
      );


    setHandling({
      ...handling,
      rules: nextRules,
    });


    setSelectedRule(
      (current) =>
        current?.id === rule.id
          ? {
              ...current,
              enabled,
            }
          : current,
    );
  }


  function handleRuleMove(
    rule: DataHandlingRule,
    direction:
      | "up"
      | "down",
  ) {
    if (
      !handling?.rules?.length
    ) {
      return;
    }

    const ordered =
      [...handling.rules].sort(
        (
          left,
          right,
        ) =>
          left.priority -
          right.priority,
      );

    const index =
      ordered.findIndex(
        (candidate) =>
          candidate.id ===
          rule.id,
      );

    const destination =
      direction === "up"
        ? index - 1
        : index + 1;


    if (
      index < 0 ||
      destination < 0 ||
      destination >=
        ordered.length
    ) {
      return;
    }


    const current =
      ordered[index];

    const adjacent =
      ordered[destination];

    const priority =
      current.priority;


    ordered[index] = {
      ...current,
      priority:
        adjacent.priority,
    };

    ordered[destination] = {
      ...adjacent,
      priority,
    };


    setHandling({
      ...handling,
      rules: ordered,
    });
  }


  function handleCreateRule() {
    /*
     * Replace with a dedicated data-rule editor drawer or
     * route when mutation endpoints are available.
     */
  }


  /* =======================================================
     Save / Discard
     ======================================================= */

  function handleDiscard() {
    setDraft(
      cloneDefaults(
        authoritativeDefaults,
      ),
    );

    setSaved(false);
    setSaveError(null);
    setConflict(false);
  }


  async function handleSave() {
    if (
      !dirty ||
      hasErrors ||
      saving ||
      conflict
    ) {
      return;
    }

    setSaving(true);
    setSaved(false);
    setSaveError(null);


    try {
      /*
       * Replace with:
       *
       * PUT /api/settings/data/defaults
       * If-Match: authoritativeDefaults.version
       *
       * Server responsibilities:
       *
       * - authenticate operator
       * - enforce settings.data:write
       * - enforce immutable prohibited-material controls
       * - validate classification and treatment semantics
       * - validate retention and archive constraints
       * - validate export limits
       * - reject stale configuration versions
       * - persist transactionally
       * - emit a redacted administrative audit event
       * - return normalized authoritative defaults
       */
      await Promise.resolve();


      const next:
        DataPolicyDefaults = {
        ...cloneDefaults(
          draft,
        ),

        version:
          authoritativeDefaults.version +
          1,
      };


      setAuthoritativeDefaults(
        cloneDefaults(next),
      );

      setDraft(
        cloneDefaults(next),
      );

      setSaved(true);
    } catch (error) {
      setSaveError(
        error instanceof Error
          ? error.message
          : "The data settings service rejected the update.",
      );
    } finally {
      setSaving(false);
    }
  }


  /* =======================================================
     Render
     ======================================================= */

  return (
    <ContentArea
      size="wide"
      className="settings-data-page"
    >

      {/* =================================================
          Header
          ================================================= */}

      <PageHeader
        eyebrow="Settings"
        title="Data"
        description="Configure ingestion, classification, redaction, prohibited material, indexing, storage, retention, archive, and export defaults."
        status={
          <div className="settings-data-page__header-status">
            <StatusBadge
              status={
                summary.invalid > 0
                  ? "critical"
                  : dirty
                    ? "warning"
                    : handling
                      ? "healthy"
                      : "unknown"
              }
              label={
                summary.invalid > 0
                  ? "Invalid data rules"
                  : dirty
                    ? "Unsaved changes"
                    : handling
                      ? "Policy current"
                      : "Awaiting policy data"
              }
              size="sm"
              showDot
            />

            <span>
              Version{" "}
              {authoritativeDefaults.version}
            </span>
          </div>
        }
        actions={
          <Button
            type="button"
            variant="secondary"
            size="sm"
            disabled={
              saving ||
              !dirty
            }
            onClick={
              handleDiscard
            }
            leftIcon={
              <RefreshCw
                size={14}
                strokeWidth={1.8}
              />
            }
          >
            Reset draft
          </Button>
        }
      />


      <SettingsNavigation />


      {/* =================================================
          Summary
          ================================================= */}

      <ContentSection>
        <ContentGrid columns={4}>
          <Card>
            <CardHeader
              title="Active Rules"
              icon={
                <Filter
                  size={16}
                  strokeWidth={1.8}
                />
              }
            />

            <CardContent>
              <div className="settings-data-page__metric">
                <strong>
                  {handling
                    ? displayNumber(
                        summary.rules,
                      )
                    : "--"}
                </strong>

                <span>
                  Effective handling rules
                </span>
              </div>
            </CardContent>
          </Card>


          <Card>
            <CardHeader
              title="Redaction Rules"
              icon={
                <EyeOff
                  size={16}
                  strokeWidth={1.8}
                />
              }
            />

            <CardContent>
              <div className="settings-data-page__metric">
                <strong>
                  {handling
                    ? displayNumber(
                        summary.redaction,
                      )
                    : "--"}
                </strong>

                <span>
                  Masking and redaction controls
                </span>
              </div>
            </CardContent>
          </Card>


          <Card>
            <CardHeader
              title="Blocked 24h"
              icon={
                <LockKeyhole
                  size={16}
                  strokeWidth={1.8}
                />
              }
            />

            <CardContent>
              <div className="settings-data-page__metric">
                <strong>
                  {handling
                    ? displayNumber(
                        summary.blocked,
                      )
                    : "--"}
                </strong>

                <span>
                  Prohibited data matches blocked
                </span>
              </div>
            </CardContent>
          </Card>


          <Card>
            <CardHeader
              title="Data Locations"
              icon={
                <Database
                  size={16}
                  strokeWidth={1.8}
                />
              }
            />

            <CardContent>
              <div className="settings-data-page__metric">
                <strong>
                  {handling
                    ? displayNumber(
                        summary.locations,
                      )
                    : "--"}
                </strong>

                <span>
                  Active or read-only locations
                </span>
              </div>
            </CardContent>
          </Card>
        </ContentGrid>
      </ContentSection>


      {/* =================================================
          Boundary
          ================================================= */}

      <ContentSection>
        <SettingsChangeNotice
          kind="audit"
          tone="info"
        >
          Data-policy changes can affect future ingestion, persistence, indexing, display, export, and audit evidence. Every effective policy change should be versioned and audit recorded without including matched sensitive values.
        </SettingsChangeNotice>
      </ContentSection>


      {/* =================================================
          Ingestion
          ================================================= */}

      <ContentSection>
        <SettingsSection
          title="Ingestion and Classification"
          description="Control whether ingestion is enabled and how fields without explicit policy are classified and treated."
          icon={
            <FileLock2
              size={16}
              strokeWidth={1.8}
            />
          }
          warning={
            !draft.prohibitedMaterialBlocking
              ? "Disabling prohibited-material blocking may allow credential or recovery material to reach downstream services. The backend should prevent disabling mandatory controls."
              : undefined
          }
        >
          <div className="settings-fields">
            <SettingsField
              label="Ingestion enabled"
              description="Allows authorized data sources to submit records for policy evaluation."
              layout="inline"
            >
              <label className="settings-data-page__toggle">
                <input
                  type="checkbox"
                  checked={
                    draft.ingestionEnabled
                  }
                  onChange={(event) =>
                    updateDraft(
                      "ingestionEnabled",
                      event.target.checked,
                    )
                  }
                />

                <span aria-hidden="true" />

                <strong>
                  {draft.ingestionEnabled
                    ? "Enabled"
                    : "Disabled"}
                </strong>
              </label>
            </SettingsField>


            <SettingsField
              label="Block prohibited material"
              description="Reject or remove configured credential and recovery material before persistence."
              layout="inline"
            >
              <label className="settings-data-page__toggle">
                <input
                  type="checkbox"
                  checked={
                    draft.prohibitedMaterialBlocking
                  }
                  onChange={(event) =>
                    updateDraft(
                      "prohibitedMaterialBlocking",
                      event.target.checked,
                    )
                  }
                />

                <span aria-hidden="true" />

                <strong>
                  {draft.prohibitedMaterialBlocking
                    ? "Enforced"
                    : "Disabled"}
                </strong>
              </label>
            </SettingsField>


            <SettingsField
              label="Default classification"
              description="Classification assigned when no explicit schema or handling rule provides one."
            >
              <select
                value={
                  draft.defaultClassification
                }
                onChange={(event) =>
                  updateDraft(
                    "defaultClassification",
                    event.target
                      .value as DataClassification,
                  )
                }
              >
                {CLASSIFICATION_OPTIONS.map(
                  (option) => (
                    <option
                      key={option.value}
                      value={option.value}
                    >
                      {option.label}
                    </option>
                  ),
                )}
              </select>
            </SettingsField>


            <SettingsField
              label="Unknown-field treatment"
              description="Default treatment applied when a field cannot be confidently classified."
            >
              <select
                value={
                  draft.unknownFieldTreatment
                }
                onChange={(event) =>
                  updateDraft(
                    "unknownFieldTreatment",
                    event.target
                      .value as DataTreatment,
                  )
                }
              >
                {TREATMENT_OPTIONS.map(
                  (option) => (
                    <option
                      key={option.value}
                      value={option.value}
                    >
                      {option.label}
                    </option>
                  ),
                )}
              </select>
            </SettingsField>


            <SettingsField
              label="Effective behavior"
              description="Indicates when newly saved defaults should become effective."
            >
              <select
                value={
                  draft.effect
                }
                onChange={(event) =>
                  updateDraft(
                    "effect",
                    event.target
                      .value as DataPolicyEffect,
                  )
                }
              >
                {EFFECT_OPTIONS.map(
                  (option) => (
                    <option
                      key={option.value}
                      value={option.value}
                    >
                      {option.label}
                    </option>
                  ),
                )}
              </select>
            </SettingsField>
          </div>
        </SettingsSection>
      </ContentSection>


      {/* =================================================
          Redaction
          ================================================= */}

      <ContentSection>
        <SettingsSection
          title="Redaction Boundaries"
          description="Define when sensitive fields must be redacted before reaching storage, logs, or export recipients."
          icon={
            <EyeOff
              size={16}
              strokeWidth={1.8}
            />
          }
          tone="warning"
        >
          <div className="settings-data-page__toggles">
            <SettingsField
              label="Before persistence"
              description="Apply required redaction before records reach primary or secondary storage."
              layout="inline"
            >
              <label className="settings-data-page__toggle">
                <input
                  type="checkbox"
                  checked={
                    draft.redactBeforePersistence
                  }
                  onChange={(event) =>
                    updateDraft(
                      "redactBeforePersistence",
                      event.target.checked,
                    )
                  }
                />

                <span aria-hidden="true" />

                <strong>
                  {draft.redactBeforePersistence
                    ? "Enabled"
                    : "Disabled"}
                </strong>
              </label>
            </SettingsField>


            <SettingsField
              label="Before logging"
              description="Apply redaction before structured logs, traces, and diagnostic events are emitted."
              layout="inline"
            >
              <label className="settings-data-page__toggle">
                <input
                  type="checkbox"
                  checked={
                    draft.redactBeforeLogging
                  }
                  onChange={(event) =>
                    updateDraft(
                      "redactBeforeLogging",
                      event.target.checked,
                    )
                  }
                />

                <span aria-hidden="true" />

                <strong>
                  {draft.redactBeforeLogging
                    ? "Enabled"
                    : "Disabled"}
                </strong>
              </label>
            </SettingsField>


            <SettingsField
              label="Before export"
              description="Apply current export redaction policy before data leaves the console boundary."
              layout="inline"
            >
              <label className="settings-data-page__toggle">
                <input
                  type="checkbox"
                  checked={
                    draft.redactBeforeExport
                  }
                  onChange={(event) =>
                    updateDraft(
                      "redactBeforeExport",
                      event.target.checked,
                    )
                  }
                />

                <span aria-hidden="true" />

                <strong>
                  {draft.redactBeforeExport
                    ? "Enabled"
                    : "Disabled"}
                </strong>
              </label>
            </SettingsField>
          </div>
        </SettingsSection>
      </ContentSection>


      {/* =================================================
          Indexing
          ================================================= */}

      <ContentSection>
        <SettingsSection
          title="Indexing"
          description="Control which classifications may enter search indexes and derived query stores."
          icon={
            <Search
              size={16}
              strokeWidth={1.8}
            />
          }
        >
          <div className="settings-fields">
            <SettingsField
              label="Default indexing mode"
            >
              <select
                value={
                  draft.indexingMode
                }
                onChange={(event) =>
                  updateDraft(
                    "indexingMode",
                    event.target
                      .value as DefaultIndexingMode,
                  )
                }
              >
                {INDEXING_OPTIONS.map(
                  (option) => (
                    <option
                      key={option.value}
                      value={option.value}
                    >
                      {option.label}
                    </option>
                  ),
                )}
              </select>
            </SettingsField>


            <SettingsField
              label="Index confidential data"
              layout="inline"
            >
              <label className="settings-data-page__toggle">
                <input
                  type="checkbox"
                  checked={
                    draft.indexConfidentialData
                  }
                  onChange={(event) =>
                    updateDraft(
                      "indexConfidentialData",
                      event.target.checked,
                    )
                  }
                />

                <span aria-hidden="true" />

                <strong>
                  {draft.indexConfidentialData
                    ? "Allowed"
                    : "Excluded"}
                </strong>
              </label>
            </SettingsField>


            <SettingsField
              label="Index restricted data"
              description="Restricted data should normally remain excluded unless an authoritative policy explicitly permits indexing."
              layout="inline"
            >
              <label className="settings-data-page__toggle">
                <input
                  type="checkbox"
                  checked={
                    draft.indexRestrictedData
                  }
                  onChange={(event) =>
                    updateDraft(
                      "indexRestrictedData",
                      event.target.checked,
                    )
                  }
                />

                <span aria-hidden="true" />

                <strong>
                  {draft.indexRestrictedData
                    ? "Allowed"
                    : "Excluded"}
                </strong>
              </label>
            </SettingsField>
          </div>
        </SettingsSection>
      </ContentSection>


      {/* =================================================
          Retention
          ================================================= */}

      <ContentSection>
        <SettingsSection
          title="Retention and Archive Defaults"
          description="Defaults for policy-controlled data when no more-specific retention configuration applies."
          icon={
            <Archive
              size={16}
              strokeWidth={1.8}
            />
          }
          warning="Changing retention defaults should not silently shorten legal holds, immutable evidence periods, regulatory retention, or active investigation requirements."
        >
          <div className="settings-fields">
            <SettingsField
              label="Default retention"
              description="Days before eligible data reaches its configured disposition point."
              error={
                errors.retention
              }
            >
              <input
                type="number"
                min={1}
                max={3650}
                value={
                  draft.defaultRetentionDays
                }
                onChange={(event) =>
                  updateDraft(
                    "defaultRetentionDays",
                    Number(
                      event.target.value,
                    ),
                  )
                }
              />
            </SettingsField>


            <SettingsField
              label="Archive after"
              description="Days before eligible records move to archive storage. Use 0 to disable automatic archive movement."
              error={
                errors.archive
              }
            >
              <input
                type="number"
                min={0}
                max={
                  draft.defaultRetentionDays
                }
                value={
                  draft.archiveAfterDays
                }
                onChange={(event) =>
                  updateDraft(
                    "archiveAfterDays",
                    Number(
                      event.target.value,
                    ),
                  )
                }
              />
            </SettingsField>
          </div>
        </SettingsSection>
      </ContentSection>


      {/* =================================================
          Export Defaults
          ================================================= */}

      <ContentSection>
        <SettingsSection
          title="Export Defaults"
          description="Set fallback export availability, authorization, limits, expiration, and audit-manifest behavior."
          icon={
            <Download
              size={16}
              strokeWidth={1.8}
            />
          }
          tone="warning"
        >
          <div className="settings-fields settings-fields--three">
            <SettingsField
              label="Export policy"
            >
              <select
                value={
                  draft.exportPolicy
                }
                onChange={(event) =>
                  updateDraft(
                    "exportPolicy",
                    event.target
                      .value as DefaultExportPolicy,
                  )
                }
              >
                {EXPORT_POLICY_OPTIONS.map(
                  (option) => (
                    <option
                      key={option.value}
                      value={option.value}
                    >
                      {option.label}
                    </option>
                  ),
                )}
              </select>
            </SettingsField>


            <SettingsField
              label="Expiration"
              description="Hours before generated export artifacts expire."
              error={
                errors.exportExpiration
              }
            >
              <input
                type="number"
                min={1}
                max={720}
                disabled={
                  draft.exportPolicy ===
                  "disabled"
                }
                value={
                  draft.exportExpirationHours
                }
                onChange={(event) =>
                  updateDraft(
                    "exportExpirationHours",
                    Number(
                      event.target.value,
                    ),
                  )
                }
              />
            </SettingsField>


            <SettingsField
              label="Maximum rows"
              error={
                errors.maximumRows
              }
            >
              <input
                type="number"
                min={1}
                max={10_000_000}
                disabled={
                  draft.exportPolicy ===
                  "disabled"
                }
                value={
                  draft.maximumExportRows
                }
                onChange={(event) =>
                  updateDraft(
                    "maximumExportRows",
                    Number(
                      event.target.value,
                    ),
                  )
                }
              />
            </SettingsField>


            <SettingsField
              label="Maximum size"
              description="Maximum generated artifact size in megabytes."
              error={
                errors.maximumSize
              }
            >
              <input
                type="number"
                min={1}
                max={10_240}
                disabled={
                  draft.exportPolicy ===
                  "disabled"
                }
                value={
                  draft.maximumExportSizeMb
                }
                onChange={(event) =>
                  updateDraft(
                    "maximumExportSizeMb",
                    Number(
                      event.target.value,
                    ),
                  )
                }
              />
            </SettingsField>


            <SettingsField
              label="Reason required"
              layout="inline"
            >
              <label className="settings-data-page__toggle">
                <input
                  type="checkbox"
                  checked={
                    draft.exportReasonRequired
                  }
                  disabled={
                    draft.exportPolicy ===
                    "disabled"
                  }
                  onChange={(event) =>
                    updateDraft(
                      "exportReasonRequired",
                      event.target.checked,
                    )
                  }
                />

                <span aria-hidden="true" />

                <strong>
                  {draft.exportReasonRequired
                    ? "Required"
                    : "Optional"}
                </strong>
              </label>
            </SettingsField>


            <SettingsField
              label="Approval required"
              layout="inline"
            >
              <label className="settings-data-page__toggle">
                <input
                  type="checkbox"
                  checked={
                    draft.exportApprovalRequired
                  }
                  disabled={
                    draft.exportPolicy ===
                    "disabled"
                  }
                  onChange={(event) =>
                    updateDraft(
                      "exportApprovalRequired",
                      event.target.checked,
                    )
                  }
                />

                <span aria-hidden="true" />

                <strong>
                  {draft.exportApprovalRequired
                    ? "Required"
                    : "Not required"}
                </strong>
              </label>
            </SettingsField>


            <SettingsField
              label="Audit manifest"
              description="Include a non-secret manifest identifying export policy, actor, time, filters, and correlation ID."
              layout="inline"
            >
              <label className="settings-data-page__toggle">
                <input
                  type="checkbox"
                  checked={
                    draft.includeAuditManifest
                  }
                  disabled={
                    draft.exportPolicy ===
                    "disabled"
                  }
                  onChange={(event) =>
                    updateDraft(
                      "includeAuditManifest",
                      event.target.checked,
                    )
                  }
                />

                <span aria-hidden="true" />

                <strong>
                  {draft.includeAuditManifest
                    ? "Included"
                    : "Excluded"}
                </strong>
              </label>
            </SettingsField>
          </div>
        </SettingsSection>
      </ContentSection>


      {/* =================================================
          Data Handling Panel
          ================================================= */}

      <ContentSection>
        <SettingsSection
          title="Effective Data Policy"
          description="Inspect ordered handling rules, prohibited material, storage and indexing locations, and current export-control posture."
          icon={
            <ShieldCheck
              size={16}
              strokeWidth={1.8}
            />
          }
        >
          <DataHandlingPanel
            data={
              handling
            }
            onRuleSelect={
              setSelectedRule
            }
            onRuleToggle={
              handleRuleToggle
            }
            onRuleMove={
              handleRuleMove
            }
            onCreateRule={
              handleCreateRule
            }
            onStorageSelect={
              setSelectedStorage
            }
            onExportControlSelect={
              setSelectedExport
            }
          />
        </SettingsSection>
      </ContentSection>


      {/* =================================================
          Rule Detail
          ================================================= */}

      <DetailDrawer
        open={
          selectedRule !== null
        }
        title={
          selectedRule?.name ??
          "Data Rule"
        }
        description={
          selectedRule?.description
        }
        eyebrow={
          selectedRule
            ? `Data handling rule · ${selectedRule.id}`
            : "Data Handling Rule"
        }
        status={
          selectedRule ? (
            <StatusBadge
              status={
                selectedRule.status ??
                dataRuleStateStatus(
                  selectedRule.state,
                )
              }
              label={
                dataRuleStateLabel(
                  selectedRule.state,
                )
              }
              size="sm"
              showDot
            />
          ) : undefined
        }
        size="lg"
        onClose={() =>
          setSelectedRule(null)
        }
      >
        {selectedRule && (
          <div className="settings-data-page__detail">

            <div className="settings-data-page__detail-summary">
              <div>
                <span>
                  Classification
                </span>

                <StatusBadge
                  status={
                    dataClassificationStatus(
                      selectedRule.classification,
                    )
                  }
                  label={
                    dataClassificationLabel(
                      selectedRule.classification,
                    )
                  }
                  size="sm"
                />
              </div>

              <div>
                <span>
                  Treatment
                </span>

                <StatusBadge
                  status={
                    dataTreatmentStatus(
                      selectedRule.treatment,
                    )
                  }
                  label={
                    dataTreatmentLabel(
                      selectedRule.treatment,
                    )
                  }
                  size="sm"
                />
              </div>

              <div>
                <span>
                  Priority
                </span>

                <strong>
                  {selectedRule.priority}
                </strong>
              </div>
            </div>


            <div className="detail-drawer__section">
              <h3 className="detail-drawer__section-title">
                Matching
              </h3>

              <div className="detail-drawer__field">
                <span className="detail-drawer__field-label">
                  Field Pattern
                </span>

                <span className="detail-drawer__field-value monospace">
                  {selectedRule.fieldPattern ??
                    "--"}
                </span>
              </div>

              <div className="detail-drawer__field">
                <span className="detail-drawer__field-label">
                  Data Type
                </span>

                <span className="detail-drawer__field-value">
                  {selectedRule.dataType ??
                    "--"}
                </span>
              </div>

              <div className="detail-drawer__field">
                <span className="detail-drawer__field-label">
                  Detector
                </span>

                <span className="detail-drawer__field-value">
                  {selectedRule.detectorType ??
                    "--"}
                </span>
              </div>
            </div>


            <div className="detail-drawer__section">
              <h3 className="detail-drawer__section-title">
                Scopes
              </h3>

              <div className="settings-data-page__chips">
                {selectedRule.scopes.map(
                  (scope) => (
                    <span
                      key={`${selectedRule.id}:${scope}`}
                    >
                      {dataScopeLabel(
                        scope,
                      )}
                    </span>
                  ),
                )}
              </div>
            </div>


            <div className="settings-data-page__detail-grid">
              <div>
                <span>
                  Matches 24h
                </span>

                <strong>
                  {displayNumber(
                    selectedRule.matchCount24h,
                  )}
                </strong>
              </div>

              <div>
                <span>
                  Blocked 24h
                </span>

                <strong>
                  {displayNumber(
                    selectedRule.blockedCount24h,
                  )}
                </strong>
              </div>

              <div>
                <span>
                  Effect
                </span>

                <strong>
                  {dataEffectLabel(
                    selectedRule.effect,
                  )}
                </strong>
              </div>

              <div>
                <span>
                  Updated
                </span>

                <strong>
                  {formatTimestamp(
                    selectedRule.updatedAt,
                  )}
                </strong>
              </div>
            </div>


            <div className="settings-data-page__boundary">
              <ShieldCheck
                size={16}
                strokeWidth={1.8}
                aria-hidden="true"
              />

              <div>
                <strong>
                  Rule metadata must not contain matched values
                </strong>

                <span>
                  This drawer may show detector, pattern, classification, treatment, scopes, version, and aggregate counts. It must never include raw matched passwords, tokens, keys, credentials, recovery material, or regulated field values.
                </span>
              </div>
            </div>

          </div>
        )}
      </DetailDrawer>


      {/* =================================================
          Storage Detail
          ================================================= */}

      <DetailDrawer
        open={
          selectedStorage !== null
        }
        title={
          selectedStorage?.name ??
          "Data Location"
        }
        description={
          selectedStorage
            ? dataLocationTypeLabel(
                selectedStorage.type,
              )
            : undefined
        }
        eyebrow={
          selectedStorage
            ? `Data location · ${selectedStorage.id}`
            : "Data Location"
        }
        status={
          selectedStorage ? (
            <StatusBadge
              status={
                selectedStorage.status ??
                dataLocationStateStatus(
                  selectedStorage.state,
                )
              }
              label={
                dataLocationStateLabel(
                  selectedStorage.state,
                )
              }
              size="sm"
              showDot
            />
          ) : undefined
        }
        size="md"
        onClose={() =>
          setSelectedStorage(null)
        }
      >
        {selectedStorage && (
          <div className="settings-data-page__detail">

            <div className="detail-drawer__section">
              <h3 className="detail-drawer__section-title">
                Location
              </h3>

              <div className="detail-drawer__field">
                <span className="detail-drawer__field-label">
                  Provider
                </span>

                <span className="detail-drawer__field-value">
                  {selectedStorage.provider ??
                    "--"}
                </span>
              </div>

              <div className="detail-drawer__field">
                <span className="detail-drawer__field-label">
                  Region
                </span>

                <span className="detail-drawer__field-value">
                  {selectedStorage.region ??
                    "--"}
                </span>
              </div>

              <div className="detail-drawer__field">
                <span className="detail-drawer__field-label">
                  Jurisdiction
                </span>

                <span className="detail-drawer__field-value">
                  {selectedStorage.jurisdiction ??
                    "--"}
                </span>
              </div>

              <div className="detail-drawer__field">
                <span className="detail-drawer__field-label">
                  Retention
                </span>

                <span className="detail-drawer__field-value monospace">
                  {selectedStorage.retentionDays ===
                    undefined ||
                  selectedStorage.retentionDays ===
                    null
                    ? "--"
                    : `${selectedStorage.retentionDays}d`}
                </span>
              </div>

              <div className="detail-drawer__field">
                <span className="detail-drawer__field-label">
                  Last Verified
                </span>

                <span className="detail-drawer__field-value monospace">
                  {formatTimestamp(
                    selectedStorage.lastVerifiedAt,
                  )}
                </span>
              </div>
            </div>


            <div className="settings-data-page__detail-grid">
              <div>
                <span>
                  Encrypted
                </span>

                <strong>
                  {booleanLabel(
                    selectedStorage.encryptedAtRest,
                  )}
                </strong>
              </div>

              <div>
                <span>
                  Customer Key
                </span>

                <strong>
                  {booleanLabel(
                    selectedStorage.customerManagedKey,
                  )}
                </strong>
              </div>

              <div>
                <span>
                  Indexed
                </span>

                <strong>
                  {booleanLabel(
                    selectedStorage.indexed,
                  )}
                </strong>
              </div>

              <div>
                <span>
                  Immutable
                </span>

                <strong>
                  {booleanLabel(
                    selectedStorage.immutable,
                  )}
                </strong>
              </div>
            </div>


            <div className="settings-data-page__boundary">
              <Database
                size={16}
                strokeWidth={1.8}
                aria-hidden="true"
              />

              <div>
                <strong>
                  Displayed location state is operational metadata
                </strong>

                <span>
                  Current encryption, key, retention, immutability, residency, and accessibility controls must be verified by authoritative storage and policy services.
                </span>
              </div>
            </div>

          </div>
        )}
      </DetailDrawer>


      {/* =================================================
          Export Detail
          ================================================= */}

      <DetailDrawer
        open={
          selectedExport !== null
        }
        title="Export Controls"
        description="Current authoritative export policy metadata."
        eyebrow="Data Export"
        status={
          selectedExport ? (
            <StatusBadge
              status={
                selectedExport.enabled
                  ? "healthy"
                  : "unknown"
              }
              label={
                selectedExport.enabled
                  ? "Enabled"
                  : "Disabled"
              }
              size="sm"
              showDot
            />
          ) : undefined
        }
        size="md"
        onClose={() =>
          setSelectedExport(null)
        }
      >
        {selectedExport && (
          <div className="settings-data-page__detail">
            <div className="settings-data-page__detail-grid">
              <div>
                <span>
                  Maximum Rows
                </span>

                <strong>
                  {displayNumber(
                    selectedExport.maximumRows,
                  )}
                </strong>
              </div>

              <div>
                <span>
                  Maximum Size
                </span>

                <strong>
                  {selectedExport.maximumSizeMb ===
                    undefined ||
                  selectedExport.maximumSizeMb ===
                    null
                    ? "--"
                    : `${selectedExport.maximumSizeMb} MB`}
                </strong>
              </div>

              <div>
                <span>
                  Expiration
                </span>

                <strong>
                  {selectedExport.expirationHours ===
                    undefined ||
                  selectedExport.expirationHours ===
                    null
                    ? "--"
                    : `${selectedExport.expirationHours}h`}
                </strong>
              </div>

              <div>
                <span>
                  Approval
                </span>

                <strong>
                  {booleanLabel(
                    selectedExport.requireApproval,
                  )}
                </strong>
              </div>
            </div>


            <div className="detail-drawer__section">
              <h3 className="detail-drawer__section-title">
                Formats
              </h3>

              <div className="settings-data-page__chips">
                {selectedExport.allowedFormats?.length
                  ? selectedExport.allowedFormats.map(
                      (format) => (
                        <span
                          key={format}
                        >
                          {format.toUpperCase()}
                        </span>
                      ),
                    )
                  : (
                    <span>
                      No formats recorded
                    </span>
                  )}
              </div>
            </div>


            <div className="settings-data-page__boundary">
              <Download
                size={16}
                strokeWidth={1.8}
                aria-hidden="true"
              />

              <div>
                <strong>
                  Export authorization is evaluated at request time
                </strong>

                <span>
                  The current operator, reason, approval, requested fields, filters, classification, destination, size limits, redaction policy, expiration, and audit requirements must be validated before generating an export.
                </span>
              </div>
            </div>
          </div>
        )}
      </DetailDrawer>


      {/* =================================================
          Save
          ================================================= */}

      <SettingsSaveBar
        dirty={dirty}
        saving={saving}
        saved={saved}
        error={
          hasErrors
            ? "Resolve data-policy validation errors before saving."
            : saveError
        }
        conflict={conflict}
        conflictMessage="Data-policy defaults changed after this page loaded. Reload the authoritative configuration before saving."
        version={
          authoritativeDefaults.version
        }
        disabled={
          hasErrors
        }
        onDiscard={
          handleDiscard
        }
        onSave={
          handleSave
        }
        saveLabel="Save data defaults"
        message={
          dirty
            ? "Ingestion, classification, redaction, indexing, retention, archive, and export defaults will be validated and persisted as one version."
            : undefined
        }
      />


      <div
        className="settings-save-bar-spacer"
        aria-hidden="true"
      />

    </ContentArea>
  );
}


export default SettingsDataPage;
