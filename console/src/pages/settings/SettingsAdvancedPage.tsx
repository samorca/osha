import {
  Beaker,
  Braces,
  Bug,
  Clock3,
  Cpu,
  Gauge,
  RefreshCw,
  ScanSearch,
  ServerCog,
  TerminalSquare,
  Timer,
  Wrench,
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

import PageHeader from "@/components/layout/PageHeader";

import Button from "@/components/ui/Button";

import Card, {
  CardContent,
  CardHeader,
} from "@/components/ui/Card";

import StatusBadge from "@/components/ui/StatusBadge";

import SettingsChangeNotice from "@/features/settings/components/SettingsChangeNotice";
import SettingsDangerZone from "@/features/settings/components/SettingsDangerZone";
import SettingsField from "@/features/settings/components/SettingsField";
import SettingsNavigation from "@/features/settings/components/SettingsNavigation";
import SettingsSaveBar from "@/features/settings/components/SettingsSaveBar";
import SettingsSection from "@/features/settings/components/SettingsSection";

import "./SettingsAdvancedPage.css";


/* =========================================================
   OSHA Console
   Advanced Settings
   ========================================================= */

type DiagnosticLogLevel =
  | "error"
  | "warn"
  | "info"
  | "debug";


type ScanPriority =
  | "low"
  | "normal"
  | "high";


type EvaluationFailureMode =
  | "fail-closed"
  | "fail-open"
  | "record-only";


interface AdvancedSettings {
  version: number;

  /*
   * Experimental capabilities
   */
  experimentalFeatures: boolean;

  previewIntegrations: boolean;

  experimentalModels: boolean;

  verboseDiagnostics: boolean;

  /*
   * Scanning
   */
  scanConcurrency: number;

  scanTimeoutSeconds: number;

  scanPriority: ScanPriority;

  maximumScanRetries: number;

  scanRetryDelaySeconds: number;

  /*
   * Evaluation
   */
  evaluationConcurrency: number;

  evaluationTimeoutSeconds: number;

  evaluationFailureMode:
    EvaluationFailureMode;

  maximumEvaluationRetries: number;

  /*
   * Background jobs
   */
  workerConcurrency: number;

  workerShutdownGraceSeconds: number;

  jobLeaseSeconds: number;

  maximumJobAttempts: number;

  failedJobRetentionDays: number;

  /*
   * Diagnostics
   */
  diagnosticLogLevel:
    DiagnosticLogLevel;

  diagnosticSamplingRate: number;

  diagnosticRetentionDays: number;

  includeCorrelationMetadata:
    boolean;

  collectPerformanceDiagnostics:
    boolean;

  /*
   * Maintenance
   */
  maintenanceMode: boolean;

  allowBackgroundProcessingDuringMaintenance:
    boolean;
}


/* =========================================================
   Authoritative Placeholder
   ========================================================= */

const ADVANCED_SETTINGS:
  AdvancedSettings = {
  version: 1,

  experimentalFeatures:
    false,

  previewIntegrations:
    false,

  experimentalModels:
    false,

  verboseDiagnostics:
    false,

  scanConcurrency:
    10,

  scanTimeoutSeconds:
    300,

  scanPriority:
    "normal",

  maximumScanRetries:
    3,

  scanRetryDelaySeconds:
    30,

  evaluationConcurrency:
    10,

  evaluationTimeoutSeconds:
    60,

  evaluationFailureMode:
    "fail-closed",

  maximumEvaluationRetries:
    2,

  workerConcurrency:
    10,

  workerShutdownGraceSeconds:
    30,

  jobLeaseSeconds:
    120,

  maximumJobAttempts:
    5,

  failedJobRetentionDays:
    30,

  diagnosticLogLevel:
    "info",

  diagnosticSamplingRate:
    0.1,

  diagnosticRetentionDays:
    14,

  includeCorrelationMetadata:
    true,

  collectPerformanceDiagnostics:
    true,

  maintenanceMode:
    false,

  allowBackgroundProcessingDuringMaintenance:
    false,
};


/* =========================================================
   Bounds
   ========================================================= */

const LIMITS = {
  scanConcurrency: {
    min: 1,
    max: 100,
  },

  scanTimeoutSeconds: {
    min: 10,
    max: 3600,
  },

  scanRetries: {
    min: 0,
    max: 20,
  },

  scanRetryDelaySeconds: {
    min: 1,
    max: 3600,
  },

  evaluationConcurrency: {
    min: 1,
    max: 100,
  },

  evaluationTimeoutSeconds: {
    min: 5,
    max: 600,
  },

  evaluationRetries: {
    min: 0,
    max: 20,
  },

  workerConcurrency: {
    min: 1,
    max: 200,
  },

  workerShutdownGraceSeconds: {
    min: 5,
    max: 600,
  },

  jobLeaseSeconds: {
    min: 30,
    max: 3600,
  },

  maximumJobAttempts: {
    min: 1,
    max: 100,
  },

  failedJobRetentionDays: {
    min: 1,
    max: 365,
  },

  diagnosticSamplingRate: {
    min: 0,
    max: 1,
  },

  diagnosticRetentionDays: {
    min: 1,
    max: 90,
  },
} as const;


/* =========================================================
   Helpers
   ========================================================= */

function settingsEqual(
  left: AdvancedSettings,
  right: AdvancedSettings,
): boolean {
  return (
    JSON.stringify(left) ===
    JSON.stringify(right)
  );
}


function within(
  value: number,
  min: number,
  max: number,
): boolean {
  return (
    Number.isFinite(value) &&
    value >= min &&
    value <= max
  );
}


function percentLabel(
  value: number,
): string {
  if (!Number.isFinite(value)) {
    return "--";
  }

  return new Intl.NumberFormat(
    undefined,
    {
      style: "percent",
      maximumFractionDigits: 1,
    },
  ).format(value);
}


function scanPriorityLabel(
  value: ScanPriority,
): string {
  switch (value) {
    case "low":
      return "Low";

    case "normal":
      return "Normal";

    case "high":
      return "High";
  }
}


function failureModeLabel(
  value: EvaluationFailureMode,
): string {
  switch (value) {
    case "fail-closed":
      return "Fail Closed";

    case "fail-open":
      return "Fail Open";

    case "record-only":
      return "Record Only";
  }
}


function logLevelLabel(
  value: DiagnosticLogLevel,
): string {
  switch (value) {
    case "error":
      return "Error";

    case "warn":
      return "Warning";

    case "info":
      return "Information";

    case "debug":
      return "Debug";
  }
}


/* =========================================================
   SettingsAdvancedPage
   ========================================================= */

export function SettingsAdvancedPage() {
  const [
    authoritativeSettings,
    setAuthoritativeSettings,
  ] = useState<AdvancedSettings>(
    ADVANCED_SETTINGS,
  );

  const [
    draft,
    setDraft,
  ] = useState<AdvancedSettings>(
    ADVANCED_SETTINGS,
  );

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

  const [
    resetting,
    setResetting,
  ] = useState(false);

  const [
    resetError,
    setResetError,
  ] = useState<
    string | null
  >(null);


  /* =======================================================
     Validation
     ======================================================= */

  const errors =
    useMemo(() => {
      return {
        scanConcurrency:
          !within(
            draft.scanConcurrency,
            LIMITS.scanConcurrency.min,
            LIMITS.scanConcurrency.max,
          )
            ? `Scan concurrency must be between ${LIMITS.scanConcurrency.min} and ${LIMITS.scanConcurrency.max}.`
            : undefined,

        scanTimeout:
          !within(
            draft.scanTimeoutSeconds,
            LIMITS.scanTimeoutSeconds.min,
            LIMITS.scanTimeoutSeconds.max,
          )
            ? `Scan timeout must be between ${LIMITS.scanTimeoutSeconds.min} and ${LIMITS.scanTimeoutSeconds.max} seconds.`
            : undefined,

        scanRetries:
          !within(
            draft.maximumScanRetries,
            LIMITS.scanRetries.min,
            LIMITS.scanRetries.max,
          )
            ? `Scan retries must be between ${LIMITS.scanRetries.min} and ${LIMITS.scanRetries.max}.`
            : undefined,

        scanRetryDelay:
          !within(
            draft.scanRetryDelaySeconds,
            LIMITS.scanRetryDelaySeconds.min,
            LIMITS.scanRetryDelaySeconds.max,
          )
            ? `Scan retry delay must be between ${LIMITS.scanRetryDelaySeconds.min} and ${LIMITS.scanRetryDelaySeconds.max} seconds.`
            : undefined,

        evaluationConcurrency:
          !within(
            draft.evaluationConcurrency,
            LIMITS.evaluationConcurrency.min,
            LIMITS.evaluationConcurrency.max,
          )
            ? `Evaluation concurrency must be between ${LIMITS.evaluationConcurrency.min} and ${LIMITS.evaluationConcurrency.max}.`
            : undefined,

        evaluationTimeout:
          !within(
            draft.evaluationTimeoutSeconds,
            LIMITS.evaluationTimeoutSeconds.min,
            LIMITS.evaluationTimeoutSeconds.max,
          )
            ? `Evaluation timeout must be between ${LIMITS.evaluationTimeoutSeconds.min} and ${LIMITS.evaluationTimeoutSeconds.max} seconds.`
            : undefined,

        evaluationRetries:
          !within(
            draft.maximumEvaluationRetries,
            LIMITS.evaluationRetries.min,
            LIMITS.evaluationRetries.max,
          )
            ? `Evaluation retries must be between ${LIMITS.evaluationRetries.min} and ${LIMITS.evaluationRetries.max}.`
            : undefined,

        workerConcurrency:
          !within(
            draft.workerConcurrency,
            LIMITS.workerConcurrency.min,
            LIMITS.workerConcurrency.max,
          )
            ? `Worker concurrency must be between ${LIMITS.workerConcurrency.min} and ${LIMITS.workerConcurrency.max}.`
            : undefined,

        workerGrace:
          !within(
            draft.workerShutdownGraceSeconds,
            LIMITS.workerShutdownGraceSeconds.min,
            LIMITS.workerShutdownGraceSeconds.max,
          )
            ? `Shutdown grace must be between ${LIMITS.workerShutdownGraceSeconds.min} and ${LIMITS.workerShutdownGraceSeconds.max} seconds.`
            : undefined,

        jobLease:
          !within(
            draft.jobLeaseSeconds,
            LIMITS.jobLeaseSeconds.min,
            LIMITS.jobLeaseSeconds.max,
          )
            ? `Job lease must be between ${LIMITS.jobLeaseSeconds.min} and ${LIMITS.jobLeaseSeconds.max} seconds.`
            : undefined,

        jobAttempts:
          !within(
            draft.maximumJobAttempts,
            LIMITS.maximumJobAttempts.min,
            LIMITS.maximumJobAttempts.max,
          )
            ? `Maximum job attempts must be between ${LIMITS.maximumJobAttempts.min} and ${LIMITS.maximumJobAttempts.max}.`
            : undefined,

        failedJobRetention:
          !within(
            draft.failedJobRetentionDays,
            LIMITS.failedJobRetentionDays.min,
            LIMITS.failedJobRetentionDays.max,
          )
            ? `Failed-job retention must be between ${LIMITS.failedJobRetentionDays.min} and ${LIMITS.failedJobRetentionDays.max} days.`
            : undefined,

        sampling:
          !within(
            draft.diagnosticSamplingRate,
            LIMITS.diagnosticSamplingRate.min,
            LIMITS.diagnosticSamplingRate.max,
          )
            ? "Diagnostic sampling must be between 0 and 1."
            : undefined,

        diagnosticRetention:
          !within(
            draft.diagnosticRetentionDays,
            LIMITS.diagnosticRetentionDays.min,
            LIMITS.diagnosticRetentionDays.max,
          )
            ? `Diagnostic retention must be between ${LIMITS.diagnosticRetentionDays.min} and ${LIMITS.diagnosticRetentionDays.max} days.`
            : undefined,
      };
    }, [draft]);


  const hasErrors =
    Object.values(
      errors,
    ).some(Boolean);


  const dirty =
    !settingsEqual(
      draft,
      authoritativeSettings,
    );


  /* =======================================================
     Restart Detection
     ======================================================= */

  const restartRequired =
    useMemo(() => {
      return (
        draft.scanConcurrency !==
          authoritativeSettings.scanConcurrency ||
        draft.evaluationConcurrency !==
          authoritativeSettings.evaluationConcurrency ||
        draft.workerConcurrency !==
          authoritativeSettings.workerConcurrency ||
        draft.workerShutdownGraceSeconds !==
          authoritativeSettings.workerShutdownGraceSeconds ||
        draft.jobLeaseSeconds !==
          authoritativeSettings.jobLeaseSeconds ||
        draft.verboseDiagnostics !==
          authoritativeSettings.verboseDiagnostics
      );
    }, [
      draft,
      authoritativeSettings,
    ]);


  const highRiskConfiguration =
    draft.evaluationFailureMode ===
      "fail-open" ||
    draft.maintenanceMode ||
    draft.verboseDiagnostics ||
    draft.experimentalFeatures;


  /* =======================================================
     Draft
     ======================================================= */

  function beginEdit() {
    setSaved(false);
    setSaveError(null);
    setConflict(false);
  }


  function updateDraft<
    Key extends keyof AdvancedSettings,
  >(
    key: Key,
    value: AdvancedSettings[Key],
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
     Save / Discard
     ======================================================= */

  function handleDiscard() {
    setDraft(
      authoritativeSettings,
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
       * PUT /api/settings/advanced
       * If-Match: authoritativeSettings.version
       *
       * Server responsibilities:
       *
       * - authenticate operator
       * - enforce settings.advanced:write
       * - validate every numeric bound
       * - enforce server-owned safety limits
       * - require stronger authorization for dangerous flags
       * - reject stale versions
       * - persist transactionally
       * - identify restart-required changes
       * - emit a redacted administrative audit event
       * - return normalized authoritative configuration
       */
      await Promise.resolve();


      const next:
        AdvancedSettings = {
        ...draft,

        version:
          authoritativeSettings.version +
          1,
      };


      setAuthoritativeSettings(
        next,
      );

      setDraft(
        next,
      );

      setSaved(true);
    } catch (error) {
      setSaveError(
        error instanceof Error
          ? error.message
          : "The advanced settings service rejected the update.",
      );
    } finally {
      setSaving(false);
    }
  }


  /* =======================================================
     Reset
     ======================================================= */

  async function handleReset() {
    if (resetting) {
      return;
    }

    setResetting(true);
    setResetError(null);


    try {
      /*
       * Production:
       *
       * POST /api/settings/advanced/reset
       *
       * The reset endpoint should:
       *
       * - require settings.advanced:write
       * - require destructive-operation authorization
       * - resolve server-owned defaults
       * - preserve immutable safety controls
       * - create a new configuration version
       * - identify restart-required changes
       * - emit an administrative audit event
       * - return authoritative reset settings
       */
      await Promise.resolve();


      const reset:
        AdvancedSettings = {
        ...ADVANCED_SETTINGS,

        version:
          authoritativeSettings.version +
          1,
      };


      setAuthoritativeSettings(
        reset,
      );

      setDraft(
        reset,
      );

      setSaved(true);
    } catch (error) {
      setResetError(
        error instanceof Error
          ? error.message
          : "Advanced settings could not be reset.",
      );
    } finally {
      setResetting(false);
    }
  }


  /* =======================================================
     Render
     ======================================================= */

  return (
    <ContentArea
      size="wide"
      className="settings-advanced-page"
    >

      {/* =================================================
          Header
          ================================================= */}

      <PageHeader
        eyebrow="Settings"
        title="Advanced"
        description="Configure experimental capabilities, scan and evaluation execution, background workers, diagnostic collection, maintenance behavior, and other uncommon administrative controls."
        status={
          <div className="settings-advanced-page__header-status">
            <StatusBadge
              status={
                highRiskConfiguration
                  ? "warning"
                  : dirty
                    ? "warning"
                    : "healthy"
              }
              label={
                highRiskConfiguration
                  ? "Advanced controls active"
                  : dirty
                    ? "Unsaved changes"
                    : "Configuration current"
              }
              size="sm"
              showDot
            />

            <span>
              Version{" "}
              {authoritativeSettings.version}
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
              title="Scan Concurrency"
              icon={
                <ScanSearch
                  size={16}
                  strokeWidth={1.8}
                />
              }
            />

            <CardContent>
              <div className="settings-advanced-page__metric">
                <strong>
                  {draft.scanConcurrency}
                </strong>

                <span>
                  Concurrent scan workers
                </span>
              </div>
            </CardContent>
          </Card>


          <Card>
            <CardHeader
              title="Evaluation Concurrency"
              icon={
                <Gauge
                  size={16}
                  strokeWidth={1.8}
                />
              }
            />

            <CardContent>
              <div className="settings-advanced-page__metric">
                <strong>
                  {draft.evaluationConcurrency}
                </strong>

                <span>
                  Concurrent evaluations
                </span>
              </div>
            </CardContent>
          </Card>


          <Card>
            <CardHeader
              title="Worker Concurrency"
              icon={
                <Cpu
                  size={16}
                  strokeWidth={1.8}
                />
              }
            />

            <CardContent>
              <div className="settings-advanced-page__metric">
                <strong>
                  {draft.workerConcurrency}
                </strong>

                <span>
                  Background worker limit
                </span>
              </div>
            </CardContent>
          </Card>


          <Card>
            <CardHeader
              title="Diagnostic Sampling"
              icon={
                <Bug
                  size={16}
                  strokeWidth={1.8}
                />
              }
            />

            <CardContent>
              <div className="settings-advanced-page__metric">
                <strong>
                  {percentLabel(
                    draft.diagnosticSamplingRate,
                  )}
                </strong>

                <span>
                  Diagnostic sample rate
                </span>
              </div>
            </CardContent>
          </Card>
        </ContentGrid>
      </ContentSection>


      {/* =================================================
          Audit Notice
          ================================================= */}

      <ContentSection>
        <SettingsChangeNotice
          kind="audit"
          tone="warning"
          title="Advanced changes require strong administrative controls"
        >
          Changes made here can affect capacity, availability, policy behavior, diagnostics, and background processing. Persisted changes should require the dedicated advanced-settings permission, optimistic concurrency, validation, and administrative audit evidence.
        </SettingsChangeNotice>
      </ContentSection>


      {/* =================================================
          Restart Notice
          ================================================= */}

      {restartRequired && (
        <ContentSection>
          <SettingsChangeNotice
            kind="restart"
            tone="warning"
          >
            One or more draft changes affect worker or runtime configuration. The backend should report which services require restart or rolling replacement after the configuration is saved.
          </SettingsChangeNotice>
        </ContentSection>
      )}


      {/* =================================================
          Experimental
          ================================================= */}

      <ContentSection>
        <SettingsSection
          title="Experimental Capabilities"
          description="Enable preview or experimental functionality that is not part of the normal production configuration path."
          icon={
            <Beaker
              size={16}
              strokeWidth={1.8}
            />
          }
          tone="warning"
          warning={
            draft.experimentalFeatures
              ? "Experimental capabilities may change behavior, data shape, or compatibility without the same stability guarantees as production features."
              : undefined
          }
        >
          <div className="settings-advanced-page__toggles">
            <SettingsField
              label="Experimental features"
              description="Master switch for explicitly marked experimental console capabilities."
              layout="inline"
            >
              <label className="settings-advanced-page__toggle">
                <input
                  type="checkbox"
                  checked={
                    draft.experimentalFeatures
                  }
                  onChange={(event) =>
                    updateDraft(
                      "experimentalFeatures",
                      event.target.checked,
                    )
                  }
                />

                <span aria-hidden="true" />

                <strong>
                  {draft.experimentalFeatures
                    ? "Enabled"
                    : "Disabled"}
                </strong>
              </label>
            </SettingsField>


            <SettingsField
              label="Preview integrations"
              description="Allow catalog entries and connector capabilities marked as preview."
              layout="inline"
            >
              <label className="settings-advanced-page__toggle">
                <input
                  type="checkbox"
                  checked={
                    draft.previewIntegrations
                  }
                  disabled={
                    !draft.experimentalFeatures
                  }
                  onChange={(event) =>
                    updateDraft(
                      "previewIntegrations",
                      event.target.checked,
                    )
                  }
                />

                <span aria-hidden="true" />

                <strong>
                  {draft.previewIntegrations
                    ? "Enabled"
                    : "Disabled"}
                </strong>
              </label>
            </SettingsField>


            <SettingsField
              label="Experimental model features"
              description="Expose model functionality explicitly classified as experimental."
              layout="inline"
            >
              <label className="settings-advanced-page__toggle">
                <input
                  type="checkbox"
                  checked={
                    draft.experimentalModels
                  }
                  disabled={
                    !draft.experimentalFeatures
                  }
                  onChange={(event) =>
                    updateDraft(
                      "experimentalModels",
                      event.target.checked,
                    )
                  }
                />

                <span aria-hidden="true" />

                <strong>
                  {draft.experimentalModels
                    ? "Enabled"
                    : "Disabled"}
                </strong>
              </label>
            </SettingsField>
          </div>
        </SettingsSection>
      </ContentSection>


      {/* =================================================
          Scan Execution
          ================================================= */}

      <ContentSection>
        <SettingsSection
          title="Scan Execution"
          description="Set bounded defaults for scan concurrency, timeout, priority, retry attempts, and retry delay."
          icon={
            <ScanSearch
              size={16}
              strokeWidth={1.8}
            />
          }
          warning="Higher concurrency increases throughput but can also increase CPU, memory, network pressure, provider API consumption, and downstream rate-limit contention."
        >
          <div className="settings-fields settings-fields--three">
            <SettingsField
              label="Concurrency"
              error={
                errors.scanConcurrency
              }
            >
              <input
                type="number"
                min={
                  LIMITS.scanConcurrency.min
                }
                max={
                  LIMITS.scanConcurrency.max
                }
                value={
                  draft.scanConcurrency
                }
                onChange={(event) =>
                  updateDraft(
                    "scanConcurrency",
                    Number(
                      event.target.value,
                    ),
                  )
                }
              />
            </SettingsField>


            <SettingsField
              label="Timeout"
              description="Maximum scan execution time in seconds."
              error={
                errors.scanTimeout
              }
            >
              <input
                type="number"
                min={
                  LIMITS.scanTimeoutSeconds.min
                }
                max={
                  LIMITS.scanTimeoutSeconds.max
                }
                value={
                  draft.scanTimeoutSeconds
                }
                onChange={(event) =>
                  updateDraft(
                    "scanTimeoutSeconds",
                    Number(
                      event.target.value,
                    ),
                  )
                }
              />
            </SettingsField>


            <SettingsField
              label="Priority"
            >
              <select
                value={
                  draft.scanPriority
                }
                onChange={(event) =>
                  updateDraft(
                    "scanPriority",
                    event.target
                      .value as ScanPriority,
                  )
                }
              >
                <option value="low">
                  Low
                </option>

                <option value="normal">
                  Normal
                </option>

                <option value="high">
                  High
                </option>
              </select>
            </SettingsField>


            <SettingsField
              label="Maximum retries"
              error={
                errors.scanRetries
              }
            >
              <input
                type="number"
                min={
                  LIMITS.scanRetries.min
                }
                max={
                  LIMITS.scanRetries.max
                }
                value={
                  draft.maximumScanRetries
                }
                onChange={(event) =>
                  updateDraft(
                    "maximumScanRetries",
                    Number(
                      event.target.value,
                    ),
                  )
                }
              />
            </SettingsField>


            <SettingsField
              label="Retry delay"
              description="Base retry delay in seconds."
              error={
                errors.scanRetryDelay
              }
            >
              <input
                type="number"
                min={
                  LIMITS.scanRetryDelaySeconds.min
                }
                max={
                  LIMITS.scanRetryDelaySeconds.max
                }
                value={
                  draft.scanRetryDelaySeconds
                }
                onChange={(event) =>
                  updateDraft(
                    "scanRetryDelaySeconds",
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
          Evaluation
          ================================================= */}

      <ContentSection>
        <SettingsSection
          title="Evaluation Execution"
          description="Configure bounded evaluation concurrency, timeout, retry behavior, and failure handling."
          icon={
            <Gauge
              size={16}
              strokeWidth={1.8}
            />
          }
          tone={
            draft.evaluationFailureMode ===
              "fail-open"
              ? "critical"
              : "default"
          }
          warning={
            draft.evaluationFailureMode ===
              "fail-open"
              ? "Fail-open behavior can allow an operation to continue when evaluation cannot complete. The enforcement service should permit this mode only for explicitly approved policies and operations."
              : undefined
          }
        >
          <div className="settings-fields settings-fields--three">
            <SettingsField
              label="Concurrency"
              error={
                errors.evaluationConcurrency
              }
            >
              <input
                type="number"
                min={
                  LIMITS.evaluationConcurrency.min
                }
                max={
                  LIMITS.evaluationConcurrency.max
                }
                value={
                  draft.evaluationConcurrency
                }
                onChange={(event) =>
                  updateDraft(
                    "evaluationConcurrency",
                    Number(
                      event.target.value,
                    ),
                  )
                }
              />
            </SettingsField>


            <SettingsField
              label="Timeout"
              description="Maximum evaluation time in seconds."
              error={
                errors.evaluationTimeout
              }
            >
              <input
                type="number"
                min={
                  LIMITS.evaluationTimeoutSeconds.min
                }
                max={
                  LIMITS.evaluationTimeoutSeconds.max
                }
                value={
                  draft.evaluationTimeoutSeconds
                }
                onChange={(event) =>
                  updateDraft(
                    "evaluationTimeoutSeconds",
                    Number(
                      event.target.value,
                    ),
                  )
                }
              />
            </SettingsField>


            <SettingsField
              label="Failure mode"
              description="Behavior when the evaluation service cannot produce an authoritative result."
            >
              <select
                value={
                  draft.evaluationFailureMode
                }
                onChange={(event) =>
                  updateDraft(
                    "evaluationFailureMode",
                    event.target
                      .value as EvaluationFailureMode,
                  )
                }
              >
                <option value="fail-closed">
                  Fail closed
                </option>

                <option value="fail-open">
                  Fail open
                </option>

                <option value="record-only">
                  Record only
                </option>
              </select>
            </SettingsField>


            <SettingsField
              label="Maximum retries"
              error={
                errors.evaluationRetries
              }
            >
              <input
                type="number"
                min={
                  LIMITS.evaluationRetries.min
                }
                max={
                  LIMITS.evaluationRetries.max
                }
                value={
                  draft.maximumEvaluationRetries
                }
                onChange={(event) =>
                  updateDraft(
                    "maximumEvaluationRetries",
                    Number(
                      event.target.value,
                    ),
                  )
                }
              />
            </SettingsField>
          </div>


          <div className="settings-advanced-page__current-mode">
            <span>
              Current behavior
            </span>

            <strong>
              {failureModeLabel(
                draft.evaluationFailureMode,
              )}
            </strong>
          </div>
        </SettingsSection>
      </ContentSection>


      {/* =================================================
          Workers
          ================================================= */}

      <ContentSection>
        <SettingsSection
          title="Background Workers"
          description="Configure worker concurrency, graceful shutdown, job leasing, attempts, and failed-job retention."
          icon={
            <ServerCog
              size={16}
              strokeWidth={1.8}
            />
          }
        >
          <SettingsChangeNotice
            kind="restart"
            tone="warning"
            compact
          >
            Worker concurrency, lease duration, or shutdown behavior may require a rolling restart before every worker instance uses the new configuration.
          </SettingsChangeNotice>


          <div className="settings-fields settings-fields--three settings-advanced-page__section-fields">
            <SettingsField
              label="Worker concurrency"
              error={
                errors.workerConcurrency
              }
            >
              <input
                type="number"
                min={
                  LIMITS.workerConcurrency.min
                }
                max={
                  LIMITS.workerConcurrency.max
                }
                value={
                  draft.workerConcurrency
                }
                onChange={(event) =>
                  updateDraft(
                    "workerConcurrency",
                    Number(
                      event.target.value,
                    ),
                  )
                }
              />
            </SettingsField>


            <SettingsField
              label="Shutdown grace"
              description="Seconds allowed for in-flight work to finish before worker termination."
              error={
                errors.workerGrace
              }
            >
              <input
                type="number"
                min={
                  LIMITS.workerShutdownGraceSeconds.min
                }
                max={
                  LIMITS.workerShutdownGraceSeconds.max
                }
                value={
                  draft.workerShutdownGraceSeconds
                }
                onChange={(event) =>
                  updateDraft(
                    "workerShutdownGraceSeconds",
                    Number(
                      event.target.value,
                    ),
                  )
                }
              />
            </SettingsField>


            <SettingsField
              label="Job lease"
              description="Seconds before an unrenewed job lease becomes eligible for recovery."
              error={
                errors.jobLease
              }
            >
              <input
                type="number"
                min={
                  LIMITS.jobLeaseSeconds.min
                }
                max={
                  LIMITS.jobLeaseSeconds.max
                }
                value={
                  draft.jobLeaseSeconds
                }
                onChange={(event) =>
                  updateDraft(
                    "jobLeaseSeconds",
                    Number(
                      event.target.value,
                    ),
                  )
                }
              />
            </SettingsField>


            <SettingsField
              label="Maximum attempts"
              error={
                errors.jobAttempts
              }
            >
              <input
                type="number"
                min={
                  LIMITS.maximumJobAttempts.min
                }
                max={
                  LIMITS.maximumJobAttempts.max
                }
                value={
                  draft.maximumJobAttempts
                }
                onChange={(event) =>
                  updateDraft(
                    "maximumJobAttempts",
                    Number(
                      event.target.value,
                    ),
                  )
                }
              />
            </SettingsField>


            <SettingsField
              label="Failed-job retention"
              description="Days to retain failed-job metadata for investigation and audit correlation."
              error={
                errors.failedJobRetention
              }
            >
              <input
                type="number"
                min={
                  LIMITS.failedJobRetentionDays.min
                }
                max={
                  LIMITS.failedJobRetentionDays.max
                }
                value={
                  draft.failedJobRetentionDays
                }
                onChange={(event) =>
                  updateDraft(
                    "failedJobRetentionDays",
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
          Diagnostics
          ================================================= */}

      <ContentSection>
        <SettingsSection
          title="Diagnostics"
          description="Configure non-secret diagnostic logging, sampling, retention, performance telemetry, and correlation metadata."
          icon={
            <Bug
              size={16}
              strokeWidth={1.8}
            />
          }
          tone={
            draft.verboseDiagnostics
              ? "warning"
              : "default"
          }
          warning={
            draft.verboseDiagnostics
              ? "Verbose diagnostics increase telemetry volume and may expose additional operational metadata. Data-handling and redaction policy must still apply before diagnostic events leave a service boundary."
              : undefined
          }
        >
          <div className="settings-fields settings-fields--three">
            <SettingsField
              label="Log level"
            >
              <select
                value={
                  draft.diagnosticLogLevel
                }
                onChange={(event) =>
                  updateDraft(
                    "diagnosticLogLevel",
                    event.target
                      .value as DiagnosticLogLevel,
                  )
                }
              >
                <option value="error">
                  Error
                </option>

                <option value="warn">
                  Warning
                </option>

                <option value="info">
                  Information
                </option>

                <option value="debug">
                  Debug
                </option>
              </select>
            </SettingsField>


            <SettingsField
              label="Sampling rate"
              description="Fraction from 0 to 1. Example: 0.1 samples approximately 10%."
              error={
                errors.sampling
              }
            >
              <input
                type="number"
                step="0.01"
                min={
                  LIMITS.diagnosticSamplingRate.min
                }
                max={
                  LIMITS.diagnosticSamplingRate.max
                }
                value={
                  draft.diagnosticSamplingRate
                }
                onChange={(event) =>
                  updateDraft(
                    "diagnosticSamplingRate",
                    Number(
                      event.target.value,
                    ),
                  )
                }
              />
            </SettingsField>


            <SettingsField
              label="Retention"
              description="Diagnostic retention in days."
              error={
                errors.diagnosticRetention
              }
            >
              <input
                type="number"
                min={
                  LIMITS.diagnosticRetentionDays.min
                }
                max={
                  LIMITS.diagnosticRetentionDays.max
                }
                value={
                  draft.diagnosticRetentionDays
                }
                onChange={(event) =>
                  updateDraft(
                    "diagnosticRetentionDays",
                    Number(
                      event.target.value,
                    ),
                  )
                }
              />
            </SettingsField>


            <SettingsField
              label="Verbose diagnostics"
              layout="inline"
            >
              <label className="settings-advanced-page__toggle">
                <input
                  type="checkbox"
                  checked={
                    draft.verboseDiagnostics
                  }
                  onChange={(event) =>
                    updateDraft(
                      "verboseDiagnostics",
                      event.target.checked,
                    )
                  }
                />

                <span aria-hidden="true" />

                <strong>
                  {draft.verboseDiagnostics
                    ? "Enabled"
                    : "Disabled"}
                </strong>
              </label>
            </SettingsField>


            <SettingsField
              label="Correlation metadata"
              description="Include non-secret request and workflow correlation IDs."
              layout="inline"
            >
              <label className="settings-advanced-page__toggle">
                <input
                  type="checkbox"
                  checked={
                    draft.includeCorrelationMetadata
                  }
                  onChange={(event) =>
                    updateDraft(
                      "includeCorrelationMetadata",
                      event.target.checked,
                    )
                  }
                />

                <span aria-hidden="true" />

                <strong>
                  {draft.includeCorrelationMetadata
                    ? "Included"
                    : "Excluded"}
                </strong>
              </label>
            </SettingsField>


            <SettingsField
              label="Performance diagnostics"
              layout="inline"
            >
              <label className="settings-advanced-page__toggle">
                <input
                  type="checkbox"
                  checked={
                    draft.collectPerformanceDiagnostics
                  }
                  onChange={(event) =>
                    updateDraft(
                      "collectPerformanceDiagnostics",
                      event.target.checked,
                    )
                  }
                />

                <span aria-hidden="true" />

                <strong>
                  {draft.collectPerformanceDiagnostics
                    ? "Collected"
                    : "Disabled"}
                </strong>
              </label>
            </SettingsField>
          </div>


          <div className="settings-advanced-page__current-mode">
            <span>
              Effective log level
            </span>

            <strong>
              {logLevelLabel(
                draft.diagnosticLogLevel,
              )}
            </strong>
          </div>
        </SettingsSection>
      </ContentSection>


      {/* =================================================
          Maintenance
          ================================================= */}

      <ContentSection>
        <SettingsSection
          title="Maintenance Mode"
          description="Control administrative maintenance state without changing security or authorization policy."
          icon={
            <Wrench
              size={16}
              strokeWidth={1.8}
            />
          }
          tone={
            draft.maintenanceMode
              ? "warning"
              : "default"
          }
          warning={
            draft.maintenanceMode
              ? "Maintenance mode may restrict normal user workflows. Authentication, authorization, audit collection, and critical security controls should remain available unless an explicit server-side policy says otherwise."
              : undefined
          }
        >
          <div className="settings-advanced-page__toggles">
            <SettingsField
              label="Maintenance mode"
              description="Put supported user-facing workflows into an explicit maintenance state."
              layout="inline"
            >
              <label className="settings-advanced-page__toggle">
                <input
                  type="checkbox"
                  checked={
                    draft.maintenanceMode
                  }
                  onChange={(event) =>
                    updateDraft(
                      "maintenanceMode",
                      event.target.checked,
                    )
                  }
                />

                <span aria-hidden="true" />

                <strong>
                  {draft.maintenanceMode
                    ? "Active"
                    : "Inactive"}
                </strong>
              </label>
            </SettingsField>


            <SettingsField
              label="Background processing"
              description="Allow authorized background work to continue while maintenance mode is active."
              layout="inline"
            >
              <label className="settings-advanced-page__toggle">
                <input
                  type="checkbox"
                  checked={
                    draft.allowBackgroundProcessingDuringMaintenance
                  }
                  disabled={
                    !draft.maintenanceMode
                  }
                  onChange={(event) =>
                    updateDraft(
                      "allowBackgroundProcessingDuringMaintenance",
                      event.target.checked,
                    )
                  }
                />

                <span aria-hidden="true" />

                <strong>
                  {draft.allowBackgroundProcessingDuringMaintenance
                    ? "Allowed"
                    : "Paused"}
                </strong>
              </label>
            </SettingsField>
          </div>
        </SettingsSection>
      </ContentSection>


      {/* =================================================
          Effective Draft
          ================================================= */}

      <ContentSection>
        <SettingsSection
          title="Effective Draft"
          description="Review principal advanced runtime values before saving."
          icon={
            <TerminalSquare
              size={16}
              strokeWidth={1.8}
            />
          }
          readOnly
          compact
        >
          <div className="settings-advanced-page__preview">
            <div>
              <ScanSearch
                size={15}
                strokeWidth={1.8}
                aria-hidden="true"
              />

              <span>
                Scan
              </span>

              <strong>
                {draft.scanConcurrency} workers
              </strong>
            </div>

            <div>
              <Timer
                size={15}
                strokeWidth={1.8}
                aria-hidden="true"
              />

              <span>
                Evaluation
              </span>

              <strong>
                {draft.evaluationTimeoutSeconds}s
              </strong>
            </div>

            <div>
              <ServerCog
                size={15}
                strokeWidth={1.8}
                aria-hidden="true"
              />

              <span>
                Background
              </span>

              <strong>
                {draft.workerConcurrency} workers
              </strong>
            </div>

            <div>
              <Bug
                size={15}
                strokeWidth={1.8}
                aria-hidden="true"
              />

              <span>
                Diagnostics
              </span>

              <strong>
                {percentLabel(
                  draft.diagnosticSamplingRate,
                )}
              </strong>
            </div>

            <div>
              <Braces
                size={15}
                strokeWidth={1.8}
                aria-hidden="true"
              />

              <span>
                Failure Mode
              </span>

              <strong>
                {failureModeLabel(
                  draft.evaluationFailureMode,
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
                Scan Priority
              </span>

              <strong>
                {scanPriorityLabel(
                  draft.scanPriority,
                )}
              </strong>
            </div>
          </div>
        </SettingsSection>
      </ContentSection>


      {/* =================================================
          Danger Zone
          ================================================= */}

      <ContentSection>
        <SettingsDangerZone
          title="Reset advanced configuration"
          description="Replace editable advanced settings with the server-approved baseline defaults. This may change worker sizing, evaluation behavior, diagnostics, experimental capabilities, and maintenance configuration."
          actionLabel="Reset advanced settings"
          confirmationPhrase="RESET ADVANCED SETTINGS"
          confirmationDescription={
            <>
              Enter{" "}
              <code>
                RESET ADVANCED SETTINGS
              </code>
              {" "}
              exactly to restore the approved advanced-settings baseline.
            </>
          }
          executing={
            resetting
          }
          error={
            resetError
          }
          onConfirm={
            handleReset
          }
        >
          <div className="settings-advanced-page__danger-context">
            <div>
              <span>
                Current Version
              </span>

              <strong>
                {authoritativeSettings.version}
              </strong>
            </div>

            <div>
              <span>
                Experimental
              </span>

              <strong>
                {authoritativeSettings.experimentalFeatures
                  ? "Enabled"
                  : "Disabled"}
              </strong>
            </div>

            <div>
              <span>
                Evaluation
              </span>

              <strong>
                {failureModeLabel(
                  authoritativeSettings.evaluationFailureMode,
                )}
              </strong>
            </div>

            <div>
              <span>
                Maintenance
              </span>

              <strong>
                {authoritativeSettings.maintenanceMode
                  ? "Active"
                  : "Inactive"}
              </strong>
            </div>
          </div>
        </SettingsDangerZone>
      </ContentSection>


      {/* =================================================
          Safety Boundary
          ================================================= */}

      <ContentSection>
        <SettingsChangeNotice
          tone="warning"
          title="Server safety limits remain authoritative"
        >
          Values entered here are administrative requests, not resource guarantees. Runtime services should continue enforcing hard concurrency, memory, timeout, retry, rate-limit, diagnostic, queue, and safety bounds even when a browser requests a more permissive configuration.
        </SettingsChangeNotice>
      </ContentSection>


      {/* =================================================
          Save
          ================================================= */}

      <SettingsSaveBar
        dirty={dirty}
        saving={saving}
        saved={saved}
        error={
          hasErrors
            ? "Resolve advanced-settings validation errors before saving."
            : saveError
        }
        conflict={conflict}
        conflictMessage="Advanced configuration changed after this page loaded. Reload the authoritative version before saving."
        version={
          authoritativeSettings.version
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
        saveLabel="Save advanced settings"
        message={
          dirty
            ? restartRequired
              ? "Advanced changes will be validated and persisted. One or more changes may also require a rolling service restart."
              : "Advanced changes will be validated, versioned, persisted, and audit recorded."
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


export default SettingsAdvancedPage;
