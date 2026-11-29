import {
  Clock3,
  Gauge,
  Globe2,
  LayoutDashboard,
  Monitor,
  Palette,
  RefreshCw,
  Settings2,
} from "lucide-react";

import {
  useEffect,
  useMemo,
  useState,
} from "react";

import {
  ContentArea,
  ContentSection,
} from "@/components/layout/ContentArea";

import PageHeader from "@/components/layout/PageHeader";

import Button from "@/components/ui/Button";
import StatusBadge from "@/components/ui/StatusBadge";

import SettingsChangeNotice from "@/features/settings/components/SettingsChangeNotice";
import SettingsField from "@/features/settings/components/SettingsField";
import SettingsNavigation from "@/features/settings/components/SettingsNavigation";
import SettingsSaveBar from "@/features/settings/components/SettingsSaveBar";
import SettingsSection from "@/features/settings/components/SettingsSection";
import {
  getSettingsDocument,
  updateSettingsDocument,
} from "@/services/api/settings";
import { ApiError } from "@/services/api/errors";

import "./SettingsPage.css";


/* =========================================================
   OSHA Console
   General Settings
   ========================================================= */

type ConsoleTheme =
  | "system"
  | "dark"
  | "light";


type ConsoleDensity =
  | "comfortable"
  | "compact";


type DateFormat =
  | "locale"
  | "yyyy-mm-dd"
  | "dd-mmm-yyyy"
  | "mm-dd-yyyy";


type TimeFormat =
  | "locale"
  | "12-hour"
  | "24-hour";


type SettingsLandingPage =
  | "overview"
  | "security"
  | "findings"
  | "incidents"
  | "models"
  | "audit";


interface GeneralSettings {
  version: number;

  consoleName: string;

  environmentLabel: string;

  supportEmail: string;

  timeZone: string;

  locale: string;

  dateFormat: DateFormat;

  timeFormat: TimeFormat;

  theme: ConsoleTheme;

  density: ConsoleDensity;

  landingPage: SettingsLandingPage;

  reducedMotion: boolean;

  defaultEnvironment: string;

  defaultRegion: string;

  tablePageSize: number;

  refreshIntervalSeconds: number;

  relativeTimestamps: boolean;
}


/*
 * Replace this value with authoritative data returned by the
 * Settings service.
 *
 * The browser may hold an editable draft, but the backend
 * remains authoritative for validation, permissions,
 * concurrency, persistence, and audit emission.
 */
const GENERAL_SETTINGS:
  GeneralSettings = {
  version: 1,

  consoleName:
    "OSHA Console",

  environmentLabel:
    "Production",

  supportEmail:
    "",

  timeZone:
    "UTC",

  locale:
    "en-US",

  dateFormat:
    "locale",

  timeFormat:
    "locale",

  theme:
    "system",

  density:
    "comfortable",

  landingPage:
    "overview",

  reducedMotion:
    false,

  defaultEnvironment:
    "production",

  defaultRegion:
    "",

  tablePageSize:
    25,

  refreshIntervalSeconds:
    60,

  relativeTimestamps:
    true,
};


/* =========================================================
   Options
   ========================================================= */

const THEME_OPTIONS = [
  {
    value: "system",
    label: "Use system theme",
  },
  {
    value: "dark",
    label: "Dark",
  },
  {
    value: "light",
    label: "Light",
  },
];


const DENSITY_OPTIONS = [
  {
    value: "comfortable",
    label: "Comfortable",
  },
  {
    value: "compact",
    label: "Compact",
  },
];


const LOCALE_OPTIONS = [
  {
    value: "en-US",
    label: "English (United States)",
  },
  {
    value: "en-GB",
    label: "English (United Kingdom)",
  },
  {
    value: "fr-FR",
    label: "French (France)",
  },
  {
    value: "de-DE",
    label: "German (Germany)",
  },
  {
    value: "es-ES",
    label: "Spanish (Spain)",
  },
  {
    value: "ja-JP",
    label: "Japanese (Japan)",
  },
];


const TIME_ZONE_OPTIONS = [
  {
    value: "UTC",
    label: "UTC",
  },
  {
    value: "America/New_York",
    label: "America/New_York",
  },
  {
    value: "America/Chicago",
    label: "America/Chicago",
  },
  {
    value: "America/Denver",
    label: "America/Denver",
  },
  {
    value: "America/Los_Angeles",
    label: "America/Los_Angeles",
  },
  {
    value: "Europe/London",
    label: "Europe/London",
  },
  {
    value: "Europe/Paris",
    label: "Europe/Paris",
  },
  {
    value: "Asia/Tokyo",
    label: "Asia/Tokyo",
  },
];


const DATE_FORMAT_OPTIONS = [
  {
    value: "locale",
    label: "Locale default",
  },
  {
    value: "yyyy-mm-dd",
    label: "YYYY-MM-DD",
  },
  {
    value: "dd-mmm-yyyy",
    label: "DD MMM YYYY",
  },
  {
    value: "mm-dd-yyyy",
    label: "MM-DD-YYYY",
  },
];


const TIME_FORMAT_OPTIONS = [
  {
    value: "locale",
    label: "Locale default",
  },
  {
    value: "12-hour",
    label: "12-hour",
  },
  {
    value: "24-hour",
    label: "24-hour",
  },
];


const LANDING_PAGE_OPTIONS = [
  {
    value: "overview",
    label: "Overview",
  },
  {
    value: "security",
    label: "Security",
  },
  {
    value: "findings",
    label: "Security Findings",
  },
  {
    value: "incidents",
    label: "Incidents",
  },
  {
    value: "models",
    label: "Models",
  },
  {
    value: "audit",
    label: "Audit",
  },
];


const PAGE_SIZE_OPTIONS = [
  {
    value: "10",
    label: "10 rows",
  },
  {
    value: "25",
    label: "25 rows",
  },
  {
    value: "50",
    label: "50 rows",
  },
  {
    value: "100",
    label: "100 rows",
  },
];


const REFRESH_OPTIONS = [
  {
    value: "0",
    label: "Manual refresh",
  },
  {
    value: "30",
    label: "Every 30 seconds",
  },
  {
    value: "60",
    label: "Every minute",
  },
  {
    value: "300",
    label: "Every 5 minutes",
  },
  {
    value: "900",
    label: "Every 15 minutes",
  },
];


/* =========================================================
   Helpers
   ========================================================= */

function settingsEqual(
  left: GeneralSettings,
  right: GeneralSettings,
): boolean {
  return (
    JSON.stringify(left) ===
    JSON.stringify(right)
  );
}


function validEmail(
  value: string,
): boolean {
  if (!value) {
    return true;
  }

  return /^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(
    value,
  );
}


function applyInterfacePreview(
  settings: GeneralSettings,
) {
  const root =
    document.documentElement;

  root.dataset.theme =
    settings.theme;

  root.dataset.density =
    settings.density;

  root.dataset.reducedMotion =
    String(
      settings.reducedMotion,
    );
}


/* =========================================================
   SettingsPage
   ========================================================= */

export function SettingsPage() {
  const [
    authoritativeSettings,
    setAuthoritativeSettings,
  ] = useState<GeneralSettings>(
    GENERAL_SETTINGS,
  );

  const [
    draft,
    setDraft,
  ] = useState<GeneralSettings>(
    GENERAL_SETTINGS,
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
  ] = useState<string | null>(
    null,
  );

  const [
    conflict,
    setConflict,
  ] = useState(false);

  const [loaded, setLoaded] = useState(false);

  useEffect(() => {
    let active = true;
    void getSettingsDocument<Omit<GeneralSettings, "version">>(
      "general",
    )
      .then((document) => {
        if (!active) {
          return;
        }
        const next = {
          ...document.settings,
          version: document.version,
        };
        setAuthoritativeSettings(next);
        setDraft(next);
        applyInterfacePreview(next);
        setLoaded(true);
      })
      .catch((error: unknown) => {
        if (active) {
          setSaveError(
            error instanceof Error
              ? error.message
              : "Unable to load General Settings.",
          );
        }
      });

    return () => {
      active = false;
    };
  }, []);


  const errors =
    useMemo(() => {
      return {
        consoleName:
          draft.consoleName.trim()
            .length === 0
            ? "Console name is required."
            : undefined,

        supportEmail:
          !validEmail(
            draft.supportEmail,
          )
            ? "Enter a valid support email address."
            : undefined,

        environmentLabel:
          draft.environmentLabel
            .trim()
            .length === 0
            ? "Environment label is required."
            : undefined,

        tablePageSize:
          draft.tablePageSize <
            10 ||
          draft.tablePageSize >
            100
            ? "Table page size must be between 10 and 100."
            : undefined,

        refreshInterval:
          draft.refreshIntervalSeconds <
            0 ||
          draft.refreshIntervalSeconds >
            3600
            ? "Refresh interval must be between 0 and 3,600 seconds."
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


  function updateDraft<
    Key extends keyof GeneralSettings,
  >(
    key: Key,
    value: GeneralSettings[Key],
  ) {
    setSaved(false);
    setSaveError(null);
    setConflict(false);

    setDraft(
      (current) => ({
        ...current,
        [key]: value,
      }),
    );
  }


  function updateInterfaceDraft<
    Key extends
      | "theme"
      | "density"
      | "reducedMotion",
  >(
    key: Key,
    value: GeneralSettings[Key],
  ) {
    const next = {
      ...draft,
      [key]: value,
    };

    setSaved(false);
    setSaveError(null);
    setConflict(false);
    setDraft(next);

    /*
     * Interface preferences may be previewed immediately.
     * The authoritative persisted value changes only after
     * an explicit save.
     */
    applyInterfacePreview(
      next,
    );
  }


  function handleDiscard() {
    setDraft(
      authoritativeSettings,
    );

    setSaved(false);
    setSaveError(null);
    setConflict(false);

    applyInterfacePreview(
      authoritativeSettings,
    );
  }


  async function handleSave() {
    if (
      !dirty ||
      hasErrors ||
      saving ||
      conflict ||
      !loaded
    ) {
      return;
    }

    setSaving(true);
    setSaved(false);
    setSaveError(null);


    try {
      const document = await updateSettingsDocument(
        "general",
        authoritativeSettings.version,
        draft,
      );
      const nextAuthoritative: GeneralSettings = {
        ...document.settings,
        version: document.version,
      };


      setAuthoritativeSettings(
        nextAuthoritative,
      );

      setDraft(
        nextAuthoritative,
      );

      applyInterfacePreview(
        nextAuthoritative,
      );

      setSaved(true);
    } catch (error) {
      if (error instanceof ApiError && error.status === 409) {
        setConflict(true);
      }
      setSaveError(
        error instanceof Error
          ? error.message
          : "The settings service rejected the update.",
      );
    } finally {
      setSaving(false);
    }
  }


  return (
    <ContentArea
      size="wide"
      className="settings-page"
    >
      {/* =================================================
          Header
          ================================================= */}

      <PageHeader
        eyebrow="Administration"
        title="Settings"
        description="Configure console identity, localization, interface preferences, navigation defaults, table behavior, and operational refresh settings."
        status={
          <div className="settings-page__header-status">
            <StatusBadge
              status={
                dirty
                  ? "warning"
                  : "healthy"
              }
              label={
                dirty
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
          Audit Notice
          ================================================= */}

      <ContentSection>
        <SettingsChangeNotice
          kind="audit"
          tone="info"
        >
          Saving General Settings should create an administrative audit event containing the actor, settings namespace, previous configuration version, new configuration version, timestamp, and correlation ID. Sensitive values must be redacted.
        </SettingsChangeNotice>
      </ContentSection>


      {/* =================================================
          Console Identity
          ================================================= */}

      <ContentSection>
        <SettingsSection
          title="Console Identity"
          description="Configure the administrative identity displayed throughout this console."
          icon={
            <Settings2
              size={16}
              strokeWidth={1.8}
            />
          }
        >
          <div className="settings-fields">
            <SettingsField
              label="Console name"
              description="Displayed in page titles, administrative surfaces, and browser metadata."
              error={
                errors.consoleName
              }
              required
            >
              <input
                type="text"
                value={
                  draft.consoleName
                }
                maxLength={80}
                onChange={(event) =>
                  updateDraft(
                    "consoleName",
                    event.target.value,
                  )
                }
              />
            </SettingsField>


            <SettingsField
              label="Environment label"
              description="Identifies the primary operational context shown in the console."
              error={
                errors.environmentLabel
              }
              required
            >
              <input
                type="text"
                value={
                  draft.environmentLabel
                }
                maxLength={60}
                onChange={(event) =>
                  updateDraft(
                    "environmentLabel",
                    event.target.value,
                  )
                }
              />
            </SettingsField>


            <SettingsField
              label="Support email"
              description="Optional contact displayed for console support and administrative escalation."
              error={
                errors.supportEmail
              }
              className="settings-fields__full"
            >
              <input
                type="email"
                value={
                  draft.supportEmail
                }
                placeholder="support@example.com"
                autoComplete="email"
                onChange={(event) =>
                  updateDraft(
                    "supportEmail",
                    event.target.value,
                  )
                }
              />
            </SettingsField>
          </div>
        </SettingsSection>
      </ContentSection>


      {/* =================================================
          Localization
          ================================================= */}

      <ContentSection>
        <SettingsSection
          title="Localization"
          description="Control how timestamps, dates, numbers, and locale-sensitive values are displayed."
          icon={
            <Globe2
              size={16}
              strokeWidth={1.8}
            />
          }
        >
          <div className="settings-fields">
            <SettingsField
              label="Time zone"
              description="Used for displayed operational, security, and audit timestamps."
              required
            >
              <select
                value={
                  draft.timeZone
                }
                onChange={(event) =>
                  updateDraft(
                    "timeZone",
                    event.target.value,
                  )
                }
              >
                {TIME_ZONE_OPTIONS.map(
                  (option) => (
                    <option
                      key={
                        option.value
                      }
                      value={
                        option.value
                      }
                    >
                      {option.label}
                    </option>
                  ),
                )}
              </select>
            </SettingsField>


            <SettingsField
              label="Locale"
              description="Controls locale-sensitive number, date, and language formatting."
              required
            >
              <select
                value={
                  draft.locale
                }
                onChange={(event) =>
                  updateDraft(
                    "locale",
                    event.target.value,
                  )
                }
              >
                {LOCALE_OPTIONS.map(
                  (option) => (
                    <option
                      key={
                        option.value
                      }
                      value={
                        option.value
                      }
                    >
                      {option.label}
                    </option>
                  ),
                )}
              </select>
            </SettingsField>


            <SettingsField
              label="Date format"
              description="Overrides the locale default for displayed dates."
            >
              <select
                value={
                  draft.dateFormat
                }
                onChange={(event) =>
                  updateDraft(
                    "dateFormat",
                    event.target
                      .value as DateFormat,
                  )
                }
              >
                {DATE_FORMAT_OPTIONS.map(
                  (option) => (
                    <option
                      key={
                        option.value
                      }
                      value={
                        option.value
                      }
                    >
                      {option.label}
                    </option>
                  ),
                )}
              </select>
            </SettingsField>


            <SettingsField
              label="Time format"
              description="Overrides the locale default for displayed times."
            >
              <select
                value={
                  draft.timeFormat
                }
                onChange={(event) =>
                  updateDraft(
                    "timeFormat",
                    event.target
                      .value as TimeFormat,
                  )
                }
              >
                {TIME_FORMAT_OPTIONS.map(
                  (option) => (
                    <option
                      key={
                        option.value
                      }
                      value={
                        option.value
                      }
                    >
                      {option.label}
                    </option>
                  ),
                )}
              </select>
            </SettingsField>


            <SettingsField
              label="Relative timestamps"
              description="Show recent values such as “4 minutes ago” alongside authoritative timestamps."
              layout="inline"
              className="settings-fields__full"
            >
              <label className="settings-page__toggle">
                <input
                  type="checkbox"
                  checked={
                    draft.relativeTimestamps
                  }
                  onChange={(event) =>
                    updateDraft(
                      "relativeTimestamps",
                      event.target.checked,
                    )
                  }
                />

                <span aria-hidden="true" />

                <strong>
                  {draft.relativeTimestamps
                    ? "Enabled"
                    : "Disabled"}
                </strong>
              </label>
            </SettingsField>
          </div>
        </SettingsSection>
      </ContentSection>


      {/* =================================================
          Interface
          ================================================= */}

      <ContentSection>
        <SettingsSection
          title="Interface"
          description="Control theme, information density, motion, and the default workspace opened after sign-in."
          icon={
            <Palette
              size={16}
              strokeWidth={1.8}
            />
          }
        >
          <SettingsChangeNotice
            tone="info"
            title="Interface changes are previewed locally"
            compact
          >
            Theme, density, and reduced-motion choices are previewed immediately in this browser. They become authoritative only after saving.
          </SettingsChangeNotice>


          <div className="settings-fields settings-page__section-fields">
            <SettingsField
              label="Theme"
              description="Use the operating-system preference or select a fixed console theme."
            >
              <select
                value={
                  draft.theme
                }
                onChange={(event) =>
                  updateInterfaceDraft(
                    "theme",
                    event.target
                      .value as ConsoleTheme,
                  )
                }
              >
                {THEME_OPTIONS.map(
                  (option) => (
                    <option
                      key={
                        option.value
                      }
                      value={
                        option.value
                      }
                    >
                      {option.label}
                    </option>
                  ),
                )}
              </select>
            </SettingsField>


            <SettingsField
              label="Density"
              description="Controls spacing in lists, tables, cards, and administrative forms."
            >
              <select
                value={
                  draft.density
                }
                onChange={(event) =>
                  updateInterfaceDraft(
                    "density",
                    event.target
                      .value as ConsoleDensity,
                  )
                }
              >
                {DENSITY_OPTIONS.map(
                  (option) => (
                    <option
                      key={
                        option.value
                      }
                      value={
                        option.value
                      }
                    >
                      {option.label}
                    </option>
                  ),
                )}
              </select>
            </SettingsField>


            <SettingsField
              label="Default landing page"
              description="Workspace opened after authentication when no explicit return path is present."
            >
              <select
                value={
                  draft.landingPage
                }
                onChange={(event) =>
                  updateDraft(
                    "landingPage",
                    event.target
                      .value as SettingsLandingPage,
                  )
                }
              >
                {LANDING_PAGE_OPTIONS.map(
                  (option) => (
                    <option
                      key={
                        option.value
                      }
                      value={
                        option.value
                      }
                    >
                      {option.label}
                    </option>
                  ),
                )}
              </select>
            </SettingsField>


            <SettingsField
              label="Reduced motion"
              description="Suppress non-essential animation and transition effects."
              layout="inline"
            >
              <label className="settings-page__toggle">
                <input
                  type="checkbox"
                  checked={
                    draft.reducedMotion
                  }
                  onChange={(event) =>
                    updateInterfaceDraft(
                      "reducedMotion",
                      event.target.checked,
                    )
                  }
                />

                <span aria-hidden="true" />

                <strong>
                  {draft.reducedMotion
                    ? "Enabled"
                    : "Disabled"}
                </strong>
              </label>
            </SettingsField>
          </div>
        </SettingsSection>
      </ContentSection>


      {/* =================================================
          Operational Defaults
          ================================================= */}

      <ContentSection>
        <SettingsSection
          title="Operational Defaults"
          description="Set initial filters and refresh behavior used when opening operational workspaces."
          icon={
            <LayoutDashboard
              size={16}
              strokeWidth={1.8}
            />
          }
          warning="Defaults affect initial presentation only. They do not change backend authorization, policy evaluation, alerting, retention, or security enforcement."
        >
          <div className="settings-fields settings-fields--three">
            <SettingsField
              label="Default environment"
              description="Initial environment filter for supported pages."
            >
              <input
                type="text"
                value={
                  draft.defaultEnvironment
                }
                placeholder="production"
                onChange={(event) =>
                  updateDraft(
                    "defaultEnvironment",
                    event.target.value,
                  )
                }
              />
            </SettingsField>


            <SettingsField
              label="Default region"
              description="Optional initial cloud or infrastructure region filter."
            >
              <input
                type="text"
                value={
                  draft.defaultRegion
                }
                placeholder="eastus"
                onChange={(event) =>
                  updateDraft(
                    "defaultRegion",
                    event.target.value,
                  )
                }
              />
            </SettingsField>


            <SettingsField
              label="Table page size"
              description="Default rows shown in paginated inventories."
              error={
                errors.tablePageSize
              }
            >
              <select
                value={
                  String(
                    draft.tablePageSize,
                  )
                }
                onChange={(event) =>
                  updateDraft(
                    "tablePageSize",
                    Number(
                      event.target.value,
                    ),
                  )
                }
              >
                {PAGE_SIZE_OPTIONS.map(
                  (option) => (
                    <option
                      key={
                        option.value
                      }
                      value={
                        option.value
                      }
                    >
                      {option.label}
                    </option>
                  ),
                )}
              </select>
            </SettingsField>


            <SettingsField
              label="Automatic refresh"
              description="Default polling interval for pages that support periodic refresh."
              error={
                errors.refreshInterval
              }
            >
              <select
                value={
                  String(
                    draft.refreshIntervalSeconds,
                  )
                }
                onChange={(event) =>
                  updateDraft(
                    "refreshIntervalSeconds",
                    Number(
                      event.target.value,
                    ),
                  )
                }
              >
                {REFRESH_OPTIONS.map(
                  (option) => (
                    <option
                      key={
                        option.value
                      }
                      value={
                        option.value
                      }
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
          Current Preview
          ================================================= */}

      <ContentSection>
        <SettingsSection
          title="Current Draft Preview"
          description="Review the principal display settings before saving."
          icon={
            <Monitor
              size={16}
              strokeWidth={1.8}
            />
          }
          readOnly
          compact
        >
          <div className="settings-page__preview">
            <div>
              <Settings2
                size={15}
                strokeWidth={1.8}
                aria-hidden="true"
              />

              <span>
                Console
              </span>

              <strong>
                {draft.consoleName}
              </strong>
            </div>

            <div>
              <Globe2
                size={15}
                strokeWidth={1.8}
                aria-hidden="true"
              />

              <span>
                Locale
              </span>

              <strong>
                {draft.locale}
              </strong>
            </div>

            <div>
              <Clock3
                size={15}
                strokeWidth={1.8}
                aria-hidden="true"
              />

              <span>
                Time Zone
              </span>

              <strong>
                {draft.timeZone}
              </strong>
            </div>

            <div>
              <Palette
                size={15}
                strokeWidth={1.8}
                aria-hidden="true"
              />

              <span>
                Theme
              </span>

              <strong>
                {draft.theme}
              </strong>
            </div>

            <div>
              <Gauge
                size={15}
                strokeWidth={1.8}
                aria-hidden="true"
              />

              <span>
                Density
              </span>

              <strong>
                {draft.density}
              </strong>
            </div>

            <div>
              <LayoutDashboard
                size={15}
                strokeWidth={1.8}
                aria-hidden="true"
              />

              <span>
                Landing Page
              </span>

              <strong>
                {draft.landingPage}
              </strong>
            </div>
          </div>
        </SettingsSection>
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
            ? "Resolve validation errors before saving."
            : saveError
        }
        conflict={conflict}
        conflictMessage="The General Settings version changed after this page loaded. Reload the authoritative configuration before saving."
        version={
          authoritativeSettings.version
        }
        disabled={!loaded || hasErrors}
        onDiscard={
          handleDiscard
        }
        onSave={
          handleSave
        }
        saveLabel="Save general settings"
        message={
          dirty
            ? "General Settings will be validated, versioned, persisted, and audit recorded."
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


export default SettingsPage;
