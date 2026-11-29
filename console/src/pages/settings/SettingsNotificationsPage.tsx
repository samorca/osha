import {
  BellRing,
  CheckCircle2,
  Clock3,
  Moon,
  RefreshCw,
  ShieldCheck,
  TicketCheck,
  TriangleAlert,
  Webhook,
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

import NotificationRoutingPanel from "@/features/settings/notifications/components/NotificationRoutingPanel";

import type {
  NotificationChannel,
  NotificationDeliveryMode,
  NotificationDigestFrequency,
  NotificationQuietHours,
  NotificationRoutingRule,
  NotificationRoutingSeverity,
  NotificationRoutingSummary,
} from "@/features/settings/notifications/components/NotificationRoutingPanel";

import {
  notificationChannelStateLabel,
  notificationChannelStateStatus,
  notificationChannelTypeLabel,
  notificationDeliveryLabel,
  notificationDeliveryStatus,
  notificationDigestLabel,
  notificationEventTypeLabel,
  notificationSeverityLabel,
  notificationSeverityStatus,
} from "@/features/settings/notifications/components/NotificationRoutingPanel";

import SettingsChangeNotice from "@/features/settings/components/SettingsChangeNotice";
import SettingsField from "@/features/settings/components/SettingsField";
import SettingsNavigation from "@/features/settings/components/SettingsNavigation";
import SettingsSaveBar from "@/features/settings/components/SettingsSaveBar";
import SettingsSection from "@/features/settings/components/SettingsSection";

import "./SettingsNotificationsPage.css";


/* =========================================================
   OSHA Console
   Notification Settings
   ========================================================= */

interface NotificationDefaults {
  version: number;

  enabled: boolean;

  minimumSeverity:
    NotificationRoutingSeverity;

  defaultDeliveryMode:
    NotificationDeliveryMode;

  defaultDigestFrequency:
    NotificationDigestFrequency;

  defaultTimeZone: string;

  quietHours:
    NotificationQuietHours;

  suppressionWindowMinutes: number;

  escalationEnabled: boolean;

  escalationDelayMinutes: number;

  escalationRepeatCount: number;

  stopEscalationWhenAcknowledged:
    boolean;

  createIncidentForCritical:
    boolean;

  createTicketForCritical:
    boolean;

  notifyOnIntegrationFailure:
    boolean;

  notifyOnSystemHealth:
    boolean;
}


/* =========================================================
   Authoritative Placeholders
   ========================================================= */

const NOTIFICATION_DEFAULTS:
  NotificationDefaults = {
  version: 1,

  enabled: true,

  minimumSeverity:
    "high",

  defaultDeliveryMode:
    "immediate",

  defaultDigestFrequency:
    "daily",

  defaultTimeZone:
    "UTC",

  quietHours: {
    enabled: false,

    timeZone:
      "UTC",

    startTime:
      "18:00",

    endTime:
      "08:00",

    days: [
      "monday",
      "tuesday",
      "wednesday",
      "thursday",
      "friday",
      "saturday",
      "sunday",
    ],

    allowCritical:
      true,
  },

  suppressionWindowMinutes:
    15,

  escalationEnabled:
    true,

  escalationDelayMinutes:
    10,

  escalationRepeatCount:
    2,

  stopEscalationWhenAcknowledged:
    true,

  createIncidentForCritical:
    true,

  createTicketForCritical:
    false,

  notifyOnIntegrationFailure:
    true,

  notifyOnSystemHealth:
    true,
};


/*
 * Replace with the authoritative routing document.
 *
 * Channels should contain destination metadata only.
 * Secret webhook values, SMTP credentials, PagerDuty keys,
 * OAuth tokens, and reusable credentials must never be
 * returned in this model.
 */
const NOTIFICATION_ROUTING:
  NotificationRoutingSummary | undefined =
  undefined;


/* =========================================================
   Options
   ========================================================= */

const SEVERITY_OPTIONS: Array<{
  value: NotificationRoutingSeverity;
  label: string;
}> = [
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
    label: "Informational",
  },
];


const DELIVERY_OPTIONS: Array<{
  value: NotificationDeliveryMode;
  label: string;
}> = [
  {
    value: "immediate",
    label: "Immediate",
  },
  {
    value: "digest",
    label: "Digest",
  },
  {
    value: "both",
    label: "Immediate + Digest",
  },
  {
    value: "disabled",
    label: "Disabled",
  },
];


const DIGEST_OPTIONS: Array<{
  value: NotificationDigestFrequency;
  label: string;
}> = [
  {
    value: "15-minutes",
    label: "Every 15 minutes",
  },
  {
    value: "30-minutes",
    label: "Every 30 minutes",
  },
  {
    value: "hourly",
    label: "Hourly",
  },
  {
    value: "daily",
    label: "Daily",
  },
  {
    value: "weekly",
    label: "Weekly",
  },
  {
    value: "none",
    label: "No digest",
  },
];


const TIME_ZONE_OPTIONS = [
  "UTC",
  "America/New_York",
  "America/Chicago",
  "America/Denver",
  "America/Los_Angeles",
  "Europe/London",
  "Europe/Paris",
  "Asia/Tokyo",
];


/* =========================================================
   Helpers
   ========================================================= */

function cloneDefaults(
  value: NotificationDefaults,
): NotificationDefaults {
  return {
    ...value,

    quietHours: {
      ...value.quietHours,

      days:
        value.quietHours.days
          ? [
              ...value.quietHours.days,
            ]
          : undefined,
    },
  };
}


function defaultsEqual(
  left: NotificationDefaults,
  right: NotificationDefaults,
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


/* =========================================================
   Page
   ========================================================= */

export function SettingsNotificationsPage() {
  const [
    authoritativeDefaults,
    setAuthoritativeDefaults,
  ] = useState<NotificationDefaults>(
    () =>
      cloneDefaults(
        NOTIFICATION_DEFAULTS,
      ),
  );

  const [
    draft,
    setDraft,
  ] = useState<NotificationDefaults>(
    () =>
      cloneDefaults(
        NOTIFICATION_DEFAULTS,
      ),
  );

  const [
    routing,
    setRouting,
  ] = useState<
    NotificationRoutingSummary | undefined
  >(
    NOTIFICATION_ROUTING,
  );

  const [
    selectedChannel,
    setSelectedChannel,
  ] = useState<
    NotificationChannel | null
  >(null);

  const [
    selectedRule,
    setSelectedRule,
  ] = useState<
    NotificationRoutingRule | null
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
        suppression:
          draft.suppressionWindowMinutes <
            0 ||
          draft.suppressionWindowMinutes >
            1440
            ? "Suppression must be between 0 and 1,440 minutes."
            : undefined,

        escalationDelay:
          draft.escalationDelayMinutes <
            0 ||
          draft.escalationDelayMinutes >
            1440
            ? "Escalation delay must be between 0 and 1,440 minutes."
            : undefined,

        escalationRepeat:
          draft.escalationRepeatCount <
            0 ||
          draft.escalationRepeatCount >
            20
            ? "Escalation repeat count must be between 0 and 20."
            : undefined,

        quietStart:
          draft.quietHours.enabled &&
          !draft.quietHours.startTime
            ? "Quiet-hours start time is required."
            : undefined,

        quietEnd:
          draft.quietHours.enabled &&
          !draft.quietHours.endTime
            ? "Quiet-hours end time is required."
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
     Routing Summary
     ======================================================= */

  const routingSummary =
    useMemo(() => {
      const channels =
        routing?.channels ??
        [];

      const rules =
        routing?.rules ??
        [];


      return {
        channels:
          channels.length,

        healthy:
          channels.filter(
            (channel) =>
              channel.state ===
              "connected",
          ).length,

        unhealthy:
          channels.filter(
            (channel) =>
              channel.state ===
                "degraded" ||
              channel.state ===
                "error",
          ).length,

        enabledRules:
          rules.filter(
            (rule) =>
              rule.enabled,
          ).length,

        escalatedRules:
          rules.filter(
            (rule) =>
              rule.enabled &&
              rule.escalation?.enabled,
          ).length,

        quietHourRules:
          rules.filter(
            (rule) =>
              rule.enabled &&
              rule.quietHours?.enabled,
          ).length,
      };
    }, [routing]);


  /* =======================================================
     Draft Updates
     ======================================================= */

  function beginEdit() {
    setSaved(false);
    setSaveError(null);
    setConflict(false);
  }


  function updateDraft<
    Key extends keyof NotificationDefaults,
  >(
    key: Key,
    value: NotificationDefaults[Key],
  ) {
    beginEdit();

    setDraft(
      (current) => ({
        ...current,
        [key]: value,
      }),
    );
  }


  function updateQuietHours(
    update:
      Partial<NotificationQuietHours>,
  ) {
    beginEdit();

    setDraft(
      (current) => ({
        ...current,

        quietHours: {
          ...current.quietHours,
          ...update,
        },
      }),
    );
  }


  /* =======================================================
     Routing Actions
     ======================================================= */

  function handleRuleToggle(
    rule: NotificationRoutingRule,
    enabled: boolean,
  ) {
    if (!routing) {
      return;
    }

    setRouting({
      ...routing,

      rules:
        routing.rules?.map(
          (candidate) =>
            candidate.id ===
            rule.id
              ? {
                  ...candidate,
                  enabled,
                }
              : candidate,
        ),
    });


    setSelectedRule(
      (current) =>
        current?.id ===
        rule.id
          ? {
              ...current,
              enabled,
            }
          : current,
    );
  }


  function handleRuleMove(
    rule: NotificationRoutingRule,
    direction:
      | "up"
      | "down",
  ) {
    if (
      !routing?.rules?.length
    ) {
      return;
    }

    const ordered =
      [...routing.rules].sort(
        (
          left,
          right,
        ) =>
          left.order -
          right.order,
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


    const currentRule =
      ordered[index];

    const destinationRule =
      ordered[destination];

    const currentOrder =
      currentRule.order;


    ordered[index] = {
      ...currentRule,
      order:
        destinationRule.order,
    };

    ordered[destination] = {
      ...destinationRule,
      order:
        currentOrder,
    };


    setRouting({
      ...routing,
      rules: ordered,
    });
  }


  function handleCreateRule() {
    /*
     * Replace with a rule editor drawer or route once
     * mutation endpoints are connected.
     */
  }


  function handleChannelConfigure(
    channel: NotificationChannel,
  ) {
    setSelectedChannel(
      channel,
    );
  }


  async function handleChannelTest(
    channel: NotificationChannel,
  ) {
    /*
     * Production:
     *
     * POST /api/settings/notifications/channels/:id/test
     *
     * The server should send a clearly marked test event
     * through the authoritative delivery service.
     */
    await Promise.resolve();

    setSelectedChannel(
      channel,
    );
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
       * PUT /api/settings/notifications/defaults
       * If-Match: authoritativeDefaults.version
       *
       * Server responsibilities:
       *
       * - authenticate operator
       * - enforce settings.notifications:write
       * - validate severity and delivery policy
       * - validate quiet-hours zone/time semantics
       * - bound suppression/escalation values
       * - reject stale versions
       * - persist transactionally
       * - emit administrative audit event
       * - return normalized authoritative defaults
       */
      await Promise.resolve();


      const next:
        NotificationDefaults = {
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
          : "The notification settings service rejected the update.",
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
      className="settings-notifications-page"
    >

      {/* =================================================
          Header
          ================================================= */}

      <PageHeader
        eyebrow="Settings"
        title="Notifications"
        description="Configure notification defaults, routing channels, severity thresholds, digests, quiet hours, suppression, escalation behavior, incident creation, and ticket creation."
        status={
          <div className="settings-notifications-page__header-status">
            <StatusBadge
              status={
                routingSummary.unhealthy >
                  0
                  ? "warning"
                  : dirty
                    ? "warning"
                    : routing
                      ? "healthy"
                      : "unknown"
              }
              label={
                routingSummary.unhealthy >
                  0
                  ? "Delivery attention"
                  : dirty
                    ? "Unsaved changes"
                    : routing
                      ? "Routing current"
                      : "Awaiting routing data"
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
              title="Channels"
              icon={
                <BellRing
                  size={16}
                  strokeWidth={1.8}
                />
              }
            />

            <CardContent>
              <div className="settings-notifications-page__metric">
                <strong>
                  {routing
                    ? routingSummary.channels
                    : "--"}
                </strong>

                <span>
                  Configured destinations
                </span>
              </div>
            </CardContent>
          </Card>


          <Card>
            <CardHeader
              title="Healthy Channels"
              icon={
                <CheckCircle2
                  size={16}
                  strokeWidth={1.8}
                />
              }
            />

            <CardContent>
              <div className="settings-notifications-page__metric">
                <strong>
                  {routing
                    ? routingSummary.healthy
                    : "--"}
                </strong>

                <span>
                  Connected delivery channels
                </span>
              </div>
            </CardContent>
          </Card>


          <Card>
            <CardHeader
              title="Enabled Rules"
              icon={
                <Webhook
                  size={16}
                  strokeWidth={1.8}
                />
              }
            />

            <CardContent>
              <div className="settings-notifications-page__metric">
                <strong>
                  {routing
                    ? routingSummary.enabledRules
                    : "--"}
                </strong>

                <span>
                  Active routing rules
                </span>
              </div>
            </CardContent>
          </Card>


          <Card>
            <CardHeader
              title="Failures 24h"
              icon={
                <TriangleAlert
                  size={16}
                  strokeWidth={1.8}
                />
              }
            />

            <CardContent>
              <div className="settings-notifications-page__metric">
                <strong>
                  {routing
                    ? displayNumber(
                        routing.failures24h,
                      )
                    : "--"}
                </strong>

                <span>
                  Failed deliveries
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
          tone="info"
        >
          Notification defaults, channel configuration, routing-rule order, enablement, suppression, and escalation changes should be independently authorized and audit recorded. Delivery payloads must be redacted according to current data-handling policy.
        </SettingsChangeNotice>
      </ContentSection>


      {/* =================================================
          Defaults
          ================================================= */}

      <ContentSection>
        <SettingsSection
          title="Default Delivery Policy"
          description="Defaults applied when a more-specific notification rule does not override delivery behavior."
          icon={
            <BellRing
              size={16}
              strokeWidth={1.8}
            />
          }
        >
          <div className="settings-fields">
            <SettingsField
              label="Notifications enabled"
              description="Controls whether default notification routing is active. Explicit mandatory system controls may remain server-enforced."
              layout="inline"
            >
              <label className="settings-notifications-page__toggle">
                <input
                  type="checkbox"
                  checked={
                    draft.enabled
                  }
                  onChange={(event) =>
                    updateDraft(
                      "enabled",
                      event.target.checked,
                    )
                  }
                />

                <span aria-hidden="true" />

                <strong>
                  {draft.enabled
                    ? "Enabled"
                    : "Disabled"}
                </strong>
              </label>
            </SettingsField>


            <SettingsField
              label="Minimum severity"
              description="Default minimum severity eligible for delivery."
            >
              <select
                value={
                  draft.minimumSeverity
                }
                onChange={(event) =>
                  updateDraft(
                    "minimumSeverity",
                    event.target
                      .value as NotificationRoutingSeverity,
                  )
                }
              >
                {SEVERITY_OPTIONS.map(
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
              label="Delivery mode"
              description="Controls immediate and digest delivery when no rule overrides the default."
            >
              <select
                value={
                  draft.defaultDeliveryMode
                }
                onChange={(event) =>
                  updateDraft(
                    "defaultDeliveryMode",
                    event.target
                      .value as NotificationDeliveryMode,
                  )
                }
              >
                {DELIVERY_OPTIONS.map(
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
              label="Default digest"
              description="Digest cadence for rules that use digest delivery without a specific override."
            >
              <select
                value={
                  draft.defaultDigestFrequency
                }
                onChange={(event) =>
                  updateDraft(
                    "defaultDigestFrequency",
                    event.target
                      .value as NotificationDigestFrequency,
                  )
                }
              >
                {DIGEST_OPTIONS.map(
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
              label="Default time zone"
              description="Used for digest schedules and quiet-hours evaluation."
            >
              <select
                value={
                  draft.defaultTimeZone
                }
                onChange={(event) =>
                  updateDraft(
                    "defaultTimeZone",
                    event.target.value,
                  )
                }
              >
                {TIME_ZONE_OPTIONS.map(
                  (timeZone) => (
                    <option
                      key={timeZone}
                      value={timeZone}
                    >
                      {timeZone}
                    </option>
                  ),
                )}
              </select>
            </SettingsField>


            <SettingsField
              label="Suppression window"
              description="Suppress repeated equivalent notifications for this number of minutes unless a more-specific rule overrides it."
              error={
                errors.suppression
              }
            >
              <input
                type="number"
                min={0}
                max={1440}
                value={
                  draft.suppressionWindowMinutes
                }
                onChange={(event) =>
                  updateDraft(
                    "suppressionWindowMinutes",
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
          Quiet Hours
          ================================================= */}

      <ContentSection>
        <SettingsSection
          title="Quiet Hours"
          description="Reduce non-critical notification delivery during configured hours while allowing explicitly exempted critical events."
          icon={
            <Moon
              size={16}
              strokeWidth={1.8}
            />
          }
          warning={
            draft.quietHours.enabled &&
            !draft.quietHours.allowCritical
              ? "Critical events will also be subject to quiet hours unless individual routing rules override this setting."
              : undefined
          }
        >
          <div className="settings-fields">
            <SettingsField
              label="Quiet hours enabled"
              layout="inline"
            >
              <label className="settings-notifications-page__toggle">
                <input
                  type="checkbox"
                  checked={
                    draft.quietHours.enabled
                  }
                  onChange={(event) =>
                    updateQuietHours({
                      enabled:
                        event.target.checked,
                    })
                  }
                />

                <span aria-hidden="true" />

                <strong>
                  {draft.quietHours.enabled
                    ? "Enabled"
                    : "Disabled"}
                </strong>
              </label>
            </SettingsField>


            <SettingsField
              label="Allow critical events"
              description="Permit critical notifications to bypass default quiet hours."
              layout="inline"
            >
              <label className="settings-notifications-page__toggle">
                <input
                  type="checkbox"
                  checked={
                    draft.quietHours.allowCritical ??
                    false
                  }
                  onChange={(event) =>
                    updateQuietHours({
                      allowCritical:
                        event.target.checked,
                    })
                  }
                />

                <span aria-hidden="true" />

                <strong>
                  {draft.quietHours.allowCritical
                    ? "Allowed"
                    : "Suppressed"}
                </strong>
              </label>
            </SettingsField>


            <SettingsField
              label="Start time"
              error={
                errors.quietStart
              }
            >
              <input
                type="time"
                value={
                  draft.quietHours.startTime ??
                  ""
                }
                disabled={
                  !draft.quietHours.enabled
                }
                onChange={(event) =>
                  updateQuietHours({
                    startTime:
                      event.target.value,
                  })
                }
              />
            </SettingsField>


            <SettingsField
              label="End time"
              error={
                errors.quietEnd
              }
            >
              <input
                type="time"
                value={
                  draft.quietHours.endTime ??
                  ""
                }
                disabled={
                  !draft.quietHours.enabled
                }
                onChange={(event) =>
                  updateQuietHours({
                    endTime:
                      event.target.value,
                  })
                }
              />
            </SettingsField>


            <SettingsField
              label="Quiet-hours time zone"
            >
              <select
                value={
                  draft.quietHours.timeZone ??
                  draft.defaultTimeZone
                }
                disabled={
                  !draft.quietHours.enabled
                }
                onChange={(event) =>
                  updateQuietHours({
                    timeZone:
                      event.target.value,
                  })
                }
              >
                {TIME_ZONE_OPTIONS.map(
                  (timeZone) => (
                    <option
                      key={timeZone}
                      value={timeZone}
                    >
                      {timeZone}
                    </option>
                  ),
                )}
              </select>
            </SettingsField>
          </div>
        </SettingsSection>
      </ContentSection>


      {/* =================================================
          Escalation
          ================================================= */}

      <ContentSection>
        <SettingsSection
          title="Escalation Defaults"
          description="Default escalation behavior for rules that opt into escalation but do not define more-specific timing."
          icon={
            <Clock3
              size={16}
              strokeWidth={1.8}
            />
          }
        >
          <div className="settings-fields">
            <SettingsField
              label="Escalation enabled"
              layout="inline"
            >
              <label className="settings-notifications-page__toggle">
                <input
                  type="checkbox"
                  checked={
                    draft.escalationEnabled
                  }
                  onChange={(event) =>
                    updateDraft(
                      "escalationEnabled",
                      event.target.checked,
                    )
                  }
                />

                <span aria-hidden="true" />

                <strong>
                  {draft.escalationEnabled
                    ? "Enabled"
                    : "Disabled"}
                </strong>
              </label>
            </SettingsField>


            <SettingsField
              label="Stop after acknowledgement"
              description="Stop subsequent escalation attempts after an authoritative acknowledgement event."
              layout="inline"
            >
              <label className="settings-notifications-page__toggle">
                <input
                  type="checkbox"
                  checked={
                    draft.stopEscalationWhenAcknowledged
                  }
                  onChange={(event) =>
                    updateDraft(
                      "stopEscalationWhenAcknowledged",
                      event.target.checked,
                    )
                  }
                />

                <span aria-hidden="true" />

                <strong>
                  {draft.stopEscalationWhenAcknowledged
                    ? "Enabled"
                    : "Disabled"}
                </strong>
              </label>
            </SettingsField>


            <SettingsField
              label="Escalation delay"
              description="Minutes before the next escalation target is notified."
              error={
                errors.escalationDelay
              }
            >
              <input
                type="number"
                min={0}
                max={1440}
                disabled={
                  !draft.escalationEnabled
                }
                value={
                  draft.escalationDelayMinutes
                }
                onChange={(event) =>
                  updateDraft(
                    "escalationDelayMinutes",
                    Number(
                      event.target.value,
                    ),
                  )
                }
              />
            </SettingsField>


            <SettingsField
              label="Repeat count"
              description="Maximum default repeat attempts after the first escalation."
              error={
                errors.escalationRepeat
              }
            >
              <input
                type="number"
                min={0}
                max={20}
                disabled={
                  !draft.escalationEnabled
                }
                value={
                  draft.escalationRepeatCount
                }
                onChange={(event) =>
                  updateDraft(
                    "escalationRepeatCount",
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
          Automation
          ================================================= */}

      <ContentSection>
        <SettingsSection
          title="Critical Event Automation"
          description="Default downstream workflow creation for critical events. Individual routing rules may apply narrower behavior."
          icon={
            <TicketCheck
              size={16}
              strokeWidth={1.8}
            />
          }
          warning="Creating an incident or ticket must still be authorized by the receiving service and should use idempotency keys to prevent duplicates during retries."
        >
          <div className="settings-notifications-page__automation">
            <SettingsField
              label="Create incident"
              description="Create an incident for critical events that match applicable routing policy."
              layout="inline"
            >
              <label className="settings-notifications-page__toggle">
                <input
                  type="checkbox"
                  checked={
                    draft.createIncidentForCritical
                  }
                  onChange={(event) =>
                    updateDraft(
                      "createIncidentForCritical",
                      event.target.checked,
                    )
                  }
                />

                <span aria-hidden="true" />

                <strong>
                  {draft.createIncidentForCritical
                    ? "Enabled"
                    : "Disabled"}
                </strong>
              </label>
            </SettingsField>


            <SettingsField
              label="Create ticket"
              description="Create a ticket in the configured ticketing integration for critical events."
              layout="inline"
            >
              <label className="settings-notifications-page__toggle">
                <input
                  type="checkbox"
                  checked={
                    draft.createTicketForCritical
                  }
                  onChange={(event) =>
                    updateDraft(
                      "createTicketForCritical",
                      event.target.checked,
                    )
                  }
                />

                <span aria-hidden="true" />

                <strong>
                  {draft.createTicketForCritical
                    ? "Enabled"
                    : "Disabled"}
                </strong>
              </label>
            </SettingsField>


            <SettingsField
              label="Integration failures"
              description="Route integration degradation and synchronization failures through notification policy."
              layout="inline"
            >
              <label className="settings-notifications-page__toggle">
                <input
                  type="checkbox"
                  checked={
                    draft.notifyOnIntegrationFailure
                  }
                  onChange={(event) =>
                    updateDraft(
                      "notifyOnIntegrationFailure",
                      event.target.checked,
                    )
                  }
                />

                <span aria-hidden="true" />

                <strong>
                  {draft.notifyOnIntegrationFailure
                    ? "Notify"
                    : "Ignore"}
                </strong>
              </label>
            </SettingsField>


            <SettingsField
              label="System health"
              description="Route system-health events through notification policy."
              layout="inline"
            >
              <label className="settings-notifications-page__toggle">
                <input
                  type="checkbox"
                  checked={
                    draft.notifyOnSystemHealth
                  }
                  onChange={(event) =>
                    updateDraft(
                      "notifyOnSystemHealth",
                      event.target.checked,
                    )
                  }
                />

                <span aria-hidden="true" />

                <strong>
                  {draft.notifyOnSystemHealth
                    ? "Notify"
                    : "Ignore"}
                </strong>
              </label>
            </SettingsField>
          </div>
        </SettingsSection>
      </ContentSection>


      {/* =================================================
          Routing
          ================================================= */}

      <ContentSection>
        <SettingsSection
          title="Channels and Routing Rules"
          description="Inspect configured destinations and ordered event-routing behavior."
          icon={
            <Webhook
              size={16}
              strokeWidth={1.8}
            />
          }
        >
          <NotificationRoutingPanel
            routing={
              routing
            }
            onChannelSelect={
              setSelectedChannel
            }
            onChannelConfigure={
              handleChannelConfigure
            }
            onChannelTest={
              handleChannelTest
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
          />
        </SettingsSection>
      </ContentSection>


      {/* =================================================
          Channel Detail
          ================================================= */}

      <DetailDrawer
        open={
          selectedChannel !==
          null
        }
        title={
          selectedChannel?.name ??
          "Notification Channel"
        }
        description={
          selectedChannel?.description
        }
        eyebrow={
          selectedChannel
            ? `${notificationChannelTypeLabel(
                selectedChannel.type,
              )} · ${selectedChannel.id}`
            : "Notification Channel"
        }
        status={
          selectedChannel ? (
            <StatusBadge
              status={
                selectedChannel.status ??
                notificationChannelStateStatus(
                  selectedChannel.state,
                )
              }
              label={
                notificationChannelStateLabel(
                  selectedChannel.state,
                )
              }
              size="sm"
              showDot
            />
          ) : undefined
        }
        size="md"
        onClose={() =>
          setSelectedChannel(
            null,
          )
        }
      >
        {selectedChannel && (
          <div className="settings-notifications-page__detail">
            <div className="detail-drawer__section">
              <h3 className="detail-drawer__section-title">
                Channel
              </h3>

              <div className="detail-drawer__field">
                <span className="detail-drawer__field-label">
                  Channel ID
                </span>

                <span className="detail-drawer__field-value monospace">
                  {selectedChannel.id}
                </span>
              </div>

              <div className="detail-drawer__field">
                <span className="detail-drawer__field-label">
                  Type
                </span>

                <span className="detail-drawer__field-value">
                  {notificationChannelTypeLabel(
                    selectedChannel.type,
                  )}
                </span>
              </div>

              <div className="detail-drawer__field">
                <span className="detail-drawer__field-label">
                  Destination
                </span>

                <span className="detail-drawer__field-value monospace">
                  {selectedChannel.destination ??
                    "--"}
                </span>
              </div>

              <div className="detail-drawer__field">
                <span className="detail-drawer__field-label">
                  Environment
                </span>

                <span className="detail-drawer__field-value">
                  {selectedChannel.environment ??
                    "--"}
                </span>
              </div>

              <div className="detail-drawer__field">
                <span className="detail-drawer__field-label">
                  Configured By
                </span>

                <span className="detail-drawer__field-value">
                  {selectedChannel.configuredBy ??
                    "--"}
                </span>
              </div>
            </div>


            <div className="settings-notifications-page__detail-grid">
              <div>
                <span>
                  Delivered 24h
                </span>

                <strong>
                  {displayNumber(
                    selectedChannel.deliveries24h,
                  )}
                </strong>
              </div>

              <div>
                <span>
                  Failed 24h
                </span>

                <strong>
                  {displayNumber(
                    selectedChannel.failures24h,
                  )}
                </strong>
              </div>

              <div>
                <span>
                  Last Delivery
                </span>

                <strong>
                  {formatTimestamp(
                    selectedChannel.lastDeliveryAt,
                  )}
                </strong>
              </div>

              <div>
                <span>
                  Last Success
                </span>

                <strong>
                  {formatTimestamp(
                    selectedChannel.lastSuccessfulDeliveryAt,
                  )}
                </strong>
              </div>
            </div>


            <div className="settings-notifications-page__boundary">
              <ShieldCheck
                size={16}
                strokeWidth={1.8}
                aria-hidden="true"
              />

              <div>
                <strong>
                  Destination credentials remain protected
                </strong>

                <span>
                  Channel metadata may identify a destination, but existing SMTP passwords, webhook secrets, OAuth tokens, PagerDuty integration keys, and similar reusable credentials must never be returned to this drawer.
                </span>
              </div>
            </div>
          </div>
        )}
      </DetailDrawer>


      {/* =================================================
          Rule Detail
          ================================================= */}

      <DetailDrawer
        open={
          selectedRule !== null
        }
        title={
          selectedRule?.name ??
          "Routing Rule"
        }
        description={
          selectedRule?.description
        }
        eyebrow={
          selectedRule
            ? `Routing rule · ${selectedRule.id}`
            : "Routing Rule"
        }
        status={
          selectedRule ? (
            <StatusBadge
              status={
                selectedRule.enabled
                  ? "healthy"
                  : "unknown"
              }
              label={
                selectedRule.enabled
                  ? "Enabled"
                  : "Disabled"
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
          <div className="settings-notifications-page__detail">

            <div className="settings-notifications-page__detail-summary">
              <div>
                <span>
                  Minimum Severity
                </span>

                <StatusBadge
                  status={
                    notificationSeverityStatus(
                      selectedRule.minimumSeverity,
                    )
                  }
                  label={
                    notificationSeverityLabel(
                      selectedRule.minimumSeverity,
                    )
                  }
                  size="sm"
                />
              </div>

              <div>
                <span>
                  Delivery
                </span>

                <StatusBadge
                  status={
                    notificationDeliveryStatus(
                      selectedRule.deliveryMode,
                    )
                  }
                  label={
                    notificationDeliveryLabel(
                      selectedRule.deliveryMode,
                    )
                  }
                  size="sm"
                />
              </div>

              <div>
                <span>
                  Digest
                </span>

                <strong>
                  {notificationDigestLabel(
                    selectedRule.digestFrequency,
                  )}
                </strong>
              </div>
            </div>


            <div className="detail-drawer__section">
              <h3 className="detail-drawer__section-title">
                Event Selection
              </h3>

              <div className="settings-notifications-page__chips">
                {selectedRule.eventTypes.map(
                  (eventType) => (
                    <span
                      key={`${selectedRule.id}:${eventType}`}
                    >
                      {notificationEventTypeLabel(
                        eventType,
                      )}
                    </span>
                  ),
                )}
              </div>
            </div>


            <div className="detail-drawer__section">
              <h3 className="detail-drawer__section-title">
                Scope
              </h3>

              <div className="detail-drawer__field">
                <span className="detail-drawer__field-label">
                  Environments
                </span>

                <span className="detail-drawer__field-value">
                  {selectedRule.environments?.length
                    ? selectedRule.environments.join(
                        ", ",
                      )
                    : "All environments"}
                </span>
              </div>

              <div className="detail-drawer__field">
                <span className="detail-drawer__field-label">
                  Resource Types
                </span>

                <span className="detail-drawer__field-value">
                  {selectedRule.resourceTypes?.length
                    ? selectedRule.resourceTypes.join(
                        ", ",
                      )
                    : "All resource types"}
                </span>
              </div>

              <div className="detail-drawer__field">
                <span className="detail-drawer__field-label">
                  Owner Teams
                </span>

                <span className="detail-drawer__field-value">
                  {selectedRule.ownerTeams?.length
                    ? selectedRule.ownerTeams.join(
                        ", ",
                      )
                    : "All owners"}
                </span>
              </div>
            </div>


            <div className="detail-drawer__section">
              <h3 className="detail-drawer__section-title">
                Delivery
              </h3>

              <div className="settings-notifications-page__detail-grid">
                <div>
                  <span>
                    Suppression
                  </span>

                  <strong>
                    {selectedRule.suppressionWindowMinutes ===
                      undefined ||
                    selectedRule.suppressionWindowMinutes ===
                      null
                      ? "--"
                      : `${selectedRule.suppressionWindowMinutes}m`}
                  </strong>
                </div>

                <div>
                  <span>
                    Escalation
                  </span>

                  <strong>
                    {selectedRule.escalation?.enabled
                      ? `${selectedRule.escalation.delayMinutes ?? 0}m`
                      : "Disabled"}
                  </strong>
                </div>

                <div>
                  <span>
                    Incident
                  </span>

                  <strong>
                    {selectedRule.createIncident
                      ? "Create"
                      : "No"}
                  </strong>
                </div>

                <div>
                  <span>
                    Ticket
                  </span>

                  <strong>
                    {selectedRule.createTicket
                      ? "Create"
                      : "No"}
                  </strong>
                </div>
              </div>
            </div>


            <div className="settings-notifications-page__boundary">
              <ShieldCheck
                size={16}
                strokeWidth={1.8}
                aria-hidden="true"
              />

              <div>
                <strong>
                  Routing evaluation remains server-authoritative
                </strong>

                <span>
                  Rule order displayed here is configuration metadata. Matching, suppression, quiet hours, escalation, payload redaction, incident creation, ticket creation, and delivery must be evaluated against authoritative events by backend services.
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
            ? "Resolve notification validation errors before saving."
            : saveError
        }
        conflict={conflict}
        conflictMessage="Notification defaults changed after this page loaded. Reload the authoritative configuration before saving."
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
        saveLabel="Save notification defaults"
        message={
          dirty
            ? "Default delivery, digest, quiet-hours, suppression, and escalation settings will be validated and persisted together."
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


export default SettingsNotificationsPage;
