import {
  AlertOctagon,
  BellRing,
  CheckCircle2,
  ChevronDown,
  ChevronUp,
  Mail,
  MessageSquare,
  MoreHorizontal,
  PauseCircle,
  PhoneCall,
  Server,
  ShieldCheck,
  TicketCheck,
  TriangleAlert,
  Webhook,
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

import "./NotificationRoutingPanel.css";


/* =========================================================
   OSHA Console
   Notification Routing Panel
   ========================================================= */

export type NotificationChannelType =
  | "email"
  | "microsoft-teams"
  | "slack"
  | "pagerduty"
  | "servicenow"
  | "webhook"
  | "sms"
  | "other";


export type NotificationChannelState =
  | "connected"
  | "degraded"
  | "disconnected"
  | "disabled"
  | "error"
  | "unknown";


export type NotificationRoutingSeverity =
  | "critical"
  | "high"
  | "medium"
  | "low"
  | "info";


export type NotificationDeliveryMode =
  | "immediate"
  | "digest"
  | "both"
  | "disabled";


export type NotificationDigestFrequency =
  | "15-minutes"
  | "30-minutes"
  | "hourly"
  | "daily"
  | "weekly"
  | "none";


export type NotificationEventType =
  | "security-finding"
  | "vulnerability"
  | "identity-risk"
  | "secret-exposure"
  | "policy-violation"
  | "incident"
  | "audit-event"
  | "system-health"
  | "integration-health"
  | "other";


/* =========================================================
   Models
   ========================================================= */

export interface NotificationChannel {
  id: string;

  name: string;

  type: NotificationChannelType;

  state: NotificationChannelState;

  status?: OperationalStatus;

  destination?: string;

  description?: string;

  environment?: string;

  configuredBy?: string;

  configuredAt?: string;

  lastDeliveryAt?: string;

  lastSuccessfulDeliveryAt?: string;

  deliveries24h?: number | null;

  failures24h?: number | null;

  managed?: boolean;

  readOnly?: boolean;

  error?: string;
}


export interface NotificationQuietHours {
  enabled: boolean;

  timeZone?: string;

  startTime?: string;

  endTime?: string;

  days?: Array<
    | "monday"
    | "tuesday"
    | "wednesday"
    | "thursday"
    | "friday"
    | "saturday"
    | "sunday"
  >;

  allowCritical?: boolean;
}


export interface NotificationEscalation {
  enabled: boolean;

  delayMinutes?: number | null;

  channelIds?: string[];

  repeatCount?: number | null;

  stopWhenAcknowledged?: boolean;
}


export interface NotificationRoutingRule {
  id: string;

  name: string;

  description?: string;

  enabled: boolean;

  order: number;

  eventTypes: NotificationEventType[];

  minimumSeverity: NotificationRoutingSeverity;

  environments?: string[];

  resourceTypes?: string[];

  ownerTeams?: string[];

  sourceIds?: string[];

  channelIds: string[];

  deliveryMode: NotificationDeliveryMode;

  digestFrequency?: NotificationDigestFrequency;

  escalation?: NotificationEscalation;

  quietHours?: NotificationQuietHours;

  suppressionWindowMinutes?: number | null;

  createIncident?: boolean;

  createTicket?: boolean;

  updatedAt?: string;

  updatedBy?: string;

  readOnly?: boolean;
}


export interface NotificationRoutingSummary {
  status?: OperationalStatus;

  totalChannels?: number | null;

  healthyChannels?: number | null;

  degradedChannels?: number | null;

  failedChannels?: number | null;

  enabledRules?: number | null;

  disabledRules?: number | null;

  immediateRules?: number | null;

  digestRules?: number | null;

  escalatedRules?: number | null;

  deliveries24h?: number | null;

  failures24h?: number | null;

  suppressed24h?: number | null;

  lastDeliveryAt?: string;

  channels?: NotificationChannel[];

  rules?: NotificationRoutingRule[];
}


export interface NotificationRoutingPanelProps {
  routing?: NotificationRoutingSummary;

  loading?: boolean;

  title?: string;

  description?: string;

  onChannelSelect?: (
    channel: NotificationChannel,
  ) => void;

  onChannelConfigure?: (
    channel: NotificationChannel,
  ) => void;

  onChannelTest?: (
    channel: NotificationChannel,
  ) => void;

  onRuleSelect?: (
    rule: NotificationRoutingRule,
  ) => void;

  onRuleToggle?: (
    rule: NotificationRoutingRule,
    enabled: boolean,
  ) => void;

  onRuleMove?: (
    rule: NotificationRoutingRule,
    direction: "up" | "down",
  ) => void;

  onCreateRule?: () => void;

  className?: string;
}


/* =========================================================
   Labels
   ========================================================= */

export function notificationChannelTypeLabel(
  value: NotificationChannelType,
): string {
  switch (value) {
    case "email":
      return "Email";

    case "microsoft-teams":
      return "Microsoft Teams";

    case "slack":
      return "Slack";

    case "pagerduty":
      return "PagerDuty";

    case "servicenow":
      return "ServiceNow";

    case "webhook":
      return "Webhook";

    case "sms":
      return "SMS";

    default:
      return "Other";
  }
}


export function notificationChannelStateLabel(
  value: NotificationChannelState,
): string {
  switch (value) {
    case "connected":
      return "Connected";

    case "degraded":
      return "Degraded";

    case "disconnected":
      return "Disconnected";

    case "disabled":
      return "Disabled";

    case "error":
      return "Error";

    default:
      return "Unknown";
  }
}


export function notificationChannelStateStatus(
  value: NotificationChannelState,
): OperationalStatus {
  switch (value) {
    case "connected":
      return "healthy";

    case "degraded":
      return "warning";

    case "error":
      return "critical";

    case "disconnected":
    case "disabled":
      return "info";

    default:
      return "unknown";
  }
}


export function notificationSeverityLabel(
  value: NotificationRoutingSeverity,
): string {
  switch (value) {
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


export function notificationSeverityStatus(
  value: NotificationRoutingSeverity,
): OperationalStatus {
  switch (value) {
    case "critical":
    case "high":
      return "critical";

    case "medium":
      return "warning";

    case "low":
    case "info":
      return "info";
  }
}


export function notificationDeliveryLabel(
  value: NotificationDeliveryMode,
): string {
  switch (value) {
    case "immediate":
      return "Immediate";

    case "digest":
      return "Digest";

    case "both":
      return "Immediate + Digest";

    case "disabled":
      return "Disabled";
  }
}


export function notificationDeliveryStatus(
  value: NotificationDeliveryMode,
): OperationalStatus {
  switch (value) {
    case "immediate":
      return "warning";

    case "digest":
    case "both":
      return "info";

    case "disabled":
      return "unknown";
  }
}


export function notificationDigestLabel(
  value?: NotificationDigestFrequency,
): string {
  switch (value) {
    case "15-minutes":
      return "Every 15 minutes";

    case "30-minutes":
      return "Every 30 minutes";

    case "hourly":
      return "Hourly";

    case "daily":
      return "Daily";

    case "weekly":
      return "Weekly";

    case "none":
      return "No digest";

    default:
      return "Not configured";
  }
}


export function notificationEventTypeLabel(
  value: NotificationEventType,
): string {
  switch (value) {
    case "security-finding":
      return "Security Finding";

    case "vulnerability":
      return "Vulnerability";

    case "identity-risk":
      return "Identity Risk";

    case "secret-exposure":
      return "Secret Exposure";

    case "policy-violation":
      return "Policy Violation";

    case "incident":
      return "Incident";

    case "audit-event":
      return "Audit Event";

    case "system-health":
      return "System Health";

    case "integration-health":
      return "Integration Health";

    default:
      return "Other";
  }
}


/* =========================================================
   Helpers
   ========================================================= */

function channelIcon(
  type: NotificationChannelType,
): LucideIcon {
  switch (type) {
    case "email":
      return Mail;

    case "microsoft-teams":
    case "slack":
      return MessageSquare;

    case "pagerduty":
      return PhoneCall;

    case "servicenow":
      return TicketCheck;

    case "webhook":
      return Webhook;

    case "sms":
      return BellRing;

    default:
      return MoreHorizontal;
  }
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


function channelName(
  channelId: string,
  channels: NotificationChannel[],
): string {
  return (
    channels.find(
      (channel) =>
        channel.id === channelId,
    )?.name ??
    channelId
  );
}


/* =========================================================
   Loading
   ========================================================= */

function NotificationRuleSkeleton() {
  return (
    <div
      className="notification-routing-panel__rule notification-routing-panel__rule--loading"
      aria-hidden="true"
    >
      <div className="notification-routing-panel__skeleton-index" />

      <div className="notification-routing-panel__skeleton-copy">
        <div className="notification-routing-panel__skeleton notification-routing-panel__skeleton--title" />

        <div className="notification-routing-panel__skeleton notification-routing-panel__skeleton--description" />

        <div className="notification-routing-panel__skeleton notification-routing-panel__skeleton--metadata" />
      </div>
    </div>
  );
}


/* =========================================================
   NotificationRoutingPanel
   ========================================================= */

export function NotificationRoutingPanel({
  routing,
  loading = false,
  title = "Notification Routing",
  description = "Route operational and security events by severity, environment, event type, ownership, delivery mode, escalation, quiet hours, and suppression policy.",
  onChannelSelect,
  onChannelConfigure,
  onChannelTest,
  onRuleSelect,
  onRuleToggle,
  onRuleMove,
  onCreateRule,
  className,
}: NotificationRoutingPanelProps) {
  const channels =
    routing?.channels ??
    [];

  const rules =
    [...(
      routing?.rules ??
      []
    )].sort(
      (left, right) =>
        left.order -
        right.order,
    );


  const classes = [
    "notification-routing-panel",
  ];

  if (className) {
    classes.push(
      className,
    );
  }


  return (
    <div
      className={classes.join(" ")}
      aria-busy={loading}
    >
      {loading && (
        <span
          className="notification-routing-panel__sr-only"
          role="status"
        >
          Loading notification routing.
        </span>
      )}


      {/* =================================================
          Header
          ================================================= */}

      <div className="notification-routing-panel__header">
        <div className="notification-routing-panel__heading">
          <div
            className="notification-routing-panel__heading-icon"
            aria-hidden="true"
          >
            <BellRing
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
              <BellRing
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

      <div className="notification-routing-panel__summary">
        <div>
          <BellRing
            size={15}
            strokeWidth={1.8}
            aria-hidden="true"
          />

          <span>
            Enabled Rules
          </span>

          <strong>
            {loading
              ? "--"
              : displayNumber(
                  routing?.enabledRules,
                )}
          </strong>
        </div>

        <div>
          <CheckCircle2
            size={15}
            strokeWidth={1.8}
            aria-hidden="true"
          />

          <span>
            Healthy Channels
          </span>

          <strong>
            {loading
              ? "--"
              : displayNumber(
                  routing?.healthyChannels,
                )}
          </strong>
        </div>

        <div>
          <Server
            size={15}
            strokeWidth={1.8}
            aria-hidden="true"
          />

          <span>
            Deliveries 24h
          </span>

          <strong>
            {loading
              ? "--"
              : displayNumber(
                  routing?.deliveries24h,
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
            Failures 24h
          </span>

          <strong>
            {loading
              ? "--"
              : displayNumber(
                  routing?.failures24h,
                )}
          </strong>
        </div>
      </div>


      {/* =================================================
          Channels
          ================================================= */}

      <div className="notification-routing-panel__section">
        <div className="notification-routing-panel__section-heading">
          <div>
            <h4>
              Delivery Channels
            </h4>

            <span>
              Configured destinations and current delivery health.
            </span>
          </div>

          {!loading && (
            <strong>
              {channels.length}
            </strong>
          )}
        </div>


        {!loading &&
        channels.length === 0 ? (
          <EmptyState
            title="No notification channels"
            description="Email, Microsoft Teams, Slack, PagerDuty, ServiceNow, SMS, and webhook destinations will appear here after they are configured."
            icon={
              <BellRing
                size={24}
                strokeWidth={1.8}
              />
            }
            compact
          />
        ) : !loading ? (
          <div className="notification-routing-panel__channels">
            {channels.map(
              (channel) => {
                const Icon =
                  channelIcon(
                    channel.type,
                  );

                return (
                  <article
                    key={channel.id}
                    className={[
                      "notification-routing-panel__channel",
                      `notification-routing-panel__channel--${channel.state}`,
                    ].join(" ")}
                  >
                    <button
                      type="button"
                      className="notification-routing-panel__channel-identity"
                      onClick={() =>
                        onChannelSelect?.(
                          channel,
                        )
                      }
                    >
                      <div
                        className="notification-routing-panel__channel-icon"
                        aria-hidden="true"
                      >
                        <Icon
                          size={17}
                          strokeWidth={1.8}
                        />
                      </div>

                      <div>
                        <span>
                          {notificationChannelTypeLabel(
                            channel.type,
                          )}
                        </span>

                        <strong>
                          {channel.name}
                        </strong>

                        <small>
                          {channel.destination ??
                            "Destination metadata unavailable"}
                        </small>
                      </div>
                    </button>


                    <StatusBadge
                      status={
                        channel.status ??
                        notificationChannelStateStatus(
                          channel.state,
                        )
                      }
                      label={
                        notificationChannelStateLabel(
                          channel.state,
                        )
                      }
                      size="sm"
                      showDot
                    />


                    <div className="notification-routing-panel__channel-meta">
                      <span>
                        Last Delivery{" "}
                        <strong>
                          {formatTimestamp(
                            channel.lastDeliveryAt,
                          )}
                        </strong>
                      </span>

                      <span>
                        Sent 24h{" "}
                        <strong>
                          {displayNumber(
                            channel.deliveries24h,
                          )}
                        </strong>
                      </span>

                      <span>
                        Failed 24h{" "}
                        <strong>
                          {displayNumber(
                            channel.failures24h,
                          )}
                        </strong>
                      </span>
                    </div>


                    {channel.error && (
                      <div
                        className="notification-routing-panel__channel-error"
                        role="alert"
                      >
                        <TriangleAlert
                          size={13}
                          strokeWidth={1.8}
                          aria-hidden="true"
                        />

                        <span>
                          {channel.error}
                        </span>
                      </div>
                    )}


                    <div className="notification-routing-panel__channel-actions">
                      {channel.managed && (
                        <span className="notification-routing-panel__managed">
                          <ShieldCheck
                            size={11}
                            strokeWidth={1.8}
                            aria-hidden="true"
                          />

                          Managed
                        </span>
                      )}

                      {onChannelTest && (
                        <Button
                          type="button"
                          variant="secondary"
                          size="sm"
                          disabled={
                            loading ||
                            channel.state !==
                              "connected"
                          }
                          onClick={() =>
                            onChannelTest(
                              channel,
                            )
                          }
                          leftIcon={
                            <BellRing
                              size={13}
                              strokeWidth={1.8}
                            />
                          }
                        >
                          Test
                        </Button>
                      )}

                      {onChannelConfigure && (
                        <Button
                          type="button"
                          variant="secondary"
                          size="sm"
                          disabled={
                            loading ||
                            channel.readOnly
                          }
                          onClick={() =>
                            onChannelConfigure(
                              channel,
                            )
                          }
                        >
                          Configure
                        </Button>
                      )}
                    </div>
                  </article>
                );
              },
            )}
          </div>
        ) : null}
      </div>


      {/* =================================================
          Rules
          ================================================= */}

      <div className="notification-routing-panel__section">
        <div className="notification-routing-panel__section-heading">
          <div>
            <h4>
              Ordered Routing Rules
            </h4>

            <span>
              Rules are evaluated in ascending order. The backend remains authoritative for matching, suppression, escalation, and delivery.
            </span>
          </div>

          {!loading && (
            <strong>
              {rules.length}
            </strong>
          )}
        </div>


        {loading ? (
          <div className="notification-routing-panel__rules">
            {Array.from({
              length: 4,
            }).map((_, index) => (
              <NotificationRuleSkeleton
                key={index}
              />
            ))}
          </div>
        ) : rules.length === 0 ? (
          <EmptyState
            title="No routing rules"
            description="Create a routing rule to direct security, incident, health, integration, or audit events to configured delivery channels."
            icon={
              <Webhook
                size={24}
                strokeWidth={1.8}
              />
            }
            compact
          />
        ) : (
          <div className="notification-routing-panel__rules">
            {rules.map(
              (
                rule,
                index,
              ) => (
                <article
                  key={rule.id}
                  className={[
                    "notification-routing-panel__rule",
                    rule.enabled
                      ? "notification-routing-panel__rule--enabled"
                      : "notification-routing-panel__rule--disabled",
                  ].join(" ")}
                >
                  {/* =======================================
                      Order
                      ======================================= */}

                  <div className="notification-routing-panel__rule-order">
                    <strong>
                      {index + 1}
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
                      <ChevronUp
                        size={13}
                        strokeWidth={1.8}
                        aria-hidden="true"
                      />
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
                      <ChevronDown
                        size={13}
                        strokeWidth={1.8}
                        aria-hidden="true"
                      />
                    </button>
                  </div>


                  {/* =======================================
                      Rule
                      ======================================= */}

                  <button
                    type="button"
                    className="notification-routing-panel__rule-copy"
                    onClick={() =>
                      onRuleSelect?.(
                        rule,
                      )
                    }
                  >
                    <div className="notification-routing-panel__rule-heading">
                      <div>
                        <span>
                          Rule {rule.order}
                        </span>

                        <strong>
                          {rule.name}
                        </strong>
                      </div>

                      <StatusBadge
                        status={
                          rule.enabled
                            ? "healthy"
                            : "unknown"
                        }
                        label={
                          rule.enabled
                            ? "Enabled"
                            : "Disabled"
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


                    <div className="notification-routing-panel__rule-badges">
                      <StatusBadge
                        status={
                          notificationSeverityStatus(
                            rule.minimumSeverity,
                          )
                        }
                        label={`${notificationSeverityLabel(
                          rule.minimumSeverity,
                        )}+`}
                        size="sm"
                      />

                      <StatusBadge
                        status={
                          notificationDeliveryStatus(
                            rule.deliveryMode,
                          )
                        }
                        label={
                          notificationDeliveryLabel(
                            rule.deliveryMode,
                          )
                        }
                        size="sm"
                      />

                      {rule.deliveryMode !==
                        "immediate" &&
                        rule.deliveryMode !==
                          "disabled" && (
                        <StatusBadge
                          status="info"
                          label={
                            notificationDigestLabel(
                              rule.digestFrequency,
                            )
                          }
                          size="sm"
                        />
                      )}

                      {rule.escalation?.enabled && (
                        <StatusBadge
                          status="warning"
                          label={`Escalate after ${
                            rule.escalation.delayMinutes ??
                            0
                          }m`}
                          size="sm"
                        />
                      )}

                      {rule.quietHours?.enabled && (
                        <StatusBadge
                          status="info"
                          label="Quiet hours"
                          size="sm"
                        />
                      )}
                    </div>


                    <div className="notification-routing-panel__rule-meta">
                      <span>
                        Events{" "}
                        <strong>
                          {rule.eventTypes
                            .map(
                              notificationEventTypeLabel,
                            )
                            .join(", ")}
                        </strong>
                      </span>

                      <span>
                        Environments{" "}
                        <strong>
                          {rule.environments?.length
                            ? rule.environments.join(
                                ", ",
                              )
                            : "All"}
                        </strong>
                      </span>

                      <span>
                        Channels{" "}
                        <strong>
                          {rule.channelIds
                            .map(
                              (channelId) =>
                                channelName(
                                  channelId,
                                  channels,
                                ),
                            )
                            .join(", ") ||
                            "None"}
                        </strong>
                      </span>
                    </div>
                  </button>


                  {/* =======================================
                      Toggle
                      ======================================= */}

                  <button
                    type="button"
                    className="notification-routing-panel__rule-toggle"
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
                      <PauseCircle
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
              ),
            )}
          </div>
        )}
      </div>


      {/* =================================================
          Delivery Notice
          ================================================= */}

      {routing && (
        <div className="notification-routing-panel__notice">
          <ShieldCheck
            size={14}
            strokeWidth={1.8}
            aria-hidden="true"
          />

          <span>
            Notification routing is not a security-control boundary. The server must authorize configuration changes, evaluate rules against authoritative events, redact sensitive data, enforce suppression and escalation, record delivery outcomes, and emit administrative audit events.
          </span>
        </div>
      )}
    </div>
  );
}


export default NotificationRoutingPanel;
