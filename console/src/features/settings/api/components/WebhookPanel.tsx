import {
  AlertOctagon,
  CheckCircle2,
  Clock3,
  ExternalLink,
  KeyRound,
  LockKeyhole,
  RefreshCw,
  RotateCw,
  ShieldAlert,
  ShieldCheck,
  Timer,
  TriangleAlert,
  Webhook,
  XCircle,
} from "lucide-react";

import Button from "@/components/ui/Button";
import EmptyState from "@/components/ui/EmptyState";
import StatusBadge from "@/components/ui/StatusBadge";

import type {
  OperationalStatus,
} from "@/components/ui/StatusBadge";

import "./WebhookPanel.css";


/* =========================================================
   OSHA Console
   Webhook Panel
   ========================================================= */

export type WebhookState =
  | "active"
  | "disabled"
  | "degraded"
  | "failing"
  | "revoked"
  | "pending"
  | "unknown";


export type WebhookSigningState =
  | "current"
  | "expiring"
  | "rotating"
  | "expired"
  | "revoked"
  | "missing"
  | "not-required"
  | "unknown";


export type WebhookSigningAlgorithm =
  | "hmac-sha256"
  | "hmac-sha512"
  | "ed25519"
  | "none"
  | "other";


export type WebhookDeliveryState =
  | "delivered"
  | "retrying"
  | "failed"
  | "dead-lettered"
  | "suppressed"
  | "unknown";


export type WebhookEventType =
  | "security.finding.created"
  | "security.finding.updated"
  | "security.vulnerability.detected"
  | "security.identity.risk"
  | "security.secret.exposed"
  | "security.policy.violation"
  | "incident.created"
  | "incident.updated"
  | "audit.event"
  | "integration.health"
  | "system.health"
  | "other";


/* =========================================================
   Models
   ========================================================= */

export interface WebhookSigningMetadata {
  /*
   * Signing metadata only.
   *
   * Never add:
   * secret
   * secretValue
   * signingSecret
   * token
   * privateKey
   */

  id: string;

  state: WebhookSigningState;

  algorithm: WebhookSigningAlgorithm;

  keyId?: string;

  fingerprint?: string;

  version?: string;

  createdAt?: string;

  lastRotatedAt?: string;

  expiresAt?: string;

  revokedAt?: string;

  managed?: boolean;
}


export interface WebhookRetryPolicy {
  enabled: boolean;

  maximumAttempts?: number | null;

  initialDelaySeconds?: number | null;

  maximumDelaySeconds?: number | null;

  backoffMultiplier?: number | null;

  jitter?: boolean;
}


export interface WebhookDeadLetterPolicy {
  enabled: boolean;

  destination?: string;

  retentionHours?: number | null;

  replayAllowed?: boolean;
}


export interface WebhookSubscription {
  id: string;

  name: string;

  description?: string;

  endpoint: string;

  state: WebhookState;

  status?: OperationalStatus;

  environment?: string;

  eventTypes: WebhookEventType[];

  signing?: WebhookSigningMetadata;

  headersConfigured?: number | null;

  timeoutSeconds?: number | null;

  retry?: WebhookRetryPolicy;

  deadLetter?: WebhookDeadLetterPolicy;

  verifyTls?: boolean;

  contentType?: string;

  rateLimitPerMinute?: number | null;

  deliveries24h?: number | null;

  successful24h?: number | null;

  failed24h?: number | null;

  retries24h?: number | null;

  deadLettered24h?: number | null;

  lastDeliveryAt?: string;

  lastSuccessfulDeliveryAt?: string;

  lastFailureAt?: string;

  averageLatencyMs?: number | null;

  lastResponseStatus?: number | null;

  createdAt?: string;

  createdBy?: string;

  updatedAt?: string;

  updatedBy?: string;

  readOnly?: boolean;

  managed?: boolean;

  error?: string;
}


export interface WebhookDeliveryRecord {
  id: string;

  webhookId: string;

  eventType: WebhookEventType;

  eventId?: string;

  state: WebhookDeliveryState;

  status?: OperationalStatus;

  attempt?: number | null;

  responseStatus?: number | null;

  latencyMs?: number | null;

  occurredAt: string;

  nextRetryAt?: string;

  error?: string;

  correlationId?: string;
}


export interface WebhookSummary {
  status?: OperationalStatus;

  totalWebhooks?: number | null;

  activeWebhooks?: number | null;

  degradedWebhooks?: number | null;

  failingWebhooks?: number | null;

  disabledWebhooks?: number | null;

  expiringSigningSecrets?: number | null;

  rotationRequired?: number | null;

  deliveries24h?: number | null;

  failed24h?: number | null;

  retries24h?: number | null;

  deadLettered24h?: number | null;

  averageLatencyMs?: number | null;

  lastDeliveryAt?: string;

  webhooks?: WebhookSubscription[];

  recentDeliveries?: WebhookDeliveryRecord[];
}


export interface WebhookPanelProps {
  webhooks?: WebhookSummary;

  loading?: boolean;

  title?: string;

  description?: string;

  onWebhookSelect?: (
    webhook: WebhookSubscription,
  ) => void;

  onDeliverySelect?: (
    delivery: WebhookDeliveryRecord,
  ) => void;

  onCreate?: () => void;

  onTest?: (
    webhook: WebhookSubscription,
  ) => void;

  onRotateSigningSecret?: (
    webhook: WebhookSubscription,
  ) => void;

  onEnable?: (
    webhook: WebhookSubscription,
  ) => void;

  onDisable?: (
    webhook: WebhookSubscription,
  ) => void;

  onDelete?: (
    webhook: WebhookSubscription,
  ) => void;

  className?: string;
}


/* =========================================================
   Labels
   ========================================================= */

export function webhookStateLabel(
  value: WebhookState,
): string {
  switch (value) {
    case "active":
      return "Active";

    case "disabled":
      return "Disabled";

    case "degraded":
      return "Degraded";

    case "failing":
      return "Failing";

    case "revoked":
      return "Revoked";

    case "pending":
      return "Pending";

    default:
      return "Unknown";
  }
}


export function webhookStateStatus(
  value: WebhookState,
): OperationalStatus {
  switch (value) {
    case "active":
      return "healthy";

    case "degraded":
    case "pending":
      return "warning";

    case "failing":
      return "critical";

    case "disabled":
    case "revoked":
      return "info";

    default:
      return "unknown";
  }
}


export function webhookSigningStateLabel(
  value?: WebhookSigningState,
): string {
  switch (value) {
    case "current":
      return "Current";

    case "expiring":
      return "Expiring";

    case "rotating":
      return "Rotating";

    case "expired":
      return "Expired";

    case "revoked":
      return "Revoked";

    case "missing":
      return "Missing";

    case "not-required":
      return "Not Required";

    default:
      return "Unknown";
  }
}


export function webhookSigningStateStatus(
  value?: WebhookSigningState,
): OperationalStatus {
  switch (value) {
    case "current":
    case "not-required":
      return "healthy";

    case "expiring":
    case "rotating":
      return "warning";

    case "expired":
    case "missing":
      return "critical";

    case "revoked":
      return "info";

    default:
      return "unknown";
  }
}


export function webhookSigningAlgorithmLabel(
  value?: WebhookSigningAlgorithm,
): string {
  switch (value) {
    case "hmac-sha256":
      return "HMAC-SHA256";

    case "hmac-sha512":
      return "HMAC-SHA512";

    case "ed25519":
      return "Ed25519";

    case "none":
      return "None";

    case "other":
      return "Other";

    default:
      return "Unknown";
  }
}


export function webhookDeliveryStateLabel(
  value: WebhookDeliveryState,
): string {
  switch (value) {
    case "delivered":
      return "Delivered";

    case "retrying":
      return "Retrying";

    case "failed":
      return "Failed";

    case "dead-lettered":
      return "Dead Letter";

    case "suppressed":
      return "Suppressed";

    default:
      return "Unknown";
  }
}


export function webhookDeliveryStateStatus(
  value: WebhookDeliveryState,
): OperationalStatus {
  switch (value) {
    case "delivered":
      return "healthy";

    case "retrying":
      return "warning";

    case "failed":
    case "dead-lettered":
      return "critical";

    case "suppressed":
      return "info";

    default:
      return "unknown";
  }
}


export function webhookEventTypeLabel(
  value: WebhookEventType,
): string {
  switch (value) {
    case "security.finding.created":
      return "Finding Created";

    case "security.finding.updated":
      return "Finding Updated";

    case "security.vulnerability.detected":
      return "Vulnerability Detected";

    case "security.identity.risk":
      return "Identity Risk";

    case "security.secret.exposed":
      return "Secret Exposure";

    case "security.policy.violation":
      return "Policy Violation";

    case "incident.created":
      return "Incident Created";

    case "incident.updated":
      return "Incident Updated";

    case "audit.event":
      return "Audit Event";

    case "integration.health":
      return "Integration Health";

    case "system.health":
      return "System Health";

    default:
      return "Other";
  }
}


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


function formatLatency(
  value?: number | null,
): string {
  if (
    value === undefined ||
    value === null ||
    !Number.isFinite(value)
  ) {
    return "--";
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


function responseStatus(
  value?: number | null,
): OperationalStatus {
  if (
    value === undefined ||
    value === null ||
    !Number.isFinite(value)
  ) {
    return "unknown";
  }

  if (
    value >= 200 &&
    value < 300
  ) {
    return "healthy";
  }

  if (
    value === 408 ||
    value === 409 ||
    value === 425 ||
    value === 429 ||
    value >= 500
  ) {
    return "warning";
  }

  if (value >= 400) {
    return "critical";
  }

  return "info";
}


/* =========================================================
   Loading
   ========================================================= */

function WebhookSkeleton() {
  return (
    <div
      className="webhook-panel__webhook webhook-panel__webhook--loading"
      aria-hidden="true"
    >
      <div className="webhook-panel__skeleton-icon" />

      <div className="webhook-panel__skeleton-copy">
        <div className="webhook-panel__skeleton webhook-panel__skeleton--title" />

        <div className="webhook-panel__skeleton webhook-panel__skeleton--description" />

        <div className="webhook-panel__skeleton webhook-panel__skeleton--metadata" />
      </div>
    </div>
  );
}


/* =========================================================
   WebhookPanel
   ========================================================= */

export function WebhookPanel({
  webhooks,
  loading = false,
  title = "Webhooks",
  description = "Manage outbound event subscriptions, endpoint health, signing metadata, retry behavior, timeouts, dead-letter handling, and delivery evidence.",
  onWebhookSelect,
  onDeliverySelect,
  onCreate,
  onTest,
  onRotateSigningSecret,
  onEnable,
  onDisable,
  onDelete,
  className,
}: WebhookPanelProps) {
  const subscriptions =
    webhooks?.webhooks ??
    [];

  const recentDeliveries =
    webhooks?.recentDeliveries ??
    [];


  const classes = [
    "webhook-panel",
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
          className="webhook-panel__sr-only"
          role="status"
        >
          Loading webhooks.
        </span>
      )}


      {/* =================================================
          Header
          ================================================= */}

      <div className="webhook-panel__header">
        <div className="webhook-panel__heading">
          <div
            className="webhook-panel__heading-icon"
            aria-hidden="true"
          >
            <Webhook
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


        {onCreate && (
          <Button
            type="button"
            variant="primary"
            size="sm"
            disabled={loading}
            onClick={onCreate}
            leftIcon={
              <Webhook
                size={14}
                strokeWidth={1.8}
              />
            }
          >
            Create webhook
          </Button>
        )}
      </div>


      {/* =================================================
          Summary
          ================================================= */}

      <div className="webhook-panel__summary">
        <div>
          <Webhook
            size={15}
            strokeWidth={1.8}
            aria-hidden="true"
          />

          <span>
            Active
          </span>

          <strong>
            {loading
              ? "--"
              : displayNumber(
                  webhooks?.activeWebhooks,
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
            Degraded / Failing
          </span>

          <strong>
            {loading
              ? "--"
              : displayNumber(
                  (
                    webhooks?.degradedWebhooks ??
                    0
                  ) +
                    (
                      webhooks?.failingWebhooks ??
                      0
                    ),
                )}
          </strong>
        </div>

        <div>
          <RefreshCw
            size={15}
            strokeWidth={1.8}
            aria-hidden="true"
          />

          <span>
            Retries 24h
          </span>

          <strong>
            {loading
              ? "--"
              : displayNumber(
                  webhooks?.retries24h,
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
            Dead Letter 24h
          </span>

          <strong>
            {loading
              ? "--"
              : displayNumber(
                  webhooks?.deadLettered24h,
                )}
          </strong>
        </div>
      </div>


      {/* =================================================
          Delivery Health
          ================================================= */}

      <div className="webhook-panel__health">
        <div>
          <span>
            Deliveries 24h
          </span>

          <strong>
            {displayNumber(
              webhooks?.deliveries24h,
            )}
          </strong>
        </div>

        <div>
          <span>
            Failed 24h
          </span>

          <strong>
            {displayNumber(
              webhooks?.failed24h,
            )}
          </strong>
        </div>

        <div>
          <span>
            Average Latency
          </span>

          <strong>
            {formatLatency(
              webhooks?.averageLatencyMs,
            )}
          </strong>
        </div>

        <div>
          <span>
            Last Delivery
          </span>

          <strong>
            {formatTimestamp(
              webhooks?.lastDeliveryAt,
            )}
          </strong>
        </div>
      </div>


      {/* =================================================
          Webhook Inventory
          ================================================= */}

      <div className="webhook-panel__section">
        <div className="webhook-panel__section-heading">
          <div>
            <h4>
              Webhook Subscriptions
            </h4>

            <span>
              Endpoint, event subscription, signing, retry, timeout, dead-letter, delivery health, and lifecycle posture.
            </span>
          </div>

          {!loading && (
            <strong>
              {subscriptions.length}
            </strong>
          )}
        </div>


        {loading ? (
          <div className="webhook-panel__webhooks">
            {Array.from({
              length: 4,
            }).map((_, index) => (
              <WebhookSkeleton
                key={index}
              />
            ))}
          </div>
        ) : subscriptions.length === 0 ? (
          <EmptyState
            title="No webhooks"
            description="Outbound webhook subscriptions will appear here after they are configured."
            icon={
              <Webhook
                size={24}
                strokeWidth={1.8}
              />
            }
            compact
          />
        ) : (
          <div className="webhook-panel__webhooks">
            {subscriptions.map(
              (webhook) => (
                <article
                  key={webhook.id}
                  className={[
                    "webhook-panel__webhook",
                    `webhook-panel__webhook--${webhook.state}`,
                  ].join(" ")}
                >
                  {/* =====================================
                      Identity
                      ===================================== */}

                  <button
                    type="button"
                    className="webhook-panel__identity"
                    onClick={() =>
                      onWebhookSelect?.(
                        webhook,
                      )
                    }
                  >
                    <div className="webhook-panel__webhook-icon">
                      <Webhook
                        size={18}
                        strokeWidth={1.8}
                        aria-hidden="true"
                      />
                    </div>

                    <div className="webhook-panel__identity-copy">
                      <span>
                        {webhook.environment ??
                          "All environments"}
                      </span>

                      <strong>
                        {webhook.name}
                      </strong>

                      <small>
                        {webhook.id}
                      </small>
                    </div>
                  </button>


                  <StatusBadge
                    status={
                      webhook.status ??
                      webhookStateStatus(
                        webhook.state,
                      )
                    }
                    label={
                      webhookStateLabel(
                        webhook.state,
                      )
                    }
                    size="sm"
                    showDot
                  />


                  {/* =====================================
                      Description
                      ===================================== */}

                  {webhook.description && (
                    <p className="webhook-panel__description">
                      {webhook.description}
                    </p>
                  )}


                  {/* =====================================
                      Endpoint
                      ===================================== */}

                  <div className="webhook-panel__endpoint">
                    <ExternalLink
                      size={13}
                      strokeWidth={1.8}
                      aria-hidden="true"
                    />

                    <span>
                      Endpoint
                    </span>

                    <strong>
                      {webhook.endpoint}
                    </strong>
                  </div>


                  {/* =====================================
                      Events
                      ===================================== */}

                  <div className="webhook-panel__events">
                    <span className="webhook-panel__events-label">
                      Events
                    </span>

                    <div className="webhook-panel__event-list">
                      {webhook.eventTypes
                        .slice(0, 6)
                        .map(
                          (eventType) => (
                            <span
                              key={`${webhook.id}:${eventType}`}
                            >
                              {webhookEventTypeLabel(
                                eventType,
                              )}
                            </span>
                          ),
                        )}

                      {webhook.eventTypes.length >
                        6 && (
                        <span>
                          +{
                            webhook.eventTypes.length -
                            6
                          } more
                        </span>
                      )}
                    </div>
                  </div>


                  {/* =====================================
                      Signing
                      ===================================== */}

                  <div className="webhook-panel__signing">
                    <div className="webhook-panel__signing-heading">
                      <span>
                        <KeyRound
                          size={13}
                          strokeWidth={1.8}
                          aria-hidden="true"
                        />

                        Signing Metadata
                      </span>

                      <StatusBadge
                        status={
                          webhookSigningStateStatus(
                            webhook.signing?.state,
                          )
                        }
                        label={
                          webhookSigningStateLabel(
                            webhook.signing?.state,
                          )
                        }
                        size="sm"
                      />
                    </div>

                    <div className="webhook-panel__signing-meta">
                      <span>
                        Algorithm{" "}
                        <strong>
                          {webhookSigningAlgorithmLabel(
                            webhook.signing?.algorithm,
                          )}
                        </strong>
                      </span>

                      <span>
                        Key ID{" "}
                        <strong>
                          {webhook.signing?.keyId ??
                            webhook.signing?.id ??
                            "--"}
                        </strong>
                      </span>

                      <span>
                        Fingerprint{" "}
                        <strong>
                          {webhook.signing?.fingerprint ??
                            "--"}
                        </strong>
                      </span>

                      <span>
                        Expires{" "}
                        <strong>
                          {formatTimestamp(
                            webhook.signing?.expiresAt,
                          )}
                        </strong>
                      </span>
                    </div>
                  </div>


                  {/* =====================================
                      Delivery Configuration
                      ===================================== */}

                  <div className="webhook-panel__configuration">
                    <div>
                      <Timer
                        size={13}
                        strokeWidth={1.8}
                        aria-hidden="true"
                      />

                      <span>
                        Timeout
                      </span>

                      <strong>
                        {webhook.timeoutSeconds ===
                          undefined ||
                        webhook.timeoutSeconds ===
                          null
                          ? "--"
                          : `${webhook.timeoutSeconds}s`}
                      </strong>
                    </div>

                    <div>
                      <RefreshCw
                        size={13}
                        strokeWidth={1.8}
                        aria-hidden="true"
                      />

                      <span>
                        Retries
                      </span>

                      <strong>
                        {webhook.retry?.enabled
                          ? displayNumber(
                              webhook.retry
                                .maximumAttempts,
                            )
                          : "Disabled"}
                      </strong>
                    </div>

                    <div>
                      <ShieldCheck
                        size={13}
                        strokeWidth={1.8}
                        aria-hidden="true"
                      />

                      <span>
                        TLS Verification
                      </span>

                      <strong>
                        {webhook.verifyTls ===
                        false
                          ? "Disabled"
                          : "Required"}
                      </strong>
                    </div>

                    <div>
                      <GaugeValue
                        value={
                          webhook.rateLimitPerMinute
                        }
                      />
                    </div>
                  </div>


                  {/* =====================================
                      Delivery Posture
                      ===================================== */}

                  <div className="webhook-panel__delivery-meta">
                    <span>
                      Delivered 24h{" "}
                      <strong>
                        {displayNumber(
                          webhook.successful24h,
                        )}
                      </strong>
                    </span>

                    <span>
                      Failed 24h{" "}
                      <strong>
                        {displayNumber(
                          webhook.failed24h,
                        )}
                      </strong>
                    </span>

                    <span>
                      Last status{" "}
                      <StatusBadge
                        status={
                          responseStatus(
                            webhook.lastResponseStatus,
                          )
                        }
                        label={
                          webhook.lastResponseStatus ===
                            undefined ||
                          webhook.lastResponseStatus ===
                            null
                            ? "Unknown"
                            : String(
                                webhook.lastResponseStatus,
                              )
                        }
                        size="sm"
                      />
                    </span>

                    <span>
                      Latency{" "}
                      <strong>
                        {formatLatency(
                          webhook.averageLatencyMs,
                        )}
                      </strong>
                    </span>
                  </div>


                  {/* =====================================
                      Error
                      ===================================== */}

                  {webhook.error && (
                    <div
                      className="webhook-panel__error"
                      role="alert"
                    >
                      <AlertOctagon
                        size={13}
                        strokeWidth={1.8}
                        aria-hidden="true"
                      />

                      <span>
                        {webhook.error}
                      </span>
                    </div>
                  )}


                  {/* =====================================
                      Secret Boundary
                      ===================================== */}

                  <div className="webhook-panel__boundary">
                    <LockKeyhole
                      size={13}
                      strokeWidth={1.8}
                      aria-hidden="true"
                    />

                    <span>
                      Existing webhook signing-secret values are never retrievable. Rotation issues new signing material through the authoritative credential service.
                    </span>
                  </div>


                  {/* =====================================
                      Actions
                      ===================================== */}

                  <div className="webhook-panel__actions">
                    {webhook.managed && (
                      <span className="webhook-panel__managed">
                        <ShieldCheck
                          size={11}
                          strokeWidth={1.8}
                          aria-hidden="true"
                        />

                        Managed
                      </span>
                    )}


                    {onTest && (
                      <Button
                        type="button"
                        variant="secondary"
                        size="sm"
                        disabled={
                          webhook.readOnly ||
                          webhook.state !==
                            "active"
                        }
                        onClick={() =>
                          onTest(
                            webhook,
                          )
                        }
                        leftIcon={
                          <Webhook
                            size={13}
                            strokeWidth={1.8}
                          />
                        }
                      >
                        Test
                      </Button>
                    )}


                    {onRotateSigningSecret &&
                      webhook.signing &&
                      webhook.signing.algorithm !==
                        "none" &&
                      webhook.state !==
                        "revoked" && (
                        <Button
                          type="button"
                          variant="secondary"
                          size="sm"
                          disabled={
                            webhook.readOnly
                          }
                          onClick={() =>
                            onRotateSigningSecret(
                              webhook,
                            )
                          }
                          leftIcon={
                            <RotateCw
                              size={13}
                              strokeWidth={1.8}
                            />
                          }
                        >
                          Rotate signing secret
                        </Button>
                      )}


                    {onEnable &&
                      webhook.state ===
                        "disabled" && (
                        <Button
                          type="button"
                          variant="secondary"
                          size="sm"
                          disabled={
                            webhook.readOnly
                          }
                          onClick={() =>
                            onEnable(
                              webhook,
                            )
                          }
                          leftIcon={
                            <CheckCircle2
                              size={13}
                              strokeWidth={1.8}
                            />
                          }
                        >
                          Enable
                        </Button>
                      )}


                    {onDisable &&
                      webhook.state ===
                        "active" && (
                        <Button
                          type="button"
                          variant="secondary"
                          size="sm"
                          disabled={
                            webhook.readOnly
                          }
                          onClick={() =>
                            onDisable(
                              webhook,
                            )
                          }
                          leftIcon={
                            <ShieldAlert
                              size={13}
                              strokeWidth={1.8}
                            />
                          }
                        >
                          Disable
                        </Button>
                      )}


                    {onDelete &&
                      webhook.state !==
                        "revoked" && (
                        <Button
                          type="button"
                          variant="secondary"
                          size="sm"
                          disabled={
                            webhook.readOnly
                          }
                          onClick={() =>
                            onDelete(
                              webhook,
                            )
                          }
                          leftIcon={
                            <XCircle
                              size={13}
                              strokeWidth={1.8}
                            />
                          }
                        >
                          Delete
                        </Button>
                      )}
                  </div>
                </article>
              ),
            )}
          </div>
        )}
      </div>


      {/* =================================================
          Recent Delivery Evidence
          ================================================= */}

      <div className="webhook-panel__section">
        <div className="webhook-panel__section-heading">
          <div>
            <h4>
              Recent Deliveries
            </h4>

            <span>
              Delivery outcome metadata, retry state, HTTP status, latency, event identity, and correlation evidence.
            </span>
          </div>

          {!loading && (
            <strong>
              {recentDeliveries.length}
            </strong>
          )}
        </div>


        {!loading &&
        recentDeliveries.length === 0 ? (
          <EmptyState
            title="No webhook delivery evidence"
            description="Recent outbound webhook delivery attempts will appear here after subscriptions begin receiving matching events."
            icon={
              <Clock3
                size={24}
                strokeWidth={1.8}
              />
            }
            compact
          />
        ) : !loading ? (
          <div className="webhook-panel__deliveries">
            {recentDeliveries.map(
              (delivery) => (
                <button
                  key={delivery.id}
                  type="button"
                  className={[
                    "webhook-panel__delivery",
                    `webhook-panel__delivery--${delivery.state}`,
                  ].join(" ")}
                  onClick={() =>
                    onDeliverySelect?.(
                      delivery,
                    )
                  }
                >
                  <div className="webhook-panel__delivery-icon">
                    {delivery.state ===
                    "delivered" ? (
                      <CheckCircle2
                        size={16}
                        strokeWidth={1.8}
                        aria-hidden="true"
                      />
                    ) : delivery.state ===
                        "retrying" ? (
                      <RefreshCw
                        size={16}
                        strokeWidth={1.8}
                        aria-hidden="true"
                      />
                    ) : (
                      <AlertOctagon
                        size={16}
                        strokeWidth={1.8}
                        aria-hidden="true"
                      />
                    )}
                  </div>

                  <div className="webhook-panel__delivery-copy">
                    <div className="webhook-panel__delivery-heading">
                      <div>
                        <span>
                          {webhookEventTypeLabel(
                            delivery.eventType,
                          )}
                        </span>

                        <strong>
                          {delivery.eventId ??
                            delivery.id}
                        </strong>
                      </div>

                      <StatusBadge
                        status={
                          delivery.status ??
                          webhookDeliveryStateStatus(
                            delivery.state,
                          )
                        }
                        label={
                          webhookDeliveryStateLabel(
                            delivery.state,
                          )
                        }
                        size="sm"
                      />
                    </div>

                    <div className="webhook-panel__delivery-meta-row">
                      <span>
                        HTTP{" "}
                        <strong>
                          {delivery.responseStatus ??
                            "--"}
                        </strong>
                      </span>

                      <span>
                        Attempt{" "}
                        <strong>
                          {displayNumber(
                            delivery.attempt,
                          )}
                        </strong>
                      </span>

                      <span>
                        Latency{" "}
                        <strong>
                          {formatLatency(
                            delivery.latencyMs,
                          )}
                        </strong>
                      </span>

                      <span>
                        {formatTimestamp(
                          delivery.occurredAt,
                        )}
                      </span>
                    </div>

                    {delivery.error && (
                      <div className="webhook-panel__delivery-error">
                        <TriangleAlert
                          size={12}
                          strokeWidth={1.8}
                          aria-hidden="true"
                        />

                        <span>
                          {delivery.error}
                        </span>
                      </div>
                    )}
                  </div>
                </button>
              ),
            )}
          </div>
        ) : null}
      </div>


      {/* =================================================
          Boundary
          ================================================= */}

      {webhooks && (
        <div className="webhook-panel__notice">
          <ShieldCheck
            size={14}
            strokeWidth={1.8}
            aria-hidden="true"
          />

          <span>
            Outbound webhook delivery must be server-authoritative. The delivery service should validate destination policy, enforce HTTPS and TLS verification, sign payloads using protected server-side key material, redact unauthorized fields, apply retry limits, prevent unsafe redirects, record delivery evidence, and never expose stored signing secrets to the browser.
          </span>
        </div>
      )}
    </div>
  );
}


/* =========================================================
   Gauge Value
   ========================================================= */

function GaugeValue({
  value,
}: {
  value?: number | null;
}) {
  return (
    <>
      <Clock3
        size={13}
        strokeWidth={1.8}
        aria-hidden="true"
      />

      <span>
        Rate Limit
      </span>

      <strong>
        {value === undefined ||
        value === null ||
        !Number.isFinite(value)
          ? "--"
          : `${displayNumber(
              value,
            )}/min`}
      </strong>
    </>
  );
}


export default WebhookPanel;
