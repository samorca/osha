import {
  AlertOctagon,
  CheckCircle2,
  Clock3,
  Cloud,
  Database,
  ExternalLink,
  GitBranch,
  KeyRound,
  LockKeyhole,
  PlugZap,
  RefreshCw,
  Server,
  Settings2,
  ShieldCheck,
  TicketCheck,
  TriangleAlert,
  Unplug,
  Users,
  Webhook,
} from "lucide-react";

import type {
  ReactNode,
} from "react";

import type {
  LucideIcon,
} from "lucide-react";

import Button from "@/components/ui/Button";
import StatusBadge from "@/components/ui/StatusBadge";

import type {
  OperationalStatus,
} from "@/components/ui/StatusBadge";

import "./IntegrationCard.css";


/* =========================================================
   OSHA Console
   Integration Card
   ========================================================= */

export type IntegrationCategory =
  | "cloud"
  | "identity"
  | "source-control"
  | "cicd"
  | "security"
  | "observability"
  | "ticketing"
  | "notifications"
  | "secrets"
  | "other";


export type IntegrationConnectionState =
  | "connected"
  | "connecting"
  | "degraded"
  | "disconnected"
  | "error"
  | "disabled"
  | "unknown";


export type IntegrationSyncState =
  | "idle"
  | "syncing"
  | "success"
  | "partial"
  | "failed"
  | "never"
  | "unknown";


export type IntegrationCredentialState =
  | "configured"
  | "expiring"
  | "expired"
  | "revoked"
  | "missing"
  | "managed"
  | "not-required"
  | "unknown";


export type IntegrationPermissionMode =
  | "read"
  | "write"
  | "read-write"
  | "webhook"
  | "delegated"
  | "application"
  | "unknown";


/* =========================================================
   Models
   ========================================================= */

export interface IntegrationPermission {
  id: string;

  label: string;

  mode?: IntegrationPermissionMode;

  granted?: boolean;

  required?: boolean;
}


export interface IntegrationConnection {
  id: string;

  providerId: string;

  providerName: string;

  displayName: string;

  description?: string;

  category: IntegrationCategory;

  state: IntegrationConnectionState;

  status?: OperationalStatus;

  syncState?: IntegrationSyncState;

  credentialState?: IntegrationCredentialState;

  accountName?: string;

  accountId?: string;

  tenantId?: string;

  organizationId?: string;

  subscriptionId?: string;

  projectId?: string;

  environment?: string;

  region?: string;

  endpoint?: string;

  scopes?: string[];

  permissions?: IntegrationPermission[];

  resourcesDiscovered?: number | null;

  findingsImported?: number | null;

  eventsImported?: number | null;

  lastSyncAt?: string;

  nextSyncAt?: string;

  lastSuccessfulSyncAt?: string;

  credentialUpdatedAt?: string;

  credentialExpiresAt?: string;

  connectedAt?: string;

  connectedBy?: string;

  updatedAt?: string;

  error?: string;

  documentationUrl?: string;

  managed?: boolean;

  readOnly?: boolean;
}


export interface IntegrationCardProps {
  integration: IntegrationConnection;

  compact?: boolean;

  selected?: boolean;

  disabled?: boolean;

  action?: ReactNode;

  onSelect?: (
    integration: IntegrationConnection,
  ) => void;

  onConfigure?: (
    integration: IntegrationConnection,
  ) => void;

  onSync?: (
    integration: IntegrationConnection,
  ) => void;

  onDisconnect?: (
    integration: IntegrationConnection,
  ) => void;

  className?: string;
}


/* =========================================================
   Labels
   ========================================================= */

export function integrationCategoryLabel(
  value: IntegrationCategory,
): string {
  switch (value) {
    case "cloud":
      return "Cloud";
    case "identity":
      return "Identity";
    case "source-control":
      return "Source Control";
    case "cicd":
      return "CI/CD";
    case "security":
      return "Security";
    case "observability":
      return "Observability";
    case "ticketing":
      return "Ticketing";
    case "notifications":
      return "Notifications";
    case "secrets":
      return "Secret Management";
    default:
      return "Other";
  }
}


export function integrationStateLabel(
  value: IntegrationConnectionState,
): string {
  switch (value) {
    case "connected":
      return "Connected";
    case "connecting":
      return "Connecting";
    case "degraded":
      return "Degraded";
    case "disconnected":
      return "Disconnected";
    case "error":
      return "Error";
    case "disabled":
      return "Disabled";
    default:
      return "Unknown";
  }
}


export function integrationStateStatus(
  value: IntegrationConnectionState,
): OperationalStatus {
  switch (value) {
    case "connected":
      return "healthy";
    case "connecting":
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


export function integrationSyncLabel(
  value?: IntegrationSyncState,
): string {
  switch (value) {
    case "idle":
      return "Idle";
    case "syncing":
      return "Syncing";
    case "success":
      return "Successful";
    case "partial":
      return "Partial";
    case "failed":
      return "Failed";
    case "never":
      return "Never Synced";
    default:
      return "Unknown";
  }
}


export function integrationSyncStatus(
  value?: IntegrationSyncState,
): OperationalStatus {
  switch (value) {
    case "success":
    case "idle":
      return "healthy";
    case "syncing":
    case "partial":
      return "warning";
    case "failed":
      return "critical";
    case "never":
      return "info";
    default:
      return "unknown";
  }
}


export function integrationCredentialLabel(
  value?: IntegrationCredentialState,
): string {
  switch (value) {
    case "configured":
      return "Configured";
    case "expiring":
      return "Expiring";
    case "expired":
      return "Expired";
    case "revoked":
      return "Revoked";
    case "missing":
      return "Missing";
    case "managed":
      return "Managed";
    case "not-required":
      return "Not Required";
    default:
      return "Unknown";
  }
}


export function integrationCredentialStatus(
  value?: IntegrationCredentialState,
): OperationalStatus {
  switch (value) {
    case "configured":
    case "managed":
    case "not-required":
      return "healthy";
    case "expiring":
      return "warning";
    case "expired":
    case "revoked":
    case "missing":
      return "critical";
    default:
      return "unknown";
  }
}


/* =========================================================
   Helpers
   ========================================================= */

function categoryIcon(
  category: IntegrationCategory,
): LucideIcon {
  switch (category) {
    case "cloud":
      return Cloud;

    case "identity":
      return Users;

    case "source-control":
      return GitBranch;

    case "cicd":
      return Server;

    case "security":
      return ShieldCheck;

    case "observability":
      return Database;

    case "ticketing":
      return TicketCheck;

    case "notifications":
      return Webhook;

    case "secrets":
      return KeyRound;

    default:
      return PlugZap;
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


function accountReference(
  integration: IntegrationConnection,
): string {
  return (
    integration.accountName ??
    integration.accountId ??
    integration.tenantId ??
    integration.organizationId ??
    integration.subscriptionId ??
    integration.projectId ??
    "No account metadata"
  );
}


/* =========================================================
   IntegrationCard
   ========================================================= */

export function IntegrationCard({
  integration,
  compact = false,
  selected = false,
  disabled = false,
  action,
  onSelect,
  onConfigure,
  onSync,
  onDisconnect,
  className,
}: IntegrationCardProps) {
  const Icon =
    categoryIcon(
      integration.category,
    );


  const classes = [
    "integration-card",
    `integration-card--${integration.state}`,
  ];

  if (compact) {
    classes.push(
      "integration-card--compact",
    );
  }

  if (selected) {
    classes.push(
      "integration-card--selected",
    );
  }

  if (
    disabled ||
    integration.readOnly
  ) {
    classes.push(
      "integration-card--disabled",
    );
  }

  if (className) {
    classes.push(
      className,
    );
  }


  const canSync =
    integration.state ===
      "connected" &&
    integration.syncState !==
      "syncing" &&
    !disabled &&
    !integration.readOnly;


  const canConfigure =
    !disabled &&
    !integration.readOnly;


  const canDisconnect =
    (
      integration.state ===
        "connected" ||
      integration.state ===
        "degraded" ||
      integration.state ===
        "error"
    ) &&
    !disabled &&
    !integration.readOnly;


  return (
    <article
      className={classes.join(" ")}
      aria-disabled={
        disabled
          ? true
          : undefined
      }
      aria-selected={
        selected
          ? true
          : undefined
      }
    >
      {/* =================================================
          Header
          ================================================= */}

      <div className="integration-card__header">
        <button
          type="button"
          className="integration-card__identity"
          disabled={
            disabled
          }
          onClick={() =>
            onSelect?.(
              integration,
            )
          }
        >
          <div
            className="integration-card__icon"
            aria-hidden="true"
          >
            <Icon
              size={19}
              strokeWidth={1.8}
            />
          </div>

          <div className="integration-card__identity-copy">
            <span>
              {integration.providerName}
              {" · "}
              {integrationCategoryLabel(
                integration.category,
              )}
            </span>

            <strong>
              {integration.displayName}
            </strong>

            <small>
              {accountReference(
                integration,
              )}
            </small>
          </div>
        </button>


        <StatusBadge
          status={
            integration.status ??
            integrationStateStatus(
              integration.state,
            )
          }
          label={
            integrationStateLabel(
              integration.state,
            )
          }
          size="sm"
          showDot
        />
      </div>


      {/* =================================================
          Description
          ================================================= */}

      {integration.description && (
        <p className="integration-card__description">
          {integration.description}
        </p>
      )}


      {/* =================================================
          Posture
          ================================================= */}

      <div className="integration-card__posture">
        <div>
          <span>
            Sync
          </span>

          <StatusBadge
            status={
              integrationSyncStatus(
                integration.syncState,
              )
            }
            label={
              integrationSyncLabel(
                integration.syncState,
              )
            }
            size="sm"
          />
        </div>

        <div>
          <span>
            Credential
          </span>

          <StatusBadge
            status={
              integrationCredentialStatus(
                integration.credentialState,
              )
            }
            label={
              integrationCredentialLabel(
                integration.credentialState,
              )
            }
            size="sm"
          />
        </div>
      </div>


      {/* =================================================
          Metadata
          ================================================= */}

      <div className="integration-card__metadata">
        <div>
          <span>
            Environment
          </span>

          <strong>
            {integration.environment ??
              "--"}
          </strong>
        </div>

        <div>
          <span>
            Region
          </span>

          <strong>
            {integration.region ??
              "--"}
          </strong>
        </div>

        <div>
          <span>
            Last Sync
          </span>

          <strong>
            {formatTimestamp(
              integration.lastSyncAt,
            )}
          </strong>
        </div>

        <div>
          <span>
            Resources
          </span>

          <strong>
            {displayNumber(
              integration.resourcesDiscovered,
            )}
          </strong>
        </div>
      </div>


      {/* =================================================
          Permissions
          ================================================= */}

      {integration.permissions &&
        integration.permissions.length >
          0 && (
        <div className="integration-card__permissions">
          <span className="integration-card__permissions-label">
            Permissions
          </span>

          <div className="integration-card__permission-list">
            {integration.permissions.map(
              (permission) => (
                <span
                  key={permission.id}
                  className={[
                    "integration-card__permission",
                    permission.granted ===
                    false
                      ? "integration-card__permission--missing"
                      : "",
                    permission.required
                      ? "integration-card__permission--required"
                      : "",
                  ]
                    .filter(Boolean)
                    .join(" ")}
                >
                  {permission.granted ===
                  false ? (
                    <TriangleAlert
                      size={11}
                      strokeWidth={1.8}
                      aria-hidden="true"
                    />
                  ) : (
                    <CheckCircle2
                      size={11}
                      strokeWidth={1.8}
                      aria-hidden="true"
                    />
                  )}

                  {permission.label}
                </span>
              ),
            )}
          </div>
        </div>
      )}


      {/* =================================================
          Error
          ================================================= */}

      {integration.error && (
        <div
          className="integration-card__error"
          role="alert"
        >
          <AlertOctagon
            size={14}
            strokeWidth={1.8}
            aria-hidden="true"
          />

          <span>
            {integration.error}
          </span>
        </div>
      )}


      {/* =================================================
          Credential Boundary
          ================================================= */}

      <div className="integration-card__credential-boundary">
        <LockKeyhole
          size={13}
          strokeWidth={1.8}
          aria-hidden="true"
        />

        <span>
          Credential values are write-only and are never returned after configuration.
        </span>
      </div>


      {/* =================================================
          Footer
          ================================================= */}

      <div className="integration-card__footer">
        <div className="integration-card__footer-meta">
          {integration.managed && (
            <span>
              <ShieldCheck
                size={12}
                strokeWidth={1.8}
                aria-hidden="true"
              />

              Managed
            </span>
          )}

          <span>
            <Clock3
              size={12}
              strokeWidth={1.8}
              aria-hidden="true"
            />

            Updated{" "}
            {formatTimestamp(
              integration.updatedAt,
            )}
          </span>
        </div>


        <div className="integration-card__actions">
          {action}


          {integration.documentationUrl && (
            <a
              className="integration-card__documentation"
              href={
                integration.documentationUrl
              }
              target="_blank"
              rel="noreferrer"
            >
              <ExternalLink
                size={13}
                strokeWidth={1.8}
                aria-hidden="true"
              />

              Docs
            </a>
          )}


          {onSync && (
            <Button
              type="button"
              variant="secondary"
              size="sm"
              disabled={
                !canSync
              }
              onClick={() =>
                onSync(
                  integration,
                )
              }
              leftIcon={
                <RefreshCw
                  className={
                    integration.syncState ===
                    "syncing"
                      ? "integration-card__sync-icon"
                      : undefined
                  }
                  size={13}
                  strokeWidth={1.8}
                />
              }
            >
              {integration.syncState ===
              "syncing"
                ? "Syncing..."
                : "Sync"}
            </Button>
          )}


          {onConfigure && (
            <Button
              type="button"
              variant="secondary"
              size="sm"
              disabled={
                !canConfigure
              }
              onClick={() =>
                onConfigure(
                  integration,
                )
              }
              leftIcon={
                <Settings2
                  size={13}
                  strokeWidth={1.8}
                />
              }
            >
              Configure
            </Button>
          )}


          {onDisconnect &&
            canDisconnect && (
            <Button
              type="button"
              variant="secondary"
              size="sm"
              onClick={() =>
                onDisconnect(
                  integration,
                )
              }
              leftIcon={
                <Unplug
                  size={13}
                  strokeWidth={1.8}
                />
              }
            >
              Disconnect
            </Button>
          )}
        </div>
      </div>
    </article>
  );
}


export default IntegrationCard;
