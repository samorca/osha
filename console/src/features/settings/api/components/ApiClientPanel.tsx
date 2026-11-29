import {
  AlertOctagon,
  Bot,
  CheckCircle2,
  Clock3,
  Fingerprint,
  Gauge,
  KeyRound,
  LockKeyhole,
  RefreshCw,
  ShieldAlert,
  ShieldCheck,
  TriangleAlert,
  UserCog,
  XCircle,
} from "lucide-react";

import Button from "@/components/ui/Button";
import EmptyState from "@/components/ui/EmptyState";
import StatusBadge from "@/components/ui/StatusBadge";

import type {
  OperationalStatus,
} from "@/components/ui/StatusBadge";

import "./ApiClientPanel.css";


/* =========================================================
   OSHA Console
   API Client Panel
   ========================================================= */

export type ApiClientType =
  | "api-client"
  | "service-account"
  | "automation"
  | "oauth-application"
  | "machine-identity"
  | "other";


export type ApiClientState =
  | "active"
  | "disabled"
  | "revoked"
  | "expired"
  | "pending"
  | "error"
  | "unknown";


export type ApiCredentialState =
  | "current"
  | "expiring"
  | "expired"
  | "rotating"
  | "revoked"
  | "missing"
  | "unknown";


export type ApiCredentialType =
  | "client-secret"
  | "api-key"
  | "certificate"
  | "private-key-reference"
  | "managed-identity"
  | "federated-identity"
  | "none"
  | "other";


export type ApiScopeRisk =
  | "low"
  | "medium"
  | "high"
  | "critical";


/* =========================================================
   Models
   ========================================================= */

export interface ApiClientScope {
  id: string;

  name: string;

  description?: string;

  risk?: ApiScopeRisk;

  granted?: boolean;

  required?: boolean;
}


export interface ApiClientCredential {
  /*
   * Metadata only.
   *
   * Never add:
   * secret
   * secretValue
   * apiKey
   * token
   * privateKey
   * password
   */

  id: string;

  type: ApiCredentialType;

  state: ApiCredentialState;

  fingerprint?: string;

  keyId?: string;

  version?: string;

  createdAt?: string;

  lastRotatedAt?: string;

  expiresAt?: string;

  revokedAt?: string;

  managed?: boolean;
}


export interface ApiClientRateLimit {
  requestsPerMinute?: number | null;

  requestsPerHour?: number | null;

  burst?: number | null;

  concurrentRequests?: number | null;
}


export interface ApiClientRecord {
  id: string;

  name: string;

  description?: string;

  type: ApiClientType;

  state: ApiClientState;

  status?: OperationalStatus;

  environment?: string;

  owner?: string;

  ownerTeam?: string;

  createdBy?: string;

  createdAt?: string;

  updatedAt?: string;

  lastUsedAt?: string;

  lastIpAddress?: string;

  audience?: string;

  scopes?: ApiClientScope[];

  credentials?: ApiClientCredential[];

  rateLimit?: ApiClientRateLimit;

  requests24h?: number | null;

  failures24h?: number | null;

  denied24h?: number | null;

  credentialAgeDays?: number | null;

  credentialExpiresAt?: string;

  rotationRequired?: boolean;

  readOnly?: boolean;

  managed?: boolean;
}


export interface ApiClientSummary {
  status?: OperationalStatus;

  totalClients?: number | null;

  activeClients?: number | null;

  disabledClients?: number | null;

  revokedClients?: number | null;

  expiringCredentials?: number | null;

  expiredCredentials?: number | null;

  rotationRequired?: number | null;

  privilegedClients?: number | null;

  requests24h?: number | null;

  failures24h?: number | null;

  denied24h?: number | null;

  lastUsedAt?: string;

  clients?: ApiClientRecord[];
}


export interface ApiClientPanelProps {
  api?: ApiClientSummary;

  loading?: boolean;

  title?: string;

  description?: string;

  onClientSelect?: (
    client: ApiClientRecord,
  ) => void;

  onCreate?: () => void;

  onRotate?: (
    client: ApiClientRecord,
  ) => void;

  onDisable?: (
    client: ApiClientRecord,
  ) => void;

  onEnable?: (
    client: ApiClientRecord,
  ) => void;

  onRevoke?: (
    client: ApiClientRecord,
  ) => void;

  className?: string;
}


/* =========================================================
   Labels
   ========================================================= */

export function apiClientTypeLabel(
  value: ApiClientType,
): string {
  switch (value) {
    case "api-client":
      return "API Client";

    case "service-account":
      return "Service Account";

    case "automation":
      return "Automation";

    case "oauth-application":
      return "OAuth Application";

    case "machine-identity":
      return "Machine Identity";

    default:
      return "Other";
  }
}


export function apiClientStateLabel(
  value: ApiClientState,
): string {
  switch (value) {
    case "active":
      return "Active";

    case "disabled":
      return "Disabled";

    case "revoked":
      return "Revoked";

    case "expired":
      return "Expired";

    case "pending":
      return "Pending";

    case "error":
      return "Error";

    default:
      return "Unknown";
  }
}


export function apiClientStateStatus(
  value: ApiClientState,
): OperationalStatus {
  switch (value) {
    case "active":
      return "healthy";

    case "pending":
      return "warning";

    case "error":
    case "expired":
      return "critical";

    case "disabled":
    case "revoked":
      return "info";

    default:
      return "unknown";
  }
}


export function apiCredentialStateLabel(
  value: ApiCredentialState,
): string {
  switch (value) {
    case "current":
      return "Current";

    case "expiring":
      return "Expiring";

    case "expired":
      return "Expired";

    case "rotating":
      return "Rotating";

    case "revoked":
      return "Revoked";

    case "missing":
      return "Missing";

    default:
      return "Unknown";
  }
}


export function apiCredentialStateStatus(
  value: ApiCredentialState,
): OperationalStatus {
  switch (value) {
    case "current":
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


export function apiCredentialTypeLabel(
  value: ApiCredentialType,
): string {
  switch (value) {
    case "client-secret":
      return "Client Secret";

    case "api-key":
      return "API Key";

    case "certificate":
      return "Certificate";

    case "private-key-reference":
      return "Private-Key Reference";

    case "managed-identity":
      return "Managed Identity";

    case "federated-identity":
      return "Federated Identity";

    case "none":
      return "None";

    default:
      return "Other";
  }
}


export function apiScopeRiskLabel(
  value?: ApiScopeRisk,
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

    default:
      return "Unknown";
  }
}


export function apiScopeRiskStatus(
  value?: ApiScopeRisk,
): OperationalStatus {
  switch (value) {
    case "critical":
    case "high":
      return "critical";

    case "medium":
      return "warning";

    case "low":
      return "info";

    default:
      return "unknown";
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


function formatDays(
  value?: number | null,
): string {
  if (
    value === undefined ||
    value === null ||
    !Number.isFinite(value)
  ) {
    return "--";
  }

  return `${displayNumber(value)}d`;
}


function primaryCredential(
  client: ApiClientRecord,
): ApiClientCredential | undefined {
  return client.credentials?.find(
    (credential) =>
      credential.state ===
        "current" ||
      credential.state ===
        "expiring" ||
      credential.state ===
        "rotating",
  ) ??
    client.credentials?.[0];
}


function highRiskScopeCount(
  client: ApiClientRecord,
): number {
  return (
    client.scopes?.filter(
      (scope) =>
        scope.granted !== false &&
        (
          scope.risk ===
            "critical" ||
          scope.risk ===
            "high"
        ),
    ).length ??
    0
  );
}


/* =========================================================
   Loading
   ========================================================= */

function ApiClientSkeleton() {
  return (
    <div
      className="api-client-panel__client api-client-panel__client--loading"
      aria-hidden="true"
    >
      <div className="api-client-panel__skeleton-icon" />

      <div className="api-client-panel__skeleton-copy">
        <div className="api-client-panel__skeleton api-client-panel__skeleton--title" />

        <div className="api-client-panel__skeleton api-client-panel__skeleton--description" />

        <div className="api-client-panel__skeleton api-client-panel__skeleton--metadata" />
      </div>
    </div>
  );
}


/* =========================================================
   ApiClientPanel
   ========================================================= */

export function ApiClientPanel({
  api,
  loading = false,
  title = "API Clients",
  description = "Manage API clients, service accounts, machine identities, scopes, rate limits, credential lifecycle, rotation, disablement, and revocation.",
  onClientSelect,
  onCreate,
  onRotate,
  onDisable,
  onEnable,
  onRevoke,
  className,
}: ApiClientPanelProps) {
  const clients =
    api?.clients ??
    [];


  const classes = [
    "api-client-panel",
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
          className="api-client-panel__sr-only"
          role="status"
        >
          Loading API clients.
        </span>
      )}


      {/* =================================================
          Header
          ================================================= */}

      <div className="api-client-panel__header">
        <div className="api-client-panel__heading">
          <div
            className="api-client-panel__heading-icon"
            aria-hidden="true"
          >
            <KeyRound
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
              <KeyRound
                size={14}
                strokeWidth={1.8}
              />
            }
          >
            Create client
          </Button>
        )}
      </div>


      {/* =================================================
          Summary
          ================================================= */}

      <div className="api-client-panel__summary">
        <div>
          <Bot
            size={15}
            strokeWidth={1.8}
            aria-hidden="true"
          />

          <span>
            Active Clients
          </span>

          <strong>
            {loading
              ? "--"
              : displayNumber(
                  api?.activeClients,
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
            Expiring Credentials
          </span>

          <strong>
            {loading
              ? "--"
              : displayNumber(
                  api?.expiringCredentials,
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
            Rotation Required
          </span>

          <strong>
            {loading
              ? "--"
              : displayNumber(
                  api?.rotationRequired,
                )}
          </strong>
        </div>

        <div>
          <ShieldAlert
            size={15}
            strokeWidth={1.8}
            aria-hidden="true"
          />

          <span>
            Denied 24h
          </span>

          <strong>
            {loading
              ? "--"
              : displayNumber(
                  api?.denied24h,
                )}
          </strong>
        </div>
      </div>


      {/* =================================================
          Usage
          ================================================= */}

      <div className="api-client-panel__usage">
        <div>
          <span>
            Requests 24h
          </span>

          <strong>
            {displayNumber(
              api?.requests24h,
            )}
          </strong>
        </div>

        <div>
          <span>
            Failures 24h
          </span>

          <strong>
            {displayNumber(
              api?.failures24h,
            )}
          </strong>
        </div>

        <div>
          <span>
            Revoked Clients
          </span>

          <strong>
            {displayNumber(
              api?.revokedClients,
            )}
          </strong>
        </div>

        <div>
          <span>
            Last API Use
          </span>

          <strong>
            {formatTimestamp(
              api?.lastUsedAt,
            )}
          </strong>
        </div>
      </div>


      {/* =================================================
          Client Inventory
          ================================================= */}

      <div className="api-client-panel__section">
        <div className="api-client-panel__section-heading">
          <div>
            <h4>
              Client Inventory
            </h4>

            <span>
              Client identity, scopes, credential metadata, environment, usage, rate limits, and lifecycle state.
            </span>
          </div>

          {!loading && (
            <strong>
              {clients.length}
            </strong>
          )}
        </div>


        {loading ? (
          <div className="api-client-panel__clients">
            {Array.from({
              length: 4,
            }).map((_, index) => (
              <ApiClientSkeleton
                key={index}
              />
            ))}
          </div>
        ) : clients.length === 0 ? (
          <EmptyState
            title="No API clients"
            description="API clients, service accounts, OAuth applications, automation identities, and machine identities will appear here after they are created."
            icon={
              <KeyRound
                size={24}
                strokeWidth={1.8}
              />
            }
            compact
          />
        ) : (
          <div className="api-client-panel__clients">
            {clients.map(
              (client) => {
                const credential =
                  primaryCredential(
                    client,
                  );

                const riskyScopes =
                  highRiskScopeCount(
                    client,
                  );


                return (
                  <article
                    key={client.id}
                    className={[
                      "api-client-panel__client",
                      `api-client-panel__client--${client.state}`,
                    ].join(" ")}
                  >
                    {/* =====================================
                        Client Identity
                        ===================================== */}

                    <button
                      type="button"
                      className="api-client-panel__identity"
                      onClick={() =>
                        onClientSelect?.(
                          client,
                        )
                      }
                    >
                      <div
                        className="api-client-panel__client-icon"
                        aria-hidden="true"
                      >
                        {client.type ===
                          "service-account" ? (
                          <UserCog
                            size={18}
                            strokeWidth={1.8}
                          />
                        ) : (
                          <Bot
                            size={18}
                            strokeWidth={1.8}
                          />
                        )}
                      </div>

                      <div className="api-client-panel__identity-copy">
                        <span>
                          {apiClientTypeLabel(
                            client.type,
                          )}
                          {client.environment
                            ? ` · ${client.environment}`
                            : ""}
                        </span>

                        <strong>
                          {client.name}
                        </strong>

                        <small>
                          {client.id}
                        </small>
                      </div>
                    </button>


                    <StatusBadge
                      status={
                        client.status ??
                        apiClientStateStatus(
                          client.state,
                        )
                      }
                      label={
                        apiClientStateLabel(
                          client.state,
                        )
                      }
                      size="sm"
                      showDot
                    />


                    {/* =====================================
                        Description
                        ===================================== */}

                    {client.description && (
                      <p className="api-client-panel__description">
                        {client.description}
                      </p>
                    )}


                    {/* =====================================
                        Metadata
                        ===================================== */}

                    <div className="api-client-panel__metadata">
                      <div>
                        <span>
                          Owner
                        </span>

                        <strong>
                          {client.owner ??
                            client.ownerTeam ??
                            "Unassigned"}
                        </strong>
                      </div>

                      <div>
                        <span>
                          Last Used
                        </span>

                        <strong>
                          {formatTimestamp(
                            client.lastUsedAt,
                          )}
                        </strong>
                      </div>

                      <div>
                        <span>
                          Credential Age
                        </span>

                        <strong>
                          {formatDays(
                            client.credentialAgeDays,
                          )}
                        </strong>
                      </div>

                      <div>
                        <span>
                          High-Risk Scopes
                        </span>

                        <strong>
                          {riskyScopes}
                        </strong>
                      </div>
                    </div>


                    {/* =====================================
                        Credential
                        ===================================== */}

                    <div className="api-client-panel__credential">
                      <div className="api-client-panel__credential-heading">
                        <span>
                          <Fingerprint
                            size={13}
                            strokeWidth={1.8}
                            aria-hidden="true"
                          />

                          Credential Metadata
                        </span>

                        <StatusBadge
                          status={
                            credential
                              ? apiCredentialStateStatus(
                                  credential.state,
                                )
                              : "unknown"
                          }
                          label={
                            credential
                              ? apiCredentialStateLabel(
                                  credential.state,
                                )
                              : "No credential"
                          }
                          size="sm"
                        />
                      </div>

                      <div className="api-client-panel__credential-meta">
                        <span>
                          Type{" "}
                          <strong>
                            {credential
                              ? apiCredentialTypeLabel(
                                  credential.type,
                                )
                              : "--"}
                          </strong>
                        </span>

                        <span>
                          ID{" "}
                          <strong>
                            {credential?.id ??
                              "--"}
                          </strong>
                        </span>

                        <span>
                          Fingerprint{" "}
                          <strong>
                            {credential?.fingerprint ??
                              "--"}
                          </strong>
                        </span>

                        <span>
                          Expires{" "}
                          <strong>
                            {formatTimestamp(
                              credential?.expiresAt ??
                                client.credentialExpiresAt,
                            )}
                          </strong>
                        </span>
                      </div>
                    </div>


                    {/* =====================================
                        Scopes
                        ===================================== */}

                    <div className="api-client-panel__scopes">
                      <span className="api-client-panel__scopes-label">
                        Granted Scopes
                      </span>

                      {client.scopes?.length ? (
                        <div className="api-client-panel__scope-list">
                          {client.scopes.map(
                            (scope) => (
                              <span
                                key={scope.id}
                                className={[
                                  "api-client-panel__scope",
                                  scope.granted ===
                                  false
                                    ? "api-client-panel__scope--not-granted"
                                    : "",
                                  scope.risk ===
                                      "critical" ||
                                    scope.risk ===
                                      "high"
                                    ? "api-client-panel__scope--high-risk"
                                    : "",
                                ]
                                  .filter(Boolean)
                                  .join(" ")}
                              >
                                {scope.granted ===
                                false ? (
                                  <XCircle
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

                                {scope.name}
                              </span>
                            ),
                          )}
                        </div>
                      ) : (
                        <span className="api-client-panel__unknown">
                          No scopes recorded.
                        </span>
                      )}
                    </div>


                    {/* =====================================
                        Rate Limit / Usage
                        ===================================== */}

                    <div className="api-client-panel__rate-limit">
                      <Gauge
                        size={13}
                        strokeWidth={1.8}
                        aria-hidden="true"
                      />

                      <span>
                        Rate limit
                      </span>

                      <strong>
                        {client.rateLimit?.requestsPerMinute !==
                          undefined &&
                        client.rateLimit?.requestsPerMinute !==
                          null
                          ? `${displayNumber(
                              client.rateLimit
                                .requestsPerMinute,
                            )}/min`
                          : "--"}
                      </strong>

                      <span>
                        Requests 24h
                      </span>

                      <strong>
                        {displayNumber(
                          client.requests24h,
                        )}
                      </strong>

                      <span>
                        Denied 24h
                      </span>

                      <strong>
                        {displayNumber(
                          client.denied24h,
                        )}
                      </strong>
                    </div>


                    {/* =====================================
                        Rotation Warning
                        ===================================== */}

                    {client.rotationRequired && (
                      <div className="api-client-panel__warning">
                        <TriangleAlert
                          size={13}
                          strokeWidth={1.8}
                          aria-hidden="true"
                        />

                        <span>
                          Credential rotation is required.
                        </span>
                      </div>
                    )}


                    {/* =====================================
                        Secret Boundary
                        ===================================== */}

                    <div className="api-client-panel__boundary">
                      <LockKeyhole
                        size={13}
                        strokeWidth={1.8}
                        aria-hidden="true"
                      />

                      <span>
                        Existing API secret values are never retrievable. Rotation creates a new credential through the authoritative credential service.
                      </span>
                    </div>


                    {/* =====================================
                        Actions
                        ===================================== */}

                    <div className="api-client-panel__actions">
                      {client.managed && (
                        <span className="api-client-panel__managed">
                          <ShieldCheck
                            size={11}
                            strokeWidth={1.8}
                            aria-hidden="true"
                          />

                          Managed
                        </span>
                      )}


                      {onRotate &&
                        client.state ===
                          "active" && (
                        <Button
                          type="button"
                          variant="secondary"
                          size="sm"
                          disabled={
                            client.readOnly
                          }
                          onClick={() =>
                            onRotate(
                              client,
                            )
                          }
                          leftIcon={
                            <RefreshCw
                              size={13}
                              strokeWidth={1.8}
                            />
                          }
                        >
                          Rotate
                        </Button>
                      )}


                      {onEnable &&
                        client.state ===
                          "disabled" && (
                        <Button
                          type="button"
                          variant="secondary"
                          size="sm"
                          disabled={
                            client.readOnly
                          }
                          onClick={() =>
                            onEnable(
                              client,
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
                        client.state ===
                          "active" && (
                        <Button
                          type="button"
                          variant="secondary"
                          size="sm"
                          disabled={
                            client.readOnly
                          }
                          onClick={() =>
                            onDisable(
                              client,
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


                      {onRevoke &&
                        client.state !==
                          "revoked" && (
                        <Button
                          type="button"
                          variant="secondary"
                          size="sm"
                          disabled={
                            client.readOnly
                          }
                          onClick={() =>
                            onRevoke(
                              client,
                            )
                          }
                          leftIcon={
                            <AlertOctagon
                              size={13}
                              strokeWidth={1.8}
                            />
                          }
                        >
                          Revoke
                        </Button>
                      )}
                    </div>
                  </article>
                );
              },
            )}
          </div>
        )}
      </div>


      {/* =================================================
          Credential Issuance Boundary
          ================================================= */}

      {api && (
        <div className="api-client-panel__notice">
          <ShieldCheck
            size={14}
            strokeWidth={1.8}
            aria-hidden="true"
          />

          <span>
            New credential material should be displayed only once immediately after server-side issuance. After that point the console should retain only non-secret identifiers, fingerprints, lifecycle state, and audit evidence. Existing API keys, client secrets, tokens, and private keys must never be recoverable through this interface.
          </span>
        </div>
      )}
    </div>
  );
}


export default ApiClientPanel;
