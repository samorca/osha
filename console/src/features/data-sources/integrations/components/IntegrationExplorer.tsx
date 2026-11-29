import {
  ArrowDownToLine,
  ArrowLeftRight,
  ArrowUpFromLine,
  CheckCircle2,
  ChevronRight,
  Clock3,
  Link2,
  PauseCircle,
  RefreshCw,
  Search as SearchIcon,
  Send,
  ShieldCheck,
  TriangleAlert,
  Webhook,
  XCircle,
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

import "./IntegrationExplorer.css";


/* =========================================================
   OSHA Console
   Integration Explorer
   ========================================================= */

export type IntegrationDirection =
  | "inbound"
  | "outbound"
  | "bidirectional"
  | "unknown";


export type IntegrationState =
  | "connected"
  | "degraded"
  | "disconnected"
  | "disabled"
  | "connecting"
  | "error"
  | "unknown";


export type IntegrationHealth =
  | "healthy"
  | "warning"
  | "critical"
  | "unknown";


export type IntegrationType =
  | "incident-management"
  | "ticketing"
  | "chat"
  | "webhook"
  | "event-stream"
  | "email"
  | "automation"
  | "custom";


export type IntegrationAuthenticationType =
  | "api-key"
  | "basic"
  | "bearer-token"
  | "certificate"
  | "connection-string"
  | "hmac"
  | "oauth"
  | "service-account"
  | "webhook-secret"
  | "none"
  | "unknown";


export type IntegrationEventType =
  | "incident-created"
  | "incident-updated"
  | "incident-resolved"
  | "approval-requested"
  | "approval-decided"
  | "remediation-started"
  | "remediation-completed"
  | "automation-blocked"
  | "health-changed"
  | "alert"
  | "custom";


export interface IntegrationRecord {
  id: string;

  name: string;

  description?: string;

  provider: string;

  type: IntegrationType;

  direction?: IntegrationDirection;

  state?: IntegrationState;

  health?: IntegrationHealth;

  status?: OperationalStatus;

  enabled?: boolean;

  environment?: string;

  endpointHost?: string;

  destination?: string;

  authenticationType?: IntegrationAuthenticationType;

  eventTypes?: IntegrationEventType[];

  deliveries?: number | null;

  successfulDeliveries?: number | null;

  failedDeliveries?: number | null;

  pendingDeliveries?: number | null;

  deliverySuccessRate?: number | null;

  averageLatencyMs?: number | null;

  retryCount?: number | null;

  maxRetries?: number | null;

  lastAttemptAt?: string;

  lastSuccessfulDeliveryAt?: string;

  lastFailureAt?: string;

  lastError?: string;

  updatedAt?: string;

  metadata?: Record<
    string,
    string | number | boolean | null
  >;
}


type IntegrationTypeFilter =
  | IntegrationType
  | "all";


type IntegrationDirectionFilter =
  | IntegrationDirection
  | "all";


type IntegrationStateFilter =
  | IntegrationState
  | "all";


type IntegrationHealthFilter =
  | IntegrationHealth
  | "all";


type IntegrationOrder =
  | "name"
  | "health"
  | "recent"
  | "failures"
  | "latency";


export interface IntegrationExplorerProps {
  integrations?: IntegrationRecord[];

  loading?: boolean;

  initialType?: IntegrationTypeFilter;

  initialState?: IntegrationStateFilter;

  onIntegrationSelect?: (
    integration: IntegrationRecord,
  ) => void;

  className?: string;
}


/* =========================================================
   Options
   ========================================================= */

const TYPE_OPTIONS = [
  {
    value: "all",
    label: "All integration types",
  },
  {
    value: "incident-management",
    label: "Incident Management",
  },
  {
    value: "ticketing",
    label: "Ticketing",
  },
  {
    value: "chat",
    label: "Chat",
  },
  {
    value: "webhook",
    label: "Webhook",
  },
  {
    value: "event-stream",
    label: "Event Stream",
  },
  {
    value: "email",
    label: "Email",
  },
  {
    value: "automation",
    label: "Automation",
  },
  {
    value: "custom",
    label: "Custom",
  },
];


const DIRECTION_OPTIONS = [
  {
    value: "all",
    label: "All directions",
  },
  {
    value: "inbound",
    label: "Inbound",
  },
  {
    value: "outbound",
    label: "Outbound",
  },
  {
    value: "bidirectional",
    label: "Bidirectional",
  },
];


const STATE_OPTIONS = [
  {
    value: "all",
    label: "All states",
  },
  {
    value: "connected",
    label: "Connected",
  },
  {
    value: "connecting",
    label: "Connecting",
  },
  {
    value: "degraded",
    label: "Degraded",
  },
  {
    value: "error",
    label: "Error",
  },
  {
    value: "disconnected",
    label: "Disconnected",
  },
  {
    value: "disabled",
    label: "Disabled",
  },
];


const HEALTH_OPTIONS = [
  {
    value: "all",
    label: "All health states",
  },
  {
    value: "healthy",
    label: "Healthy",
  },
  {
    value: "warning",
    label: "Warning",
  },
  {
    value: "critical",
    label: "Critical",
  },
  {
    value: "unknown",
    label: "Unknown",
  },
];


const ORDER_OPTIONS = [
  {
    value: "name",
    label: "Integration name",
  },
  {
    value: "health",
    label: "Health priority",
  },
  {
    value: "recent",
    label: "Recent delivery",
  },
  {
    value: "failures",
    label: "Most failures",
  },
  {
    value: "latency",
    label: "Highest latency",
  },
];


/* =========================================================
   Helpers
   ========================================================= */

const HEALTH_PRIORITY:
  Record<
    IntegrationHealth,
    number
  > = {
    critical: 4,
    warning: 3,
    unknown: 2,
    healthy: 1,
  };


function integrationStatus(
  health?: IntegrationHealth,
): OperationalStatus {
  switch (health) {
    case "healthy":
      return "healthy";

    case "warning":
      return "warning";

    case "critical":
      return "critical";

    default:
      return "unknown";
  }
}


function healthLabel(
  health?: IntegrationHealth,
): string {
  switch (health) {
    case "healthy":
      return "Healthy";

    case "warning":
      return "Warning";

    case "critical":
      return "Critical";

    default:
      return "Unknown";
  }
}


function stateLabel(
  state?: IntegrationState,
): string {
  switch (state) {
    case "connected":
      return "Connected";

    case "connecting":
      return "Connecting";

    case "degraded":
      return "Degraded";

    case "error":
      return "Error";

    case "disconnected":
      return "Disconnected";

    case "disabled":
      return "Disabled";

    default:
      return "Unknown";
  }
}


function directionLabel(
  direction?: IntegrationDirection,
): string {
  switch (direction) {
    case "inbound":
      return "Inbound";

    case "outbound":
      return "Outbound";

    case "bidirectional":
      return "Bidirectional";

    default:
      return "Unknown";
  }
}


function typeLabel(
  type: IntegrationType,
): string {
  switch (type) {
    case "incident-management":
      return "Incident Management";

    case "ticketing":
      return "Ticketing";

    case "chat":
      return "Chat";

    case "webhook":
      return "Webhook";

    case "event-stream":
      return "Event Stream";

    case "email":
      return "Email";

    case "automation":
      return "Automation";

    default:
      return "Custom";
  }
}


function directionIcon(
  direction?: IntegrationDirection,
): LucideIcon {
  switch (direction) {
    case "inbound":
      return ArrowDownToLine;

    case "outbound":
      return ArrowUpFromLine;

    case "bidirectional":
      return ArrowLeftRight;

    default:
      return Link2;
  }
}


function stateIcon(
  state?: IntegrationState,
): LucideIcon {
  switch (state) {
    case "connected":
      return CheckCircle2;

    case "connecting":
      return RefreshCw;

    case "degraded":
      return TriangleAlert;

    case "error":
      return XCircle;

    case "disabled":
      return PauseCircle;

    default:
      return Link2;
  }
}


function typeIcon(
  type: IntegrationType,
): LucideIcon {
  switch (type) {
    case "webhook":
      return Webhook;

    case "chat":
    case "email":
      return Send;

    default:
      return Link2;
  }
}


function formatNumber(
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


/*
 * Delivery success rate uses a 0..1 API contract.
 */
function formatRate(
  value?: number | null,
): string {
  if (
    value === undefined ||
    value === null ||
    !Number.isFinite(value)
  ) {
    return "--";
  }

  const bounded =
    Math.min(
      1,
      Math.max(0, value),
    );

  return new Intl.NumberFormat(
    undefined,
    {
      style: "percent",
      maximumFractionDigits: 2,
    },
  ).format(bounded);
}


function rateWidth(
  value?: number | null,
): string {
  if (
    value === undefined ||
    value === null ||
    !Number.isFinite(value)
  ) {
    return "0%";
  }

  return `${Math.min(
    1,
    Math.max(0, value),
  ) * 100}%`;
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
        maximumFractionDigits: 2,
      },
    ).format(
      value / 1000,
    )}s`;
  }

  return `${new Intl.NumberFormat(
    undefined,
    {
      maximumFractionDigits: 0,
    },
  ).format(value)}ms`;
}


function timestampValue(
  value?: string,
): number {
  if (!value) {
    return 0;
  }

  const timestamp =
    new Date(value).getTime();

  return Number.isFinite(
    timestamp,
  )
    ? timestamp
    : 0;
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
      year: "2-digit",
      month: "2-digit",
      day: "2-digit",
      hour: "2-digit",
      minute: "2-digit",
    },
  ).format(date);
}


function sortableNumber(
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


/* =========================================================
   Skeleton
   ========================================================= */

function IntegrationSkeleton() {
  return (
    <div
      className="integration-explorer__item integration-explorer__item--loading"
      aria-hidden="true"
    >
      <div className="integration-explorer__skeleton-icon" />

      <div className="integration-explorer__skeleton-copy">
        <div className="integration-explorer__skeleton integration-explorer__skeleton--title" />

        <div className="integration-explorer__skeleton integration-explorer__skeleton--description" />

        <div className="integration-explorer__skeleton integration-explorer__skeleton--metadata" />
      </div>

      <div className="integration-explorer__skeleton integration-explorer__skeleton--value" />
    </div>
  );
}


/* =========================================================
   IntegrationExplorer
   ========================================================= */

export function IntegrationExplorer({
  integrations = [],
  loading = false,
  initialType = "all",
  initialState = "all",
  onIntegrationSelect,
  className,
}: IntegrationExplorerProps) {
  const [
    query,
    setQuery,
  ] = useState("");

  const [
    typeFilter,
    setTypeFilter,
  ] = useState<IntegrationTypeFilter>(
    initialType,
  );

  const [
    directionFilter,
    setDirectionFilter,
  ] = useState<IntegrationDirectionFilter>(
    "all",
  );

  const [
    stateFilter,
    setStateFilter,
  ] = useState<IntegrationStateFilter>(
    initialState,
  );

  const [
    healthFilter,
    setHealthFilter,
  ] = useState<IntegrationHealthFilter>(
    "all",
  );

  const [
    order,
    setOrder,
  ] = useState<IntegrationOrder>(
    "name",
  );


  const filteredIntegrations =
    useMemo(() => {
      const search =
        query
          .trim()
          .toLowerCase();


      return [...integrations]
        .filter((integration) => {
          const direction =
            integration.direction ??
            "unknown";

          const state =
            integration.state ??
            "unknown";

          const health =
            integration.health ??
            "unknown";


          const matchesType =
            typeFilter === "all" ||
            integration.type ===
              typeFilter;


          const matchesDirection =
            directionFilter === "all" ||
            direction ===
              directionFilter;


          const matchesState =
            stateFilter === "all" ||
            state ===
              stateFilter;


          const matchesHealth =
            healthFilter === "all" ||
            health ===
              healthFilter;


          const matchesSearch =
            search.length === 0 ||
            integration.id
              .toLowerCase()
              .includes(search) ||
            integration.name
              .toLowerCase()
              .includes(search) ||
            integration.description
              ?.toLowerCase()
              .includes(search) ||
            integration.provider
              .toLowerCase()
              .includes(search) ||
            integration.environment
              ?.toLowerCase()
              .includes(search) ||
            integration.endpointHost
              ?.toLowerCase()
              .includes(search) ||
            integration.destination
              ?.toLowerCase()
              .includes(search) ||
            integration.eventTypes
              ?.some(
                (eventType) =>
                  eventType
                    .toLowerCase()
                    .includes(search),
              );


          return (
            matchesType &&
            matchesDirection &&
            matchesState &&
            matchesHealth &&
            matchesSearch
          );
        })
        .sort((left, right) => {
          if (order === "health") {
            return (
              HEALTH_PRIORITY[
                right.health ??
                  "unknown"
              ] -
              HEALTH_PRIORITY[
                left.health ??
                  "unknown"
              ]
            );
          }


          if (order === "recent") {
            return (
              timestampValue(
                right.lastSuccessfulDeliveryAt,
              ) -
              timestampValue(
                left.lastSuccessfulDeliveryAt,
              )
            );
          }


          if (order === "failures") {
            return (
              sortableNumber(
                right.failedDeliveries,
              ) -
              sortableNumber(
                left.failedDeliveries,
              )
            );
          }


          if (order === "latency") {
            return (
              sortableNumber(
                right.averageLatencyMs,
              ) -
              sortableNumber(
                left.averageLatencyMs,
              )
            );
          }


          return left.name.localeCompare(
            right.name,
          );
        });
    }, [
      integrations,
      query,
      typeFilter,
      directionFilter,
      stateFilter,
      healthFilter,
      order,
    ]);


  const classes = [
    "integration-explorer",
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
          className="integration-explorer__sr-only"
          role="status"
        >
          Loading integrations.
        </span>
      )}


      {/* ===================================================
          Controls
          =================================================== */}

      <div className="integration-explorer__controls">
        <div className="integration-explorer__search">
          <Search
            value={query}
            onValueChange={setQuery}
            placeholder="Search integrations, providers, destinations, environments, or event types..."
            fullWidth
            clearable
          />
        </div>

        <Select
          aria-label="Integration type"
          value={typeFilter}
          onChange={(event) =>
            setTypeFilter(
              event.target.value as IntegrationTypeFilter,
            )
          }
          options={TYPE_OPTIONS}
          selectSize="sm"
        />

        <Select
          aria-label="Integration direction"
          value={directionFilter}
          onChange={(event) =>
            setDirectionFilter(
              event.target.value as IntegrationDirectionFilter,
            )
          }
          options={DIRECTION_OPTIONS}
          selectSize="sm"
        />

        <Select
          aria-label="Integration state"
          value={stateFilter}
          onChange={(event) =>
            setStateFilter(
              event.target.value as IntegrationStateFilter,
            )
          }
          options={STATE_OPTIONS}
          selectSize="sm"
        />

        <Select
          aria-label="Integration health"
          value={healthFilter}
          onChange={(event) =>
            setHealthFilter(
              event.target.value as IntegrationHealthFilter,
            )
          }
          options={HEALTH_OPTIONS}
          selectSize="sm"
        />

        <Select
          aria-label="Integration ordering"
          value={order}
          onChange={(event) =>
            setOrder(
              event.target.value as IntegrationOrder,
            )
          }
          options={ORDER_OPTIONS}
          selectSize="sm"
        />

        <div
          className="integration-explorer__context"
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
            <span className="integration-explorer__sr-only">
              Matching integrations:{" "}
            </span>

            {loading
              ? "Loading"
              : filteredIntegrations.length}
          </strong>
        </div>
      </div>


      {/* ===================================================
          Visual Header
          =================================================== */}

      <div
        className="integration-explorer__header"
        aria-hidden="true"
      >
        <span>Integration</span>
        <span>Direction</span>
        <span>State</span>
        <span>Health</span>
        <span>Deliveries</span>
        <span>Success</span>
        <span>Latency</span>
        <span>Last Success</span>
        <span />
      </div>


      {/* ===================================================
          Integrations
          =================================================== */}

      <div
        className="integration-explorer__list"
        aria-label="Integrations"
      >
        {loading ? (
          Array.from({
            length: 8,
          }).map((_, index) => (
            <IntegrationSkeleton
              key={index}
            />
          ))
        ) : filteredIntegrations.length ===
          0 ? (
          <div className="integration-explorer__empty">
            <EmptyState
              title={
                integrations.length === 0
                  ? "No integrations"
                  : "No matching integrations"
              }
              description={
                integrations.length === 0
                  ? "Incident-management, ticketing, chat, webhook, event-stream, email, and automation integrations will appear here when connected."
                  : "No integrations match the current search and filter selection."
              }
              icon={
                <Link2
                  size={26}
                  strokeWidth={1.8}
                />
              }
              size="lg"
            />
          </div>
        ) : (
          filteredIntegrations.map(
            (integration) => {
              const state =
                integration.state ??
                "unknown";

              const health =
                integration.health ??
                "unknown";

              const direction =
                integration.direction ??
                "unknown";

              const StateIcon =
                stateIcon(state);

              const DirectionIcon =
                directionIcon(
                  direction,
                );

              const TypeIcon =
                typeIcon(
                  integration.type,
                );

              const lastTimestamp =
                integration.lastSuccessfulDeliveryAt ??
                integration.lastAttemptAt;


              return (
                <button
                  key={integration.id}
                  type="button"
                  className={[
                    "integration-explorer__item",
                    integration.enabled === false
                      ? "integration-explorer__item--disabled"
                      : "",
                  ]
                    .filter(Boolean)
                    .join(" ")}
                  aria-label={[
                    integration.name,
                    integration.provider,
                    typeLabel(
                      integration.type,
                    ),
                    directionLabel(
                      direction,
                    ),
                    stateLabel(state),
                    `${healthLabel(
                      health,
                    )} health`,
                    integration.enabled === false
                      ? "disabled"
                      : null,
                  ]
                    .filter(Boolean)
                    .join(", ")}
                  onClick={() =>
                    onIntegrationSelect?.(
                      integration,
                    )
                  }
                >

                  {/* ----------------------------------------
                      Identity
                      ---------------------------------------- */}

                  <div className="integration-explorer__identity">
                    <div
                      className={[
                        "integration-explorer__icon",
                        `integration-explorer__icon--${integration.type}`,
                      ].join(" ")}
                    >
                      <TypeIcon
                        size={17}
                        strokeWidth={1.8}
                        aria-hidden="true"
                      />
                    </div>

                    <div className="integration-explorer__identity-copy">
                      <div className="integration-explorer__title-row">
                        <span className="integration-explorer__type">
                          {typeLabel(
                            integration.type,
                          )}
                        </span>

                        <strong>
                          {integration.name}
                        </strong>
                      </div>

                      <span className="integration-explorer__description">
                        {integration.description ??
                          integration.destination ??
                          integration.endpointHost ??
                          integration.id}
                      </span>

                      <div className="integration-explorer__identity-meta">
                        <span>
                          Provider{" "}
                          <strong>
                            {integration.provider}
                          </strong>
                        </span>

                        {integration.environment && (
                          <span>
                            Environment{" "}
                            <strong>
                              {integration.environment}
                            </strong>
                          </span>
                        )}

                        <span>
                          Delivery{" "}
                          <strong>
                            {integration.enabled === false
                              ? "Disabled"
                              : integration.enabled === true
                                ? "Enabled"
                                : "Unknown"}
                          </strong>
                        </span>

                        {integration.lastError &&
                          (
                            state === "error" ||
                            state === "degraded"
                          ) && (
                          <span className="integration-explorer__error">
                            Error{" "}
                            <strong>
                              {integration.lastError}
                            </strong>
                          </span>
                        )}
                      </div>
                    </div>
                  </div>


                  {/* ----------------------------------------
                      Direction
                      ---------------------------------------- */}

                  <span
                    className={[
                      "integration-explorer__direction",
                      `integration-explorer__direction--${direction}`,
                    ].join(" ")}
                  >
                    <DirectionIcon
                      size={11}
                      strokeWidth={1.8}
                      aria-hidden="true"
                    />

                    {directionLabel(
                      direction,
                    )}
                  </span>


                  {/* ----------------------------------------
                      State
                      ---------------------------------------- */}

                  <span
                    className={[
                      "integration-explorer__state",
                      `integration-explorer__state--${state}`,
                    ].join(" ")}
                  >
                    <StateIcon
                      size={11}
                      strokeWidth={1.8}
                      aria-hidden="true"
                    />

                    {stateLabel(state)}
                  </span>


                  {/* ----------------------------------------
                      Health
                      ---------------------------------------- */}

                  <StatusBadge
                    status={
                      integration.status ??
                      integrationStatus(
                        health,
                      )
                    }
                    label={
                      healthLabel(health)
                    }
                    size="sm"
                    showDot
                  />


                  {/* ----------------------------------------
                      Deliveries
                      ---------------------------------------- */}

                  <div className="integration-explorer__deliveries">
                    <strong>
                      <span className="integration-explorer__sr-only">
                        Total deliveries:{" "}
                      </span>

                      {formatNumber(
                        integration.deliveries,
                      )}
                    </strong>

                    <span>
                      {formatNumber(
                        integration.pendingDeliveries,
                      )}{" "}
                      pending
                    </span>
                  </div>


                  {/* ----------------------------------------
                      Success
                      ---------------------------------------- */}

                  <div className="integration-explorer__success">
                    <div className="integration-explorer__success-heading">
                      <span>
                        {formatRate(
                          integration.deliverySuccessRate,
                        )}
                      </span>

                      <small>
                        {formatNumber(
                          integration.failedDeliveries,
                        )}{" "}
                        failed
                      </small>
                    </div>

                    <div className="integration-explorer__success-track">
                      <div
                        className="integration-explorer__success-value"
                        style={{
                          width:
                            rateWidth(
                              integration.deliverySuccessRate,
                            ),
                        }}
                      />
                    </div>
                  </div>


                  {/* ----------------------------------------
                      Latency
                      ---------------------------------------- */}

                  <div className="integration-explorer__latency">
                    <strong>
                      <span className="integration-explorer__sr-only">
                        Average delivery latency:{" "}
                      </span>

                      {formatLatency(
                        integration.averageLatencyMs,
                      )}
                    </strong>

                    <span>
                      Retry{" "}
                      {formatNumber(
                        integration.retryCount,
                      )}
                      /
                      {formatNumber(
                        integration.maxRetries,
                      )}
                    </span>
                  </div>


                  {/* ----------------------------------------
                      Last Success
                      ---------------------------------------- */}

                  <span className="integration-explorer__timestamp">
                    <Clock3
                      size={11}
                      strokeWidth={1.8}
                      aria-hidden="true"
                    />

                    <span className="integration-explorer__sr-only">
                      {integration.lastSuccessfulDeliveryAt
                        ? "Last successful delivery: "
                        : "Last delivery attempt: "}
                    </span>

                    {formatTimestamp(
                      lastTimestamp,
                    )}
                  </span>


                  <ChevronRight
                    className="integration-explorer__chevron"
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
          Security Notice
          =================================================== */}

      {integrations.length > 0 && (
        <div className="integration-explorer__notice">
          <ShieldCheck
            size={14}
            strokeWidth={1.8}
            aria-hidden="true"
          />

          <span>
            Store API keys, OAuth client secrets, webhook signing secrets, bearer tokens, connection strings, and certificates in a server-side secret provider. Expose only secret references and authentication posture to the console.
          </span>
        </div>
      )}
    </div>
  );
}


export default IntegrationExplorer;
