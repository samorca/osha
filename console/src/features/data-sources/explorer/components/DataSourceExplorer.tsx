import {
  Boxes,
  CheckCircle2,
  ChevronRight,
  Cloud,
  Clock3,
  Database,
  Gauge,
  Link2,
  PauseCircle,
  RadioTower,
  Search as SearchIcon,
  Server,
  ShieldCheck,
  TriangleAlert,
  XCircle,
} from "lucide-react";

import {
  useMemo,
  useState,
} from "react";

import type {
  ComponentType,
} from "react";

import EmptyState from "@/components/ui/EmptyState";
import Search from "@/components/ui/Search";
import Select from "@/components/ui/Select";
import StatusBadge from "@/components/ui/StatusBadge";

import type {
  OperationalStatus,
} from "@/components/ui/StatusBadge";

import "./DataSourceExplorer.css";


/* =========================================================
   OSHA Console
   Shared Data Source Explorer
   ========================================================= */

export type DataSourceCategory =
  | "cloud"
  | "kubernetes"
  | "observability"
  | "database"
  | "infrastructure"
  | "integration"
  | "other";


export type DataSourceState =
  | "connected"
  | "degraded"
  | "disconnected"
  | "disabled"
  | "connecting"
  | "error"
  | "unknown";


export type DataSourceHealth =
  | "healthy"
  | "warning"
  | "critical"
  | "unknown";


export type DataSourceAuthenticationType =
  | "access-key"
  | "api-key"
  | "basic"
  | "bearer-token"
  | "certificate"
  | "connection-string"
  | "iam-role"
  | "managed-identity"
  | "oauth"
  | "service-account"
  | "workload-identity"
  | "none"
  | "unknown";


export type DataSourceCapability =
  | "discovery"
  | "metrics"
  | "logs"
  | "events"
  | "traces"
  | "topology"
  | "changes"
  | "health"
  | "actions";


export interface DataSourceRecord {
  id: string;

  name: string;

  description?: string;

  category: DataSourceCategory;

  provider: string;

  providerType?: string;

  state?: DataSourceState;

  health?: DataSourceHealth;

  status?: OperationalStatus;

  enabled?: boolean;

  environment?: string;

  region?: string;

  endpoint?: string;

  authenticationType?: DataSourceAuthenticationType;

  collector?: string;

  collectorVersion?: string;

  collectionInterval?: string;

  collectionLatencyMs?: number | null;

  resourcesDiscovered?: number | null;

  metricsCollected?: number | null;

  logsCollected?: number | null;

  eventsCollected?: number | null;

  tracesCollected?: number | null;

  errorRate?: number | null;

  lastAttemptAt?: string;

  lastSuccessfulCollectionAt?: string;

  lastError?: string;

  capabilities?: DataSourceCapability[];

  metadata?: Record<
    string,
    string | number | boolean | null
  >;
}


export interface DataSourceExplorerProps {
  sources?: DataSourceRecord[];

  loading?: boolean;

  initialCategory?: string;

  initialState?: string;

  onSourceSelect?: (
    source: DataSourceRecord,
  ) => void;

  className?: string;
}


/* =========================================================
   Options
   ========================================================= */

const CATEGORY_OPTIONS = [
  {
    value: "all",
    label: "All categories",
  },
  {
    value: "cloud",
    label: "Cloud",
  },
  {
    value: "kubernetes",
    label: "Kubernetes",
  },
  {
    value: "observability",
    label: "Observability",
  },
  {
    value: "database",
    label: "Databases",
  },
  {
    value: "infrastructure",
    label: "Infrastructure",
  },
  {
    value: "integration",
    label: "Integrations",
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


const ENABLED_OPTIONS = [
  {
    value: "all",
    label: "Enabled and disabled",
  },
  {
    value: "enabled",
    label: "Enabled only",
  },
  {
    value: "disabled",
    label: "Disabled only",
  },
];


const ORDER_OPTIONS = [
  {
    value: "name",
    label: "Source name",
  },
  {
    value: "health",
    label: "Health priority",
  },
  {
    value: "recent",
    label: "Recently collected",
  },
  {
    value: "latency",
    label: "Highest latency",
  },
  {
    value: "errors",
    label: "Highest error rate",
  },
];


/* =========================================================
   Helpers
   ========================================================= */

const HEALTH_PRIORITY:
  Record<
    DataSourceHealth,
    number
  > = {
    critical: 4,
    warning: 3,
    unknown: 2,
    healthy: 1,
  };


function sourceStatus(
  health?: DataSourceHealth,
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
  health?: DataSourceHealth,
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
  state?: DataSourceState,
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


function categoryLabel(
  category: DataSourceCategory,
): string {
  switch (category) {
    case "cloud":
      return "Cloud";

    case "kubernetes":
      return "Kubernetes";

    case "observability":
      return "Observability";

    case "database":
      return "Database";

    case "infrastructure":
      return "Infrastructure";

    case "integration":
      return "Integration";

    default:
      return "Other";
  }
}


function authenticationLabel(
  authenticationType?: DataSourceAuthenticationType,
): string {
  switch (authenticationType) {
    case "access-key":
      return "Access Key";

    case "api-key":
      return "API Key";

    case "basic":
      return "Basic";

    case "bearer-token":
      return "Bearer Token";

    case "certificate":
      return "Certificate";

    case "connection-string":
      return "Connection String";

    case "iam-role":
      return "IAM Role";

    case "managed-identity":
      return "Managed Identity";

    case "oauth":
      return "OAuth";

    case "service-account":
      return "Service Account";

    case "workload-identity":
      return "Workload Identity";

    case "none":
      return "None";

    default:
      return "Unknown";
  }
}


function iconForCategory(
  category: DataSourceCategory,
): ComponentType<{
  size?: number;
  strokeWidth?: number;
  "aria-hidden"?: boolean | "true" | "false";
}> {
  switch (category) {
    case "cloud":
      return Cloud;

    case "kubernetes":
      return Boxes;

    case "observability":
      return Gauge;

    case "database":
      return Database;

    case "infrastructure":
      return Server;

    case "integration":
      return Link2;

    default:
      return RadioTower;
  }
}


function stateIcon(
  state: DataSourceState,
) {
  switch (state) {
    case "connected":
      return CheckCircle2;

    case "connecting":
      return Clock3;

    case "degraded":
      return TriangleAlert;

    case "error":
      return XCircle;

    case "disabled":
      return PauseCircle;

    default:
      return RadioTower;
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


function formatPercent(
  value?: number | null,
): string {
  if (
    value === undefined ||
    value === null ||
    !Number.isFinite(value)
  ) {
    return "--";
  }

  const percentage =
    value >= 0 &&
    value <= 1
      ? value * 100
      : value;

  return `${new Intl.NumberFormat(
    undefined,
    {
      maximumFractionDigits: 2,
    },
  ).format(percentage)}%`;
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


function collectionVolume(
  source: DataSourceRecord,
): number {
  return (
    (source.metricsCollected ?? 0) +
    (source.logsCollected ?? 0) +
    (source.eventsCollected ?? 0) +
    (source.tracesCollected ?? 0)
  );
}


/* =========================================================
   Skeleton
   ========================================================= */

function DataSourceSkeleton() {
  return (
    <div
      className="data-source-explorer__item data-source-explorer__item--loading"
      aria-hidden="true"
    >
      <div className="data-source-explorer__skeleton-icon" />

      <div className="data-source-explorer__skeleton-copy">
        <div className="data-source-explorer__skeleton data-source-explorer__skeleton--title" />

        <div className="data-source-explorer__skeleton data-source-explorer__skeleton--description" />

        <div className="data-source-explorer__skeleton data-source-explorer__skeleton--metadata" />
      </div>

      <div className="data-source-explorer__skeleton data-source-explorer__skeleton--value" />
    </div>
  );
}


/* =========================================================
   DataSourceExplorer
   ========================================================= */

export function DataSourceExplorer({
  sources = [],
  loading = false,
  initialCategory = "all",
  initialState = "all",
  onSourceSelect,
  className,
}: DataSourceExplorerProps) {
  const [
    query,
    setQuery,
  ] = useState("");

  const [
    categoryFilter,
    setCategoryFilter,
  ] = useState(
    initialCategory,
  );

  const [
    stateFilter,
    setStateFilter,
  ] = useState(
    initialState,
  );

  const [
    healthFilter,
    setHealthFilter,
  ] = useState("all");

  const [
    enabledFilter,
    setEnabledFilter,
  ] = useState("all");

  const [
    order,
    setOrder,
  ] = useState("name");


  const filteredSources =
    useMemo(() => {
      const search =
        query
          .trim()
          .toLowerCase();


      return [...sources]
        .filter((source) => {
          const state =
            source.state ??
            "unknown";

          const health =
            source.health ??
            "unknown";


          const matchesCategory =
            categoryFilter === "all" ||
            source.category ===
              categoryFilter;


          const matchesState =
            stateFilter === "all" ||
            state === stateFilter;


          const matchesHealth =
            healthFilter === "all" ||
            health ===
              healthFilter;


          const matchesEnabled =
            enabledFilter === "all" ||
            (
              enabledFilter ===
                "enabled" &&
              source.enabled !== false
            ) ||
            (
              enabledFilter ===
                "disabled" &&
              source.enabled === false
            );


          const matchesSearch =
            search.length === 0 ||
            source.id
              .toLowerCase()
              .includes(search) ||
            source.name
              .toLowerCase()
              .includes(search) ||
            source.description
              ?.toLowerCase()
              .includes(search) ||
            source.provider
              .toLowerCase()
              .includes(search) ||
            source.providerType
              ?.toLowerCase()
              .includes(search) ||
            source.environment
              ?.toLowerCase()
              .includes(search) ||
            source.region
              ?.toLowerCase()
              .includes(search) ||
            source.endpoint
              ?.toLowerCase()
              .includes(search) ||
            source.collector
              ?.toLowerCase()
              .includes(search);


          return (
            matchesCategory &&
            matchesState &&
            matchesHealth &&
            matchesEnabled &&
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
                right.lastSuccessfulCollectionAt,
              ) -
              timestampValue(
                left.lastSuccessfulCollectionAt,
              )
            );
          }


          if (order === "latency") {
            return (
              (
                right.collectionLatencyMs ??
                -1
              ) -
              (
                left.collectionLatencyMs ??
                -1
              )
            );
          }


          if (order === "errors") {
            return (
              (
                right.errorRate ??
                -1
              ) -
              (
                left.errorRate ??
                -1
              )
            );
          }


          return left.name.localeCompare(
            right.name,
          );
        });
    }, [
      sources,
      query,
      categoryFilter,
      stateFilter,
      healthFilter,
      enabledFilter,
      order,
    ]);


  const classes = [
    "data-source-explorer",
  ];

  if (className) {
    classes.push(className);
  }


  return (
    <div className={classes.join(" ")}>

      {/* ===================================================
          Controls
          =================================================== */}

      <div className="data-source-explorer__controls">
        <div className="data-source-explorer__search">
          <Search
            value={query}
            onValueChange={setQuery}
            placeholder="Search sources, providers, environments, regions, endpoints, or collectors..."
            fullWidth
            clearable
          />
        </div>

        <Select
          aria-label="Data source category"
          value={categoryFilter}
          onChange={(event) =>
            setCategoryFilter(
              event.target.value,
            )
          }
          options={CATEGORY_OPTIONS}
          selectSize="sm"
        />

        <Select
          aria-label="Data source state"
          value={stateFilter}
          onChange={(event) =>
            setStateFilter(
              event.target.value,
            )
          }
          options={STATE_OPTIONS}
          selectSize="sm"
        />

        <Select
          aria-label="Data source health"
          value={healthFilter}
          onChange={(event) =>
            setHealthFilter(
              event.target.value,
            )
          }
          options={HEALTH_OPTIONS}
          selectSize="sm"
        />

        <Select
          aria-label="Data source enabled state"
          value={enabledFilter}
          onChange={(event) =>
            setEnabledFilter(
              event.target.value,
            )
          }
          options={ENABLED_OPTIONS}
          selectSize="sm"
        />

        <Select
          aria-label="Data source ordering"
          value={order}
          onChange={(event) =>
            setOrder(
              event.target.value,
            )
          }
          options={ORDER_OPTIONS}
          selectSize="sm"
        />

        <div className="data-source-explorer__context">
          <SearchIcon
            size={14}
            strokeWidth={1.8}
            aria-hidden="true"
          />

          <strong>
            {sources.length === 0
              ? "--"
              : filteredSources.length}
          </strong>
        </div>
      </div>


      {/* ===================================================
          Header
          =================================================== */}

      <div className="data-source-explorer__header">
        <span>Source</span>
        <span>Provider</span>
        <span>State</span>
        <span>Health</span>
        <span>Resources</span>
        <span>Collection</span>
        <span>Latency</span>
        <span>Last Success</span>
        <span />
      </div>


      {/* ===================================================
          List
          =================================================== */}

      <div className="data-source-explorer__list">
        {loading ? (
          Array.from({
            length: 8,
          }).map((_, index) => (
            <DataSourceSkeleton
              key={index}
            />
          ))
        ) : filteredSources.length === 0 ? (
          <EmptyState
            title={
              sources.length === 0
                ? "No data sources"
                : "No matching data sources"
            }
            description={
              sources.length === 0
                ? "Cloud, Kubernetes, observability, database, infrastructure, and integration sources will appear here when connected."
                : "No data sources match the current search and filter selection."
            }
            icon={
              <RadioTower
                size={26}
                strokeWidth={1.8}
              />
            }
            size="lg"
          />
        ) : (
          filteredSources.map((source) => {
            const CategoryIcon =
              iconForCategory(
                source.category,
              );

            const state =
              source.state ??
              "unknown";

            const health =
              source.health ??
              "unknown";

            const StateIcon =
              stateIcon(state);


            return (
              <button
                key={source.id}
                type="button"
                className={[
                  "data-source-explorer__item",
                  source.enabled === false
                    ? "data-source-explorer__item--disabled"
                    : "",
                ]
                  .filter(Boolean)
                  .join(" ")}
                onClick={() =>
                  onSourceSelect?.(
                    source,
                  )
                }
              >

                {/* ----------------------------------------
                    Source Identity
                    ---------------------------------------- */}

                <div className="data-source-explorer__identity">
                  <div
                    className={[
                      "data-source-explorer__icon",
                      `data-source-explorer__icon--${source.category}`,
                    ].join(" ")}
                  >
                    <CategoryIcon
                      size={17}
                      strokeWidth={1.8}
                      aria-hidden="true"
                    />
                  </div>

                  <div className="data-source-explorer__identity-copy">
                    <div className="data-source-explorer__title-row">
                      <span className="data-source-explorer__category">
                        {categoryLabel(
                          source.category,
                        )}
                      </span>

                      <strong>
                        {source.name}
                      </strong>
                    </div>

                    <span className="data-source-explorer__description">
                      {source.description ??
                        source.endpoint ??
                        source.id}
                    </span>

                    <div className="data-source-explorer__identity-meta">
                      <span>
                        ID{" "}
                        <strong>
                          {source.id}
                        </strong>
                      </span>

                      {source.environment && (
                        <span>
                          Environment{" "}
                          <strong>
                            {source.environment}
                          </strong>
                        </span>
                      )}

                      {source.region && (
                        <span>
                          Region{" "}
                          <strong>
                            {source.region}
                          </strong>
                        </span>
                      )}

                      {source.collectionInterval && (
                        <span>
                          Interval{" "}
                          <strong>
                            {source.collectionInterval}
                          </strong>
                        </span>
                      )}
                    </div>
                  </div>
                </div>


                {/* ----------------------------------------
                    Provider
                    ---------------------------------------- */}

                <div className="data-source-explorer__provider">
                  <RadioTower
                    size={12}
                    strokeWidth={1.8}
                    aria-hidden="true"
                  />

                  <div>
                    <span>
                      {source.provider}
                    </span>

                    <small>
                      {source.providerType ??
                        authenticationLabel(
                          source.authenticationType,
                        )}
                    </small>
                  </div>
                </div>


                {/* ----------------------------------------
                    State
                    ---------------------------------------- */}

                <span
                  className={[
                    "data-source-explorer__state",
                    `data-source-explorer__state--${state}`,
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
                    source.status ??
                    sourceStatus(health)
                  }
                  label={
                    healthLabel(health)
                  }
                  size="sm"
                  showDot
                />


                {/* ----------------------------------------
                    Resources
                    ---------------------------------------- */}

                <span className="data-source-explorer__numeric">
                  {formatNumber(
                    source.resourcesDiscovered,
                  )}
                </span>


                {/* ----------------------------------------
                    Collection
                    ---------------------------------------- */}

                <div className="data-source-explorer__collection">
                  <strong>
                    {formatNumber(
                      collectionVolume(
                        source,
                      ),
                    )}
                  </strong>

                  <span>
                    {source.capabilities?.length
                      ? `${source.capabilities.length} capabilities`
                      : "No capabilities"}
                  </span>
                </div>


                {/* ----------------------------------------
                    Latency
                    ---------------------------------------- */}

                <div className="data-source-explorer__latency">
                  <strong>
                    {formatLatency(
                      source.collectionLatencyMs,
                    )}
                  </strong>

                  <span>
                    Error{" "}
                    {formatPercent(
                      source.errorRate,
                    )}
                  </span>
                </div>


                {/* ----------------------------------------
                    Last Success
                    ---------------------------------------- */}

                <span className="data-source-explorer__timestamp">
                  <Clock3
                    size={11}
                    strokeWidth={1.8}
                    aria-hidden="true"
                  />

                  {formatTimestamp(
                    source.lastSuccessfulCollectionAt,
                  )}
                </span>


                <ChevronRight
                  className="data-source-explorer__chevron"
                  size={15}
                  strokeWidth={1.8}
                  aria-hidden="true"
                />
              </button>
            );
          })
        )}
      </div>


      {/* ===================================================
          Footer
          =================================================== */}

      {sources.length > 0 && (
        <div className="data-source-explorer__footer">
          <ShieldCheck
            size={14}
            strokeWidth={1.8}
            aria-hidden="true"
          />

          <span>
            Credentials should be referenced through a server-side secret provider. Never expose access keys, API keys, connection strings, client secrets, or bearer tokens in this inventory.
          </span>
        </div>
      )}
    </div>
  );
}


export default DataSourceExplorer;
