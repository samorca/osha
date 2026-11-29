import {
  Activity,
  CheckCircle2,
  Clock3,
  Database,
  Gauge,
  HardDrive,
  KeyRound,
  Network,
  RefreshCw,
  Server,
  ShieldCheck,
  TriangleAlert,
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

import EmptyState from "@/components/ui/EmptyState";
import Select from "@/components/ui/Select";
import StatusBadge from "@/components/ui/StatusBadge";

import StatusCard from "@/features/dashboard/components/StatusCard";

import DataSourceNavigation from "@/features/data-sources/components/DataSourceNavigation";

import DataSourceExplorer from "@/features/data-sources/explorer/components/DataSourceExplorer";

import type {
  DataSourceHealth,
  DataSourceRecord,
} from "@/features/data-sources/explorer/components/DataSourceExplorer";

import DataSourceHealthPanel from "@/features/data-sources/health/components/DataSourceHealthPanel";

import type {
  DataSourceHealthSummary,
} from "@/features/data-sources/health/components/DataSourceHealthPanel";

import DataSourceCoverage from "@/features/data-sources/coverage/components/DataSourceCoverage";

import type {
  DataSourceCoverageSummary,
} from "@/features/data-sources/coverage/components/DataSourceCoverage";

import type {
  OperationalStatus,
} from "@/components/ui/StatusBadge";

import "./DatabaseSourcesPage.css";


/* =========================================================
   OSHA Console
   Database Data Sources
   ========================================================= */

export type DatabaseProvider =
  | "postgresql"
  | "mysql"
  | "mariadb"
  | "sql-server"
  | "oracle"
  | "mongodb"
  | "redis"
  | "cassandra"
  | "elasticsearch"
  | "other";


export type DatabaseDeploymentType =
  | "self-hosted"
  | "managed"
  | "serverless"
  | "clustered"
  | "unknown";


export type DatabaseAccessState =
  | "complete"
  | "partial"
  | "insufficient"
  | "unknown";


export type DatabaseReplicationState =
  | "healthy"
  | "lagging"
  | "failed"
  | "disabled"
  | "unknown";


export interface DatabaseSourceRecord
  extends DataSourceRecord {
  databaseProvider: DatabaseProvider;

  deploymentType?: DatabaseDeploymentType;

  accessState?: DatabaseAccessState;

  databaseVersion?: string;

  instanceId?: string;

  clusterId?: string;

  databaseName?: string;

  host?: string;

  port?: number | null;

  encryptedConnection?: boolean;

  monitoringUserConfigured?: boolean;

  databaseCount?: number | null;

  schemaCount?: number | null;

  tableCount?: number | null;

  collectionCount?: number | null;

  indexCount?: number | null;

  connectionCount?: number | null;

  maxConnections?: number | null;

  activeConnections?: number | null;

  idleConnections?: number | null;

  blockedConnections?: number | null;

  queryRate?: number | null;

  averageQueryLatencyMs?: number | null;

  slowQueryCount?: number | null;

  transactionRate?: number | null;

  cacheHitRate?: number | null;

  storageBytes?: number | null;

  storageUsedBytes?: number | null;

  replicationState?: DatabaseReplicationState;

  replicaCount?: number | null;

  replicationLagSeconds?: number | null;

  backupEnabled?: boolean;

  lastBackupAt?: string;

  queryMonitoringEnabled?: boolean;

  connectionMonitoringEnabled?: boolean;

  replicationMonitoringEnabled?: boolean;

  storageMonitoringEnabled?: boolean;
}


/*
 * Database records remain empty until database discovery,
 * monitoring-user validation, query-statistics, connection,
 * storage, replication, backup, collector, and coverage APIs
 * are connected.
 *
 * Database passwords, private keys, client certificates,
 * access tokens, and connection strings must remain in a
 * server-side secret provider.
 */
const DATABASE_SOURCES:
  DatabaseSourceRecord[] = [];


const DATABASE_HEALTH:
  DataSourceHealthSummary | undefined =
  undefined;


const DATABASE_COVERAGE:
  DataSourceCoverageSummary | undefined =
  undefined;


/* =========================================================
   Scope Options
   ========================================================= */

const PROVIDER_OPTIONS = [
  {
    value: "all",
    label: "All database providers",
  },
  {
    value: "postgresql",
    label: "PostgreSQL",
  },
  {
    value: "mysql",
    label: "MySQL",
  },
  {
    value: "mariadb",
    label: "MariaDB",
  },
  {
    value: "sql-server",
    label: "Microsoft SQL Server",
  },
  {
    value: "oracle",
    label: "Oracle Database",
  },
  {
    value: "mongodb",
    label: "MongoDB",
  },
  {
    value: "redis",
    label: "Redis",
  },
  {
    value: "cassandra",
    label: "Apache Cassandra",
  },
  {
    value: "elasticsearch",
    label: "Elasticsearch",
  },
];


const DEPLOYMENT_OPTIONS = [
  {
    value: "all",
    label: "All deployment types",
  },
  {
    value: "self-hosted",
    label: "Self-Hosted",
  },
  {
    value: "managed",
    label: "Managed",
  },
  {
    value: "serverless",
    label: "Serverless",
  },
  {
    value: "clustered",
    label: "Clustered",
  },
];


const ENVIRONMENT_OPTIONS = [
  {
    value: "all",
    label: "All environments",
  },
];


const REGION_OPTIONS = [
  {
    value: "all",
    label: "All regions",
  },
];


/* =========================================================
   Helpers
   ========================================================= */

function providerLabel(
  provider?: DatabaseProvider,
): string {
  switch (provider) {
    case "postgresql":
      return "PostgreSQL";

    case "mysql":
      return "MySQL";

    case "mariadb":
      return "MariaDB";

    case "sql-server":
      return "Microsoft SQL Server";

    case "oracle":
      return "Oracle Database";

    case "mongodb":
      return "MongoDB";

    case "redis":
      return "Redis";

    case "cassandra":
      return "Apache Cassandra";

    case "elasticsearch":
      return "Elasticsearch";

    default:
      return "Other";
  }
}


function deploymentLabel(
  deployment?: DatabaseDeploymentType,
): string {
  switch (deployment) {
    case "self-hosted":
      return "Self-Hosted";

    case "managed":
      return "Managed";

    case "serverless":
      return "Serverless";

    case "clustered":
      return "Clustered";

    default:
      return "Unknown";
  }
}


function accessLabel(
  state?: DatabaseAccessState,
): string {
  switch (state) {
    case "complete":
      return "Complete";

    case "partial":
      return "Partial";

    case "insufficient":
      return "Insufficient";

    default:
      return "Unknown";
  }
}


function accessStatus(
  state?: DatabaseAccessState,
): OperationalStatus {
  switch (state) {
    case "complete":
      return "healthy";

    case "partial":
      return "warning";

    case "insufficient":
      return "critical";

    default:
      return "unknown";
  }
}


function replicationLabel(
  state?: DatabaseReplicationState,
): string {
  switch (state) {
    case "healthy":
      return "Healthy";

    case "lagging":
      return "Lagging";

    case "failed":
      return "Failed";

    case "disabled":
      return "Disabled";

    default:
      return "Unknown";
  }
}


function replicationStatus(
  state?: DatabaseReplicationState,
): OperationalStatus {
  switch (state) {
    case "healthy":
      return "healthy";

    case "lagging":
      return "warning";

    case "failed":
      return "critical";

    default:
      return "unknown";
  }
}


function healthStatus(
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
  state?: DataSourceRecord["state"],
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


function authenticationLabel(
  auth?: DataSourceRecord["authenticationType"],
): string {
  switch (auth) {
    case "basic":
      return "Username and Password";

    case "certificate":
      return "Client Certificate";

    case "connection-string":
      return "Connection String";

    case "managed-identity":
      return "Managed Identity";

    case "service-account":
      return "Service Account";

    case "workload-identity":
      return "Workload Identity";

    case "oauth":
      return "OAuth";

    case "none":
      return "None";

    default:
      return "Unknown";
  }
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

  return new Intl.NumberFormat(
    undefined,
    {
      style: "percent",
      maximumFractionDigits: 2,
    },
  ).format(
    Math.min(
      1,
      Math.max(0, value),
    ),
  );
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


function formatBytes(
  value?: number | null,
): string {
  if (
    value === undefined ||
    value === null ||
    !Number.isFinite(value)
  ) {
    return "--";
  }

  const units = [
    "B",
    "KB",
    "MB",
    "GB",
    "TB",
    "PB",
  ];

  let size =
    Math.max(0, value);

  let unitIndex = 0;


  while (
    size >= 1024 &&
    unitIndex <
      units.length - 1
  ) {
    size /= 1024;
    unitIndex += 1;
  }


  return `${new Intl.NumberFormat(
    undefined,
    {
      maximumFractionDigits:
        unitIndex === 0
          ? 0
          : 2,
    },
  ).format(size)} ${units[unitIndex]}`;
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


function availabilityLabel(
  value?: boolean,
): string {
  if (value === true) {
    return "Enabled";
  }

  if (value === false) {
    return "Disabled";
  }

  return "Unknown";
}


/* =========================================================
   DatabaseSourcesPage
   ========================================================= */

export function DatabaseSourcesPage() {
  const [
    providerFilter,
    setProviderFilter,
  ] = useState("all");

  const [
    deploymentFilter,
    setDeploymentFilter,
  ] = useState("all");

  const [
    environmentFilter,
    setEnvironmentFilter,
  ] = useState("all");

  const [
    regionFilter,
    setRegionFilter,
  ] = useState("all");

  const [
    selectedSource,
    setSelectedSource,
  ] = useState<DatabaseSourceRecord | null>(
    null,
  );


  const filteredSources =
    useMemo(() => {
      return DATABASE_SOURCES.filter(
        (source) => {
          const matchesProvider =
            providerFilter === "all" ||
            source.databaseProvider ===
              providerFilter;

          const matchesDeployment =
            deploymentFilter === "all" ||
            source.deploymentType ===
              deploymentFilter;

          const matchesEnvironment =
            environmentFilter === "all" ||
            source.environment ===
              environmentFilter;

          const matchesRegion =
            regionFilter === "all" ||
            source.region ===
              regionFilter;

          return (
            matchesProvider &&
            matchesDeployment &&
            matchesEnvironment &&
            matchesRegion
          );
        },
      );
    }, [
      providerFilter,
      deploymentFilter,
      environmentFilter,
      regionFilter,
    ]);


  const summary =
    useMemo(() => {
      return filteredSources.reduce(
        (
          result,
          source,
        ) => {
          result.total += 1;

          if (
            source.state ===
            "connected"
          ) {
            result.connected += 1;
          }

          if (
            source.accessState ===
            "complete"
          ) {
            result.accessComplete += 1;
          }

          if (
            source.health ===
              "warning" ||
            source.health ===
              "critical" ||
            source.state ===
              "degraded" ||
            source.state ===
              "error"
          ) {
            result.attention += 1;
          }

          result.databases +=
            source.databaseCount ??
            0;

          result.connections +=
            source.connectionCount ??
            0;

          result.storageBytes +=
            source.storageUsedBytes ??
            0;

          return result;
        },
        {
          total: 0,
          connected: 0,
          accessComplete: 0,
          attention: 0,
          databases: 0,
          connections: 0,
          storageBytes: 0,
        },
      );
    }, [filteredSources]);


  return (
    <ContentArea
      size="wide"
      className="database-sources-page"
    >

      {/* ===================================================
          Header
          =================================================== */}

      <PageHeader
        eyebrow="Data Sources"
        title="Databases"
        description="Monitor PostgreSQL, MySQL, MariaDB, SQL Server, Oracle, MongoDB, Redis, Cassandra, and Elasticsearch connectivity, query performance, storage, replication, and monitoring coverage."
        status={
          <div className="database-sources-page__header-status">
            <StatusBadge
              status={
                DATABASE_HEALTH?.status ??
                "unknown"
              }
              label={
                DATABASE_HEALTH
                  ? "Database health"
                  : "Awaiting data"
              }
              size="sm"
            />

            <span>
              Last successful collection{" "}
              {formatTimestamp(
                DATABASE_HEALTH?.lastSuccessfulCollectionAt,
              )}
            </span>
          </div>
        }
        actions={
          <>
            <Button
              variant="secondary"
              size="sm"
              disabled
              leftIcon={
                <RefreshCw
                  size={15}
                  strokeWidth={1.8}
                />
              }
            >
              Refresh
            </Button>

            <Button
              variant="primary"
              size="sm"
              disabled
              leftIcon={
                <Database
                  size={15}
                  strokeWidth={1.8}
                />
              }
            >
              Add Database
            </Button>
          </>
        }
      />


      {/* ===================================================
          Navigation
          =================================================== */}

      <DataSourceNavigation />


      {/* ===================================================
          Scope
          =================================================== */}

      <div className="database-sources-page__scope">
        <Select
          label="Database Provider"
          value={providerFilter}
          onChange={(event) =>
            setProviderFilter(
              event.target.value,
            )
          }
          options={PROVIDER_OPTIONS}
          selectSize="sm"
        />

        <Select
          label="Deployment"
          value={deploymentFilter}
          onChange={(event) =>
            setDeploymentFilter(
              event.target.value,
            )
          }
          options={DEPLOYMENT_OPTIONS}
          selectSize="sm"
        />

        <Select
          label="Environment"
          value={environmentFilter}
          onChange={(event) =>
            setEnvironmentFilter(
              event.target.value,
            )
          }
          options={ENVIRONMENT_OPTIONS}
          selectSize="sm"
        />

        <Select
          label="Region"
          value={regionFilter}
          onChange={(event) =>
            setRegionFilter(
              event.target.value,
            )
          }
          options={REGION_OPTIONS}
          selectSize="sm"
        />

        <div className="database-sources-page__scope-count">
          <Database
            size={14}
            strokeWidth={1.8}
            aria-hidden="true"
          />

          <span>
            Sources
          </span>

          <strong>
            {DATABASE_SOURCES.length ===
            0
              ? "--"
              : filteredSources.length}
          </strong>
        </div>
      </div>


      {/* ===================================================
          Summary
          =================================================== */}

      <ContentSection
        title="Database Summary"
        description="Database connectivity, monitoring access, collection health, and capacity visibility."
      >
        <ContentGrid columns={4}>
          <StatusCard
            title="Connected"
            value={
              DATABASE_SOURCES.length ===
              0
                ? "--"
                : summary.connected
            }
            label="Connected database sources"
            icon={
              <CheckCircle2
                size={16}
                strokeWidth={1.8}
              />
            }
            status="unknown"
            statusLabel="No data"
          />

          <StatusCard
            title="Access Complete"
            value={
              DATABASE_SOURCES.length ===
              0
                ? "--"
                : summary.accessComplete
            }
            label="Monitoring access complete"
            icon={
              <KeyRound
                size={16}
                strokeWidth={1.8}
              />
            }
            status="unknown"
            statusLabel="No data"
          />

          <StatusCard
            title="Needs Attention"
            value={
              DATABASE_SOURCES.length ===
              0
                ? "--"
                : summary.attention
            }
            label="Degraded or failing"
            icon={
              <TriangleAlert
                size={16}
                strokeWidth={1.8}
              />
            }
            status="unknown"
            statusLabel="No data"
          />

          <StatusCard
            title="Databases"
            value={
              DATABASE_SOURCES.length ===
              0
                ? "--"
                : displayNumber(
                    summary.databases,
                  )
            }
            label="Discovered databases"
            icon={
              <Database
                size={16}
                strokeWidth={1.8}
              />
            }
            status="unknown"
            statusLabel="No data"
          />
        </ContentGrid>
      </ContentSection>


      {/* ===================================================
          Inventory
          =================================================== */}

      <ContentSection
        title="Database Inventory"
        description="Search and inspect relational, document, key-value, search, and distributed database sources."
      >
        <DataSourceExplorer
          sources={filteredSources}
          initialCategory="database"
          onSourceSelect={(source) =>
            setSelectedSource(
              source as DatabaseSourceRecord,
            )
          }
        />
      </ContentSection>


      {/* ===================================================
          Health
          =================================================== */}

      <ContentSection
        title="Database Collection Health"
        description="Database connectivity, collector freshness, query latency, monitoring failures, and stale sources."
      >
        <DataSourceHealthPanel
          health={DATABASE_HEALTH}
          title="Database Source Health"
          description="Database connectivity, collector freshness, collection latency, failures, and ingestion health."
        />
      </ContentSection>


      {/* ===================================================
          Coverage
          =================================================== */}

      <ContentSection
        title="Database Coverage"
        description="Database instance, schema, table, collection, query, connection, storage, and replication visibility."
      >
        <DataSourceCoverage
          coverage={DATABASE_COVERAGE}
          title="Database Visibility Coverage"
          description="Expected database inventory compared with discovered and observable instances."
        />
      </ContentSection>


      {/* ===================================================
          Providers
          =================================================== */}

      <ContentSection>
        <ContentGrid columns={12}>
          <Card className="content-span-5">
            <CardHeader
              title="Database Providers"
              description="Connected databases by engine."
              icon={
                <Database
                  size={16}
                  strokeWidth={1.8}
                />
              }
            />

            <CardContent>
              <div className="database-sources-page__providers">
                <div>
                  <span>
                    PostgreSQL
                  </span>

                  <strong>--</strong>
                </div>

                <div>
                  <span>
                    MySQL / MariaDB
                  </span>

                  <strong>--</strong>
                </div>

                <div>
                  <span>
                    SQL Server / Oracle
                  </span>

                  <strong>--</strong>
                </div>

                <div>
                  <span>
                    MongoDB
                  </span>

                  <strong>--</strong>
                </div>

                <div>
                  <span>
                    Redis
                  </span>

                  <strong>--</strong>
                </div>

                <div>
                  <span>
                    Cassandra / Elasticsearch
                  </span>

                  <strong>--</strong>
                </div>
              </div>
            </CardContent>
          </Card>


          <Card className="content-span-7">
            <CardHeader
              title="Database Inventory"
              description="Discovered database objects and storage."
              icon={
                <Server
                  size={16}
                  strokeWidth={1.8}
                />
              }
            />

            <CardContent>
              <div className="database-sources-page__inventory-summary">
                <div>
                  <Database
                    size={15}
                    strokeWidth={1.8}
                    aria-hidden="true"
                  />

                  <span>
                    Databases
                  </span>

                  <strong>
                    {DATABASE_SOURCES.length ===
                    0
                      ? "--"
                      : displayNumber(
                          summary.databases,
                        )}
                  </strong>
                </div>

                <div>
                  <Network
                    size={15}
                    strokeWidth={1.8}
                    aria-hidden="true"
                  />

                  <span>
                    Connections
                  </span>

                  <strong>
                    {DATABASE_SOURCES.length ===
                    0
                      ? "--"
                      : displayNumber(
                          summary.connections,
                        )}
                  </strong>
                </div>

                <div>
                  <HardDrive
                    size={15}
                    strokeWidth={1.8}
                    aria-hidden="true"
                  />

                  <span>
                    Storage Used
                  </span>

                  <strong>
                    {DATABASE_SOURCES.length ===
                    0
                      ? "--"
                      : formatBytes(
                          summary.storageBytes,
                        )}
                  </strong>
                </div>

                <div>
                  <Activity
                    size={15}
                    strokeWidth={1.8}
                    aria-hidden="true"
                  />

                  <span>
                    Schemas
                  </span>

                  <strong>--</strong>
                </div>

                <div>
                  <Gauge
                    size={15}
                    strokeWidth={1.8}
                    aria-hidden="true"
                  />

                  <span>
                    Tables / Collections
                  </span>

                  <strong>--</strong>
                </div>

                <div>
                  <Server
                    size={15}
                    strokeWidth={1.8}
                    aria-hidden="true"
                  />

                  <span>
                    Indexes
                  </span>

                  <strong>--</strong>
                </div>
              </div>
            </CardContent>
          </Card>
        </ContentGrid>
      </ContentSection>


      {/* ===================================================
          Query / Replication
          =================================================== */}

      <ContentSection>
        <ContentGrid columns={12}>
          <Card className="content-span-7">
            <CardHeader
              title="Query Performance"
              description="Database query and transaction monitoring."
              icon={
                <Gauge
                  size={16}
                  strokeWidth={1.8}
                />
              }
            />

            <CardContent>
              <div className="database-sources-page__performance-summary">
                <div>
                  <span>
                    Query Rate
                  </span>

                  <strong>--</strong>
                </div>

                <div>
                  <span>
                    Average Latency
                  </span>

                  <strong>--</strong>
                </div>

                <div>
                  <span>
                    Slow Queries
                  </span>

                  <strong>--</strong>
                </div>

                <div>
                  <span>
                    Transaction Rate
                  </span>

                  <strong>--</strong>
                </div>

                <div>
                  <span>
                    Cache Hit Rate
                  </span>

                  <strong>--</strong>
                </div>

                <div>
                  <span>
                    Blocked Connections
                  </span>

                  <strong>--</strong>
                </div>
              </div>
            </CardContent>
          </Card>


          <Card className="content-span-5">
            <CardHeader
              title="Replication"
              description="Replica availability and lag monitoring."
              icon={
                <Network
                  size={16}
                  strokeWidth={1.8}
                />
              }
            />

            <CardContent>
              <div className="database-sources-page__replication-summary">
                <div>
                  <span>
                    Healthy
                  </span>

                  <strong>--</strong>
                </div>

                <div>
                  <span>
                    Lagging
                  </span>

                  <strong>--</strong>
                </div>

                <div>
                  <span>
                    Failed
                  </span>

                  <strong>--</strong>
                </div>

                <div>
                  <span>
                    Average Lag
                  </span>

                  <strong>--</strong>
                </div>
              </div>
            </CardContent>
          </Card>
        </ContentGrid>
      </ContentSection>


      {/* ===================================================
          Activity
          =================================================== */}

      <ContentSection
        title="Database Collection Activity"
        description="Recent database connections, discovery scans, monitoring-user changes, query failures, replication alerts, and collector updates."
      >
        <EmptyState
          title="No database collection activity"
          description="Database-source and monitoring activity will appear here when collection-event and audit data are connected."
          icon={
            <Clock3
              size={25}
              strokeWidth={1.8}
            />
          }
          bordered
        />
      </ContentSection>


      {/* ===================================================
          Detail Drawer
          =================================================== */}

      <DetailDrawer
        open={
          selectedSource !== null
        }
        title={
          selectedSource?.databaseName ??
          selectedSource?.name ??
          "Database Source"
        }
        description={
          selectedSource?.description
        }
        eyebrow={
          selectedSource
            ? providerLabel(
                selectedSource.databaseProvider,
              )
            : "Database Source"
        }
        status={
          selectedSource ? (
            <StatusBadge
              status={
                selectedSource.status ??
                healthStatus(
                  selectedSource.health,
                )
              }
              label={
                healthLabel(
                  selectedSource.health,
                )
              }
              size="sm"
              showDot
            />
          ) : undefined
        }
        size="lg"
        onClose={() =>
          setSelectedSource(null)
        }
      >
        {selectedSource && (
          <div className="database-sources-page__detail">

            {/* ---------------------------------------------
                Summary
                --------------------------------------------- */}

            <div className="database-sources-page__detail-summary">
              <div>
                <span>
                  State
                </span>

                <strong>
                  {stateLabel(
                    selectedSource.state,
                  )}
                </strong>
              </div>

              <div>
                <span>
                  Access
                </span>

                <strong>
                  {accessLabel(
                    selectedSource.accessState,
                  )}
                </strong>
              </div>

              <div>
                <span>
                  Version
                </span>

                <strong>
                  {selectedSource.databaseVersion ??
                    "--"}
                </strong>
              </div>
            </div>


            {/* ---------------------------------------------
                Database
                --------------------------------------------- */}

            <div className="detail-drawer__section">
              <h3 className="detail-drawer__section-title">
                Database
              </h3>

              <div className="database-sources-page__database">
                <div className="database-sources-page__database-icon">
                  <Database
                    size={19}
                    strokeWidth={1.8}
                    aria-hidden="true"
                  />
                </div>

                <div>
                  <span>
                    {providerLabel(
                      selectedSource.databaseProvider,
                    )}
                  </span>

                  <strong>
                    {selectedSource.databaseName ??
                      selectedSource.name}
                  </strong>

                  <small>
                    {selectedSource.instanceId ??
                      selectedSource.clusterId ??
                      selectedSource.id}
                  </small>
                </div>

                <StatusBadge
                  status={
                    accessStatus(
                      selectedSource.accessState,
                    )
                  }
                  label={
                    accessLabel(
                      selectedSource.accessState,
                    )
                  }
                  size="sm"
                />
              </div>
            </div>


            {/* ---------------------------------------------
                Identity
                --------------------------------------------- */}

            <div className="detail-drawer__section">
              <h3 className="detail-drawer__section-title">
                Identity
              </h3>

              <div className="detail-drawer__field">
                <span className="detail-drawer__field-label">
                  Source ID
                </span>

                <span className="detail-drawer__field-value monospace">
                  {selectedSource.id}
                </span>
              </div>

              <div className="detail-drawer__field">
                <span className="detail-drawer__field-label">
                  Instance ID
                </span>

                <span className="detail-drawer__field-value monospace">
                  {selectedSource.instanceId ??
                    "--"}
                </span>
              </div>

              <div className="detail-drawer__field">
                <span className="detail-drawer__field-label">
                  Cluster ID
                </span>

                <span className="detail-drawer__field-value monospace">
                  {selectedSource.clusterId ??
                    "--"}
                </span>
              </div>

              <div className="detail-drawer__field">
                <span className="detail-drawer__field-label">
                  Deployment
                </span>

                <span className="detail-drawer__field-value">
                  {deploymentLabel(
                    selectedSource.deploymentType,
                  )}
                </span>
              </div>

              <div className="detail-drawer__field">
                <span className="detail-drawer__field-label">
                  Environment
                </span>

                <span className="detail-drawer__field-value">
                  {selectedSource.environment ??
                    "--"}
                </span>
              </div>

              <div className="detail-drawer__field">
                <span className="detail-drawer__field-label">
                  Region
                </span>

                <span className="detail-drawer__field-value">
                  {selectedSource.region ??
                    "--"}
                </span>
              </div>
            </div>


            {/* ---------------------------------------------
                Connection
                --------------------------------------------- */}

            <div className="detail-drawer__section">
              <h3 className="detail-drawer__section-title">
                Connection
              </h3>

              <div className="database-sources-page__connection">
                <div>
                  <Activity
                    size={15}
                    strokeWidth={1.8}
                    aria-hidden="true"
                  />

                  <span>
                    State
                  </span>

                  <strong>
                    {stateLabel(
                      selectedSource.state,
                    )}
                  </strong>
                </div>

                <div>
                  <ShieldCheck
                    size={15}
                    strokeWidth={1.8}
                    aria-hidden="true"
                  />

                  <span>
                    Enabled
                  </span>

                  <strong>
                    {selectedSource.enabled ===
                    true
                      ? "Yes"
                      : selectedSource.enabled ===
                          false
                        ? "No"
                        : "Unknown"}
                  </strong>
                </div>

                <div>
                  <KeyRound
                    size={15}
                    strokeWidth={1.8}
                    aria-hidden="true"
                  />

                  <span>
                    Authentication
                  </span>

                  <strong>
                    {authenticationLabel(
                      selectedSource.authenticationType,
                    )}
                  </strong>
                </div>

                <div>
                  <ShieldCheck
                    size={15}
                    strokeWidth={1.8}
                    aria-hidden="true"
                  />

                  <span>
                    Encrypted
                  </span>

                  <strong>
                    {selectedSource.encryptedConnection ===
                    true
                      ? "Yes"
                      : selectedSource.encryptedConnection ===
                          false
                        ? "No"
                        : "Unknown"}
                  </strong>
                </div>
              </div>

              {(selectedSource.host ||
                selectedSource.port) && (
                <div className="database-sources-page__endpoint">
                  <span>
                    Endpoint
                  </span>

                  <strong>
                    {selectedSource.host ??
                      "--"}
                    {selectedSource.port
                      ? `:${selectedSource.port}`
                      : ""}
                  </strong>
                </div>
              )}
            </div>


            {/* ---------------------------------------------
                Inventory
                --------------------------------------------- */}

            <div className="detail-drawer__section">
              <h3 className="detail-drawer__section-title">
                Database Inventory
              </h3>

              <div className="database-sources-page__inventory">
                <div>
                  <Database
                    size={15}
                    strokeWidth={1.8}
                    aria-hidden="true"
                  />

                  <span>
                    Databases
                  </span>

                  <strong>
                    {displayNumber(
                      selectedSource.databaseCount,
                    )}
                  </strong>
                </div>

                <div>
                  <Network
                    size={15}
                    strokeWidth={1.8}
                    aria-hidden="true"
                  />

                  <span>
                    Schemas
                  </span>

                  <strong>
                    {displayNumber(
                      selectedSource.schemaCount,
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
                    Tables
                  </span>

                  <strong>
                    {displayNumber(
                      selectedSource.tableCount,
                    )}
                  </strong>
                </div>

                <div>
                  <Activity
                    size={15}
                    strokeWidth={1.8}
                    aria-hidden="true"
                  />

                  <span>
                    Collections
                  </span>

                  <strong>
                    {displayNumber(
                      selectedSource.collectionCount,
                    )}
                  </strong>
                </div>

                <div>
                  <Gauge
                    size={15}
                    strokeWidth={1.8}
                    aria-hidden="true"
                  />

                  <span>
                    Indexes
                  </span>

                  <strong>
                    {displayNumber(
                      selectedSource.indexCount,
                    )}
                  </strong>
                </div>

                <div>
                  <HardDrive
                    size={15}
                    strokeWidth={1.8}
                    aria-hidden="true"
                  />

                  <span>
                    Storage Used
                  </span>

                  <strong>
                    {formatBytes(
                      selectedSource.storageUsedBytes,
                    )}
                  </strong>
                </div>
              </div>
            </div>


            {/* ---------------------------------------------
                Connections
                --------------------------------------------- */}

            <div className="detail-drawer__section">
              <h3 className="detail-drawer__section-title">
                Connections
              </h3>

              <div className="database-sources-page__connections">
                <div>
                  <span>
                    Total
                  </span>

                  <strong>
                    {displayNumber(
                      selectedSource.connectionCount,
                    )}
                  </strong>
                </div>

                <div>
                  <span>
                    Active
                  </span>

                  <strong>
                    {displayNumber(
                      selectedSource.activeConnections,
                    )}
                  </strong>
                </div>

                <div>
                  <span>
                    Idle
                  </span>

                  <strong>
                    {displayNumber(
                      selectedSource.idleConnections,
                    )}
                  </strong>
                </div>

                <div>
                  <span>
                    Blocked
                  </span>

                  <strong>
                    {displayNumber(
                      selectedSource.blockedConnections,
                    )}
                  </strong>
                </div>

                <div>
                  <span>
                    Maximum
                  </span>

                  <strong>
                    {displayNumber(
                      selectedSource.maxConnections,
                    )}
                  </strong>
                </div>
              </div>
            </div>


            {/* ---------------------------------------------
                Query Performance
                --------------------------------------------- */}

            <div className="detail-drawer__section">
              <h3 className="detail-drawer__section-title">
                Query Performance
              </h3>

              <div className="database-sources-page__query-performance">
                <div>
                  <Gauge
                    size={15}
                    strokeWidth={1.8}
                    aria-hidden="true"
                  />

                  <span>
                    Query Rate
                  </span>

                  <strong>
                    {displayNumber(
                      selectedSource.queryRate,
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
                    Average Latency
                  </span>

                  <strong>
                    {formatLatency(
                      selectedSource.averageQueryLatencyMs,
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
                    Slow Queries
                  </span>

                  <strong>
                    {displayNumber(
                      selectedSource.slowQueryCount,
                    )}
                  </strong>
                </div>

                <div>
                  <Activity
                    size={15}
                    strokeWidth={1.8}
                    aria-hidden="true"
                  />

                  <span>
                    Transaction Rate
                  </span>

                  <strong>
                    {displayNumber(
                      selectedSource.transactionRate,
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
                    Cache Hit Rate
                  </span>

                  <strong>
                    {formatRate(
                      selectedSource.cacheHitRate,
                    )}
                  </strong>
                </div>
              </div>
            </div>


            {/* ---------------------------------------------
                Replication
                --------------------------------------------- */}

            <div className="detail-drawer__section">
              <h3 className="detail-drawer__section-title">
                Replication
              </h3>

              <div className="database-sources-page__replication">
                <Network
                  size={18}
                  strokeWidth={1.8}
                  aria-hidden="true"
                />

                <div>
                  <span>
                    State
                  </span>

                  <StatusBadge
                    status={
                      replicationStatus(
                        selectedSource.replicationState,
                      )
                    }
                    label={
                      replicationLabel(
                        selectedSource.replicationState,
                      )
                    }
                    size="sm"
                  />
                </div>

                <div>
                  <span>
                    Replicas
                  </span>

                  <strong>
                    {displayNumber(
                      selectedSource.replicaCount,
                    )}
                  </strong>
                </div>

                <div>
                  <span>
                    Lag
                  </span>

                  <strong>
                    {selectedSource.replicationLagSeconds !==
                      undefined &&
                    selectedSource.replicationLagSeconds !==
                      null
                      ? `${displayNumber(
                          selectedSource.replicationLagSeconds,
                        )}s`
                      : "--"}
                  </strong>
                </div>
              </div>
            </div>


            {/* ---------------------------------------------
                Monitoring Features
                --------------------------------------------- */}

            <div className="detail-drawer__section">
              <h3 className="detail-drawer__section-title">
                Monitoring Features
              </h3>

              <div className="database-sources-page__features">
                <div>
                  <span>
                    Monitoring User
                  </span>

                  <strong>
                    {availabilityLabel(
                      selectedSource.monitoringUserConfigured,
                    )}
                  </strong>
                </div>

                <div>
                  <span>
                    Query Monitoring
                  </span>

                  <strong>
                    {availabilityLabel(
                      selectedSource.queryMonitoringEnabled,
                    )}
                  </strong>
                </div>

                <div>
                  <span>
                    Connection Monitoring
                  </span>

                  <strong>
                    {availabilityLabel(
                      selectedSource.connectionMonitoringEnabled,
                    )}
                  </strong>
                </div>

                <div>
                  <span>
                    Replication Monitoring
                  </span>

                  <strong>
                    {availabilityLabel(
                      selectedSource.replicationMonitoringEnabled,
                    )}
                  </strong>
                </div>

                <div>
                  <span>
                    Storage Monitoring
                  </span>

                  <strong>
                    {availabilityLabel(
                      selectedSource.storageMonitoringEnabled,
                    )}
                  </strong>
                </div>

                <div>
                  <span>
                    Backups
                  </span>

                  <strong>
                    {availabilityLabel(
                      selectedSource.backupEnabled,
                    )}
                  </strong>
                </div>
              </div>
            </div>


            {/* ---------------------------------------------
                Collection Health
                --------------------------------------------- */}

            <div className="detail-drawer__section">
              <h3 className="detail-drawer__section-title">
                Collection Health
              </h3>

              <div className="database-sources-page__collection-health">
                <div>
                  <Gauge
                    size={15}
                    strokeWidth={1.8}
                    aria-hidden="true"
                  />

                  <span>
                    Collection Latency
                  </span>

                  <strong>
                    {formatLatency(
                      selectedSource.collectionLatencyMs,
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
                    Error Rate
                  </span>

                  <strong>
                    {formatRate(
                      selectedSource.errorRate,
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
                    Last Attempt
                  </span>

                  <strong>
                    {formatTimestamp(
                      selectedSource.lastAttemptAt,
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
                    Last Success
                  </span>

                  <strong>
                    {formatTimestamp(
                      selectedSource.lastSuccessfulCollectionAt,
                    )}
                  </strong>
                </div>

                <div>
                  <HardDrive
                    size={15}
                    strokeWidth={1.8}
                    aria-hidden="true"
                  />

                  <span>
                    Last Backup
                  </span>

                  <strong>
                    {formatTimestamp(
                      selectedSource.lastBackupAt,
                    )}
                  </strong>
                </div>
              </div>
            </div>


            {/* ---------------------------------------------
                Error
                --------------------------------------------- */}

            {selectedSource.lastError && (
              <div className="database-sources-page__error">
                <TriangleAlert
                  size={17}
                  strokeWidth={1.8}
                  aria-hidden="true"
                />

                <div>
                  <strong>
                    Last Database Collection Error
                  </strong>

                  <span>
                    {selectedSource.lastError}
                  </span>
                </div>
              </div>
            )}


            {/* ---------------------------------------------
                Security
                --------------------------------------------- */}

            <div className="database-sources-page__security">
              <ShieldCheck
                size={17}
                strokeWidth={1.8}
                aria-hidden="true"
              />

              <div>
                <strong>
                  Use a restricted monitoring identity
                </strong>

                <span>
                  Configure a dedicated read-only monitoring identity with access limited to required statistics, metadata, replication, and health views. Database passwords, connection strings, client certificates, private keys, and access tokens must remain in the server-side secret provider.
                </span>
              </div>
            </div>


            {/* ---------------------------------------------
                Metadata
                --------------------------------------------- */}

            {selectedSource.metadata &&
              Object.keys(
                selectedSource.metadata,
              ).length > 0 && (
              <div className="detail-drawer__section">
                <h3 className="detail-drawer__section-title">
                  Metadata
                </h3>

                {Object.entries(
                  selectedSource.metadata,
                ).map(
                  ([
                    key,
                    value,
                  ]) => (
                    <div
                      key={key}
                      className="detail-drawer__field"
                    >
                      <span className="detail-drawer__field-label">
                        {key}
                      </span>

                      <span className="detail-drawer__field-value monospace">
                        {value === null
                          ? "null"
                          : String(value)}
                      </span>
                    </div>
                  ),
                )}
              </div>
            )}

          </div>
        )}
      </DetailDrawer>

    </ContentArea>
  );
}


export default DatabaseSourcesPage;
