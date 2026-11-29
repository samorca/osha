import {
  Activity,
  CheckCircle2,
  Clock3,
  Cloud,
  Database,
  Eye,
  Gauge,
  Globe2,
  KeyRound,
  MapPin,
  RefreshCw,
  RadioTower,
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

import "./CloudSourcesPage.css";


/* =========================================================
   OSHA Console
   Cloud Data Sources
   ========================================================= */

export type CloudProvider =
  | "aws"
  | "azure"
  | "gcp"
  | "other";


export type CloudPermissionState =
  | "complete"
  | "partial"
  | "insufficient"
  | "unknown";


export interface CloudSourceRecord
  extends DataSourceRecord {
  cloudProvider: CloudProvider;

  accountId?: string;

  accountName?: string;

  organizationId?: string;

  tenantId?: string;

  subscriptionId?: string;

  projectId?: string;

  projectNumber?: string;

  permissionState?: CloudPermissionState;

  configuredRegions?: string[];

  discoveredRegions?: string[];

  servicesDiscovered?: number | null;

  computeResources?: number | null;

  storageResources?: number | null;

  databaseResources?: number | null;

  networkResources?: number | null;

  containerResources?: number | null;
}


/*
 * Cloud source data remains empty until the AWS, Azure,
 * Google Cloud, discovery, permission-analysis, collector,
 * and coverage APIs are connected.
 *
 * Credentials and tokens must not be returned to this page.
 */
const CLOUD_SOURCES:
  CloudSourceRecord[] = [];


const CLOUD_HEALTH:
  DataSourceHealthSummary | undefined =
  undefined;


const CLOUD_COVERAGE:
  DataSourceCoverageSummary | undefined =
  undefined;


/* =========================================================
   Scope Options
   ========================================================= */

const PROVIDER_OPTIONS = [
  {
    value: "all",
    label: "All cloud providers",
  },
  {
    value: "aws",
    label: "AWS",
  },
  {
    value: "azure",
    label: "Microsoft Azure",
  },
  {
    value: "gcp",
    label: "Google Cloud",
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


const ACCOUNT_OPTIONS = [
  {
    value: "all",
    label: "All accounts",
  },
];


/* =========================================================
   Helpers
   ========================================================= */

function providerLabel(
  provider?: CloudProvider,
): string {
  switch (provider) {
    case "aws":
      return "AWS";

    case "azure":
      return "Microsoft Azure";

    case "gcp":
      return "Google Cloud";

    case "other":
      return "Other";

    default:
      return "Unknown";
  }
}


function accountTypeLabel(
  provider?: CloudProvider,
): string {
  switch (provider) {
    case "aws":
      return "Account";

    case "azure":
      return "Subscription";

    case "gcp":
      return "Project";

    default:
      return "Cloud Account";
  }
}


function permissionLabel(
  state?: CloudPermissionState,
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


function permissionStatus(
  state?: CloudPermissionState,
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
    case "access-key":
      return "Access Key";

    case "api-key":
      return "API Key";

    case "certificate":
      return "Certificate";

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


function cloudIdentifier(
  source: CloudSourceRecord,
): string {
  switch (source.cloudProvider) {
    case "aws":
      return (
        source.accountId ??
        source.organizationId ??
        "--"
      );

    case "azure":
      return (
        source.subscriptionId ??
        source.tenantId ??
        "--"
      );

    case "gcp":
      return (
        source.projectId ??
        source.projectNumber ??
        "--"
      );

    default:
      return (
        source.accountId ??
        source.projectId ??
        source.subscriptionId ??
        "--"
      );
  }
}


/* =========================================================
   CloudSourcesPage
   ========================================================= */

export function CloudSourcesPage() {
  const [
    providerFilter,
    setProviderFilter,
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
    accountFilter,
    setAccountFilter,
  ] = useState("all");

  const [
    selectedSource,
    setSelectedSource,
  ] = useState<CloudSourceRecord | null>(
    null,
  );


  const filteredSources =
    useMemo(() => {
      return CLOUD_SOURCES.filter(
        (source) => {
          const matchesProvider =
            providerFilter === "all" ||
            source.cloudProvider ===
              providerFilter;

          const matchesEnvironment =
            environmentFilter === "all" ||
            source.environment ===
              environmentFilter;

          const matchesRegion =
            regionFilter === "all" ||
            source.region ===
              regionFilter ||
            source.discoveredRegions?.includes(
              regionFilter,
            );

          const matchesAccount =
            accountFilter === "all" ||
            source.accountId ===
              accountFilter ||
            source.subscriptionId ===
              accountFilter ||
            source.projectId ===
              accountFilter;

          return (
            matchesProvider &&
            matchesEnvironment &&
            matchesRegion &&
            matchesAccount
          );
        },
      );
    }, [
      providerFilter,
      environmentFilter,
      regionFilter,
      accountFilter,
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
            source.permissionState ===
            "complete"
          ) {
            result.permissionComplete += 1;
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

          result.resources +=
            source.resourcesDiscovered ??
            0;

          return result;
        },
        {
          total: 0,
          connected: 0,
          permissionComplete: 0,
          attention: 0,
          resources: 0,
        },
      );
    }, [filteredSources]);


  return (
    <ContentArea
      size="wide"
      className="cloud-sources-page"
    >

      {/* ===================================================
          Header
          =================================================== */}

      <PageHeader
        eyebrow="Data Sources"
        title="Cloud"
        description="Monitor AWS accounts, Microsoft Azure subscriptions, Google Cloud projects, discovery permissions, regional collection, cloud-service coverage, and collector health."
        status={
          <div className="cloud-sources-page__header-status">
            <StatusBadge
              status={
                CLOUD_HEALTH?.status ??
                "unknown"
              }
              label={
                CLOUD_HEALTH
                  ? "Cloud health"
                  : "Awaiting data"
              }
              size="sm"
            />

            <span>
              Last successful collection{" "}
              {formatTimestamp(
                CLOUD_HEALTH?.lastSuccessfulCollectionAt,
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
                <Cloud
                  size={15}
                  strokeWidth={1.8}
                />
              }
            >
              Add Cloud Source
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

      <div className="cloud-sources-page__scope">
        <Select
          label="Cloud Provider"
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

        <Select
          label="Account"
          value={accountFilter}
          onChange={(event) =>
            setAccountFilter(
              event.target.value,
            )
          }
          options={ACCOUNT_OPTIONS}
          selectSize="sm"
        />

        <div className="cloud-sources-page__scope-count">
          <Cloud
            size={14}
            strokeWidth={1.8}
            aria-hidden="true"
          />

          <span>
            Cloud Sources
          </span>

          <strong>
            {CLOUD_SOURCES.length === 0
              ? "--"
              : filteredSources.length}
          </strong>
        </div>
      </div>


      {/* ===================================================
          Summary
          =================================================== */}

      <ContentSection
        title="Cloud Summary"
        description="Cloud account connectivity, discovery access, resource visibility, and collection health."
      >
        <ContentGrid columns={4}>
          <StatusCard
            title="Connected"
            value={
              CLOUD_SOURCES.length === 0
                ? "--"
                : summary.connected
            }
            label="Connected cloud accounts"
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
            title="Permission Complete"
            value={
              CLOUD_SOURCES.length === 0
                ? "--"
                : summary.permissionComplete
            }
            label="Discovery permissions complete"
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
              CLOUD_SOURCES.length === 0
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
            title="Resources Discovered"
            value={
              CLOUD_SOURCES.length === 0
                ? "--"
                : displayNumber(
                    summary.resources,
                  )
            }
            label="Cloud resources visible"
            icon={
              <Server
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
        title="Cloud Inventory"
        description="Search and inspect AWS accounts, Azure subscriptions, and Google Cloud projects."
      >
        <DataSourceExplorer
          sources={filteredSources}
          initialCategory="cloud"
          onSourceSelect={(source) =>
            setSelectedSource(
              source as CloudSourceRecord,
            )
          }
        />
      </ContentSection>


      {/* ===================================================
          Health
          =================================================== */}

      <ContentSection
        title="Cloud Collection Health"
        description="Cloud API connectivity, collector freshness, ingestion volume, latency, and permission failures."
      >
        <DataSourceHealthPanel
          health={CLOUD_HEALTH}
          title="Cloud Source Health"
          description="Cloud collector connectivity, freshness, latency, failures, and ingestion health."
        />
      </ContentSection>


      {/* ===================================================
          Coverage
          =================================================== */}

      <ContentSection
        title="Cloud Coverage"
        description="Cloud resource and telemetry visibility across providers, accounts, regions, services, and environments."
      >
        <DataSourceCoverage
          coverage={CLOUD_COVERAGE}
          title="Cloud Visibility Coverage"
          description="Expected cloud inventory compared with discovered and observable resources."
        />
      </ContentSection>


      {/* ===================================================
          Provider Distribution
          =================================================== */}

      <ContentSection>
        <ContentGrid columns={12}>
          <Card className="content-span-5">
            <CardHeader
              title="Cloud Providers"
              description="Connected accounts by cloud provider."
              icon={
                <Cloud
                  size={16}
                  strokeWidth={1.8}
                />
              }
            />

            <CardContent>
              <div className="cloud-sources-page__providers">
                <div>
                  <span>
                    AWS Accounts
                  </span>

                  <strong>
                    --
                  </strong>
                </div>

                <div>
                  <span>
                    Azure Subscriptions
                  </span>

                  <strong>
                    --
                  </strong>
                </div>

                <div>
                  <span>
                    Google Cloud Projects
                  </span>

                  <strong>
                    --
                  </strong>
                </div>

                <div>
                  <span>
                    Organizations / Tenants
                  </span>

                  <strong>
                    --
                  </strong>
                </div>
              </div>
            </CardContent>
          </Card>


          <Card className="content-span-7">
            <CardHeader
              title="Cloud Resource Distribution"
              description="Discovered cloud infrastructure by resource class."
              icon={
                <Server
                  size={16}
                  strokeWidth={1.8}
                />
              }
            />

            <CardContent>
              <div className="cloud-sources-page__resources">
                <div>
                  <Server
                    size={15}
                    strokeWidth={1.8}
                    aria-hidden="true"
                  />

                  <span>
                    Compute
                  </span>

                  <strong>
                    --
                  </strong>
                </div>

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
                    --
                  </strong>
                </div>

                <div>
                  <Activity
                    size={15}
                    strokeWidth={1.8}
                    aria-hidden="true"
                  />

                  <span>
                    Containers
                  </span>

                  <strong>
                    --
                  </strong>
                </div>

                <div>
                  <Gauge
                    size={15}
                    strokeWidth={1.8}
                    aria-hidden="true"
                  />

                  <span>
                    Storage
                  </span>

                  <strong>
                    --
                  </strong>
                </div>

                <div>
                  <Globe2
                    size={15}
                    strokeWidth={1.8}
                    aria-hidden="true"
                  />

                  <span>
                    Network
                  </span>

                  <strong>
                    --
                  </strong>
                </div>

                <div>
                  <Eye
                    size={15}
                    strokeWidth={1.8}
                    aria-hidden="true"
                  />

                  <span>
                    Services
                  </span>

                  <strong>
                    --
                  </strong>
                </div>
              </div>
            </CardContent>
          </Card>
        </ContentGrid>
      </ContentSection>


      {/* ===================================================
          Permissions
          =================================================== */}

      <ContentSection>
        <ContentGrid columns={12}>
          <Card className="content-span-7">
            <CardHeader
              title="Discovery Permissions"
              description="Cloud identity and API authorization posture."
              icon={
                <KeyRound
                  size={16}
                  strokeWidth={1.8}
                />
              }
            />

            <CardContent>
              <div className="cloud-sources-page__permissions">
                <div>
                  <ShieldCheck
                    size={15}
                    strokeWidth={1.8}
                    aria-hidden="true"
                  />

                  <span>
                    Complete
                  </span>

                  <strong>
                    --
                  </strong>
                </div>

                <div>
                  <TriangleAlert
                    size={15}
                    strokeWidth={1.8}
                    aria-hidden="true"
                  />

                  <span>
                    Partial
                  </span>

                  <strong>
                    --
                  </strong>
                </div>

                <div>
                  <KeyRound
                    size={15}
                    strokeWidth={1.8}
                    aria-hidden="true"
                  />

                  <span>
                    Insufficient
                  </span>

                  <strong>
                    --
                  </strong>
                </div>

                <div>
                  <Clock3
                    size={15}
                    strokeWidth={1.8}
                    aria-hidden="true"
                  />

                  <span>
                    Last Evaluation
                  </span>

                  <strong>
                    --
                  </strong>
                </div>
              </div>
            </CardContent>
          </Card>


          <Card className="content-span-5">
            <CardHeader
              title="Regional Coverage"
              description="Configured and discovered cloud regions."
              icon={
                <MapPin
                  size={16}
                  strokeWidth={1.8}
                />
              }
            />

            <CardContent>
              <div className="cloud-sources-page__regions">
                <div>
                  <span>
                    Configured Regions
                  </span>

                  <strong>
                    --
                  </strong>
                </div>

                <div>
                  <span>
                    Discovered Regions
                  </span>

                  <strong>
                    --
                  </strong>
                </div>

                <div>
                  <span>
                    Missing Regions
                  </span>

                  <strong>
                    --
                  </strong>
                </div>

                <div>
                  <span>
                    Coverage
                  </span>

                  <strong>
                    --
                  </strong>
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
        title="Cloud Collection Activity"
        description="Recent account connections, discovery runs, permission changes, regional scans, failures, and collector updates."
      >
        <EmptyState
          title="No cloud collection activity"
          description="Cloud-source and discovery activity will appear here when collection-event and audit data are connected."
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
          selectedSource?.name ??
          "Cloud Source"
        }
        description={
          selectedSource?.description
        }
        eyebrow={
          selectedSource
            ? providerLabel(
                selectedSource.cloudProvider,
              )
            : "Cloud Source"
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
          <div className="cloud-sources-page__detail">

            {/* ---------------------------------------------
                Summary
                --------------------------------------------- */}

            <div className="cloud-sources-page__detail-summary">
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
                  Permissions
                </span>

                <strong>
                  {permissionLabel(
                    selectedSource.permissionState,
                  )}
                </strong>
              </div>

              <div>
                <span>
                  Resources
                </span>

                <strong>
                  {displayNumber(
                    selectedSource.resourcesDiscovered,
                  )}
                </strong>
              </div>
            </div>


            {/* ---------------------------------------------
                Cloud Account
                --------------------------------------------- */}

            <div className="detail-drawer__section">
              <h3 className="detail-drawer__section-title">
                Cloud Account
              </h3>

              <div className="cloud-sources-page__account">
                <div className="cloud-sources-page__account-icon">
                  <Cloud
                    size={19}
                    strokeWidth={1.8}
                    aria-hidden="true"
                  />
                </div>

                <div>
                  <span>
                    {accountTypeLabel(
                      selectedSource.cloudProvider,
                    )}
                  </span>

                  <strong>
                    {selectedSource.accountName ??
                      selectedSource.name}
                  </strong>

                  <small>
                    {cloudIdentifier(
                      selectedSource,
                    )}
                  </small>
                </div>

                <StatusBadge
                  status={
                    permissionStatus(
                      selectedSource.permissionState,
                    )
                  }
                  label={
                    permissionLabel(
                      selectedSource.permissionState,
                    )
                  }
                  size="sm"
                />
              </div>
            </div>


            {/* ---------------------------------------------
                Identifiers
                --------------------------------------------- */}

            <div className="detail-drawer__section">
              <h3 className="detail-drawer__section-title">
                Identifiers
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
                  Account ID
                </span>

                <span className="detail-drawer__field-value monospace">
                  {selectedSource.accountId ??
                    "--"}
                </span>
              </div>

              <div className="detail-drawer__field">
                <span className="detail-drawer__field-label">
                  Organization ID
                </span>

                <span className="detail-drawer__field-value monospace">
                  {selectedSource.organizationId ??
                    "--"}
                </span>
              </div>

              <div className="detail-drawer__field">
                <span className="detail-drawer__field-label">
                  Tenant ID
                </span>

                <span className="detail-drawer__field-value monospace">
                  {selectedSource.tenantId ??
                    "--"}
                </span>
              </div>

              <div className="detail-drawer__field">
                <span className="detail-drawer__field-label">
                  Subscription ID
                </span>

                <span className="detail-drawer__field-value monospace">
                  {selectedSource.subscriptionId ??
                    "--"}
                </span>
              </div>

              <div className="detail-drawer__field">
                <span className="detail-drawer__field-label">
                  Project ID
                </span>

                <span className="detail-drawer__field-value monospace">
                  {selectedSource.projectId ??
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

              <div className="cloud-sources-page__connection">
                <div>
                  <RadioTower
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
                    {selectedSource.enabled === true
                      ? "Yes"
                      : selectedSource.enabled === false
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
                  <Clock3
                    size={15}
                    strokeWidth={1.8}
                    aria-hidden="true"
                  />

                  <span>
                    Interval
                  </span>

                  <strong>
                    {selectedSource.collectionInterval ??
                      "--"}
                  </strong>
                </div>
              </div>
            </div>


            {/* ---------------------------------------------
                Resource Inventory
                --------------------------------------------- */}

            <div className="detail-drawer__section">
              <h3 className="detail-drawer__section-title">
                Resource Inventory
              </h3>

              <div className="cloud-sources-page__inventory">
                <div>
                  <Server
                    size={15}
                    strokeWidth={1.8}
                    aria-hidden="true"
                  />

                  <span>
                    Compute
                  </span>

                  <strong>
                    {displayNumber(
                      selectedSource.computeResources,
                    )}
                  </strong>
                </div>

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
                      selectedSource.databaseResources,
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
                    Storage
                  </span>

                  <strong>
                    {displayNumber(
                      selectedSource.storageResources,
                    )}
                  </strong>
                </div>

                <div>
                  <Globe2
                    size={15}
                    strokeWidth={1.8}
                    aria-hidden="true"
                  />

                  <span>
                    Network
                  </span>

                  <strong>
                    {displayNumber(
                      selectedSource.networkResources,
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
                    Containers
                  </span>

                  <strong>
                    {displayNumber(
                      selectedSource.containerResources,
                    )}
                  </strong>
                </div>

                <div>
                  <Eye
                    size={15}
                    strokeWidth={1.8}
                    aria-hidden="true"
                  />

                  <span>
                    Services
                  </span>

                  <strong>
                    {displayNumber(
                      selectedSource.servicesDiscovered,
                    )}
                  </strong>
                </div>
              </div>
            </div>


            {/* ---------------------------------------------
                Regions
                --------------------------------------------- */}

            <div className="detail-drawer__section">
              <h3 className="detail-drawer__section-title">
                Regions
              </h3>

              <div className="cloud-sources-page__region-summary">
                <div>
                  <span>
                    Configured
                  </span>

                  <strong>
                    {displayNumber(
                      selectedSource.configuredRegions?.length,
                    )}
                  </strong>
                </div>

                <div>
                  <span>
                    Discovered
                  </span>

                  <strong>
                    {displayNumber(
                      selectedSource.discoveredRegions?.length,
                    )}
                  </strong>
                </div>
              </div>

              {selectedSource.discoveredRegions &&
              selectedSource.discoveredRegions.length >
                0 ? (
                <div className="cloud-sources-page__region-list">
                  {selectedSource.discoveredRegions.map(
                    (region) => (
                      <span key={region}>
                        <MapPin
                          size={11}
                          strokeWidth={1.8}
                          aria-hidden="true"
                        />

                        {region}
                      </span>
                    ),
                  )}
                </div>
              ) : (
                <span className="cloud-sources-page__unknown">
                  Regional discovery data unavailable.
                </span>
              )}
            </div>


            {/* ---------------------------------------------
                Collection Health
                --------------------------------------------- */}

            <div className="detail-drawer__section">
              <h3 className="detail-drawer__section-title">
                Collection Health
              </h3>

              <div className="cloud-sources-page__collection">
                <div>
                  <Gauge
                    size={15}
                    strokeWidth={1.8}
                    aria-hidden="true"
                  />

                  <span>
                    Latency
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
              </div>
            </div>


            {/* ---------------------------------------------
                Error
                --------------------------------------------- */}

            {selectedSource.lastError && (
              <div className="cloud-sources-page__error">
                <TriangleAlert
                  size={17}
                  strokeWidth={1.8}
                  aria-hidden="true"
                />

                <div>
                  <strong>
                    Last Cloud Collection Error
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

            <div className="cloud-sources-page__security">
              <ShieldCheck
                size={17}
                strokeWidth={1.8}
                aria-hidden="true"
              />

              <div>
                <strong>
                  Use least-privilege cloud identities
                </strong>

                <span>
                  AWS IAM roles, Azure managed identities or service principals, and Google Cloud service accounts or workload identities should expose only the read permissions required for discovery and telemetry collection. Credentials must remain in the server-side secret provider.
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


export default CloudSourcesPage;
