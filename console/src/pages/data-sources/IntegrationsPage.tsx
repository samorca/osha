import {
  Activity,
  ArrowDownToLine,
  ArrowLeftRight,
  ArrowUpFromLine,
  CheckCircle2,
  Clock3,
  Link2,
  RefreshCw,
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

import IntegrationExplorer from "@/features/data-sources/integrations/components/IntegrationExplorer";

import type {
  IntegrationDirection,
  IntegrationHealth,
  IntegrationRecord,
} from "@/features/data-sources/integrations/components/IntegrationExplorer";

import type {
  OperationalStatus,
} from "@/components/ui/StatusBadge";

import "./IntegrationsPage.css";


/* =========================================================
   OSHA Console
   Integrations
   ========================================================= */

/*
 * Integration data remains empty until incident-management,
 * ticketing, chat, webhook, event-stream, email, automation,
 * delivery, retry, and audit APIs are connected.
 *
 * API keys, OAuth client secrets, bearer tokens, webhook
 * signing secrets, passwords, certificates, and connection
 * strings must remain in a server-side secret provider.
 */
const INTEGRATIONS:
  IntegrationRecord[] = [];


/* =========================================================
   Scope Options
   ========================================================= */

const PROVIDER_OPTIONS = [
  {
    value: "all",
    label: "All providers",
  },
  {
    value: "microsoft-teams",
    label: "Microsoft Teams",
  },
  {
    value: "slack",
    label: "Slack",
  },
  {
    value: "pagerduty",
    label: "PagerDuty",
  },
  {
    value: "servicenow",
    label: "ServiceNow",
  },
  {
    value: "jira",
    label: "Jira",
  },
  {
    value: "webhook",
    label: "Generic Webhook",
  },
];


const ENVIRONMENT_OPTIONS = [
  {
    value: "all",
    label: "All environments",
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
];


/* =========================================================
   Helpers
   ========================================================= */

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
  state?: IntegrationRecord["state"],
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
  type?: IntegrationRecord["type"],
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

    case "custom":
      return "Custom";

    default:
      return "Unknown";
  }
}


function authenticationLabel(
  auth?: IntegrationRecord["authenticationType"],
): string {
  switch (auth) {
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

    case "hmac":
      return "HMAC";

    case "oauth":
      return "OAuth";

    case "service-account":
      return "Service Account";

    case "webhook-secret":
      return "Webhook Secret";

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
      second: "2-digit",
    },
  ).format(date);
}


/* =========================================================
   IntegrationsPage
   ========================================================= */

export function IntegrationsPage() {
  const [
    providerFilter,
    setProviderFilter,
  ] = useState("all");

  const [
    environmentFilter,
    setEnvironmentFilter,
  ] = useState("all");

  const [
    directionFilter,
    setDirectionFilter,
  ] = useState("all");

  const [
    typeFilter,
    setTypeFilter,
  ] = useState("all");

  const [
    selectedIntegration,
    setSelectedIntegration,
  ] = useState<IntegrationRecord | null>(
    null,
  );


  const filteredIntegrations =
    useMemo(() => {
      return INTEGRATIONS.filter(
        (integration) => {
          const normalizedProvider =
            integration.provider
              .trim()
              .toLowerCase()
              .replace(/\s+/g, "-");

          const matchesProvider =
            providerFilter === "all" ||
            normalizedProvider ===
              providerFilter;

          const matchesEnvironment =
            environmentFilter === "all" ||
            integration.environment ===
              environmentFilter;

          const matchesDirection =
            directionFilter === "all" ||
            integration.direction ===
              directionFilter;

          const matchesType =
            typeFilter === "all" ||
            integration.type ===
              typeFilter;

          return (
            matchesProvider &&
            matchesEnvironment &&
            matchesDirection &&
            matchesType
          );
        },
      );
    }, [
      providerFilter,
      environmentFilter,
      directionFilter,
      typeFilter,
    ]);


  const summary =
    useMemo(() => {
      return filteredIntegrations.reduce(
        (
          result,
          integration,
        ) => {
          result.total += 1;

          if (
            integration.state ===
            "connected"
          ) {
            result.connected += 1;
          }

          if (
            integration.health ===
              "warning" ||
            integration.health ===
              "critical" ||
            integration.state ===
              "degraded" ||
            integration.state ===
              "error"
          ) {
            result.attention += 1;
          }

          result.deliveries +=
            integration.deliveries ??
            0;

          result.failures +=
            integration.failedDeliveries ??
            0;

          result.pending +=
            integration.pendingDeliveries ??
            0;

          return result;
        },
        {
          total: 0,
          connected: 0,
          attention: 0,
          deliveries: 0,
          failures: 0,
          pending: 0,
        },
      );
    }, [filteredIntegrations]);


  return (
    <ContentArea
      size="wide"
      className="integrations-page"
    >

      {/* ===================================================
          Header
          =================================================== */}

      <PageHeader
        eyebrow="Data Sources"
        title="Integrations"
        description="Monitor incident-management, ticketing, chat, webhook, event-stream, email, and automation integrations, including delivery health, retries, latency, failures, and event routing."
        status={
          <div className="integrations-page__header-status">
            <StatusBadge
              status="unknown"
              label={
                INTEGRATIONS.length === 0
                  ? "Awaiting data"
                  : "Integration posture"
              }
              size="sm"
            />

            <span>
              Last successful delivery --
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
                <Link2
                  size={15}
                  strokeWidth={1.8}
                />
              }
            >
              Add Integration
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

      <div className="integrations-page__scope">
        <Select
          label="Provider"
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
          label="Direction"
          value={directionFilter}
          onChange={(event) =>
            setDirectionFilter(
              event.target.value,
            )
          }
          options={DIRECTION_OPTIONS}
          selectSize="sm"
        />

        <Select
          label="Integration Type"
          value={typeFilter}
          onChange={(event) =>
            setTypeFilter(
              event.target.value,
            )
          }
          options={TYPE_OPTIONS}
          selectSize="sm"
        />

        <div className="integrations-page__scope-count">
          <Link2
            size={14}
            strokeWidth={1.8}
            aria-hidden="true"
          />

          <span>
            Integrations
          </span>

          <strong>
            {INTEGRATIONS.length === 0
              ? "--"
              : filteredIntegrations.length}
          </strong>
        </div>
      </div>


      {/* ===================================================
          Summary
          =================================================== */}

      <ContentSection
        title="Integration Summary"
        description="Current integration connectivity, delivery workload, and failure posture."
      >
        <ContentGrid columns={4}>
          <StatusCard
            title="Connected"
            value={
              INTEGRATIONS.length === 0
                ? "--"
                : summary.connected
            }
            label="Connected integrations"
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
            title="Deliveries"
            value={
              INTEGRATIONS.length === 0
                ? "--"
                : displayNumber(
                    summary.deliveries,
                  )
            }
            label="Total processed deliveries"
            icon={
              <Send
                size={16}
                strokeWidth={1.8}
              />
            }
            status="unknown"
            statusLabel="No data"
          />

          <StatusCard
            title="Pending"
            value={
              INTEGRATIONS.length === 0
                ? "--"
                : displayNumber(
                    summary.pending,
                  )
            }
            label="Deliveries awaiting processing"
            icon={
              <Clock3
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
              INTEGRATIONS.length === 0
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
        </ContentGrid>
      </ContentSection>


      {/* ===================================================
          Explorer
          =================================================== */}

      <ContentSection
        title="Integration Inventory"
        description="Search and inspect operational integrations, delivery state, routing direction, latency, and reliability."
      >
        <IntegrationExplorer
          integrations={
            filteredIntegrations
          }
          onIntegrationSelect={
            setSelectedIntegration
          }
        />
      </ContentSection>


      {/* ===================================================
          Providers
          =================================================== */}

      <ContentSection>
        <ContentGrid columns={12}>
          <Card className="content-span-7">
            <CardHeader
              title="Integration Providers"
              description="Connected operational platforms."
              icon={
                <Link2
                  size={16}
                  strokeWidth={1.8}
                />
              }
            />

            <CardContent>
              <div className="integrations-page__providers">
                <div>
                  <span>
                    Microsoft Teams
                  </span>

                  <strong>--</strong>
                </div>

                <div>
                  <span>
                    Slack
                  </span>

                  <strong>--</strong>
                </div>

                <div>
                  <span>
                    PagerDuty
                  </span>

                  <strong>--</strong>
                </div>

                <div>
                  <span>
                    ServiceNow
                  </span>

                  <strong>--</strong>
                </div>

                <div>
                  <span>
                    Jira
                  </span>

                  <strong>--</strong>
                </div>

                <div>
                  <span>
                    Webhooks / Custom
                  </span>

                  <strong>--</strong>
                </div>
              </div>
            </CardContent>
          </Card>


          <Card className="content-span-5">
            <CardHeader
              title="Routing Direction"
              description="Integration flow direction."
              icon={
                <ArrowLeftRight
                  size={16}
                  strokeWidth={1.8}
                />
              }
            />

            <CardContent>
              <div className="integrations-page__directions">
                <div>
                  <ArrowDownToLine
                    size={15}
                    strokeWidth={1.8}
                    aria-hidden="true"
                  />

                  <span>
                    Inbound
                  </span>

                  <strong>--</strong>
                </div>

                <div>
                  <ArrowUpFromLine
                    size={15}
                    strokeWidth={1.8}
                    aria-hidden="true"
                  />

                  <span>
                    Outbound
                  </span>

                  <strong>--</strong>
                </div>

                <div>
                  <ArrowLeftRight
                    size={15}
                    strokeWidth={1.8}
                    aria-hidden="true"
                  />

                  <span>
                    Bidirectional
                  </span>

                  <strong>--</strong>
                </div>

                <div>
                  <TriangleAlert
                    size={15}
                    strokeWidth={1.8}
                    aria-hidden="true"
                  />

                  <span>
                    Unknown
                  </span>

                  <strong>--</strong>
                </div>
              </div>
            </CardContent>
          </Card>
        </ContentGrid>
      </ContentSection>


      {/* ===================================================
          Delivery Runtime
          =================================================== */}

      <ContentSection>
        <ContentGrid columns={12}>
          <Card className="content-span-7">
            <CardHeader
              title="Delivery Runtime"
              description="Integration delivery queues and outcomes."
              icon={
                <Activity
                  size={16}
                  strokeWidth={1.8}
                />
              }
            />

            <CardContent>
              <div className="integrations-page__delivery">
                <div>
                  <span>
                    Successful
                  </span>

                  <strong>--</strong>
                </div>

                <div>
                  <span>
                    Failed
                  </span>

                  <strong>
                    {INTEGRATIONS.length === 0
                      ? "--"
                      : displayNumber(
                          summary.failures,
                        )}
                  </strong>
                </div>

                <div>
                  <span>
                    Pending
                  </span>

                  <strong>
                    {INTEGRATIONS.length === 0
                      ? "--"
                      : displayNumber(
                          summary.pending,
                        )}
                  </strong>
                </div>

                <div>
                  <span>
                    Retrying
                  </span>

                  <strong>--</strong>
                </div>

                <div>
                  <span>
                    Dead-Lettered
                  </span>

                  <strong>--</strong>
                </div>

                <div>
                  <span>
                    Queue Depth
                  </span>

                  <strong>--</strong>
                </div>
              </div>
            </CardContent>
          </Card>


          <Card className="content-span-5">
            <CardHeader
              title="Delivery Health"
              description="Integration delivery performance."
              icon={
                <ShieldCheck
                  size={16}
                  strokeWidth={1.8}
                />
              }
            />

            <CardContent>
              <div className="integrations-page__health">
                <div>
                  <span>
                    Success Rate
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
                    Retry Rate
                  </span>

                  <strong>--</strong>
                </div>

                <div>
                  <span>
                    Last Success
                  </span>

                  <strong>--</strong>
                </div>
              </div>
            </CardContent>
          </Card>
        </ContentGrid>
      </ContentSection>


      {/* ===================================================
          Event Routing
          =================================================== */}

      <ContentSection>
        <ContentGrid columns={12}>
          <Card className="content-span-5">
            <CardHeader
              title="Integration Types"
              description="Connected integrations by operational purpose."
              icon={
                <Webhook
                  size={16}
                  strokeWidth={1.8}
                />
              }
            />

            <CardContent>
              <div className="integrations-page__types">
                <div>
                  <span>
                    Incident Management
                  </span>

                  <strong>--</strong>
                </div>

                <div>
                  <span>
                    Ticketing
                  </span>

                  <strong>--</strong>
                </div>

                <div>
                  <span>
                    Chat
                  </span>

                  <strong>--</strong>
                </div>

                <div>
                  <span>
                    Webhooks
                  </span>

                  <strong>--</strong>
                </div>

                <div>
                  <span>
                    Event Streams
                  </span>

                  <strong>--</strong>
                </div>

                <div>
                  <span>
                    Automation
                  </span>

                  <strong>--</strong>
                </div>
              </div>
            </CardContent>
          </Card>


          <Card className="content-span-7">
            <CardHeader
              title="Event Routing"
              description="Operational event categories routed through integrations."
              icon={
                <Send
                  size={16}
                  strokeWidth={1.8}
                />
              }
            />

            <CardContent>
              <div className="integrations-page__events">
                <div>
                  <span>
                    Incident Events
                  </span>

                  <strong>--</strong>
                </div>

                <div>
                  <span>
                    Approval Events
                  </span>

                  <strong>--</strong>
                </div>

                <div>
                  <span>
                    Remediation Events
                  </span>

                  <strong>--</strong>
                </div>

                <div>
                  <span>
                    Automation Events
                  </span>

                  <strong>--</strong>
                </div>

                <div>
                  <span>
                    Health Events
                  </span>

                  <strong>--</strong>
                </div>

                <div>
                  <span>
                    Custom Events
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
        title="Integration Activity"
        description="Recent connections, deliveries, retries, failures, endpoint changes, credential rotations, and configuration updates."
      >
        <EmptyState
          title="No integration activity"
          description="Integration delivery and audit activity will appear here when runtime and audit data are connected."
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
          selectedIntegration !== null
        }
        title={
          selectedIntegration?.name ??
          "Integration"
        }
        description={
          selectedIntegration?.description
        }
        eyebrow={
          selectedIntegration
            ? typeLabel(
                selectedIntegration.type,
              )
            : "Integration"
        }
        status={
          selectedIntegration ? (
            <StatusBadge
              status={
                selectedIntegration.status ??
                integrationStatus(
                  selectedIntegration.health,
                )
              }
              label={
                healthLabel(
                  selectedIntegration.health,
                )
              }
              size="sm"
              showDot
            />
          ) : undefined
        }
        size="lg"
        onClose={() =>
          setSelectedIntegration(null)
        }
      >
        {selectedIntegration && (
          <div className="integrations-page__detail">

            {/* ---------------------------------------------
                Summary
                --------------------------------------------- */}

            <div className="integrations-page__detail-summary">
              <div>
                <span>
                  State
                </span>

                <strong>
                  {stateLabel(
                    selectedIntegration.state,
                  )}
                </strong>
              </div>

              <div>
                <span>
                  Direction
                </span>

                <strong>
                  {directionLabel(
                    selectedIntegration.direction,
                  )}
                </strong>
              </div>

              <div>
                <span>
                  Success Rate
                </span>

                <strong>
                  {formatRate(
                    selectedIntegration.deliverySuccessRate,
                  )}
                </strong>
              </div>
            </div>


            {/* ---------------------------------------------
                Integration Identity
                --------------------------------------------- */}

            <div className="detail-drawer__section">
              <h3 className="detail-drawer__section-title">
                Integration
              </h3>

              <div className="integrations-page__integration">
                <div className="integrations-page__integration-icon">
                  <Link2
                    size={19}
                    strokeWidth={1.8}
                    aria-hidden="true"
                  />
                </div>

                <div>
                  <span>
                    {selectedIntegration.provider}
                  </span>

                  <strong>
                    {selectedIntegration.name}
                  </strong>

                  <small>
                    {selectedIntegration.id}
                  </small>
                </div>

                <StatusBadge
                  status={
                    integrationStatus(
                      selectedIntegration.health,
                    )
                  }
                  label={
                    healthLabel(
                      selectedIntegration.health,
                    )
                  }
                  size="sm"
                />
              </div>
            </div>


            {/* ---------------------------------------------
                Configuration
                --------------------------------------------- */}

            <div className="detail-drawer__section">
              <h3 className="detail-drawer__section-title">
                Configuration
              </h3>

              <div className="detail-drawer__field">
                <span className="detail-drawer__field-label">
                  Integration ID
                </span>

                <span className="detail-drawer__field-value monospace">
                  {selectedIntegration.id}
                </span>
              </div>

              <div className="detail-drawer__field">
                <span className="detail-drawer__field-label">
                  Provider
                </span>

                <span className="detail-drawer__field-value">
                  {selectedIntegration.provider}
                </span>
              </div>

              <div className="detail-drawer__field">
                <span className="detail-drawer__field-label">
                  Type
                </span>

                <span className="detail-drawer__field-value">
                  {typeLabel(
                    selectedIntegration.type,
                  )}
                </span>
              </div>

              <div className="detail-drawer__field">
                <span className="detail-drawer__field-label">
                  Environment
                </span>

                <span className="detail-drawer__field-value">
                  {selectedIntegration.environment ??
                    "--"}
                </span>
              </div>

              <div className="detail-drawer__field">
                <span className="detail-drawer__field-label">
                  Authentication
                </span>

                <span className="detail-drawer__field-value">
                  {authenticationLabel(
                    selectedIntegration.authenticationType,
                  )}
                </span>
              </div>

              <div className="detail-drawer__field">
                <span className="detail-drawer__field-label">
                  Updated
                </span>

                <span className="detail-drawer__field-value monospace">
                  {formatTimestamp(
                    selectedIntegration.updatedAt,
                  )}
                </span>
              </div>
            </div>


            {/* ---------------------------------------------
                Routing
                --------------------------------------------- */}

            <div className="detail-drawer__section">
              <h3 className="detail-drawer__section-title">
                Routing
              </h3>

              <div className="integrations-page__routing">
                <div>
                  <ArrowLeftRight
                    size={15}
                    strokeWidth={1.8}
                    aria-hidden="true"
                  />

                  <span>
                    Direction
                  </span>

                  <strong>
                    {directionLabel(
                      selectedIntegration.direction,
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
                    {selectedIntegration.enabled ===
                    true
                      ? "Yes"
                      : selectedIntegration.enabled ===
                          false
                        ? "No"
                        : "Unknown"}
                  </strong>
                </div>
              </div>

              {(selectedIntegration.endpointHost ||
                selectedIntegration.destination) && (
                <div className="integrations-page__destination">
                  <span>
                    Destination
                  </span>

                  <strong>
                    {selectedIntegration.destination ??
                      selectedIntegration.endpointHost}
                  </strong>
                </div>
              )}
            </div>


            {/* ---------------------------------------------
                Event Types
                --------------------------------------------- */}

            <div className="detail-drawer__section">
              <h3 className="detail-drawer__section-title">
                Event Types
              </h3>

              {selectedIntegration.eventTypes &&
              selectedIntegration.eventTypes.length >
                0 ? (
                <div className="integrations-page__event-list">
                  {selectedIntegration.eventTypes.map(
                    (eventType) => (
                      <span key={eventType}>
                        {eventType
                          .split("-")
                          .map(
                            (part) =>
                              part
                                .charAt(0)
                                .toUpperCase() +
                              part.slice(1),
                          )
                          .join(" ")}
                      </span>
                    ),
                  )}
                </div>
              ) : (
                <span className="integrations-page__unknown">
                  Event routing data unavailable.
                </span>
              )}
            </div>


            {/* ---------------------------------------------
                Delivery
                --------------------------------------------- */}

            <div className="detail-drawer__section">
              <h3 className="detail-drawer__section-title">
                Delivery
              </h3>

              <div className="integrations-page__detail-delivery">
                <div>
                  <Send
                    size={15}
                    strokeWidth={1.8}
                    aria-hidden="true"
                  />

                  <span>
                    Deliveries
                  </span>

                  <strong>
                    {displayNumber(
                      selectedIntegration.deliveries,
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
                    Successful
                  </span>

                  <strong>
                    {displayNumber(
                      selectedIntegration.successfulDeliveries,
                    )}
                  </strong>
                </div>

                <div>
                  <XCircle
                    size={15}
                    strokeWidth={1.8}
                    aria-hidden="true"
                  />

                  <span>
                    Failed
                  </span>

                  <strong>
                    {displayNumber(
                      selectedIntegration.failedDeliveries,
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
                    Pending
                  </span>

                  <strong>
                    {displayNumber(
                      selectedIntegration.pendingDeliveries,
                    )}
                  </strong>
                </div>
              </div>
            </div>


            {/* ---------------------------------------------
                Performance
                --------------------------------------------- */}

            <div className="detail-drawer__section">
              <h3 className="detail-drawer__section-title">
                Performance
              </h3>

              <div className="integrations-page__performance">
                <div>
                  <span>
                    Success Rate
                  </span>

                  <strong>
                    {formatRate(
                      selectedIntegration.deliverySuccessRate,
                    )}
                  </strong>
                </div>

                <div>
                  <span>
                    Average Latency
                  </span>

                  <strong>
                    {formatLatency(
                      selectedIntegration.averageLatencyMs,
                    )}
                  </strong>
                </div>

                <div>
                  <span>
                    Retry Count
                  </span>

                  <strong>
                    {displayNumber(
                      selectedIntegration.retryCount,
                    )}
                  </strong>
                </div>

                <div>
                  <span>
                    Maximum Retries
                  </span>

                  <strong>
                    {displayNumber(
                      selectedIntegration.maxRetries,
                    )}
                  </strong>
                </div>
              </div>
            </div>


            {/* ---------------------------------------------
                Timing
                --------------------------------------------- */}

            <div className="detail-drawer__section">
              <h3 className="detail-drawer__section-title">
                Delivery Timing
              </h3>

              <div className="integrations-page__timing">
                <div>
                  <span>
                    Last Attempt
                  </span>

                  <strong>
                    {formatTimestamp(
                      selectedIntegration.lastAttemptAt,
                    )}
                  </strong>
                </div>

                <div>
                  <span>
                    Last Success
                  </span>

                  <strong>
                    {formatTimestamp(
                      selectedIntegration.lastSuccessfulDeliveryAt,
                    )}
                  </strong>
                </div>

                <div>
                  <span>
                    Last Failure
                  </span>

                  <strong>
                    {formatTimestamp(
                      selectedIntegration.lastFailureAt,
                    )}
                  </strong>
                </div>
              </div>
            </div>


            {/* ---------------------------------------------
                Error
                --------------------------------------------- */}

            {selectedIntegration.lastError && (
              <div className="integrations-page__error">
                <TriangleAlert
                  size={17}
                  strokeWidth={1.8}
                  aria-hidden="true"
                />

                <div>
                  <strong>
                    Last Delivery Error
                  </strong>

                  <span>
                    {selectedIntegration.lastError}
                  </span>
                </div>
              </div>
            )}


            {/* ---------------------------------------------
                Security
                --------------------------------------------- */}

            <div className="integrations-page__security">
              <ShieldCheck
                size={17}
                strokeWidth={1.8}
                aria-hidden="true"
              />

              <div>
                <strong>
                  Integration credentials remain server-side
                </strong>

                <span>
                  Store OAuth client secrets, API keys, bearer tokens, webhook signing secrets, passwords, certificates, and connection strings in a server-side secret provider. Verify inbound webhook signatures and apply outbound destination allowlists.
                </span>
              </div>
            </div>


            {/* ---------------------------------------------
                Metadata
                --------------------------------------------- */}

            {selectedIntegration.metadata &&
              Object.keys(
                selectedIntegration.metadata,
              ).length > 0 && (
              <div className="detail-drawer__section">
                <h3 className="detail-drawer__section-title">
                  Metadata
                </h3>

                {Object.entries(
                  selectedIntegration.metadata,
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


export default IntegrationsPage;
