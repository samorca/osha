import {
  CheckCircle2,
  KeyRound,
  LockKeyhole,
  PlugZap,
  RefreshCw,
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
import StatusBadge from "@/components/ui/StatusBadge";

import IntegrationCard from "@/features/settings/integrations/components/IntegrationCard";

import type {
  IntegrationConnection,
} from "@/features/settings/integrations/components/IntegrationCard";

import {
  integrationCategoryLabel,
  integrationCredentialLabel,
  integrationCredentialStatus,
  integrationStateLabel,
  integrationStateStatus,
  integrationSyncLabel,
  integrationSyncStatus,
} from "@/features/settings/integrations/components/IntegrationCard";

import IntegrationCatalog from "@/features/settings/integrations/components/IntegrationCatalog";

import type {
  IntegrationProvider,
} from "@/features/settings/integrations/components/IntegrationCatalog";

import {
  integrationAuthenticationLabel,
  integrationAvailabilityLabel,
  integrationAvailabilityStatus,
} from "@/features/settings/integrations/components/IntegrationCatalog";

import SettingsChangeNotice from "@/features/settings/components/SettingsChangeNotice";
import SettingsDangerZone from "@/features/settings/components/SettingsDangerZone";
import SettingsField from "@/features/settings/components/SettingsField";
import SettingsNavigation from "@/features/settings/components/SettingsNavigation";
import SettingsSection from "@/features/settings/components/SettingsSection";

import "./SettingsIntegrationsPage.css";


/* =========================================================
   OSHA Console
   Integration Settings
   ========================================================= */

/*
 * Providers describe available connector capabilities.
 * Connections describe configured integration instances.
 *
 * Credential values are deliberately not represented by
 * either model.
 */
const INTEGRATION_PROVIDERS:
  IntegrationProvider[] = [];


const INTEGRATION_CONNECTIONS:
  IntegrationConnection[] = [];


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


function permissionModeLabel(
  value:
    NonNullable<
      IntegrationConnection["permissions"]
    >[number]["mode"],
): string {
  switch (value) {
    case "read":
      return "Read";

    case "write":
      return "Write";

    case "read-write":
      return "Read / Write";

    case "webhook":
      return "Webhook";

    case "delegated":
      return "Delegated";

    case "application":
      return "Application";

    default:
      return "Unknown";
  }
}


/* =========================================================
   SettingsIntegrationsPage
   ========================================================= */

export function SettingsIntegrationsPage() {
  const [
    connections,
    setConnections,
  ] = useState<
    IntegrationConnection[]
  >(
    INTEGRATION_CONNECTIONS,
  );

  const [
    selectedConnection,
    setSelectedConnection,
  ] = useState<
    IntegrationConnection | null
  >(null);

  const [
    selectedProvider,
    setSelectedProvider,
  ] = useState<
    IntegrationProvider | null
  >(null);

  const [
    configuringConnection,
    setConfiguringConnection,
  ] = useState<
    IntegrationConnection | null
  >(null);

  const [
    connectingProvider,
    setConnectingProvider,
  ] = useState<
    IntegrationProvider | null
  >(null);

  const [
    disconnectingConnection,
    setDisconnectingConnection,
  ] = useState<
    IntegrationConnection | null
  >(null);

  const [
    syncingId,
    setSyncingId,
  ] = useState<
    string | null
  >(null);

  const [
    disconnecting,
    setDisconnecting,
  ] = useState(false);

  const [
    disconnectError,
    setDisconnectError,
  ] = useState<
    string | null
  >(null);

  /*
   * Write-only credential draft.
   *
   * This value exists only while the operator is entering a
   * new credential. Never initialize it from a stored
   * integration, and never return a current credential from
   * the backend.
   */
  const [
    credentialDraft,
    setCredentialDraft,
  ] = useState("");

  const [
    connectionNameDraft,
    setConnectionNameDraft,
  ] = useState("");

  const [
    environmentDraft,
    setEnvironmentDraft,
  ] = useState("");

  const [
    regionDraft,
    setRegionDraft,
  ] = useState("");


  /* =======================================================
     Summary
     ======================================================= */

  const summary =
    useMemo(() => {
      return connections.reduce(
        (
          result,
          connection,
        ) => {
          result.total += 1;

          switch (
            connection.state
          ) {
            case "connected":
              result.connected += 1;
              break;

            case "degraded":
              result.degraded += 1;
              break;

            case "error":
              result.error += 1;
              break;

            case "disconnected":
            case "disabled":
              result.disconnected +=
                1;
              break;
          }

          if (
            connection.credentialState ===
              "expiring" ||
            connection.credentialState ===
              "expired" ||
            connection.credentialState ===
              "missing" ||
            connection.credentialState ===
              "revoked"
          ) {
            result.credentialAttention +=
              1;
          }

          result.resources +=
            connection.resourcesDiscovered ??
            0;

          result.findings +=
            connection.findingsImported ??
            0;

          result.events +=
            connection.eventsImported ??
            0;

          return result;
        },
        {
          total: 0,
          connected: 0,
          degraded: 0,
          error: 0,
          disconnected: 0,
          credentialAttention: 0,
          resources: 0,
          findings: 0,
          events: 0,
        },
      );
    }, [connections]);


  /* =======================================================
     Actions
     ======================================================= */

  function openConfigure(
    connection: IntegrationConnection,
  ) {
    setConfiguringConnection(
      connection,
    );

    setConnectionNameDraft(
      connection.displayName,
    );

    setEnvironmentDraft(
      connection.environment ??
        "",
    );

    setRegionDraft(
      connection.region ??
        "",
    );

    /*
     * Never populate this from an existing credential.
     */
    setCredentialDraft("");
  }


  function openConnect(
    provider: IntegrationProvider,
  ) {
    setConnectingProvider(
      provider,
    );

    setConnectionNameDraft(
      provider.name,
    );

    setEnvironmentDraft("");
    setRegionDraft("");
    setCredentialDraft("");
  }


  function closeConfiguration() {
    setConfiguringConnection(
      null,
    );

    setConnectingProvider(
      null,
    );

    setCredentialDraft("");
    setConnectionNameDraft("");
    setEnvironmentDraft("");
    setRegionDraft("");
  }


  async function handleSync(
    connection: IntegrationConnection,
  ) {
    if (
      syncingId ||
      connection.state !==
        "connected"
    ) {
      return;
    }

    setSyncingId(
      connection.id,
    );


    try {
      /*
       * Replace with the authoritative sync action.
       *
       * POST /api/settings/integrations/:id/sync
       *
       * The connector service should authorize the operator,
       * enqueue the sync, and return current sync metadata.
       */
      await Promise.resolve();


      setConnections(
        (current) =>
          current.map(
            (item) =>
              item.id ===
              connection.id
                ? {
                    ...item,

                    syncState:
                      "syncing",
                  }
                : item,
          ),
      );
    } finally {
      setSyncingId(null);
    }
  }


  async function handleSaveConnection() {
    const existing =
      configuringConnection;

    const provider =
      connectingProvider;


    if (
      !existing &&
      !provider
    ) {
      return;
    }


    /*
     * Production implementation:
     *
     * Existing:
     * PUT /api/settings/integrations/:id
     *
     * New:
     * POST /api/settings/integrations
     *
     * Credential values must travel only in the write-only
     * request field accepted by the credential/connector
     * service. The response must omit the credential value.
     */
    await Promise.resolve();


    if (existing) {
      const next:
        IntegrationConnection = {
        ...existing,

        displayName:
          connectionNameDraft.trim() ||
          existing.displayName,

        environment:
          environmentDraft.trim() ||
          undefined,

        region:
          regionDraft.trim() ||
          undefined,

        /*
         * If a new credential was supplied, the server
         * returns credential metadata only.
         */
        credentialState:
          credentialDraft
            ? "configured"
            : existing.credentialState,

        credentialUpdatedAt:
          credentialDraft
            ? new Date().toISOString()
            : existing.credentialUpdatedAt,

        updatedAt:
          new Date().toISOString(),
      };


      setConnections(
        (current) =>
          current.map(
            (item) =>
              item.id ===
              existing.id
                ? next
                : item,
          ),
      );


      setSelectedConnection(
        next,
      );
    } else if (provider) {
      const created:
        IntegrationConnection = {
        id:
          `connection-${provider.id}-${Date.now()}`,

        providerId:
          provider.id,

        providerName:
          provider.name,

        displayName:
          connectionNameDraft.trim() ||
          provider.name,

        description:
          provider.description,

        category:
          provider.category,

        state:
          "connecting",

        syncState:
          "never",

        credentialState:
          credentialDraft
            ? "configured"
            : provider.authenticationType ===
                "none"
              ? "not-required"
              : "missing",

        environment:
          environmentDraft.trim() ||
          undefined,

        region:
          regionDraft.trim() ||
          undefined,

        permissions:
          provider.permissions?.map(
            (permission) => ({
              id:
                permission.id,

              label:
                permission.label,

              mode:
                permission.mode,

              required:
                permission.required,

              granted:
                undefined,
            }),
          ),

        connectedAt:
          new Date().toISOString(),

        updatedAt:
          new Date().toISOString(),

        managed:
          false,

        readOnly:
          false,
      };


      setConnections(
        (current) => [
          ...current,
          created,
        ],
      );

      setSelectedConnection(
        created,
      );
    }


    closeConfiguration();
  }


  function requestDisconnect(
    connection: IntegrationConnection,
  ) {
    setDisconnectError(null);

    setDisconnectingConnection(
      connection,
    );
  }


  async function handleDisconnect() {
    if (
      !disconnectingConnection ||
      disconnecting
    ) {
      return;
    }

    setDisconnecting(true);
    setDisconnectError(null);


    try {
      /*
       * Replace with:
       *
       * DELETE /api/settings/integrations/:id
       * or a dedicated disconnect mutation.
       *
       * The backend should:
       * - enforce settings.integrations:write
       * - revoke connector credentials where applicable
       * - stop scheduled synchronization
       * - invalidate dependent connector sessions
       * - retain redacted audit/history metadata
       * - emit an administrative audit event
       */
      await Promise.resolve();


      const id =
        disconnectingConnection.id;


      setConnections(
        (current) =>
          current.map(
            (connection) =>
              connection.id === id
                ? {
                    ...connection,

                    state:
                      "disconnected",

                    syncState:
                      "idle",

                    credentialState:
                      connection.credentialState ===
                        "not-required"
                        ? "not-required"
                        : "revoked",

                    updatedAt:
                      new Date().toISOString(),
                  }
                : connection,
          ),
      );


      setSelectedConnection(
        (current) =>
          current?.id === id
            ? {
                ...current,

                state:
                  "disconnected",

                syncState:
                  "idle",

                credentialState:
                  current.credentialState ===
                    "not-required"
                    ? "not-required"
                    : "revoked",

                updatedAt:
                  new Date().toISOString(),
              }
            : current,
      );


      setDisconnectingConnection(
        null,
      );
    } catch (error) {
      setDisconnectError(
        error instanceof Error
          ? error.message
          : "The integration could not be disconnected.",
      );
    } finally {
      setDisconnecting(false);
    }
  }


  /* =======================================================
     Render
     ======================================================= */

  return (
    <ContentArea
      size="wide"
      className="settings-integrations-page"
    >

      {/* ===================================================
          Header
          =================================================== */}

      <PageHeader
        eyebrow="Settings"
        title="Integrations"
        description="Configure cloud, identity, source-control, CI/CD, security, observability, ticketing, notification, and secret-management connections."
        status={
          <div className="settings-integrations-page__header-status">
            <StatusBadge
              status={
                summary.error > 0
                  ? "critical"
                  : summary.degraded > 0 ||
                      summary.credentialAttention >
                        0
                    ? "warning"
                    : connections.length >
                        0
                      ? "healthy"
                      : "unknown"
              }
              label={
                connections.length ===
                0
                  ? "No connections"
                  : summary.error > 0
                    ? "Integration failures"
                    : summary.degraded > 0 ||
                        summary.credentialAttention >
                          0
                      ? "Integration attention"
                      : "Connections healthy"
              }
              size="sm"
              showDot
            />

            <span>
              {displayNumber(
                summary.connected,
              )}{" "}
              connected
            </span>
          </div>
        }
        actions={
          <Button
            type="button"
            variant="secondary"
            size="sm"
            disabled
            leftIcon={
              <RefreshCw
                size={14}
                strokeWidth={1.8}
              />
            }
          >
            Refresh
          </Button>
        }
      />


      <SettingsNavigation />


      {/* ===================================================
          Summary
          =================================================== */}

      <ContentSection>
        <ContentGrid columns={4}>
          <Card>
            <CardHeader
              title="Connected"
              icon={
                <PlugZap
                  size={16}
                  strokeWidth={1.8}
                />
              }
            />

            <CardContent>
              <div className="settings-integrations-page__metric">
                <strong>
                  {summary.connected}
                </strong>

                <span>
                  Active configured connections
                </span>
              </div>
            </CardContent>
          </Card>


          <Card>
            <CardHeader
              title="Needs Attention"
              icon={
                <TriangleAlert
                  size={16}
                  strokeWidth={1.8}
                />
              }
            />

            <CardContent>
              <div className="settings-integrations-page__metric">
                <strong>
                  {summary.degraded +
                    summary.error}
                </strong>

                <span>
                  Degraded or failing connections
                </span>
              </div>
            </CardContent>
          </Card>


          <Card>
            <CardHeader
              title="Credential Attention"
              icon={
                <KeyRound
                  size={16}
                  strokeWidth={1.8}
                />
              }
            />

            <CardContent>
              <div className="settings-integrations-page__metric">
                <strong>
                  {summary.credentialAttention}
                </strong>

                <span>
                  Missing, revoked, expired, or expiring credentials
                </span>
              </div>
            </CardContent>
          </Card>


          <Card>
            <CardHeader
              title="Discovered Resources"
              icon={
                <ShieldCheck
                  size={16}
                  strokeWidth={1.8}
                />
              }
            />

            <CardContent>
              <div className="settings-integrations-page__metric">
                <strong>
                  {displayNumber(
                    summary.resources,
                  )}
                </strong>

                <span>
                  Resources reported by connectors
                </span>
              </div>
            </CardContent>
          </Card>
        </ContentGrid>
      </ContentSection>


      {/* ===================================================
          Security Boundary
          =================================================== */}

      <ContentSection>
        <SettingsChangeNotice
          kind="audit"
          tone="info"
        >
          Creating, reauthorizing, changing permissions, replacing credentials, or disconnecting an integration should be independently authorized and audit recorded. Credential values should be accepted through write-only flows and never returned after storage.
        </SettingsChangeNotice>
      </ContentSection>


      {/* ===================================================
          Connections
          =================================================== */}

      <ContentSection>
        <SettingsSection
          title="Configured Connections"
          description="Current provider instances, synchronization health, credential posture, permissions, resources, and lifecycle state."
          icon={
            <PlugZap
              size={16}
              strokeWidth={1.8}
            />
          }
        >
          {connections.length ===
          0 ? (
            <EmptyState
              title="No configured integrations"
              description="Choose a provider from the integration catalog to create the first connection."
              icon={
                <PlugZap
                  size={25}
                  strokeWidth={1.8}
                />
              }
              bordered
            />
          ) : (
            <div className="settings-integrations-page__connections">
              {connections.map(
                (connection) => (
                  <IntegrationCard
                    key={
                      connection.id
                    }
                    integration={
                      connection
                    }
                    selected={
                      selectedConnection?.id ===
                      connection.id
                    }
                    onSelect={
                      setSelectedConnection
                    }
                    onConfigure={
                      openConfigure
                    }
                    onSync={
                      handleSync
                    }
                    onDisconnect={
                      requestDisconnect
                    }
                  />
                ),
              )}
            </div>
          )}
        </SettingsSection>
      </ContentSection>


      {/* ===================================================
          Provider Catalog
          =================================================== */}

      <ContentSection>
        <SettingsSection
          title="Integration Catalog"
          description="Available connector definitions and their supported authentication, capabilities, and permissions."
          icon={
            <ShieldCheck
              size={16}
              strokeWidth={1.8}
            />
          }
        >
          <IntegrationCatalog
            providers={
              INTEGRATION_PROVIDERS
            }
            onProviderSelect={
              setSelectedProvider
            }
            onConnect={
              openConnect
            }
          />
        </SettingsSection>
      </ContentSection>


      {/* ===================================================
          Connection Detail
          =================================================== */}

      <DetailDrawer
        open={
          selectedConnection !==
          null
        }
        title={
          selectedConnection?.displayName ??
          "Integration"
        }
        description={
          selectedConnection?.description
        }
        eyebrow={
          selectedConnection
            ? `${selectedConnection.providerName} · ${selectedConnection.id}`
            : "Integration"
        }
        status={
          selectedConnection ? (
            <StatusBadge
              status={
                selectedConnection.status ??
                integrationStateStatus(
                  selectedConnection.state,
                )
              }
              label={
                integrationStateLabel(
                  selectedConnection.state,
                )
              }
              size="sm"
              showDot
            />
          ) : undefined
        }
        size="lg"
        onClose={() =>
          setSelectedConnection(
            null,
          )
        }
      >
        {selectedConnection && (
          <div className="settings-integrations-page__detail">

            <div className="settings-integrations-page__detail-summary">
              <div>
                <span>
                  Provider
                </span>

                <strong>
                  {selectedConnection.providerName}
                </strong>
              </div>

              <div>
                <span>
                  Category
                </span>

                <strong>
                  {integrationCategoryLabel(
                    selectedConnection.category,
                  )}
                </strong>
              </div>

              <div>
                <span>
                  Resources
                </span>

                <strong>
                  {displayNumber(
                    selectedConnection.resourcesDiscovered,
                  )}
                </strong>
              </div>
            </div>


            <div className="detail-drawer__section">
              <h3 className="detail-drawer__section-title">
                Connection
              </h3>

              <div className="detail-drawer__field">
                <span className="detail-drawer__field-label">
                  Connection ID
                </span>

                <span className="detail-drawer__field-value monospace">
                  {selectedConnection.id}
                </span>
              </div>

              <div className="detail-drawer__field">
                <span className="detail-drawer__field-label">
                  Provider ID
                </span>

                <span className="detail-drawer__field-value monospace">
                  {selectedConnection.providerId}
                </span>
              </div>

              <div className="detail-drawer__field">
                <span className="detail-drawer__field-label">
                  Account
                </span>

                <span className="detail-drawer__field-value">
                  {selectedConnection.accountName ??
                    selectedConnection.accountId ??
                    "--"}
                </span>
              </div>

              <div className="detail-drawer__field">
                <span className="detail-drawer__field-label">
                  Tenant
                </span>

                <span className="detail-drawer__field-value monospace">
                  {selectedConnection.tenantId ??
                    "--"}
                </span>
              </div>

              <div className="detail-drawer__field">
                <span className="detail-drawer__field-label">
                  Organization
                </span>

                <span className="detail-drawer__field-value monospace">
                  {selectedConnection.organizationId ??
                    "--"}
                </span>
              </div>

              <div className="detail-drawer__field">
                <span className="detail-drawer__field-label">
                  Subscription
                </span>

                <span className="detail-drawer__field-value monospace">
                  {selectedConnection.subscriptionId ??
                    "--"}
                </span>
              </div>

              <div className="detail-drawer__field">
                <span className="detail-drawer__field-label">
                  Project
                </span>

                <span className="detail-drawer__field-value monospace">
                  {selectedConnection.projectId ??
                    "--"}
                </span>
              </div>
            </div>


            <div className="detail-drawer__section">
              <h3 className="detail-drawer__section-title">
                Posture
              </h3>

              <div className="settings-integrations-page__posture">
                <div>
                  <span>
                    Connection
                  </span>

                  <StatusBadge
                    status={
                      integrationStateStatus(
                        selectedConnection.state,
                      )
                    }
                    label={
                      integrationStateLabel(
                        selectedConnection.state,
                      )
                    }
                    size="sm"
                  />
                </div>

                <div>
                  <span>
                    Synchronization
                  </span>

                  <StatusBadge
                    status={
                      integrationSyncStatus(
                        selectedConnection.syncState,
                      )
                    }
                    label={
                      integrationSyncLabel(
                        selectedConnection.syncState,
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
                        selectedConnection.credentialState,
                      )
                    }
                    label={
                      integrationCredentialLabel(
                        selectedConnection.credentialState,
                      )
                    }
                    size="sm"
                  />
                </div>

                <div>
                  <span>
                    Managed
                  </span>

                  <strong>
                    {selectedConnection.managed
                      ? "Yes"
                      : "No"}
                  </strong>
                </div>
              </div>
            </div>


            <div className="detail-drawer__section">
              <h3 className="detail-drawer__section-title">
                Synchronization
              </h3>

              <div className="settings-integrations-page__timing">
                <div>
                  <span>
                    Last Sync
                  </span>

                  <strong>
                    {formatTimestamp(
                      selectedConnection.lastSyncAt,
                    )}
                  </strong>
                </div>

                <div>
                  <span>
                    Last Success
                  </span>

                  <strong>
                    {formatTimestamp(
                      selectedConnection.lastSuccessfulSyncAt,
                    )}
                  </strong>
                </div>

                <div>
                  <span>
                    Next Sync
                  </span>

                  <strong>
                    {formatTimestamp(
                      selectedConnection.nextSyncAt,
                    )}
                  </strong>
                </div>

                <div>
                  <span>
                    Updated
                  </span>

                  <strong>
                    {formatTimestamp(
                      selectedConnection.updatedAt,
                    )}
                  </strong>
                </div>
              </div>
            </div>


            <div className="detail-drawer__section">
              <h3 className="detail-drawer__section-title">
                Imported Data
              </h3>

              <div className="settings-integrations-page__posture">
                <div>
                  <span>
                    Resources
                  </span>

                  <strong>
                    {displayNumber(
                      selectedConnection.resourcesDiscovered,
                    )}
                  </strong>
                </div>

                <div>
                  <span>
                    Findings
                  </span>

                  <strong>
                    {displayNumber(
                      selectedConnection.findingsImported,
                    )}
                  </strong>
                </div>

                <div>
                  <span>
                    Events
                  </span>

                  <strong>
                    {displayNumber(
                      selectedConnection.eventsImported,
                    )}
                  </strong>
                </div>
              </div>
            </div>


            <div className="detail-drawer__section">
              <h3 className="detail-drawer__section-title">
                Permissions
              </h3>

              {selectedConnection.permissions?.length ? (
                <div className="settings-integrations-page__permissions">
                  {selectedConnection.permissions.map(
                    (permission) => (
                      <div
                        key={
                          permission.id
                        }
                      >
                        <div>
                          {permission.granted ===
                          false ? (
                            <TriangleAlert
                              size={15}
                              strokeWidth={1.8}
                              aria-hidden="true"
                            />
                          ) : (
                            <CheckCircle2
                              size={15}
                              strokeWidth={1.8}
                              aria-hidden="true"
                            />
                          )}
                        </div>

                        <div>
                          <strong>
                            {permission.label}
                          </strong>

                          <span>
                            {permissionModeLabel(
                              permission.mode,
                            )}
                            {permission.required
                              ? " · Required"
                              : ""}
                          </span>
                        </div>

                        <StatusBadge
                          status={
                            permission.granted ===
                            false
                              ? "warning"
                              : permission.granted ===
                                  true
                                ? "healthy"
                                : "unknown"
                          }
                          label={
                            permission.granted ===
                            false
                              ? "Missing"
                              : permission.granted ===
                                  true
                                ? "Granted"
                                : "Unknown"
                          }
                          size="sm"
                        />
                      </div>
                    ),
                  )}
                </div>
              ) : (
                <span className="settings-integrations-page__unknown">
                  No permission metadata was returned.
                </span>
              )}
            </div>


            <div className="settings-integrations-page__credential-boundary">
              <LockKeyhole
                size={17}
                strokeWidth={1.8}
                aria-hidden="true"
              />

              <div>
                <strong>
                  Stored credentials are write-only
                </strong>

                <span>
                  Connection details may expose credential state, version, timestamps, identifiers, and fingerprints, but must never return an existing password, token, access key, client secret, private key, or other reusable credential.
                </span>
              </div>
            </div>

          </div>
        )}
      </DetailDrawer>


      {/* ===================================================
          Provider Detail
          =================================================== */}

      <DetailDrawer
        open={
          selectedProvider !== null
        }
        title={
          selectedProvider?.name ??
          "Integration Provider"
        }
        description={
          selectedProvider?.description
        }
        eyebrow={
          selectedProvider
            ? integrationCategoryLabel(
                selectedProvider.category,
              )
            : "Integration Provider"
        }
        status={
          selectedProvider ? (
            <StatusBadge
              status={
                integrationAvailabilityStatus(
                  selectedProvider.availability,
                )
              }
              label={
                integrationAvailabilityLabel(
                  selectedProvider.availability,
                )
              }
              size="sm"
              showDot
            />
          ) : undefined
        }
        size="md"
        onClose={() =>
          setSelectedProvider(null)
        }
      >
        {selectedProvider && (
          <div className="settings-integrations-page__detail">
            <div className="detail-drawer__section">
              <h3 className="detail-drawer__section-title">
                Provider Capabilities
              </h3>

              <div className="detail-drawer__field">
                <span className="detail-drawer__field-label">
                  Authentication
                </span>

                <span className="detail-drawer__field-value">
                  {integrationAuthenticationLabel(
                    selectedProvider.authenticationType,
                  )}
                </span>
              </div>

              <div className="detail-drawer__field">
                <span className="detail-drawer__field-label">
                  Multiple Connections
                </span>

                <span className="detail-drawer__field-value">
                  {selectedProvider.supportsMultipleConnections
                    ? "Supported"
                    : "Not indicated"}
                </span>
              </div>

              <div className="detail-drawer__field">
                <span className="detail-drawer__field-label">
                  Existing Connections
                </span>

                <span className="detail-drawer__field-value monospace">
                  {displayNumber(
                    selectedProvider.connectionCount,
                  )}
                </span>
              </div>
            </div>


            <div className="detail-drawer__section">
              <h3 className="detail-drawer__section-title">
                Capabilities
              </h3>

              {selectedProvider.capabilities?.length ? (
                <div className="settings-integrations-page__capabilities">
                  {selectedProvider.capabilities.map(
                    (
                      capability,
                      index,
                    ) => (
                      <span
                        key={`${selectedProvider.id}:capability:${index}`}
                      >
                        <CheckCircle2
                          size={12}
                          strokeWidth={1.8}
                          aria-hidden="true"
                        />

                        {capability}
                      </span>
                    ),
                  )}
                </div>
              ) : (
                <span className="settings-integrations-page__unknown">
                  No capability metadata was provided.
                </span>
              )}
            </div>


            <div className="settings-integrations-page__provider-action">
              <Button
                type="button"
                variant="primary"
                size="sm"
                disabled={
                  selectedProvider.availability ===
                    "restricted" ||
                  selectedProvider.availability ===
                    "unavailable"
                }
                onClick={() =>
                  openConnect(
                    selectedProvider,
                  )
                }
                leftIcon={
                  <PlugZap
                    size={14}
                    strokeWidth={1.8}
                  />
                }
              >
                Connect provider
              </Button>
            </div>
          </div>
        )}
      </DetailDrawer>


      {/* ===================================================
          Configure / Connect Drawer
          =================================================== */}

      <DetailDrawer
        open={
          configuringConnection !==
            null ||
          connectingProvider !== null
        }
        title={
          configuringConnection
            ? `Configure ${configuringConnection.displayName}`
            : connectingProvider
              ? `Connect ${connectingProvider.name}`
              : "Configure Integration"
        }
        description={
          configuringConnection
            ? "Update non-secret metadata or replace the stored credential using a write-only credential flow."
            : "Create a new provider connection using authorized connection metadata and, when required, a write-only credential."
        }
        eyebrow={
          configuringConnection
            ? "Integration Configuration"
            : "New Integration"
        }
        size="md"
        onClose={
          closeConfiguration
        }
      >
        <div className="settings-integrations-page__configuration-form">
          <SettingsChangeNotice
            tone="warning"
            title="Existing credentials cannot be revealed"
            compact
          >
            Leaving the credential field blank preserves the current credential when editing an existing connection. Entering a value replaces it after server-side validation.
          </SettingsChangeNotice>


          <SettingsField
            label="Connection name"
            required
          >
            <input
              type="text"
              value={
                connectionNameDraft
              }
              maxLength={100}
              onChange={(event) =>
                setConnectionNameDraft(
                  event.target.value,
                )
              }
            />
          </SettingsField>


          <SettingsField
            label="Environment"
            description="Optional organizational environment label for this connection."
          >
            <input
              type="text"
              value={
                environmentDraft
              }
              placeholder="production"
              onChange={(event) =>
                setEnvironmentDraft(
                  event.target.value,
                )
              }
            />
          </SettingsField>


          <SettingsField
            label="Region"
            description="Optional regional context for the connector."
          >
            <input
              type="text"
              value={
                regionDraft
              }
              placeholder="eastus"
              onChange={(event) =>
                setRegionDraft(
                  event.target.value,
                )
              }
            />
          </SettingsField>


          <SettingsField
            label={
              configuringConnection
                ? "Replacement credential"
                : "Credential"
            }
            description={
              configuringConnection
                ? "Write-only. Leave blank to preserve the currently stored credential."
                : "Write-only credential material required by providers that do not use an external authorization redirect or managed identity."
            }
          >
            <input
              type="password"
              value={
                credentialDraft
              }
              autoComplete="new-password"
              spellCheck={false}
              onChange={(event) =>
                setCredentialDraft(
                  event.target.value,
                )
              }
            />
          </SettingsField>


          <div className="settings-integrations-page__configuration-actions">
            <Button
              type="button"
              variant="secondary"
              size="sm"
              onClick={
                closeConfiguration
              }
            >
              Cancel
            </Button>

            <Button
              type="button"
              variant="primary"
              size="sm"
              disabled={
                connectionNameDraft
                  .trim()
                  .length === 0
              }
              onClick={
                handleSaveConnection
              }
              leftIcon={
                <ShieldCheck
                  size={14}
                  strokeWidth={1.8}
                />
              }
            >
              {configuringConnection
                ? "Save connection"
                : "Create connection"}
            </Button>
          </div>
        </div>
      </DetailDrawer>


      {/* ===================================================
          Disconnect
          =================================================== */}

      <DetailDrawer
        open={
          disconnectingConnection !==
          null
        }
        title="Disconnect Integration"
        description={
          disconnectingConnection
            ? `Disconnect ${disconnectingConnection.displayName} from this console.`
            : undefined
        }
        eyebrow="Destructive Operation"
        size="md"
        onClose={() => {
          if (!disconnecting) {
            setDisconnectingConnection(
              null,
            );

            setDisconnectError(null);
          }
        }}
      >
        {disconnectingConnection && (
          <SettingsDangerZone
            title={`Disconnect ${disconnectingConnection.displayName}`}
            description="Disconnecting this provider stops future synchronization and may revoke connector credentials or sessions. Historical imported records remain subject to their normal retention and audit policies."
            actionLabel="Disconnect integration"
            confirmationPhrase="DISCONNECT"
            confirmationDescription={
              <>
                Enter{" "}
                <code>
                  DISCONNECT
                </code>
                {" "}
                exactly to stop synchronization and disconnect this integration.
              </>
            }
            executing={
              disconnecting
            }
            error={
              disconnectError
            }
            onConfirm={
              handleDisconnect
            }
          >
            <div className="settings-integrations-page__disconnect-context">
              <div>
                <span>
                  Provider
                </span>

                <strong>
                  {disconnectingConnection.providerName}
                </strong>
              </div>

              <div>
                <span>
                  Connection
                </span>

                <strong>
                  {disconnectingConnection.id}
                </strong>
              </div>

              <div>
                <span>
                  Last Sync
                </span>

                <strong>
                  {formatTimestamp(
                    disconnectingConnection.lastSyncAt,
                  )}
                </strong>
              </div>

              <div>
                <span>
                  Credential
                </span>

                <strong>
                  {integrationCredentialLabel(
                    disconnectingConnection.credentialState,
                  )}
                </strong>
              </div>
            </div>
          </SettingsDangerZone>
        )}
      </DetailDrawer>


      {/* ===================================================
          Footer Notice
          =================================================== */}

      <ContentSection>
        <SettingsChangeNotice
          kind="reconnect"
          tone="warning"
          title="Connection authorization remains provider-specific"
        >
          Providers using OAuth, OpenID Connect, Microsoft Entra application consent, cloud service principals, managed identities, or similar authorization mechanisms should use the provider's approved authorization flow rather than collecting reusable credentials directly in this page.
        </SettingsChangeNotice>
      </ContentSection>

    </ContentArea>
  );
}


export default SettingsIntegrationsPage;
