import {
  AlertOctagon,
  Copy,
  Gauge,
  KeyRound,
  LockKeyhole,
  RefreshCw,
  ShieldCheck,
  Webhook,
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

import StatusBadge from "@/components/ui/StatusBadge";

import ApiClientPanel from "@/features/settings/api/components/ApiClientPanel";

import type {
  ApiClientRecord,
  ApiClientSummary,
} from "@/features/settings/api/components/ApiClientPanel";

import {
  apiClientStateLabel,
  apiClientStateStatus,
  apiClientTypeLabel,
  apiCredentialStateLabel,
  apiCredentialStateStatus,
  apiCredentialTypeLabel,
  apiScopeRiskLabel,
  apiScopeRiskStatus,
} from "@/features/settings/api/components/ApiClientPanel";

import WebhookPanel from "@/features/settings/api/components/WebhookPanel";

import type {
  WebhookDeliveryRecord,
  WebhookSubscription,
  WebhookSummary,
} from "@/features/settings/api/components/WebhookPanel";

import {
  webhookDeliveryStateLabel,
  webhookDeliveryStateStatus,
  webhookEventTypeLabel,
  webhookSigningAlgorithmLabel,
  webhookSigningStateLabel,
  webhookSigningStateStatus,
  webhookStateLabel,
  webhookStateStatus,
} from "@/features/settings/api/components/WebhookPanel";

import SettingsChangeNotice from "@/features/settings/components/SettingsChangeNotice";
import SettingsDangerZone from "@/features/settings/components/SettingsDangerZone";
import SettingsField from "@/features/settings/components/SettingsField";
import SettingsNavigation from "@/features/settings/components/SettingsNavigation";
import SettingsSaveBar from "@/features/settings/components/SettingsSaveBar";
import SettingsSection from "@/features/settings/components/SettingsSection";

import "./SettingsApiPage.css";


/* =========================================================
   OSHA Console
   API and Webhook Settings
   ========================================================= */

type ApiAuthenticationMode =
  | "credential"
  | "federated"
  | "managed-identity";


interface ApiSettings {
  version: number;

  enabled: boolean;

  authenticationMode:
    ApiAuthenticationMode;

  defaultCredentialLifetimeDays:
    number;

  rotationWarningDays:
    number;

  defaultRequestsPerMinute:
    number;

  defaultRequestsPerHour:
    number;

  defaultBurst:
    number;

  defaultConcurrentRequests:
    number;

  requireExplicitScopes:
    boolean;

  requireOwner:
    boolean;

  requireExpiration:
    boolean;

  allowHighRiskScopes:
    boolean;

  webhookTlsRequired:
    boolean;

  webhookSigningRequired:
    boolean;

  webhookTimeoutSeconds:
    number;

  webhookMaximumAttempts:
    number;

  webhookInitialDelaySeconds:
    number;

  webhookMaximumDelaySeconds:
    number;

  webhookDeadLetterEnabled:
    boolean;
}


/* =========================================================
   Authoritative Placeholders
   ========================================================= */

const API_SETTINGS:
  ApiSettings = {
  version: 1,

  enabled: true,

  authenticationMode:
    "credential",

  defaultCredentialLifetimeDays:
    90,

  rotationWarningDays:
    14,

  defaultRequestsPerMinute:
    600,

  defaultRequestsPerHour:
    20_000,

  defaultBurst:
    100,

  defaultConcurrentRequests:
    20,

  requireExplicitScopes:
    true,

  requireOwner:
    true,

  requireExpiration:
    true,

  allowHighRiskScopes:
    false,

  webhookTlsRequired:
    true,

  webhookSigningRequired:
    true,

  webhookTimeoutSeconds:
    10,

  webhookMaximumAttempts:
    5,

  webhookInitialDelaySeconds:
    5,

  webhookMaximumDelaySeconds:
    300,

  webhookDeadLetterEnabled:
    true,
};


const API_CLIENTS:
  ApiClientSummary | undefined =
  undefined;


const WEBHOOKS:
  WebhookSummary | undefined =
  undefined;


/* =========================================================
   Helpers
   ========================================================= */

function settingsEqual(
  left: ApiSettings,
  right: ApiSettings,
): boolean {
  return (
    JSON.stringify(left) ===
    JSON.stringify(right)
  );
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

  return value >= 1000
    ? `${new Intl.NumberFormat(
        undefined,
        {
          maximumFractionDigits: 1,
        },
      ).format(
        value / 1000,
      )}s`
    : `${Math.round(value)}ms`;
}


function primaryCredential(
  client: ApiClientRecord,
) {
  return (
    client.credentials?.find(
      (credential) =>
        credential.state ===
          "current" ||
        credential.state ===
          "expiring" ||
        credential.state ===
          "rotating",
    ) ??
    client.credentials?.[0]
  );
}


/* =========================================================
   SettingsApiPage
   ========================================================= */

export function SettingsApiPage() {
  const [
    authoritativeSettings,
    setAuthoritativeSettings,
  ] = useState<ApiSettings>(
    API_SETTINGS,
  );

  const [
    draft,
    setDraft,
  ] = useState<ApiSettings>(
    API_SETTINGS,
  );

  const [
    apiClients,
    setApiClients,
  ] = useState<
    ApiClientSummary | undefined
  >(
    API_CLIENTS,
  );

  const [
    webhooks,
    setWebhooks,
  ] = useState<
    WebhookSummary | undefined
  >(
    WEBHOOKS,
  );

  const [
    selectedClient,
    setSelectedClient,
  ] = useState<
    ApiClientRecord | null
  >(null);

  const [
    selectedWebhook,
    setSelectedWebhook,
  ] = useState<
    WebhookSubscription | null
  >(null);

  const [
    selectedDelivery,
    setSelectedDelivery,
  ] = useState<
    WebhookDeliveryRecord | null
  >(null);

  const [
    revokingClient,
    setRevokingClient,
  ] = useState<
    ApiClientRecord | null
  >(null);

  const [
    deletingWebhook,
    setDeletingWebhook,
  ] = useState<
    WebhookSubscription | null
  >(null);

  const [
    issuedCredential,
    setIssuedCredential,
  ] = useState<
    string | null
  >(null);

  const [
    saving,
    setSaving,
  ] = useState(false);

  const [
    saved,
    setSaved,
  ] = useState(false);

  const [
    mutationPending,
    setMutationPending,
  ] = useState(false);

  const [
    mutationError,
    setMutationError,
  ] = useState<
    string | null
  >(null);

  const [
    saveError,
    setSaveError,
  ] = useState<
    string | null
  >(null);

  const [
    conflict,
  ] = useState(false);


  /* =======================================================
     Validation
     ======================================================= */

  const errors =
    useMemo(() => {
      return {
        credentialLifetime:
          draft.defaultCredentialLifetimeDays <
            1 ||
          draft.defaultCredentialLifetimeDays >
            730
            ? "Credential lifetime must be between 1 and 730 days."
            : undefined,

        rotationWarning:
          draft.rotationWarningDays <
            1 ||
          draft.rotationWarningDays >=
            draft.defaultCredentialLifetimeDays
            ? "Rotation warning must be at least one day and shorter than the credential lifetime."
            : undefined,

        perMinute:
          draft.defaultRequestsPerMinute <
            1 ||
          draft.defaultRequestsPerMinute >
            1_000_000
            ? "Per-minute limit must be between 1 and 1,000,000."
            : undefined,

        perHour:
          draft.defaultRequestsPerHour <
            draft.defaultRequestsPerMinute ||
          draft.defaultRequestsPerHour >
            10_000_000
            ? "Per-hour limit must be at least the per-minute limit and no more than 10,000,000."
            : undefined,

        burst:
          draft.defaultBurst < 1 ||
          draft.defaultBurst >
            draft.defaultRequestsPerMinute
            ? "Burst must be between 1 and the per-minute limit."
            : undefined,

        concurrency:
          draft.defaultConcurrentRequests <
            1 ||
          draft.defaultConcurrentRequests >
            10_000
            ? "Concurrency must be between 1 and 10,000."
            : undefined,

        timeout:
          draft.webhookTimeoutSeconds <
            1 ||
          draft.webhookTimeoutSeconds >
            120
            ? "Webhook timeout must be between 1 and 120 seconds."
            : undefined,

        attempts:
          draft.webhookMaximumAttempts <
            1 ||
          draft.webhookMaximumAttempts >
            20
            ? "Webhook attempts must be between 1 and 20."
            : undefined,

        initialDelay:
          draft.webhookInitialDelaySeconds <
            0 ||
          draft.webhookInitialDelaySeconds >
            draft.webhookMaximumDelaySeconds
            ? "Initial delay must be between 0 and the maximum delay."
            : undefined,

        maximumDelay:
          draft.webhookMaximumDelaySeconds <
            1 ||
          draft.webhookMaximumDelaySeconds >
            86_400
            ? "Maximum delay must be between 1 and 86,400 seconds."
            : undefined,
      };
    }, [draft]);


  const hasErrors =
    Object.values(
      errors,
    ).some(Boolean);


  const dirty =
    !settingsEqual(
      draft,
      authoritativeSettings,
    );


  /* =======================================================
     Summary
     ======================================================= */

  const summary =
    useMemo(() => {
      const clients =
        apiClients?.clients ??
        [];

      const subscriptions =
        webhooks?.webhooks ??
        [];

      return {
        clients:
          apiClients?.activeClients ??
          clients.filter(
            (client) =>
              client.state ===
              "active",
          ).length,

        rotation:
          apiClients?.rotationRequired ??
          clients.filter(
            (client) =>
              client.rotationRequired,
          ).length,

        webhooks:
          webhooks?.activeWebhooks ??
          subscriptions.filter(
            (webhook) =>
              webhook.state ===
              "active",
          ).length,

        failingWebhooks:
          webhooks?.failingWebhooks ??
          subscriptions.filter(
            (webhook) =>
              webhook.state ===
              "failing",
          ).length,
      };
    }, [
      apiClients,
      webhooks,
    ]);


  /* =======================================================
     Draft
     ======================================================= */

  function updateDraft<
    Key extends keyof ApiSettings,
  >(
    key: Key,
    value: ApiSettings[Key],
  ) {
    setSaved(false);
    setSaveError(null);

    setDraft(
      (current) => ({
        ...current,

        [key]: value,
      }),
    );
  }


  /* =======================================================
     Client Actions
     ======================================================= */

  function handleCreateClient() {
    /*
     * Replace with a dedicated create-client workflow.
     *
     * After successful server-side creation, set only the
     * one-time returned credential into issuedCredential.
     *
     * Never persist that value in component inventory state.
     */
  }


  async function handleRotateClient(
    client: ApiClientRecord,
  ) {
    setMutationError(null);

    /*
     * Production:
     *
     * POST /api/settings/api/clients/:id/credentials/rotate
     *
     * The response may contain a new secret once. It must not
     * contain the previous secret.
     */
    await Promise.resolve();

    setSelectedClient(
      client,
    );

    /*
     * Keep null until an actual server-issued one-time value
     * is returned.
     */
    setIssuedCredential(null);
  }


  function handleDisableClient(
    client: ApiClientRecord,
  ) {
    if (!apiClients) {
      return;
    }

    const next = {
      ...client,
      state:
        "disabled" as const,
    };


    setApiClients({
      ...apiClients,

      clients:
        apiClients.clients?.map(
          (candidate) =>
            candidate.id ===
            client.id
              ? next
              : candidate,
        ),
    });

    setSelectedClient(
      (current) =>
        current?.id ===
        client.id
          ? next
          : current,
    );
  }


  function handleEnableClient(
    client: ApiClientRecord,
  ) {
    if (!apiClients) {
      return;
    }

    const next = {
      ...client,
      state:
        "active" as const,
    };


    setApiClients({
      ...apiClients,

      clients:
        apiClients.clients?.map(
          (candidate) =>
            candidate.id ===
            client.id
              ? next
              : candidate,
        ),
    });

    setSelectedClient(
      (current) =>
        current?.id ===
        client.id
          ? next
          : current,
    );
  }


  function requestClientRevocation(
    client: ApiClientRecord,
  ) {
    setMutationError(null);

    setRevokingClient(
      client,
    );
  }


  async function handleRevokeClient() {
    if (
      !revokingClient ||
      !apiClients ||
      mutationPending
    ) {
      return;
    }

    setMutationPending(true);
    setMutationError(null);


    try {
      /*
       * DELETE /api/settings/api/clients/:id
       *
       * The server should revoke all credentials, invalidate
       * active sessions or tokens where applicable, preserve
       * audit metadata, and emit an administrative event.
       */
      await Promise.resolve();


      const id =
        revokingClient.id;


      setApiClients({
        ...apiClients,

        clients:
          apiClients.clients?.map(
            (client) =>
              client.id === id
                ? {
                    ...client,

                    state:
                      "revoked",
                  }
                : client,
          ),
      });


      setSelectedClient(
        (current) =>
          current?.id === id
            ? {
                ...current,

                state:
                  "revoked",
              }
            : current,
      );


      setRevokingClient(
        null,
      );
    } catch (error) {
      setMutationError(
        error instanceof Error
          ? error.message
          : "The API client could not be revoked.",
      );
    } finally {
      setMutationPending(false);
    }
  }


  /* =======================================================
     Webhook Actions
     ======================================================= */

  function handleCreateWebhook() {
    /*
     * Replace with a dedicated webhook creator.
     */
  }


  async function handleTestWebhook(
    webhook: WebhookSubscription,
  ) {
    await Promise.resolve();

    setSelectedWebhook(
      webhook,
    );
  }


  async function handleRotateSigningSecret(
    webhook: WebhookSubscription,
  ) {
    /*
     * POST /api/settings/api/webhooks/:id/signing/rotate
     *
     * The response may contain the new signing secret once.
     */
    await Promise.resolve();

    setSelectedWebhook(
      webhook,
    );

    setIssuedCredential(null);
  }


  function updateWebhookState(
    webhook: WebhookSubscription,
    state:
      | "active"
      | "disabled",
  ) {
    if (!webhooks) {
      return;
    }

    const next = {
      ...webhook,
      state,
    };


    setWebhooks({
      ...webhooks,

      webhooks:
        webhooks.webhooks?.map(
          (candidate) =>
            candidate.id ===
            webhook.id
              ? next
              : candidate,
        ),
    });

    setSelectedWebhook(
      (current) =>
        current?.id ===
        webhook.id
          ? next
          : current,
    );
  }


  function requestWebhookDeletion(
    webhook: WebhookSubscription,
  ) {
    setMutationError(null);

    setDeletingWebhook(
      webhook,
    );
  }


  async function handleDeleteWebhook() {
    if (
      !deletingWebhook ||
      !webhooks ||
      mutationPending
    ) {
      return;
    }

    setMutationPending(true);
    setMutationError(null);


    try {
      /*
       * DELETE /api/settings/api/webhooks/:id
       *
       * The backend should stop delivery, revoke signing
       * material, clear pending retries where policy allows,
       * retain required delivery evidence, and emit an audit
       * event.
       */
      await Promise.resolve();


      const id =
        deletingWebhook.id;


      setWebhooks({
        ...webhooks,

        webhooks:
          webhooks.webhooks?.filter(
            (webhook) =>
              webhook.id !== id,
          ),
      });


      setSelectedWebhook(
        (current) =>
          current?.id === id
            ? null
            : current,
      );


      setDeletingWebhook(
        null,
      );
    } catch (error) {
      setMutationError(
        error instanceof Error
          ? error.message
          : "The webhook could not be deleted.",
      );
    } finally {
      setMutationPending(false);
    }
  }


  /* =======================================================
     Save / Discard
     ======================================================= */

  function handleDiscard() {
    setDraft(
      authoritativeSettings,
    );

    setSaved(false);
    setSaveError(null);
  }


  async function handleSave() {
    if (
      !dirty ||
      hasErrors ||
      saving ||
      conflict
    ) {
      return;
    }

    setSaving(true);
    setSaved(false);
    setSaveError(null);


    try {
      /*
       * PUT /api/settings/api/defaults
       * If-Match: authoritativeSettings.version
       *
       * The backend must enforce settings.api:write, validate
       * limits, reject stale versions, persist atomically,
       * and emit a redacted audit event.
       */
      await Promise.resolve();


      const next:
        ApiSettings = {
        ...draft,

        version:
          authoritativeSettings.version +
          1,
      };


      setAuthoritativeSettings(
        next,
      );

      setDraft(
        next,
      );

      setSaved(true);
    } catch (error) {
      setSaveError(
        error instanceof Error
          ? error.message
          : "The API settings service rejected the update.",
      );
    } finally {
      setSaving(false);
    }
  }


  /* =======================================================
     Render
     ======================================================= */

  return (
    <ContentArea
      size="wide"
      className="settings-api-page"
    >

      {/* =================================================
          Header
          ================================================= */}

      <PageHeader
        eyebrow="Settings"
        title="API & Webhooks"
        description="Configure API defaults, service clients, machine identities, scopes, credential lifecycle, rate limits, outbound webhooks, signing, retries, and dead-letter behavior."
        status={
          <div className="settings-api-page__header-status">
            <StatusBadge
              status={
                summary.failingWebhooks >
                  0
                  ? "critical"
                  : summary.rotation > 0 ||
                      dirty
                    ? "warning"
                    : apiClients ||
                        webhooks
                      ? "healthy"
                      : "unknown"
              }
              label={
                summary.failingWebhooks >
                  0
                  ? "Webhook failures"
                  : summary.rotation > 0
                    ? "Rotation required"
                    : dirty
                      ? "Unsaved changes"
                      : apiClients ||
                          webhooks
                        ? "API posture current"
                        : "Awaiting API data"
              }
              size="sm"
              showDot
            />

            <span>
              Version{" "}
              {authoritativeSettings.version}
            </span>
          </div>
        }
        actions={
          <Button
            type="button"
            variant="secondary"
            size="sm"
            disabled={
              saving ||
              !dirty
            }
            onClick={
              handleDiscard
            }
            leftIcon={
              <RefreshCw
                size={14}
                strokeWidth={1.8}
              />
            }
          >
            Reset draft
          </Button>
        }
      />


      <SettingsNavigation />


      {/* =================================================
          Summary
          ================================================= */}

      <ContentSection>
        <ContentGrid columns={4}>
          <Card>
            <CardHeader
              title="Active Clients"
              icon={
                <KeyRound
                  size={16}
                  strokeWidth={1.8}
                />
              }
            />

            <CardContent>
              <div className="settings-api-page__metric">
                <strong>
                  {apiClients
                    ? displayNumber(
                        summary.clients,
                      )
                    : "--"}
                </strong>

                <span>
                  Authorized API identities
                </span>
              </div>
            </CardContent>
          </Card>


          <Card>
            <CardHeader
              title="Rotation Required"
              icon={
                <RefreshCw
                  size={16}
                  strokeWidth={1.8}
                />
              }
            />

            <CardContent>
              <div className="settings-api-page__metric">
                <strong>
                  {apiClients
                    ? displayNumber(
                        summary.rotation,
                      )
                    : "--"}
                </strong>

                <span>
                  Client credentials requiring rotation
                </span>
              </div>
            </CardContent>
          </Card>


          <Card>
            <CardHeader
              title="Active Webhooks"
              icon={
                <Webhook
                  size={16}
                  strokeWidth={1.8}
                />
              }
            />

            <CardContent>
              <div className="settings-api-page__metric">
                <strong>
                  {webhooks
                    ? displayNumber(
                        summary.webhooks,
                      )
                    : "--"}
                </strong>

                <span>
                  Outbound event subscriptions
                </span>
              </div>
            </CardContent>
          </Card>


          <Card>
            <CardHeader
              title="Webhook Failures"
              icon={
                <AlertOctagon
                  size={16}
                  strokeWidth={1.8}
                />
              }
            />

            <CardContent>
              <div className="settings-api-page__metric">
                <strong>
                  {webhooks
                    ? displayNumber(
                        webhooks.failed24h,
                      )
                    : "--"}
                </strong>

                <span>
                  Failed deliveries in 24 hours
                </span>
              </div>
            </CardContent>
          </Card>
        </ContentGrid>
      </ContentSection>


      {/* =================================================
          Credential Notice
          ================================================= */}

      <ContentSection>
        <SettingsChangeNotice
          kind="audit"
          tone="info"
        >
          Client creation, credential issuance, scope changes, credential rotation, client revocation, webhook creation, signing-secret rotation, and webhook deletion should be independently authorized and audit recorded.
        </SettingsChangeNotice>
      </ContentSection>


      {/* =================================================
          API Defaults
          ================================================= */}

      <ContentSection>
        <SettingsSection
          title="API Defaults"
          description="Default authentication, credential lifetime, ownership, scope, and rate-limit policy for newly created clients."
          icon={
            <KeyRound
              size={16}
              strokeWidth={1.8}
            />
          }
          warning={
            draft.allowHighRiskScopes
              ? "High-risk scopes remain subject to server-side authorization and should require explicit approval."
              : undefined
          }
        >
          <div className="settings-fields settings-fields--three">
            <SettingsField
              label="API enabled"
              layout="inline"
            >
              <label className="settings-api-page__toggle">
                <input
                  type="checkbox"
                  checked={
                    draft.enabled
                  }
                  onChange={(event) =>
                    updateDraft(
                      "enabled",
                      event.target.checked,
                    )
                  }
                />

                <span aria-hidden="true" />

                <strong>
                  {draft.enabled
                    ? "Enabled"
                    : "Disabled"}
                </strong>
              </label>
            </SettingsField>


            <SettingsField
              label="Authentication mode"
            >
              <select
                value={
                  draft.authenticationMode
                }
                onChange={(event) =>
                  updateDraft(
                    "authenticationMode",
                    event.target
                      .value as ApiAuthenticationMode,
                  )
                }
              >
                <option value="credential">
                  Credential
                </option>

                <option value="federated">
                  Federated identity
                </option>

                <option value="managed-identity">
                  Managed identity
                </option>
              </select>
            </SettingsField>


            <SettingsField
              label="Credential lifetime"
              description="Default lifetime in days for newly issued credentials."
              error={
                errors.credentialLifetime
              }
            >
              <input
                type="number"
                min={1}
                max={730}
                value={
                  draft.defaultCredentialLifetimeDays
                }
                onChange={(event) =>
                  updateDraft(
                    "defaultCredentialLifetimeDays",
                    Number(
                      event.target.value,
                    ),
                  )
                }
              />
            </SettingsField>


            <SettingsField
              label="Rotation warning"
              description="Days before expiry when credentials enter warning state."
              error={
                errors.rotationWarning
              }
            >
              <input
                type="number"
                min={1}
                max={729}
                value={
                  draft.rotationWarningDays
                }
                onChange={(event) =>
                  updateDraft(
                    "rotationWarningDays",
                    Number(
                      event.target.value,
                    ),
                  )
                }
              />
            </SettingsField>


            <SettingsField
              label="Explicit scopes"
              layout="inline"
            >
              <label className="settings-api-page__toggle">
                <input
                  type="checkbox"
                  checked={
                    draft.requireExplicitScopes
                  }
                  onChange={(event) =>
                    updateDraft(
                      "requireExplicitScopes",
                      event.target.checked,
                    )
                  }
                />

                <span aria-hidden="true" />

                <strong>
                  {draft.requireExplicitScopes
                    ? "Required"
                    : "Optional"}
                </strong>
              </label>
            </SettingsField>


            <SettingsField
              label="Owner required"
              layout="inline"
            >
              <label className="settings-api-page__toggle">
                <input
                  type="checkbox"
                  checked={
                    draft.requireOwner
                  }
                  onChange={(event) =>
                    updateDraft(
                      "requireOwner",
                      event.target.checked,
                    )
                  }
                />

                <span aria-hidden="true" />

                <strong>
                  {draft.requireOwner
                    ? "Required"
                    : "Optional"}
                </strong>
              </label>
            </SettingsField>


            <SettingsField
              label="Expiration required"
              layout="inline"
            >
              <label className="settings-api-page__toggle">
                <input
                  type="checkbox"
                  checked={
                    draft.requireExpiration
                  }
                  onChange={(event) =>
                    updateDraft(
                      "requireExpiration",
                      event.target.checked,
                    )
                  }
                />

                <span aria-hidden="true" />

                <strong>
                  {draft.requireExpiration
                    ? "Required"
                    : "Optional"}
                </strong>
              </label>
            </SettingsField>


            <SettingsField
              label="High-risk scopes"
              description="Allow client requests to include scopes classified as high or critical risk."
              layout="inline"
            >
              <label className="settings-api-page__toggle">
                <input
                  type="checkbox"
                  checked={
                    draft.allowHighRiskScopes
                  }
                  onChange={(event) =>
                    updateDraft(
                      "allowHighRiskScopes",
                      event.target.checked,
                    )
                  }
                />

                <span aria-hidden="true" />

                <strong>
                  {draft.allowHighRiskScopes
                    ? "Allowed"
                    : "Blocked"}
                </strong>
              </label>
            </SettingsField>
          </div>
        </SettingsSection>
      </ContentSection>


      {/* =================================================
          Rate Limits
          ================================================= */}

      <ContentSection>
        <SettingsSection
          title="Default Rate Limits"
          description="Fallback limits for newly created API clients. More-specific server-side policy may impose stricter limits."
          icon={
            <Gauge
              size={16}
              strokeWidth={1.8}
            />
          }
        >
          <div className="settings-fields settings-fields--three">
            <SettingsField
              label="Requests per minute"
              error={
                errors.perMinute
              }
            >
              <input
                type="number"
                min={1}
                max={1_000_000}
                value={
                  draft.defaultRequestsPerMinute
                }
                onChange={(event) =>
                  updateDraft(
                    "defaultRequestsPerMinute",
                    Number(
                      event.target.value,
                    ),
                  )
                }
              />
            </SettingsField>


            <SettingsField
              label="Requests per hour"
              error={
                errors.perHour
              }
            >
              <input
                type="number"
                min={1}
                max={10_000_000}
                value={
                  draft.defaultRequestsPerHour
                }
                onChange={(event) =>
                  updateDraft(
                    "defaultRequestsPerHour",
                    Number(
                      event.target.value,
                    ),
                  )
                }
              />
            </SettingsField>


            <SettingsField
              label="Burst"
              error={
                errors.burst
              }
            >
              <input
                type="number"
                min={1}
                max={
                  draft.defaultRequestsPerMinute
                }
                value={
                  draft.defaultBurst
                }
                onChange={(event) =>
                  updateDraft(
                    "defaultBurst",
                    Number(
                      event.target.value,
                    ),
                  )
                }
              />
            </SettingsField>


            <SettingsField
              label="Concurrent requests"
              error={
                errors.concurrency
              }
            >
              <input
                type="number"
                min={1}
                max={10_000}
                value={
                  draft.defaultConcurrentRequests
                }
                onChange={(event) =>
                  updateDraft(
                    "defaultConcurrentRequests",
                    Number(
                      event.target.value,
                    ),
                  )
                }
              />
            </SettingsField>
          </div>
        </SettingsSection>
      </ContentSection>


      {/* =================================================
          Webhook Defaults
          ================================================= */}

      <ContentSection>
        <SettingsSection
          title="Webhook Delivery Defaults"
          description="Default transport, signing, timeout, retry, and dead-letter policy for newly created webhook subscriptions."
          icon={
            <Webhook
              size={16}
              strokeWidth={1.8}
            />
          }
          tone="warning"
        >
          <div className="settings-fields settings-fields--three">
            <SettingsField
              label="TLS verification"
              layout="inline"
            >
              <label className="settings-api-page__toggle">
                <input
                  type="checkbox"
                  checked={
                    draft.webhookTlsRequired
                  }
                  onChange={(event) =>
                    updateDraft(
                      "webhookTlsRequired",
                      event.target.checked,
                    )
                  }
                />

                <span aria-hidden="true" />

                <strong>
                  {draft.webhookTlsRequired
                    ? "Required"
                    : "Disabled"}
                </strong>
              </label>
            </SettingsField>


            <SettingsField
              label="Payload signing"
              layout="inline"
            >
              <label className="settings-api-page__toggle">
                <input
                  type="checkbox"
                  checked={
                    draft.webhookSigningRequired
                  }
                  onChange={(event) =>
                    updateDraft(
                      "webhookSigningRequired",
                      event.target.checked,
                    )
                  }
                />

                <span aria-hidden="true" />

                <strong>
                  {draft.webhookSigningRequired
                    ? "Required"
                    : "Optional"}
                </strong>
              </label>
            </SettingsField>


            <SettingsField
              label="Dead-letter handling"
              layout="inline"
            >
              <label className="settings-api-page__toggle">
                <input
                  type="checkbox"
                  checked={
                    draft.webhookDeadLetterEnabled
                  }
                  onChange={(event) =>
                    updateDraft(
                      "webhookDeadLetterEnabled",
                      event.target.checked,
                    )
                  }
                />

                <span aria-hidden="true" />

                <strong>
                  {draft.webhookDeadLetterEnabled
                    ? "Enabled"
                    : "Disabled"}
                </strong>
              </label>
            </SettingsField>


            <SettingsField
              label="Timeout"
              description="Delivery timeout in seconds."
              error={
                errors.timeout
              }
            >
              <input
                type="number"
                min={1}
                max={120}
                value={
                  draft.webhookTimeoutSeconds
                }
                onChange={(event) =>
                  updateDraft(
                    "webhookTimeoutSeconds",
                    Number(
                      event.target.value,
                    ),
                  )
                }
              />
            </SettingsField>


            <SettingsField
              label="Maximum attempts"
              error={
                errors.attempts
              }
            >
              <input
                type="number"
                min={1}
                max={20}
                value={
                  draft.webhookMaximumAttempts
                }
                onChange={(event) =>
                  updateDraft(
                    "webhookMaximumAttempts",
                    Number(
                      event.target.value,
                    ),
                  )
                }
              />
            </SettingsField>


            <SettingsField
              label="Initial retry delay"
              description="Initial retry delay in seconds."
              error={
                errors.initialDelay
              }
            >
              <input
                type="number"
                min={0}
                max={
                  draft.webhookMaximumDelaySeconds
                }
                value={
                  draft.webhookInitialDelaySeconds
                }
                onChange={(event) =>
                  updateDraft(
                    "webhookInitialDelaySeconds",
                    Number(
                      event.target.value,
                    ),
                  )
                }
              />
            </SettingsField>


            <SettingsField
              label="Maximum retry delay"
              description="Maximum bounded delay in seconds."
              error={
                errors.maximumDelay
              }
            >
              <input
                type="number"
                min={1}
                max={86_400}
                value={
                  draft.webhookMaximumDelaySeconds
                }
                onChange={(event) =>
                  updateDraft(
                    "webhookMaximumDelaySeconds",
                    Number(
                      event.target.value,
                    ),
                  )
                }
              />
            </SettingsField>
          </div>
        </SettingsSection>
      </ContentSection>


      {/* =================================================
          API Clients
          ================================================= */}

      <ContentSection>
        <SettingsSection
          title="API Clients and Service Accounts"
          description="Inspect client identity, scopes, rate limits, usage, credential metadata, rotation, disablement, and revocation."
          icon={
            <KeyRound
              size={16}
              strokeWidth={1.8}
            />
          }
        >
          <ApiClientPanel
            api={
              apiClients
            }
            onClientSelect={
              setSelectedClient
            }
            onCreate={
              handleCreateClient
            }
            onRotate={
              handleRotateClient
            }
            onDisable={
              handleDisableClient
            }
            onEnable={
              handleEnableClient
            }
            onRevoke={
              requestClientRevocation
            }
          />
        </SettingsSection>
      </ContentSection>


      {/* =================================================
          Webhooks
          ================================================= */}

      <ContentSection>
        <SettingsSection
          title="Outbound Webhooks"
          description="Inspect event subscriptions, endpoint health, signing metadata, delivery configuration, retry state, and delivery evidence."
          icon={
            <Webhook
              size={16}
              strokeWidth={1.8}
            />
          }
        >
          <WebhookPanel
            webhooks={
              webhooks
            }
            onWebhookSelect={
              setSelectedWebhook
            }
            onDeliverySelect={
              setSelectedDelivery
            }
            onCreate={
              handleCreateWebhook
            }
            onTest={
              handleTestWebhook
            }
            onRotateSigningSecret={
              handleRotateSigningSecret
            }
            onEnable={(webhook) =>
              updateWebhookState(
                webhook,
                "active",
              )
            }
            onDisable={(webhook) =>
              updateWebhookState(
                webhook,
                "disabled",
              )
            }
            onDelete={
              requestWebhookDeletion
            }
          />
        </SettingsSection>
      </ContentSection>


      {/* =================================================
          Client Detail
          ================================================= */}

      <DetailDrawer
        open={
          selectedClient !== null
        }
        title={
          selectedClient?.name ??
          "API Client"
        }
        description={
          selectedClient?.description
        }
        eyebrow={
          selectedClient
            ? `${apiClientTypeLabel(
                selectedClient.type,
              )} · ${selectedClient.id}`
            : "API Client"
        }
        status={
          selectedClient ? (
            <StatusBadge
              status={
                selectedClient.status ??
                apiClientStateStatus(
                  selectedClient.state,
                )
              }
              label={
                apiClientStateLabel(
                  selectedClient.state,
                )
              }
              size="sm"
              showDot
            />
          ) : undefined
        }
        size="lg"
        onClose={() => {
          setSelectedClient(null);
          setIssuedCredential(null);
        }}
      >
        {selectedClient && (
          <div className="settings-api-page__detail">
            {(() => {
              const credential =
                primaryCredential(
                  selectedClient,
                );

              return (
                <>
                  <div className="settings-api-page__detail-summary">
                    <div>
                      <span>
                        Requests 24h
                      </span>

                      <strong>
                        {displayNumber(
                          selectedClient.requests24h,
                        )}
                      </strong>
                    </div>

                    <div>
                      <span>
                        Denied 24h
                      </span>

                      <strong>
                        {displayNumber(
                          selectedClient.denied24h,
                        )}
                      </strong>
                    </div>

                    <div>
                      <span>
                        Last Used
                      </span>

                      <strong>
                        {formatTimestamp(
                          selectedClient.lastUsedAt,
                        )}
                      </strong>
                    </div>
                  </div>


                  <div className="detail-drawer__section">
                    <h3 className="detail-drawer__section-title">
                      Ownership
                    </h3>

                    <div className="detail-drawer__field">
                      <span className="detail-drawer__field-label">
                        Owner
                      </span>

                      <span className="detail-drawer__field-value">
                        {selectedClient.owner ??
                          selectedClient.ownerTeam ??
                          "Unassigned"}
                      </span>
                    </div>

                    <div className="detail-drawer__field">
                      <span className="detail-drawer__field-label">
                        Environment
                      </span>

                      <span className="detail-drawer__field-value">
                        {selectedClient.environment ??
                          "--"}
                      </span>
                    </div>

                    <div className="detail-drawer__field">
                      <span className="detail-drawer__field-label">
                        Audience
                      </span>

                      <span className="detail-drawer__field-value monospace">
                        {selectedClient.audience ??
                          "--"}
                      </span>
                    </div>
                  </div>


                  <div className="detail-drawer__section">
                    <h3 className="detail-drawer__section-title">
                      Credential Metadata
                    </h3>

                    <div className="settings-api-page__credential-posture">
                      <div>
                        <span>
                          State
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

                      <div>
                        <span>
                          Type
                        </span>

                        <strong>
                          {credential
                            ? apiCredentialTypeLabel(
                                credential.type,
                              )
                            : "--"}
                        </strong>
                      </div>

                      <div>
                        <span>
                          Fingerprint
                        </span>

                        <strong>
                          {credential?.fingerprint ??
                            "--"}
                        </strong>
                      </div>

                      <div>
                        <span>
                          Expires
                        </span>

                        <strong>
                          {formatTimestamp(
                            credential?.expiresAt ??
                              selectedClient.credentialExpiresAt,
                          )}
                        </strong>
                      </div>
                    </div>
                  </div>


                  <div className="detail-drawer__section">
                    <h3 className="detail-drawer__section-title">
                      Scopes
                    </h3>

                    <div className="settings-api-page__scopes">
                      {selectedClient.scopes?.length
                        ? selectedClient.scopes.map(
                            (scope) => (
                              <div
                                key={scope.id}
                              >
                                <div>
                                  <strong>
                                    {scope.name}
                                  </strong>

                                  <span>
                                    {scope.description ??
                                      scope.id}
                                  </span>
                                </div>

                                <StatusBadge
                                  status={
                                    apiScopeRiskStatus(
                                      scope.risk,
                                    )
                                  }
                                  label={
                                    apiScopeRiskLabel(
                                      scope.risk,
                                    )
                                  }
                                  size="sm"
                                />
                              </div>
                            ),
                          )
                        : (
                          <span className="settings-api-page__unknown">
                            No scopes recorded.
                          </span>
                        )}
                    </div>
                  </div>


                  <div className="settings-api-page__boundary">
                    <LockKeyhole
                      size={16}
                      strokeWidth={1.8}
                      aria-hidden="true"
                    />

                    <div>
                      <strong>
                        Existing credential values cannot be revealed
                      </strong>

                      <span>
                        Only credential identifiers, versions, fingerprints, lifecycle state, and audit evidence may be displayed after issuance.
                      </span>
                    </div>
                  </div>
                </>
              );
            })()}
          </div>
        )}
      </DetailDrawer>


      {/* =================================================
          Webhook Detail
          ================================================= */}

      <DetailDrawer
        open={
          selectedWebhook !== null
        }
        title={
          selectedWebhook?.name ??
          "Webhook"
        }
        description={
          selectedWebhook?.description
        }
        eyebrow={
          selectedWebhook
            ? `Webhook · ${selectedWebhook.id}`
            : "Webhook"
        }
        status={
          selectedWebhook ? (
            <StatusBadge
              status={
                selectedWebhook.status ??
                webhookStateStatus(
                  selectedWebhook.state,
                )
              }
              label={
                webhookStateLabel(
                  selectedWebhook.state,
                )
              }
              size="sm"
              showDot
            />
          ) : undefined
        }
        size="lg"
        onClose={() => {
          setSelectedWebhook(null);
          setIssuedCredential(null);
        }}
      >
        {selectedWebhook && (
          <div className="settings-api-page__detail">
            <div className="detail-drawer__section">
              <h3 className="detail-drawer__section-title">
                Endpoint
              </h3>

              <div className="detail-drawer__field">
                <span className="detail-drawer__field-label">
                  URL
                </span>

                <span className="detail-drawer__field-value monospace">
                  {selectedWebhook.endpoint}
                </span>
              </div>

              <div className="detail-drawer__field">
                <span className="detail-drawer__field-label">
                  Environment
                </span>

                <span className="detail-drawer__field-value">
                  {selectedWebhook.environment ??
                    "--"}
                </span>
              </div>

              <div className="detail-drawer__field">
                <span className="detail-drawer__field-label">
                  Content Type
                </span>

                <span className="detail-drawer__field-value monospace">
                  {selectedWebhook.contentType ??
                    "--"}
                </span>
              </div>
            </div>


            <div className="settings-api-page__credential-posture">
              <div>
                <span>
                  Signing
                </span>

                <StatusBadge
                  status={
                    webhookSigningStateStatus(
                      selectedWebhook.signing?.state,
                    )
                  }
                  label={
                    webhookSigningStateLabel(
                      selectedWebhook.signing?.state,
                    )
                  }
                  size="sm"
                />
              </div>

              <div>
                <span>
                  Algorithm
                </span>

                <strong>
                  {webhookSigningAlgorithmLabel(
                    selectedWebhook.signing?.algorithm,
                  )}
                </strong>
              </div>

              <div>
                <span>
                  Fingerprint
                </span>

                <strong>
                  {selectedWebhook.signing?.fingerprint ??
                    "--"}
                </strong>
              </div>

              <div>
                <span>
                  Expires
                </span>

                <strong>
                  {formatTimestamp(
                    selectedWebhook.signing?.expiresAt,
                  )}
                </strong>
              </div>
            </div>


            <div className="detail-drawer__section">
              <h3 className="detail-drawer__section-title">
                Events
              </h3>

              <div className="settings-api-page__chips">
                {selectedWebhook.eventTypes.map(
                  (eventType) => (
                    <span
                      key={`${selectedWebhook.id}:${eventType}`}
                    >
                      {webhookEventTypeLabel(
                        eventType,
                      )}
                    </span>
                  ),
                )}
              </div>
            </div>


            <div className="settings-api-page__detail-grid">
              <div>
                <span>
                  Successful 24h
                </span>

                <strong>
                  {displayNumber(
                    selectedWebhook.successful24h,
                  )}
                </strong>
              </div>

              <div>
                <span>
                  Failed 24h
                </span>

                <strong>
                  {displayNumber(
                    selectedWebhook.failed24h,
                  )}
                </strong>
              </div>

              <div>
                <span>
                  Retries 24h
                </span>

                <strong>
                  {displayNumber(
                    selectedWebhook.retries24h,
                  )}
                </strong>
              </div>

              <div>
                <span>
                  Average Latency
                </span>

                <strong>
                  {formatLatency(
                    selectedWebhook.averageLatencyMs,
                  )}
                </strong>
              </div>
            </div>


            <div className="settings-api-page__boundary">
              <ShieldCheck
                size={16}
                strokeWidth={1.8}
                aria-hidden="true"
              />

              <div>
                <strong>
                  Signing material remains server-side
                </strong>

                <span>
                  Delivery services should retrieve protected signing material internally, sign the exact serialized payload, and never expose the stored signing secret to the browser.
                </span>
              </div>
            </div>
          </div>
        )}
      </DetailDrawer>


      {/* =================================================
          Delivery Detail
          ================================================= */}

      <DetailDrawer
        open={
          selectedDelivery !== null
        }
        title={
          selectedDelivery
            ? webhookEventTypeLabel(
                selectedDelivery.eventType,
              )
            : "Webhook Delivery"
        }
        description={
          selectedDelivery?.error
        }
        eyebrow={
          selectedDelivery
            ? `Delivery · ${selectedDelivery.id}`
            : "Webhook Delivery"
        }
        status={
          selectedDelivery ? (
            <StatusBadge
              status={
                selectedDelivery.status ??
                webhookDeliveryStateStatus(
                  selectedDelivery.state,
                )
              }
              label={
                webhookDeliveryStateLabel(
                  selectedDelivery.state,
                )
              }
              size="sm"
              showDot
            />
          ) : undefined
        }
        size="md"
        onClose={() =>
          setSelectedDelivery(null)
        }
      >
        {selectedDelivery && (
          <div className="settings-api-page__detail">
            <div className="detail-drawer__section">
              <h3 className="detail-drawer__section-title">
                Delivery Evidence
              </h3>

              <div className="detail-drawer__field">
                <span className="detail-drawer__field-label">
                  Webhook ID
                </span>

                <span className="detail-drawer__field-value monospace">
                  {selectedDelivery.webhookId}
                </span>
              </div>

              <div className="detail-drawer__field">
                <span className="detail-drawer__field-label">
                  Event ID
                </span>

                <span className="detail-drawer__field-value monospace">
                  {selectedDelivery.eventId ??
                    "--"}
                </span>
              </div>

              <div className="detail-drawer__field">
                <span className="detail-drawer__field-label">
                  HTTP Status
                </span>

                <span className="detail-drawer__field-value monospace">
                  {selectedDelivery.responseStatus ??
                    "--"}
                </span>
              </div>

              <div className="detail-drawer__field">
                <span className="detail-drawer__field-label">
                  Attempt
                </span>

                <span className="detail-drawer__field-value monospace">
                  {displayNumber(
                    selectedDelivery.attempt,
                  )}
                </span>
              </div>

              <div className="detail-drawer__field">
                <span className="detail-drawer__field-label">
                  Latency
                </span>

                <span className="detail-drawer__field-value monospace">
                  {formatLatency(
                    selectedDelivery.latencyMs,
                  )}
                </span>
              </div>

              <div className="detail-drawer__field">
                <span className="detail-drawer__field-label">
                  Occurred
                </span>

                <span className="detail-drawer__field-value monospace">
                  {formatTimestamp(
                    selectedDelivery.occurredAt,
                  )}
                </span>
              </div>

              <div className="detail-drawer__field">
                <span className="detail-drawer__field-label">
                  Correlation ID
                </span>

                <span className="detail-drawer__field-value monospace">
                  {selectedDelivery.correlationId ??
                    "--"}
                </span>
              </div>
            </div>
          </div>
        )}
      </DetailDrawer>


      {/* =================================================
          One-Time Credential
          ================================================= */}

      <DetailDrawer
        open={
          issuedCredential !== null
        }
        title="New Credential"
        description="This value is displayed once and cannot be retrieved again."
        eyebrow="One-Time Secret"
        size="md"
        onClose={() =>
          setIssuedCredential(null)
        }
      >
        {issuedCredential && (
          <div className="settings-api-page__one-time-secret">
            <SettingsChangeNotice
              tone="critical"
              title="Store this credential now"
            >
              After this drawer closes, the credential cannot be recovered. If it is lost, rotate or revoke it and issue a replacement.
            </SettingsChangeNotice>

            <div className="settings-api-page__secret-value">
              <code>
                {issuedCredential}
              </code>

              <Button
                type="button"
                variant="secondary"
                size="sm"
                onClick={() =>
                  navigator.clipboard.writeText(
                    issuedCredential,
                  )
                }
                leftIcon={
                  <Copy
                    size={13}
                    strokeWidth={1.8}
                  />
                }
              >
                Copy once
              </Button>
            </div>
          </div>
        )}
      </DetailDrawer>


      {/* =================================================
          Revoke Client
          ================================================= */}

      <DetailDrawer
        open={
          revokingClient !== null
        }
        title="Revoke API Client"
        description={
          revokingClient
            ? `Revoke ${revokingClient.name} and its credentials.`
            : undefined
        }
        eyebrow="Destructive Operation"
        size="md"
        onClose={() => {
          if (!mutationPending) {
            setRevokingClient(null);
            setMutationError(null);
          }
        }}
      >
        {revokingClient && (
          <SettingsDangerZone
            title={`Revoke ${revokingClient.name}`}
            description="Revocation prevents future authentication and should invalidate active credentials or sessions where supported."
            actionLabel="Revoke client"
            confirmationPhrase="REVOKE CLIENT"
            executing={
              mutationPending
            }
            error={
              mutationError
            }
            onConfirm={
              handleRevokeClient
            }
          >
            <div className="settings-api-page__danger-context">
              <div>
                <span>
                  Client ID
                </span>

                <strong>
                  {revokingClient.id}
                </strong>
              </div>

              <div>
                <span>
                  Last Used
                </span>

                <strong>
                  {formatTimestamp(
                    revokingClient.lastUsedAt,
                  )}
                </strong>
              </div>
            </div>
          </SettingsDangerZone>
        )}
      </DetailDrawer>


      {/* =================================================
          Delete Webhook
          ================================================= */}

      <DetailDrawer
        open={
          deletingWebhook !== null
        }
        title="Delete Webhook"
        description={
          deletingWebhook
            ? `Stop delivery to ${deletingWebhook.name}.`
            : undefined
        }
        eyebrow="Destructive Operation"
        size="md"
        onClose={() => {
          if (!mutationPending) {
            setDeletingWebhook(null);
            setMutationError(null);
          }
        }}
      >
        {deletingWebhook && (
          <SettingsDangerZone
            title={`Delete ${deletingWebhook.name}`}
            description="Deleting this webhook stops future matching event delivery and revokes its signing metadata. Required historical delivery evidence remains governed by retention policy."
            actionLabel="Delete webhook"
            confirmationPhrase="DELETE WEBHOOK"
            executing={
              mutationPending
            }
            error={
              mutationError
            }
            onConfirm={
              handleDeleteWebhook
            }
          >
            <div className="settings-api-page__danger-context">
              <div>
                <span>
                  Endpoint
                </span>

                <strong>
                  {deletingWebhook.endpoint}
                </strong>
              </div>

              <div>
                <span>
                  Last Delivery
                </span>

                <strong>
                  {formatTimestamp(
                    deletingWebhook.lastDeliveryAt,
                  )}
                </strong>
              </div>
            </div>
          </SettingsDangerZone>
        )}
      </DetailDrawer>


      {/* =================================================
          Save
          ================================================= */}

      <SettingsSaveBar
        dirty={dirty}
        saving={saving}
        saved={saved}
        error={
          hasErrors
            ? "Resolve API validation errors before saving."
            : saveError
        }
        conflict={conflict}
        conflictMessage="API defaults changed after this page loaded. Reload the authoritative configuration before saving."
        version={
          authoritativeSettings.version
        }
        disabled={
          hasErrors
        }
        onDiscard={
          handleDiscard
        }
        onSave={
          handleSave
        }
        saveLabel="Save API defaults"
        message={
          dirty
            ? "Authentication, credential, rate-limit, webhook, retry, and dead-letter defaults will be validated and persisted together."
            : undefined
        }
      />


      <div
        className="settings-save-bar-spacer"
        aria-hidden="true"
      />

    </ContentArea>
  );
}


export default SettingsApiPage;
