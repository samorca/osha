import {
  BellRing,
  Building2,
  Cloud,
  Globe2,
  Mail,
  MapPin,
  RefreshCw,
  UserCog,
  Users,
} from "lucide-react";

import {
  useEffect,
  useMemo,
  useState,
} from "react";

import {
  ContentArea,
  ContentGrid,
  ContentSection,
} from "@/components/layout/ContentArea";

import PageHeader from "@/components/layout/PageHeader";

import Button from "@/components/ui/Button";

import Card, {
  CardContent,
  CardHeader,
} from "@/components/ui/Card";

import EmptyState from "@/components/ui/EmptyState";
import StatusBadge from "@/components/ui/StatusBadge";

import SettingsChangeNotice from "@/features/settings/components/SettingsChangeNotice";
import SettingsField from "@/features/settings/components/SettingsField";
import SettingsNavigation from "@/features/settings/components/SettingsNavigation";
import SettingsSaveBar from "@/features/settings/components/SettingsSaveBar";
import SettingsSection from "@/features/settings/components/SettingsSection";
import {
  getSettingsDocument,
  updateSettingsDocument,
} from "@/services/api/settings";
import { ApiError } from "@/services/api/errors";

import "./SettingsOrganizationPage.css";


/* =========================================================
   OSHA Console
   Organization Settings
   ========================================================= */

type EnvironmentTier =
  | "production"
  | "staging"
  | "development"
  | "test"
  | "sandbox";


type EnvironmentCriticality =
  | "critical"
  | "high"
  | "medium"
  | "low";


interface OrganizationEnvironment {
  id: string;

  name: string;

  slug: string;

  tier: EnvironmentTier;

  criticality: EnvironmentCriticality;

  regionIds: string[];

  ownerTeamId?: string;

  enabled: boolean;
}


interface OrganizationRegion {
  id: string;

  name: string;

  code: string;

  provider?: string;

  jurisdiction?: string;

  dataResidency?: string;

  enabled: boolean;
}


interface OrganizationTeam {
  id: string;

  name: string;

  slug: string;

  email?: string;

  escalationEmail?: string;

  owner?: string;

  enabled: boolean;
}


interface OwnershipMapping {
  id: string;

  resourcePattern: string;

  resourceType: string;

  environment?: string;

  teamId: string;

  priority: number;

  enabled: boolean;
}


interface EscalationContact {
  id: string;

  name: string;

  role: string;

  email: string;

  teamId?: string;

  severity:
    | "critical"
    | "high"
    | "medium";

  enabled: boolean;
}


interface OrganizationSettings {
  version: number;

  organizationId: string;

  tenantId: string;

  organizationName: string;

  organizationSlug: string;

  legalName: string;

  primaryDomain: string;

  supportEmail: string;

  securityContactEmail: string;

  defaultEnvironmentId: string;

  defaultRegionId: string;

  environments:
    OrganizationEnvironment[];

  regions:
    OrganizationRegion[];

  teams:
    OrganizationTeam[];

  ownershipMappings:
    OwnershipMapping[];

  escalationContacts:
    EscalationContact[];
}


/* =========================================================
   Authoritative Placeholder
   ========================================================= */

/*
 * Replace with the organization configuration returned by
 * the authoritative Settings / Organization service.
 *
 * organizationId and tenantId are intentionally read-only
 * identifiers. They should not be renamed through this UI.
 */
const ORGANIZATION_SETTINGS:
  OrganizationSettings = {
  version: 1,

  organizationId:
    "org_unconfigured",

  tenantId:
    "tenant_unconfigured",

  organizationName:
    "Organization",

  organizationSlug:
    "organization",

  legalName:
    "",

  primaryDomain:
    "",

  supportEmail:
    "",

  securityContactEmail:
    "",

  defaultEnvironmentId:
    "env-production",

  defaultRegionId:
    "region-primary",

  environments: [
    {
      id: "env-production",

      name: "Production",

      slug: "production",

      tier: "production",

      criticality: "critical",

      regionIds: [
        "region-primary",
      ],

      ownerTeamId:
        "team-platform",

      enabled: true,
    },

    {
      id: "env-staging",

      name: "Staging",

      slug: "staging",

      tier: "staging",

      criticality: "medium",

      regionIds: [
        "region-primary",
      ],

      ownerTeamId:
        "team-platform",

      enabled: true,
    },

    {
      id: "env-development",

      name: "Development",

      slug: "development",

      tier: "development",

      criticality: "low",

      regionIds: [
        "region-primary",
      ],

      ownerTeamId:
        "team-platform",

      enabled: true,
    },
  ],

  regions: [
    {
      id: "region-primary",

      name: "Primary Region",

      code: "primary",

      provider: "",

      jurisdiction: "",

      dataResidency: "",

      enabled: true,
    },
  ],

  teams: [
    {
      id: "team-platform",

      name: "Platform",

      slug: "platform",

      email: "",

      escalationEmail: "",

      owner: "",

      enabled: true,
    },
  ],

  ownershipMappings: [],

  escalationContacts: [],
};


/* =========================================================
   Helpers
   ========================================================= */

function cloneSettings(
  value: OrganizationSettings,
): OrganizationSettings {
  return {
    ...value,

    environments:
      value.environments.map(
        (environment) => ({
          ...environment,

          regionIds: [
            ...environment.regionIds,
          ],
        }),
      ),

    regions:
      value.regions.map(
        (region) => ({
          ...region,
        }),
      ),

    teams:
      value.teams.map(
        (team) => ({
          ...team,
        }),
      ),

    ownershipMappings:
      value.ownershipMappings.map(
        (mapping) => ({
          ...mapping,
        }),
      ),

    escalationContacts:
      value.escalationContacts.map(
        (contact) => ({
          ...contact,
        }),
      ),
  };
}


function settingsEqual(
  left: OrganizationSettings,
  right: OrganizationSettings,
): boolean {
  return (
    JSON.stringify(left) ===
    JSON.stringify(right)
  );
}


function validEmail(
  value: string,
): boolean {
  if (!value) {
    return true;
  }

  return /^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(
    value,
  );
}


function validDomain(
  value: string,
): boolean {
  if (!value) {
    return true;
  }

  return /^(?=.{1,253}$)(?!-)(?:[a-zA-Z0-9-]{1,63}\.)+[a-zA-Z]{2,63}$/.test(
    value,
  );
}


function validSlug(
  value: string,
): boolean {
  return /^[a-z0-9]+(?:-[a-z0-9]+)*$/.test(
    value,
  );
}


function environmentTierLabel(
  value: EnvironmentTier,
): string {
  switch (value) {
    case "production":
      return "Production";

    case "staging":
      return "Staging";

    case "development":
      return "Development";

    case "test":
      return "Test";

    case "sandbox":
      return "Sandbox";
  }
}


function criticalityLabel(
  value: EnvironmentCriticality,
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
  }
}


function criticalityStatus(
  value: EnvironmentCriticality,
) {
  switch (value) {
    case "critical":
    case "high":
      return "critical" as const;

    case "medium":
      return "warning" as const;

    case "low":
      return "info" as const;
  }
}


function teamName(
  teamId: string | undefined,
  teams: OrganizationTeam[],
): string {
  if (!teamId) {
    return "Unassigned";
  }

  return (
    teams.find(
      (team) =>
        team.id === teamId,
    )?.name ??
    teamId
  );
}


function regionName(
  regionId: string,
  regions: OrganizationRegion[],
): string {
  return (
    regions.find(
      (region) =>
        region.id === regionId,
    )?.name ??
    regionId
  );
}


/* =========================================================
   SettingsOrganizationPage
   ========================================================= */

export function SettingsOrganizationPage() {
  const [
    authoritativeSettings,
    setAuthoritativeSettings,
  ] = useState<OrganizationSettings>(
    () =>
      cloneSettings(
        ORGANIZATION_SETTINGS,
      ),
  );

  const [
    draft,
    setDraft,
  ] = useState<OrganizationSettings>(
    () =>
      cloneSettings(
        ORGANIZATION_SETTINGS,
      ),
  );

  const [
    saving,
    setSaving,
  ] = useState(false);

  const [
    saved,
    setSaved,
  ] = useState(false);

  const [
    saveError,
    setSaveError,
  ] = useState<string | null>(
    null,
  );

  const [
    conflict,
    setConflict,
  ] = useState(false);

  const [loaded, setLoaded] = useState(false);

  useEffect(() => {
    let active = true;
    void getSettingsDocument<Omit<
      OrganizationSettings,
      "version" | "organizationId" | "tenantId"
    >>("organization")
      .then((document) => {
        if (!active) {
          return;
        }
        const next: OrganizationSettings = {
          ...document.settings,
          version: document.version,
          organizationId: document.organizationId ?? "",
          tenantId: document.tenantId ?? "",
        };
        setAuthoritativeSettings(cloneSettings(next));
        setDraft(cloneSettings(next));
        setLoaded(true);
      })
      .catch((error: unknown) => {
        if (active) {
          setSaveError(
            error instanceof Error
              ? error.message
              : "Unable to load Organization Settings.",
          );
        }
      });

    return () => {
      active = false;
    };
  }, []);


  /* =======================================================
     Validation
     ======================================================= */

  const errors =
    useMemo(() => {
      return {
        organizationName:
          draft.organizationName
            .trim()
            .length === 0
            ? "Organization name is required."
            : undefined,

        organizationSlug:
          draft.organizationSlug
            .trim()
            .length === 0
            ? "Organization slug is required."
            : !validSlug(
                  draft.organizationSlug,
                )
              ? "Use lowercase letters, numbers, and single hyphens only."
              : undefined,

        primaryDomain:
          !validDomain(
            draft.primaryDomain,
          )
            ? "Enter a valid DNS domain such as example.com."
            : undefined,

        supportEmail:
          !validEmail(
            draft.supportEmail,
          )
            ? "Enter a valid support email address."
            : undefined,

        securityContactEmail:
          !validEmail(
            draft.securityContactEmail,
          )
            ? "Enter a valid security contact email address."
            : undefined,

        environmentNames:
          draft.environments.some(
            (environment) =>
              environment.name
                .trim()
                .length === 0 ||
              !validSlug(
                environment.slug,
              ),
          )
            ? "Every environment requires a name and valid slug."
            : undefined,

        regionNames:
          draft.regions.some(
            (region) =>
              region.name
                .trim()
                .length === 0 ||
              region.code
                .trim()
                .length === 0,
          )
            ? "Every region requires a name and code."
            : undefined,

        teamNames:
          draft.teams.some(
            (team) =>
              team.name
                .trim()
                .length === 0 ||
              !validSlug(
                team.slug,
              ) ||
              !validEmail(
                team.email ??
                  "",
              ) ||
              !validEmail(
                team.escalationEmail ??
                  "",
              ),
          )
            ? "Every team requires a valid name, slug, and email metadata."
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
      return {
        environments:
          draft.environments.filter(
            (environment) =>
              environment.enabled,
          ).length,

        production:
          draft.environments.filter(
            (environment) =>
              environment.enabled &&
              environment.tier ===
                "production",
          ).length,

        regions:
          draft.regions.filter(
            (region) =>
              region.enabled,
          ).length,

        teams:
          draft.teams.filter(
            (team) =>
              team.enabled,
          ).length,

        mappings:
          draft.ownershipMappings.filter(
            (mapping) =>
              mapping.enabled,
          ).length,

        escalationContacts:
          draft.escalationContacts.filter(
            (contact) =>
              contact.enabled,
          ).length,
      };
    }, [draft]);


  /* =======================================================
     Draft Updates
     ======================================================= */

  function beginEdit() {
    setSaved(false);
    setSaveError(null);
    setConflict(false);
  }


  function updateDraft<
    Key extends keyof OrganizationSettings,
  >(
    key: Key,
    value: OrganizationSettings[Key],
  ) {
    beginEdit();

    setDraft(
      (current) => ({
        ...current,

        [key]: value,
      }),
    );
  }


  function updateEnvironment(
    id: string,
    update:
      Partial<OrganizationEnvironment>,
  ) {
    beginEdit();

    setDraft(
      (current) => ({
        ...current,

        environments:
          current.environments.map(
            (environment) =>
              environment.id === id
                ? {
                    ...environment,
                    ...update,
                  }
                : environment,
          ),
      }),
    );
  }


  function updateRegion(
    id: string,
    update:
      Partial<OrganizationRegion>,
  ) {
    beginEdit();

    setDraft(
      (current) => ({
        ...current,

        regions:
          current.regions.map(
            (region) =>
              region.id === id
                ? {
                    ...region,
                    ...update,
                  }
                : region,
          ),
      }),
    );
  }


  function updateTeam(
    id: string,
    update:
      Partial<OrganizationTeam>,
  ) {
    beginEdit();

    setDraft(
      (current) => ({
        ...current,

        teams:
          current.teams.map(
            (team) =>
              team.id === id
                ? {
                    ...team,
                    ...update,
                  }
                : team,
          ),
      }),
    );
  }


  /* =======================================================
     Add Records
     ======================================================= */

  function addEnvironment() {
    beginEdit();

    const sequence =
      draft.environments.length +
      1;

    setDraft(
      (current) => ({
        ...current,

        environments: [
          ...current.environments,

          {
            id:
              `env-new-${sequence}`,

            name:
              `Environment ${sequence}`,

            slug:
              `environment-${sequence}`,

            tier:
              "development",

            criticality:
              "low",

            regionIds:
              current.defaultRegionId
                ? [
                    current.defaultRegionId,
                  ]
                : [],

            ownerTeamId:
              current.teams[0]?.id,

            enabled:
              true,
          },
        ],
      }),
    );
  }


  function addRegion() {
    beginEdit();

    const sequence =
      draft.regions.length +
      1;

    setDraft(
      (current) => ({
        ...current,

        regions: [
          ...current.regions,

          {
            id:
              `region-new-${sequence}`,

            name:
              `Region ${sequence}`,

            code:
              `region-${sequence}`,

            provider:
              "",

            jurisdiction:
              "",

            dataResidency:
              "",

            enabled:
              true,
          },
        ],
      }),
    );
  }


  function addTeam() {
    beginEdit();

    const sequence =
      draft.teams.length +
      1;

    setDraft(
      (current) => ({
        ...current,

        teams: [
          ...current.teams,

          {
            id:
              `team-new-${sequence}`,

            name:
              `Team ${sequence}`,

            slug:
              `team-${sequence}`,

            email:
              "",

            escalationEmail:
              "",

            owner:
              "",

            enabled:
              true,
          },
        ],
      }),
    );
  }


  /* =======================================================
     Save / Discard
     ======================================================= */

  function handleDiscard() {
    setDraft(
      cloneSettings(
        authoritativeSettings,
      ),
    );

    setSaved(false);
    setSaveError(null);
    setConflict(false);
  }


  async function handleSave() {
    if (
      !dirty ||
      hasErrors ||
      saving ||
      conflict ||
      !loaded
    ) {
      return;
    }

    setSaving(true);
    setSaved(false);
    setSaveError(null);


    try {
      const document = await updateSettingsDocument(
        "organization",
        authoritativeSettings.version,
        draft,
      );
      const next: OrganizationSettings = {
        ...document.settings,
        version: document.version,
        organizationId: document.organizationId ?? "",
        tenantId: document.tenantId ?? "",
      };


      setAuthoritativeSettings(
        cloneSettings(next),
      );

      setDraft(
        cloneSettings(next),
      );

      setSaved(true);
    } catch (error) {
      if (error instanceof ApiError && error.status === 409) {
        setConflict(true);
      }
      setSaveError(
        error instanceof Error
          ? error.message
          : "The organization settings service rejected the update.",
      );
    } finally {
      setSaving(false);
    }
  }


  return (
    <ContentArea
      size="wide"
      className="settings-organization-page"
    >

      {/* ===================================================
          Header
          =================================================== */}

      <PageHeader
        eyebrow="Settings"
        title="Organization"
        description="Configure organization metadata, environments, infrastructure regions, operational teams, ownership mappings, and escalation contacts used throughout the console."
        status={
          <div className="settings-organization-page__header-status">
            <StatusBadge
              status={
                dirty
                  ? "warning"
                  : "healthy"
              }
              label={
                dirty
                  ? "Unsaved changes"
                  : "Configuration current"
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


      {/* ===================================================
          Summary
          =================================================== */}

      <ContentSection>
        <ContentGrid columns={4}>
          <Card>
            <CardHeader
              title="Environments"
              icon={
                <Cloud
                  size={16}
                  strokeWidth={1.8}
                />
              }
            />

            <CardContent>
              <div className="settings-organization-page__metric">
                <strong>
                  {summary.environments}
                </strong>

                <span>
                  {summary.production} production
                </span>
              </div>
            </CardContent>
          </Card>


          <Card>
            <CardHeader
              title="Regions"
              icon={
                <MapPin
                  size={16}
                  strokeWidth={1.8}
                />
              }
            />

            <CardContent>
              <div className="settings-organization-page__metric">
                <strong>
                  {summary.regions}
                </strong>

                <span>
                  Enabled infrastructure regions
                </span>
              </div>
            </CardContent>
          </Card>


          <Card>
            <CardHeader
              title="Teams"
              icon={
                <Users
                  size={16}
                  strokeWidth={1.8}
                />
              }
            />

            <CardContent>
              <div className="settings-organization-page__metric">
                <strong>
                  {summary.teams}
                </strong>

                <span>
                  Operational owner teams
                </span>
              </div>
            </CardContent>
          </Card>


          <Card>
            <CardHeader
              title="Ownership Rules"
              icon={
                <UserCog
                  size={16}
                  strokeWidth={1.8}
                />
              }
            />

            <CardContent>
              <div className="settings-organization-page__metric">
                <strong>
                  {summary.mappings}
                </strong>

                <span>
                  Active ownership mappings
                </span>
              </div>
            </CardContent>
          </Card>
        </ContentGrid>
      </ContentSection>


      {/* ===================================================
          Audit Notice
          =================================================== */}

      <ContentSection>
        <SettingsChangeNotice
          kind="audit"
          tone="info"
        >
          Organization changes affect ownership, routing, findings, incidents, security posture, reporting, and administrative attribution. Every persisted change should be versioned and audit recorded.
        </SettingsChangeNotice>
      </ContentSection>


      {/* ===================================================
          Organization Profile
          =================================================== */}

      <ContentSection>
        <SettingsSection
          title="Organization Profile"
          description="Administrative organization metadata used throughout the console."
          icon={
            <Building2
              size={16}
              strokeWidth={1.8}
            />
          }
        >
          <div className="settings-fields">
            <SettingsField
              label="Organization ID"
              description="Immutable authoritative organization identifier."
              readOnly
            >
              <input
                type="text"
                value={
                  draft.organizationId
                }
                readOnly
              />
            </SettingsField>


            <SettingsField
              label="Tenant ID"
              description="Immutable tenant boundary used for authorization and data isolation."
              readOnly
            >
              <input
                type="text"
                value={
                  draft.tenantId
                }
                readOnly
              />
            </SettingsField>


            <SettingsField
              label="Organization name"
              error={
                errors.organizationName
              }
              required
            >
              <input
                type="text"
                value={
                  draft.organizationName
                }
                maxLength={100}
                onChange={(event) =>
                  updateDraft(
                    "organizationName",
                    event.target.value,
                  )
                }
              />
            </SettingsField>


            <SettingsField
              label="Organization slug"
              description="Stable human-readable identifier used in administrative URLs and references."
              error={
                errors.organizationSlug
              }
              required
            >
              <input
                type="text"
                value={
                  draft.organizationSlug
                }
                maxLength={80}
                spellCheck={false}
                onChange={(event) =>
                  updateDraft(
                    "organizationSlug",
                    event.target.value
                      .toLowerCase(),
                  )
                }
              />
            </SettingsField>


            <SettingsField
              label="Legal name"
            >
              <input
                type="text"
                value={
                  draft.legalName
                }
                maxLength={160}
                onChange={(event) =>
                  updateDraft(
                    "legalName",
                    event.target.value,
                  )
                }
              />
            </SettingsField>


            <SettingsField
              label="Primary domain"
              description="Administrative domain metadata only. Domain ownership should be verified by the authoritative identity service."
              error={
                errors.primaryDomain
              }
            >
              <input
                type="text"
                value={
                  draft.primaryDomain
                }
                placeholder="example.com"
                spellCheck={false}
                onChange={(event) =>
                  updateDraft(
                    "primaryDomain",
                    event.target.value
                      .trim()
                      .toLowerCase(),
                  )
                }
              />
            </SettingsField>


            <SettingsField
              label="Support email"
              error={
                errors.supportEmail
              }
            >
              <input
                type="email"
                value={
                  draft.supportEmail
                }
                placeholder="support@example.com"
                onChange={(event) =>
                  updateDraft(
                    "supportEmail",
                    event.target.value,
                  )
                }
              />
            </SettingsField>


            <SettingsField
              label="Security contact"
              description="Administrative contact for security escalation and disclosure workflows."
              error={
                errors.securityContactEmail
              }
            >
              <input
                type="email"
                value={
                  draft.securityContactEmail
                }
                placeholder="security@example.com"
                onChange={(event) =>
                  updateDraft(
                    "securityContactEmail",
                    event.target.value,
                  )
                }
              />
            </SettingsField>
          </div>
        </SettingsSection>
      </ContentSection>


      {/* ===================================================
          Defaults
          =================================================== */}

      <ContentSection>
        <SettingsSection
          title="Organization Defaults"
          description="Default organizational context used when a resource does not provide a more specific environment or regional mapping."
          icon={
            <Globe2
              size={16}
              strokeWidth={1.8}
            />
          }
        >
          <div className="settings-fields">
            <SettingsField
              label="Default environment"
              required
            >
              <select
                value={
                  draft.defaultEnvironmentId
                }
                onChange={(event) =>
                  updateDraft(
                    "defaultEnvironmentId",
                    event.target.value,
                  )
                }
              >
                {draft.environments
                  .filter(
                    (environment) =>
                      environment.enabled,
                  )
                  .map(
                    (environment) => (
                      <option
                        key={
                          environment.id
                        }
                        value={
                          environment.id
                        }
                      >
                        {environment.name}
                      </option>
                    ),
                  )}
              </select>
            </SettingsField>


            <SettingsField
              label="Default region"
              required
            >
              <select
                value={
                  draft.defaultRegionId
                }
                onChange={(event) =>
                  updateDraft(
                    "defaultRegionId",
                    event.target.value,
                  )
                }
              >
                {draft.regions
                  .filter(
                    (region) =>
                      region.enabled,
                  )
                  .map(
                    (region) => (
                      <option
                        key={
                          region.id
                        }
                        value={
                          region.id
                        }
                      >
                        {region.name}
                      </option>
                    ),
                  )}
              </select>
            </SettingsField>
          </div>
        </SettingsSection>
      </ContentSection>


      {/* ===================================================
          Environments
          =================================================== */}

      <ContentSection>
        <SettingsSection
          title="Environments"
          description="Define operational environments and their criticality, infrastructure regions, and default owning team."
          icon={
            <Cloud
              size={16}
              strokeWidth={1.8}
            />
          }
          action={
            <Button
              type="button"
              variant="secondary"
              size="sm"
              onClick={
                addEnvironment
              }
            >
              Add environment
            </Button>
          }
          warning={
            errors.environmentNames
          }
        >
          <div className="settings-organization-page__environments">
            {draft.environments.map(
              (environment) => (
                <article
                  key={environment.id}
                  className={[
                    "settings-organization-page__environment",
                    environment.enabled
                      ? ""
                      : "settings-organization-page__environment--disabled",
                  ]
                    .filter(Boolean)
                    .join(" ")}
                >
                  <div className="settings-organization-page__record-heading">
                    <div>
                      <span>
                        {environment.id}
                      </span>

                      <strong>
                        {environment.name}
                      </strong>
                    </div>

                    <StatusBadge
                      status={
                        criticalityStatus(
                          environment.criticality,
                        )
                      }
                      label={
                        criticalityLabel(
                          environment.criticality,
                        )
                      }
                      size="sm"
                    />
                  </div>


                  <div className="settings-fields">
                    <SettingsField
                      label="Name"
                      required
                    >
                      <input
                        type="text"
                        value={
                          environment.name
                        }
                        onChange={(event) =>
                          updateEnvironment(
                            environment.id,
                            {
                              name:
                                event.target.value,
                            },
                          )
                        }
                      />
                    </SettingsField>


                    <SettingsField
                      label="Slug"
                      required
                    >
                      <input
                        type="text"
                        value={
                          environment.slug
                        }
                        spellCheck={false}
                        onChange={(event) =>
                          updateEnvironment(
                            environment.id,
                            {
                              slug:
                                event.target.value
                                  .toLowerCase(),
                            },
                          )
                        }
                      />
                    </SettingsField>


                    <SettingsField
                      label="Tier"
                    >
                      <select
                        value={
                          environment.tier
                        }
                        onChange={(event) =>
                          updateEnvironment(
                            environment.id,
                            {
                              tier:
                                event.target
                                  .value as EnvironmentTier,
                            },
                          )
                        }
                      >
                        {(
                          [
                            "production",
                            "staging",
                            "development",
                            "test",
                            "sandbox",
                          ] as
                            EnvironmentTier[]
                        ).map(
                          (tier) => (
                            <option
                              key={tier}
                              value={tier}
                            >
                              {environmentTierLabel(
                                tier,
                              )}
                            </option>
                          ),
                        )}
                      </select>
                    </SettingsField>


                    <SettingsField
                      label="Criticality"
                    >
                      <select
                        value={
                          environment.criticality
                        }
                        onChange={(event) =>
                          updateEnvironment(
                            environment.id,
                            {
                              criticality:
                                event.target
                                  .value as EnvironmentCriticality,
                            },
                          )
                        }
                      >
                        {(
                          [
                            "critical",
                            "high",
                            "medium",
                            "low",
                          ] as
                            EnvironmentCriticality[]
                        ).map(
                          (criticality) => (
                            <option
                              key={
                                criticality
                              }
                              value={
                                criticality
                              }
                            >
                              {criticalityLabel(
                                criticality,
                              )}
                            </option>
                          ),
                        )}
                      </select>
                    </SettingsField>


                    <SettingsField
                      label="Owner team"
                    >
                      <select
                        value={
                          environment.ownerTeamId ??
                          ""
                        }
                        onChange={(event) =>
                          updateEnvironment(
                            environment.id,
                            {
                              ownerTeamId:
                                event.target.value ||
                                undefined,
                            },
                          )
                        }
                      >
                        <option value="">
                          Unassigned
                        </option>

                        {draft.teams
                          .filter(
                            (team) =>
                              team.enabled,
                          )
                          .map(
                            (team) => (
                              <option
                                key={team.id}
                                value={team.id}
                              >
                                {team.name}
                              </option>
                            ),
                          )}
                      </select>
                    </SettingsField>


                    <SettingsField
                      label="Enabled"
                      layout="inline"
                    >
                      <label className="settings-organization-page__toggle">
                        <input
                          type="checkbox"
                          checked={
                            environment.enabled
                          }
                          onChange={(event) =>
                            updateEnvironment(
                              environment.id,
                              {
                                enabled:
                                  event.target.checked,
                              },
                            )
                          }
                        />

                        <span aria-hidden="true" />

                        <strong>
                          {environment.enabled
                            ? "Enabled"
                            : "Disabled"}
                        </strong>
                      </label>
                    </SettingsField>
                  </div>


                  <div className="settings-organization-page__record-meta">
                    <span>
                      Regions{" "}
                      <strong>
                        {environment.regionIds
                          .map(
                            (regionId) =>
                              regionName(
                                regionId,
                                draft.regions,
                              ),
                          )
                          .join(", ") ||
                          "None"}
                      </strong>
                    </span>

                    <span>
                      Owner{" "}
                      <strong>
                        {teamName(
                          environment.ownerTeamId,
                          draft.teams,
                        )}
                      </strong>
                    </span>
                  </div>
                </article>
              ),
            )}
          </div>
        </SettingsSection>
      </ContentSection>


      {/* ===================================================
          Regions
          =================================================== */}

      <ContentSection>
        <SettingsSection
          title="Regions"
          description="Define cloud or infrastructure locations and the jurisdictional metadata used by operational and data-handling workflows."
          icon={
            <MapPin
              size={16}
              strokeWidth={1.8}
            />
          }
          action={
            <Button
              type="button"
              variant="secondary"
              size="sm"
              onClick={
                addRegion
              }
            >
              Add region
            </Button>
          }
          warning={
            errors.regionNames
          }
        >
          <div className="settings-organization-page__regions">
            {draft.regions.map(
              (region) => (
                <article
                  key={region.id}
                  className={[
                    "settings-organization-page__region",
                    region.enabled
                      ? ""
                      : "settings-organization-page__region--disabled",
                  ]
                    .filter(Boolean)
                    .join(" ")}
                >
                  <div className="settings-organization-page__record-heading">
                    <div>
                      <span>
                        {region.id}
                      </span>

                      <strong>
                        {region.name}
                      </strong>
                    </div>

                    <StatusBadge
                      status={
                        region.enabled
                          ? "healthy"
                          : "unknown"
                      }
                      label={
                        region.enabled
                          ? "Enabled"
                          : "Disabled"
                      }
                      size="sm"
                    />
                  </div>


                  <div className="settings-fields">
                    <SettingsField
                      label="Name"
                      required
                    >
                      <input
                        type="text"
                        value={
                          region.name
                        }
                        onChange={(event) =>
                          updateRegion(
                            region.id,
                            {
                              name:
                                event.target.value,
                            },
                          )
                        }
                      />
                    </SettingsField>


                    <SettingsField
                      label="Code"
                      required
                    >
                      <input
                        type="text"
                        value={
                          region.code
                        }
                        spellCheck={false}
                        onChange={(event) =>
                          updateRegion(
                            region.id,
                            {
                              code:
                                event.target.value,
                            },
                          )
                        }
                      />
                    </SettingsField>


                    <SettingsField
                      label="Provider"
                    >
                      <input
                        type="text"
                        value={
                          region.provider ??
                          ""
                        }
                        placeholder="Microsoft Azure"
                        onChange={(event) =>
                          updateRegion(
                            region.id,
                            {
                              provider:
                                event.target.value,
                            },
                          )
                        }
                      />
                    </SettingsField>


                    <SettingsField
                      label="Jurisdiction"
                    >
                      <input
                        type="text"
                        value={
                          region.jurisdiction ??
                          ""
                        }
                        placeholder="United States"
                        onChange={(event) =>
                          updateRegion(
                            region.id,
                            {
                              jurisdiction:
                                event.target.value,
                            },
                          )
                        }
                      />
                    </SettingsField>


                    <SettingsField
                      label="Data residency"
                    >
                      <input
                        type="text"
                        value={
                          region.dataResidency ??
                          ""
                        }
                        placeholder="United States"
                        onChange={(event) =>
                          updateRegion(
                            region.id,
                            {
                              dataResidency:
                                event.target.value,
                            },
                          )
                        }
                      />
                    </SettingsField>


                    <SettingsField
                      label="Enabled"
                      layout="inline"
                    >
                      <label className="settings-organization-page__toggle">
                        <input
                          type="checkbox"
                          checked={
                            region.enabled
                          }
                          onChange={(event) =>
                            updateRegion(
                              region.id,
                              {
                                enabled:
                                  event.target.checked,
                              },
                            )
                          }
                        />

                        <span aria-hidden="true" />

                        <strong>
                          {region.enabled
                            ? "Enabled"
                            : "Disabled"}
                        </strong>
                      </label>
                    </SettingsField>
                  </div>
                </article>
              ),
            )}
          </div>
        </SettingsSection>
      </ContentSection>


      {/* ===================================================
          Teams
          =================================================== */}

      <ContentSection>
        <SettingsSection
          title="Teams"
          description="Define operational ownership identities used by findings, vulnerabilities, incidents, integrations, policies, models, and escalation workflows."
          icon={
            <Users
              size={16}
              strokeWidth={1.8}
            />
          }
          action={
            <Button
              type="button"
              variant="secondary"
              size="sm"
              onClick={
                addTeam
              }
            >
              Add team
            </Button>
          }
          warning={
            errors.teamNames
          }
        >
          <div className="settings-organization-page__teams">
            {draft.teams.map(
              (team) => (
                <article
                  key={team.id}
                  className={[
                    "settings-organization-page__team",
                    team.enabled
                      ? ""
                      : "settings-organization-page__team--disabled",
                  ]
                    .filter(Boolean)
                    .join(" ")}
                >
                  <div className="settings-organization-page__record-heading">
                    <div>
                      <span>
                        {team.id}
                      </span>

                      <strong>
                        {team.name}
                      </strong>
                    </div>

                    <StatusBadge
                      status={
                        team.enabled
                          ? "healthy"
                          : "unknown"
                      }
                      label={
                        team.enabled
                          ? "Enabled"
                          : "Disabled"
                      }
                      size="sm"
                    />
                  </div>


                  <div className="settings-fields settings-fields--three">
                    <SettingsField
                      label="Name"
                      required
                    >
                      <input
                        type="text"
                        value={
                          team.name
                        }
                        onChange={(event) =>
                          updateTeam(
                            team.id,
                            {
                              name:
                                event.target.value,
                            },
                          )
                        }
                      />
                    </SettingsField>


                    <SettingsField
                      label="Slug"
                      required
                    >
                      <input
                        type="text"
                        value={
                          team.slug
                        }
                        spellCheck={false}
                        onChange={(event) =>
                          updateTeam(
                            team.id,
                            {
                              slug:
                                event.target.value
                                  .toLowerCase(),
                            },
                          )
                        }
                      />
                    </SettingsField>


                    <SettingsField
                      label="Team owner"
                    >
                      <input
                        type="text"
                        value={
                          team.owner ??
                          ""
                        }
                        onChange={(event) =>
                          updateTeam(
                            team.id,
                            {
                              owner:
                                event.target.value,
                            },
                          )
                        }
                      />
                    </SettingsField>


                    <SettingsField
                      label="Team email"
                    >
                      <input
                        type="email"
                        value={
                          team.email ??
                          ""
                        }
                        onChange={(event) =>
                          updateTeam(
                            team.id,
                            {
                              email:
                                event.target.value,
                            },
                          )
                        }
                      />
                    </SettingsField>


                    <SettingsField
                      label="Escalation email"
                    >
                      <input
                        type="email"
                        value={
                          team.escalationEmail ??
                          ""
                        }
                        onChange={(event) =>
                          updateTeam(
                            team.id,
                            {
                              escalationEmail:
                                event.target.value,
                            },
                          )
                        }
                      />
                    </SettingsField>


                    <SettingsField
                      label="Enabled"
                      layout="inline"
                    >
                      <label className="settings-organization-page__toggle">
                        <input
                          type="checkbox"
                          checked={
                            team.enabled
                          }
                          onChange={(event) =>
                            updateTeam(
                              team.id,
                              {
                                enabled:
                                  event.target.checked,
                              },
                            )
                          }
                        />

                        <span aria-hidden="true" />

                        <strong>
                          {team.enabled
                            ? "Enabled"
                            : "Disabled"}
                        </strong>
                      </label>
                    </SettingsField>
                  </div>
                </article>
              ),
            )}
          </div>
        </SettingsSection>
      </ContentSection>


      {/* ===================================================
          Ownership Mappings
          =================================================== */}

      <ContentSection>
        <SettingsSection
          title="Ownership Mappings"
          description="Map authoritative resource patterns to owning teams. More-specific and higher-priority mappings should win when multiple mappings match."
          icon={
            <UserCog
              size={16}
              strokeWidth={1.8}
            />
          }
          readOnly={
            draft.ownershipMappings
              .length === 0
          }
        >
          {draft.ownershipMappings.length ===
          0 ? (
            <EmptyState
              title="No ownership mappings"
              description="Ownership mappings will appear here when resource ownership configuration is connected. Until then, explicit owner metadata from authoritative resource systems should be used."
              icon={
                <UserCog
                  size={24}
                  strokeWidth={1.8}
                />
              }
              compact
            />
          ) : (
            <div className="settings-organization-page__mappings">
              {draft.ownershipMappings.map(
                (mapping) => (
                  <article
                    key={mapping.id}
                    className="settings-organization-page__mapping"
                  >
                    <span>
                      Priority{" "}
                      {mapping.priority}
                    </span>

                    <strong>
                      {mapping.resourcePattern}
                    </strong>

                    <small>
                      {mapping.resourceType}
                      {mapping.environment
                        ? ` · ${mapping.environment}`
                        : ""}
                    </small>

                    <StatusBadge
                      status={
                        mapping.enabled
                          ? "healthy"
                          : "unknown"
                      }
                      label={
                        teamName(
                          mapping.teamId,
                          draft.teams,
                        )
                      }
                      size="sm"
                    />
                  </article>
                ),
              )}
            </div>
          )}
        </SettingsSection>
      </ContentSection>


      {/* ===================================================
          Escalation Contacts
          =================================================== */}

      <ContentSection>
        <SettingsSection
          title="Escalation Contacts"
          description="Administrative contacts used by incident, security, and operational escalation workflows."
          icon={
            <BellRing
              size={16}
              strokeWidth={1.8}
            />
          }
          readOnly={
            draft.escalationContacts
              .length === 0
          }
        >
          {draft.escalationContacts.length ===
          0 ? (
            <EmptyState
              title="No escalation contacts"
              description="Escalation contacts will appear here when organization escalation workflows are configured."
              icon={
                <Mail
                  size={24}
                  strokeWidth={1.8}
                />
              }
              compact
            />
          ) : (
            <div className="settings-organization-page__contacts">
              {draft.escalationContacts.map(
                (contact) => (
                  <article
                    key={contact.id}
                    className="settings-organization-page__contact"
                  >
                    <div>
                      <span>
                        {contact.role}
                      </span>

                      <strong>
                        {contact.name}
                      </strong>

                      <small>
                        {contact.email}
                      </small>
                    </div>

                    <StatusBadge
                      status={
                        contact.severity ===
                          "critical"
                          ? "critical"
                          : contact.severity ===
                              "high"
                            ? "warning"
                            : "info"
                      }
                      label={`${contact.severity}+`}
                      size="sm"
                    />
                  </article>
                ),
              )}
            </div>
          )}
        </SettingsSection>
      </ContentSection>


      {/* ===================================================
          Ownership Boundary
          =================================================== */}

      <ContentSection>
        <SettingsChangeNotice
          tone="warning"
          title="Ownership metadata does not grant authorization"
        >
          Team ownership, environment criticality, escalation contacts, and regional assignments are operational metadata. Authorization must continue to use authoritative identity, role, policy, tenant, and resource state rather than ownership labels displayed by this console.
        </SettingsChangeNotice>
      </ContentSection>


      {/* ===================================================
          Save
          =================================================== */}

      <SettingsSaveBar
        dirty={dirty}
        saving={saving}
        saved={saved}
        error={
          hasErrors
            ? "Resolve organization validation errors before saving."
            : saveError
        }
        conflict={conflict}
        conflictMessage="Organization configuration changed after this page loaded. Reload the authoritative version before applying this draft."
        version={
          authoritativeSettings.version
        }
        disabled={!loaded || hasErrors}
        onDiscard={
          handleDiscard
        }
        onSave={
          handleSave
        }
        saveLabel="Save organization settings"
        message={
          dirty
            ? "Environment, region, team, ownership, and escalation changes will be validated together and persisted as one organization configuration version."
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


export default SettingsOrganizationPage;
