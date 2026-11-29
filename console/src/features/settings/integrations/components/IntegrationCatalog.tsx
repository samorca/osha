import {
  BellRing,
  CheckCircle2,
  ChevronRight,
  Cloud,
  Database,
  GitBranch,
  KeyRound,
  LockKeyhole,
  PlugZap,
  Search as SearchIcon,
  Server,
  ShieldCheck,
  TicketCheck,
  Users,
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

import type {
  IntegrationCategory,
  IntegrationPermissionMode,
} from "./IntegrationCard";

import {
  integrationCategoryLabel,
} from "./IntegrationCard";

import "./IntegrationCatalog.css";


/* =========================================================
   OSHA Console
   Integration Catalog
   ========================================================= */

export type IntegrationProviderAvailability =
  | "available"
  | "preview"
  | "restricted"
  | "unavailable";


export type IntegrationAuthenticationType =
  | "oauth2"
  | "oidc"
  | "service-principal"
  | "service-account"
  | "api-token"
  | "access-key"
  | "certificate"
  | "webhook"
  | "managed-identity"
  | "custom"
  | "none";


export interface IntegrationProviderPermission {
  id: string;

  label: string;

  description?: string;

  mode?: IntegrationPermissionMode;

  required?: boolean;
}


export interface IntegrationProvider {
  id: string;

  name: string;

  description: string;

  category: IntegrationCategory;

  availability?: IntegrationProviderAvailability;

  authenticationType?: IntegrationAuthenticationType;

  capabilities?: string[];

  permissions?: IntegrationProviderPermission[];

  connectionCount?: number | null;

  featured?: boolean;

  supportsMultipleConnections?: boolean;

  documentationUrl?: string;

  tags?: string[];
}


export interface IntegrationCatalogProps {
  providers?: IntegrationProvider[];

  loading?: boolean;

  initialCategory?:
    | IntegrationCategory
    | "all";

  onProviderSelect?: (
    provider: IntegrationProvider,
  ) => void;

  onConnect?: (
    provider: IntegrationProvider,
  ) => void;

  className?: string;
}


type CategoryFilter =
  | IntegrationCategory
  | "all";


type AvailabilityFilter =
  | IntegrationProviderAvailability
  | "all";


/* =========================================================
   Options
   ========================================================= */

const CATEGORY_OPTIONS = [
  ["all", "All categories"],
  ["cloud", "Cloud"],
  ["identity", "Identity"],
  ["source-control", "Source Control"],
  ["cicd", "CI/CD"],
  ["security", "Security"],
  ["observability", "Observability"],
  ["ticketing", "Ticketing"],
  ["notifications", "Notifications"],
  ["secrets", "Secret Management"],
  ["other", "Other"],
].map(([value, label]) => ({
  value,
  label,
}));


const AVAILABILITY_OPTIONS = [
  ["all", "All availability"],
  ["available", "Available"],
  ["preview", "Preview"],
  ["restricted", "Restricted"],
  ["unavailable", "Unavailable"],
].map(([value, label]) => ({
  value,
  label,
}));


/* =========================================================
   Labels
   ========================================================= */

export function integrationAvailabilityLabel(
  value?: IntegrationProviderAvailability,
): string {
  switch (value) {
    case "available":
      return "Available";

    case "preview":
      return "Preview";

    case "restricted":
      return "Restricted";

    case "unavailable":
      return "Unavailable";

    default:
      return "Available";
  }
}


export function integrationAvailabilityStatus(
  value?: IntegrationProviderAvailability,
): OperationalStatus {
  switch (value) {
    case "available":
      return "healthy";

    case "preview":
      return "warning";

    case "restricted":
      return "warning";

    case "unavailable":
      return "unknown";

    default:
      return "healthy";
  }
}


export function integrationAuthenticationLabel(
  value?: IntegrationAuthenticationType,
): string {
  switch (value) {
    case "oauth2":
      return "OAuth 2.0";

    case "oidc":
      return "OIDC";

    case "service-principal":
      return "Service Principal";

    case "service-account":
      return "Service Account";

    case "api-token":
      return "API Token";

    case "access-key":
      return "Access Key";

    case "certificate":
      return "Certificate";

    case "webhook":
      return "Webhook";

    case "managed-identity":
      return "Managed Identity";

    case "custom":
      return "Custom";

    case "none":
      return "None";

    default:
      return "Not specified";
  }
}


/* =========================================================
   Helpers
   ========================================================= */

function providerIcon(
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
      return BellRing;

    case "secrets":
      return KeyRound;

    default:
      return PlugZap;
  }
}


function connectionLabel(
  value?: number | null,
): string {
  if (
    value === undefined ||
    value === null ||
    !Number.isFinite(value)
  ) {
    return "No connections";
  }

  if (value === 1) {
    return "1 connection";
  }

  return `${new Intl.NumberFormat(
    undefined,
  ).format(value)} connections`;
}


/* =========================================================
   Loading
   ========================================================= */

function IntegrationCatalogSkeleton() {
  return (
    <div
      className="integration-catalog__provider integration-catalog__provider--loading"
      aria-hidden="true"
    >
      <div className="integration-catalog__skeleton-icon" />

      <div className="integration-catalog__skeleton-copy">
        <div className="integration-catalog__skeleton integration-catalog__skeleton--title" />

        <div className="integration-catalog__skeleton integration-catalog__skeleton--description" />

        <div className="integration-catalog__skeleton integration-catalog__skeleton--metadata" />
      </div>
    </div>
  );
}


/* =========================================================
   IntegrationCatalog
   ========================================================= */

export function IntegrationCatalog({
  providers = [],
  loading = false,
  initialCategory = "all",
  onProviderSelect,
  onConnect,
  className,
}: IntegrationCatalogProps) {
  const [
    query,
    setQuery,
  ] = useState("");

  const [
    category,
    setCategory,
  ] = useState<CategoryFilter>(
    initialCategory,
  );

  const [
    availability,
    setAvailability,
  ] = useState<AvailabilityFilter>(
    "all",
  );


  const filteredProviders =
    useMemo(() => {
      const search =
        query
          .trim()
          .toLowerCase();


      return providers
        .filter((provider) => {
          const providerAvailability =
            provider.availability ??
            "available";

          const capabilities =
            provider.capabilities?.join(
              " ",
            ) ?? "";

          const permissions =
            provider.permissions
              ?.map(
                (permission) =>
                  [
                    permission.label,
                    permission.description,
                  ]
                    .filter(Boolean)
                    .join(" "),
              )
              .join(" ") ??
            "";

          const tags =
            provider.tags?.join(" ") ??
            "";


          const matchesQuery =
            search.length === 0 ||
            provider.name
              .toLowerCase()
              .includes(search) ||
            provider.description
              .toLowerCase()
              .includes(search) ||
            integrationCategoryLabel(
              provider.category,
            )
              .toLowerCase()
              .includes(search) ||
            integrationAuthenticationLabel(
              provider.authenticationType,
            )
              .toLowerCase()
              .includes(search) ||
            capabilities
              .toLowerCase()
              .includes(search) ||
            permissions
              .toLowerCase()
              .includes(search) ||
            tags
              .toLowerCase()
              .includes(search);


          return (
            (
              category === "all" ||
              provider.category ===
                category
            ) &&
            (
              availability === "all" ||
              providerAvailability ===
                availability
            ) &&
            matchesQuery
          );
        })
        .sort(
          (left, right) => {
            if (
              left.featured !==
              right.featured
            ) {
              return left.featured
                ? -1
                : 1;
            }

            return left.name.localeCompare(
              right.name,
            );
          },
        );
    }, [
      providers,
      query,
      category,
      availability,
    ]);


  const classes = [
    "integration-catalog",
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
          className="integration-catalog__sr-only"
          role="status"
        >
          Loading integration catalog.
        </span>
      )}


      {/* =================================================
          Controls
          ================================================= */}

      <div className="integration-catalog__controls">
        <div className="integration-catalog__search">
          <Search
            value={query}
            onValueChange={
              setQuery
            }
            placeholder="Search providers, capabilities, authentication, permissions, or tags..."
            fullWidth
            clearable
          />
        </div>


        <Select
          aria-label="Integration category"
          value={category}
          onChange={(event) =>
            setCategory(
              event.target.value as CategoryFilter,
            )
          }
          options={CATEGORY_OPTIONS}
          selectSize="sm"
        />


        <Select
          aria-label="Integration availability"
          value={availability}
          onChange={(event) =>
            setAvailability(
              event.target.value as AvailabilityFilter,
            )
          }
          options={
            AVAILABILITY_OPTIONS
          }
          selectSize="sm"
        />


        <div
          className="integration-catalog__count"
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
            {loading
              ? "Loading"
              : filteredProviders.length}
          </strong>
        </div>
      </div>


      {/* =================================================
          Catalog
          ================================================= */}

      {loading ? (
        <div className="integration-catalog__grid">
          {Array.from({
            length: 6,
          }).map((_, index) => (
            <IntegrationCatalogSkeleton
              key={index}
            />
          ))}
        </div>
      ) : filteredProviders.length ===
        0 ? (
        <EmptyState
          title={
            providers.length === 0
              ? "No integration providers"
              : "No matching providers"
          }
          description={
            providers.length === 0
              ? "Integration providers will appear here when the provider catalog is configured."
              : "No integration providers match the current search and filters."
          }
          icon={
            <PlugZap
              size={25}
              strokeWidth={1.8}
            />
          }
          bordered
        />
      ) : (
        <div className="integration-catalog__grid">
          {filteredProviders.map(
            (provider) => {
              const Icon =
                providerIcon(
                  provider.category,
                );

              const availabilityValue =
                provider.availability ??
                "available";

              const canConnect =
                availabilityValue ===
                  "available" ||
                availabilityValue ===
                  "preview";


              return (
                <article
                  key={provider.id}
                  className={[
                    "integration-catalog__provider",
                    provider.featured
                      ? "integration-catalog__provider--featured"
                      : "",
                    `integration-catalog__provider--${availabilityValue}`,
                  ]
                    .filter(Boolean)
                    .join(" ")}
                >
                  {/* =======================================
                      Provider
                      ======================================= */}

                  <button
                    type="button"
                    className="integration-catalog__identity"
                    onClick={() =>
                      onProviderSelect?.(
                        provider,
                      )
                    }
                  >
                    <div
                      className="integration-catalog__icon"
                      aria-hidden="true"
                    >
                      <Icon
                        size={19}
                        strokeWidth={1.8}
                      />
                    </div>

                    <div className="integration-catalog__identity-copy">
                      <span>
                        {integrationCategoryLabel(
                          provider.category,
                        )}
                      </span>

                      <strong>
                        {provider.name}
                      </strong>
                    </div>

                    <ChevronRight
                      className="integration-catalog__chevron"
                      size={15}
                      strokeWidth={1.8}
                      aria-hidden="true"
                    />
                  </button>


                  {/* =======================================
                      Description
                      ======================================= */}

                  <p className="integration-catalog__description">
                    {provider.description}
                  </p>


                  {/* =======================================
                      Status
                      ======================================= */}

                  <div className="integration-catalog__status">
                    <StatusBadge
                      status={
                        integrationAvailabilityStatus(
                          availabilityValue,
                        )
                      }
                      label={
                        integrationAvailabilityLabel(
                          availabilityValue,
                        )
                      }
                      size="sm"
                      showDot
                    />

                    <span>
                      {connectionLabel(
                        provider.connectionCount,
                      )}
                    </span>
                  </div>


                  {/* =======================================
                      Authentication
                      ======================================= */}

                  <div className="integration-catalog__authentication">
                    <LockKeyhole
                      size={13}
                      strokeWidth={1.8}
                      aria-hidden="true"
                    />

                    <span>
                      Authentication
                    </span>

                    <strong>
                      {integrationAuthenticationLabel(
                        provider.authenticationType,
                      )}
                    </strong>
                  </div>


                  {/* =======================================
                      Capabilities
                      ======================================= */}

                  {provider.capabilities &&
                    provider.capabilities.length >
                      0 && (
                    <div className="integration-catalog__capabilities">
                      {provider.capabilities
                        .slice(0, 4)
                        .map(
                          (
                            capability,
                            index,
                          ) => (
                            <span
                              key={`${provider.id}:capability:${index}`}
                            >
                              <CheckCircle2
                                size={11}
                                strokeWidth={1.8}
                                aria-hidden="true"
                              />

                              {capability}
                            </span>
                          ),
                        )}

                      {provider.capabilities.length >
                        4 && (
                        <span>
                          +{
                            provider.capabilities.length -
                            4
                          } more
                        </span>
                      )}
                    </div>
                  )}


                  {/* =======================================
                      Footer
                      ======================================= */}

                  <div className="integration-catalog__footer">
                    <div>
                      {provider.featured && (
                        <span className="integration-catalog__featured">
                          Featured
                        </span>
                      )}

                      {provider.supportsMultipleConnections && (
                        <span className="integration-catalog__multiple">
                          Multiple connections
                        </span>
                      )}
                    </div>


                    <button
                      type="button"
                      className="integration-catalog__connect"
                      disabled={
                        !canConnect
                      }
                      onClick={() =>
                        onConnect?.(
                          provider,
                        )
                      }
                    >
                      <PlugZap
                        size={13}
                        strokeWidth={1.8}
                        aria-hidden="true"
                      />

                      Connect
                    </button>
                  </div>
                </article>
              );
            },
          )}
        </div>
      )}


      {/* =================================================
          Credential Boundary
          ================================================= */}

      {providers.length > 0 && (
        <div className="integration-catalog__notice">
          <ShieldCheck
            size={14}
            strokeWidth={1.8}
            aria-hidden="true"
          />

          <span>
            Provider definitions describe supported authentication and permissions only. Credential collection must use an approved write-only authorization flow, and stored credential values must never be returned to the catalog or browser after configuration.
          </span>
        </div>
      )}
    </div>
  );
}


export default IntegrationCatalog;
