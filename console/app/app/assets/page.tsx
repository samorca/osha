"use client";

import Link from "../../../components/landing/Link";

import {
  useMemo,
  useState,
} from "react";

import "./assets.css";


type AssetType =
  | "Application"
  | "Database"
  | "Host"
  | "Identity"
  | "Container"
  | "API"
  | "Repository"
  | "Network";


type Asset = {
  id: string;
  name: string;
  type: AssetType;
  provider: string;
  environment: string;
  owner: string;
  findings: number;
  criticalFindings: number;
  vulnerabilities: number;
  risk: number;
  exposure: string;
  lastSeen: string;
};


type TypeFilter =
  | "All"
  | AssetType;


export const assets: Asset[] = [
  {
    id: "ASSET-2041",
    name: "prod-postgres-01",
    type: "Database",
    provider: "AWS",
    environment: "Production",
    owner: "Platform Engineering",
    findings: 4,
    criticalFindings: 2,
    vulnerabilities: 13,
    risk: 96,
    exposure: "Internet",
    lastSeen: "2m",
  },
  {
    id: "ASSET-1031",
    name: "payments-api",
    type: "Application",
    provider: "AWS",
    environment: "Production",
    owner: "Payments Team",
    findings: 12,
    criticalFindings: 2,
    vulnerabilities: 31,
    risk: 92,
    exposure: "Internet",
    lastSeen: "4m",
  },
  {
    id: "ASSET-1884",
    name: "api.acme.com",
    type: "API",
    provider: "AWS",
    environment: "Production",
    owner: "Application Platform",
    findings: 8,
    criticalFindings: 1,
    vulnerabilities: 19,
    risk: 88,
    exposure: "Internet",
    lastSeen: "5m",
  },
  {
    id: "ASSET-1552",
    name: "admin@acme.com",
    type: "Identity",
    provider: "OSHA Identity",
    environment: "Production",
    owner: "Identity Team",
    findings: 2,
    criticalFindings: 1,
    vulnerabilities: 0,
    risk: 91,
    exposure: "Privileged",
    lastSeen: "8m",
  },
  {
    id: "ASSET-1414",
    name: "billing-worker",
    type: "Container",
    provider: "Kubernetes",
    environment: "Production",
    owner: "Billing Team",
    findings: 7,
    criticalFindings: 0,
    vulnerabilities: 42,
    risk: 79,
    exposure: "Internal",
    lastSeen: "8m",
  },
  {
    id: "ASSET-1308",
    name: "build-agent-14",
    type: "Host",
    provider: "Azure",
    environment: "Development",
    owner: "Developer Platform",
    findings: 7,
    criticalFindings: 0,
    vulnerabilities: 27,
    risk: 64,
    exposure: "Internal",
    lastSeen: "11m",
  },
  {
    id: "ASSET-1240",
    name: "payments-service",
    type: "Repository",
    provider: "GitHub",
    environment: "Production",
    owner: "Payments Team",
    findings: 3,
    criticalFindings: 1,
    vulnerabilities: 11,
    risk: 83,
    exposure: "Private",
    lastSeen: "14m",
  },
  {
    id: "ASSET-1135",
    name: "prod-vpc-main",
    type: "Network",
    provider: "AWS",
    environment: "Production",
    owner: "Cloud Platform",
    findings: 5,
    criticalFindings: 0,
    vulnerabilities: 0,
    risk: 71,
    exposure: "Internet",
    lastSeen: "17m",
  },
  {
    id: "ASSET-1092",
    name: "customer-portal",
    type: "Application",
    provider: "Azure",
    environment: "Production",
    owner: "Customer Experience",
    findings: 6,
    criticalFindings: 0,
    vulnerabilities: 14,
    risk: 74,
    exposure: "Internet",
    lastSeen: "21m",
  },
  {
    id: "ASSET-0942",
    name: "dev-service-24",
    type: "Host",
    provider: "AWS",
    environment: "Development",
    owner: "Platform Engineering",
    findings: 4,
    criticalFindings: 0,
    vulnerabilities: 9,
    risk: 47,
    exposure: "Internal",
    lastSeen: "26m",
  },
];


const typeTabs: Array<{
  label: TypeFilter;
  count: number;
}> = [
  {
    label: "All",
    count: 12428,
  },
  {
    label: "Application",
    count: 1284,
  },
  {
    label: "Host",
    count: 2741,
  },
  {
    label: "Database",
    count: 386,
  },
  {
    label: "Identity",
    count: 461,
  },
  {
    label: "Container",
    count: 1986,
  },
];


export default function AssetsPage() {
  const [
    type,
    setType,
  ] = useState<TypeFilter>(
    "All"
  );


  const [
    search,
    setSearch,
  ] = useState("");


  const [
    environment,
    setEnvironment,
  ] = useState("All");


  const [
    exposure,
    setExposure,
  ] = useState("All");


  const [
    risk,
    setRisk,
  ] = useState("All");


  const [
    sort,
    setSort,
  ] = useState("risk-desc");


  const [
    filtersOpen,
    setFiltersOpen,
  ] = useState(false);


  const [
    selected,
    setSelected,
  ] = useState<Set<string>>(
    new Set()
  );


  const visibleAssets = useMemo(
    () => {
      const normalizedSearch = (
        search
          .trim()
          .toLowerCase()
      );


      let result = assets.filter(
        (asset) => {
          const matchesType = (
            type === "All"
            || asset.type === type
          );


          const matchesSearch = (
            !normalizedSearch
            || [
              asset.id,
              asset.name,
              asset.type,
              asset.provider,
              asset.environment,
              asset.owner,
            ]
              .join(" ")
              .toLowerCase()
              .includes(
                normalizedSearch
              )
          );


          const matchesEnvironment = (
            environment === "All"
            || asset.environment === environment
          );


          const matchesExposure = (
            exposure === "All"
            || asset.exposure === exposure
          );


          const matchesRisk = (
            risk === "All"
            || (
              risk === "Critical"
              && asset.risk >= 90
            )
            || (
              risk === "High"
              && asset.risk >= 75
              && asset.risk < 90
            )
            || (
              risk === "Medium"
              && asset.risk >= 50
              && asset.risk < 75
            )
            || (
              risk === "Low"
              && asset.risk < 50
            )
          );


          return (
            matchesType
            && matchesSearch
            && matchesEnvironment
            && matchesExposure
            && matchesRisk
          );
        }
      );


      result = [
        ...result,
      ];


      if (
        sort === "risk-desc"
      ) {
        result.sort(
          (a, b) =>
            b.risk - a.risk
        );
      }


      if (
        sort === "risk-asc"
      ) {
        result.sort(
          (a, b) =>
            a.risk - b.risk
        );
      }


      if (
        sort === "findings-desc"
      ) {
        result.sort(
          (a, b) =>
            b.findings - a.findings
        );
      }


      if (
        sort === "name"
      ) {
        result.sort(
          (a, b) =>
            a.name.localeCompare(
              b.name
            )
        );
      }


      return result;
    },
    [
      type,
      search,
      environment,
      exposure,
      risk,
      sort,
    ]
  );


  const allVisibleSelected = (
    visibleAssets.length > 0
    && visibleAssets.every(
      (asset) =>
        selected.has(
          asset.id
        )
    )
  );


  const activeFilterCount = [
    type !== "All",
    environment !== "All",
    exposure !== "All",
    risk !== "All",
  ].filter(Boolean).length;


  function toggleAsset(
    assetId: string
  ) {
    setSelected(
      (current) => {
        const next = new Set(
          current
        );


        if (
          next.has(
            assetId
          )
        ) {
          next.delete(
            assetId
          );
        } else {
          next.add(
            assetId
          );
        }


        return next;
      }
    );
  }


  function toggleAllVisible() {
    setSelected(
      (current) => {
        const next = new Set(
          current
        );


        if (
          allVisibleSelected
        ) {
          visibleAssets.forEach(
            (asset) => {
              next.delete(
                asset.id
              );
            }
          );

        } else {
          visibleAssets.forEach(
            (asset) => {
              next.add(
                asset.id
              );
            }
          );
        }


        return next;
      }
    );
  }


  function clearFilters() {
    setType(
      "All"
    );

    setSearch("");

    setEnvironment(
      "All"
    );

    setExposure(
      "All"
    );

    setRisk(
      "All"
    );

    setSort(
      "risk-desc"
    );
  }


  return (
    <div className="assets-page">
      <header className="assets-page-header">
        <div>
          <span className="assets-eyebrow">
            Asset intelligence
          </span>

          <h1>
            Assets
          </h1>

          <p>
            Understand the applications, infrastructure,
            identities, services, repositories, and resources
            that make up your security environment.
          </p>
        </div>


        <div className="assets-header-actions">
          <button
            className="assets-secondary-action"
            type="button"
          >
            Export
          </button>

          <Link
            className="assets-primary-action"
            href="/preview/integrations"
          >
            Explore integrations

            <span aria-hidden="true">
              +
            </span>
          </Link>
        </div>
      </header>


      <section
        aria-label="Asset summary"
        className="assets-summary"
      >
        <AssetSummary
          detail="Across connected sources"
          icon="◇"
          label="Total assets"
          tone="blue"
          value="12,428"
        />

        <AssetSummary
          detail="Risk score 90 or higher"
          icon="!"
          label="Critical risk"
          tone="critical"
          value="27"
        />

        <AssetSummary
          detail="Reachable from public networks"
          icon="◎"
          label="Internet exposed"
          tone="high"
          value="184"
        />

        <AssetSummary
          detail="Seen in the last 24 hours"
          icon="✓"
          label="Active assets"
          tone="green"
          value="11,906"
        />
      </section>


      <section
        aria-label="Asset types"
        className="assets-type-tabs"
      >
        {typeTabs.map(
          (tab) => (
            <button
              aria-pressed={
                type === tab.label
              }
              className={
                type === tab.label
                  ? "is-active"
                  : ""
              }
              key={tab.label}
              onClick={() => {
                setType(
                  tab.label
                );
              }}
              type="button"
            >
              <span>
                {tab.label}
              </span>

              <strong>
                {tab.count.toLocaleString()}
              </strong>
            </button>
          )
        )}
      </section>


      <section className="assets-toolbar">
        <div className="assets-search">
          <span aria-hidden="true">
            ⌕
          </span>

          <input
            aria-label="Search assets"
            onChange={(event) => {
              setSearch(
                event.target.value
              );
            }}
            placeholder="Search assets, owners, providers, environments..."
            type="search"
            value={search}
          />

          {search ? (
            <button
              aria-label="Clear search"
              onClick={() => {
                setSearch("");
              }}
              type="button"
            >
              ×
            </button>
          ) : null}
        </div>


        <div className="assets-toolbar-actions">
          <button
            className={
              [
                "assets-filter-button",
                activeFilterCount > 0
                  ? "has-filters"
                  : "",
              ]
                .filter(Boolean)
                .join(" ")
            }
            onClick={() => {
              setFiltersOpen(
                (current) =>
                  !current
              );
            }}
            type="button"
          >
            <span aria-hidden="true">
              ≡
            </span>

            Filters

            {activeFilterCount > 0 ? (
              <strong>
                {activeFilterCount}
              </strong>
            ) : null}
          </button>


          <label className="assets-sort">
            <span>
              Sort
            </span>

            <select
              aria-label="Sort assets"
              onChange={(event) => {
                setSort(
                  event.target.value
                );
              }}
              value={sort}
            >
              <option value="risk-desc">
                Highest risk
              </option>

              <option value="risk-asc">
                Lowest risk
              </option>

              <option value="findings-desc">
                Most findings
              </option>

              <option value="name">
                Asset name
              </option>
            </select>
          </label>


          <button
            aria-label="More asset actions"
            className="assets-more"
            type="button"
          >
            •••
          </button>
        </div>
      </section>


      {filtersOpen ? (
        <section
          aria-label="Asset filters"
          className="assets-filter-panel"
        >
          <div className="assets-filter-header">
            <div>
              <strong>
                Filters
              </strong>

              <span>
                Refine the current asset inventory
              </span>
            </div>

            <button
              aria-label="Close filters"
              onClick={() => {
                setFiltersOpen(
                  false
                );
              }}
              type="button"
            >
              ×
            </button>
          </div>


          <div className="assets-filter-grid">
            <label>
              <span>
                Environment
              </span>

              <select
                onChange={(event) => {
                  setEnvironment(
                    event.target.value
                  );
                }}
                value={environment}
              >
                <option value="All">
                  All environments
                </option>

                <option value="Production">
                  Production
                </option>

                <option value="Staging">
                  Staging
                </option>

                <option value="Development">
                  Development
                </option>
              </select>
            </label>


            <label>
              <span>
                Exposure
              </span>

              <select
                onChange={(event) => {
                  setExposure(
                    event.target.value
                  );
                }}
                value={exposure}
              >
                <option value="All">
                  All exposure
                </option>

                <option value="Internet">
                  Internet
                </option>

                <option value="Internal">
                  Internal
                </option>

                <option value="Private">
                  Private
                </option>

                <option value="Privileged">
                  Privileged
                </option>
              </select>
            </label>


            <label>
              <span>
                Risk
              </span>

              <select
                onChange={(event) => {
                  setRisk(
                    event.target.value
                  );
                }}
                value={risk}
              >
                <option value="All">
                  All risk levels
                </option>

                <option value="Critical">
                  Critical
                </option>

                <option value="High">
                  High
                </option>

                <option value="Medium">
                  Medium
                </option>

                <option value="Low">
                  Low
                </option>
              </select>
            </label>


            <label>
              <span>
                Provider
              </span>

              <select disabled>
                <option>
                  All providers
                </option>
              </select>
            </label>
          </div>


          <div className="assets-filter-footer">
            <button
              onClick={
                clearFilters
              }
              type="button"
            >
              Clear filters
            </button>

            <button
              className="assets-apply-filter"
              onClick={() => {
                setFiltersOpen(
                  false
                );
              }}
              type="button"
            >
              Apply
            </button>
          </div>
        </section>
      ) : null}


      {selected.size > 0 ? (
        <section
          aria-label="Bulk asset actions"
          className="assets-bulk-bar"
        >
          <div>
            <strong>
              {selected.size}
            </strong>

            <span>
              {selected.size === 1
                ? "asset selected"
                : "assets selected"}
            </span>
          </div>


          <div className="assets-bulk-actions">
            <button type="button">
              Assign owner
            </button>

            <button type="button">
              Add tag
            </button>

            <button type="button">
              Start scan
            </button>

            <button type="button">
              Export
            </button>

            <button type="button">
              •••
            </button>
          </div>


          <button
            aria-label="Clear selection"
            className="assets-clear-selection"
            onClick={() => {
              setSelected(
                new Set()
              );
            }}
            type="button"
          >
            ×
          </button>
        </section>
      ) : null}


      <section className="assets-table-panel">
        <div className="assets-table-meta">
          <div>
            <strong>
              {visibleAssets.length}
            </strong>

            <span>
              preview assets shown
            </span>
          </div>

          <span>
            Preview data
          </span>
        </div>


        <div className="assets-table-scroll">
          <table className="assets-table">
            <thead>
              <tr>
                <th className="assets-checkbox-cell">
                  <input
                    aria-label="Select all visible assets"
                    checked={
                      allVisibleSelected
                    }
                    onChange={
                      toggleAllVisible
                    }
                    type="checkbox"
                  />
                </th>

                <th>
                  Asset
                </th>

                <th>
                  Type
                </th>

                <th>
                  Provider
                </th>

                <th>
                  Environment
                </th>

                <th>
                  Exposure
                </th>

                <th>
                  Findings
                </th>

                <th>
                  Vulnerabilities
                </th>

                <th>
                  Owner
                </th>

                <th>
                  Risk
                </th>

                <th>
                  Last seen
                </th>

                <th>
                  <span className="assets-visually-hidden">
                    Open
                  </span>
                </th>
              </tr>
            </thead>


            <tbody>
              {visibleAssets.map(
                (asset) => {
                  const isSelected = (
                    selected.has(
                      asset.id
                    )
                  );


                  return (
                    <tr
                      className={
                        isSelected
                          ? "is-selected"
                          : ""
                      }
                      key={asset.id}
                    >
                      <td className="assets-checkbox-cell">
                        <input
                          aria-label={`Select ${asset.name}`}
                          checked={
                            isSelected
                          }
                          onChange={() => {
                            toggleAsset(
                              asset.id
                            );
                          }}
                          type="checkbox"
                        />
                      </td>


                      <td>
                        <Link
                          className="assets-asset-name"
                          href={`/preview/assets/${asset.id}`}
                        >
                          <AssetIcon
                            type={
                              asset.type
                            }
                          />

                          <span>
                            <strong>
                              {asset.name}
                            </strong>

                            <small>
                              {asset.id}
                            </small>
                          </span>
                        </Link>
                      </td>


                      <td>
                        <span className="assets-type-badge">
                          {asset.type}
                        </span>
                      </td>


                      <td>
                        <span className="assets-provider">
                          {asset.provider}
                        </span>
                      </td>


                      <td>
                        <EnvironmentBadge
                          value={
                            asset.environment
                          }
                        />
                      </td>


                      <td>
                        <ExposureBadge
                          value={
                            asset.exposure
                          }
                        />
                      </td>


                      <td>
                        <FindingCount
                          critical={
                            asset.criticalFindings
                          }
                          total={
                            asset.findings
                          }
                        />
                      </td>


                      <td>
                        <span className="assets-vulnerability-count">
                          {asset.vulnerabilities}
                        </span>
                      </td>


                      <td>
                        <span className="assets-owner">
                          {asset.owner}
                        </span>
                      </td>


                      <td>
                        <RiskScore
                          value={
                            asset.risk
                          }
                        />
                      </td>


                      <td>
                        <span className="assets-last-seen">
                          {asset.lastSeen}
                        </span>
                      </td>


                      <td>
                        <Link
                          aria-label={`Open ${asset.name}`}
                          className="assets-row-action"
                          href={`/preview/assets/${asset.id}`}
                        >
                          →
                        </Link>
                      </td>
                    </tr>
                  );
                }
              )}
            </tbody>
          </table>
        </div>


        {visibleAssets.length === 0 ? (
          <div className="assets-empty-state">
            <span aria-hidden="true">
              ◇
            </span>

            <h2>
              No assets match this view
            </h2>

            <p>
              Adjust the search or filters to broaden
              the asset inventory.
            </p>

            <button
              onClick={
                clearFilters
              }
              type="button"
            >
              Clear filters
            </button>
          </div>
        ) : null}


        <footer className="assets-pagination">
          <div>
            <span>
              Showing
            </span>

            <strong>
              {visibleAssets.length}
            </strong>

            <span>
              preview records
            </span>
          </div>


          <div className="assets-pagination-controls">
            <button
              disabled
              type="button"
            >
              ←
            </button>

            <button
              className="is-current"
              type="button"
            >
              1
            </button>

            <button type="button">
              2
            </button>

            <button type="button">
              3
            </button>

            <span>
              …
            </span>

            <button type="button">
              125
            </button>

            <button type="button">
              →
            </button>
          </div>
        </footer>
      </section>


      <aside className="assets-preview-notice">
        <span aria-hidden="true">
          i
        </span>

        <p>
          Asset inventory values are preview data. Production
          inventory must be retrieved through tenant-scoped,
          permission-controlled APIs and reconciled from
          connected authoritative sources.
        </p>
      </aside>
    </div>
  );
}


type AssetSummaryProps = {
  label: string;
  value: string;
  detail: string;
  icon: string;
  tone:
    | "blue"
    | "critical"
    | "high"
    | "green";
};


function AssetSummary({
  label,
  value,
  detail,
  icon,
  tone,
}: AssetSummaryProps) {
  return (
    <article
      className={`assets-summary-card is-${tone}`}
    >
      <div>
        <span>
          {label}
        </span>

        <span
          aria-hidden="true"
          className="assets-summary-icon"
        >
          {icon}
        </span>
      </div>

      <strong>
        {value}
      </strong>

      <small>
        {detail}
      </small>
    </article>
  );
}


type AssetIconProps = {
  type: AssetType;
};


function AssetIcon({
  type,
}: AssetIconProps) {
  const iconMap: Record<
    AssetType,
    string
  > = {
    Application: "A",
    Database: "DB",
    Host: "H",
    Identity: "ID",
    Container: "C",
    API: "API",
    Repository: "R",
    Network: "N",
  };


  return (
    <span
      aria-hidden="true"
      className={`assets-icon is-${type.toLowerCase()}`}
    >
      {iconMap[type]}
    </span>
  );
}


type EnvironmentBadgeProps = {
  value: string;
};


function EnvironmentBadge({
  value,
}: EnvironmentBadgeProps) {
  const normalized = (
    value
      .toLowerCase()
      .replace(
        /\s+/g,
        "-"
      )
  );


  return (
    <span
      className={`assets-environment is-${normalized}`}
    >
      <span aria-hidden="true" />
      {value}
    </span>
  );
}


type ExposureBadgeProps = {
  value: string;
};


function ExposureBadge({
  value,
}: ExposureBadgeProps) {
  const normalized = (
    value
      .toLowerCase()
      .replace(
        /\s+/g,
        "-"
      )
  );


  return (
    <span
      className={`assets-exposure is-${normalized}`}
    >
      {value}
    </span>
  );
}


type FindingCountProps = {
  total: number;
  critical: number;
};


function FindingCount({
  total,
  critical,
}: FindingCountProps) {
  return (
    <span className="assets-finding-count">
      <strong>
        {total}
      </strong>

      {critical > 0 ? (
        <small>
          {critical} critical
        </small>
      ) : (
        <small>
          No critical
        </small>
      )}
    </span>
  );
}


type RiskScoreProps = {
  value: number;
};


function RiskScore({
  value,
}: RiskScoreProps) {
  const tone = (
    value >= 90
      ? "critical"
      : value >= 75
        ? "high"
        : value >= 50
          ? "medium"
          : "low"
  );


  return (
    <span
      className={`assets-risk is-${tone}`}
    >
      <strong>
        {value}
      </strong>

      <span
        aria-hidden="true"
        className="assets-risk-track"
      >
        <span
          style={{
            width: `${value}%`,
          }}
        />
      </span>
    </span>
  );
}
