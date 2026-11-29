"use client";

import {
  Link,
} from "react-router-dom";

import {
  useMemo,
  useState,
} from "react";

import "./findings.css";


type Severity =
  | "Critical"
  | "High"
  | "Medium"
  | "Low";


type FindingStatus =
  | "Open"
  | "Triaged"
  | "In progress"
  | "Resolved";


type Finding = {
  id: string;
  severity: Severity;
  title: string;
  asset: string;
  assetType: string;
  environment: string;
  status: FindingStatus;
  owner: string;
  risk: number;
  age: string;
  source: string;
};


type SeverityFilter =
  | "All"
  | Severity;


const findings: Finding[] = [
  {
    id: "FIND-1042",
    severity: "Critical",
    title: "Production database exposed publicly",
    asset: "prod-postgres-01",
    assetType: "Database",
    environment: "Production",
    status: "Open",
    owner: "Platform Security",
    risk: 96,
    age: "2h",
    source: "Cloud posture",
  },
  {
    id: "FIND-1038",
    severity: "Critical",
    title: "Administrative identity missing MFA",
    asset: "admin@acme.com",
    assetType: "Identity",
    environment: "Production",
    status: "Triaged",
    owner: "Identity Team",
    risk: 94,
    age: "4h",
    source: "Identity",
  },
  {
    id: "FIND-1035",
    severity: "Critical",
    title: "Secret exposed in public repository",
    asset: "payments-api",
    assetType: "Repository",
    environment: "Production",
    status: "In progress",
    owner: "Application Security",
    risk: 92,
    age: "6h",
    source: "Source control",
  },
  {
    id: "FIND-1029",
    severity: "High",
    title: "Critical vulnerability affects 18 hosts",
    asset: "CVE-2025-4428",
    assetType: "Vulnerability",
    environment: "Production",
    status: "Open",
    owner: "Infrastructure",
    risk: 89,
    age: "8h",
    source: "Vulnerability scanner",
  },
  {
    id: "FIND-1024",
    severity: "High",
    title: "Container runs with privileged access",
    asset: "billing-worker",
    assetType: "Container",
    environment: "Production",
    status: "Triaged",
    owner: "Platform Security",
    risk: 87,
    age: "12h",
    source: "Container security",
  },
  {
    id: "FIND-1017",
    severity: "High",
    title: "Cloud audit logging disabled",
    asset: "aws-prod-security",
    assetType: "Cloud account",
    environment: "Production",
    status: "Open",
    owner: "Cloud Security",
    risk: 86,
    age: "1d",
    source: "Cloud posture",
  },
  {
    id: "FIND-1012",
    severity: "High",
    title: "API endpoint accepts outdated TLS configuration",
    asset: "api.acme.com",
    assetType: "Endpoint",
    environment: "Production",
    status: "In progress",
    owner: "Application Security",
    risk: 83,
    age: "1d",
    source: "External scan",
  },
  {
    id: "FIND-1008",
    severity: "Medium",
    title: "Storage lifecycle policy is not configured",
    asset: "audit-archive",
    assetType: "Storage",
    environment: "Production",
    status: "Triaged",
    owner: "Cloud Security",
    risk: 62,
    age: "2d",
    source: "Cloud posture",
  },
  {
    id: "FIND-1004",
    severity: "Medium",
    title: "Development service has broad outbound access",
    asset: "dev-service-24",
    assetType: "Service",
    environment: "Development",
    status: "Open",
    owner: "Platform Engineering",
    risk: 57,
    age: "3d",
    source: "Network posture",
  },
  {
    id: "FIND-0998",
    severity: "Low",
    title: "Unused identity remains active",
    asset: "legacy.build@acme.com",
    assetType: "Identity",
    environment: "Development",
    status: "Open",
    owner: "Identity Team",
    risk: 31,
    age: "7d",
    source: "Identity",
  },
];


const tabs: Array<{
  label: SeverityFilter;
  count: number;
}> = [
  {
    label: "All",
    count: 1284,
  },
  {
    label: "Critical",
    count: 14,
  },
  {
    label: "High",
    count: 68,
  },
  {
    label: "Medium",
    count: 319,
  },
  {
    label: "Low",
    count: 883,
  },
];


export default function FindingsPage() {
  const [
    severity,
    setSeverity,
  ] = useState<SeverityFilter>(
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
    status,
    setStatus,
  ] = useState("All");

  const [
    sort,
    setSort,
  ] = useState("risk-desc");

  const [
    selected,
    setSelected,
  ] = useState<Set<string>>(
    new Set()
  );

  const [
    filtersOpen,
    setFiltersOpen,
  ] = useState(false);


  const visibleFindings = useMemo(
    () => {
      let result = findings.filter(
        (finding) => {
          const matchesSeverity = (
            severity === "All"
            || finding.severity === severity
          );


          const normalizedSearch = (
            search
              .trim()
              .toLowerCase()
          );


          const matchesSearch = (
            !normalizedSearch
            || [
              finding.id,
              finding.title,
              finding.asset,
              finding.assetType,
              finding.owner,
              finding.source,
            ]
              .join(" ")
              .toLowerCase()
              .includes(
                normalizedSearch
              )
          );


          const matchesEnvironment = (
            environment === "All"
            || finding.environment === environment
          );


          const matchesStatus = (
            status === "All"
            || finding.status === status
          );


          return (
            matchesSeverity
            && matchesSearch
            && matchesEnvironment
            && matchesStatus
          );
        }
      );


      result = [
        ...result,
      ];


      if (sort === "risk-desc") {
        result.sort(
          (a, b) =>
            b.risk - a.risk
        );
      }


      if (sort === "risk-asc") {
        result.sort(
          (a, b) =>
            a.risk - b.risk
        );
      }


      if (sort === "id-desc") {
        result.sort(
          (a, b) =>
            b.id.localeCompare(
              a.id
            )
        );
      }


      return result;
    },
    [
      severity,
      search,
      environment,
      status,
      sort,
    ]
  );


  const allVisibleSelected = (
    visibleFindings.length > 0
    && visibleFindings.every(
      (finding) =>
        selected.has(
          finding.id
        )
    )
  );


  const activeFilterCount = [
    severity !== "All",
    environment !== "All",
    status !== "All",
  ].filter(Boolean).length;


  function toggleFinding(
    findingId: string
  ) {
    setSelected(
      (current) => {
        const next = new Set(
          current
        );


        if (next.has(findingId)) {
          next.delete(
            findingId
          );
        } else {
          next.add(
            findingId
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


        if (allVisibleSelected) {
          visibleFindings.forEach(
            (finding) => {
              next.delete(
                finding.id
              );
            }
          );
        } else {
          visibleFindings.forEach(
            (finding) => {
              next.add(
                finding.id
              );
            }
          );
        }


        return next;
      }
    );
  }


  function clearFilters() {
    setSeverity(
      "All"
    );

    setSearch("");

    setEnvironment(
      "All"
    );

    setStatus(
      "All"
    );

    setSort(
      "risk-desc"
    );
  }


  return (
    <div className="findings-page">
      <header className="findings-page-header">
        <div>
          <span className="findings-eyebrow">
            Security posture
          </span>

          <h1>
            Findings
          </h1>

          <p>
            Prioritize, investigate, assign, and remediate
            security findings across your environment.
          </p>
        </div>


        <div className="findings-header-actions">
          <button
            className="findings-saved-views"
            type="button"
          >
            <span aria-hidden="true">
              ☆
            </span>

            Saved views
          </button>


          <button
            className="findings-create-filter"
            onClick={() => {
              setFiltersOpen(
                true
              );
            }}
            type="button"
          >
            <span aria-hidden="true">
              +
            </span>

            Create filter
          </button>
        </div>
      </header>


      <section
        aria-label="Finding severity"
        className="findings-severity-tabs"
      >
        {tabs.map(
          (tab) => (
            <button
              aria-pressed={
                severity === tab.label
              }
              className={
                severity === tab.label
                  ? "is-active"
                  : ""
              }
              key={tab.label}
              onClick={() => {
                setSeverity(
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


      <section className="findings-toolbar">
        <div className="findings-search">
          <span aria-hidden="true">
            ⌕
          </span>

          <input
            aria-label="Search findings"
            onChange={(event) => {
              setSearch(
                event.target.value
              );
            }}
            placeholder="Search findings, assets, owners, sources..."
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


        <div className="findings-toolbar-actions">
          <button
            className={
              [
                "findings-filter-button",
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


          <label className="findings-sort">
            <span>
              Sort
            </span>

            <select
              aria-label="Sort findings"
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

              <option value="id-desc">
                Newest
              </option>
            </select>
          </label>


          <button
            aria-label="More finding actions"
            className="findings-more"
            type="button"
          >
            •••
          </button>
        </div>
      </section>


      {filtersOpen ? (
        <section
          aria-label="Finding filters"
          className="findings-filter-panel"
        >
          <div className="findings-filter-panel-header">
            <div>
              <strong>
                Filters
              </strong>

              <span>
                Refine the current findings view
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


          <div className="findings-filter-grid">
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
                Status
              </span>

              <select
                onChange={(event) => {
                  setStatus(
                    event.target.value
                  );
                }}
                value={status}
              >
                <option value="All">
                  All statuses
                </option>

                <option value="Open">
                  Open
                </option>

                <option value="Triaged">
                  Triaged
                </option>

                <option value="In progress">
                  In progress
                </option>

                <option value="Resolved">
                  Resolved
                </option>
              </select>
            </label>


            <label>
              <span>
                Source
              </span>

              <select disabled>
                <option>
                  All sources
                </option>
              </select>
            </label>


            <label>
              <span>
                Owner
              </span>

              <select disabled>
                <option>
                  All owners
                </option>
              </select>
            </label>
          </div>


          <div className="findings-filter-footer">
            <button
              onClick={
                clearFilters
              }
              type="button"
            >
              Clear filters
            </button>

            <button
              className="findings-apply-filter"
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
          aria-label="Bulk finding actions"
          className="findings-bulk-bar"
        >
          <div>
            <strong>
              {selected.size}
            </strong>

            <span>
              {selected.size === 1
                ? "finding selected"
                : "findings selected"}
            </span>
          </div>


          <div className="findings-bulk-actions">
            <button type="button">
              Assign
            </button>

            <button type="button">
              Change status
            </button>

            <button type="button">
              Create incident
            </button>

            <button type="button">
              Add tag
            </button>

            <button
              className="findings-bulk-more"
              type="button"
            >
              •••
            </button>
          </div>


          <button
            aria-label="Clear finding selection"
            className="findings-clear-selection"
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


      <section className="findings-table-panel">
        <div className="findings-table-meta">
          <div>
            <strong>
              {visibleFindings.length}
            </strong>

            <span>
              preview findings shown
            </span>
          </div>

          <span>
            Preview data
          </span>
        </div>


        <div className="findings-table-scroll">
          <table className="findings-table">
            <thead>
              <tr>
                <th className="findings-checkbox-cell">
                  <input
                    aria-label="Select all visible findings"
                    checked={allVisibleSelected}
                    onChange={toggleAllVisible}
                    type="checkbox"
                  />
                </th>

                <th>
                  Severity
                </th>

                <th>
                  Finding
                </th>

                <th>
                  Asset
                </th>

                <th>
                  Environment
                </th>

                <th>
                  Status
                </th>

                <th>
                  Owner
                </th>

                <th>
                  Risk
                </th>

                <th>
                  Age
                </th>

                <th>
                  <span className="findings-visually-hidden">
                    Actions
                  </span>
                </th>
              </tr>
            </thead>


            <tbody>
              {visibleFindings.map(
                (finding) => {
                  const isSelected = (
                    selected.has(
                      finding.id
                    )
                  );


                  return (
                    <tr
                      className={
                        isSelected
                          ? "is-selected"
                          : ""
                      }
                      key={finding.id}
                    >
                      <td className="findings-checkbox-cell">
                        <input
                          aria-label={`Select ${finding.id}`}
                          checked={isSelected}
                          onChange={() => {
                            toggleFinding(
                              finding.id
                            );
                          }}
                          type="checkbox"
                        />
                      </td>


                      <td>
                        <SeverityBadge
                          severity={finding.severity}
                        />
                      </td>


                      <td>
                        <Link
                          className="findings-title"
                          to={`/app/findings/${finding.id}`}
                        >
                          <strong>
                            {finding.title}
                          </strong>

                          <span>
                            {finding.id}
                            {" · "}
                            {finding.source}
                          </span>
                        </Link>
                      </td>


                      <td>
                        <div className="findings-asset">
                          <span aria-hidden="true">
                            ◇
                          </span>

                          <div>
                            <strong>
                              {finding.asset}
                            </strong>

                            <small>
                              {finding.assetType}
                            </small>
                          </div>
                        </div>
                      </td>


                      <td>
                        <EnvironmentBadge
                          environment={finding.environment}
                        />
                      </td>


                      <td>
                        <StatusBadge
                          status={finding.status}
                        />
                      </td>


                      <td>
                        <span className="findings-owner">
                          {finding.owner}
                        </span>
                      </td>


                      <td>
                        <RiskScore
                          value={finding.risk}
                        />
                      </td>


                      <td>
                        <span className="findings-age">
                          {finding.age}
                        </span>
                      </td>


                      <td>
                        <Link
                          aria-label={`Open ${finding.id}`}
                          className="findings-row-action"
                          to={`/app/findings/${finding.id}`}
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


        {visibleFindings.length === 0 ? (
          <div className="findings-empty">
            <span aria-hidden="true">
              ⌕
            </span>

            <h2>
              No findings match this view
            </h2>

            <p>
              Adjust the search or active filters to
              broaden the results.
            </p>

            <button
              onClick={clearFilters}
              type="button"
            >
              Clear filters
            </button>
          </div>
        ) : null}


        <footer className="findings-pagination">
          <div>
            <span>
              Showing
            </span>

            <strong>
              {visibleFindings.length}
            </strong>

            <span>
              preview records
            </span>
          </div>


          <div className="findings-pagination-controls">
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
              129
            </button>

            <button type="button">
              →
            </button>
          </div>
        </footer>
      </section>


      <aside className="findings-preview-notice">
        <span aria-hidden="true">
          i
        </span>

        <p>
          Findings on this page are frontend preview data.
          Production results must come from tenant-scoped APIs
          with server-side permission checks, pagination,
          filtering, and sorting.
        </p>
      </aside>
    </div>
  );
}


type SeverityBadgeProps = {
  severity: Severity;
};


function SeverityBadge({
  severity,
}: SeverityBadgeProps) {
  return (
    <span
      className={`findings-severity is-${severity.toLowerCase()}`}
    >
      <span aria-hidden="true" />

      {severity}
    </span>
  );
}


type EnvironmentBadgeProps = {
  environment: string;
};


function EnvironmentBadge({
  environment,
}: EnvironmentBadgeProps) {
  const normalized = (
    environment
      .toLowerCase()
      .replace(
        /\s+/g,
        "-"
      )
  );


  return (
    <span
      className={`findings-environment is-${normalized}`}
    >
      <span aria-hidden="true" />

      {environment}
    </span>
  );
}


type StatusBadgeProps = {
  status: FindingStatus;
};


function StatusBadge({
  status,
}: StatusBadgeProps) {
  const normalized = (
    status
      .toLowerCase()
      .replace(
        /\s+/g,
        "-"
      )
  );


  return (
    <span
      className={`findings-status is-${normalized}`}
    >
      {status}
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
      className={`findings-risk is-${tone}`}
    >
      <strong>
        {value}
      </strong>

      <span
        aria-hidden="true"
        className="findings-risk-bar"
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
