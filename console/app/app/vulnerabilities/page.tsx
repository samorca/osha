"use client";

import Link from "../../../components/landing/Link";

import {
  useMemo,
  useState,
} from "react";

import "./vulnerabilities.css";


type Severity =
  | "Critical"
  | "High"
  | "Medium"
  | "Low";


type RemediationStatus =
  | "Open"
  | "In progress"
  | "Accepted"
  | "Resolved";


type Vulnerability = {
  id: string;
  title: string;
  severity: Severity;
  cvss: number;
  risk: number;
  affectedAssets: number;
  productionAssets: number;
  internetExposed: number;
  knownExploited: boolean;
  exploitAvailable: boolean;
  status: RemediationStatus;
  owner: string;
  age: string;
  fix: string;
};


type SeverityFilter =
  | "All"
  | Severity;


export const vulnerabilities: Vulnerability[] = [
  {
    id: "CVE-2025-4428",
    title: "Database extension privilege escalation",
    severity: "Critical",
    cvss: 9.8,
    risk: 98,
    affectedAssets: 18,
    productionAssets: 12,
    internetExposed: 4,
    knownExploited: true,
    exploitAvailable: true,
    status: "Open",
    owner: "Platform Security",
    age: "6h",
    fix: "Upgrade available",
  },
  {
    id: "CVE-2025-3184",
    title: "Remote code execution in application runtime",
    severity: "Critical",
    cvss: 9.8,
    risk: 96,
    affectedAssets: 31,
    productionAssets: 24,
    internetExposed: 9,
    knownExploited: true,
    exploitAvailable: true,
    status: "In progress",
    owner: "Application Security",
    age: "11h",
    fix: "Upgrade available",
  },
  {
    id: "CVE-2025-2917",
    title: "Authentication bypass in API gateway",
    severity: "Critical",
    cvss: 9.1,
    risk: 94,
    affectedAssets: 7,
    productionAssets: 7,
    internetExposed: 7,
    knownExploited: false,
    exploitAvailable: true,
    status: "Open",
    owner: "Platform Engineering",
    age: "1d",
    fix: "Patch available",
  },
  {
    id: "CVE-2025-2145",
    title: "Container runtime privilege escalation",
    severity: "High",
    cvss: 8.8,
    risk: 89,
    affectedAssets: 42,
    productionAssets: 29,
    internetExposed: 0,
    knownExploited: true,
    exploitAvailable: true,
    status: "In progress",
    owner: "Cloud Security",
    age: "1d",
    fix: "Upgrade available",
  },
  {
    id: "CVE-2025-1842",
    title: "Request smuggling in reverse proxy",
    severity: "High",
    cvss: 8.2,
    risk: 87,
    affectedAssets: 14,
    productionAssets: 11,
    internetExposed: 8,
    knownExploited: false,
    exploitAvailable: true,
    status: "Open",
    owner: "Application Security",
    age: "2d",
    fix: "Patch available",
  },
  {
    id: "CVE-2024-9821",
    title: "Information disclosure in monitoring agent",
    severity: "Medium",
    cvss: 6.4,
    risk: 61,
    affectedAssets: 137,
    productionAssets: 81,
    internetExposed: 0,
    knownExploited: false,
    exploitAvailable: false,
    status: "Open",
    owner: "Infrastructure",
    age: "8d",
    fix: "Upgrade available",
  },
  {
    id: "CVE-2024-8421",
    title: "Improper certificate validation in client library",
    severity: "Medium",
    cvss: 5.9,
    risk: 55,
    affectedAssets: 64,
    productionAssets: 31,
    internetExposed: 0,
    knownExploited: false,
    exploitAvailable: false,
    status: "Accepted",
    owner: "Application Security",
    age: "14d",
    fix: "Upgrade available",
  },
  {
    id: "CVE-2024-7318",
    title: "Local information exposure in developer tooling",
    severity: "Low",
    cvss: 3.7,
    risk: 28,
    affectedAssets: 86,
    productionAssets: 0,
    internetExposed: 0,
    knownExploited: false,
    exploitAvailable: false,
    status: "Open",
    owner: "Developer Platform",
    age: "21d",
    fix: "No immediate fix",
  },
];


const severityTabs: Array<{
  label: SeverityFilter;
  count: number;
}> = [
  {
    label: "All",
    count: 8942,
  },
  {
    label: "Critical",
    count: 147,
  },
  {
    label: "High",
    count: 1248,
  },
  {
    label: "Medium",
    count: 3821,
  },
  {
    label: "Low",
    count: 3726,
  },
];


export default function VulnerabilitiesPage() {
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
    exploitation,
    setExploitation,
  ] = useState(
    "All"
  );


  const [
    exposure,
    setExposure,
  ] = useState(
    "All"
  );


  const [
    status,
    setStatus,
  ] = useState(
    "All"
  );


  const [
    sort,
    setSort,
  ] = useState(
    "risk-desc"
  );


  const [
    filtersOpen,
    setFiltersOpen,
  ] = useState(
    false
  );


  const [
    selected,
    setSelected,
  ] = useState<Set<string>>(
    new Set()
  );


  const visibleVulnerabilities = useMemo(
    () => {
      const normalizedSearch = (
        search
          .trim()
          .toLowerCase()
      );


      let result = (
        vulnerabilities.filter(
          (vulnerability) => {
            const matchesSeverity = (
              severity === "All"
              || vulnerability.severity
              === severity
            );


            const matchesSearch = (
              !normalizedSearch
              || [
                vulnerability.id,
                vulnerability.title,
                vulnerability.owner,
                vulnerability.fix,
              ]
                .join(" ")
                .toLowerCase()
                .includes(
                  normalizedSearch
                )
            );


            const matchesExploitation = (
              exploitation === "All"
              || (
                exploitation
                === "Known exploited"
                && vulnerability.knownExploited
              )
              || (
                exploitation
                === "Exploit available"
                && vulnerability.exploitAvailable
              )
            );


            const matchesExposure = (
              exposure === "All"
              || (
                exposure
                === "Internet exposed"
                && vulnerability.internetExposed
                > 0
              )
              || (
                exposure
                === "Production"
                && vulnerability.productionAssets
                > 0
              )
            );


            const matchesStatus = (
              status === "All"
              || vulnerability.status
              === status
            );


            return (
              matchesSeverity
              && matchesSearch
              && matchesExploitation
              && matchesExposure
              && matchesStatus
            );
          }
        )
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
        sort === "cvss-desc"
      ) {
        result.sort(
          (a, b) =>
            b.cvss - a.cvss
        );
      }


      if (
        sort === "assets-desc"
      ) {
        result.sort(
          (a, b) =>
            b.affectedAssets
            - a.affectedAssets
        );
      }


      if (
        sort === "id"
      ) {
        result.sort(
          (a, b) =>
            a.id.localeCompare(
              b.id
            )
        );
      }


      return result;
    },
    [
      severity,
      search,
      exploitation,
      exposure,
      status,
      sort,
    ]
  );


  const allVisibleSelected = (
    visibleVulnerabilities.length
    > 0
    && visibleVulnerabilities.every(
      (vulnerability) =>
        selected.has(
          vulnerability.id
        )
    )
  );


  const activeFilterCount = [
    severity !== "All",
    exploitation !== "All",
    exposure !== "All",
    status !== "All",
  ].filter(Boolean).length;


  function toggleVulnerability(
    id: string
  ) {
    setSelected(
      (current) => {
        const next = new Set(
          current
        );


        if (
          next.has(id)
        ) {
          next.delete(
            id
          );
        } else {
          next.add(
            id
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
          visibleVulnerabilities.forEach(
            (vulnerability) => {
              next.delete(
                vulnerability.id
              );
            }
          );

        } else {
          visibleVulnerabilities.forEach(
            (vulnerability) => {
              next.add(
                vulnerability.id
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

    setExploitation(
      "All"
    );

    setExposure(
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
    <div className="vulnerabilities-page">
      <header className="vulnerabilities-page-header">
        <div>
          <span className="vulnerabilities-eyebrow">
            Vulnerability management
          </span>

          <h1>
            Vulnerabilities
          </h1>

          <p>
            Prioritize vulnerabilities using severity,
            exploitability, known exploitation, asset
            context, exposure, and remediation status.
          </p>
        </div>


        <div className="vulnerabilities-header-actions">
          <button
            className="vulnerabilities-secondary-action"
            type="button"
          >
            Export
          </button>


          <Link
            className="vulnerabilities-primary-action"
            href="/docs#scanning"
          >
            Explore scanning

            <span aria-hidden="true">
              +
            </span>
          </Link>
        </div>
      </header>


      <section
        aria-label="Vulnerability posture"
        className="vulnerabilities-summary"
      >
        <SummaryCard
          detail="CVSS critical"
          icon="!"
          label="Critical"
          tone="critical"
          value="147"
        />

        <SummaryCard
          detail="Known active exploitation"
          icon="◎"
          label="Known exploited"
          tone="critical"
          value="18"
        />

        <SummaryCard
          detail="Publicly reachable production assets"
          icon="↗"
          label="Internet exposed"
          tone="high"
          value="43"
        />

        <SummaryCard
          detail="Past remediation target"
          icon="◷"
          label="Past SLA"
          tone="amber"
          value="312"
        />
      </section>


      <section
        aria-label="Vulnerability severity"
        className="vulnerabilities-tabs"
      >
        {severityTabs.map(
          (tab) => (
            <button
              aria-pressed={
                severity
                === tab.label
              }
              className={
                severity
                === tab.label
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


      <section className="vulnerabilities-toolbar">
        <div className="vulnerabilities-search">
          <span aria-hidden="true">
            ⌕
          </span>

          <input
            aria-label="Search vulnerabilities"
            onChange={(event) => {
              setSearch(
                event.target.value
              );
            }}
            placeholder="Search CVE, vulnerability, owner, remediation..."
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


        <div className="vulnerabilities-toolbar-actions">
          <button
            className={
              [
                "vulnerabilities-filter-button",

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


          <label className="vulnerabilities-sort">
            <span>
              Sort
            </span>

            <select
              aria-label="Sort vulnerabilities"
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

              <option value="cvss-desc">
                Highest CVSS
              </option>

              <option value="assets-desc">
                Most affected assets
              </option>

              <option value="id">
                CVE identifier
              </option>
            </select>
          </label>


          <button
            aria-label="More vulnerability actions"
            className="vulnerabilities-more"
            type="button"
          >
            •••
          </button>
        </div>
      </section>


      {filtersOpen ? (
        <section
          aria-label="Vulnerability filters"
          className="vulnerabilities-filter-panel"
        >
          <div className="vulnerabilities-filter-header">
            <div>
              <strong>
                Filters
              </strong>

              <span>
                Focus the vulnerability queue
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


          <div className="vulnerabilities-filter-grid">
            <label>
              <span>
                Exploitation
              </span>

              <select
                onChange={(event) => {
                  setExploitation(
                    event.target.value
                  );
                }}
                value={
                  exploitation
                }
              >
                <option value="All">
                  All exploitation
                </option>

                <option value="Known exploited">
                  Known exploited
                </option>

                <option value="Exploit available">
                  Exploit available
                </option>
              </select>
            </label>


            <label>
              <span>
                Asset exposure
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
                  All assets
                </option>

                <option value="Internet exposed">
                  Internet exposed
                </option>

                <option value="Production">
                  Production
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

                <option value="In progress">
                  In progress
                </option>

                <option value="Accepted">
                  Accepted
                </option>

                <option value="Resolved">
                  Resolved
                </option>
              </select>
            </label>


            <label>
              <span>
                Package / product
              </span>

              <select disabled>
                <option>
                  All products
                </option>
              </select>
            </label>
          </div>


          <div className="vulnerabilities-filter-footer">
            <button
              onClick={
                clearFilters
              }
              type="button"
            >
              Clear filters
            </button>

            <button
              className="vulnerabilities-apply-filter"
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
          aria-label="Bulk vulnerability actions"
          className="vulnerabilities-bulk-bar"
        >
          <div>
            <strong>
              {selected.size}
            </strong>

            <span>
              {selected.size === 1
                ? "vulnerability selected"
                : "vulnerabilities selected"}
            </span>
          </div>


          <div className="vulnerabilities-bulk-actions">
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
              Accept risk
            </button>

            <button type="button">
              •••
            </button>
          </div>


          <button
            aria-label="Clear vulnerability selection"
            className="vulnerabilities-clear-selection"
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


      <section className="vulnerabilities-priority-banner">
        <div>
          <span
            aria-hidden="true"
            className="vulnerabilities-priority-icon"
          >
            !
          </span>

          <div>
            <strong>
              18 known-exploited vulnerabilities need attention
            </strong>

            <p>
              Focus remediation on vulnerabilities affecting
              internet-facing and production assets first.
            </p>
          </div>
        </div>


        <button
          onClick={() => {
            setExploitation(
              "Known exploited"
            );

            setSeverity(
              "All"
            );
          }}
          type="button"
        >
          Review known exploited

          <span aria-hidden="true">
            →
          </span>
        </button>
      </section>


      <section className="vulnerabilities-table-panel">
        <div className="vulnerabilities-table-meta">
          <div>
            <strong>
              {visibleVulnerabilities.length}
            </strong>

            <span>
              preview vulnerabilities shown
            </span>
          </div>

          <span>
            Preview data
          </span>
        </div>


        <div className="vulnerabilities-table-scroll">
          <table className="vulnerabilities-table">
            <thead>
              <tr>
                <th className="vulnerabilities-checkbox-cell">
                  <input
                    aria-label="Select all visible vulnerabilities"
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
                  Severity
                </th>

                <th>
                  Vulnerability
                </th>

                <th>
                  CVSS
                </th>

                <th>
                  Exploitation
                </th>

                <th>
                  Affected assets
                </th>

                <th>
                  Production
                </th>

                <th>
                  Internet exposed
                </th>

                <th>
                  Remediation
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
                  <span className="vulnerabilities-visually-hidden">
                    Open
                  </span>
                </th>
              </tr>
            </thead>


            <tbody>
              {visibleVulnerabilities.map(
                (vulnerability) => {
                  const isSelected = (
                    selected.has(
                      vulnerability.id
                    )
                  );


                  return (
                    <tr
                      className={
                        isSelected
                          ? "is-selected"
                          : ""
                      }
                      key={
                        vulnerability.id
                      }
                    >
                      <td className="vulnerabilities-checkbox-cell">
                        <input
                          aria-label={`Select ${vulnerability.id}`}
                          checked={
                            isSelected
                          }
                          onChange={() => {
                            toggleVulnerability(
                              vulnerability.id
                            );
                          }}
                          type="checkbox"
                        />
                      </td>


                      <td>
                        <SeverityBadge
                          severity={
                            vulnerability.severity
                          }
                        />
                      </td>


                      <td>
                        <Link
                          className="vulnerability-title"
                          href={`/preview/vulnerabilities/${vulnerability.id}`}
                        >
                          <strong>
                            {vulnerability.id}
                          </strong>

                          <span>
                            {vulnerability.title}
                          </span>
                        </Link>
                      </td>


                      <td>
                        <span
                          className={`vulnerability-cvss is-${vulnerability.severity.toLowerCase()}`}
                        >
                          {vulnerability.cvss.toFixed(
                            1
                          )}
                        </span>
                      </td>


                      <td>
                        <ExploitationBadges
                          exploitAvailable={
                            vulnerability.exploitAvailable
                          }
                          knownExploited={
                            vulnerability.knownExploited
                          }
                        />
                      </td>


                      <td>
                        <AssetCount
                          count={
                            vulnerability.affectedAssets
                          }
                        />
                      </td>


                      <td>
                        <span className="vulnerability-production-assets">
                          {vulnerability.productionAssets}
                        </span>
                      </td>


                      <td>
                        <InternetExposure
                          count={
                            vulnerability.internetExposed
                          }
                        />
                      </td>


                      <td>
                        <div className="vulnerability-remediation">
                          <StatusBadge
                            value={
                              vulnerability.status
                            }
                          />

                          <small>
                            {vulnerability.fix}
                          </small>
                        </div>
                      </td>


                      <td>
                        <span className="vulnerability-owner">
                          {vulnerability.owner}
                        </span>
                      </td>


                      <td>
                        <RiskScore
                          value={
                            vulnerability.risk
                          }
                        />
                      </td>


                      <td>
                        <span className="vulnerability-age">
                          {vulnerability.age}
                        </span>
                      </td>


                      <td>
                        <Link
                          aria-label={`Open ${vulnerability.id}`}
                          className="vulnerability-row-action"
                          href={`/preview/vulnerabilities/${vulnerability.id}`}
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


        {visibleVulnerabilities.length === 0 ? (
          <div className="vulnerabilities-empty">
            <span aria-hidden="true">
              △
            </span>

            <h2>
              No vulnerabilities match this view
            </h2>

            <p>
              Adjust the current search or filters to
              broaden the remediation queue.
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


        <footer className="vulnerabilities-pagination">
          <div>
            <span>
              Showing
            </span>

            <strong>
              {visibleVulnerabilities.length}
            </strong>

            <span>
              preview records
            </span>
          </div>


          <div className="vulnerabilities-pagination-controls">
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
              179
            </button>

            <button type="button">
              →
            </button>
          </div>
        </footer>
      </section>


      <aside className="vulnerabilities-preview-notice">
        <span aria-hidden="true">
          i
        </span>

        <p>
          Vulnerability records and counts on this page are
          frontend preview data. Production vulnerability
          intelligence, exploitation signals, affected assets,
          SLA state, and remediation status must come from
          validated tenant-scoped data sources.
        </p>
      </aside>
    </div>
  );
}


type SummaryCardProps = {
  label: string;
  value: string;
  detail: string;
  icon: string;
  tone:
    | "critical"
    | "high"
    | "amber";
};


function SummaryCard({
  label,
  value,
  detail,
  icon,
  tone,
}: SummaryCardProps) {
  return (
    <article
      className={`vulnerabilities-summary-card is-${tone}`}
    >
      <div>
        <span>
          {label}
        </span>

        <span
          aria-hidden="true"
          className="vulnerabilities-summary-icon"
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


type SeverityBadgeProps = {
  severity: Severity;
};


function SeverityBadge({
  severity,
}: SeverityBadgeProps) {
  return (
    <span
      className={`vulnerability-severity is-${severity.toLowerCase()}`}
    >
      <span aria-hidden="true" />

      {severity}
    </span>
  );
}


type ExploitationBadgesProps = {
  knownExploited: boolean;
  exploitAvailable: boolean;
};


function ExploitationBadges({
  knownExploited,
  exploitAvailable,
}: ExploitationBadgesProps) {
  if (
    !knownExploited
    && !exploitAvailable
  ) {
    return (
      <span className="vulnerability-no-exploit">
        No known exploit
      </span>
    );
  }


  return (
    <span className="vulnerability-exploitation">
      {knownExploited ? (
        <span className="is-known-exploited">
          Known exploited
        </span>
      ) : null}

      {exploitAvailable ? (
        <span className="is-exploit-available">
          Exploit available
        </span>
      ) : null}
    </span>
  );
}


type AssetCountProps = {
  count: number;
};


function AssetCount({
  count,
}: AssetCountProps) {
  return (
    <span className="vulnerability-asset-count">
      <strong>
        {count}
      </strong>

      <span>
        {count === 1
          ? "asset"
          : "assets"}
      </span>
    </span>
  );
}


type InternetExposureProps = {
  count: number;
};


function InternetExposure({
  count,
}: InternetExposureProps) {
  return (
    <span
      className={
        count > 0
          ? "vulnerability-internet-exposure has-exposure"
          : "vulnerability-internet-exposure"
      }
    >
      {count > 0 ? (
        <>
          <span aria-hidden="true">
            ●
          </span>

          {count}
        </>
      ) : (
        "None"
      )}
    </span>
  );
}


type StatusBadgeProps = {
  value: RemediationStatus;
};


function StatusBadge({
  value,
}: StatusBadgeProps) {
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
      className={`vulnerability-status is-${normalized}`}
    >
      {value}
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
      className={`vulnerability-risk is-${tone}`}
    >
      <strong>
        {value}
      </strong>

      <span
        aria-hidden="true"
        className="vulnerability-risk-track"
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
