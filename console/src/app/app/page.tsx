import {
  Link,
} from "react-router-dom";

import {
  ROUTES,
} from "@/app/routes";

import overviewStyles from "./overview.css?inline";


const postureMetrics = [
  {
    label: "Critical findings",
    value: "14",
    change: "3 fewer",
    direction: "down",
    detail: "Open across all environments",
    icon: "!",
    tone: "critical",
    to: "/preview/findings?severity=critical",
  },
  {
    label: "High findings",
    value: "68",
    change: "12 more",
    direction: "up",
    detail: "Open across all environments",
    icon: "↑",
    tone: "high",
    to: "/preview/findings?severity=high",
  },
  {
    label: "Security assets",
    value: "12,428",
    change: "+126",
    direction: "neutral",
    detail: "Discovered in the last 30 days",
    icon: "◇",
    tone: "asset",
    to: "/preview/assets",
  },
  {
    label: "Exposure score",
    value: "82",
    change: "4 lower",
    direction: "down",
    detail: "Prioritized organizational risk",
    icon: "◎",
    tone: "exposure",
    to: "/preview/findings",
  },
] as const;


export const priorityFindings = [
  {
    id: "FIND-1042",
    title: "Production database exposed publicly",
    asset: "prod-postgres-01",
    assetType: "Database",
    environment: "Production",
    severity: "Critical",
    risk: 96,
    age: "2h",
  },
  {
    id: "FIND-1038",
    title: "Administrative identity missing MFA",
    asset: "admin@acme.com",
    assetType: "Identity",
    environment: "Production",
    severity: "Critical",
    risk: 94,
    age: "4h",
  },
  {
    id: "FIND-1029",
    title: "Critical vulnerability affects 18 hosts",
    asset: "CVE-2025-4428",
    assetType: "Vulnerability",
    environment: "Production",
    severity: "High",
    risk: 89,
    age: "8h",
  },
  {
    id: "FIND-1016",
    title: "Cloud audit logging disabled",
    asset: "aws-prod-security",
    assetType: "Cloud account",
    environment: "Production",
    severity: "High",
    risk: 86,
    age: "1d",
  },
] as const;


export const openIncidents = [
  {
    id: "INC-1042",
    title: "Exposed production database",
    severity: "Critical",
    status: "Investigating",
    owner: "Alice Smith",
    age: "42m",
  },
  {
    id: "INC-1041",
    title: "Administrative credential compromise",
    severity: "Critical",
    status: "Contained",
    owner: "SOC Team",
    age: "3h",
  },
  {
    id: "INC-1038",
    title: "Malware detected on build agent",
    severity: "High",
    status: "Investigating",
    owner: "Incident Response",
    age: "1d",
  },
] as const;


const integrations = [
  {
    name: "Amazon Web Services",
    shortName: "AWS",
    status: "Healthy",
    detail: "Last synchronized 8 minutes ago",
    tone: "healthy",
  },
  {
    name: "Microsoft Azure",
    shortName: "AZ",
    status: "Healthy",
    detail: "Last synchronized 4 minutes ago",
    tone: "healthy",
  },
  {
    name: "GitHub",
    shortName: "GH",
    status: "Healthy",
    detail: "Last synchronized 2 minutes ago",
    tone: "healthy",
  },
  {
    name: "PagerDuty",
    shortName: "PD",
    status: "Degraded",
    detail: "Last successful sync 3 hours ago",
    tone: "degraded",
  },
] as const;


const recentActivity = [
  {
    action: "Finding assigned",
    description:
      "Alice Smith assigned FIND-1042 to Platform Security.",
    time: "8m",
    icon: "◎",
    tone: "blue",
  },
  {
    action: "Scan completed",
    description:
      "Production APIs completed with 3 new findings.",
    time: "21m",
    icon: "⌁",
    tone: "green",
  },
  {
    action: "Incident created",
    description:
      "Automation created INC-1042 from a critical finding.",
    time: "34m",
    icon: "!",
    tone: "red",
  },
  {
    action: "Integration synchronized",
    description:
      "Microsoft Azure imported 462 resource updates.",
    time: "1h",
    icon: "⌘",
    tone: "violet",
  },
] as const;


export default function OverviewPage() {
  return (
    <div className="overview-page">
      <style>{overviewStyles}</style>
      <header className="overview-page-header">
        <div>
          <span className="overview-page-eyebrow">
            Security posture
          </span>

          <h1>
            Good morning, Alice
          </h1>

          <p>
            Here&apos;s what needs attention across Acme
            Corporation.
          </p>
        </div>


        <div className="overview-header-actions">
          <div className="overview-last-updated">
            <span aria-hidden="true" />

            <div>
              <small>
                Last updated
              </small>

              <strong>
                Just now
              </strong>
            </div>
          </div>


          <Link
            className="overview-primary-action"
            to="/preview/findings"
          >
            Review findings

            <span aria-hidden="true">
              →
            </span>
          </Link>
        </div>
      </header>


      <section
        aria-label="Security posture metrics"
        className="overview-metrics"
      >
        {postureMetrics.map(
          (metric) => (
            <MetricCard
              key={metric.label}
              {...metric}
            />
          )
        )}
      </section>


      <section className="overview-top-grid">
        <article className="overview-panel overview-exposure-panel">
          <PanelHeader
            description="Overall organizational risk"
            title="Exposure trend"
          >
            <button
              className="overview-period-selector"
              type="button"
            >
              Last 30 days

              <span aria-hidden="true">
                ▾
              </span>
            </button>
          </PanelHeader>


          <div className="overview-exposure-summary">
            <div>
              <strong>
                82
              </strong>

              <span>
                Exposure score
              </span>
            </div>

            <div className="overview-exposure-change">
              <strong>
                ↓ 4
              </strong>

              <span>
                from previous period
              </span>
            </div>
          </div>


          <div
            aria-label="Exposure score decreased over the last 30 days"
            className="overview-exposure-chart"
            role="img"
          >
            <svg
              preserveAspectRatio="none"
              viewBox="0 0 760 250"
            >
              <defs>
                <linearGradient
                  id="overviewExposureFill"
                  x1="0"
                  x2="0"
                  y1="0"
                  y2="1"
                >
                  <stop
                    offset="0%"
                    stopColor="#5775eb"
                    stopOpacity="0.22"
                  />

                  <stop
                    offset="100%"
                    stopColor="#5775eb"
                    stopOpacity="0"
                  />
                </linearGradient>
              </defs>


              <g className="overview-chart-grid">
                <line
                  x1="0"
                  x2="760"
                  y1="36"
                  y2="36"
                />

                <line
                  x1="0"
                  x2="760"
                  y1="91"
                  y2="91"
                />

                <line
                  x1="0"
                  x2="760"
                  y1="146"
                  y2="146"
                />

                <line
                  x1="0"
                  x2="760"
                  y1="201"
                  y2="201"
                />
              </g>


              <path
                className="overview-chart-fill"
                d="
                  M0,178
                  C45,166 78,172 117,149
                  C158,126 188,145 226,121
                  C269,94 301,127 338,108
                  C375,89 407,74 445,85
                  C486,98 515,67 552,62
                  C594,56 616,80 652,66
                  C693,50 724,42 760,47
                  L760,250
                  L0,250
                  Z
                "
              />

              <path
                className="overview-chart-line"
                d="
                  M0,178
                  C45,166 78,172 117,149
                  C158,126 188,145 226,121
                  C269,94 301,127 338,108
                  C375,89 407,74 445,85
                  C486,98 515,67 552,62
                  C594,56 616,80 652,66
                  C693,50 724,42 760,47
                "
              />

              <circle
                className="overview-chart-point"
                cx="760"
                cy="47"
                r="6"
              />
            </svg>


            <div className="overview-chart-labels">
              <span>
                May 1
              </span>

              <span>
                May 8
              </span>

              <span>
                May 15
              </span>

              <span>
                May 22
              </span>

              <span>
                Today
              </span>
            </div>
          </div>
        </article>


        <article className="overview-panel overview-environment-panel">
          <PanelHeader
            description="Current exposure distribution"
            title="Risk by environment"
          >
            <Link to="/preview/assets">
              View assets
            </Link>
          </PanelHeader>


          <div className="overview-environment-content">
            <div
              aria-label="Production represents 61 percent of current exposure"
              className="overview-risk-donut"
              role="img"
            >
              <div>
                <strong>
                  82
                </strong>

                <span>
                  Risk
                </span>
              </div>
            </div>


            <div className="overview-environment-list">
              <EnvironmentRisk
                color="critical"
                label="Production"
                value={61}
              />

              <EnvironmentRisk
                color="medium"
                label="Development"
                value={25}
              />

              <EnvironmentRisk
                color="low"
                label="Staging"
                value={14}
              />
            </div>
          </div>


          <div className="overview-environment-footer">
            <span>
              Highest-risk environment
            </span>

            <strong>
              Production
            </strong>
          </div>
        </article>
      </section>


      <section className="overview-middle-grid">
        <article className="overview-panel overview-findings-panel">
          <PanelHeader
            description="Prioritized by exposure and context"
            title="Needs your attention"
          >
            <Link to="/preview/findings">
              View all findings
            </Link>
          </PanelHeader>


          <div className="overview-findings-table-wrapper">
            <table className="overview-findings-table">
              <thead>
                <tr>
                  <th>
                    Severity
                  </th>

                  <th>
                    Finding
                  </th>

                  <th>
                    Environment
                  </th>

                  <th>
                    Risk
                  </th>

                  <th>
                    Age
                  </th>

                  <th>
                    <span className="overview-visually-hidden">
                      Open
                    </span>
                  </th>
                </tr>
              </thead>

              <tbody>
                {priorityFindings.map(
                  (finding) => (
                    <tr key={finding.id}>
                      <td>
                        <SeverityBadge
                          value={
                            finding.severity
                          }
                        />
                      </td>

                      <td>
                        <Link
                          className="overview-finding-title"
                          to={`/preview/findings/${finding.id}`}
                        >
                          <strong>
                            {finding.title}
                          </strong>

                          <span>
                            {finding.id}
                            {" · "}
                            {finding.asset}
                            {" · "}
                            {finding.assetType}
                          </span>
                        </Link>
                      </td>

                      <td>
                        <span className="overview-environment-badge">
                          <span aria-hidden="true" />

                          {finding.environment}
                        </span>
                      </td>

                      <td>
                        <strong
                          className={
                            finding.risk >= 90
                              ? "overview-risk-value is-critical"
                              : "overview-risk-value is-high"
                          }
                        >
                          {finding.risk}
                        </strong>
                      </td>

                      <td>
                        <span className="overview-age">
                          {finding.age}
                        </span>
                      </td>

                      <td>
                        <Link
                          aria-label={`Open ${finding.id}`}
                          className="overview-row-action"
                          to={`/preview/findings/${finding.id}`}
                        >
                          →
                        </Link>
                      </td>
                    </tr>
                  )
                )}
              </tbody>
            </table>
          </div>
        </article>


        <article className="overview-panel overview-remediation-panel">
          <PanelHeader
            description="Finding lifecycle progress"
            title="Remediation"
          >
            <Link to="/preview/findings">
              Details
            </Link>
          </PanelHeader>


          <div className="overview-remediation-score">
            <div>
              <strong>
                73%
              </strong>

              <span>
                Within SLA
              </span>
            </div>

            <div className="overview-remediation-change">
              <span aria-hidden="true">
                ↑
              </span>

              <strong>
                6%
              </strong>

              <small>
                this month
              </small>
            </div>
          </div>


          <div className="overview-remediation-bars">
            <ProgressBar
              label="Resolved"
              max={100}
              tone="green"
              value={62}
            />

            <ProgressBar
              label="In progress"
              max={100}
              tone="blue"
              value={23}
            />

            <ProgressBar
              label="Past SLA"
              max={100}
              tone="red"
              value={15}
            />
          </div>


          <div className="overview-remediation-footer">
            <div>
              <span>
                Resolved this month
              </span>

              <strong>
                184
              </strong>
            </div>

            <div>
              <span>
                Past SLA
              </span>

              <strong className="is-danger">
                47
              </strong>
            </div>
          </div>
        </article>
      </section>


      <section className="overview-bottom-grid">
        <article className="overview-panel overview-incidents-panel">
          <PanelHeader
            description="Active security investigations"
            title="Open incidents"
          >
            <Link to="/preview/incidents">
              View incidents
            </Link>
          </PanelHeader>


          <div className="overview-incidents-list">
            {openIncidents.map(
              (incident) => (
                <Link
                  className="overview-incident-row"
                  to={`/preview/incidents/${incident.id}`}
                  key={incident.id}
                >
                  <SeverityBadge
                    value={incident.severity}
                  />

                  <span className="overview-incident-copy">
                    <strong>
                      {incident.title}
                    </strong>

                    <small>
                      {incident.id}
                      {" · "}
                      {incident.owner}
                    </small>
                  </span>

                  <StatusBadge
                    value={incident.status}
                  />

                  <time>
                    {incident.age}
                  </time>

                  <span
                    aria-hidden="true"
                    className="overview-incident-arrow"
                  >
                    →
                  </span>
                </Link>
              )
            )}
          </div>
        </article>


        <article className="overview-panel overview-integrations-panel">
          <PanelHeader
            description="Connector synchronization"
            title="Integration health"
          >
            <Link to="/preview/integrations">
              Explore
            </Link>
          </PanelHeader>


          <div className="overview-integrations-list">
            {integrations.map(
              (integration) => (
                <div
                  className="overview-integration-row"
                  key={integration.name}
                >
                  <span className="overview-integration-logo">
                    {integration.shortName}
                  </span>

                  <div>
                    <strong>
                      {integration.name}
                    </strong>

                    <small>
                      {integration.detail}
                    </small>
                  </div>

                  <span
                    className={`overview-integration-status is-${integration.tone}`}
                  >
                    <span aria-hidden="true" />

                    {integration.status}
                  </span>
                </div>
              )
            )}
          </div>
        </article>


        <article className="overview-panel overview-activity-panel">
          <PanelHeader
            description="Latest operational changes"
            title="Recent activity"
          >
            <Link to={ROUTES.audit.events}>
              View activity
            </Link>
          </PanelHeader>


          <div className="overview-activity-list">
            {recentActivity.map(
              (item) => (
                <div
                  className="overview-activity-row"
                  key={`${item.action}-${item.time}`}
                >
                  <span
                    aria-hidden="true"
                    className={`overview-activity-icon is-${item.tone}`}
                  >
                    {item.icon}
                  </span>

                  <div>
                    <strong>
                      {item.action}
                    </strong>

                    <p>
                      {item.description}
                    </p>
                  </div>

                  <time>
                    {item.time}
                  </time>
                </div>
              )
            )}
          </div>
        </article>
      </section>


      <aside className="overview-preview-notice">
        <span aria-hidden="true">
          i
        </span>

        <p>
          This dashboard currently uses preview data. Once
          connected, every metric and resource must be loaded
          through the authenticated tenant context and checked
          against the current principal&apos;s permissions.
        </p>
      </aside>
    </div>
  );
}


type MetricCardProps = {
  label: string;
  value: string;
  change: string;
  direction: "up" | "down" | "neutral";
  detail: string;
  icon: string;
  tone: "critical" | "high" | "asset" | "exposure";
  to: string;
};


function MetricCard({
  label,
  value,
  change,
  direction,
  detail,
  icon,
  tone,
  to,
}: MetricCardProps) {
  return (
    <Link
      className={`overview-metric-card is-${tone}`}
      to={to}
    >
      <div className="overview-metric-header">
        <span>
          {label}
        </span>

        <span
          aria-hidden="true"
          className="overview-metric-icon"
        >
          {icon}
        </span>
      </div>


      <div className="overview-metric-value">
        <strong>
          {value}
        </strong>

        <span
          className={`is-${direction}`}
        >
          {change}
        </span>
      </div>


      <div className="overview-metric-footer">
        <small>
          {detail}
        </small>

        <span aria-hidden="true">
          →
        </span>
      </div>
    </Link>
  );
}


type PanelHeaderProps = {
  title: string;
  description: string;
  children?: React.ReactNode;
};


function PanelHeader({
  title,
  description,
  children,
}: PanelHeaderProps) {
  return (
    <header className="overview-panel-header">
      <div>
        <h2>
          {title}
        </h2>

        <p>
          {description}
        </p>
      </div>

      {children ? (
        <div className="overview-panel-header-action">
          {children}
        </div>
      ) : null}
    </header>
  );
}


type EnvironmentRiskProps = {
  label: string;
  value: number;
  color: "critical" | "medium" | "low";
};


function EnvironmentRisk({
  label,
  value,
  color,
}: EnvironmentRiskProps) {
  return (
    <div className="overview-environment-row">
      <div>
        <span
          aria-hidden="true"
          className={`overview-environment-indicator is-${color}`}
        />

        <span>
          {label}
        </span>
      </div>

      <strong>
        {value}%
      </strong>
    </div>
  );
}


type SeverityBadgeProps = {
  value: string;
};


function SeverityBadge({
  value,
}: SeverityBadgeProps) {
  return (
    <span
      className={`overview-severity-badge is-${value.toLowerCase()}`}
    >
      <span aria-hidden="true" />

      {value}
    </span>
  );
}


type StatusBadgeProps = {
  value: string;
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
      className={`overview-status-badge is-${normalized}`}
    >
      {value}
    </span>
  );
}


type ProgressBarProps = {
  label: string;
  value: number;
  max: number;
  tone: "green" | "blue" | "red";
};


function ProgressBar({
  label,
  value,
  max,
  tone,
}: ProgressBarProps) {
  const width = Math.min(
    100,
    Math.max(
      0,
      (
        value / max
      ) * 100
    )
  );


  return (
    <div className="overview-progress-item">
      <div>
        <span>
          {label}
        </span>

        <strong>
          {value}%
        </strong>
      </div>

      <div className="overview-progress-track">
        <span
          className={`is-${tone}`}
          style={{
            width: `${width}%`,
          }}
        />
      </div>
    </div>
  );
}
