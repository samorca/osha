const navigationItems = [
  {
    label: "Overview",
    icon: "◫",
    active: true,
  },
  {
    label: "Findings",
    icon: "◎",
    active: false,
  },
  {
    label: "Assets",
    icon: "◇",
    active: false,
  },
  {
    label: "Vulnerabilities",
    icon: "△",
    active: false,
  },
  {
    label: "Scans",
    icon: "⌁",
    active: false,
  },
  {
    label: "Incidents",
    icon: "!",
    active: false,
  },
] as const;


const secondaryNavigationItems = [
  {
    label: "Compliance",
    icon: "✓",
  },
  {
    label: "Reports",
    icon: "▤",
  },
  {
    label: "Integrations",
    icon: "⌘",
  },
  {
    label: "Automation",
    icon: "↯",
  },
] as const;


const metrics = [
  {
    label: "Critical",
    value: "14",
    change: "↓ 3",
    changeLabel: "from previous period",
    tone: "critical",
  },
  {
    label: "High",
    value: "68",
    change: "↑ 12",
    changeLabel: "from previous period",
    tone: "high",
  },
  {
    label: "Assets",
    value: "12.4k",
    change: "+126",
    changeLabel: "discovered",
    tone: "neutral",
  },
  {
    label: "Exposure",
    value: "82",
    change: "↓ 4",
    changeLabel: "risk score",
    tone: "exposure",
  },
] as const;


const findings = [
  {
    severity: "Critical",
    title: "Production database exposed publicly",
    asset: "prod-db-01",
    age: "2h",
  },
  {
    severity: "Critical",
    title: "Administrative identity missing MFA",
    asset: "admin@acme",
    age: "4h",
  },
  {
    severity: "High",
    title: "Critical vulnerability affects 18 hosts",
    asset: "Production",
    age: "8h",
  },
  {
    severity: "High",
    title: "Cloud integration synchronization failed",
    asset: "AWS Production",
    age: "1d",
  },
] as const;


const environments = [
  {
    name: "Production",
    risk: 61,
    tone: "critical",
  },
  {
    name: "Development",
    risk: 25,
    tone: "medium",
  },
  {
    name: "Staging",
    risk: 14,
    tone: "low",
  },
] as const;


export function PlatformPreview() {
  return (
    <section
      aria-labelledby="platform-preview-title"
      className="platform-preview-section"
      id="platform"
    >
      <div className="platform-preview-intro">
        <span className="platform-preview-kicker">
          One security workspace
        </span>

        <h2 id="platform-preview-title">
          Understand what needs
          <span> your attention.</span>
        </h2>

        <p>
          Connect security posture, assets, findings,
          vulnerabilities, and incidents in one operational
          view.
        </p>
      </div>


      <div className="platform-preview-frame">
        <div
          aria-hidden="true"
          className="platform-preview-frame-glow"
        />


        <div className="platform-preview-window">
          <div className="platform-preview-topbar">
            <div className="platform-preview-product">
              <span className="platform-preview-logo">
                O
              </span>

              <strong>
                OSHA
              </strong>
            </div>


            <div className="platform-preview-search">
              <span
                aria-hidden="true"
                className="platform-preview-search-icon"
              >
                ⌕
              </span>

              <span>
                Search OSHA...
              </span>

              <kbd>
                ⌘K
              </kbd>
            </div>


            <div className="platform-preview-topbar-actions">
              <button
                aria-label="Preview notifications"
                className="platform-preview-icon-button"
                type="button"
              >
                <span aria-hidden="true">
                  ◌
                </span>

                <span
                  aria-hidden="true"
                  className="platform-preview-notification-dot"
                />
              </button>

              <div className="platform-preview-user">
                <span className="platform-preview-avatar">
                  AS
                </span>

                <div>
                  <strong>
                    Alice
                  </strong>

                  <span>
                    Acme Corp
                  </span>
                </div>
              </div>
            </div>
          </div>


          <div className="platform-preview-app">
            <aside className="platform-preview-sidebar">
              <nav
                aria-label="Dashboard preview navigation"
                className="platform-preview-nav"
              >
                <span className="platform-preview-nav-label">
                  Workspace
                </span>

                {navigationItems.map(
                  ({
                    label,
                    icon,
                    active,
                  }) => (
                    <div
                      className={
                        [
                          "platform-preview-nav-item",
                          active
                            ? "is-active"
                            : "",
                        ]
                          .filter(Boolean)
                          .join(" ")
                      }
                      key={label}
                    >
                      <span
                        aria-hidden="true"
                        className="platform-preview-nav-icon"
                      >
                        {icon}
                      </span>

                      <span>
                        {label}
                      </span>

                      {label === "Findings" ? (
                        <span className="platform-preview-nav-count">
                          82
                        </span>
                      ) : null}
                    </div>
                  )
                )}


                <div className="platform-preview-nav-divider" />

                <span className="platform-preview-nav-label">
                  Operations
                </span>

                {secondaryNavigationItems.map(
                  ({
                    label,
                    icon,
                  }) => (
                    <div
                      className="platform-preview-nav-item"
                      key={label}
                    >
                      <span
                        aria-hidden="true"
                        className="platform-preview-nav-icon"
                      >
                        {icon}
                      </span>

                      <span>
                        {label}
                      </span>
                    </div>
                  )
                )}
              </nav>


              <div className="platform-preview-sidebar-footer">
                <div className="platform-preview-health">
                  <span
                    aria-hidden="true"
                  />

                  <div>
                    <strong>
                      Platform healthy
                    </strong>

                    <small>
                      All systems operational
                    </small>
                  </div>
                </div>
              </div>
            </aside>


            <div className="platform-preview-content">
              <header className="platform-preview-page-header">
                <div>
                  <span>
                    Security posture
                  </span>

                  <h3>
                    Overview
                  </h3>

                  <p>
                    Here&apos;s what needs attention across
                    Acme.
                  </p>
                </div>


                <div className="platform-preview-environment">
                  <span
                    aria-hidden="true"
                    className="platform-preview-environment-dot"
                  />

                  Production

                  <span
                    aria-hidden="true"
                  >
                    ▾
                  </span>
                </div>
              </header>


              <div className="platform-preview-metrics">
                {metrics.map(
                  (metric) => (
                    <MetricCard
                      key={metric.label}
                      {...metric}
                    />
                  )
                )}
              </div>


              <div className="platform-preview-dashboard-grid">
                <section className="platform-preview-panel platform-preview-exposure">
                  <div className="platform-preview-panel-header">
                    <div>
                      <strong>
                        Exposure trend
                      </strong>

                      <span>
                        Overall risk posture
                      </span>
                    </div>

                    <button type="button">
                      30 days
                      <span aria-hidden="true">
                        ▾
                      </span>
                    </button>
                  </div>


                  <div className="platform-preview-chart-value">
                    <strong>
                      82
                    </strong>

                    <span>
                      -4 from previous period
                    </span>
                  </div>


                  <div
                    aria-label="Exposure trend decreases before rising slightly"
                    className="platform-preview-chart"
                    role="img"
                  >
                    <svg
                      preserveAspectRatio="none"
                      viewBox="0 0 700 190"
                    >
                      <defs>
                        <linearGradient
                          id="oshaExposureFill"
                          x1="0"
                          x2="0"
                          y1="0"
                          y2="1"
                        >
                          <stop
                            offset="0%"
                            stopColor="#617eff"
                            stopOpacity="0.27"
                          />

                          <stop
                            offset="100%"
                            stopColor="#617eff"
                            stopOpacity="0"
                          />
                        </linearGradient>
                      </defs>

                      <g className="platform-preview-chart-grid">
                        <line
                          x1="0"
                          x2="700"
                          y1="35"
                          y2="35"
                        />
                        <line
                          x1="0"
                          x2="700"
                          y1="80"
                          y2="80"
                        />
                        <line
                          x1="0"
                          x2="700"
                          y1="125"
                          y2="125"
                        />
                        <line
                          x1="0"
                          x2="700"
                          y1="170"
                          y2="170"
                        />
                      </g>

                      <path
                        className="platform-preview-chart-fill"
                        d="
                          M0,145
                          C45,136 74,142 112,124
                          C150,106 180,117 215,99
                          C252,80 284,100 318,88
                          C352,74 377,60 410,67
                          C454,77 479,52 520,48
                          C558,44 580,67 615,52
                          C650,38 670,33 700,39
                          L700,190
                          L0,190
                          Z
                        "
                      />

                      <path
                        className="platform-preview-chart-line"
                        d="
                          M0,145
                          C45,136 74,142 112,124
                          C150,106 180,117 215,99
                          C252,80 284,100 318,88
                          C352,74 377,60 410,67
                          C454,77 479,52 520,48
                          C558,44 580,67 615,52
                          C650,38 670,33 700,39
                        "
                      />

                      <circle
                        className="platform-preview-chart-point"
                        cx="700"
                        cy="39"
                        r="5"
                      />
                    </svg>


                    <div className="platform-preview-chart-labels">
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
                </section>


                <section className="platform-preview-panel platform-preview-environments">
                  <div className="platform-preview-panel-header">
                    <div>
                      <strong>
                        Risk by environment
                      </strong>

                      <span>
                        Current exposure
                      </span>
                    </div>

                    <span className="platform-preview-panel-action">
                      View assets
                    </span>
                  </div>


                  <div className="platform-preview-environment-chart">
                    <div
                      aria-label="Production represents 61 percent of current exposure"
                      className="platform-preview-donut"
                      role="img"
                    >
                      <div className="platform-preview-donut-center">
                        <strong>
                          82
                        </strong>

                        <span>
                          Risk
                        </span>
                      </div>
                    </div>


                    <div className="platform-preview-environment-list">
                      {environments.map(
                        (
                          environment
                        ) => (
                          <div
                            className="platform-preview-environment-row"
                            key={
                              environment.name
                            }
                          >
                            <div>
                              <span
                                className={`platform-preview-environment-indicator ${environment.tone}`}
                              />

                              <span>
                                {
                                  environment.name
                                }
                              </span>
                            </div>

                            <strong>
                              {
                                environment.risk
                              }
                              %
                            </strong>
                          </div>
                        )
                      )}
                    </div>
                  </div>
                </section>


                <section className="platform-preview-panel platform-preview-findings">
                  <div className="platform-preview-panel-header">
                    <div>
                      <strong>
                        Needs your attention
                      </strong>

                      <span>
                        Prioritized findings
                      </span>
                    </div>

                    <span className="platform-preview-panel-action">
                      View all findings
                    </span>
                  </div>


                  <div className="platform-preview-findings-list">
                    {findings.map(
                      (
                        finding
                      ) => (
                        <FindingRow
                          key={
                            finding.title
                          }
                          {...finding}
                        />
                      )
                    )}
                  </div>
                </section>


                <section className="platform-preview-panel platform-preview-activity">
                  <div className="platform-preview-panel-header">
                    <div>
                      <strong>
                        Recent activity
                      </strong>

                      <span>
                        Security operations
                      </span>
                    </div>

                    <span className="platform-preview-panel-action">
                      View activity
                    </span>
                  </div>


                  <div className="platform-preview-activity-list">
                    <ActivityRow
                      action="Finding assigned"
                      detail="FIND-1042 · Platform Security"
                      time="8m"
                    />

                    <ActivityRow
                      action="Scan completed"
                      detail="Production APIs · 3 new findings"
                      time="21m"
                    />

                    <ActivityRow
                      action="Incident created"
                      detail="INC-1042 · Critical exposure"
                      time="34m"
                    />
                  </div>
                </section>
              </div>
            </div>
          </div>
        </div>
      </div>


      <div className="platform-preview-sources">
        <span>
          Bring your environment into one operating
          view
        </span>

        <div>
          <span>
            Cloud
          </span>

          <span>
            Applications
          </span>

          <span>
            Identity
          </span>

          <span>
            Infrastructure
          </span>

          <span>
            Source Control
          </span>

          <span>
            Security Tools
          </span>
        </div>
      </div>
    </section>
  );
}


type MetricCardProps = {
  label: string;
  value: string;
  change: string;
  changeLabel: string;
  tone:
    | "critical"
    | "high"
    | "neutral"
    | "exposure";
};


function MetricCard({
  label,
  value,
  change,
  changeLabel,
  tone,
}: MetricCardProps) {
  return (
    <article
      className={`platform-preview-metric platform-preview-metric-${tone}`}
    >
      <div className="platform-preview-metric-header">
        <span>
          {label}
        </span>

        <span
          aria-hidden="true"
          className="platform-preview-metric-icon"
        >
          {tone === "critical"
            ? "!"
            : tone === "high"
              ? "↑"
              : tone === "neutral"
                ? "◇"
                : "◎"}
        </span>
      </div>

      <div className="platform-preview-metric-value">
        <strong>
          {value}
        </strong>

        <span>
          {change}
        </span>
      </div>

      <small>
        {changeLabel}
      </small>
    </article>
  );
}


type FindingRowProps = {
  severity: "Critical" | "High";
  title: string;
  asset: string;
  age: string;
};


function FindingRow({
  severity,
  title,
  asset,
  age,
}: FindingRowProps) {
  return (
    <div className="platform-preview-finding-row">
      <span
        className={`platform-preview-severity platform-preview-severity-${severity.toLowerCase()}`}
      >
        {severity}
      </span>

      <div className="platform-preview-finding-copy">
        <strong>
          {title}
        </strong>

        <span>
          {asset}
        </span>
      </div>

      <span className="platform-preview-finding-age">
        {age}
      </span>

      <span
        aria-hidden="true"
        className="platform-preview-finding-arrow"
      >
        ›
      </span>
    </div>
  );
}


type ActivityRowProps = {
  action: string;
  detail: string;
  time: string;
};


function ActivityRow({
  action,
  detail,
  time,
}: ActivityRowProps) {
  return (
    <div className="platform-preview-activity-row">
      <span
        aria-hidden="true"
        className="platform-preview-activity-marker"
      />

      <div>
        <strong>
          {action}
        </strong>

        <span>
          {detail}
        </span>
      </div>

      <time>
        {time}
      </time>
    </div>
  );
}
