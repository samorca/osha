"use client";

import Link from "../../../../components/landing/Link";

import {
  useState,
} from "react";

import "./finding-detail.css";


type FindingTab =
  | "overview"
  | "evidence"
  | "assets"
  | "activity"
  | "remediation";


type FindingStatus =
  | "Open"
  | "Triaged"
  | "In progress"
  | "Resolved";


const riskFactors = [
  {
    label: "Internet exposed",
    value: "Yes",
    tone: "critical",
    description:
      "The resource is reachable from an untrusted network boundary.",
  },
  {
    label: "Environment",
    value: "Production",
    tone: "high",
    description:
      "The affected resource belongs to the production environment.",
  },
  {
    label: "Data classification",
    value: "Restricted",
    tone: "critical",
    description:
      "The resource may contain data classified as restricted.",
  },
  {
    label: "Exploitability",
    value: "High",
    tone: "high",
    description:
      "The configuration creates an actionable exposure path.",
  },
] as const;


const evidence = [
  {
    id: "EV-01",
    title: "Public network rule detected",
    description:
      "A network access rule permits inbound connectivity from an unrestricted source range.",
    source: "Cloud posture",
    observed: "Today, 09:42",
  },
  {
    id: "EV-02",
    title: "Production resource classification",
    description:
      "The affected database is associated with the Production environment.",
    source: "Asset inventory",
    observed: "Today, 09:42",
  },
  {
    id: "EV-03",
    title: "Restricted data classification",
    description:
      "The resource is associated with a restricted-data classification in OSHA.",
    source: "Data governance",
    observed: "Today, 09:42",
  },
] as const;


const activity = [
  {
    time: "09:42",
    title: "Finding detected",
    description:
      "Cloud posture analysis identified public database exposure.",
    actor: "OSHA",
    tone: "critical",
  },
  {
    time: "09:44",
    title: "Finding prioritized",
    description:
      "Risk increased because the asset is production, internet exposed, and classified as restricted.",
    actor: "OSHA",
    tone: "high",
  },
  {
    time: "09:47",
    title: "Finding assigned",
    description:
      "Finding assigned to Platform Security.",
    actor: "Alice Smith",
    tone: "blue",
  },
  {
    time: "09:52",
    title: "Investigation started",
    description:
      "Status changed from Triaged to In progress.",
    actor: "Alice Smith",
    tone: "green",
  },
] as const;


export const relatedAssets = [
  {
    id: "ASSET-2041",
    name: "prod-postgres-01",
    type: "Database",
    environment: "Production",
    risk: 96,
  },
  {
    id: "ASSET-1031",
    name: "payments-api",
    type: "Application",
    environment: "Production",
    risk: 84,
  },
  {
    id: "ASSET-0822",
    name: "prod-vpc-main",
    type: "Network",
    environment: "Production",
    risk: 71,
  },
] as const;


export default function FindingDetailPage() {
  const [
    activeTab,
    setActiveTab,
  ] = useState<FindingTab>(
    "overview"
  );

  const [
    status,
    setStatus,
  ] = useState<FindingStatus>(
    "In progress"
  );

  const [
    assignedTo,
    setAssignedTo,
  ] = useState(
    "Platform Security"
  );

  const [
    message,
    setMessage,
  ] = useState<string | null>(
    null
  );


  function previewAction(
    action: string
  ) {
    setMessage(
      `${action} is not connected to the backend yet.`
    );
  }


  return (
    <div className="finding-detail-page">
      <nav
        aria-label="Breadcrumb"
        className="finding-detail-breadcrumb"
      >
        <Link href="/preview/findings">
          Findings
        </Link>

        <span aria-hidden="true">
          /
        </span>

        <span>
          FIND-1042
        </span>
      </nav>


      <header className="finding-detail-header">
        <div className="finding-detail-header-main">
          <div className="finding-detail-heading-meta">
            <SeverityBadge />

            <span className="finding-detail-id">
              FIND-1042
            </span>

            <span className="finding-detail-source">
              Cloud posture
            </span>
          </div>


          <h1>
            Production database exposed publicly
          </h1>


          <p>
            A production database is reachable from an
            untrusted network boundary and is associated
            with restricted data.
          </p>


          <div className="finding-detail-header-tags">
            <EnvironmentBadge />

            <span className="finding-detail-tag">
              Database
            </span>

            <span className="finding-detail-tag">
              Internet exposed
            </span>

            <span className="finding-detail-tag">
              Restricted data
            </span>
          </div>
        </div>


        <div className="finding-detail-header-actions">
          <button
            className="finding-action-secondary"
            onClick={() => {
              previewAction(
                "Assignment"
              );
            }}
            type="button"
          >
            Assign
          </button>

          <button
            className="finding-action-secondary"
            onClick={() => {
              previewAction(
                "Incident creation"
              );
            }}
            type="button"
          >
            Create incident
          </button>

          <button
            className="finding-action-primary"
            onClick={() => {
              setStatus(
                "Resolved"
              );

              previewAction(
                "Resolution"
              );
            }}
            type="button"
          >
            Resolve

            <span aria-hidden="true">
              ✓
            </span>
          </button>

          <button
            aria-label="More finding actions"
            className="finding-action-more"
            type="button"
          >
            •••
          </button>
        </div>
      </header>


      {message ? (
        <div
          aria-live="polite"
          className="finding-detail-message"
          role="status"
        >
          <span aria-hidden="true">
            i
          </span>

          <p>
            {message}
          </p>

          <button
            aria-label="Dismiss message"
            onClick={() => {
              setMessage(
                null
              );
            }}
            type="button"
          >
            ×
          </button>
        </div>
      ) : null}


      <section className="finding-detail-summary">
        <SummaryCard
          label="Risk score"
          tone="critical"
          value="96"
        />

        <SummaryCard
          label="Status"
          tone="blue"
          value={status}
        />

        <SummaryCard
          label="Assigned to"
          tone="neutral"
          value={assignedTo}
        />

        <SummaryCard
          label="First detected"
          tone="neutral"
          value="Today, 09:42"
        />

        <SummaryCard
          label="Age"
          tone="high"
          value="2 hours"
        />
      </section>


      <nav
        aria-label="Finding sections"
        className="finding-detail-tabs"
      >
        <TabButton
          activeTab={activeTab}
          label="Overview"
          tab="overview"
          onSelect={setActiveTab}
        />

        <TabButton
          activeTab={activeTab}
          count={3}
          label="Evidence"
          tab="evidence"
          onSelect={setActiveTab}
        />

        <TabButton
          activeTab={activeTab}
          count={3}
          label="Assets"
          tab="assets"
          onSelect={setActiveTab}
        />

        <TabButton
          activeTab={activeTab}
          count={4}
          label="Activity"
          tab="activity"
          onSelect={setActiveTab}
        />

        <TabButton
          activeTab={activeTab}
          label="Remediation"
          tab="remediation"
          onSelect={setActiveTab}
        />
      </nav>


      {activeTab === "overview" ? (
        <OverviewTab
          assignedTo={assignedTo}
          setAssignedTo={setAssignedTo}
          setStatus={setStatus}
          status={status}
        />
      ) : null}


      {activeTab === "evidence" ? (
        <EvidenceTab />
      ) : null}


      {activeTab === "assets" ? (
        <AssetsTab />
      ) : null}


      {activeTab === "activity" ? (
        <ActivityTab />
      ) : null}


      {activeTab === "remediation" ? (
        <RemediationTab
          previewAction={previewAction}
        />
      ) : null}


      <aside className="finding-detail-preview-notice">
        <span aria-hidden="true">
          i
        </span>

        <p>
          This finding is frontend preview data. Production
          finding details, evidence, authorization, ownership,
          and remediation state must come from tenant-scoped
          APIs using the authenticated principal.
        </p>
      </aside>
    </div>
  );
}


type OverviewTabProps = {
  status: FindingStatus;
  setStatus: (
    value: FindingStatus
  ) => void;
  assignedTo: string;
  setAssignedTo: (
    value: string
  ) => void;
};


function OverviewTab({
  status,
  setStatus,
  assignedTo,
  setAssignedTo,
}: OverviewTabProps) {
  return (
    <div className="finding-overview-grid">
      <div className="finding-overview-main">
        <section className="finding-detail-panel">
          <PanelHeader
            description="Why this finding matters"
            title="Risk context"
          />

          <div className="finding-risk-context">
            <p>
              This finding combines multiple risk factors
              that increase remediation priority. The
              database belongs to the production
              environment, is reachable from an untrusted
              network boundary, and is associated with
              restricted data.
            </p>


            <div className="finding-risk-score-block">
              <div>
                <span>
                  Prioritized risk
                </span>

                <strong>
                  96
                </strong>
              </div>

              <div className="finding-risk-scale">
                <span />
              </div>

              <small>
                Critical priority
              </small>
            </div>


            <div className="finding-risk-factor-grid">
              {riskFactors.map(
                (factor) => (
                  <RiskFactor
                    key={factor.label}
                    {...factor}
                  />
                )
              )}
            </div>
          </div>
        </section>


        <section className="finding-detail-panel">
          <PanelHeader
            description="Primary resource associated with this finding"
            title="Affected asset"
          />

          <div className="finding-primary-asset">
            <div className="finding-primary-asset-header">
              <div className="finding-asset-icon">
                DB
              </div>

              <div>
                <Link href="/preview/assets/ASSET-2041">
                  prod-postgres-01
                </Link>

                <span>
                  PostgreSQL Database
                </span>
              </div>

              <EnvironmentBadge />
            </div>


            <div className="finding-asset-properties">
              <Property
                label="Provider"
                value="AWS"
              />

              <Property
                label="Region"
                value="us-east-1"
              />

              <Property
                label="Environment"
                value="Production"
              />

              <Property
                label="Owner"
                value="Platform Engineering"
              />

              <Property
                label="Data"
                value="Restricted"
              />

              <Property
                label="Asset risk"
                value="96 / 100"
              />
            </div>


            <div className="finding-asset-path">
              <span>
                Exposure path
              </span>

              <div>
                <PathNode
                  label="Internet"
                  tone="critical"
                />

                <PathConnector />

                <PathNode
                  label="Network rule"
                  tone="high"
                />

                <PathConnector />

                <PathNode
                  label="prod-postgres-01"
                  tone="blue"
                />

                <PathConnector />

                <PathNode
                  label="Restricted data"
                  tone="critical"
                />
              </div>
            </div>
          </div>
        </section>


        <section className="finding-detail-panel">
          <PanelHeader
            description="Latest observations supporting the finding"
            title="Evidence"
          >
            <button
              className="finding-text-action"
              type="button"
            >
              View all evidence
            </button>
          </PanelHeader>


          <div className="finding-evidence-preview">
            {evidence.slice(
              0,
              2
            ).map(
              (item) => (
                <EvidenceRow
                  key={item.id}
                  {...item}
                />
              )
            )}
          </div>
        </section>
      </div>


      <aside className="finding-overview-sidebar">
        <section className="finding-detail-panel">
          <PanelHeader
            description="Ownership and workflow"
            title="Finding management"
          />

          <div className="finding-management-form">
            <label>
              <span>
                Status
              </span>

              <select
                onChange={(event) => {
                  setStatus(
                    event.target.value as FindingStatus
                  );
                }}
                value={status}
              >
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
                Assigned to
              </span>

              <select
                onChange={(event) => {
                  setAssignedTo(
                    event.target.value
                  );
                }}
                value={assignedTo}
              >
                <option>
                  Platform Security
                </option>

                <option>
                  Cloud Security
                </option>

                <option>
                  Application Security
                </option>

                <option>
                  Alice Smith
                </option>
              </select>
            </label>


            <label>
              <span>
                Priority
              </span>

              <select defaultValue="Critical">
                <option>
                  Critical
                </option>

                <option>
                  High
                </option>

                <option>
                  Medium
                </option>

                <option>
                  Low
                </option>
              </select>
            </label>


            <div className="finding-management-meta">
              <Property
                label="Created"
                value="Today, 09:42"
              />

              <Property
                label="Updated"
                value="8 minutes ago"
              />

              <Property
                label="Source"
                value="Cloud posture"
              />

              <Property
                label="Finding ID"
                value="FIND-1042"
              />
            </div>
          </div>
        </section>


        <section className="finding-detail-panel">
          <PanelHeader
            description="Connected investigation"
            title="Incident"
          />

          <div className="finding-related-incident">
            <div>
              <span className="finding-incident-severity">
                Critical
              </span>

              <span className="finding-incident-status">
                Investigating
              </span>
            </div>

            <Link href="/preview/incidents/INC-1042">
              Exposed production database
            </Link>

            <p>
              INC-1042 · Assigned to Alice Smith
            </p>

            <Link
              className="finding-related-open"
              href="/preview/incidents/INC-1042"
            >
              Open incident

              <span aria-hidden="true">
                →
              </span>
            </Link>
          </div>
        </section>


        <section className="finding-detail-panel">
          <PanelHeader
            description="Operational timing"
            title="Remediation SLA"
          />

          <div className="finding-sla">
            <div className="finding-sla-header">
              <div>
                <strong>
                  22h 14m
                </strong>

                <span>
                  remaining
                </span>
              </div>

              <span>
                8% used
              </span>
            </div>

            <div className="finding-sla-track">
              <span />
            </div>

            <p>
              Critical findings should be remediated
              within the configured organizational SLA.
            </p>
          </div>
        </section>
      </aside>
    </div>
  );
}


function EvidenceTab() {
  return (
    <section className="finding-detail-panel finding-tab-panel">
      <PanelHeader
        description="Observations and context supporting this finding"
        title="Finding evidence"
      >
        <button
          className="finding-text-action"
          type="button"
        >
          Export evidence
        </button>
      </PanelHeader>


      <div className="finding-evidence-list">
        {evidence.map(
          (item) => (
            <EvidenceRow
              key={item.id}
              {...item}
            />
          )
        )}
      </div>
    </section>
  );
}


function AssetsTab() {
  return (
    <section className="finding-detail-panel finding-tab-panel">
      <PanelHeader
        description="Resources related to this finding"
        title="Affected and related assets"
      />


      <div className="finding-related-assets">
        {relatedAssets.map(
          (asset) => (
            <Link
              className="finding-related-asset"
              href={`/preview/assets/${asset.id}`}
              key={asset.id}
            >
              <div className="finding-related-asset-icon">
                ◇
              </div>

              <div>
                <strong>
                  {asset.name}
                </strong>

                <span>
                  {asset.id}
                  {" · "}
                  {asset.type}
                </span>
              </div>

              <span className="finding-related-environment">
                {asset.environment}
              </span>

              <span
                className={
                  asset.risk >= 90
                    ? "finding-related-risk is-critical"
                    : asset.risk >= 75
                      ? "finding-related-risk is-high"
                      : "finding-related-risk"
                }
              >
                {asset.risk}
              </span>

              <span aria-hidden="true">
                →
              </span>
            </Link>
          )
        )}
      </div>
    </section>
  );
}


function ActivityTab() {
  return (
    <section className="finding-detail-panel finding-tab-panel">
      <PanelHeader
        description="Finding lifecycle and analyst activity"
        title="Activity timeline"
      />


      <div className="finding-activity-timeline">
        {activity.map(
          (
            item,
            index
          ) => (
            <div
              className="finding-activity-event"
              key={`${item.time}-${item.title}`}
            >
              <div className="finding-activity-time">
                {item.time}
              </div>

              <div className="finding-activity-marker">
                <span
                  className={`is-${item.tone}`}
                />

                {index
                < activity.length - 1 ? (
                  <i />
                ) : null}
              </div>

              <div className="finding-activity-copy">
                <strong>
                  {item.title}
                </strong>

                <p>
                  {item.description}
                </p>

                <span>
                  {item.actor}
                </span>
              </div>
            </div>
          )
        )}
      </div>
    </section>
  );
}


type RemediationTabProps = {
  previewAction: (
    action: string
  ) => void;
};


function RemediationTab({
  previewAction,
}: RemediationTabProps) {
  return (
    <div className="finding-remediation-grid">
      <section className="finding-detail-panel">
        <PanelHeader
          description="Recommended action to reduce the identified risk"
          title="Recommended remediation"
        />

        <div className="finding-remediation-content">
          <div className="finding-remediation-priority">
            <span>
              Recommended priority
            </span>

            <strong>
              Immediate
            </strong>
          </div>


          <h3>
            Restrict public database access
          </h3>


          <p>
            Remove unrestricted network access to the
            production database and restrict connectivity
            to approved application networks and
            administrative paths.
          </p>


          <ol>
            <li>
              Review the database network rules and identify
              the rule that permits untrusted inbound access.
            </li>

            <li>
              Restrict connectivity to explicitly approved
              application and administrative networks.
            </li>

            <li>
              Confirm that required workloads can still reach
              the database through authorized paths.
            </li>

            <li>
              Review available access logs for unexpected
              access during the exposure period.
            </li>

            <li>
              Re-run the relevant security assessment and
              verify that public exposure is no longer
              detected.
            </li>
          </ol>


          <div className="finding-remediation-actions">
            <button
              onClick={() => {
                previewAction(
                  "Remediation verification"
                );
              }}
              type="button"
            >
              Verify remediation
            </button>

            <button
              onClick={() => {
                previewAction(
                  "Remediation assignment"
                );
              }}
              type="button"
            >
              Assign remediation
            </button>
          </div>
        </div>
      </section>


      <aside className="finding-detail-panel">
        <PanelHeader
          description="Completion criteria"
          title="Verification"
        />

        <div className="finding-verification-list">
          <VerificationItem>
            Public access is removed
          </VerificationItem>

          <VerificationItem>
            Required application connectivity still works
          </VerificationItem>

          <VerificationItem>
            Security scan no longer detects exposure
          </VerificationItem>

          <VerificationItem>
            Investigation notes are attached when required
          </VerificationItem>
        </div>
      </aside>
    </div>
  );
}


function SeverityBadge() {
  return (
    <span className="finding-detail-severity">
      <span aria-hidden="true" />
      Critical
    </span>
  );
}


function EnvironmentBadge() {
  return (
    <span className="finding-detail-environment">
      <span aria-hidden="true" />
      Production
    </span>
  );
}


type SummaryCardProps = {
  label: string;
  value: string;
  tone: "critical" | "high" | "blue" | "neutral";
};


function SummaryCard({
  label,
  value,
  tone,
}: SummaryCardProps) {
  return (
    <article
      className={`finding-summary-card is-${tone}`}
    >
      <span>
        {label}
      </span>

      <strong>
        {value}
      </strong>
    </article>
  );
}


type TabButtonProps = {
  tab: FindingTab;
  label: string;
  activeTab: FindingTab;
  count?: number;
  onSelect: (
    tab: FindingTab
  ) => void;
};


function TabButton({
  tab,
  label,
  activeTab,
  count,
  onSelect,
}: TabButtonProps) {
  return (
    <button
      aria-pressed={
        activeTab === tab
      }
      className={
        activeTab === tab
          ? "is-active"
          : ""
      }
      onClick={() => {
        onSelect(
          tab
        );
      }}
      type="button"
    >
      <span>
        {label}
      </span>

      {typeof count === "number" ? (
        <strong>
          {count}
        </strong>
      ) : null}
    </button>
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
    <header className="finding-panel-header">
      <div>
        <h2>
          {title}
        </h2>

        <p>
          {description}
        </p>
      </div>

      {children ? (
        <div className="finding-panel-header-action">
          {children}
        </div>
      ) : null}
    </header>
  );
}


type RiskFactorProps = {
  label: string;
  value: string;
  tone: string;
  description: string;
};


function RiskFactor({
  label,
  value,
  tone,
  description,
}: RiskFactorProps) {
  return (
    <article className="finding-risk-factor">
      <div>
        <span>
          {label}
        </span>

        <strong
          className={`is-${tone}`}
        >
          {value}
        </strong>
      </div>

      <p>
        {description}
      </p>
    </article>
  );
}


type PropertyProps = {
  label: string;
  value: string;
};


function Property({
  label,
  value,
}: PropertyProps) {
  return (
    <div className="finding-property">
      <span>
        {label}
      </span>

      <strong>
        {value}
      </strong>
    </div>
  );
}


type PathNodeProps = {
  label: string;
  tone: string;
};


function PathNode({
  label,
  tone,
}: PathNodeProps) {
  return (
    <span
      className={`finding-path-node is-${tone}`}
    >
      {label}
    </span>
  );
}


function PathConnector() {
  return (
    <span
      aria-hidden="true"
      className="finding-path-connector"
    >
      →
    </span>
  );
}


type EvidenceRowProps = {
  id: string;
  title: string;
  description: string;
  source: string;
  observed: string;
};


function EvidenceRow({
  id,
  title,
  description,
  source,
  observed,
}: EvidenceRowProps) {
  return (
    <article className="finding-evidence-row">
      <span
        aria-hidden="true"
        className="finding-evidence-icon"
      >
        ◇
      </span>

      <div>
        <div className="finding-evidence-heading">
          <strong>
            {title}
          </strong>

          <span>
            {id}
          </span>
        </div>

        <p>
          {description}
        </p>

        <div className="finding-evidence-meta">
          <span>
            Source: {source}
          </span>

          <span>
            Observed: {observed}
          </span>
        </div>
      </div>
    </article>
  );
}


type VerificationItemProps = {
  children: React.ReactNode;
};


function VerificationItem({
  children,
}: VerificationItemProps) {
  return (
    <div className="finding-verification-item">
      <span aria-hidden="true">
        ○
      </span>

      <span>
        {children}
      </span>
    </div>
  );
}
