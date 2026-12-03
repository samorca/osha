"use client";

import Link from "../../../../components/landing/Link";

import type {
  ReactNode,
} from "react";

import {
  useState,
} from "react";

import "./asset-detail.css";


type AssetTab =
  | "overview"
  | "findings"
  | "vulnerabilities"
  | "relationships"
  | "activity";


type AssetStatus =
  | "Active"
  | "Under review"
  | "Archived";


type Severity =
  | "Critical"
  | "High"
  | "Medium"
  | "Low";


export const assetFindings = [
  {
    id: "FIND-1042",
    title: "Production database exposed publicly",
    severity: "Critical" as Severity,
    status: "In progress",
    risk: 96,
    age: "2h",
  },
  {
    id: "FIND-1017",
    title: "Database audit logging is incomplete",
    severity: "High" as Severity,
    status: "Open",
    risk: 84,
    age: "1d",
  },
  {
    id: "FIND-0984",
    title: "Database backup retention below policy",
    severity: "High" as Severity,
    status: "Triaged",
    risk: 78,
    age: "4d",
  },
  {
    id: "FIND-0941",
    title: "Minor database version is outdated",
    severity: "Medium" as Severity,
    status: "Open",
    risk: 58,
    age: "8d",
  },
] as const;


const vulnerabilities = [
  {
    id: "CVE-2025-4428",
    title: "Database extension privilege escalation",
    severity: "Critical" as Severity,
    score: "9.8",
    status: "Open",
    affected: "PostgreSQL extension",
  },
  {
    id: "CVE-2025-3184",
    title: "Database client denial of service",
    severity: "High" as Severity,
    score: "8.1",
    status: "In progress",
    affected: "PostgreSQL client library",
  },
  {
    id: "CVE-2024-9821",
    title: "Information disclosure in monitoring agent",
    severity: "Medium" as Severity,
    score: "6.4",
    status: "Open",
    affected: "Monitoring agent",
  },
] as const;


export const relationships = [
  {
    id: "ASSET-1031",
    name: "payments-api",
    type: "Application",
    relationship: "Connects to",
    direction: "inbound",
    risk: 92,
  },
  {
    id: "ASSET-1135",
    name: "prod-vpc-main",
    type: "Network",
    relationship: "Hosted in",
    direction: "parent",
    risk: 71,
  },
  {
    id: "ASSET-2472",
    name: "payments-db-secret",
    type: "Secret",
    relationship: "Credential",
    direction: "inbound",
    risk: 68,
  },
  {
    id: "ASSET-3320",
    name: "restricted-customer-data",
    type: "Data",
    relationship: "Stores",
    direction: "outbound",
    risk: 89,
  },
] as const;


const activity = [
  {
    time: "09:52",
    title: "Finding investigation started",
    description:
      "Alice Smith changed FIND-1042 to In progress.",
    actor: "Alice Smith",
    tone: "blue",
  },
  {
    time: "09:42",
    title: "Critical finding detected",
    description:
      "Cloud posture analysis detected public database exposure.",
    actor: "OSHA",
    tone: "critical",
  },
  {
    time: "09:40",
    title: "Asset synchronized",
    description:
      "AWS integration updated network and configuration metadata.",
    actor: "AWS Production",
    tone: "green",
  },
  {
    time: "Yesterday",
    title: "Ownership updated",
    description:
      "Asset ownership changed to Platform Engineering.",
    actor: "John Lee",
    tone: "violet",
  },
] as const;


export default function AssetDetailPage() {
  const [
    activeTab,
    setActiveTab,
  ] = useState<AssetTab>(
    "overview"
  );


  const [
    status,
    setStatus,
  ] = useState<AssetStatus>(
    "Active"
  );


  const [
    owner,
    setOwner,
  ] = useState(
    "Platform Engineering"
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
    <div className="asset-detail-page">
      <nav
        aria-label="Breadcrumb"
        className="asset-detail-breadcrumb"
      >
        <Link href="/preview/assets">
          Assets
        </Link>

        <span aria-hidden="true">
          /
        </span>

        <span>
          ASSET-2041
        </span>
      </nav>


      <header className="asset-detail-header">
        <div className="asset-detail-header-main">
          <div className="asset-detail-title-row">
            <span
              aria-hidden="true"
              className="asset-detail-main-icon"
            >
              DB
            </span>


            <div>
              <div className="asset-detail-heading-meta">
                <span className="asset-detail-type">
                  Database
                </span>

                <span className="asset-detail-id">
                  ASSET-2041
                </span>

                <span className="asset-detail-provider">
                  AWS
                </span>
              </div>


              <h1>
                prod-postgres-01
              </h1>


              <p>
                Production PostgreSQL database supporting
                payment processing and restricted customer
                data.
              </p>
            </div>
          </div>


          <div className="asset-detail-header-tags">
            <EnvironmentBadge />

            <ExposureBadge
              value="Internet"
            />

            <span className="asset-detail-tag">
              Restricted data
            </span>

            <span className="asset-detail-tag">
              Business critical
            </span>
          </div>
        </div>


        <div className="asset-detail-header-actions">
          <button
            className="asset-action-secondary"
            onClick={() => {
              previewAction(
                "Asset scan"
              );
            }}
            type="button"
          >
            Start scan
          </button>

          <button
            className="asset-action-secondary"
            onClick={() => {
              previewAction(
                "Owner assignment"
              );
            }}
            type="button"
          >
            Assign owner
          </button>

          <button
            className="asset-action-primary"
            onClick={() => {
              previewAction(
                "Finding review"
              );

              setActiveTab(
                "findings"
              );
            }}
            type="button"
          >
            Review findings

            <span aria-hidden="true">
              →
            </span>
          </button>

          <button
            aria-label="More asset actions"
            className="asset-action-more"
            type="button"
          >
            •••
          </button>
        </div>
      </header>


      {message ? (
        <div
          aria-live="polite"
          className="asset-detail-message"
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


      <section
        aria-label="Asset posture summary"
        className="asset-detail-summary"
      >
        <SummaryCard
          label="Risk score"
          tone="critical"
          value="96"
        />

        <SummaryCard
          label="Open findings"
          tone="high"
          value="4"
        />

        <SummaryCard
          label="Vulnerabilities"
          tone="high"
          value="13"
        />

        <SummaryCard
          label="Status"
          tone="green"
          value={status}
        />

        <SummaryCard
          label="Last seen"
          tone="neutral"
          value="2 minutes ago"
        />
      </section>


      <nav
        aria-label="Asset sections"
        className="asset-detail-tabs"
      >
        <TabButton
          activeTab={activeTab}
          label="Overview"
          onSelect={setActiveTab}
          tab="overview"
        />

        <TabButton
          activeTab={activeTab}
          count={4}
          label="Findings"
          onSelect={setActiveTab}
          tab="findings"
        />

        <TabButton
          activeTab={activeTab}
          count={13}
          label="Vulnerabilities"
          onSelect={setActiveTab}
          tab="vulnerabilities"
        />

        <TabButton
          activeTab={activeTab}
          count={4}
          label="Relationships"
          onSelect={setActiveTab}
          tab="relationships"
        />

        <TabButton
          activeTab={activeTab}
          count={4}
          label="Activity"
          onSelect={setActiveTab}
          tab="activity"
        />
      </nav>


      {activeTab === "overview" ? (
        <OverviewTab
          owner={owner}
          setOwner={setOwner}
          setStatus={setStatus}
          status={status}
        />
      ) : null}


      {activeTab === "findings" ? (
        <FindingsTab />
      ) : null}


      {activeTab === "vulnerabilities" ? (
        <VulnerabilitiesTab />
      ) : null}


      {activeTab === "relationships" ? (
        <RelationshipsTab />
      ) : null}


      {activeTab === "activity" ? (
        <ActivityTab />
      ) : null}


      <aside className="asset-detail-preview-notice">
        <span aria-hidden="true">
          i
        </span>

        <p>
          This asset is frontend preview data. Production
          asset details, relationships, findings, ownership,
          and activity must be retrieved through
          tenant-scoped APIs using the authenticated
          principal.
        </p>
      </aside>
    </div>
  );
}


type OverviewTabProps = {
  status: AssetStatus;
  setStatus: (
    value: AssetStatus
  ) => void;
  owner: string;
  setOwner: (
    value: string
  ) => void;
};


function OverviewTab({
  status,
  setStatus,
  owner,
  setOwner,
}: OverviewTabProps) {
  return (
    <div className="asset-overview-grid">
      <div className="asset-overview-main">
        <section className="asset-detail-panel">
          <PanelHeader
            description="Security posture and current exposure"
            title="Security posture"
          />


          <div className="asset-posture-content">
            <div className="asset-posture-score">
              <div
                aria-label="Asset risk score 96 out of 100"
                className="asset-risk-ring"
                role="img"
              >
                <div>
                  <strong>
                    96
                  </strong>

                  <span>
                    Risk
                  </span>
                </div>
              </div>


              <div className="asset-posture-copy">
                <span className="asset-posture-priority">
                  Critical priority
                </span>

                <h3>
                  Immediate remediation recommended
                </h3>

                <p>
                  Public exposure, production classification,
                  restricted data, and critical findings
                  increase this asset&apos;s prioritized risk.
                </p>
              </div>
            </div>


            <div className="asset-posture-factors">
              <PostureFactor
                description="The database is reachable from an untrusted network boundary."
                label="Internet exposure"
                tone="critical"
                value="Detected"
              />

              <PostureFactor
                description="The resource belongs to the production environment."
                label="Environment"
                tone="high"
                value="Production"
              />

              <PostureFactor
                description="The asset stores data classified as restricted."
                label="Data classification"
                tone="critical"
                value="Restricted"
              />

              <PostureFactor
                description="Four open findings currently affect this resource."
                label="Open findings"
                tone="high"
                value="4"
              />
            </div>
          </div>
        </section>


        <section className="asset-detail-panel">
          <PanelHeader
            description="How this asset connects to the environment"
            title="Exposure and relationships"
          >
            <button
              className="asset-text-action"
              type="button"
            >
              View relationships
            </button>
          </PanelHeader>


          <div className="asset-exposure-content">
            <div className="asset-exposure-path">
              <RelationshipNode
                label="Internet"
                subtitle="Untrusted"
                tone="critical"
              />

              <RelationshipConnector />

              <RelationshipNode
                label="Network rule"
                subtitle="Public ingress"
                tone="high"
              />

              <RelationshipConnector />

              <RelationshipNode
                active
                label="prod-postgres-01"
                subtitle="Database"
                tone="blue"
              />

              <RelationshipConnector />

              <RelationshipNode
                label="Customer data"
                subtitle="Restricted"
                tone="critical"
              />
            </div>


            <div className="asset-exposure-details">
              <Property
                label="Public endpoint"
                value="Enabled"
              />

              <Property
                label="Private endpoint"
                value="Enabled"
              />

              <Property
                label="Encryption"
                value="Enabled"
              />

              <Property
                label="Audit logging"
                value="Partial"
              />

              <Property
                label="Network"
                value="prod-vpc-main"
              />

              <Property
                label="Region"
                value="us-east-1"
              />
            </div>
          </div>
        </section>


        <section className="asset-detail-panel">
          <PanelHeader
            description="Highest-priority security issues"
            title="Priority findings"
          >
            <Link
              className="asset-panel-link"
              href="/preview/findings"
            >
              View all
            </Link>
          </PanelHeader>


          <div className="asset-finding-preview">
            {assetFindings.slice(
              0,
              3
            ).map(
              (finding) => (
                <FindingRow
                  key={finding.id}
                  {...finding}
                />
              )
            )}
          </div>
        </section>
      </div>


      <aside className="asset-overview-sidebar">
        <section className="asset-detail-panel">
          <PanelHeader
            description="Ownership and lifecycle"
            title="Asset management"
          />


          <div className="asset-management-form">
            <label>
              <span>
                Status
              </span>

              <select
                onChange={(event) => {
                  setStatus(
                    event.target.value as AssetStatus
                  );
                }}
                value={status}
              >
                <option value="Active">
                  Active
                </option>

                <option value="Under review">
                  Under review
                </option>

                <option value="Archived">
                  Archived
                </option>
              </select>
            </label>


            <label>
              <span>
                Owner
              </span>

              <select
                onChange={(event) => {
                  setOwner(
                    event.target.value
                  );
                }}
                value={owner}
              >
                <option>
                  Platform Engineering
                </option>

                <option>
                  Cloud Security
                </option>

                <option>
                  Database Engineering
                </option>

                <option>
                  Payments Team
                </option>
              </select>
            </label>


            <label>
              <span>
                Business criticality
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


            <div className="asset-management-properties">
              <Property
                label="Asset ID"
                value="ASSET-2041"
              />

              <Property
                label="Provider ID"
                value="rds-prod-01"
              />

              <Property
                label="Created"
                value="Jan 12, 2025"
              />

              <Property
                label="Last updated"
                value="2 minutes ago"
              />
            </div>
          </div>
        </section>


        <section className="asset-detail-panel">
          <PanelHeader
            description="Source and synchronization"
            title="Integration"
          />


          <div className="asset-integration">
            <div className="asset-integration-heading">
              <span
                aria-hidden="true"
                className="asset-integration-logo"
              >
                AWS
              </span>

              <div>
                <strong>
                  AWS Production
                </strong>

                <span>
                  Cloud integration
                </span>
              </div>

              <span className="asset-integration-health">
                <span aria-hidden="true" />
                Healthy
              </span>
            </div>


            <div className="asset-integration-properties">
              <Property
                label="Last synchronized"
                value="2 minutes ago"
              />

              <Property
                label="Account"
                value="123456789012"
              />

              <Property
                label="Region"
                value="us-east-1"
              />
            </div>


            <Link
              href="/preview/integrations"
            >
              Open integration

              <span aria-hidden="true">
                →
              </span>
            </Link>
          </div>
        </section>


        <section className="asset-detail-panel">
          <PanelHeader
            description="Classification and metadata"
            title="Tags"
          />


          <div className="asset-tags">
            <span>
              production
            </span>

            <span>
              database
            </span>

            <span>
              payments
            </span>

            <span>
              restricted-data
            </span>

            <span>
              business-critical
            </span>

            <button type="button">
              + Add tag
            </button>
          </div>
        </section>
      </aside>
    </div>
  );
}


function FindingsTab() {
  return (
    <section className="asset-detail-panel asset-tab-panel">
      <PanelHeader
        description="Security findings affecting this asset"
        title="Asset findings"
      >
        <Link
          className="asset-panel-link"
          href="/preview/findings"
        >
          Open findings workspace
        </Link>
      </PanelHeader>


      <div className="asset-tab-list">
        {assetFindings.map(
          (finding) => (
            <FindingRow
              key={finding.id}
              {...finding}
            />
          )
        )}
      </div>
    </section>
  );
}


function VulnerabilitiesTab() {
  return (
    <section className="asset-detail-panel asset-tab-panel">
      <PanelHeader
        description="Known vulnerabilities associated with this asset"
        title="Vulnerabilities"
      >
        <Link
          className="asset-panel-link"
          href="/preview/vulnerabilities"
        >
          View vulnerability workspace
        </Link>
      </PanelHeader>


      <div className="asset-vulnerability-list">
        {vulnerabilities.map(
          (item) => (
            <Link
              className="asset-vulnerability-row"
              href={`/preview/vulnerabilities/${item.id}`}
              key={item.id}
            >
              <SeverityBadge
                severity={item.severity}
              />


              <div className="asset-vulnerability-copy">
                <strong>
                  {item.title}
                </strong>

                <span>
                  {item.id}
                  {" · "}
                  {item.affected}
                </span>
              </div>


              <span className="asset-vulnerability-score">
                {item.score}
              </span>


              <StatusBadge
                value={item.status}
              />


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


function RelationshipsTab() {
  return (
    <div className="asset-relationship-tab">
      <section className="asset-detail-panel">
        <PanelHeader
          description="Connected resources and dependency paths"
          title="Asset relationships"
        />


        <div className="asset-relationship-list">
          {relationships.map(
            (relationship) => (
              <Link
                className="asset-relationship-row"
                href={`/preview/assets/${relationship.id}`}
                key={relationship.id}
              >
                <span
                  aria-hidden="true"
                  className="asset-relationship-icon"
                >
                  ◇
                </span>


                <div>
                  <strong>
                    {relationship.name}
                  </strong>

                  <span>
                    {relationship.id}
                    {" · "}
                    {relationship.type}
                  </span>
                </div>


                <span className="asset-relationship-type">
                  {relationship.relationship}
                </span>


                <RiskBadge
                  value={relationship.risk}
                />


                <span aria-hidden="true">
                  →
                </span>
              </Link>
            )
          )}
        </div>
      </section>


      <aside className="asset-detail-panel">
        <PanelHeader
          description="Simplified resource path"
          title="Relationship path"
        />


        <div className="asset-relationship-map">
          <RelationshipNode
            label="Internet"
            subtitle="External"
            tone="critical"
          />

          <RelationshipConnector
            vertical
          />

          <RelationshipNode
            label="payments-api"
            subtitle="Application"
            tone="high"
          />

          <RelationshipConnector
            vertical
          />

          <RelationshipNode
            active
            label="prod-postgres-01"
            subtitle="Database"
            tone="blue"
          />

          <RelationshipConnector
            vertical
          />

          <RelationshipNode
            label="Customer data"
            subtitle="Restricted"
            tone="critical"
          />
        </div>
      </aside>
    </div>
  );
}


function ActivityTab() {
  return (
    <section className="asset-detail-panel asset-tab-panel">
      <PanelHeader
        description="Asset lifecycle and security activity"
        title="Activity"
      />


      <div className="asset-activity-timeline">
        {activity.map(
          (
            item,
            index
          ) => (
            <div
              className="asset-activity-event"
              key={`${item.time}-${item.title}`}
            >
              <div className="asset-activity-time">
                {item.time}
              </div>


              <div className="asset-activity-marker">
                <span
                  className={`is-${item.tone}`}
                />

                {index
                < activity.length - 1 ? (
                  <i />
                ) : null}
              </div>


              <div className="asset-activity-copy">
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


type SummaryCardProps = {
  label: string;
  value: string;
  tone:
    | "critical"
    | "high"
    | "green"
    | "neutral";
};


function SummaryCard({
  label,
  value,
  tone,
}: SummaryCardProps) {
  return (
    <article
      className={`asset-summary-card is-${tone}`}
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
  tab: AssetTab;
  label: string;
  activeTab: AssetTab;
  count?: number;
  onSelect: (
    tab: AssetTab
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
  children?: ReactNode;
};


function PanelHeader({
  title,
  description,
  children,
}: PanelHeaderProps) {
  return (
    <header className="asset-panel-header">
      <div>
        <h2>
          {title}
        </h2>

        <p>
          {description}
        </p>
      </div>


      {children ? (
        <div className="asset-panel-header-action">
          {children}
        </div>
      ) : null}
    </header>
  );
}


type PostureFactorProps = {
  label: string;
  value: string;
  description: string;
  tone:
    | "critical"
    | "high";
};


function PostureFactor({
  label,
  value,
  description,
  tone,
}: PostureFactorProps) {
  return (
    <article className="asset-posture-factor">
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
    <div className="asset-property">
      <span>
        {label}
      </span>

      <strong>
        {value}
      </strong>
    </div>
  );
}


type RelationshipNodeProps = {
  label: string;
  subtitle: string;
  tone:
    | "critical"
    | "high"
    | "blue";
  active?: boolean;
};


function RelationshipNode({
  label,
  subtitle,
  tone,
  active = false,
}: RelationshipNodeProps) {
  return (
    <div
      className={
        [
          "asset-relationship-node",
          `is-${tone}`,
          active
            ? "is-active"
            : "",
        ]
          .filter(Boolean)
          .join(" ")
      }
    >
      <span>
        {label}
      </span>

      <small>
        {subtitle}
      </small>
    </div>
  );
}


type RelationshipConnectorProps = {
  vertical?: boolean;
};


function RelationshipConnector({
  vertical = false,
}: RelationshipConnectorProps) {
  return (
    <span
      aria-hidden="true"
      className={
        vertical
          ? "asset-relationship-connector is-vertical"
          : "asset-relationship-connector"
      }
    >
      →
    </span>
  );
}


function EnvironmentBadge() {
  return (
    <span className="asset-detail-environment">
      <span aria-hidden="true" />
      Production
    </span>
  );
}


type ExposureBadgeProps = {
  value: string;
};


function ExposureBadge({
  value,
}: ExposureBadgeProps) {
  return (
    <span className="asset-detail-exposure">
      {value}
    </span>
  );
}


type FindingRowProps = {
  id: string;
  title: string;
  severity: Severity;
  status: string;
  risk: number;
  age: string;
};


function FindingRow({
  id,
  title,
  severity,
  status,
  risk,
  age,
}: FindingRowProps) {
  return (
    <Link
      className="asset-finding-row"
      href={`/preview/findings/${id}`}
    >
      <SeverityBadge
        severity={severity}
      />


      <div className="asset-finding-copy">
        <strong>
          {title}
        </strong>

        <span>
          {id}
        </span>
      </div>


      <StatusBadge
        value={status}
      />


      <RiskBadge
        value={risk}
      />


      <time>
        {age}
      </time>


      <span aria-hidden="true">
        →
      </span>
    </Link>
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
      className={`asset-severity is-${severity.toLowerCase()}`}
    >
      <span aria-hidden="true" />
      {severity}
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
      className={`asset-status is-${normalized}`}
    >
      {value}
    </span>
  );
}


type RiskBadgeProps = {
  value: number;
};


function RiskBadge({
  value,
}: RiskBadgeProps) {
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
      className={`asset-risk-badge is-${tone}`}
    >
      {value}
    </span>
  );
}
