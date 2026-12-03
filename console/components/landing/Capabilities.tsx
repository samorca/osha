import Link from "./Link";
import { Boxes, Radar, ScanLine, ShieldAlert, Siren, Workflow, type LucideIcon } from "lucide-react";


const workflowSteps = [
  {
    number: "01",
    title: "Discover",
    description:
      "Bring security-relevant assets and signals into one operating view.",
  },
  {
    number: "02",
    title: "Understand",
    description:
      "Connect findings to assets, environments, identities, ownership, and evidence.",
  },
  {
    number: "03",
    title: "Prioritize",
    description:
      "Focus on risk using severity, exposure, exploitability, and operational context.",
  },
  {
    number: "04",
    title: "Respond",
    description:
      "Assign work, investigate important issues, automate workflows, and escalate incidents.",
  },
  {
    number: "05",
    title: "Verify",
    description:
      "Track remediation and confirm that the underlying security risk was actually reduced.",
  },
] as const;


const capabilities = [
  {
    number: "01",
    icon: Radar,
    title: "Findings",
    description:
      "Normalize security signals into a consistent workflow for prioritization, ownership, investigation, and remediation.",
    href: "/app/findings",
    accent: "blue",
    highlights: [
      "Prioritization",
      "Ownership",
      "Remediation",
    ],
  },
  {
    number: "02",
    icon: Boxes,
    title: "Assets",
    description:
      "Build a security-oriented inventory across applications, infrastructure, cloud resources, identities, and services.",
    href: "/infrastructure/resources",
    accent: "cyan",
    highlights: [
      "Inventory",
      "Relationships",
      "Exposure",
    ],
  },
  {
    number: "03",
    icon: ShieldAlert,
    title: "Vulnerabilities",
    description:
      "Prioritize vulnerabilities using exposure, exploitability, environment, asset importance, and remediation status.",
    href: "/security/vulnerabilities",
    accent: "orange",
    highlights: [
      "Exploitability",
      "Exposure",
      "SLA tracking",
    ],
  },
  {
    number: "04",
    icon: ScanLine,
    title: "Scans",
    description:
      "Create, schedule, monitor, and review supported security assessments without losing the context around their results.",
    href: "/docs#scanning",
    accent: "violet",
    highlights: [
      "Scheduled",
      "Monitored",
      "Connected",
    ],
  },
  {
    number: "05",
    icon: Siren,
    title: "Incidents",
    description:
      "Escalate important findings into structured investigations with responders, timelines, assets, evidence, and actions.",
    href: "/incidents",
    accent: "red",
    highlights: [
      "Investigation",
      "Timeline",
      "Response",
    ],
  },
  {
    number: "06",
    icon: Workflow,
    title: "Automation",
    description:
      "Turn security events into controlled workflows for notification, assignment, escalation, and operational response.",
    href: "/automation",
    accent: "green",
    highlights: [
      "Triggers",
      "Guardrails",
      "Actions",
    ],
  },
] as const;


type CapabilitiesView =
  | "all"
  | "product"
  | "solutions";


export function Capabilities({
  view = "all",
}: {
  view?: CapabilitiesView;
} = {}) {
  const showWorkflow = view !== "product";
  const showProduct = view !== "solutions";
  const Heading = view === "all" ? "h2" : "h1";
  const headingId =
    view === "product"
      ? "product-capabilities-title"
      : view === "solutions"
        ? "solutions-title"
        : "capabilities-title";

  return (
    <section
      aria-labelledby={headingId}
      className={`capabilities-section capabilities-${view}`}
      id="capabilities"
    >
      <div className="capabilities-inner">
        {showWorkflow ? (
          <>
            <div className="capabilities-heading">
              <span className="capabilities-kicker">
                {view === "solutions"
                  ? "Solutions workflow"
                  : "The platform"}
              </span>

              <Heading id={headingId}>
                From security signal
                <span>
                  {" "}
                  to remediation.
                </span>
              </Heading>

              <p>
                Bring fragmented security data together,
                understand its context, and turn the issues
                that matter into actionable security work.
              </p>
            </div>

            <div
              className="capabilities-workflow"
              id="workflow"
            >
              {workflowSteps.map(
                (
                  {
                    number,
                    title,
                    description,
                  },
                  index
                ) => (
                  <article
                    className="capabilities-workflow-step"
                    key={number}
                  >
                    <div className="capabilities-workflow-top">
                      <span className="capabilities-workflow-number">
                        {number}
                      </span>

                      {index <
                      workflowSteps.length - 1 ? (
                        <span
                          aria-hidden="true"
                          className="capabilities-workflow-connector"
                        >
                          <span />
                        </span>
                      ) : null}
                    </div>

                    <h3>
                      {title}
                    </h3>

                    <p>
                      {description}
                    </p>
                  </article>
                )
              )}
            </div>
          </>
        ) : null}

        {showProduct ? (
          <>
            <div className="capabilities-product-heading">
              <div>
                <span className="capabilities-kicker">
                  Product capabilities
                </span>

                <Heading id={view === "product" ? headingId : undefined}>
                  Everything connected
                  <span>
                    {" "}
                    to the risk.
                  </span>
                </Heading>
              </div>

              <p>
                Move beyond isolated alerts. OSHA connects
                security issues with the systems, people,
                evidence, and workflows around them.
              </p>
            </div>

            <div className="capabilities-grid">
              {capabilities.map(
                (capability) => (
                  <CapabilityCard
                    key={
                      capability.title
                    }
                    {...capability}
                  />
                )
              )}
            </div>

            <div className="capabilities-context">
              <div className="capabilities-context-copy">
                <span className="capabilities-kicker">
                  Context over noise
                </span>

                <h2>
                  Not every critical finding
                  creates the same risk.
                </h2>

                <p>
                  A vulnerability on an isolated development
                  asset is different from the same issue on an
                  internet-facing production system. OSHA is
                  designed to bring that context into
                  prioritization.
                </p>

                <div className="capabilities-context-signals">
                  <ContextSignal
                    label="Internet exposure"
                    icon="◎"
                  />

                  <ContextSignal
                    label="Environment"
                    icon="◇"
                  />

                  <ContextSignal
                    label="Exploitability"
                    icon="△"
                  />

                  <ContextSignal
                    label="Asset importance"
                    icon="◆"
                  />

                  <ContextSignal
                    label="Data classification"
                    icon="▤"
                  />

                  <ContextSignal
                    label="Responsible owner"
                    icon="○"
                  />
                </div>
              </div>

              <div className="capabilities-risk-card">
                <div className="capabilities-risk-header">
                  <span className="capabilities-risk-severity">
                    Critical
                  </span>

                  <span>
                    FIND-1042
                  </span>
                </div>

                <h3>
                  Production database exposed publicly
                </h3>

                <p>
                  Database access is reachable from an
                  untrusted network boundary.
                </p>

                <div className="capabilities-risk-resource">
                  <div
                    aria-hidden="true"
                    className="capabilities-risk-resource-icon"
                  >
                    DB
                  </div>

                  <div>
                    <span>
                      Affected asset
                    </span>

                    <strong>
                      prod-postgres-01
                    </strong>
                  </div>

                  <span className="capabilities-risk-production">
                    Production
                  </span>
                </div>

                <div className="capabilities-risk-factors">
                  <RiskFactor
                    label="Internet exposed"
                    value="Yes"
                    tone="critical"
                  />

                  <RiskFactor
                    label="Environment"
                    value="Production"
                    tone="high"
                  />

                  <RiskFactor
                    label="Data"
                    value="Restricted"
                    tone="critical"
                  />

                  <RiskFactor
                    label="Exploitability"
                    value="High"
                    tone="high"
                  />
                </div>

                <div className="capabilities-risk-score">
                  <div>
                    <span>
                      Prioritized risk
                    </span>

                    <strong>
                      96
                    </strong>
                  </div>

                  <div className="capabilities-risk-track">
                    <span />
                  </div>

                  <small>
                    Higher context increases remediation
                    priority.
                  </small>
                </div>
              </div>
            </div>
          </>
        ) : null}
      </div>
    </section>
  );
}


type CapabilityCardProps = {
  number: string;
  icon: LucideIcon;
  title: string;
  description: string;
  href: string;
  accent:
    | "blue"
    | "cyan"
    | "orange"
    | "violet"
    | "red"
    | "green";
  highlights: readonly string[];
};


function CapabilityCard({
  number,
  icon: Icon,
  title,
  description,
  href,
  accent,
  highlights,
}: CapabilityCardProps) {
  return (
    <article
      className={`capability-card capability-card-${accent}`}
      id={`product-${title.toLowerCase().replaceAll(" ", "-")}`}
    >
      <div className="capability-card-header">
        <span
          aria-hidden="true"
          className="capability-card-icon"
        >
          <Icon size={20} />
        </span>

        <span className="capability-card-number">
          {number}
        </span>
      </div>

      <h3>
        {title}
      </h3>

      <p>
        {description}
      </p>

      <div className="capability-card-highlights">
        {highlights.map(
          (highlight) => (
            <span key={highlight}>
              {highlight}
            </span>
          )
        )}
      </div>

      <Link
        aria-label={`Learn more about ${title}`}
        className="capability-card-link"
        href={href}
      >
        Learn more

        <span aria-hidden="true">
          →
        </span>
      </Link>

      <div
        aria-hidden="true"
        className="capability-card-glow"
      />
    </article>
  );
}


type ContextSignalProps = {
  label: string;
  icon: string;
};


function ContextSignal({
  label,
  icon,
}: ContextSignalProps) {
  return (
    <div className="capabilities-context-signal">
      <span aria-hidden="true">
        {icon}
      </span>

      <strong>
        {label}
      </strong>
    </div>
  );
}


type RiskFactorProps = {
  label: string;
  value: string;
  tone: "critical" | "high";
};


function RiskFactor({
  label,
  value,
  tone,
}: RiskFactorProps) {
  return (
    <div className="capabilities-risk-factor">
      <span>
        {label}
      </span>

      <strong
        className={`capabilities-risk-value capabilities-risk-value-${tone}`}
      >
        {value}
      </strong>
    </div>
  );
}
