import { Link } from "react-router-dom";
import { ArrowUpRight, Database, LayoutDashboard, ShieldCheck, Workflow } from "lucide-react";

const documentationAreas = [
  {
    title: "Installation",
    icon: Database,
    description: "Set up the local platform with Docker Compose or run the frontend for development.",
    href: "/docs/installation",
  },
  {
    title: "Development previews",
    icon: LayoutDashboard,
    description: "Tour the sample workspace and onboarding screens without connecting infrastructure.",
    href: "/preview",
  },
  {
    title: "Platform overview",
    icon: LayoutDashboard,
    description:
      "Open the operational overview and navigate the workspace from its sidebar.",
    href: "/app",
  },
  {
    title: "Security operations",
    icon: ShieldCheck,
    description:
      "Review security findings, vulnerabilities, identity controls, and policies.",
    href: "/security",
  },
  {
    title: "Data sources",
    icon: Database,
    description:
      "Explore connected cloud, Kubernetes, database, and observability sources.",
    href: "/sources",
  },
  {
    title: "Automation",
    icon: Workflow,
    description:
      "Review workflow policies, actions, runs, and safety controls.",
    href: "/automation",
  },
] as const;

export default function DocumentationPage() {
  return (
    <main className="landing-page">
      <section
        aria-labelledby="docs-title"
        className="landing-docs-section"
      >
        <div className="landing-docs-inner">
          <header className="landing-guide-heading">
            <span className="landing-docs-kicker">OSHA resources</span>
            <h1 id="docs-title">Documentation</h1>
            <p className="landing-docs-intro">
              Choose a platform area to explore its current
              workflows and operational controls.
            </p>
          </header>

          <div className="landing-docs-grid">
            {documentationAreas.map(({ title, description, href, icon: Icon }) => (
              <Link
                className="landing-docs-card"
                key={title}
                to={href}
              >
                <Icon className="landing-docs-icon" size={24} aria-hidden="true" />
                <h2>{title}</h2>
                <p>{description}</p>
                <span>Open area <ArrowUpRight size={16} aria-hidden="true" /></span>
              </Link>
            ))}
          </div>
          <section id="scanning" aria-labelledby="scanning-title">
            <h2 id="scanning-title">Scanning support</h2>
            <p>The console does not launch or schedule scans. Explore example assessment results in the <Link to="/preview/vulnerabilities">sample vulnerability inventory</Link>, or open <Link to="/app/findings">collected findings in the live console</Link>.</p>
          </section>
        </div>
      </section>
    </main>
  );
}
