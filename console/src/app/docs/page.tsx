import { Link } from "react-router-dom";

const documentationAreas = [
  {
    title: "Platform overview",
    description:
      "Open the operational overview and navigate the workspace from its sidebar.",
    href: "/app",
  },
  {
    title: "Security operations",
    description:
      "Review security findings, vulnerabilities, identity controls, and policies.",
    href: "/security",
  },
  {
    title: "Data sources",
    description:
      "Explore connected cloud, Kubernetes, database, and observability sources.",
    href: "/sources",
  },
  {
    title: "Automation",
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
          <span className="landing-docs-kicker">
            OSHA resources
          </span>

          <h1 id="docs-title">
            Documentation
          </h1>

          <p className="landing-docs-intro">
            Choose a platform area to explore its current
            workflows and operational controls.
          </p>

          <div className="landing-docs-grid">
            {documentationAreas.map((area) => (
              <Link
                className="landing-docs-card"
                key={area.title}
                to={area.href}
              >
                <h2>{area.title}</h2>
                <p>{area.description}</p>
                <span aria-hidden="true">Open area →</span>
              </Link>
            ))}
          </div>
        </div>
      </section>
    </main>
  );
}
