import { ArrowRight, Boxes, Radar, ScrollText } from "lucide-react";
import { Link, Outlet, useMatch } from "react-router-dom";
import "./preview.css";

export function PreviewLayout() {
  const isDirectory = useMatch("/preview");
  return (
    <div className="sample-workspace">
      {!isDirectory && <aside className="sample-notice" aria-label="Development preview">
        <strong>Development preview</strong>
        <span>Example records and interface states only. Actions do not change infrastructure.</span>
        <Link to="/preview">Preview directory</Link>
        <Link to="/app">Live console</Link>
      </aside>}
      <Outlet />
    </div>
  );
}

const groups = [
  { title: "Operations", icon: Radar, description: "Follow a signal from the overview to an investigation.", links: [
    ["Security overview", "overview"], ["Finding investigation", "findings/FIND-1042"],
    ["Incident examples", "incidents"], ["Vulnerability inventory", "vulnerabilities"],
  ] },
  { title: "Infrastructure", icon: Boxes, description: "Explore assets, connections, and data availability.", links: [
    ["Asset inventory", "assets"], ["Asset investigation", "assets/ASSET-2041"],
    ["Integration explorer", "integrations"], ["Unavailable feed example", "feed-unavailable"],
  ] },
  { title: "Audit", icon: ScrollText, description: "Inspect access, decision history, and retention controls.", links: [
    ["Audit access", "audit/access"], ["Decision audit", "audit/decisions"],
    ["Audit exports", "audit/exports"], ["Audit retention", "audit/retention"],
  ] },
] as const;

export function PreviewDirectory() {
  return (
    <main className="preview-catalog">
      <header className="preview-catalog-hero">
        <span className="preview-catalog-kicker">Development preview</span>
        <h1>Preview directory</h1>
        <p>Explore OSHA with sample records. No registration is required, and actions here do not change your infrastructure.</p>
        <div className="preview-catalog-actions">
          <Link to="overview">Explore the overview <ArrowRight size={17} aria-hidden="true" /></Link>
          <Link to="/signup">Tour onboarding</Link>
          <Link to="/app">Live console</Link>
        </div>
      </header>
      <div className="preview-catalog-grid">
        {groups.map(({ title, icon: Icon, description, links }) => (
          <section className="preview-catalog-card" key={title}>
            <Icon size={24} aria-hidden="true" />
            <h2>{title}</h2>
            <p>{description}</p>
            <ul>{links.map(([label, path]) => (
              <li key={path}><Link to={path}>{label}<ArrowRight size={16} aria-hidden="true" /></Link></li>
            ))}</ul>
          </section>
        ))}
      </div>
    </main>
  );
}
