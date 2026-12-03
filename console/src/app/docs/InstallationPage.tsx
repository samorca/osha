import { Link } from "react-router-dom";

export default function InstallationPage() {
  return (
    <main className="landing-page">
      <section className="landing-docs-section">
        <div className="landing-docs-inner installation-guide">
          <header className="landing-guide-heading">
            <span className="landing-docs-kicker">Operator guide</span>
            <h1>Local installation</h1>
            <p className="landing-docs-intro">Start the console, API, database and telemetry worker from a checkout of the OSHA repository.</p>
          </header>
          <h2>1. Configure the environment</h2>
          <p>Install Docker with the Compose plugin. From the repository root, copy <code>.env.example</code> to <code>.env</code> if you do not already have one. Set a strong <code>OSHA_DATABASE_PASSWORD</code> before starting the services. Do not commit the file.</p>
          <h2>2. Start the stack</h2>
          <pre><code>{"docker compose up --build -d api console worker\ndocker compose ps"}</code></pre>
          <h2>3. Open and verify</h2>
          <p>Open <code>http://localhost:5723</code> in your browser. Use <code>docker compose logs --tail=100 worker</code> to check collection. A fresh setup may not have telemetry yet.</p>
          <h2>Frontend development only</h2>
          <p>With Node.js 22.12+ and npm installed, run the following from the repository root. Port 5735 avoids the Compose console on 5723. Public pages and sample previews do not require the API; operational pages do.</p>
          <pre><code>{"cd console\nnpm ci\nnpm run dev -- --host 127.0.0.1 --port 5735"}</code></pre>
          <p>Preview sign-in is not authentication. Keep the installation on a trusted local network; do not expose the console or API without a real authentication gateway.</p>
          <Link to="/docs">Back to documentation</Link>
        </div>
      </section>
    </main>
  );
}
