import Link from "./Link";


const trustSignals = [
  "Unified security posture",
  "Risk-based prioritization",
  "Tenant-aware access",
] as const;


const capabilitySignals = [
  {
    label: "Assets",
    value: "Inventory",
  },
  {
    label: "Findings",
    value: "Prioritize",
  },
  {
    label: "Incidents",
    value: "Respond",
  },
] as const;


export function Hero() {
  return (
    <section
      aria-labelledby="landing-hero-title"
      className="landing-hero"
    >
      <div
        aria-hidden="true"
        className="landing-hero-grid"
      />

      <div
        aria-hidden="true"
        className="landing-hero-glow landing-hero-glow-left"
      />

      <div
        aria-hidden="true"
        className="landing-hero-glow landing-hero-glow-right"
      />


      <div className="landing-hero-inner">
        <div className="landing-hero-copy">
          <div className="landing-hero-eyebrow">
            <span
              aria-hidden="true"
              className="landing-hero-status"
            />

            <span>
              Security operations,
              unified
            </span>
          </div>


          <h1 id="landing-hero-title">
            See your exposure.
            <span>
              Fix what matters.
            </span>
          </h1>


          <p className="landing-hero-description">
            OSHA brings assets, findings,
            vulnerabilities, scans, incidents,
            integrations, and remediation workflows
            into one operational security platform.
          </p>


          <div className="landing-hero-actions">
            <Link
              className="landing-hero-primary"
              href="/signup"
            >
              <span>
                Get started
              </span>

              <span
                aria-hidden="true"
                className="landing-hero-action-arrow"
              >
                →
              </span>
            </Link>

            <Link
              className="landing-hero-secondary"
              href="#platform"
            >
              <span
                aria-hidden="true"
                className="landing-hero-play"
              >
                <span />
              </span>

              Explore the platform
            </Link>
          </div>


          <div
            aria-label="Platform highlights"
            className="landing-hero-trust"
          >
            {trustSignals.map(
              (signal) => (
                <div key={signal}>
                  <span
                    aria-hidden="true"
                    className="landing-hero-check"
                  >
                    ✓
                  </span>

                  <span>
                    {signal}
                  </span>
                </div>
              )
            )}
          </div>
        </div>


        <aside
          aria-label="OSHA security workflow"
          className="landing-hero-context"
        >
          <div className="landing-hero-context-header">
            <div>
              <span className="landing-hero-context-label">
                Security workflow
              </span>

              <strong>
                From signal to action
              </strong>
            </div>

            <span className="landing-hero-live">
              <span aria-hidden="true" />
              Operational
            </span>
          </div>


          <div className="landing-hero-context-items">
            {capabilitySignals.map(
              (
                {
                  label,
                  value,
                },
                index
              ) => (
                <div
                  className="landing-hero-context-item"
                  key={label}
                >
                  <span className="landing-hero-context-number">
                    {String(
                      index + 1
                    ).padStart(
                      2,
                      "0"
                    )}
                  </span>

                  <div>
                    <span>
                      {label}
                    </span>

                    <strong>
                      {value}
                    </strong>
                  </div>

                  <span
                    aria-hidden="true"
                    className="landing-hero-context-arrow"
                  >
                    →
                  </span>
                </div>
              )
            )}
          </div>


          <div className="landing-hero-context-footer">
            <div>
              <span>
                Security context
              </span>

              <strong>
                Connected
              </strong>
            </div>

            <div>
              <span>
                Response
              </span>

              <strong>
                Actionable
              </strong>
            </div>
          </div>
        </aside>
      </div>


      <div className="landing-hero-bottom">
        <span>
          Discover
        </span>

        <span
          aria-hidden="true"
          className="landing-hero-flow-line"
        />

        <span>
          Understand
        </span>

        <span
          aria-hidden="true"
          className="landing-hero-flow-line"
        />

        <span>
          Prioritize
        </span>

        <span
          aria-hidden="true"
          className="landing-hero-flow-line"
        />

        <span>
          Respond
        </span>

        <span
          aria-hidden="true"
          className="landing-hero-flow-line"
        />

        <span>
          Verify
        </span>
      </div>
    </section>
  );
}
