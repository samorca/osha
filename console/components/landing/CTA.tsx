import Link from "./Link";


const closingPoints = [
  "Unify security visibility",
  "Prioritize risk with context",
  "Move findings into action",
] as const;


export function CTA() {
  return (
    <section
      aria-labelledby="landing-cta-title"
      className="landing-cta-section"
    >
      <div
        aria-hidden="true"
        className="landing-cta-glow landing-cta-glow-left"
      />

      <div
        aria-hidden="true"
        className="landing-cta-glow landing-cta-glow-right"
      />


      <div className="landing-cta-inner">
        <div className="landing-cta-copy">
          <span className="landing-cta-kicker">
            Turn visibility into action
          </span>

          <h2 id="landing-cta-title">
            Build a clearer picture
            <span>
              {" "}
              of your security posture.
            </span>
          </h2>

          <p>
            Bring assets, findings, vulnerabilities,
            scans, incidents, integrations, and
            remediation workflows into one security
            operations workspace.
          </p>


          <div
            aria-label="OSHA platform benefits"
            className="landing-cta-points"
          >
            {closingPoints.map(
              (point) => (
                <div key={point}>
                  <span
                    aria-hidden="true"
                    className="landing-cta-check"
                  >
                    ✓
                  </span>

                  <span>
                    {point}
                  </span>
                </div>
              )
            )}
          </div>
        </div>


        <div className="landing-cta-actions">
          <Link
            className="landing-cta-primary"
            href="/signup"
          >
            <span>
              Get started
            </span>

            <span
              aria-hidden="true"
              className="landing-cta-arrow"
            >
              →
            </span>
          </Link>

          <Link
            className="landing-cta-secondary"
            href="/login"
          >
            Sign in
          </Link>

          <small>
            Already have an OSHA account?
            Sign in to continue to your workspace.
          </small>
        </div>
      </div>


      <div
        aria-hidden="true"
        className="landing-cta-decoration"
      >
        <div className="landing-cta-decoration-node">
          <span>
            Assets
          </span>
        </div>

        <span className="landing-cta-decoration-line" />

        <div className="landing-cta-decoration-node is-primary">
          <span>
            OSHA
          </span>
        </div>

        <span className="landing-cta-decoration-line" />

        <div className="landing-cta-decoration-node">
          <span>
            Response
          </span>
        </div>
      </div>
    </section>
  );
}
