import Link from "./Link";


const securityControls = [
  {
    number: "01",
    title: "Tenant isolation",
    description:
      "Security context is tied to authenticated organization membership, with tenant-aware authorization at the API and persistence boundaries.",
    status: "Architecture",
  },
  {
    number: "02",
    title: "Explicit authorization",
    description:
      "Roles resolve to explicit permissions, allowing sensitive operations to require dedicated server-side capabilities instead of UI-only controls.",
    status: "RBAC",
  },
  {
    number: "03",
    title: "Protected credentials",
    description:
      "Passwords, API credentials, signing keys, refresh tokens, and integration secrets follow separate storage and lifecycle boundaries.",
    status: "Secrets",
  },
  {
    number: "04",
    title: "Standards-based identity",
    description:
      "OSHA Identity is being designed around OAuth authorization, OpenID Connect, short-lived access tokens, sessions, MFA, and passkeys.",
    status: "Identity",
  },
  {
    number: "05",
    title: "Auditable operations",
    description:
      "Administrative and security-sensitive operations are designed to preserve actor, tenant, resource, correlation, and lifecycle metadata.",
    status: "Audit",
  },
] as const;


const architectureItems = [
  {
    label: "Authentication",
    value: "Identity + MFA",
    tone: "blue",
  },
  {
    label: "Authorization",
    value: "Roles + Permissions",
    tone: "violet",
  },
  {
    label: "Tenant context",
    value: "Membership",
    tone: "cyan",
  },
  {
    label: "Credentials",
    value: "Protected lifecycle",
    tone: "green",
  },
] as const;


const securityFeatures = [
  "Server-side permission enforcement",
  "Organization and membership boundaries",
  "Short-lived access-token architecture",
  "Refresh-token rotation design",
  "Passkey and MFA support",
  "Protected signing-key references",
  "Webhook HMAC signing",
  "Webhook destination controls",
  "Optimistic concurrency for administrative changes",
  "Security and administrative audit events",
] as const;


export function SecuritySection() {
  return (
    <section
      aria-labelledby="security-section-title"
      className="security-section"
      id="security"
    >
      <div
        aria-hidden="true"
        className="security-section-glow"
      />


      <div className="security-section-inner">
        <div className="security-section-heading">
          <div>
            <span className="security-section-kicker">
              Security by design
            </span>

            <h2 id="security-section-title">
              Security controls belong
              <span>
                {" "}
                in the architecture.
              </span>
            </h2>
          </div>

          <div className="security-section-heading-copy">
            <p>
              OSHA is being designed around explicit
              authorization, tenant isolation, protected
              credentials, standards-based identity, and
              auditable administrative operations.
            </p>

            <Link
              className="security-section-link"
              href="/security"
            >
              Explore security

              <span aria-hidden="true">
                →
              </span>
            </Link>
          </div>
        </div>


        <div className="security-section-main">
          <div className="security-section-architecture">
            <div className="security-architecture-header">
              <div>
                <span>
                  Security boundary
                </span>

                <strong>
                  Request authorization
                </strong>
              </div>

              <span className="security-architecture-status">
                <span aria-hidden="true" />
                Enforced
              </span>
            </div>


            <div className="security-architecture-flow">
              <ArchitectureNode
                label="Request"
                sublabel="Authenticated caller"
                icon="→"
              />

              <FlowConnector />

              <ArchitectureNode
                label="Principal"
                sublabel="Identity + tenant"
                icon="◎"
                active
              />

              <FlowConnector />

              <ArchitectureNode
                label="Permission"
                sublabel="Server evaluated"
                icon="✓"
                active
              />

              <FlowConnector />

              <ArchitectureNode
                label="Resource"
                sublabel="Tenant scoped"
                icon="◇"
              />
            </div>


            <div className="security-architecture-details">
              {architectureItems.map(
                ({
                  label,
                  value,
                  tone,
                }) => (
                  <div
                    className="security-architecture-detail"
                    key={label}
                  >
                    <span
                      aria-hidden="true"
                      className={`security-architecture-indicator security-architecture-indicator-${tone}`}
                    />

                    <div>
                      <span>
                        {label}
                      </span>

                      <strong>
                        {value}
                      </strong>
                    </div>
                  </div>
                )
              )}
            </div>


            <div className="security-architecture-principal">
              <div className="security-principal-title">
                <div
                  aria-hidden="true"
                  className="security-principal-icon"
                >
                  P
                </div>

                <div>
                  <span>
                    Resolved principal
                  </span>

                  <strong>
                    Authorized request context
                  </strong>
                </div>
              </div>


              <div className="security-principal-fields">
                <PrincipalField
                  label="subject_id"
                  value="user"
                />

                <PrincipalField
                  label="tenant_id"
                  value="organization"
                />

                <PrincipalField
                  label="session_id"
                  value="session"
                />

                <PrincipalField
                  label="permissions"
                  value="evaluated"
                />
              </div>
            </div>
          </div>


          <div className="security-section-controls">
            {securityControls.map(
              ({
                number,
                title,
                description,
                status,
              }) => (
                <article
                  className="security-control"
                  key={number}
                >
                  <div className="security-control-number">
                    {number}
                  </div>

                  <div className="security-control-copy">
                    <div className="security-control-title">
                      <h3>
                        {title}
                      </h3>

                      <span>
                        {status}
                      </span>
                    </div>

                    <p>
                      {description}
                    </p>
                  </div>
                </article>
              )
            )}
          </div>
        </div>


        <div className="security-section-features">
          <div className="security-features-heading">
            <span className="security-section-kicker">
              Defense in depth
            </span>

            <h3>
              Security across the platform boundary.
            </h3>
          </div>


          <div className="security-features-grid">
            {securityFeatures.map(
              (feature) => (
                <div
                  className="security-feature"
                  key={feature}
                >
                  <span
                    aria-hidden="true"
                    className="security-feature-check"
                  >
                    ✓
                  </span>

                  <span>
                    {feature}
                  </span>
                </div>
              )
            )}
          </div>
        </div>


        <div className="security-section-note">
          <div
            aria-hidden="true"
            className="security-section-note-icon"
          >
            i
          </div>

          <p>
            Security capabilities on this site describe the
            architecture and product direction being built.
            Certifications and third-party assurances will
            only be represented when they have actually been
            completed and verified.
          </p>

          <Link
            href="/security/policies"
          >
            Explore policies
            <span aria-hidden="true">
              →
            </span>
          </Link>
        </div>
      </div>
    </section>
  );
}


type ArchitectureNodeProps = {
  label: string;
  sublabel: string;
  icon: string;
  active?: boolean;
};


function ArchitectureNode({
  label,
  sublabel,
  icon,
  active = false,
}: ArchitectureNodeProps) {
  return (
    <div
      className={
        [
          "security-architecture-node",
          active
            ? "is-active"
            : "",
        ]
          .filter(Boolean)
          .join(" ")
      }
    >
      <span
        aria-hidden="true"
        className="security-architecture-node-icon"
      >
        {icon}
      </span>

      <strong>
        {label}
      </strong>

      <small>
        {sublabel}
      </small>
    </div>
  );
}


function FlowConnector() {
  return (
    <div
      aria-hidden="true"
      className="security-architecture-connector"
    >
      <span />
      <strong>
        →
      </strong>
    </div>
  );
}


type PrincipalFieldProps = {
  label: string;
  value: string;
};


function PrincipalField({
  label,
  value,
}: PrincipalFieldProps) {
  return (
    <div className="security-principal-field">
      <span>
        {label}
      </span>

      <strong>
        {value}
      </strong>
    </div>
  );
}
