import Link from "./Link";


const footerGroups = [
  {
    title: "Product",
    links: [
      {
        label: "Overview",
        href: "/product",
      },
      {
        label: "Findings",
        href: "/product#product-findings",
      },
      {
        label: "Asset Inventory",
        href: "/product#product-assets",
      },
      {
        label: "Vulnerabilities",
        href: "/product#product-vulnerabilities",
      },
      {
        label: "Scanning",
        href: "/product#product-scans",
      },
      {
        label: "Incidents",
        href: "/product#product-incidents",
      },
    ],
  },

  {
    title: "Platform",
    links: [
      {
        label: "Integrations",
        href: "/sources/integrations",
      },
      {
        label: "Automation",
        href: "/automation",
      },
      {
        label: "Reporting",
        href: "/audit/exports",
      },
      {
        label: "API",
        href: "/docs",
      },
      {
        label: "Webhooks",
        href: "/settings/api",
      },
      {
        label: "Identity",
        href: "/security",
      },
    ],
  },

  {
    title: "Resources",
    links: [
      {
        label: "Documentation",
        href: "/docs",
      },
      {
        label: "API Documentation",
        href: "/docs",
      },
      {
        label: "Guides",
        href: "/solutions",
      },
      {
        label: "Changelog",
        href: "/docs",
      },
    ],
  },

  {
    title: "Security",
    links: [
      {
        label: "Security Overview",
        href: "/security",
      },
      {
        label: "Trust Center",
        href: "/security",
      },
      {
        label: "Responsible Disclosure",
        href: "/security",
      },
    ],
  },

  {
    title: "Company",
    links: [
      {
        label: "About",
        href: "/",
      },
      {
        label: "Contact",
        href: "/#landing-cta-title",
      },
      {
        label: "Pricing",
        href: "/signup",
      },
    ],
  },
] as const;


const legalLinks = [
  {
    label: "Privacy",
    href: "/#security",
  },
  {
    label: "Terms",
    href: "/#security",
  },
  {
    label: "Cookie Policy",
    href: "/#security",
  },
] as const;


export function Footer() {
  const currentYear = new Date().getFullYear();

  return (
    <footer className="landing-footer">
      <div className="landing-footer-inner">
        <div className="landing-footer-main">
          <div className="landing-footer-brand">
            <Link
              aria-label="OSHA home"
              className="landing-footer-logo"
              href="/"
            >
              <span
                aria-hidden="true"
                className="landing-footer-logo-mark"
              >
                O
              </span>

              <span className="landing-footer-logo-copy">
                <strong>
                  OSHA
                </strong>

                <small>
                  Security Platform
                </small>
              </span>
            </Link>


            <p>
              Operational security visibility,
              prioritization, investigation, and
              response in one connected platform.
            </p>


            <div className="landing-footer-status">
              <span
                aria-hidden="true"
                className="landing-footer-status-dot"
              />

              <span>
                Platform architecture in development
              </span>
            </div>
          </div>


          <nav
            aria-label="Footer navigation"
            className="landing-footer-navigation"
          >
            {footerGroups.map(
              ({
                title,
                links,
              }) => (
                <div
                  className="landing-footer-column"
                  key={title}
                >
                  <h2>
                    {title}
                  </h2>

                  <ul>
                    {links.map(
                      ({
                        label,
                        href,
                      }) => (
                        <li key={href}>
                          <Link href={href}>
                            {label}
                          </Link>
                        </li>
                      )
                    )}
                  </ul>
                </div>
              )
            )}
          </nav>
        </div>


        <div className="landing-footer-divider" />


        <div className="landing-footer-lower">
          <div className="landing-footer-copyright">
            <span>
              © {currentYear} OSHA
            </span>

            <span
              aria-hidden="true"
              className="landing-footer-lower-divider"
            />

            <span>
              Security operations,
              unified.
            </span>
          </div>


          <nav
            aria-label="Legal navigation"
            className="landing-footer-legal"
          >
            {legalLinks.map(
              ({
                label,
                href,
              }) => (
                <Link
                  href={href}
                  key={href}
                >
                  {label}
                </Link>
              )
            )}
          </nav>
        </div>
      </div>
    </footer>
  );
}
