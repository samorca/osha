"use client";

import Link from "next/link";

import {
  usePathname,
} from "next/navigation";

import {
  useEffect,
  useState,
} from "react";


type NavigationItem = {
  label: string;
  href: string;
  icon: string;
  badge?: string;
  exact?: boolean;
};


type NavigationGroup = {
  label: string;
  items: readonly NavigationItem[];
};


const navigationGroups:
  readonly NavigationGroup[] = [
    {
      label: "Workspace",

      items: [
        {
          label: "Overview",
          href: "/app",
          icon: "◫",
          exact: true,
        },
        {
          label: "Findings",
          href: "/app/findings",
          icon: "◎",
          badge: "82",
        },
        {
          label: "Assets",
          href: "/app/assets",
          icon: "◇",
        },
        {
          label: "Vulnerabilities",
          href: "/app/vulnerabilities",
          icon: "△",
        },
        {
          label: "Scans",
          href: "/app/scans",
          icon: "⌁",
        },
        {
          label: "Incidents",
          href: "/app/incidents",
          icon: "!",
          badge: "7",
        },
      ],
    },

    {
      label: "Operations",

      items: [
        {
          label: "Compliance",
          href: "/app/compliance",
          icon: "✓",
        },
        {
          label: "Reports",
          href: "/app/reports",
          icon: "▤",
        },
        {
          label: "Integrations",
          href: "/app/integrations",
          icon: "⌘",
        },
        {
          label: "Automation",
          href: "/app/automation",
          icon: "↯",
        },
      ],
    },

    {
      label: "Governance",

      items: [
        {
          label: "Activity",
          href: "/app/activity",
          icon: "◷",
        },
        {
          label: "Audit",
          href: "/app/audit",
          icon: "≡",
        },
      ],
    },
  ];


const settingsNavigation:
  readonly NavigationItem[] = [
    {
      label: "Settings",
      href: "/app/settings",
      icon: "⚙",
    },
  ];


function routeIsActive(
  pathname: string,
  item: NavigationItem
): boolean {
  if (item.exact) {
    return pathname === item.href;
  }


  return (
    pathname === item.href
    || pathname.startsWith(
      `${item.href}/`
    )
  );
}


export function AppSidebar() {
  const pathname = usePathname();


  const [
    collapsed,
    setCollapsed,
  ] = useState(false);


  const [
    mobileOpen,
    setMobileOpen,
  ] = useState(false);


  useEffect(() => {
    const handleOpen = () => {
      setMobileOpen(
        true
      );
    };


    const handleClose = () => {
      setMobileOpen(
        false
      );
    };


    window.addEventListener(
      "osha:sidebar:open",
      handleOpen
    );

    window.addEventListener(
      "osha:sidebar:close",
      handleClose
    );


    return () => {
      window.removeEventListener(
        "osha:sidebar:open",
        handleOpen
      );

      window.removeEventListener(
        "osha:sidebar:close",
        handleClose
      );
    };
  }, []);


  useEffect(() => {
    setMobileOpen(
      false
    );
  }, [
    pathname,
  ]);


  useEffect(() => {
    if (!mobileOpen) {
      return;
    }


    const previousOverflow = (
      document.body.style.overflow
    );


    document.body.style.overflow = (
      "hidden"
    );


    const handleEscape = (
      event: KeyboardEvent
    ) => {
      if (
        event.key === "Escape"
      ) {
        setMobileOpen(
          false
        );
      }
    };


    window.addEventListener(
      "keydown",
      handleEscape
    );


    return () => {
      document.body.style.overflow = (
        previousOverflow
      );

      window.removeEventListener(
        "keydown",
        handleEscape
      );
    };
  }, [
    mobileOpen,
  ]);


  function closeMobile() {
    setMobileOpen(
      false
    );
  }


  return (
    <>
      <div
        aria-hidden={!mobileOpen}
        className={
          [
            "app-sidebar-overlay",

            mobileOpen
              ? "is-open"
              : "",
          ]
            .filter(Boolean)
            .join(" ")
        }
        onClick={
          closeMobile
        }
      />


      <aside
        aria-label="OSHA application navigation"
        className={
          [
            "app-sidebar",

            collapsed
              ? "is-collapsed"
              : "",

            mobileOpen
              ? "is-mobile-open"
              : "",
          ]
            .filter(Boolean)
            .join(" ")
        }
      >
        <div className="app-sidebar-header">
          <Link
            aria-label="OSHA overview"
            className="app-sidebar-brand"
            href="/app"
            onClick={
              closeMobile
            }
          >
            <span
              aria-hidden="true"
              className="app-sidebar-brand-mark"
            >
              O
            </span>


            <span className="app-sidebar-brand-copy">
              <strong>
                OSHA
              </strong>

              <small>
                Security Platform
              </small>
            </span>
          </Link>


          <button
            aria-label="Close navigation"
            className="app-sidebar-mobile-close"
            onClick={
              closeMobile
            }
            type="button"
          >
            ×
          </button>
        </div>


        <nav
          aria-label="Primary application navigation"
          className="app-sidebar-navigation"
        >
          {navigationGroups.map(
            (
              group
            ) => (
              <NavigationGroupBlock
                collapsed={
                  collapsed
                }
                group={
                  group
                }
                key={
                  group.label
                }
                pathname={
                  pathname
                }
              />
            )
          )}


          <div className="app-sidebar-divider" />


          <div className="app-sidebar-group">
            <span className="app-sidebar-group-label">
              {collapsed
                ? "•••"
                : "Configuration"}
            </span>


            {settingsNavigation.map(
              (
                item
              ) => (
                <SidebarLink
                  collapsed={
                    collapsed
                  }
                  item={
                    item
                  }
                  key={
                    item.href
                  }
                  pathname={
                    pathname
                  }
                />
              )
            )}
          </div>
        </nav>


        <div className="app-sidebar-footer">
          <button
            aria-label={
              collapsed
                ? "Expand sidebar"
                : "Collapse sidebar"
            }
            className="app-sidebar-collapse"
            onClick={() => {
              setCollapsed(
                (current) =>
                  !current
              );
            }}
            title={
              collapsed
                ? "Expand sidebar"
                : "Collapse sidebar"
            }
            type="button"
          >
            <span
              aria-hidden="true"
              className="app-sidebar-collapse-icon"
            >
              {collapsed
                ? "→"
                : "←"}
            </span>


            <span className="app-sidebar-collapse-label">
              Collapse
            </span>
          </button>


          <div className="app-sidebar-organization">
            <div
              aria-hidden="true"
              className="app-sidebar-organization-logo"
            >
              AC
            </div>


            <div className="app-sidebar-organization-copy">
              <strong>
                Acme Corporation
              </strong>

              <span>
                Production workspace
              </span>
            </div>


            <button
              aria-label="Switch organization"
              className="app-sidebar-organization-action"
              title="Switch organization"
              type="button"
            >
              <span aria-hidden="true">
                ⋯
              </span>
            </button>
          </div>


          <div className="app-sidebar-system-status">
            <span
              aria-hidden="true"
              className="app-sidebar-health-dot"
            />


            <span className="app-sidebar-system-copy">
              <strong>
                Platform healthy
              </strong>

              <small>
                All systems operational
              </small>
            </span>
          </div>
        </div>
      </aside>
    </>
  );
}


type NavigationGroupBlockProps = {
  group: NavigationGroup;
  pathname: string;
  collapsed: boolean;
};


function NavigationGroupBlock({
  group,
  pathname,
  collapsed,
}: NavigationGroupBlockProps) {
  return (
    <div className="app-sidebar-group">
      <span className="app-sidebar-group-label">
        {collapsed
          ? "•••"
          : group.label}
      </span>


      {group.items.map(
        (
          item
        ) => (
          <SidebarLink
            collapsed={
              collapsed
            }
            item={
              item
            }
            key={
              item.href
            }
            pathname={
              pathname
            }
          />
        )
      )}
    </div>
  );
}


type SidebarLinkProps = {
  item: NavigationItem;
  pathname: string;
  collapsed: boolean;
};


function SidebarLink({
  item,
  pathname,
  collapsed,
}: SidebarLinkProps) {
  const active = routeIsActive(
    pathname,
    item
  );


  return (
    <Link
      aria-current={
        active
          ? "page"
          : undefined
      }
      className={
        [
          "app-sidebar-link",

          active
            ? "is-active"
            : "",
        ]
          .filter(Boolean)
          .join(" ")
      }
      href={
        item.href
      }
      title={
        collapsed
          ? item.label
          : undefined
      }
    >
      <span
        aria-hidden="true"
        className="app-sidebar-link-icon"
      >
        {item.icon}
      </span>


      <span className="app-sidebar-link-label">
        {item.label}
      </span>


      {item.badge ? (
        <span className="app-sidebar-link-badge">
          {item.badge}
        </span>
      ) : null}
    </Link>
  );
}
