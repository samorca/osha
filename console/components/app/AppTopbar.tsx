"use client";

import Link from "next/link";

import {
  useEffect,
  useRef,
  useState,
} from "react";


type OpenMenu =
  | "create"
  | "environment"
  | "notifications"
  | "user"
  | null;


const environments = [
  {
    name: "All environments",
    description: "Organization-wide posture",
    color: "blue",
  },
  {
    name: "Production",
    description: "Production resources",
    color: "green",
  },
  {
    name: "Staging",
    description: "Pre-production resources",
    color: "amber",
  },
  {
    name: "Development",
    description: "Development resources",
    color: "violet",
  },
] as const;


const notifications = [
  {
    id: "notification-1",
    severity: "critical",
    title: "Critical finding detected",
    description:
      "Production database is publicly reachable.",
    time: "2m",
  },
  {
    id: "notification-2",
    severity: "high",
    title: "Integration degraded",
    description:
      "AWS Production synchronization failed.",
    time: "18m",
  },
  {
    id: "notification-3",
    severity: "success",
    title: "Scan completed",
    description:
      "Production APIs discovered 3 new findings.",
    time: "1h",
  },
] as const;


const createActions = [
  {
    label: "Start scan",
    description:
      "Create a new security assessment",
    href: "/app/scans/new",
    icon: "⌁",
  },
  {
    label: "Create incident",
    description:
      "Open a security investigation",
    href: "/app/incidents/new",
    icon: "!",
  },
  {
    label: "Create report",
    description:
      "Generate a security report",
    href: "/app/reports/new",
    icon: "▤",
  },
  {
    label: "Create automation",
    description:
      "Build a response workflow",
    href: "/app/automation/new",
    icon: "↯",
  },
] as const;


export function AppTopbar() {
  const [
    openMenu,
    setOpenMenu,
  ] = useState<OpenMenu>(
    null
  );


  const [
    environment,
    setEnvironment,
  ] = useState(
    "Production"
  );


  const topbarRef = useRef<
    HTMLElement | null
  >(
    null
  );


  useEffect(() => {
    const handleClickOutside = (
      event: MouseEvent
    ) => {
      if (
        topbarRef.current
        && !topbarRef.current.contains(
          event.target as Node
        )
      ) {
        setOpenMenu(
          null
        );
      }
    };


    const handleEscape = (
      event: KeyboardEvent
    ) => {
      if (
        event.key === "Escape"
      ) {
        setOpenMenu(
          null
        );
      }
    };


    const handleSearchShortcut = (
      event: KeyboardEvent
    ) => {
      const modifier = (
        event.metaKey
        || event.ctrlKey
      );


      if (
        modifier
        && event.key.toLowerCase()
        === "k"
      ) {
        event.preventDefault();

        window.dispatchEvent(
          new Event(
            "osha:command:open"
          )
        );
      }
    };


    document.addEventListener(
      "mousedown",
      handleClickOutside
    );

    window.addEventListener(
      "keydown",
      handleEscape
    );

    window.addEventListener(
      "keydown",
      handleSearchShortcut
    );


    return () => {
      document.removeEventListener(
        "mousedown",
        handleClickOutside
      );

      window.removeEventListener(
        "keydown",
        handleEscape
      );

      window.removeEventListener(
        "keydown",
        handleSearchShortcut
      );
    };
  }, []);


  function toggleMenu(
    menu: Exclude<
      OpenMenu,
      null
    >
  ) {
    setOpenMenu(
      (current) => (
        current === menu
          ? null
          : menu
      )
    );
  }


  function openSidebar() {
    window.dispatchEvent(
      new Event(
        "osha:sidebar:open"
      )
    );
  }


  function openCommandPalette() {
    setOpenMenu(
      null
    );

    window.dispatchEvent(
      new Event(
        "osha:command:open"
      )
    );
  }


  return (
    <header
      className="app-topbar"
      ref={
        topbarRef
      }
    >
      <div className="app-topbar-left">
        <button
          aria-label="Open navigation"
          className="app-topbar-mobile-menu"
          onClick={
            openSidebar
          }
          type="button"
        >
          <span />
          <span />
          <span />
        </button>


        <button
          aria-label="Search OSHA"
          className="app-topbar-search"
          onClick={
            openCommandPalette
          }
          type="button"
        >
          <span
            aria-hidden="true"
            className="app-topbar-search-icon"
          >
            ⌕
          </span>


          <span className="app-topbar-search-placeholder">
            Search OSHA...
          </span>


          <kbd>
            <span className="app-topbar-command-mac">
              ⌘
            </span>

            <span className="app-topbar-command-control">
              Ctrl
            </span>

            K
          </kbd>
        </button>
      </div>


      <div className="app-topbar-actions">
        <div className="app-topbar-menu">
          <button
            aria-expanded={
              openMenu
              === "create"
            }
            className="app-topbar-create"
            onClick={() => {
              toggleMenu(
                "create"
              );
            }}
            type="button"
          >
            <span
              aria-hidden="true"
              className="app-topbar-create-plus"
            >
              +
            </span>

            <span className="app-topbar-create-label">
              Create
            </span>

            <span
              aria-hidden="true"
              className="app-topbar-chevron"
            >
              ▾
            </span>
          </button>


          {openMenu === "create" ? (
            <div className="app-topbar-dropdown app-create-dropdown">
              <DropdownHeader
                description="Start work in OSHA"
                title="Create"
              />


              <div className="app-create-list">
                {createActions.map(
                  (
                    action
                  ) => (
                    <Link
                      className="app-create-action"
                      href={
                        action.href
                      }
                      key={
                        action.href
                      }
                      onClick={() => {
                        setOpenMenu(
                          null
                        );
                      }}
                    >
                      <span
                        aria-hidden="true"
                        className="app-create-action-icon"
                      >
                        {
                          action.icon
                        }
                      </span>

                      <span>
                        <strong>
                          {
                            action.label
                          }
                        </strong>

                        <small>
                          {
                            action.description
                          }
                        </small>
                      </span>

                      <span
                        aria-hidden="true"
                        className="app-create-action-arrow"
                      >
                        →
                      </span>
                    </Link>
                  )
                )}
              </div>
            </div>
          ) : null}
        </div>


        <div className="app-topbar-menu">
          <button
            aria-expanded={
              openMenu
              === "environment"
            }
            className="app-topbar-environment"
            onClick={() => {
              toggleMenu(
                "environment"
              );
            }}
            type="button"
          >
            <span
              aria-hidden="true"
              className="app-topbar-environment-dot"
            />

            <span className="app-topbar-environment-copy">
              <small>
                Environment
              </small>

              <strong>
                {environment}
              </strong>
            </span>

            <span
              aria-hidden="true"
              className="app-topbar-chevron"
            >
              ▾
            </span>
          </button>


          {openMenu
          === "environment" ? (
            <div className="app-topbar-dropdown app-environment-dropdown">
              <DropdownHeader
                description="Filter your workspace"
                title="Environment"
              />


              <div className="app-environment-list">
                {environments.map(
                  (
                    item
                  ) => (
                    <button
                      className={
                        [
                          "app-environment-option",

                          environment
                          === item.name
                            ? "is-selected"
                            : "",
                        ]
                          .filter(Boolean)
                          .join(" ")
                      }
                      key={
                        item.name
                      }
                      onClick={() => {
                        setEnvironment(
                          item.name
                        );

                        setOpenMenu(
                          null
                        );
                      }}
                      type="button"
                    >
                      <span
                        aria-hidden="true"
                        className={`app-environment-indicator is-${item.color}`}
                      />

                      <span>
                        <strong>
                          {
                            item.name
                          }
                        </strong>

                        <small>
                          {
                            item.description
                          }
                        </small>
                      </span>

                      {environment
                      === item.name ? (
                        <span
                          aria-hidden="true"
                          className="app-environment-check"
                        >
                          ✓
                        </span>
                      ) : null}
                    </button>
                  )
                )}
              </div>
            </div>
          ) : null}
        </div>


        <Link
          aria-label="Help and documentation"
          className="app-topbar-icon-button app-topbar-help"
          href="/docs"
          title="Help"
        >
          ?
        </Link>


        <div className="app-topbar-menu">
          <button
            aria-expanded={
              openMenu
              === "notifications"
            }
            aria-label="Notifications"
            className="app-topbar-icon-button app-topbar-notifications"
            onClick={() => {
              toggleMenu(
                "notifications"
              );
            }}
            type="button"
          >
            <span aria-hidden="true">
              ◌
            </span>

            <span className="app-topbar-notification-count">
              3
            </span>
          </button>


          {openMenu
          === "notifications" ? (
            <div className="app-topbar-dropdown app-notification-dropdown">
              <div className="app-notification-header">
                <div>
                  <strong>
                    Notifications
                  </strong>

                  <span>
                    3 unread
                  </span>
                </div>

                <button
                  type="button"
                >
                  Mark all read
                </button>
              </div>


              <div className="app-notification-list">
                {notifications.map(
                  (
                    notification
                  ) => (
                    <Link
                      className="app-notification-item"
                      href="/app/notifications"
                      key={
                        notification.id
                      }
                      onClick={() => {
                        setOpenMenu(
                          null
                        );
                      }}
                    >
                      <span
                        aria-hidden="true"
                        className={`app-notification-severity is-${notification.severity}`}
                      />

                      <span className="app-notification-copy">
                        <strong>
                          {
                            notification.title
                          }
                        </strong>

                        <span>
                          {
                            notification.description
                          }
                        </span>

                        <small>
                          {
                            notification.time
                          }
                        </small>
                      </span>
                    </Link>
                  )
                )}
              </div>


              <Link
                className="app-notification-footer"
                href="/app/notifications"
                onClick={() => {
                  setOpenMenu(
                    null
                  );
                }}
              >
                View all notifications

                <span aria-hidden="true">
                  →
                </span>
              </Link>
            </div>
          ) : null}
        </div>


        <div className="app-topbar-divider" />


        <div className="app-topbar-menu">
          <button
            aria-expanded={
              openMenu
              === "user"
            }
            className="app-topbar-user"
            onClick={() => {
              toggleMenu(
                "user"
              );
            }}
            type="button"
          >
            <span className="app-topbar-avatar">
              AS
            </span>

            <span className="app-topbar-user-copy">
              <strong>
                Alice Smith
              </strong>

              <small>
                Administrator
              </small>
            </span>

            <span
              aria-hidden="true"
              className="app-topbar-chevron"
            >
              ▾
            </span>
          </button>


          {openMenu === "user" ? (
            <div className="app-topbar-dropdown app-user-dropdown">
              <div className="app-user-summary">
                <span className="app-user-summary-avatar">
                  AS
                </span>

                <div>
                  <strong>
                    Alice Smith
                  </strong>

                  <span>
                    alice@acme.com
                  </span>
                </div>
              </div>


              <div className="app-user-organization">
                <span>
                  Organization
                </span>

                <strong>
                  Acme Corporation
                </strong>
              </div>


              <div className="app-user-menu-links">
                <Link
                  href="/app/account"
                  onClick={() => {
                    setOpenMenu(
                      null
                    );
                  }}
                >
                  <span aria-hidden="true">
                    ○
                  </span>

                  My account
                </Link>

                <Link
                  href="/app/account/security"
                  onClick={() => {
                    setOpenMenu(
                      null
                    );
                  }}
                >
                  <span aria-hidden="true">
                    ◇
                  </span>

                  Security
                </Link>

                <Link
                  href="/app/settings"
                  onClick={() => {
                    setOpenMenu(
                      null
                    );
                  }}
                >
                  <span aria-hidden="true">
                    ⚙
                  </span>

                  Settings
                </Link>
              </div>


              <div className="app-user-menu-divider" />


              <Link
                className="app-user-signout"
                href="/login"
              >
                <span aria-hidden="true">
                  ←
                </span>

                Sign out
              </Link>
            </div>
          ) : null}
        </div>
      </div>
    </header>
  );
}


type DropdownHeaderProps = {
  title: string;
  description: string;
};


function DropdownHeader({
  title,
  description,
}: DropdownHeaderProps) {
  return (
    <div className="app-dropdown-header">
      <strong>
        {title}
      </strong>

      <span>
        {description}
      </span>
    </div>
  );
}
