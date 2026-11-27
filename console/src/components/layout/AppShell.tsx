import {
  Outlet,
} from "react-router-dom";


/* =========================================================
   OSHA Console
   Application Shell
   ========================================================= */

/*
 * AppShell provides the permanent structural layout for
 * authenticated OSHA Console pages.
 *
 * Layout:
 *
 * ┌──────────────┬─────────────────────────────────────┐
 * │              │ TopBar                              │
 * │              ├─────────────────────────────────────┤
 * │   Sidebar    │                                     │
 * │              │ Page Content                        │
 * │              │                                     │
 * └──────────────┴─────────────────────────────────────┘
 *
 * Sidebar and TopBar will be mounted here once their
 * components are implemented.
 */

export function AppShell() {
  return (
    <div className="osha-theme app-shell">
      <aside
        className="app-shell__sidebar"
        aria-label="Primary navigation"
      >
        <div className="app-shell__brand">
          <div className="app-shell__brand-mark">
            O
          </div>

          <div className="app-shell__brand-text">
            <strong>OSHA</strong>
            <span>Operations Console</span>
          </div>
        </div>

        <div className="app-shell__sidebar-placeholder">
          Navigation
        </div>
      </aside>

      <div className="app-shell__workspace">
        <header className="app-shell__topbar">
          <div className="app-shell__topbar-context">
            <span className="text-secondary">
              Infrastructure Operations
            </span>
          </div>

          <div className="app-shell__topbar-status">
            <span className="live-indicator">
              Live
            </span>
          </div>
        </header>

        <main
          className="app-shell__content"
          id="main-content"
        >
          <Outlet />
        </main>
      </div>
    </div>
  );
}


export default AppShell;
