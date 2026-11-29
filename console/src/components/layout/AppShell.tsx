import {
  Outlet,
} from "react-router-dom";
import {
  useState,
} from "react";

import Sidebar from "@/components/layout/Sidebar";
import TopBar from "@/components/layout/TopBar";

import "./AppShell.css";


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
 */
export function AppShell() {
  const [
    sidebarCollapsed,
    setSidebarCollapsed,
  ] = useState(false);

  return (
    <div
      className={[
        "osha-theme",
        "app-shell",
        sidebarCollapsed
          ? "app-shell--sidebar-collapsed"
          : "",
      ].filter(Boolean).join(" ")}
    >
      <a className="app-shell__skip-link" href="#main-content">
        Skip to content
      </a>

      <aside
        className="app-shell__sidebar"
        aria-label="Primary navigation"
      >
        <Sidebar
          collapsed={sidebarCollapsed}
          onToggle={() =>
            setSidebarCollapsed(
              (collapsed) => !collapsed,
            )
          }
        />
      </aside>

      <div className="app-shell__workspace">
        <TopBar />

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
