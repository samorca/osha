import {
  Bell,
  ChevronDown,
  Clock3,
  Search,
  Server,
} from "lucide-react";


/* =========================================================
   OSHA Console
   Top Application Bar
   ========================================================= */

export function TopBar() {
  return (
    <header className="topbar">
      <div className="topbar__left">
        <button
          type="button"
          className="topbar__environment"
          aria-label="Select infrastructure environment"
        >
          <Server
            size={17}
            strokeWidth={1.8}
            aria-hidden="true"
          />

          <span className="topbar__environment-copy">
            <span className="topbar__environment-label">
              Environment
            </span>

            <span className="topbar__environment-value">
              All infrastructure
            </span>
          </span>

          <ChevronDown
            size={15}
            strokeWidth={1.8}
            aria-hidden="true"
          />
        </button>

        <div
          className="topbar__divider"
          aria-hidden="true"
        />

        <button
          type="button"
          className="topbar__time-range"
          aria-label="Select time range"
        >
          <Clock3
            size={16}
            strokeWidth={1.8}
            aria-hidden="true"
          />

          <span>
            Last 1 hour
          </span>

          <ChevronDown
            size={14}
            strokeWidth={1.8}
            aria-hidden="true"
          />
        </button>
      </div>

      <div className="topbar__center">
        <button
          type="button"
          className="topbar__search"
          aria-label="Open global search"
        >
          <Search
            size={17}
            strokeWidth={1.8}
            aria-hidden="true"
          />

          <span className="topbar__search-text">
            Search resources, incidents, anomalies...
          </span>

          <span
            className="topbar__search-shortcut"
            aria-hidden="true"
          >
            /
          </span>
        </button>
      </div>

      <div className="topbar__right">
        <div
          className="topbar__connection"
          title="Console connection"
        >
          <span
            className="topbar__connection-dot"
            aria-hidden="true"
          />

          <span className="topbar__connection-label">
            Console
          </span>
        </div>

        <button
          type="button"
          className="topbar__icon-button"
          aria-label="Notifications"
          title="Notifications"
        >
          <Bell
            size={18}
            strokeWidth={1.8}
            aria-hidden="true"
          />
        </button>

        <button
          type="button"
          className="topbar__account"
          aria-label="Open account menu"
        >
          <span
            className="topbar__avatar"
            aria-hidden="true"
          >
            S
          </span>

          <ChevronDown
            size={14}
            strokeWidth={1.8}
            aria-hidden="true"
          />
        </button>
      </div>
    </header>
  );
}


export default TopBar;
