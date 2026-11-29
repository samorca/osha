import type {
  Metadata,
} from "next";

import type {
  ReactNode,
} from "react";

import {
  AppSidebar,
} from "@/components/app/AppSidebar";

import {
  AppTopbar,
} from "@/components/app/AppTopbar";

import "./app-shell.css";


export const metadata: Metadata = {
  title: {
    default: "Overview",
    template: "%s | OSHA",
  },

  description:
    "OSHA security operations workspace.",
};


type AppLayoutProps = Readonly<{
  children: ReactNode;
}>;


export default function AppLayout({
  children,
}: AppLayoutProps) {
  return (
    <div className="app-shell">
      <a
        className="app-skip-link"
        href="#main-content"
      >
        Skip to main content
      </a>


      <AppSidebar />


      <div className="app-shell-content">
        <AppTopbar />


        <main
          className="app-main"
          id="main-content"
        >
          <div className="app-main-inner">
            {children}
          </div>
        </main>
      </div>
    </div>
  );
}
