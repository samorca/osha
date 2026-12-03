import type { RouteObject } from "react-router-dom";
import { PreviewDirectory, PreviewLayout } from "./PreviewLayout";

export const previewRoute: RouteObject = {
  path: "/preview",
  element: <PreviewLayout />,
  children: [
    { index: true, element: <PreviewDirectory /> },
    { path: "overview", lazy: async () => ({ Component: (await import("../app/page")).default }) },
    { path: "assets", lazy: async () => ({ Component: (await import("../../../app/app/assets/page")).default }) },
    { path: "vulnerabilities", lazy: async () => ({ Component: (await import("../../../app/app/vulnerabilities/page")).default }) },
    ...(["assets", "vulnerabilities", "findings", "incidents"] as const).map((collection) => ({
      path: `${collection}/:id${collection === "incidents" || collection === "findings" ? "?" : ""}`,
      lazy: async () => {
        const { SampleRecordPage } = await import("./SampleRecordPage");
        return { element: <SampleRecordPage collection={collection} /> };
      },
    })),
    { path: "integrations", lazy: async () => ({ Component: (await import("@/pages/data-sources/IntegrationsPage")).default }) },
    ...(["access", "decisions", "exports", "retention"] as const).map((section) => ({
      path: `audit/${section}`,
      lazy: async () => {
        const { default: AuditWorkspacePage } = await import("@/pages/audit/AuditWorkspacePage");
        return { element: <AuditWorkspacePage section={section} /> };
      },
    })),
    { path: "feed-unavailable", lazy: async () => {
      const { default: Unavailable } = await import("@/pages/observability/ObservabilityUnavailablePage");
      return { element: <Unavailable title="Example feed" description="Preview of the unavailable-data state." /> };
    } },
  ],
};
