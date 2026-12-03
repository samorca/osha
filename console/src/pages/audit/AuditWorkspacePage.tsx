import {
  ContentArea,
} from "@/components/layout/ContentArea";
import PageHeader from "@/components/layout/PageHeader";
import StatusBadge from "@/components/ui/StatusBadge";
import AuditNavigation from "@/features/audit/components/AuditNavigation";
import AccessAuditPanel from "@/features/audit/access/components/AccessAuditPanel";
import DecisionAuditExplorer from "@/features/audit/decisions/components/DecisionAuditExplorer";
import AuditExportPanel from "@/features/audit/exports/components/AuditExportPanel";
import AuditRetentionPanel from "@/features/audit/retention/components/AuditRetentionPanel";

import "./AuditPage.css";

type AuditWorkspaceSection =
  | "access"
  | "decisions"
  | "exports"
  | "retention";

interface AuditWorkspacePageProps {
  section: AuditWorkspaceSection;
}

const SECTION_TITLES: Record<AuditWorkspaceSection, string> = {
  access: "Access",
  decisions: "Decisions",
  exports: "Exports",
  retention: "Retention",
};

export default function AuditWorkspacePage({
  section,
}: AuditWorkspacePageProps) {
  return (
    <ContentArea
      size="wide"
      className="audit-page"
    >
      <PageHeader
        eyebrow="Audit"
        title={SECTION_TITLES[section]}
        status={
          <StatusBadge
            status="unknown"
            label="Awaiting data"
            size="sm"
            showDot
          />
        }
      />

      <AuditNavigation />

      {section === "access" && (
        <AccessAuditPanel />
      )}

      {section === "decisions" && (
        <DecisionAuditExplorer decisions={[]} />
      )}

      {section === "exports" && (
        <AuditExportPanel />
      )}

      {section === "retention" && (
        <AuditRetentionPanel />
      )}
    </ContentArea>
  );
}

export function AuditAccessPage() {
  return <AuditWorkspacePage section="access" />;
}

export function AuditDecisionsPage() {
  return <AuditWorkspacePage section="decisions" />;
}

export function AuditExportsPage() {
  return <AuditWorkspacePage section="exports" />;
}

export function AuditRetentionPage() {
  return <AuditWorkspacePage section="retention" />;
}
