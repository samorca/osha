import {
  Activity,
} from "lucide-react";

import {
  ContentArea,
  ContentSection,
} from "@/components/layout/ContentArea";

import PageHeader from "@/components/layout/PageHeader";

import EmptyState from "@/components/ui/EmptyState";
import StatusBadge from "@/components/ui/StatusBadge";

import ObservabilityNavigation from "@/features/observability/components/ObservabilityNavigation";

interface ObservabilityUnavailablePageProps {
  title: string;
  description: string;
}

export function ObservabilityUnavailablePage({
  title,
  description,
}: ObservabilityUnavailablePageProps) {
  return (
    <ContentArea size="wide">
      <PageHeader
        eyebrow="Observability"
        title={title}
        description={description}
        status={
          <StatusBadge
            status="unknown"
            label="Feed unavailable"
            size="sm"
          />
        }
      />

      <ObservabilityNavigation />

      <ContentSection>
        <EmptyState
          title={`${title} data unavailable`}
          description={`The backend does not currently expose a ${title.toLowerCase()} query feed. No sample data is shown.`}
          icon={
            <Activity
              size={25}
              strokeWidth={1.8}
            />
          }
          bordered
        />
      </ContentSection>
    </ContentArea>
  );
}

export default ObservabilityUnavailablePage;
