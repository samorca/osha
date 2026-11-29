import {
  Activity,
  CheckCircle2,
  Link2,
  ShieldCheck,
  TriangleAlert,
} from "lucide-react";

import {
  ContentArea,
  ContentGrid,
  ContentSection,
} from "@/components/layout/ContentArea";
import PageHeader from "@/components/layout/PageHeader";
import Card, {
  CardContent,
  CardHeader,
} from "@/components/ui/Card";
import EmptyState from "@/components/ui/EmptyState";
import StatusBadge from "@/components/ui/StatusBadge";
import StatusCard from "@/features/dashboard/components/StatusCard";
import DataSourceNavigation from "@/features/data-sources/components/DataSourceNavigation";
import IntegrationExplorer from "@/features/data-sources/integrations/components/IntegrationExplorer";
import type {
  IntegrationRecord,
} from "@/features/data-sources/integrations/components/IntegrationExplorer";

const INTEGRATIONS: IntegrationRecord[] = [];

export default function IntegrationsSourcesPage() {
  return (
    <ContentArea size="wide">
      <PageHeader
        eyebrow="Data Sources"
        title="Integrations"
        description="Review external event, incident, ticketing, chat, and webhook integrations and their delivery health."
        status={
          <StatusBadge
            status="unknown"
            label="Awaiting integration data"
            size="sm"
          />
        }
      />

      <DataSourceNavigation />

      <ContentSection
        title="Integration Status"
        description="Live delivery status and connection health reported by configured integrations."
      >
        <ContentGrid columns={4}>
          <StatusCard
            title="Connected"
            value="--"
            label="Integrations connected"
            icon={<CheckCircle2 size={16} strokeWidth={1.8} />}
            status="unknown"
            statusLabel="No data"
          />
          <StatusCard
            title="Healthy"
            value="--"
            label="Deliveries operating normally"
            icon={<ShieldCheck size={16} strokeWidth={1.8} />}
            status="unknown"
            statusLabel="No data"
          />
          <StatusCard
            title="Needs Attention"
            value="--"
            label="Failed or degraded integrations"
            icon={<TriangleAlert size={16} strokeWidth={1.8} />}
            status="unknown"
            statusLabel="No data"
          />
          <StatusCard
            title="Deliveries"
            value="--"
            label="Reported event deliveries"
            icon={<Activity size={16} strokeWidth={1.8} />}
            status="unknown"
            statusLabel="No data"
          />
        </ContentGrid>
      </ContentSection>

      <ContentSection
        title="Integration Inventory"
        description="Search configured integrations and inspect their event flow and delivery state."
      >
        <IntegrationExplorer integrations={INTEGRATIONS} />
      </ContentSection>

      <ContentGrid columns={12}>
        <Card className="content-span-7">
          <CardHeader
            title="Event Flow"
            description="Inbound and outbound event delivery across connected systems."
            icon={<Link2 size={16} strokeWidth={1.8} />}
          />
          <CardContent>
            <EmptyState
              title="No integration delivery data"
              description="Delivery volume, latency, retries, and recent failures will appear when integration telemetry is connected."
              icon={<Activity size={24} strokeWidth={1.8} />}
              bordered
            />
          </CardContent>
        </Card>
      </ContentGrid>
    </ContentArea>
  );
}
