import {
  Boxes,
  CheckCircle2,
  Clock3,
  Layers3,
  RefreshCw,
  Server,
} from "lucide-react";

import { useMemo } from "react";
import { useQuery } from "@tanstack/react-query";

import {
  ContentArea,
  ContentGrid,
  ContentSection,
} from "@/components/layout/ContentArea";
import ErrorState from "@/components/feedback/ErrorState";
import PageHeader from "@/components/layout/PageHeader";
import Button from "@/components/ui/Button";
import Card, {
  CardContent,
  CardHeader,
} from "@/components/ui/Card";
import StatusBadge from "@/components/ui/StatusBadge";
import StatusCard from "@/features/dashboard/components/StatusCard";
import DataSourceNavigation from "@/features/data-sources/components/DataSourceNavigation";
import DataSourceExplorer from "@/features/data-sources/explorer/components/DataSourceExplorer";
import type {
  DataSourceRecord,
} from "@/features/data-sources/explorer/components/DataSourceExplorer";
import DataSourceHealthPanel from "@/features/data-sources/health/components/DataSourceHealthPanel";
import DataSourceCoverage from "@/features/data-sources/coverage/components/DataSourceCoverage";
import { getKubernetesTopology } from "@/services/api/endpoints";

import "./KubernetesSourcesPage.css";

export default function KubernetesSourcesPage() {
  const topologyQuery = useQuery({
    queryKey: ["kubernetes", "topology", "all"],
    queryFn: () => getKubernetesTopology(),
    refetchInterval: 30_000,
    retry: 1,
  });

  const sourceRecords = useMemo<DataSourceRecord[]>(() => {
    const topology = topologyQuery.data;
    if (!topology) {
      return [];
    }

    const resourceCount = Object.values(topology.summary).reduce(
      (total, count) => total + count,
      0,
    );

    return [{
      id: topology.cluster_name,
      name: topology.cluster_name,
      description: "Kubernetes inventory reported by the OSHA topology API.",
      category: "kubernetes",
      provider: "Kubernetes",
      state: "connected",
      health: "unknown",
      status: "info",
      enabled: true,
      authenticationType: "service-account",
      collector: "OSHA Kubernetes inventory",
      capabilities: ["discovery", "topology"],
      resourcesDiscovered: resourceCount,
      lastAttemptAt: topology.metadata.generated_at,
      lastSuccessfulCollectionAt: topology.metadata.generated_at,
      metadata: {
        namespaces: topology.summary.namespaces,
        nodes: topology.summary.nodes,
        pods: topology.summary.pods,
        deployments: topology.summary.deployments,
        services: topology.summary.services,
        ingresses: topology.summary.ingresses,
      },
    }];
  }, [topologyQuery.data]);

  const summary = topologyQuery.data?.summary;
  const resourceCount = summary
    ? Object.values(summary).reduce((total, count) => total + count, 0)
    : undefined;

  const health = topologyQuery.data
    ? {
        status: "info" as const,
        health: "unknown" as const,
        totalSources: 1,
        connectedSources: 1,
        resourcesDiscovered: resourceCount,
        lastCollectionAt: topologyQuery.data.metadata.generated_at,
        lastSuccessfulCollectionAt: topologyQuery.data.metadata.generated_at,
      }
    : undefined;

  return (
    <ContentArea size="wide" className="kubernetes-sources-page">
      <PageHeader
        eyebrow="Data Sources"
        title="Kubernetes Sources"
        description="Inspect the Kubernetes inventory collector, cluster connectivity, discovered resources, and topology visibility."
        status={
          <div className="kubernetes-sources-page__header-status">
            <StatusBadge
              status={topologyQuery.isError ? "critical" : topologyQuery.data ? "info" : "unknown"}
              label={
                topologyQuery.isError
                  ? "Inventory unavailable"
                  : topologyQuery.data
                    ? "Connected"
                    : "Loading inventory"
              }
              size="sm"
            />
            <span>
              {topologyQuery.data
                ? `Last collection ${new Date(topologyQuery.data.metadata.generated_at).toLocaleString()}`
                : "Live inventory status"}
            </span>
          </div>
        }
        actions={
          <Button
            variant="secondary"
            size="sm"
            loading={topologyQuery.isFetching}
            onClick={() => void topologyQuery.refetch()}
            leftIcon={<RefreshCw size={15} strokeWidth={1.8} />}
          >
            Refresh
          </Button>
        }
      />

      <DataSourceNavigation />

      <ContentSection
        title="Kubernetes Inventory"
        description="Current inventory returned by the Kubernetes topology API."
      >
        <ContentGrid columns={4}>
          <StatusCard
            title="Namespaces"
            value={summary?.namespaces ?? "--"}
            label="Visible namespaces"
            icon={<Layers3 size={16} strokeWidth={1.8} />}
            status={topologyQuery.data ? "info" : "unknown"}
            statusLabel={topologyQuery.data ? "Reported" : "No data"}
          />
          <StatusCard
            title="Nodes"
            value={summary?.nodes ?? "--"}
            label="Discovered cluster nodes"
            icon={<Server size={16} strokeWidth={1.8} />}
            status={topologyQuery.data ? "info" : "unknown"}
            statusLabel={topologyQuery.data ? "Reported" : "No data"}
          />
          <StatusCard
            title="Workloads"
            value={summary ? summary.pods + summary.deployments : "--"}
            label="Pods and deployments"
            icon={<Boxes size={16} strokeWidth={1.8} />}
            status={topologyQuery.data ? "info" : "unknown"}
            statusLabel={topologyQuery.data ? "Reported" : "No data"}
          />
          <StatusCard
            title="Services"
            value={summary?.services ?? "--"}
            label="Services discovered"
            icon={<CheckCircle2 size={16} strokeWidth={1.8} />}
            status={topologyQuery.data ? "info" : "unknown"}
            statusLabel={topologyQuery.data ? "Reported" : "No data"}
          />
        </ContentGrid>
      </ContentSection>

      {topologyQuery.isError && (
        <ErrorState
          title="Kubernetes inventory unavailable"
          description="The OSHA API could not retrieve the cluster topology. Check the collector connection and its read-only Kubernetes permissions."
          variant="server"
          error={topologyQuery.error}
          onRetry={() => void topologyQuery.refetch()}
          retrying={topologyQuery.isFetching}
          showTechnicalDetails
        />
      )}

      <ContentSection
        title="Cluster Source"
        description="A source record is shown only when the live topology API reports a cluster."
      >
        <DataSourceExplorer
          sources={sourceRecords}
          loading={topologyQuery.isLoading}
          initialCategory="kubernetes"
        />
      </ContentSection>

      <ContentSection
        title="Collection Health"
        description="Collector freshness and the latest successful inventory response."
      >
        <DataSourceHealthPanel
          health={health}
          title="Kubernetes Collection Health"
        />
      </ContentSection>

      <ContentGrid columns={12}>
        <Card className="content-span-6">
          <CardHeader
            title="Cluster Connection"
            description="Connection state is based on the live topology request."
            icon={<Server size={16} strokeWidth={1.8} />}
          />
          <CardContent>
            <div className="kubernetes-sources-page__connection">
              <div>
                <CheckCircle2 size={15} aria-hidden="true" />
                <span>Cluster</span>
                <strong>{topologyQuery.data?.cluster_name ?? "Not reported"}</strong>
              </div>
              <div>
                <Clock3 size={15} aria-hidden="true" />
                <span>Last response</span>
                <strong>
                  {topologyQuery.data
                    ? new Date(topologyQuery.data.metadata.generated_at).toLocaleString()
                    : "Not available"}
                </strong>
              </div>
            </div>
          </CardContent>
        </Card>

        <Card className="content-span-6">
          <CardHeader
            title="Resource Visibility"
            description="Objects included in the current inventory snapshot."
            icon={<Boxes size={16} strokeWidth={1.8} />}
          />
          <CardContent>
            <div className="kubernetes-sources-page__inventory-summary">
              <div><Layers3 size={15} aria-hidden="true" /><span>Namespaces</span><strong>{summary?.namespaces ?? "--"}</strong></div>
              <div><Server size={15} aria-hidden="true" /><span>Nodes</span><strong>{summary?.nodes ?? "--"}</strong></div>
              <div><Boxes size={15} aria-hidden="true" /><span>Pods</span><strong>{summary?.pods ?? "--"}</strong></div>
              <div><Boxes size={15} aria-hidden="true" /><span>Deployments</span><strong>{summary?.deployments ?? "--"}</strong></div>
              <div><CheckCircle2 size={15} aria-hidden="true" /><span>Services</span><strong>{summary?.services ?? "--"}</strong></div>
              <div><Layers3 size={15} aria-hidden="true" /><span>Total objects</span><strong>{resourceCount ?? "--"}</strong></div>
            </div>
          </CardContent>
        </Card>
      </ContentGrid>

      <ContentSection
        title="Visibility Coverage"
        description="Expected cluster inventory is not exposed by the current API, so coverage is not estimated."
      >
        <DataSourceCoverage coverage={undefined} />
      </ContentSection>
    </ContentArea>
  );
}
