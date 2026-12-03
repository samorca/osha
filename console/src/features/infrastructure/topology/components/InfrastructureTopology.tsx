import {
  Box, Boxes, ChevronDown, ChevronRight, Focus, ListTree, Network,
  RotateCcw, Server, Waypoints,
} from "lucide-react";
import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import { MarkerType } from "@xyflow/react";

import TopologyGraph from "@/components/charts/TopologyGraph";
import type { TopologyEdge, TopologyNode } from "@/components/charts/TopologyGraph";
import DetailDrawer from "@/components/layout/DetailDrawer";
import Button from "@/components/ui/Button";
import EmptyState from "@/components/ui/EmptyState";
import Search from "@/components/ui/Search";
import Select from "@/components/ui/Select";
import StatusBadge from "@/components/ui/StatusBadge";
import type {
  KubernetesTopologyEdge, KubernetesTopologyNode, KubernetesTopologyResourceType,
} from "@/types/api";
import {
  buildTopologyHierarchy, hierarchyBranchIds, layoutTopologyHierarchy,
  HIERARCHY_NODE_HEIGHT, HIERARCHY_NODE_WIDTH,
} from "../hierarchy";

import "./InfrastructureTopology.css";

export interface InfrastructureTopologyProps {
  nodes?: KubernetesTopologyNode[];
  edges?: KubernetesTopologyEdge[];
  initialTypeFilter?: string;
  loading?: boolean;
  height?: number | string;
  showToolbar?: boolean;
  showSummary?: boolean;
  className?: string;
}

const TYPES = ["cluster", "namespace", "node", "deployment", "service", "ingress", "pod"];
const STATUSES = ["healthy", "warning", "critical", "offline", "unknown"] as const;
const ICONS = {
  cluster: Boxes,
  namespace: Boxes,
  node: Server,
  deployment: Boxes,
  pod: Box,
  service: Waypoints,
  ingress: Network,
} satisfies Record<KubernetesTopologyResourceType, typeof Box>;
const label = (value: string) => value.charAt(0).toUpperCase() + value.slice(1);

export function InfrastructureTopology({
  nodes = [],
  edges = [],
  initialTypeFilter = "all",
  loading = false,
  height = 680,
  showToolbar = true,
  showSummary = true,
  className,
}: InfrastructureTopologyProps) {
  const [typeFilter, setTypeFilter] = useState(
    TYPES.includes(initialTypeFilter) ? initialTypeFilter : "all",
  );
  const [statusFilter, setStatusFilter] = useState("all");
  const [query, setQuery] = useState("");
  const [expansion, setExpansion] = useState(new Map<string, boolean>());
  const [selectedId, setSelectedId] = useState<string | null>(null);
  const [focusId, setFocusId] = useState<string | null>(null);
  const [viewRevision, setViewRevision] = useState(0);
  const [showCrossLinks, setShowCrossLinks] = useState(false);
  const [navigatorOpen, setNavigatorOpen] = useState(false);
  const [detailsOpen, setDetailsOpen] = useState(false);
  const [canvasWidth, setCanvasWidth] = useState(800);
  const canvas = useRef<HTMLDivElement>(null);
  const columns = Math.min(3, Math.max(1, Math.floor((canvasWidth + 40) / (HIERARCHY_NODE_WIDTH + 40))));

  useEffect(() => {
    setTypeFilter(TYPES.includes(initialTypeFilter) ? initialTypeFilter : "all");
  }, [initialTypeFilter]);

  useEffect(() => {
    const element = canvas.current;
    if (!element) return;
    const observer = new ResizeObserver(([entry]) => setCanvasWidth(entry.contentRect.width));
    observer.observe(element);
    return () => observer.disconnect();
  }, []);

  const hierarchy = useMemo(() => buildTopologyHierarchy(nodes, edges), [nodes, edges]);
  const view = useMemo(() => layoutTopologyHierarchy(hierarchy, {
    expansion, query, type: typeFilter, status: statusFilter, columns, selectedId, showCrossLinks,
  }), [hierarchy, expansion, query, typeFilter, statusFilter, columns, selectedId, showCrossLinks]);
  const visible = useMemo(() => new Map(view.nodes.map((node) => [node.resource.id, node])), [view.nodes]);
  const selected = selectedId ? hierarchy.resources.get(selectedId) : undefined;
  const connections = useMemo(() => selectedId
    ? hierarchy.relationships.filter((edge) => edge.source === selectedId || edge.target === selectedId)
    : [], [hierarchy, selectedId]);
  const hasFilters = Boolean(query.trim()) || typeFilter !== "all" || statusFilter !== "all";

  const focus = useCallback((id: string) => {
    setSelectedId(id);
    setExpansion((previous) => {
      const next = new Map(previous);
      let parent = hierarchy.parents.get(id);
      while (parent) {
        next.set(parent, true);
        parent = hierarchy.parents.get(parent);
      }
      return next;
    });
    setFocusId(id);
    setViewRevision((revision) => revision + 1);
  }, [hierarchy]);

  const toggle = useCallback((id: string) => {
    setExpansion((previous) => {
      const next = new Map(previous);
      next.set(id, !(previous.get(id) ?? !hierarchy.parents.has(id)));
      return next;
    });
    setFocusId(id);
    setViewRevision((revision) => revision + 1);
  }, [hierarchy]);

  const graphNodes = useMemo<TopologyNode[]>(() => view.nodes.map((node) => {
    const resource = node.resource;
    const Icon = ICONS[resource.resource_type];
    return {
      id: resource.id,
      type: "oshaTopologyNode",
      position: node.position,
      width: HIERARCHY_NODE_WIDTH,
      height: HIERARCHY_NODE_HEIGHT,
      selected: selectedId === resource.id,
      ariaLabel: `${resource.label}, ${resource.resource_type}, ${resource.status}`,
      data: {
        label: resource.label,
        subtitle: resource.resource_type,
        resourceType: resource.resource_type,
        status: resource.status,
        metadata: resource.metadata ?? undefined,
        icon: <Icon size={16} />,
        selected: selectedId === resource.id,
        childCount: hierarchy.children.get(resource.id)?.length ?? 0,
        descendantCount: hierarchy.descendantCounts.get(resource.id),
        attentionCount: hierarchy.attentionCounts.get(resource.id),
        expanded: node.expanded,
        contextOnly: node.contextOnly,
        onToggleExpand: () => toggle(resource.id),
        expandDisabled: hasFilters,
      },
    };
  }), [view.nodes, hierarchy, selectedId, toggle, hasFilters]);

  const graphEdges = useMemo<TopologyEdge[]>(() => view.edges.map((edge) => ({
    id: edge.relationship.id,
    source: edge.relationship.source,
    target: edge.relationship.target,
    type: edge.hierarchy ? "hierarchy" : "smoothstep",
    label: edge.active ? edge.relationship.label : undefined,
    animated: false,
    markerEnd: edge.hierarchy ? undefined : {
      type: MarkerType.ArrowClosed,
      width: 14,
      height: 14,
      color: edge.active ? "var(--topology-edge-active)" : "var(--topology-edge)",
    },
    data: {
      active: edge.active,
      hierarchy: edge.hierarchy,
      branchX: edge.branchX,
      branchY: edge.branchY,
    },
    style: {
      opacity: selectedId && !edge.active ? 0.3 : edge.hierarchy ? 0.65 : 0.45,
      strokeDasharray: edge.hierarchy ? undefined : "5 4",
    },
  })), [view.edges, selectedId]);

  const fitNodeIds = useMemo(() => {
    const branch = focusId && visible.has(focusId)
      ? hierarchyBranchIds(hierarchy, focusId).filter((id) => visible.has(id))
      : graphNodes.map((node) => node.id);
    return columns === 1 && !hasFilters ? branch.slice(0, 4) : branch;
  }, [focusId, visible, hierarchy, graphNodes, columns, hasFilters]);

  const counts = useMemo(() => {
    const result = { healthy: 0, warning: 0, critical: 0, offline: 0, unknown: 0 };
    for (const id of view.matches) result[hierarchy.resources.get(id)!.status] += 1;
    return result;
  }, [view.matches, hierarchy]);

  function reset() {
    setQuery("");
    setTypeFilter("all");
    setStatusFilter("all");
    setExpansion(new Map());
    setSelectedId(null);
    setFocusId(null);
    setShowCrossLinks(false);
    setViewRevision((revision) => revision + 1);
  }

  function renderBranch(id: string) {
    const node = visible.get(id);
    if (!node) return null;
    const children = hierarchy.children.get(id)!.filter((child) => visible.has(child));
    const Icon = ICONS[node.resource.resource_type];
    return (
      <li key={id}>
        <div className={`infrastructure-topology__tree-row${selectedId === id ? " is-selected" : ""}`}>
          {hierarchy.children.get(id)!.length > 0 ? (
            <button
              type="button"
              className="infrastructure-topology__tree-toggle"
              aria-expanded={node.expanded}
              disabled={hasFilters}
              aria-label={`${node.expanded ? "Collapse" : "Expand"} ${node.resource.resource_type} ${node.resource.label}`}
              onClick={() => toggle(id)}
            >
              {node.expanded ? <ChevronDown size={14} /> : <ChevronRight size={14} />}
            </button>
          ) : <span className="infrastructure-topology__tree-spacer" />}
          <button type="button" onClick={() => focus(id)} aria-pressed={selectedId === id}>
            <Icon size={14} aria-hidden="true" />
            <span title={node.resource.label}>{node.resource.label}</span>
            <span className={`infrastructure-topology__tree-status is-${node.resource.status}`} aria-label={node.resource.status} />
          </button>
        </div>
        {children.length > 0 && <ul>{children.map(renderBranch)}</ul>}
      </li>
    );
  }

  const SelectedIcon = selected ? ICONS[selected.resource_type] : Waypoints;

  return (
    <section className={["infrastructure-topology", "infrastructure-topology--hierarchy", className].filter(Boolean).join(" ")}>
      {showToolbar && (
        <div className="infrastructure-topology__toolbar">
          <div className="infrastructure-topology__toolbar-left">
            <div className="infrastructure-topology__search">
              <Search
                value={query}
                onValueChange={(value) => {
                  setQuery(value);
                  setFocusId(null);
                  setViewRevision((revision) => revision + 1);
                }}
                placeholder="Find a resource or namespace..."
                fullWidth
                clearable
              />
            </div>
            <Select
              aria-label="Topology resource type"
              value={typeFilter}
              onChange={(event) => {
                setTypeFilter(event.target.value);
                setFocusId(null);
                setViewRevision((revision) => revision + 1);
              }}
              options={[{ value: "all", label: "All resource types" }, ...TYPES.map((type) => ({ value: type, label: label(type) }))]}
              selectSize="sm"
            />
            <Select
              aria-label="Topology resource status"
              value={statusFilter}
              onChange={(event) => {
                setStatusFilter(event.target.value);
                setFocusId(null);
                setViewRevision((revision) => revision + 1);
              }}
              options={[{ value: "all", label: "All statuses" }, ...STATUSES.map((status) => ({ value: status, label: label(status) }))]}
              selectSize="sm"
            />
          </div>
          <Button variant="secondary" size="sm" onClick={reset} leftIcon={<RotateCcw size={14} />}>
            Overview
          </Button>
        </div>
      )}

      {showSummary && (
        <div className="infrastructure-topology__summary" aria-label="Discovered resource health">
          <div className="infrastructure-topology__summary-item">
            <span className="infrastructure-topology__summary-value">{view.matches.size}</span>
            <span className="infrastructure-topology__summary-label">{hasFilters ? "Matching" : "Discovered"}</span>
          </div>
          {STATUSES.map((status) => (
            <div key={status} className={`infrastructure-topology__summary-item infrastructure-topology__summary-item--${status}`}>
              <span className="infrastructure-topology__summary-value">{counts[status]}</span>
              <span className="infrastructure-topology__summary-label">{label(status)}</span>
            </div>
          ))}
        </div>
      )}

      <div className="infrastructure-topology__map-heading">
        <div>
          <strong>Cluster <span aria-hidden="true">/</span> Namespace <span aria-hidden="true">/</span> Workload <span aria-hidden="true">/</span> Pod</strong>
          <span>{view.nodes.length} shown of {nodes.length} resources · {view.edges.length} visible relationships</span>
        </div>
        <div className="infrastructure-topology__map-actions">
          <Button
            variant="secondary" size="sm"
            className="infrastructure-topology__browse"
            aria-expanded={navigatorOpen}
            onClick={() => setNavigatorOpen(!navigatorOpen)}
            leftIcon={<ListTree size={14} />}
          >
            Browse resources
          </Button>
          <label className="infrastructure-topology__cross-links">
            <input type="checkbox" checked={showCrossLinks} onChange={(event) => setShowCrossLinks(event.target.checked)} />
            All cross-links
          </label>
        </div>
      </div>

      <div className="infrastructure-topology__workspace">
        <nav
          className={`infrastructure-topology__navigator${navigatorOpen ? " is-open" : ""}`}
          aria-label="Topology hierarchy"
          style={{ maxHeight: height }}
        >
          <div className="infrastructure-topology__navigator-title"><ListTree size={15} /> Resource hierarchy</div>
          <p>Expand a branch or select a resource to focus the map.</p>
          <ul>{hierarchy.roots.map(renderBranch)}</ul>
          {!view.nodes.length && <p>{loading ? "Discovering resources..." : "No matching resources."}</p>}
        </nav>
        <div className="infrastructure-topology__graph" ref={canvas}>
          {loading && !nodes.length ? (
            <div className="infrastructure-topology__loading" style={{ height }} role="status">Loading cluster topology...</div>
          ) : (
            <TopologyGraph
              nodes={graphNodes}
              edges={graphEdges}
              height={height}
              fitNodeIds={fitNodeIds}
              viewKey={`${viewRevision}:${columns}`}
              showMiniMap={canvasWidth >= 900}
              onNodeClick={(node) => setSelectedId(node.id)}
              onPaneClick={() => setSelectedId(null)}
              emptyState={<EmptyState
                title={hasFilters ? "No matching resources" : "No discovered topology"}
                description={hasFilters ? "Try another search, resource type, or health filter." : "Resources appear after the Kubernetes control plane is reachable."}
                icon={<Waypoints size={26} />}
                size="lg"
              />}
            />
          )}
        </div>
      </div>

      <div className="infrastructure-topology__legend">
        <span><i /> Hierarchy: discovered containment or deployment selector</span>
        <span><i className="is-cross-link" /> Cross-link: scheduling, service selection, or ingress reference</span>
        <span>Relationships are not measured network traffic.</span>
      </div>
      {hasFilters && <p className="infrastructure-topology__hint">Matching branches expand automatically; reset filters to collapse them. Ancestor cards stay visible for context. Health totals count matching resources only.</p>}
      {hierarchy.omittedRelationships > 0 && <p role="status">{hierarchy.omittedRelationships} relationships have endpoints outside this inventory and are not drawn.</p>}

      <div className="infrastructure-topology__selection" aria-live="polite">
        {selected ? (
          <>
            <SelectedIcon size={20} aria-hidden="true" />
            <div>
              <strong>{selected.label}</strong>
              <span>{label(selected.resource_type)}{selected.namespace ? ` · ${selected.namespace}` : ""} · {connections.length} discovered relationships</span>
            </div>
            <StatusBadge status={selected.status} label={selected.status} size="sm" />
            <Button variant="secondary" size="sm" onClick={() => focus(selected.id)} leftIcon={<Focus size={14} />}>Focus branch</Button>
            <Button variant="secondary" size="sm" onClick={() => setDetailsOpen(true)}>Inspect resource</Button>
          </>
        ) : <span>Select a card to highlight its connections. Use the chevron to expand a branch.</span>}
      </div>

      <DetailDrawer
        open={detailsOpen && Boolean(selected)}
        onClose={() => setDetailsOpen(false)}
        title={selected?.label ?? "Resource"}
        description={selected?.namespace ?? selected?.subtitle ?? undefined}
        eyebrow="Discovered Kubernetes resource"
        size="md"
        status={selected ? <StatusBadge status={selected.status} label={selected.status} size="sm" /> : undefined}
      >
        {selected && (
          <div className="infrastructure-topology__details">
            <dl className="infrastructure-topology__facts">
              <div><dt>Resource ID</dt><dd>{selected.id}</dd></div>
              <div><dt>Type</dt><dd>{label(selected.resource_type)}</dd></div>
              {selected.namespace && <div><dt>Namespace</dt><dd>{selected.namespace}</dd></div>}
              <div><dt>Observed status</dt><dd>{selected.status}</dd></div>
              {selected.metadata && <div><dt>Metadata</dt><dd>{selected.metadata}</dd></div>}
              <div><dt>Resources below</dt><dd>{hierarchy.descendantCounts.get(selected.id) ?? 0}</dd></div>
            </dl>
            <h3>Discovered relationships ({connections.length})</h3>
            <p className="infrastructure-topology__hint">Selectors do not establish ownership. These relationships do not indicate traffic volume.</p>
            <ul className="infrastructure-topology__connections">
              {connections.map((edge) => {
                const outgoing = edge.source === selected.id;
                const neighbor = hierarchy.resources.get(outgoing ? edge.target : edge.source)!;
                return (
                  <li key={edge.id}>
                    <span>{outgoing ? edge.label : `incoming: ${edge.label}`}</span>
                    <button type="button" onClick={() => focus(neighbor.id)}>{neighbor.label}</button>
                    <span>{neighbor.resource_type}</span>
                  </li>
                );
              })}
            </ul>
            {!connections.length && <p>No relationships were reported for this resource.</p>}
          </div>
        )}
      </DetailDrawer>
    </section>
  );
}

export default InfrastructureTopology;
