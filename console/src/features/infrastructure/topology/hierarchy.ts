import type {
  KubernetesTopologyEdge,
  KubernetesTopologyNode,
} from "../../../types/api";

export const HIERARCHY_NODE_WIDTH = 224;
export const HIERARCHY_NODE_HEIGHT = 72;
const COLUMN_GAP = 40;
const ROW_GAP = 24;
const GENERATION_GAP = 48;

const LEVEL: Record<string, number> = {
  cluster: 0,
  namespace: 1,
  node: 1,
  deployment: 2,
  service: 2,
  ingress: 2,
  pod: 3,
};

export interface TopologyHierarchy {
  resources: Map<string, KubernetesTopologyNode>;
  relationships: KubernetesTopologyEdge[];
  parents: Map<string, string>;
  children: Map<string, string[]>;
  treeEdges: Set<string>;
  roots: string[];
  descendantCounts: Map<string, number>;
  attentionCounts: Map<string, number>;
  omittedRelationships: number;
}

export function buildTopologyHierarchy(
  nodes: KubernetesTopologyNode[],
  edges: KubernetesTopologyEdge[],
): TopologyHierarchy {
  const resources = new Map(nodes.map((node) => [node.id, node]));
  const relationships = edges.filter((edge) =>
    resources.has(edge.source) && resources.has(edge.target),
  );
  const parents = new Map<string, string>();
  const treeEdges = new Set<string>();
  const children = new Map(nodes.map((node) => [node.id, [] as string[]]));
  const priority = (edge: KubernetesTopologyEdge): number => {
    const parent = resources.get(edge.source)!;
    const child = resources.get(edge.target)!;
    if (
      edge.relationship === "selects"
      && parent.resource_type === "deployment"
      && child.resource_type === "pod"
      && parent.namespace === child.namespace
    ) return 0;
    if (
      edge.relationship === "contains"
      && (LEVEL[parent.resource_type] ?? 4) < (LEVEL[child.resource_type] ?? 4)
    ) return 1;
    return 2;
  };
  const candidates = [...relationships].sort((a, b) =>
    priority(a) - priority(b) || a.source.localeCompare(b.source) || a.id.localeCompare(b.id),
  );
  for (const edge of candidates) {
    if (priority(edge) === 2 || parents.has(edge.target)) continue;
    parents.set(edge.target, edge.source);
    children.get(edge.source)!.push(edge.target);
    treeEdges.add(edge.id);
  }
  const compare = (a: string, b: string): number => {
    const left = resources.get(a)!;
    const right = resources.get(b)!;
    return (LEVEL[left.resource_type] ?? 4) - (LEVEL[right.resource_type] ?? 4)
      || left.label.localeCompare(right.label) || a.localeCompare(b);
  };
  for (const ids of children.values()) ids.sort(compare);
  const roots = nodes.filter((node) => !parents.has(node.id)).map((node) => node.id).sort(compare);
  const descendantCounts = new Map<string, number>();
  const attentionCounts = new Map<string, number>();
  function summarize(id: string): void {
    let descendants = 0;
    let attention = 0;
    for (const child of children.get(id)!) {
      summarize(child);
      descendants += 1 + descendantCounts.get(child)!;
      attention += attentionCounts.get(child)!;
      if (["warning", "critical", "offline"].includes(resources.get(child)!.status)) attention += 1;
    }
    descendantCounts.set(id, descendants);
    attentionCounts.set(id, attention);
  }
  roots.forEach(summarize);
  return {
    resources, relationships, parents, children, treeEdges, roots,
    descendantCounts, attentionCounts,
    omittedRelationships: edges.length - relationships.length,
  };
}

export interface PositionedResource {
  resource: KubernetesTopologyNode;
  position: { x: number; y: number };
  expanded: boolean;
  contextOnly: boolean;
}

export interface PositionedRelationship {
  relationship: KubernetesTopologyEdge;
  hierarchy: boolean;
  active: boolean;
  branchX?: number;
  branchY?: number;
}

export interface HierarchyView {
  nodes: PositionedResource[];
  edges: PositionedRelationship[];
  matches: Set<string>;
}

interface Block {
  id: string;
  width: number;
  height: number;
  children: { block: Block; x: number; y: number }[];
}

export function layoutTopologyHierarchy(
  hierarchy: TopologyHierarchy,
  {
    expansion,
    query = "",
    type = "all",
    status = "all",
    columns = 3,
    selectedId,
    showCrossLinks = false,
  }: {
    expansion: ReadonlyMap<string, boolean>;
    query?: string;
    type?: string;
    status?: string;
    columns?: number;
    selectedId?: string | null;
    showCrossLinks?: boolean;
  },
): HierarchyView {
  if (!Number.isInteger(columns) || columns < 1 || columns > 3) {
    throw new RangeError("Topology layout supports one to three columns.");
  }
  const search = query.trim().toLowerCase();
  const filtering = Boolean(search) || type !== "all" || status !== "all";
  const matches = new Set(
    [...hierarchy.resources.values()].filter((resource) =>
      (type === "all" || resource.resource_type === type)
      && (status === "all" || resource.status === status)
      && (!search || [
        resource.label, resource.namespace, resource.resource_type, resource.subtitle,
      ].some((value) => value?.toLowerCase().includes(search))),
    ).map((resource) => resource.id),
  );
  const required = new Set(matches);
  const forcedOpen = new Set<string>();
  if (filtering) {
    for (const match of matches) {
      let parent = hierarchy.parents.get(match);
      while (parent) {
        required.add(parent);
        forcedOpen.add(parent);
        parent = hierarchy.parents.get(parent);
      }
    }
  }
  const isExpanded = (id: string) =>
    forcedOpen.has(id) || (expansion.get(id) ?? !hierarchy.parents.has(id));

  function pack(blocks: Block[]) {
    const count = Math.min(columns, blocks.length);
    if (!count) return { width: 0, height: 0, placements: [] };
    const widths = Array.from({ length: count }, () => 0);
    const heights = Array.from({ length: Math.ceil(blocks.length / count) }, () => 0);
    blocks.forEach((block, index) => {
      widths[index % count] = Math.max(widths[index % count], block.width);
      heights[Math.floor(index / count)] = Math.max(heights[Math.floor(index / count)], block.height);
    });
    const offset = (sizes: number[], index: number, gap: number) =>
      sizes.slice(0, index).reduce((sum, size) => sum + size + gap, 0);
    return {
      width: widths.reduce((sum, width) => sum + width, 0) + (count - 1) * COLUMN_GAP,
      height: heights.reduce((sum, height) => sum + height, 0) + (heights.length - 1) * ROW_GAP,
      placements: blocks.map((block, index) => ({
        block,
        x: offset(widths, index % count, COLUMN_GAP),
        y: offset(heights, Math.floor(index / count), ROW_GAP),
      })),
    };
  }
  function measure(id: string): Block {
    const children = isExpanded(id)
      ? hierarchy.children.get(id)!.filter((child) => required.has(child)).map(measure)
      : [];
    const packed = pack(children);
    return {
      id,
      width: Math.max(HIERARCHY_NODE_WIDTH, packed.width),
      height: HIERARCHY_NODE_HEIGHT + (children.length ? GENERATION_GAP + packed.height : 0),
      children: packed.placements,
    };
  }
  const nodes: PositionedResource[] = [];
  const origins = new Map<string, { x: number; y: number }>();
  function place(block: Block, x: number, y: number): void {
    origins.set(block.id, { x, y });
    nodes.push({
      resource: hierarchy.resources.get(block.id)!,
      position: { x: x + (block.width - HIERARCHY_NODE_WIDTH) / 2, y },
      expanded: isExpanded(block.id),
      contextOnly: filtering && !matches.has(block.id),
    });
    block.children.forEach((child) =>
      place(child.block, x + child.x, y + HIERARCHY_NODE_HEIGHT + GENERATION_GAP + child.y),
    );
  }
  const forest = pack(hierarchy.roots.filter((id) => required.has(id)).map(measure));
  forest.placements.forEach(({ block, x, y }) => place(block, x, y));
  const positions = new Map(nodes.map((node) => [node.resource.id, node.position]));
  const edges = hierarchy.relationships.flatMap((relationship): PositionedRelationship[] => {
    const hierarchyEdge = hierarchy.treeEdges.has(relationship.id);
    const active = relationship.source === selectedId || relationship.target === selectedId;
    if (
      !positions.has(relationship.source) || !positions.has(relationship.target)
      || (!hierarchyEdge && !showCrossLinks && !active)
    ) return [];
    return [{
      relationship,
      hierarchy: hierarchyEdge,
      active,
      ...(hierarchyEdge ? {
        branchX: origins.get(relationship.target)!.x - COLUMN_GAP / 2,
        branchY: positions.get(relationship.source)!.y + HIERARCHY_NODE_HEIGHT + GENERATION_GAP / 2,
      } : {}),
    }];
  });
  return { nodes, edges, matches };
}

export function hierarchyBranchIds(hierarchy: TopologyHierarchy, id: string): string[] {
  const result: string[] = [];
  const pending = [id];
  while (pending.length) {
    const current = pending.pop()!;
    if (!hierarchy.resources.has(current)) continue;
    result.push(current);
    pending.push(...hierarchy.children.get(current)!);
  }
  return result;
}
