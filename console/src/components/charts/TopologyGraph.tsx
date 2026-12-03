import {
  Background,
  BackgroundVariant,
  BaseEdge,
  Controls,
  Handle,
  MiniMap,
  Position,
  ReactFlow,
  ReactFlowProvider,
  useReactFlow,
} from "@xyflow/react";

import type {
  Edge,
  EdgeProps,
  Node,
  NodeMouseHandler,
  NodeProps,
} from "@xyflow/react";

import type {
  ReactNode,
} from "react";
import { ChevronDown, ChevronRight } from "lucide-react";

import {
  useEffect,
  useMemo,
} from "react";

import "@xyflow/react/dist/style.css";


/* =========================================================
   OSHA Console
   Topology Graph
   ========================================================= */

export type TopologyStatus =
  | "healthy"
  | "warning"
  | "critical"
  | "unknown"
  | "offline";


export type TopologyResourceType =
  | "cloud"
  | "cluster"
  | "namespace"
  | "node"
  | "host"
  | "deployment"
  | "pod"
  | "container"
  | "service"
  | "ingress"
  | "network"
  | "storage"
  | "database"
  | "queue"
  | "gpu"
  | "resource";


export interface TopologyNodeData
  extends Record<string, unknown> {
  label: string;

  subtitle?: string;

  resourceType?: TopologyResourceType;

  status?: TopologyStatus;

  icon?: ReactNode;

  metadata?: string;

  selected?: boolean;

  childCount?: number;
  descendantCount?: number;
  attentionCount?: number;
  expanded?: boolean;
  contextOnly?: boolean;
  onToggleExpand?: () => void;
  expandDisabled?: boolean;
}


export type TopologyNode =
  Node<
    TopologyNodeData,
    "oshaTopologyNode"
  >;


export interface TopologyEdgeData
  extends Record<string, unknown> {
  label?: string;

  critical?: boolean;

  active?: boolean;

  hierarchy?: boolean;
  branchX?: number;
  branchY?: number;
}


export type TopologyEdge =
  Edge<TopologyEdgeData>;


export interface TopologyGraphProps {
  nodes: TopologyNode[];

  edges: TopologyEdge[];

  height?: number | string;

  fitView?: boolean;

  showControls?: boolean;

  showMiniMap?: boolean;

  showBackground?: boolean;

  interactive?: boolean;

  emptyState?: ReactNode;

  onNodeClick?: (
    node: TopologyNode,
  ) => void;

  className?: string;

  fitNodeIds?: string[];
  viewKey?: string;
  onPaneClick?: () => void;
}


/* =========================================================
   Status Helpers
   ========================================================= */

function statusClass(
  status?: TopologyStatus,
): string {
  switch (status) {
    case "healthy":
      return "topology-node--healthy";

    case "warning":
      return "topology-node--warning";

    case "critical":
      return "topology-node--critical";

    case "offline":
      return "topology-node--offline";

    case "unknown":
    default:
      return "topology-node--unknown";
  }
}


/* =========================================================
   OSHA Topology Node
   ========================================================= */

function OshaTopologyNode({
  data,
}: NodeProps<TopologyNode>) {
  const classes = [
    "topology-node",
    statusClass(data.status),
    `topology-node--type-${data.resourceType ?? "resource"}`,
  ];

  if (data.selected) {
    classes.push(
      "topology-node--selected",
    );
  }
  if (data.contextOnly) classes.push("topology-node--context");


  return (
    <div className={classes.join(" ")}>
      <Handle
        type="target"
        position={Position.Left}
        className="topology-node__handle"
      />

      <div className="topology-node__header">
        {data.icon && (
          <div
            className="topology-node__icon"
            aria-hidden="true"
          >
            {data.icon}
          </div>
        )}

        <div className="topology-node__heading">
          <div className="topology-node__label" title={data.label}>
            {data.label}
          </div>

          {data.subtitle && (
            <div className="topology-node__subtitle">
              {data.subtitle}
            </div>
          )}
        </div>

        <span
          className="topology-node__status"
          aria-label={
            data.status
              ? `Status: ${data.status}`
              : "Status: unknown"
          }
        />
      </div>

      <div className="topology-node__footer">
        <span title={data.metadata}>
          {data.descendantCount
            ? `${data.descendantCount} resources below`
            : data.metadata ?? data.status ?? "unknown"}
        </span>
        {Boolean(data.attentionCount) && (
          <span className="topology-node__attention">{data.attentionCount} need attention</span>
        )}
        {Boolean(data.childCount) && (
          <button
            type="button"
            className="topology-node__expand nodrag nopan"
            aria-label={`${data.expanded ? "Collapse" : "Expand"} ${data.resourceType} ${data.label}`}
            aria-expanded={data.expanded}
            disabled={data.expandDisabled}
            onClick={(event) => {
              event.stopPropagation();
              data.onToggleExpand?.();
            }}
          >
            {data.expanded ? <ChevronDown size={14} /> : <ChevronRight size={14} />}
          </button>
        )}
        </div>

      <Handle
        type="source"
        position={Position.Bottom}
        className="topology-node__handle"
      />
    </div>
  );
}


/* =========================================================
   Node Types
   ========================================================= */

const nodeTypes = {
  oshaTopologyNode:
    OshaTopologyNode,
};

function HierarchyEdge({ id, sourceX, sourceY, targetX, targetY, data, ...props }: EdgeProps<TopologyEdge>) {
  const branchX = data?.branchX ?? targetX - 20;
  const branchY = data?.branchY ?? sourceY + 24;
  return (
    <BaseEdge
      id={id}
      path={`M ${sourceX} ${sourceY} V ${branchY} H ${branchX} V ${targetY} H ${targetX}`}
      labelX={branchX + (targetX - branchX) / 2}
      labelY={targetY - 10}
      style={{ ...props.style, strokeLinecap: "round", strokeLinejoin: "round" }}
      markerEnd={props.markerEnd}
      markerStart={props.markerStart}
      label={props.label}
      labelStyle={props.labelStyle}
      labelBgStyle={props.labelBgStyle}
    />
  );
}

const edgeTypes = { hierarchy: HierarchyEdge };


/* =========================================================
   Graph Inner Component
   ========================================================= */

function TopologyGraphInner({
  nodes,
  edges,
  height = 560,
  fitView = true,
  showControls = true,
  showMiniMap = true,
  showBackground = true,
  interactive = true,
  emptyState,
  onNodeClick,
  className,
  fitNodeIds,
  viewKey,
  onPaneClick,
}: TopologyGraphProps) {
  const reactFlow = useReactFlow<TopologyNode, TopologyEdge>();
  const layoutKey = useMemo(
    () =>
      JSON.stringify(
        nodes.map(({ id, position }) => [
          id,
          position.x,
          position.y,
        ]),
      ),
    [nodes],
  );
  const fitKey = viewKey ?? layoutKey;
  const fitTargets = JSON.stringify(fitNodeIds ?? []);
  const hasNodes = nodes.length > 0;

  useEffect(() => {
    if (!fitView || !hasNodes) {
      return;
    }

    const frame = requestAnimationFrame(() => {
      void reactFlow.fitView({
        padding: 0.06,
        maxZoom: 1.15,
        nodes: fitNodeIds?.map((id) => ({ id })),
      });
    });

    return () => cancelAnimationFrame(frame);
  }, [fitView, fitKey, fitTargets, hasNodes, reactFlow]);

  if (nodes.length === 0) {
    return (
      <div
        className={[
          "topology-graph__empty",
          className,
        ]
          .filter(Boolean)
          .join(" ")}
        style={{
          height:
            typeof height === "number"
              ? `${height}px`
              : height,
        }}
      >
        {emptyState ?? (
          <span>
            No topology data available.
          </span>
        )}
      </div>
    );
  }


  const handleNodeClick:
    NodeMouseHandler<TopologyNode> =
    (_event, node) => {
      onNodeClick?.(node);
    };


  const styledEdges =
    edges.map((edge) => {
      const isCritical =
        edge.data?.critical;

      const isActive =
        edge.data?.active;

      return {
        ...edge,

        type:
          edge.type ??
          "smoothstep",

        animated:
          edge.animated ??
          Boolean(isActive),

        style: {
          stroke:
            isCritical
              ? "var(--topology-edge-critical)"
              : isActive
                ? "var(--topology-edge-active)"
                : "var(--topology-edge)",

          strokeWidth:
            isCritical || isActive
              ? 2
              : 1.25,

          ...edge.style,
        },

        label:
          edge.label ??
          edge.data?.label,

        labelStyle: {
          fill:
            "var(--color-text-tertiary)",

          fontSize: 10,

          ...edge.labelStyle,
        },

        labelBgStyle: {
          fill:
            "var(--color-background-secondary)",

          fillOpacity: 0.92,

          ...edge.labelBgStyle,
        },
      };
    });


  const classes = [
    "topology-graph",
  ];

  if (!interactive) {
    classes.push(
      "topology-graph--readonly",
    );
  }

  if (className) {
    classes.push(className);
  }


  return (
    <div
      className={classes.join(" ")}
      style={{
        height:
          typeof height === "number"
            ? `${height}px`
            : height,
      }}
    >
      <ReactFlow<TopologyNode, TopologyEdge>
        nodes={nodes}
        edges={styledEdges}
        nodeTypes={nodeTypes}
        edgeTypes={edgeTypes}
        fitView={fitView}
        fitViewOptions={{
          padding: 0.06,
          maxZoom: 1.15,
        }}
        minZoom={0.05}
        maxZoom={2}
        nodesDraggable={false}
        nodesConnectable={false}
        elementsSelectable={interactive}
        zoomOnScroll={interactive}
        zoomOnPinch={interactive}
        panOnScroll={interactive}
        panOnDrag={interactive}
        onNodeClick={
          interactive
            ? handleNodeClick
            : undefined
        }
        onPaneClick={onPaneClick}
        proOptions={{
          hideAttribution: true,
        }}
      >
        {showBackground && (
          <Background
            variant={
              BackgroundVariant.Dots
            }
            gap={20}
            size={1}
            color="var(--color-border-subtle)"
          />
        )}

        {showControls && (
          <Controls
            position="bottom-left"
            showInteractive={false}
          />
        )}

        {showMiniMap && (
          <MiniMap
            position="bottom-right"
            pannable
            zoomable
            nodeStrokeWidth={2}
            nodeColor={(node) => {
              switch (
                node.data
                  ?.status
              ) {
                case "healthy":
                  return "var(--color-success)";

                case "warning":
                  return "var(--color-warning)";

                case "critical":
                  return "var(--color-critical)";

                case "offline":
                  return "var(--color-offline)";

                default:
                  return "var(--color-unknown)";
              }
            }}
            maskColor="rgba(8, 12, 18, 0.72)"
          />
        )}
      </ReactFlow>
    </div>
  );
}


/* =========================================================
   Public Component
   ========================================================= */

export function TopologyGraph(
  props: TopologyGraphProps,
) {
  return (
    <ReactFlowProvider>
      <TopologyGraphInner
        {...props}
      />
    </ReactFlowProvider>
  );
}


export default TopologyGraph;
