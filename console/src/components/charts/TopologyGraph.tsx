import {
  Background,
  BackgroundVariant,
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
  Node,
  NodeMouseHandler,
  NodeProps,
} from "@xyflow/react";

import type {
  ReactNode,
} from "react";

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


  return (
    <div className={classes.join(" ")}>
      <Handle
        type="target"
        position={Position.Top}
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
          <div className="topology-node__label">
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

      {data.metadata && (
        <div className="topology-node__metadata">
          {data.metadata}
        </div>
      )}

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
}: TopologyGraphProps) {
  const reactFlow = useReactFlow();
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

  useEffect(() => {
    if (!fitView || nodes.length === 0) {
      return;
    }

    const frame = requestAnimationFrame(() => {
      void reactFlow.fitView({
        padding: 0.02,
        maxZoom: 1.25,
      });
    });

    return () => cancelAnimationFrame(frame);
  }, [fitView, layoutKey, nodes.length, reactFlow]);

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
      <ReactFlow
        nodes={nodes}
        edges={styledEdges}
        nodeTypes={nodeTypes}
        fitView={fitView}
        fitViewOptions={{
          padding: 0.02,
          maxZoom: 1.25,
        }}
        minZoom={0.2}
        maxZoom={2}
        nodesDraggable={interactive}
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
              const topologyNode =
                node as TopologyNode;

              switch (
                topologyNode.data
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
