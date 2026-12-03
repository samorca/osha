const assert = require("node:assert/strict");
const { test } = require("node:test");
const { execFileSync } = require("node:child_process");
const { mkdtempSync, rmSync } = require("node:fs");
const { tmpdir } = require("node:os");
const { join, resolve } = require("node:path");

const output = mkdtempSync(join(tmpdir(), "osha-overview-tests-"));
let metrics;
let aggregation;
let incidents;
let feed;
let topology;
try {
  execFileSync(process.execPath, [
    require.resolve("typescript/bin/tsc"),
    resolve(__dirname, "../src/pages/overview/metrics.ts"),
    resolve(__dirname, "../src/features/observability/metrics/aggregation.ts"),
    resolve(__dirname, "../src/pages/incidents/metrics.ts"),
    resolve(__dirname, "../src/features/observability/feed.ts"),
    resolve(__dirname, "../src/features/infrastructure/topology/hierarchy.ts"),
    "--target", "ES2022", "--module", "commonjs", "--moduleResolution", "node",
    "--skipLibCheck", "--rootDir", resolve(__dirname, "../src"), "--outDir", output,
  ], { stdio: "inherit" });
  metrics = require(join(output, "pages/overview/metrics.js"));
  aggregation = require(join(output, "features/observability/metrics/aggregation.js"));
  incidents = require(join(output, "pages/incidents/metrics.js"));
  feed = require(join(output, "features/observability/feed.js"));
  topology = require(join(output, "features/infrastructure/topology/hierarchy.js"));
} finally {
  rmSync(output, { recursive: true, force: true });
}
const { latestMetricAverage, latestMetricSum, metricHistory } = metrics;
const { aggregateMetricSamples } = aggregation;
const { incidentReadings } = incidents;

test("observability scope combines source, resource and environment without losing zero readings", () => {
  const records = [
    { source: "linux", resource: "a", environment: "prod" },
    { source: "linux", resource: "b", environment: "prod" },
    { source: "linux", resource: "a", environment: "dev" },
    { rootService: "osha-api", resource: "a", environment: "prod", durationMs: 0 },
  ];
  assert.deepEqual(feed.filterScope(records, "linux", "a", "prod"), [records[0]]);
  assert.deepEqual(feed.filterScope(records, "osha-api", "all", "prod"), [records[3]]);
  assert.deepEqual(feed.scopeOptions(["linux", undefined, "linux", "osha-api"], "All"), [
    { value: "all", label: "All" }, { value: "linux", label: "linux" },
    { value: "osha-api", label: "osha-api" },
  ]);
  assert.equal(feed.p95Duration([]), undefined);
  assert.equal(feed.p95Duration([0]), 0);
  assert.equal(feed.p95Duration(Array.from({ length: 20 }, (_, i) => i + 1)), 19);
});

test("event and trace time ranges exclude old, future and invalid timestamps", () => {
  const now = Date.parse("2026-12-03T10:00:00Z");
  assert.equal(feed.isWithinFeedRange("2026-12-03T09:30:00Z", "15m", now), false);
  assert.equal(feed.isWithinFeedRange("2026-12-03T09:30:00Z", "1h", now), true);
  assert.equal(feed.isWithinFeedRange("2026-12-02T10:00:00Z", "24h", now), true);
  assert.equal(feed.isWithinFeedRange("2026-12-03T10:01:00Z", "24h", now), false);
  assert.equal(feed.isWithinFeedRange("invalid", "24h", now), false);
  assert.throws(() => feed.isWithinFeedRange("2026-12-03T09:30:00Z", "invalid", now), RangeError);
});
let nextId = 0;
function sample(host, timestamp, value, metric = "cpu") {
  return {
    record_id: String(nextId++),
    environment_id: "test",
    source: "linux",
    worker_id: "test",
    signal_type: "metric",
    collected_at: timestamp,
    record: { host_id: host, payload: { name: metric, value } },
  };
}
const first = "2026-12-03T08:00:01Z";
const second = "2026-12-03T08:00:20Z";
const later = "2026-12-03T08:01:01Z";
const cpu = { key: "cpu", metric: "cpu", aggregate: "mean" };

test("latest utilization weights hosts equally, not by their core count", () => {
  assert.equal(latestMetricAverage([
    sample("a", later, 0), sample("a", later, 100),
    sample("b", later, 100), sample("a", first, 99),
  ], "cpu"), 75);
});

function topologyFixture() {
  const node = (id, resource_type, status = "healthy") => ({
    id, label: id, resource_type, status, namespace: "space",
  });
  const edge = (source, target, relationship = "contains") => ({
    id: `${source}:${target}:${relationship}`, source, target, relationship, label: relationship,
  });
  return {
    nodes: [
      node("cluster", "cluster"), node("space", "namespace"), node("worker", "node"),
      node("app", "deployment"), node("web", "service"), node("a", "pod"),
      node("b", "pod", "warning"), node("unattached", "pod"),
    ],
    edges: [
      edge("cluster", "space"), edge("cluster", "worker"), edge("space", "app"),
      edge("space", "web"), edge("space", "a"), edge("space", "b"),
      edge("app", "a", "selects"), edge("web", "a", "selects"),
      edge("a", "worker", "runs on"),
    ],
  };
}

test("topology hierarchy uses real deployment selectors without inventing ownership or parents", () => {
  const { nodes, edges } = topologyFixture();
  const hierarchy = topology.buildTopologyHierarchy(nodes, edges);
  assert.equal(hierarchy.parents.get("a"), "app");
  assert.equal(hierarchy.parents.get("b"), "space");
  assert.equal(hierarchy.parents.has("unattached"), false);
  assert.equal(hierarchy.descendantCounts.get("space"), 4);
  assert.equal(hierarchy.attentionCounts.get("space"), 1);
  const collapsed = topology.layoutTopologyHierarchy(hierarchy, { expansion: new Map() });
  assert.deepEqual(new Set(collapsed.nodes.map(n => n.resource.id)), new Set(["cluster", "space", "worker", "unattached"]));
  const expanded = topology.layoutTopologyHierarchy(hierarchy, {
    expansion: new Map([["space", true], ["app", true]]), selectedId: "a",
  });
  assert.equal(expanded.nodes.length, nodes.length);
  assert.ok(expanded.edges.some(e => e.relationship.relationship === "runs on" && e.active));
  assert.ok(expanded.edges.some(e => e.relationship.source === "web" && !e.hierarchy));
  assert.ok(expanded.edges.every(e => edges.some(original => original.id === e.relationship.id)));
});

test("topology search reveals matching paths and keeps context out of match totals", () => {
  const { nodes, edges } = topologyFixture();
  const hierarchy = topology.buildTopologyHierarchy(nodes, edges);
  const view = topology.layoutTopologyHierarchy(hierarchy, {
    expansion: new Map([["cluster", false]]), query: "a", type: "pod", status: "healthy",
  });
  assert.deepEqual(new Set(view.matches), new Set(["a", "unattached"]));
  assert.ok(view.nodes.find(n => n.resource.id === "cluster").contextOnly);
  assert.ok(view.nodes.find(n => n.resource.id === "app").expanded);
  assert.equal(view.nodes.find(n => n.resource.id === "a").contextOnly, false);
  assert.deepEqual(topology.layoutTopologyHierarchy(hierarchy, {
    expansion: new Map(), query: "does-not-exist",
  }).nodes, []);
});

test("topology handles partial inventories and cyclic relationships without fabricating a tree", () => {
  const { nodes, edges } = topologyFixture();
  const hierarchy = topology.buildTopologyHierarchy(nodes, [
    ...edges,
    { id: "missing", source: "missing", target: "a", relationship: "contains", label: "contains" },
    { id: "cycle", source: "a", target: "cluster", relationship: "contains", label: "contains" },
  ]);
  assert.equal(hierarchy.omittedRelationships, 1);
  assert.equal(hierarchy.parents.has("cluster"), false);
  assert.equal(hierarchy.treeEdges.has("cycle"), false);
  assert.equal(topology.hierarchyBranchIds(hierarchy, "space").length, 5);
  assert.throws(() => topology.layoutTopologyHierarchy(hierarchy, {
    expansion: new Map(), columns: 0,
  }), RangeError);
});

test("expanded topology layouts do not overlap and remain deterministic across refresh order", () => {
  const { nodes, edges } = topologyFixture();
  const expansion = new Map(nodes.map(node => [node.id, true]));
  for (const columns of [1, 2, 3]) {
    const hierarchy = topology.buildTopologyHierarchy(nodes, edges);
    const view = topology.layoutTopologyHierarchy(hierarchy, { expansion, columns });
    const refreshed = topology.layoutTopologyHierarchy(
      topology.buildTopologyHierarchy([...nodes].reverse(), [...edges].reverse()),
      { expansion, columns },
    );
    assert.deepEqual(view.nodes.map(n => [n.resource.id, n.position]), refreshed.nodes.map(n => [n.resource.id, n.position]));
    for (let i = 0; i < view.nodes.length; i++) {
      for (let j = i + 1; j < view.nodes.length; j++) {
        const a = view.nodes[i].position;
        const b = view.nodes[j].position;
        assert.ok(
          a.x + topology.HIERARCHY_NODE_WIDTH <= b.x || b.x + topology.HIERARCHY_NODE_WIDTH <= a.x
          || a.y + topology.HIERARCHY_NODE_HEIGHT <= b.y || b.y + topology.HIERARCHY_NODE_HEIGHT <= a.y,
          `Overlapping topology cards: ${view.nodes[i].resource.id} and ${view.nodes[j].resource.id}`,
        );
      }
    }
  }
});

test("latest throughput sums interfaces from each host's latest snapshot", () => {
  assert.equal(latestMetricSum([
    sample("a", later, 1), sample("a", later, 2),
    sample("b", first, 4), sample("a", first, 100),
  ], "cpu"), 7);
});

test("history averages snapshots within hosts before combining hosts", () => {
  const history = metricHistory([
    sample("a", first, 0), sample("a", first, 100),
    sample("a", second, 100), sample("b", first, 0),
  ], [cpu]);
  assert.equal(history.length, 1);
  assert.equal(history[0].cpu, 37.5);
});

test("network history averages rates over time rather than accumulating traffic", () => {
  const history = metricHistory([
    sample("a", first, 1), sample("a", first, 3),
    sample("a", second, 2), sample("a", second, 4),
    sample("b", first, 3),
  ], [{ ...cpu, aggregate: "sum", divisor: 2 }]);
  assert.equal(history[0].cpu, 4);
});

test("history stays chronological and preserves zero and missing-series distinctions", () => {
  const history = metricHistory([
    sample("a", later, 25, "memory"), sample("a", first, 0),
  ], [cpu, { key: "memory", metric: "memory", aggregate: "mean" }]);
  assert.deepEqual(history.map(({ cpu, memory }) => ({ cpu, memory })), [
    { cpu: 0, memory: null }, { cpu: null, memory: 25 },
  ]);
  assert.ok(history[0].timestamp < history[1].timestamp);
});

test("invalid readings and non-metric records cannot create chart data", () => {
  const event = { ...sample("a", first, 2), signal_type: "event" };
  assert.deepEqual(metricHistory([
    sample("a", first, NaN), sample("a", first, "10"),
    sample("a", "invalid-date", 10), event,
  ], [cpu]), []);
  assert.equal(latestMetricAverage([], "cpu"), null);
  assert.equal(latestMetricSum([], "cpu"), null);
});

test("invalid bucket durations and conversion factors fail explicitly", () => {
  assert.throws(() => metricHistory([], [cpu], 0), RangeError);
  assert.throws(() => metricHistory([], [{ ...cpu, divisor: 0 }]), RangeError);
});

test("the metric explorer applies every selected aggregation", () => {
  const samples = [0, 10, 20, 100].map((value) => ({ timestamp: first, value }));
  for (const [mode, expected] of Object.entries({
    avg: 32.5, min: 0, max: 100, sum: 130, p50: 15, p95: 88, p99: 97.6,
  })) {
    assert.ok(Math.abs(aggregateMetricSamples(samples, mode)[0].value - expected) < 1e-10, mode);
  }
});

test("metric aggregation groups equivalent timestamps and preserves chronological zeros", () => {
  assert.deepEqual(aggregateMetricSamples([
    { timestamp: later, value: 0 },
    { timestamp: first, value: 10 },
    { timestamp: "2026-12-03T10:00:01+02:00", value: 20 },
    { timestamp: first, value: NaN },
    { timestamp: "invalid", value: 5 },
  ], "sum"), [
    { timestamp: Date.parse(first), value: 30 },
    { timestamp: Date.parse(later), value: 0 },
  ]);
  assert.deepEqual(aggregateMetricSamples([], "p99"), []);
});

test("incident arrivals bucket real records and exclude invalid, older and future timestamps", () => {
  const now = Date.parse("2026-12-03T08:00:00Z");
  const result = incidentReadings([
    { createdAt: "2026-12-03T07:00:00Z", severity: "HIGH" },
    { createdAt: "2026-12-03T07:04:59Z", severity: "critical" },
    { createdAt: "2026-12-03T07:05:00Z", severity: "low" },
    { createdAt: "2026-12-03T08:00:00Z", severity: "unexpected" },
    { createdAt: "2026-12-03T06:59:59Z", severity: "critical" },
    { createdAt: "2026-12-03T08:00:01Z", severity: "critical" },
    { createdAt: "invalid", severity: "critical" },
  ], 1, now);
  assert.equal(result.arrivals.length, 12);
  assert.deepEqual(result.arrivals.map((point) => point.created), [2, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]);
  assert.equal(result.total, 4);
  assert.deepEqual(result.severity, { critical: 1, high: 1, medium: 0, low: 1, info: 0, unknown: 1 });
  assert.equal(result.arrivals[0].timestamp, now - 3_600_000);
});

test("successful empty incident feeds show zero arrivals for every supported range", () => {
  const now = Date.parse(first);
  for (const [hours, buckets] of [[1, 12], [6, 12], [24, 24]]) {
    const result = incidentReadings([], hours, now);
    assert.equal(result.arrivals.length, buckets);
    assert.ok(result.arrivals.every((point) => point.created === 0));
    assert.equal(result.total, 0);
  }
  assert.throws(() => incidentReadings([], 0, now), RangeError);
  assert.throws(() => incidentReadings([], 24, NaN), RangeError);
});
