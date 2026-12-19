"use client";

import { useMemo, useState } from "react";

import { listAlerts, listIncidents } from "@/lib/api";
import { huntingApi } from "@/lib/enterpriseApi";
import type {
  EntityGraph,
  GraphNode,
  ProcessNode,
  ProcessTreeResult,
  TimelineResult,
} from "@/lib/enterpriseTypes";
import { errorMessage, useApiData } from "@/lib/hooks";
import { formatTimestamp } from "@/lib/format";

import {
  Card,
  DataTable,
  EmptyState,
  ErrorBanner,
  LoadingBlock,
  PageHeader,
  StatusBadge,
} from "@/components/ui";

type TargetKind = "incident" | "alert";

function TreeNode({ node }: { node: ProcessNode }) {
  const label = String(node.name ?? node.process ?? "process");
  const pid = node.pid ?? "?";
  const kids = Array.isArray(node.children) ? node.children : [];
  return (
    <li>
      <div className="list-card-main">
        <span className="cell-mono">
          {label} <span className="muted-text">pid {String(pid)}</span>
        </span>
        {node.cmdline ? <span className="cell-sub cell-mono">{String(node.cmdline)}</span> : null}
      </div>
      {kids.length > 0 ? (
        <ul className="section-stack" style={{ marginLeft: 18, listStyle: "none", paddingLeft: 12 }}>
          {kids.map((child, index) => (
            <TreeNode key={`${String(child.pid ?? child.event_id ?? index)}-${index}`} node={child} />
          ))}
        </ul>
      ) : null}
    </li>
  );
}

function GraphNodeButton({
  node,
  x,
  y,
  onSelect,
}: {
  node: GraphNode;
  x: number;
  y: number;
  onSelect: (node: GraphNode) => void;
}) {
  const width = 150;
  return (
    <g
      transform={`translate(${x - width / 2}, ${y - 16})`}
      onClick={() => onSelect(node)}
      style={{ cursor: "pointer" }}
    >
      <rect
        width={width}
        height={32}
        rx={7}
        fill="var(--surface-2, #1b2330)"
        stroke="var(--border-strong, #4b5a70)"
      />
      <text x={width / 2} y={14} textAnchor="middle" fontSize={9} fill="var(--muted, #93a1b5)">
        {node.type}
      </text>
      <text x={width / 2} y={25} textAnchor="middle" fontSize={10} fill="var(--text, #e8eef7)">
        {node.value.length > 22 ? `${node.value.slice(0, 21)}…` : node.value}
      </text>
    </g>
  );
}

function GraphView({
  graph,
  onSelect,
}: {
  graph: EntityGraph;
  onSelect: (node: GraphNode) => void;
}) {
  const positions = useMemo(() => {
    const map = new Map<string, { x: number; y: number }>();
    const nodes = graph.nodes ?? [];
    const radius = Math.min(260, 70 + nodes.length * 7);
    nodes.forEach((node, index) => {
      const angle = (index / Math.max(1, nodes.length)) * Math.PI * 2 - Math.PI / 2;
      map.set(node.id, { x: 380 + Math.cos(angle) * radius, y: 220 + Math.sin(angle) * radius * 0.78 });
    });
    return map;
  }, [graph]);

  if (!graph.nodes?.length) return <EmptyState title="No graph nodes for this target" />;

  return (
    <div className="table-wrap">
      <svg viewBox="0 0 760 440" width="100%" height={440} role="img" aria-label="Entity relationship graph">
        {(graph.edges ?? []).map((edge) => {
          const a = positions.get(edge.source);
          const b = positions.get(edge.target);
          if (!a || !b) return null;
          return (
            <line
              key={`${edge.source}-${edge.target}-${edge.relation}`}
              x1={a.x}
              y1={a.y}
              x2={b.x}
              y2={b.y}
              stroke="var(--border, #334155)"
              strokeWidth={1}
            />
          );
        })}
        {(graph.nodes ?? []).map((node) => {
          const pos = positions.get(node.id);
          if (!pos) return null;
          return <GraphNodeButton key={node.id} node={node} x={pos.x} y={pos.y} onSelect={onSelect} />;
        })}
      </svg>
    </div>
  );
}

export default function InvestigationPage() {
  const [kind, setKind] = useState<TargetKind>("incident");
  const [targetId, setTargetId] = useState("");
  const [loadedTarget, setLoadedTarget] = useState<{ kind: TargetKind; id: string } | null>(null);
  const [timeline, setTimeline] = useState<TimelineResult | null>(null);
  const [trees, setTrees] = useState<ProcessTreeResult | null>(null);
  const [graph, setGraph] = useState<EntityGraph | null>(null);
  const [selectedNode, setSelectedNode] = useState<GraphNode | null>(null);
  const [entity, setEntity] = useState<Record<string, unknown> | null>(null);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const incidents = useApiData(() => listIncidents({ limit: 200 }), []);
  const alerts = useApiData(() => listAlerts({ limit: 200 }), []);

  async function loadTarget() {
    if (!targetId) return;
    setBusy(true);
    setError(null);
    setEntity(null);
    setSelectedNode(null);
    try {
      const params = kind === "incident" ? { incident_id: targetId } : { alert_id: targetId };
      const [tl, treeData, graphData] = await Promise.all([
        huntingApi.timeline({ ...params, limit: 500 }),
        kind === "incident" ? huntingApi.incidentTrees(targetId) : huntingApi.alertTree(targetId),
        huntingApi.graph({ ...params, limit: 500 }),
      ]);
      setTimeline(tl);
      setTrees(treeData);
      setGraph(graphData);
      setLoadedTarget({ kind, id: targetId });
    } catch (caught) {
      setError(errorMessage(caught));
    } finally {
      setBusy(false);
    }
  }

  async function selectNode(node: GraphNode) {
    setSelectedNode(node);
    setEntity(null);
    try {
      setEntity(await huntingApi.entity(node.type, node.value));
    } catch (caught) {
      setEntity({ error: errorMessage(caught) });
    }
  }

  return (
    <div className="page-stack">
      <PageHeader
        title="Investigation"
        description="See what happened, step by step: which program started which, on which computers, and how the warning signs connect together."
      />

      <Card title="Target">
        <div className="filter-row">
          <label className="field">
            <span className="field-label">Target type</span>
            <select
              className="input input-select"
              value={kind}
              onChange={(event) => {
                setKind(event.target.value as TargetKind);
                setTargetId("");
              }}
            >
              <option value="incident">Incident</option>
              <option value="alert">Alert</option>
            </select>
          </label>
          <label className="field" style={{ flex: 1, minWidth: 280 }}>
            <span className="field-label">{kind === "incident" ? "Incident" : "Alert"}</span>
            <select
              className="input input-select"
              value={targetId}
              onChange={(event) => setTargetId(event.target.value)}
            >
              <option value="">Select…</option>
              {kind === "incident"
                ? (incidents.data ?? []).map((incident) => (
                    <option key={incident.id} value={incident.id}>
                      {incident.title}
                    </option>
                  ))
                : (alerts.data ?? []).map((alert) => (
                    <option key={alert.id} value={alert.id}>
                      {alert.title}
                    </option>
                  ))}
            </select>
          </label>
          <button
            type="button"
            className="button button-primary"
            disabled={!targetId || busy}
            onClick={() => void loadTarget()}
          >
            {busy ? "Loading..." : "Investigate"}
          </button>
        </div>
        {error ? <ErrorBanner message={error} /> : null}
      </Card>

      {loadedTarget ? (
        <>
          <Card
            title="Attack timeline"
            subtitle={`${timeline?.total ?? 0} item(s) across ${timeline?.hosts.length ?? 0} host(s)`}
          >
            {!timeline || timeline.items.length === 0 ? (
              <EmptyState title="No timeline items" />
            ) : (
              <DataTable
                head={
                  <tr>
                    <th>Time</th>
                    <th>Kind</th>
                    <th>Host</th>
                    <th>Title</th>
                    <th>Summary</th>
                  </tr>
                }
              >
                {timeline.items.map((item, index) => (
                  <tr key={`${item.at}-${index}`}>
                    <td className="nowrap cell-mono">{formatTimestamp(item.at)}</td>
                    <td>
                      <StatusBadge status={item.kind} />
                    </td>
                    <td>{item.hostname ?? "—"}</td>
                    <td>{item.title}</td>
                    <td className="cell-sub">{item.summary ?? ""}</td>
                  </tr>
                ))}
              </DataTable>
            )}
          </Card>

          <Card title="Process trees" subtitle={`${trees?.node_count ?? 0} node(s)`}>
            {!trees || (trees.roots?.length ?? 0) === 0 ? (
              <EmptyState title="No process ancestry found in the alert window" />
            ) : (
              <ul className="section-stack" style={{ listStyle: "none", padding: 0, margin: 0 }}>
                {trees.hosts && trees.hosts.length > 0
                  ? trees.hosts.flatMap((host) =>
                      host.roots.map((root, index) => (
                        <li key={`${host.endpoint_id}-${index}`}>
                          <p className="muted-text">Host: {host.hostname || host.endpoint_id}</p>
                          <ul style={{ listStyle: "none", paddingLeft: 8 }}>
                            <TreeNode node={root} />
                          </ul>
                        </li>
                      )),
                    )
                  : (trees.roots ?? []).map((root, index) => (
                      <TreeNode key={index} node={root} />
                    ))}
              </ul>
            )}
          </Card>

          <Card title="Entity graph" subtitle="Click any node to inspect related alerts and events.">
            {graph ? <GraphView graph={graph} onSelect={(node) => void selectNode(node)} /> : <LoadingBlock />}
            {selectedNode ? (
              <div className="section-stack">
                <h3 className="section-heading">
                  {selectedNode.type}: {selectedNode.value}
                </h3>
                {entity ? (
                  <pre className="json-preview">{JSON.stringify(entity, null, 2)}</pre>
                ) : (
                  <LoadingBlock label="Loading entity details" />
                )}
              </div>
            ) : null}
          </Card>
        </>
      ) : null}
    </div>
  );
}
