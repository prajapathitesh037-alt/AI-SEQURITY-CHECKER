import { useMemo, useState } from "react";
import type { GraphEdge, GraphNode, RiskTrendPoint } from "../types";

export function SeverityBarChart({ data }: { data: Record<string, number> }) {
  const entries = [
    { key: "critical", label: "Critical", color: "#f43f5e", val: data.critical ?? 0 },
    { key: "high", label: "High", color: "#f97316", val: data.high ?? 0 },
    { key: "medium", label: "Medium", color: "#eab308", val: data.medium ?? 0 },
    { key: "low", label: "Low", color: "#38bdf8", val: data.low ?? 0 },
    { key: "info", label: "Info", color: "#64748b", val: data.info ?? 0 },
  ];
  const max = Math.max(1, ...entries.map((e) => e.val));

  return (
    <div style={{ display: "flex", flexDirection: "column", gap: 10 }}>
      {entries.map((item) => (
        <div key={item.key} style={{ display: "grid", gridTemplateColumns: "82px 1fr 36px", alignItems: "center", gap: 10 }}>
          <span style={{ fontSize: 12.5, color: "var(--text-secondary)" }}>{item.label}</span>
          <div style={{ background: "var(--bg-elevated)", borderRadius: 999, height: 10, overflow: "hidden" }}>
            <div
              style={{
                width: `${Math.round((item.val / max) * 100)}%`,
                height: "100%",
                background: item.color,
                borderRadius: 999,
                transition: "width 250ms ease",
              }}
            />
          </div>
          <strong style={{ fontSize: 12.5, textAlign: "right" }}>{item.val}</strong>
        </div>
      ))}
    </div>
  );
}

export function RiskTrendChart({ points }: { points: RiskTrendPoint[] }) {
  if (points.length === 0) {
    return (
      <div style={{ color: "var(--text-muted)", fontSize: 13, padding: "24px 0" }}>
        No audit runs recorded yet. Run RepoGuard AI to populate real risk trends.
      </div>
    );
  }
  const width = 420;
  const height = 140;
  const pad = 18;
  const maxTotal = Math.max(1, ...points.map((p) => p.total));
  const coords = points.map((p, i) => {
    const x =
      points.length === 1
        ? width / 2
        : pad + (i * (width - pad * 2)) / (points.length - 1);
    const y = height - pad - (p.total / maxTotal) * (height - pad * 2);
    return { x, y, p };
  });
  const polyline = coords.map((c) => `${c.x},${c.y}`).join(" ");

  return (
    <svg viewBox={`0 0 ${width} ${height}`} style={{ width: "100%", height: 150, display: "block" }}>
      <line x1={pad} y1={height - pad} x2={width - pad} y2={height - pad} stroke="rgba(148,163,184,0.25)" />
      <polyline fill="none" stroke="#22d3ee" strokeWidth="2.5" points={polyline} />
      {coords.map(({ x, y, p }) => (
        <g key={p.audit_id}>
          <circle cx={x} cy={y} r="5" fill="#10b981" stroke="#0b0f14" strokeWidth="2" />
          <text x={x} y={y - 10} textAnchor="middle" fill="#cbd5e1" fontSize="10">
            {p.total}
          </text>
        </g>
      ))}
    </svg>
  );
}

const KIND_COLOR: Record<string, string> = {
  Repository: "#22d3ee",
  SourceFile: "#38bdf8",
  Finding: "#f43f5e",
  Weakness: "#f97316",
  DefenseAction: "#10b981",
  Service: "#a78bfa",
  CVE: "#eab308",
  Patch: "#34d399",
};

export function KnowledgeGraphCanvas({
  nodes,
  edges,
  selectedId,
  onSelect,
  zoom,
}: {
  nodes: GraphNode[];
  edges: GraphEdge[];
  selectedId: string | null;
  onSelect: (node: GraphNode) => void;
  zoom: number;
}) {
  const [pan, setPan] = useState({ x: 0, y: 0 });
  const width = 820;
  const height = 420;

  const positioned = useMemo(() => {
    const groups: Record<string, GraphNode[]> = {};
    for (const n of nodes) {
      groups[n.kind] = groups[n.kind] || [];
      groups[n.kind].push(n);
    }
    const order = ["Repository", "SourceFile", "Service", "Finding", "CVE", "Weakness", "Patch", "DefenseAction"];
    const kinds = [...new Set([...order.filter((k) => groups[k]?.length), ...Object.keys(groups)])];
    const map = new Map<string, { x: number; y: number; node: GraphNode }>();

    kinds.forEach((kind, colIdx) => {
      const col = groups[kind] || [];
      const x = 80 + (colIdx * (width - 160)) / Math.max(1, kinds.length - 1);
      col.forEach((node, rowIdx) => {
        const y = 50 + ((rowIdx + 0.5) * (height - 80)) / Math.max(1, col.length);
        map.set(node.id, { x, y, node });
      });
    });
    return map;
  }, [nodes]);

  if (nodes.length === 0) {
    return (
      <div style={{ padding: 36, textAlign: "center", color: "var(--text-muted)" }}>
        No graph nodes match the current filter. Run a RepoGuard scan or seed the Training Lab.
      </div>
    );
  }

  return (
    <div style={{ overflow: "hidden", borderRadius: 10, background: "#070a0e", border: "1px solid var(--border-subtle)" }}>
      <svg viewBox={`0 0 ${width} ${height}`} style={{ width: "100%", height: 420, display: "block" }}>
        <g transform={`translate(${width / 2 + pan.x}, ${height / 2 + pan.y}) scale(${zoom}) translate(${-width / 2}, ${-height / 2})`}>
          {edges.map((e) => {
            const s = positioned.get(e.src);
            const d = positioned.get(e.dst);
            if (!s || !d) return null;
            return (
              <g key={e.id}>
                <line
                  x1={s.x}
                  y1={s.y}
                  x2={d.x}
                  y2={d.y}
                  stroke="rgba(148, 163, 184, 0.3)"
                  strokeWidth="1.3"
                />
              </g>
            );
          })}
          {[...positioned.values()].map(({ x, y, node }) => {
            const color = KIND_COLOR[node.kind] || "#94a3b8";
            const isSelected = node.id === selectedId;
            return (
              <g
                key={node.id}
                style={{ cursor: "pointer" }}
                onClick={() => onSelect(node)}
              >
                <circle
                  cx={x}
                  cy={y}
                  r={isSelected ? 15 : 11}
                  fill={color}
                  fillOpacity={0.22}
                  stroke={isSelected ? "#ffffff" : color}
                  strokeWidth={isSelected ? 2.5 : 1.8}
                />
                <text x={x} y={y + 22} textAnchor="middle" fill="#cbd5e1" fontSize="9.5">
                  {node.label.length > 22 ? `${node.label.slice(0, 20)}..` : node.label}
                </text>
              </g>
            );
          })}
        </g>
      </svg>
      <div style={{ display: "flex", gap: 8, padding: "8px 12px", borderTop: "1px solid var(--border-subtle)", justifyContent: "flex-end" }}>
        <button className="btn" onClick={() => setPan((p) => ({ ...p, x: p.x - 40 }))}>Pan Left</button>
        <button className="btn" onClick={() => setPan((p) => ({ ...p, x: p.x + 40 }))}>Pan Right</button>
        <button className="btn" onClick={() => setPan({ x: 0, y: 0 })}>Center</button>
      </div>
    </div>
  );
}
