import type { SimulationResult } from "../types/api";

interface AttackGraphProps {
  simulation: SimulationResult;
}

function shortLabel(value: string, limit = 20): string {
  return value.length > limit ? `${value.slice(0, limit - 1)}…` : value;
}

export default function AttackGraph({ simulation }: AttackGraphProps) {
  const principals = simulation.graph_nodes.filter((node) => node.kind === "principal");
  const resources = simulation.graph_nodes.filter((node) => node.kind !== "principal");
  const edges = simulation.graph_edges.filter(
    (edge) => edge.decision === "ALLOW" || edge.decision === "UNKNOWN",
  );

  if (simulation.graph_nodes.length === 0) {
    return (
      <div className="empty">
        <p className="empty-title">No graph nodes</p>
        <p className="empty-text">The scenario did not produce a modeled authorization graph.</p>
      </div>
    );
  }

  const leftX = 36;
  const rightX = 520;
  const nodeWidth = 184;
  const nodeHeight = 46;
  const gap = 62;
  const top = 54;
  const rows = Math.max(principals.length, resources.length, 1);
  const height = Math.max(300, top + rows * gap + 70);
  const width = 760;

  const position = (id: string) => {
    const principalIndex = principals.findIndex((node) => node.id === id);
    if (principalIndex >= 0) {
      return {
        x: leftX,
        y: top + principalIndex * gap,
        node: principals[principalIndex],
      };
    }
    const resourceIndex = resources.findIndex((node) => node.id === id);
    if (resourceIndex >= 0) {
      return {
        x: rightX,
        y: top + resourceIndex * gap,
        node: resources[resourceIndex],
      };
    }
    return null;
  };

  const center = (id: string) => {
    const point = position(id);
    if (!point) return null;
    return {
      x: point.x + nodeWidth / 2,
      y: point.y + nodeHeight / 2,
    };
  };

  return (
    <div className="overflow-x-auto">
      <svg
        viewBox={`0 0 ${width} ${height}`}
        width="100%"
        role="img"
        aria-label="Authorization graph with allowed and unknown paths"
      >
        <defs>
          <marker id="arrow-allow" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="6" markerHeight="6" orient="auto-start-reverse">
            <path d="M 0 0 L 10 5 L 0 10 z" fill="var(--color-accent)" />
          </marker>
          <marker id="arrow-unknown" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="6" markerHeight="6" orient="auto-start-reverse">
            <path d="M 0 0 L 10 5 L 0 10 z" fill="var(--color-warning)" />
          </marker>
        </defs>

        {edges.map((edge) => {
          const source = center(edge.source);
          const target = center(edge.target);
          if (!source || !target) return null;
          const unknown = edge.decision === "UNKNOWN";
          return (
            <line
              key={edge.id}
              x1={source.x}
              y1={source.y}
              x2={target.x}
              y2={target.y}
              stroke={unknown ? "var(--color-warning)" : "var(--color-accent)"}
              strokeWidth={1.5}
              strokeDasharray={unknown ? "5 4" : undefined}
              markerEnd={unknown ? "url(#arrow-unknown)" : "url(#arrow-allow)"}
            >
              <title>{`${edge.mechanism}: ${edge.action}`}</title>
            </line>
          );
        })}

        {principals.map((node, index) => {
          const point = position(node.id)!;
          return (
            <g key={node.id}>
              <rect
                x={point.x}
                y={point.y}
                width={nodeWidth}
                height={nodeHeight}
                rx={6}
                fill="var(--color-paper)"
                stroke="var(--color-rule-2)"
              />
              <text
                x={point.x + 12}
                y={point.y + 20}
                fill="var(--color-ink)"
                fontFamily="var(--font-body)"
                fontSize={12}
                fontWeight={500}
              >
                {shortLabel(node.label)}
              </text>
              <text
                x={point.x + 12}
                y={point.y + 35}
                fill="var(--color-muted)"
                fontFamily="var(--font-outlier)"
                fontSize={10}
              >
                {node.arn?.split("/").pop() ?? "principal"}
              </text>
              <title>{node.arn ?? node.label}</title>
              <desc>{`Principal ${index + 1}`}</desc>
            </g>
          );
        })}

        {resources.map((node) => {
          const point = position(node.id)!;
          return (
            <g key={node.id}>
              <rect
                x={point.x}
                y={point.y}
                width={nodeWidth}
                height={nodeHeight}
                rx={6}
                fill="var(--color-paper-2)"
                stroke="var(--color-rule-2)"
              />
              <text
                x={point.x + 12}
                y={point.y + 20}
                fill="var(--color-ink)"
                fontFamily="var(--font-body)"
                fontSize={12}
                fontWeight={500}
              >
                {shortLabel(node.label)}
              </text>
              <text
                x={point.x + 12}
                y={point.y + 35}
                fill="var(--color-muted)"
                fontFamily="var(--font-outlier)"
                fontSize={10}
              >
                {node.kind === "kms_key" ? "KMS key" : "resource"}
              </text>
              <title>{node.arn ?? node.label}</title>
            </g>
          );
        })}

        <g transform={`translate(0 ${height - 34})`} fontFamily="var(--font-body)" fontSize={11}>
          <line x1={36} y1={0} x2={66} y2={0} stroke="var(--color-accent)" strokeWidth={2} />
          <text x={74} y={4} fill="var(--color-muted)">Allowed</text>
          <line x1={146} y1={0} x2={176} y2={0} stroke="var(--color-warning)" strokeWidth={2} strokeDasharray="5 4" />
          <text x={184} y={4} fill="var(--color-muted)">Unknown</text>
          <text x={width - 36} y={4} textAnchor="end" fill="var(--color-muted)">
            {edges.length} edge(s)
          </text>
        </g>
      </svg>
    </div>
  );
}