// One CSKG relation drawn alone: two or three nodes and the link between them. Shapes and colours are the ones the
// live graph uses (knowledge-graph.css): sentences diamonds, tactics and techniques circles, indicators pentagons.
type Kind = "sentence" | "tactic" | "technique" | "ioc";
interface N { kind: Kind; x: number; y: number; label: string; up?: boolean }
interface E { from: number; to: number }

const R = 13;

function Shape({ kind }: { kind: Kind }) {
  if (kind === "sentence") return <rect x={-R * 0.8} y={-R * 0.8} width={R * 1.6} height={R * 1.6} transform="rotate(45)" />;
  if (kind === "ioc") {
    const points = Array.from({ length: 5 }, (_, i) => {
      const a = -Math.PI / 2 + (i * 2 * Math.PI) / 5;
      return `${(R * 1.1 * Math.cos(a)).toFixed(2)},${(R * 1.1 * Math.sin(a)).toFixed(2)}`;
    });
    return <polygon points={points.join(" ")} />;
  }
  return <circle r={kind === "tactic" ? R * 1.15 : R} />;
}

export interface EdgeFigureProps {
  rel: "temporal" | "dependency" | "subsumption" | "tactic_order" | "technique_order" | "ioc_ttp" | "ioc_ioc";
  title: string;
  rule: string;
  nodes: N[];
  edges: E[];
  directed?: boolean;
}

export function EdgeFigure({ rel, title, rule, nodes, edges, directed = false }: EdgeFigureProps) {
  const marker = `edge-arrow-${rel}`;
  return (
    <figure className="edge-figure">
      <svg viewBox="0 0 300 130" role="img" aria-label={`${title}: ${rule}`}>
        {directed && (
          <defs>
            <marker id={marker} viewBox="0 0 10 10" refX="22" refY="5" markerWidth="7" markerHeight="7" orient="auto-start-reverse">
              <path d="M 0 0 L 10 5 L 0 10 z" className="kg-arrow" />
            </marker>
          </defs>
        )}
        {edges.map((e) => (
          <line key={`${e.from}-${e.to}`} className={`kg-edge rel-${rel} edge-big`} x1={nodes[e.from].x} y1={nodes[e.from].y}
            x2={nodes[e.to].x} y2={nodes[e.to].y} markerEnd={directed ? `url(#${marker})` : undefined} />
        ))}
        {nodes.map((n) => (
          <g key={n.label} className={`kg-node kind-${n.kind} still`} transform={`translate(${n.x} ${n.y})`}>
            <Shape kind={n.kind} />
            <text y={n.up ? -R - 8 : R + 18} textAnchor="middle">{n.label}</text>
          </g>
        ))}
      </svg>
      <figcaption><b>{title}</b>{rule}</figcaption>
    </figure>
  );
}
