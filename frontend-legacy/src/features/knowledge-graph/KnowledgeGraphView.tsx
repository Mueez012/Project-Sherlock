"use client";

import { ArrowsOut, MagnifyingGlassMinus, MagnifyingGlassPlus } from "@phosphor-icons/react";
import { useEffect, useMemo, useRef, useState, type KeyboardEvent, type PointerEvent } from "react";

import { RELATIONS, TTP_RELATIONS, layoutKnowledgeGraph, subgraph, type XY } from "@/lib/knowledgeGraph";
import type { KnowledgeGraph, KnowledgeNode, KnowledgeNodeKind, KnowledgeRelation } from "@/types/analysis";

interface Props {
  graph: KnowledgeGraph;
  /** "ttp": ATT&CK labels and the TTP-TTP relations; "full": the whole CSKG. */
  view: "ttp" | "full";
  /** Highlight these timeline sentences in the report viewer. */
  onShowSentences: (indices: number[]) => void;
}

const PAD = 40;
const SIZE = 9;           // px: a node's size on screen, the same at every zoom level
const MIN_ZOOM = 0.3;
const MAX_ZOOM = 14;
const STEP = 1.5;
const clamp = (k: number) => Math.min(MAX_ZOOM, Math.max(MIN_ZOOM, k));
const short = (value: string) => (value.length > 22 ? `${value.slice(0, 10)}…${value.slice(-8)}` : value);

export const KIND_LABEL: Record<KnowledgeNodeKind, string> = {
  sentence: "Timeline sentence", tactic: "Tactic", technique: "Technique", ioc: "Indicator",
};

/** The paper's Fig. 1 shapes: sequence nodes are diamonds, TTPs circles, IOCs pentagons. */
function Shape({ kind }: { kind: KnowledgeNodeKind }) {
  if (kind === "sentence") return <rect x={-SIZE * 0.8} y={-SIZE * 0.8} width={SIZE * 1.6} height={SIZE * 1.6} transform="rotate(45)" />;
  if (kind === "ioc") {
    const points = Array.from({ length: 5 }, (_, i) => {
      const a = -Math.PI / 2 + (i * 2 * Math.PI) / 5;
      return `${(SIZE * 1.1 * Math.cos(a)).toFixed(2)},${(SIZE * 1.1 * Math.sin(a)).toFixed(2)}`;
    });
    return <polygon points={points.join(" ")} />;
  }
  return <circle r={kind === "tactic" ? SIZE * 1.15 : SIZE} />;
}

export function KnowledgeGraphView({ graph, view, onShowSentences }: Props) {
  const shown = useMemo(() => subgraph(graph, view), [graph, view]);
  const layout = useMemo(() => layoutKnowledgeGraph(shown, view), [shown, view]);
  const relations = view === "ttp" ? RELATIONS.filter((r) => TTP_RELATIONS.includes(r.id)) : RELATIONS;
  const [hidden, setHidden] = useState<Set<KnowledgeRelation>>(new Set());
  const [selectedId, setSelectedId] = useState<string | null>(null);
  const svgRef = useRef<SVGSVGElement>(null);
  const [size, setSize] = useState({ w: 820, h: view === "full" ? 520 : 400 });
  const [zoom, setZoom] = useState({ k: 1, x: 0, y: 0 });
  const [dragging, setDragging] = useState(false);
  const drag = useRef<{ px: number; py: number; x: number; y: number } | null>(null);
  const live = useRef(size);

  useEffect(() => {
    const svg = svgRef.current;
    if (!svg || typeof ResizeObserver === "undefined") return;
    const observer = new ResizeObserver(([entry]) => {
      const { width, height } = entry.contentRect;
      if (width > 0 && height > 0) setSize({ w: width, h: height });
    });
    observer.observe(svg);
    return () => observer.disconnect();
  }, []);
  useEffect(() => { live.current = size; }, [size]);

  const zoomAt = (factor: number, sx: number, sy: number) => {
    setZoom((v) => {
      const k = clamp(v.k * factor);
      const ratio = k / v.k;
      const { w, h } = live.current;
      return { k, x: sx - w / 2 - (sx - w / 2 - v.x) * ratio, y: sy - h / 2 - (sy - h / 2 - v.y) * ratio };
    });
  };
  useEffect(() => {
    const svg = svgRef.current;
    if (!svg) return;
    const onWheel = (event: WheelEvent) => {
      event.preventDefault();
      const box = svg.getBoundingClientRect();
      zoomAt(Math.exp(-event.deltaY * 0.0015), event.clientX - box.left, event.clientY - box.top);
    };
    svg.addEventListener("wheel", onWheel, { passive: false });
    return () => svg.removeEventListener("wheel", onWheel);
  }, []);

  const xs = [...layout.values()].map((p) => p.x);
  const ys = [...layout.values()].map((p) => p.y);
  const [minX, maxX, minY, maxY] = xs.length ? [Math.min(...xs), Math.max(...xs), Math.min(...ys), Math.max(...ys)] : [0, 0, 0, 0];
  const fit = Math.min((size.w - 2 * PAD) / Math.max(maxX - minX, 1), (size.h - 2 * PAD) / Math.max(maxY - minY, 1), 2.5);
  const scale = fit * zoom.k;
  const screen = (p: XY) => ({
    x: (p.x - (minX + maxX) / 2) * scale + size.w / 2 + zoom.x,
    y: (p.y - (minY + maxY) / 2) * scale + size.h / 2 + zoom.y,
  });

  const startPan = (event: PointerEvent<SVGRectElement>) => {
    drag.current = { px: event.clientX, py: event.clientY, x: zoom.x, y: zoom.y };
    event.currentTarget.setPointerCapture(event.pointerId);
    setDragging(true);
  };
  const pan = (event: PointerEvent<SVGRectElement>) => {
    const start = drag.current;
    if (start) setZoom((v) => ({ ...v, x: start.x + event.clientX - start.px, y: start.y + event.clientY - start.py }));
  };
  const endPan = () => { drag.current = null; setDragging(false); };

  const byId = useMemo(() => new Map(shown.nodes.map((n) => [n.id, n])), [shown]);
  const selected = selectedId ? byId.get(selectedId) ?? null : null;
  const linked = useMemo(() => {
    const out = new Set<string>();
    if (!selectedId) return out;
    for (const e of shown.edges) {
      if (hidden.has(e.rel)) continue;
      if (e.src === selectedId) out.add(e.dst);
      if (e.dst === selectedId) out.add(e.src);
    }
    return out;
  }, [selectedId, shown, hidden]);
  const choose = (node: KnowledgeNode) => setSelectedId((id) => (id === node.id ? null : node.id));
  const onKey = (event: KeyboardEvent, node: KnowledgeNode) => {
    if (event.key === "Enter" || event.key === " ") { event.preventDefault(); choose(node); }
  };
  const toggle = (rel: KnowledgeRelation) => setHidden((h) => {
    const next = new Set(h);
    if (next.has(rel)) next.delete(rel); else next.add(rel);
    return next;
  });
  const edges = shown.edges.filter((e) => !hidden.has(e.rel));
  const counts = Object.fromEntries(relations.map((r) => [r.id, shown.edges.filter((e) => e.rel === r.id).length]));
  const markerId = `kg-arrow-${view}`;
  const showLabels = view === "ttp" || scale > 0.9;

  return (
    <div className="kg">
      <fieldset className="kg-relations">
        <legend>Links shown</legend>
        {relations.map((r) => (
          <label key={r.id} className={`kg-toggle rel-${r.id}`}>
            <input type="checkbox" checked={!hidden.has(r.id)} onChange={() => toggle(r.id)} />
            <span className="kg-swatch" aria-hidden="true" /> {r.label} <span className="muted">({counts[r.id] ?? 0})</span>
          </label>
        ))}
      </fieldset>
      <div className="kg-grid">
        <div className="graph-wrap">
          <div className="graph-tools" role="toolbar" aria-label="Graph view">
            <button type="button" className="icon-button" onClick={() => zoomAt(STEP, size.w / 2, size.h / 2)} aria-label="Zoom in"><MagnifyingGlassPlus aria-hidden="true" /></button>
            <button type="button" className="icon-button" onClick={() => zoomAt(1 / STEP, size.w / 2, size.h / 2)} aria-label="Zoom out"><MagnifyingGlassMinus aria-hidden="true" /></button>
            <button type="button" className="icon-button" onClick={() => setZoom({ k: 1, x: 0, y: 0 })} aria-label="Fit the whole graph"><ArrowsOut aria-hidden="true" /></button>
          </div>
          <svg ref={svgRef} className={`kg-svg kg-${view}${dragging ? " dragging" : ""}${selectedId ? " focused" : ""}`}
            viewBox={`0 0 ${size.w} ${size.h}`} role="group"
            aria-label={`${view === "ttp" ? "TTP graph" : "Knowledge graph"}: ${shown.nodes.length} nodes, ${edges.length} links. Scroll to zoom, drag to move.`}>
            <defs>
              <marker id={markerId} viewBox="0 0 10 10" refX="16" refY="5" markerWidth="6" markerHeight="6" orient="auto-start-reverse">
                <path d="M 0 0 L 10 5 L 0 10 z" className="kg-arrow" />
              </marker>
            </defs>
            <rect className="graph-pan" width={size.w} height={size.h} onPointerDown={startPan} onPointerMove={pan}
              onPointerUp={endPan} onPointerCancel={endPan} />
            {edges.map((e) => {
              const a = layout.get(e.src);
              const b = layout.get(e.dst);
              if (!a || !b) return null;
              const [p, q] = [screen(a), screen(b)];
              const on = selectedId !== null && (e.src === selectedId || e.dst === selectedId);
              return (
                <line key={`${e.rel}:${e.src}:${e.dst}`} className={`kg-edge rel-${e.rel}${on ? " on" : ""}`}
                  x1={p.x} y1={p.y} x2={q.x} y2={q.y} markerEnd={e.rel === "temporal" ? `url(#${markerId})` : undefined}>
                  <title>{`${RELATIONS.find((r) => r.id === e.rel)?.label}: ${byId.get(e.src)?.label} – ${byId.get(e.dst)?.label}`}</title>
                </line>
              );
            })}
            {shown.nodes.map((n, index) => {
              const p = screen(layout.get(n.id) ?? { x: 0, y: 0 });
              const state = n.id === selectedId ? " selected" : linked.has(n.id) ? " linked" : "";
              // indicator values are long: every other one's label sits a line lower so neighbours do not overlap
              const labelY = SIZE + 14 + (n.kind === "ioc" && index % 2 ? 14 : 0);
              return (
                <g key={n.id} className={`kg-node kind-${n.kind}${state}`} transform={`translate(${p.x} ${p.y})`}
                  role="button" tabIndex={0} aria-pressed={n.id === selectedId}
                  aria-label={`${KIND_LABEL[n.kind]} ${n.label}${n.kind === "sentence" ? "" : `, ${n.title}`}`}
                  onClick={() => choose(n)} onKeyDown={(e) => onKey(e, n)}>
                  <Shape kind={n.kind} />
                  {(showLabels || n.kind !== "sentence") && <text y={labelY} textAnchor="middle">{short(n.label)}</text>}
                </g>
              );
            })}
          </svg>
          <ul className="graph-legend" aria-hidden="true">
            {(view === "full" ? (["sentence", "tactic", "technique", "ioc"] as const) : (["tactic", "technique"] as const)).map((k) => (
              <li key={k}><svg width="20" height="20" viewBox="-11 -11 22 22" className={`kg-node kind-${k}`}><Shape kind={k} /></svg>{KIND_LABEL[k]}</li>
            ))}
          </ul>
        </div>
        <NodeDetails node={selected} onShowSentences={onShowSentences} />
      </div>
      <details className="graph-table">
        <summary>Show the graph as a table</summary>
        <div className="table-scroll">
          <table className="data-table">
            <caption className="sr-only">Links</caption>
            <thead><tr><th scope="col">From</th><th scope="col">Link</th><th scope="col">To</th></tr></thead>
            <tbody>
              {edges.map((e) => (
                <tr key={`${e.rel}:${e.src}:${e.dst}`}>
                  <td className="mono">{byId.get(e.src)?.label}</td>
                  <td>{RELATIONS.find((r) => r.id === e.rel)?.label}</td>
                  <td className="mono">{byId.get(e.dst)?.label}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </details>
    </div>
  );
}

function NodeDetails({ node, onShowSentences }: { node: KnowledgeNode | null; onShowSentences: (i: number[]) => void }) {
  if (!node) {
    return (
      <aside className="kg-details muted" aria-live="polite">
        Select a node to see what it is, where it appears in the report and its vector.
      </aside>
    );
  }
  return (
    <aside className="kg-details" aria-live="polite">
      <p className="eyebrow">{KIND_LABEL[node.kind]}</p>
      <h3 className="mono kg-details-title">{node.label}</h3>
      {node.title && <p className={node.kind === "sentence" ? "kg-quote" : ""}>{node.title}</p>}
      <dl className="kg-facts">
        {node.score !== undefined && (<><dt>Highest probability</dt><dd>{node.score.toFixed(2)}</dd></>)}
        {node.kind !== "sentence" && (
          <><dt>Sentences</dt><dd>{node.sentence_indices.length ? node.sentence_indices.map((i) => `S${i}`).join(", ") : "none (outside the timeline)"}</dd></>
        )}
        <dt>Vector</dt>
        <dd>
          {node.vector_size
            ? <>{node.vector_size} numbers ({node.kind === "ioc" ? "SecureBERT on its context" : node.kind === "sentence" ? "Eq. 6" : "Eq. 4"}): <span className="mono">[{node.vector_head?.map((v) => v.toFixed(3)).join(", ")}, …]</span></>
            : "none (stub mode has no model)"}
        </dd>
      </dl>
      {node.sentence_indices.length > 0 && (
        <button type="button" className="button" onClick={() => onShowSentences(node.sentence_indices)}>Show in report</button>
      )}
    </aside>
  );
}
