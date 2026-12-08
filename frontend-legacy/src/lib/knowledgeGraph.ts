// Turns the hub's CSKG (POST /api/analyze -> cskg) into the knowledge-graph view model, and lays it out.
//
// Hub node ids: "S<i>" timeline sentence, "T####"/"TA####" ATT&CK label, "IOC:<type>:<value>" indicator.
// Hub relations: temporal (S_i -> S_i+1, the only directed one), dependency (sentence -- TTP/IOC), subsumption
// (tactic -- technique), tactic_order, technique_order, ioc_ttp (IOC -- its 3 nearest techniques), ioc_ioc (IOC --
// IOC found by IOCHunter; the hunted IOC has no sentence and attrs.hunted_by names the lookup).
import { forceCollide, forceLink, forceManyBody, forceSimulation, forceX, forceY, type SimulationNodeDatum } from "d3-force";

import { TACTIC_INFO, TECHNIQUE } from "@/lib/attack";
import type { KnowledgeEdge, KnowledgeGraph, KnowledgeNode, KnowledgeRelation } from "@/types/analysis";

export const RELATIONS: readonly { id: KnowledgeRelation; label: string; directed: boolean }[] = [
  { id: "temporal", label: "Timeline (sentence order)", directed: true },
  { id: "dependency", label: "Sentence contains", directed: false },
  { id: "subsumption", label: "Tactic contains technique", directed: false },
  { id: "tactic_order", label: "Tactic order (ATT&CK)", directed: false },
  { id: "technique_order", label: "Technique text order", directed: false },
  { id: "ioc_ttp", label: "Indicator to nearest technique", directed: false },
  { id: "ioc_ioc", label: "Indicator to indicator (IOCHunter)", directed: false },
];

/** The TTP graph: ATT&CK labels and the three TTP-TTP relations only. */
export const TTP_RELATIONS: readonly KnowledgeRelation[] = ["subsumption", "tactic_order", "technique_order"];

interface HubNode { id: string; type: string; attrs?: Record<string, string | number> }
interface HubEdge { src: string; dst: string; rel: string }
export interface HubCskg { doc_id: string; nodes: HubNode[]; edges: HubEdge[]; vectors?: Record<string, number[]> }

const VECTOR_HEAD = 4;
const KNOWN = new Set<string>(RELATIONS.map((r) => r.id));

export function toKnowledgeGraph(cskg: HubCskg | null | undefined, sentences: string[]): KnowledgeGraph | null {
  if (!cskg) return null;
  const edges: KnowledgeEdge[] = cskg.edges
    .filter((e) => KNOWN.has(e.rel))
    .map((e) => ({ src: e.src, dst: e.dst, rel: e.rel as KnowledgeRelation }));
  // which sentences a TTP or IOC belongs to: its dependency edges
  const inSentences = new Map<string, Set<number>>();
  for (const e of edges) {
    if (e.rel !== "dependency") continue;
    const index = Number(e.src.slice(1));
    if (!inSentences.has(e.dst)) inSentences.set(e.dst, new Set());
    inSentences.get(e.dst)?.add(index);
  }
  const nodes = cskg.nodes.map((n): KnowledgeNode => {
    const vector = cskg.vectors?.[n.id];
    const base = {
      id: n.id,
      sentence_indices: [...(inSentences.get(n.id) ?? [])].sort((a, b) => a - b),
      vector_size: vector?.length,
      vector_head: vector?.slice(0, VECTOR_HEAD),
    };
    if (n.type === "SEQ") {
      const index = Number(n.attrs?.sentence_index ?? n.id.slice(1));
      return { ...base, kind: "sentence", label: `S${index}`, title: sentences[index] ?? "", sentence_indices: [index] };
    }
    if (n.type === "IOC") {
      const value = String(n.attrs?.value ?? n.id);
      return { ...base, kind: "ioc", label: value, title: String(n.attrs?.ioc_type ?? "indicator") };
    }
    const tactic = n.attrs?.kind === "tactic" || n.id.startsWith("TA");
    return {
      ...base,
      kind: tactic ? "tactic" : "technique",
      label: n.id,
      title: (tactic ? TACTIC_INFO[n.id]?.name : TECHNIQUE[n.id]?.name) ?? n.id,
      order: tactic ? TACTIC_INFO[n.id]?.order : undefined,
      score: typeof n.attrs?.max_score === "number" ? n.attrs.max_score : undefined,
    };
  });
  return { nodes, edges };
}

/** The part of the graph a view shows: TTP view = ATT&CK nodes with the TTP-TTP relations. */
export function subgraph(graph: KnowledgeGraph, view: "ttp" | "full"): KnowledgeGraph {
  if (view === "full") return graph;
  const nodes = graph.nodes.filter((n) => n.kind === "tactic" || n.kind === "technique");
  const ids = new Set(nodes.map((n) => n.id));
  return { nodes, edges: graph.edges.filter((e) => TTP_RELATIONS.includes(e.rel) && ids.has(e.src) && ids.has(e.dst)) };
}

export type XY = { x: number; y: number };
type Point = SimulationNodeDatum & { id: string };

const ROW = 170;      // vertical distance between the bands (tactics / techniques / timeline / indicators)
const STEP_X = 70;    // horizontal distance between neighbouring timeline sentences or tactics

/**
 * Positions for every node. Readable on purpose, not a free tangle:
 *  - the timeline sentences sit on one horizontal line in story order (full view),
 *  - tactics sit on a top row in ATT&CK order,
 *  - techniques float in a band below the tactics, pulled towards their tactics and sentences,
 *  - indicators float in a band under the timeline, pulled towards their sentences.
 */
export function layoutKnowledgeGraph(graph: KnowledgeGraph, view: "ttp" | "full"): Map<string, XY> {
  const sentences = graph.nodes.filter((n) => n.kind === "sentence");
  const tactics = graph.nodes.filter((n) => n.kind === "tactic").sort((a, b) => (a.order ?? 99) - (b.order ?? 99));
  const width = Math.max(sentences.length, tactics.length * 2, 6) * STEP_X;
  // rows scale with the width, so a long timeline does not flatten the picture into one strip
  const row = Math.max(ROW, width * 0.16);
  const bandY = view === "full"
    ? { tactic: -2 * row, technique: -row, sentence: 0, ioc: row }
    : { tactic: -row / 2, technique: row / 2, sentence: 0, ioc: 0 };
  const fixed = new Map<string, XY>();
  sentences.forEach((n, i) => fixed.set(n.id, { x: (i - (sentences.length - 1) / 2) * STEP_X, y: bandY.sentence }));
  tactics.forEach((n, i) => fixed.set(n.id, { x: ((i + 0.5) / tactics.length - 0.5) * width * 0.8, y: bandY.tactic }));

  const points: Point[] = graph.nodes.map((n) => {
    const at = fixed.get(n.id);
    return at ? { id: n.id, x: at.x, y: at.y, fx: at.x, fy: at.y } : { id: n.id, x: 0, y: bandY[n.kind] };
  });
  // start every free node above/below the mean position of what it is linked to, so the simulation settles fast
  const neighbours = new Map<string, string[]>();
  for (const e of graph.edges) {
    neighbours.set(e.src, [...(neighbours.get(e.src) ?? []), e.dst]);
    neighbours.set(e.dst, [...(neighbours.get(e.dst) ?? []), e.src]);
  }
  for (const p of points) {
    if (p.fx !== undefined) continue;
    const anchors = (neighbours.get(p.id) ?? []).map((id) => fixed.get(id)).filter((a): a is XY => !!a);
    if (anchors.length) p.x = anchors.reduce((s, a) => s + a.x, 0) / anchors.length;
  }
  const kindOf = new Map(graph.nodes.map((n) => [n.id, n.kind]));
  const links = graph.edges.map((e) => ({ source: e.src, target: e.dst }));
  forceSimulation(points)
    .force("link", forceLink<Point, { source: string; target: string }>(links).id((p) => p.id).distance(80).strength(0.15))
    .force("charge", forceManyBody().strength(-260))
    // room for a node and its label; indicator values are long, so they get more
    .force("collide", forceCollide<Point>((p) => (kindOf.get(p.id) === "ioc" ? 60 : 40)))
    .force("x", forceX(0).strength(0.01))
    // indicators link up to techniques too; hold them more firmly in their own row under the timeline
    .force("y", forceY<Point>((p) => bandY[kindOf.get(p.id) ?? "technique"])
      .strength((p) => (kindOf.get(p.id) === "ioc" ? 0.7 : 0.25)))
    .stop()
    .tick(300);
  return new Map(points.map((p) => [p.id, { x: p.x ?? 0, y: p.y ?? 0 }]));
}
