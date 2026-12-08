import { describe, expect, it } from "vitest";

import { HUB_CSKG, SENTENCES } from "./knowledgeGraph.fixture";
import { layoutKnowledgeGraph, subgraph, toKnowledgeGraph } from "./knowledgeGraph";

describe("toKnowledgeGraph", () => {
  const graph = toKnowledgeGraph(HUB_CSKG, SENTENCES)!;
  const node = (id: string) => graph.nodes.find((n) => n.id === id)!;

  it("names every node and keeps the sentences it belongs to", () => {
    expect(node("S1")).toMatchObject({ kind: "sentence", label: "S1", title: SENTENCES[1], sentence_indices: [1] });
    expect(node("T1566")).toMatchObject({ kind: "technique", title: "Phishing", sentence_indices: [0], score: 0.95 });
    expect(node("TA0002")).toMatchObject({ kind: "tactic", title: "Execution", order: 4 });
    expect(node("IOC:domain:evil.example")).toMatchObject({ kind: "ioc", label: "evil.example", title: "domain", sentence_indices: [1] });
  });

  it("keeps the vector's size and its first numbers only", () => {
    expect(node("S0")).toMatchObject({ vector_size: 5, vector_head: [0.5, 0.25, 0.125, 1] });
    expect(node("IOC:domain:evil.example").vector_size).toBe(768);
    expect(node("T1566").vector_size).toBeUndefined();
  });

  it("is null when the hub sent no graph", () => {
    expect(toKnowledgeGraph(null, SENTENCES)).toBeNull();
  });
});

describe("subgraph", () => {
  it("TTP view keeps tactics and techniques and only the TTP-TTP links", () => {
    const ttp = subgraph(toKnowledgeGraph(HUB_CSKG, SENTENCES)!, "ttp");
    expect(ttp.nodes.map((n) => n.id).sort()).toEqual(["T1059", "T1566", "TA0001", "TA0002"]);
    expect(new Set(ttp.edges.map((e) => e.rel))).toEqual(new Set(["subsumption", "tactic_order", "technique_order"]));
  });
});

describe("layoutKnowledgeGraph", () => {
  const graph = toKnowledgeGraph(HUB_CSKG, SENTENCES)!;
  const at = layoutKnowledgeGraph(graph, "full");

  it("puts the timeline on one line in story order", () => {
    const [s0, s1, s2] = ["S0", "S1", "S2"].map((id) => at.get(id)!);
    expect(s0.y).toBe(s1.y);
    expect(s1.y).toBe(s2.y);
    expect(s0.x).toBeLessThan(s1.x);
    expect(s1.x).toBeLessThan(s2.x);
  });

  it("puts tactics on a top row in ATT&CK order, TTPs above the timeline and indicators below it", () => {
    expect(at.get("TA0001")!.y).toBe(at.get("TA0002")!.y);
    expect(at.get("TA0001")!.x).toBeLessThan(at.get("TA0002")!.x);
    expect(at.get("T1566")!.y).toBeLessThan(at.get("S0")!.y);
    expect(at.get("IOC:domain:evil.example")!.y).toBeGreaterThan(at.get("S0")!.y);
  });
});
