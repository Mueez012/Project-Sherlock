import { render, screen, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { describe, expect, it, vi } from "vitest";

import { toKnowledgeGraph } from "@/lib/knowledgeGraph";
import { HUB_CSKG, SENTENCES } from "@/lib/knowledgeGraph.fixture";

import { CskgCard, TtpGraphCard } from "./KnowledgeGraphCards";
import { KnowledgeGraphView } from "./KnowledgeGraphView";

const graph = toKnowledgeGraph(HUB_CSKG, SENTENCES)!;
const lines = (rel: string) => document.querySelectorAll(`line.kg-edge.rel-${rel}`).length;

describe("KnowledgeGraphView", () => {
  it("full view draws every node kind and all six relations, the timeline with arrows", () => {
    render(<KnowledgeGraphView graph={graph} view="full" onShowSentences={vi.fn()} />);
    expect(screen.getAllByRole("button", { name: /^Timeline sentence/ })).toHaveLength(3);
    expect(screen.getByRole("button", { name: /^Indicator evil\.example/ })).toBeInTheDocument();
    expect(lines("temporal")).toBe(2);
    expect(lines("dependency")).toBe(5);
    expect(lines("ioc_ttp")).toBe(2);
    expect(document.querySelector("line.rel-temporal")?.getAttribute("marker-end")).toMatch(/kg-arrow-full/);
    expect(document.querySelector("line.rel-dependency")?.getAttribute("marker-end")).toBeNull();
  });

  it("TTP view shows only tactics and techniques and the three TTP-TTP relations", () => {
    render(<KnowledgeGraphView graph={graph} view="ttp" onShowSentences={vi.fn()} />);
    expect(screen.queryByRole("button", { name: /^Timeline sentence/ })).toBeNull();
    expect(screen.queryByRole("button", { name: /^Indicator/ })).toBeNull();
    expect(screen.getAllByRole("checkbox")).toHaveLength(3);
    expect(lines("subsumption")).toBe(2);
    expect(lines("dependency")).toBe(0);
  });

  it("a relation's checkbox hides and shows its links", async () => {
    const user = userEvent.setup();
    render(<KnowledgeGraphView graph={graph} view="full" onShowSentences={vi.fn()} />);
    const box = screen.getByRole("checkbox", { name: /Indicator to nearest technique/ });
    await user.click(box);
    expect(lines("ioc_ttp")).toBe(0);
    await user.click(box);
    expect(lines("ioc_ttp")).toBe(2);
  });

  it("selecting a node shows its details and vector, and shows its sentences in the report", async () => {
    const user = userEvent.setup();
    const onShow = vi.fn();
    render(<KnowledgeGraphView graph={graph} view="full" onShowSentences={onShow} />);
    await user.click(screen.getByRole("button", { name: /^Indicator evil\.example/ }));
    const panel = screen.getByRole("complementary");
    expect(within(panel).getByText("evil.example")).toBeInTheDocument();
    expect(within(panel).getByText(/768 numbers \(SecureBERT on its context\)/)).toBeInTheDocument();
    await user.click(within(panel).getByRole("button", { name: "Show in report" }));
    expect(onShow).toHaveBeenCalledWith([1]);
  });

  it("says when a node has no vector (stub mode)", async () => {
    const user = userEvent.setup();
    render(<KnowledgeGraphView graph={graph} view="ttp" onShowSentences={vi.fn()} />);
    await user.click(screen.getByRole("button", { name: /^Technique T1566/ }));
    expect(within(screen.getByRole("complementary")).getByText(/stub mode has no model/)).toBeInTheDocument();
  });
});

describe("cards", () => {
  it("count the CSKG's parts and say where the hunting links come from", () => {
    render(<CskgCard graph={graph} onShowSentences={vi.fn()} />);
    expect(screen.getByText(/3 timeline sentences in story order, 4 tactics and techniques and 1 indicators/)).toBeInTheDocument();
    expect(screen.getByText(/come from IOCHunter/)).toBeInTheDocument();
  });

  it("TTP card says so when the model accepted nothing", () => {
    render(<TtpGraphCard graph={{ nodes: graph.nodes.filter((n) => n.kind === "sentence"), edges: [] }} onShowSentences={vi.fn()} />);
    expect(screen.getByText(/accepted no tactic or technique/)).toBeInTheDocument();
  });
});
