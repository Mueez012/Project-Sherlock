import { fireEvent, render, screen } from "@testing-library/react";
import { describe, expect, it, vi } from "vitest";

import { AttributionCard } from "./AttributionCard";

const sentences = [
  { index: 0, text: "The actor sent spear-phishing emails.", char_start: 0, char_end: 37, labels: [] },
  { index: 1, text: "A PowerShell loader fetched the backdoor.", char_start: 38, char_end: 79, labels: [] },
];

describe("AttributionCard", () => {
  it("shows the top group, at most five groups and the evidence", () => {
    const onShow = vi.fn();
    const ranked = ["APT29", "APT28", "FIN7", "TA505", "APT1", "Tick"].map((actor, i) => ({ actor, score: 0.9 - i / 10 }));
    render(
      <AttributionCard
        attribution={{
          ranked, model: "threatmamba-cta",
          explanation: { actor: "APT29", nodes: [{ id: "T1566", contribution: 0.42, sentence_index: 0 }],
            sentences: [{ sentence_index: 1, score: 0.8 }] },
        }}
        sentences={sentences}
        onShowSentences={onShow}
      />,
    );
    expect(screen.getByText("Most likely").parentElement?.querySelector("strong")?.textContent).toBe("APT29");
    expect(screen.getByRole("list", { name: "Ranked threat groups" }).children).toHaveLength(5);
    fireEvent.click(screen.getByRole("button", { name: /^T1566/ }));
    expect(onShow).toHaveBeenCalledWith([0]);
    fireEvent.click(screen.getByRole("button", { name: /PowerShell loader/ }));
    expect(onShow).toHaveBeenCalledWith([1]);
  });

  it("lists only the paper's graph nodes (TTP, IOC)", () => {
    const onShow = vi.fn();
    render(
      <AttributionCard
        attribution={{
          ranked: [{ actor: "Waterbug", score: 0.8 }], model: "threatmamba-cta",
          explanation: { actor: "Waterbug", sentences: [],
            nodes: [{ id: "SW:S0126:ComRAT", contribution: 0.3, sentence_index: 1 }, { id: "VICTIM:Russia", contribution: 0.2, sentence_index: 0 },
              { id: "WORD:comrat", contribution: 0.1, sentence_index: 1 }, { id: "T1105", contribution: 0.05, sentence_index: 1 }] },
        }}
        sentences={sentences}
        onShowSentences={onShow}
      />,
    );
    const card = screen.getByRole("region", { name: "Threat actor attribution" }).textContent ?? "";
    for (const hidden of [/pool/i, /member/i, /classifier/i, /fusion/i, /\[ours\]/i, /model 1/i, /new graph nodes/i, /alone/i]) {
      expect(card).not.toMatch(hidden);
    }
    expect(screen.getByText(/The attribution model reads this report/)).toBeTruthy();
    // only the paper's nodes (TTP, IOC) are listed: software, victim and word nodes are not shown
    for (const hidden of [/software/i, /victim/i, /word “/i, /ComRAT/]) expect(card).not.toMatch(hidden);
    fireEvent.click(screen.getByRole("button", { name: /^T1105/ }));
    expect(onShow).toHaveBeenCalledWith([1]);
  });
});
