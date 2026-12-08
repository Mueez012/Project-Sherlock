"use client";

import { useState } from "react";

import { IndicatorList } from "@/features/analysis/IndicatorList";
import type { AnalysisResult } from "@/types/analysis";

import type { HuntDone } from "@/lib/api/hunt";

import { FinderMode } from "./FinderMode";
import { HunterMode } from "./HunterMode";

type Mode = "finder" | "hunter";

interface Props {
  result: AnalysisResult;
  onShowSentences: (indices: number[]) => void;
  onHunted: (done: HuntDone | null) => void;
}

const ABOUT: Record<Mode, string> = {
  finder: "Manual. Pick an indicator, pick a lookup, run it. A result joins the graph only if it is another indicator of this same report (Algorithm 1, line 26).",
  hunter: "Automatic. Algorithm 1 chooses the lookups itself, five rounds per indicator, and applies the same rule. Every step is shown as it happens.",
};

/** The IOC step: what IOCFinder found in the report, then the Finder / Hunter switch for looking them up online. */
export function IocStep({ result, onShowSentences, onHunted }: Props) {
  const [mode, setMode] = useState<Mode>("finder");
  return (
    <>
      <IndicatorList indicators={result.indicators ?? []} />
      <section className="card" aria-labelledby="hunt-title">
        <div className="mode-head">
          <div>
            <h3 id="hunt-title">Look them up online</h3>
            <p className="muted small">{ABOUT[mode]}</p>
          </div>
          <div className="mode-switch" role="radiogroup" aria-label="Lookup mode">
            {(["finder", "hunter"] as const).map((m) => (
              <button key={m} type="button" role="radio" aria-checked={mode === m} className={mode === m ? "active" : ""}
                onClick={() => setMode(m)}>
                {m === "finder" ? "Finder" : "Hunter"}
                <small>{m === "finder" ? "manual" : "automatic"}</small>
              </button>
            ))}
          </div>
        </div>
        {/* Both stay mounted, so switching modes never loses a graph or a running lookup. */}
        <div hidden={mode !== "finder"}><FinderMode result={result} onShowSentences={onShowSentences} /></div>
        <div hidden={mode !== "hunter"}><HunterMode result={result} onHunted={onHunted} /></div>
      </section>
    </>
  );
}
