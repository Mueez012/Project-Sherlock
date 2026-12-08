"use client";

import { ArrowLeft } from "@phosphor-icons/react";
import Link from "next/link";
import { useRouter } from "next/navigation";
import { useEffect, useState } from "react";

import { AppBar } from "@/components/AppBar";
import { saveHunt } from "@/lib/huntStore";
import { useStoredResult } from "@/lib/useStoredResult";
import type { AnalysisResult } from "@/types/analysis";

import { FOCUS_KEY } from "./CaseWorkspace";
import { FinderMode } from "./FinderMode";
import { HunterMode } from "./HunterMode";

type Mode = "finder" | "hunter";

const ABOUT: Record<Mode, string> = {
  finder: "You pick an indicator and a lookup. A result joins the graph only if it is another indicator of this same report (Algorithm 1, line 26).",
  hunter: "Algorithm 1 picks the lookups itself, five rounds per indicator, and applies the same rule. Every step shows as it happens.",
};

/** /case/indicators: the case's indicators as one large graph, looked up online by hand (Finder) or by Algorithm 1 (Hunter). */
export function IndicatorsScreen() {
  const result = useStoredResult();
  const router = useRouter();
  useEffect(() => { if (result === null) router.replace("/"); }, [result, router]);
  if (!result) return <div className="app"><AppBar /></div>;
  return <Indicators key={result.id} result={result} />;
}

function Indicators({ result }: { result: AnalysisResult }) {
  const router = useRouter();
  const [mode, setMode] = useState<Mode>("finder");
  const name = result.document.filename ?? "Pasted report";
  // "Show in report" goes back to the case and marks those sentences on the sheet.
  const showSentences = (indices: number[]) => {
    try { sessionStorage.setItem(FOCUS_KEY, JSON.stringify(indices)); } catch { /* the case then opens without a mark */ }
    router.push("/case");
  };
  return (
    <div className="app">
      <AppBar>
        <Link className="back-link" href="/case"><ArrowLeft aria-hidden="true" /> <span>{name}</span></Link>
      </AppBar>
      <main className="ioc-screen" id="main">
        <div className="ioc-head">
          <div>
            <h1>Indicators</h1>
            <p>{ABOUT[mode]}</p>
          </div>
          <div className="mode-switch" role="radiogroup" aria-label="Lookup mode">
            {(["finder", "hunter"] as const).map((m) => (
              <button key={m} type="button" role="radio" aria-checked={mode === m} className={mode === m ? "active" : ""} onClick={() => setMode(m)}>
                {m === "finder" ? "Finder" : "Hunter"}
                <small>{m === "finder" ? "manual" : "automatic"}</small>
              </button>
            ))}
          </div>
        </div>
        {/* Both stay mounted, so switching modes never loses a graph or a running hunt. */}
        <div hidden={mode !== "finder"}><FinderMode result={result} onShowSentences={showSentences} /></div>
        <div hidden={mode !== "hunter"}><HunterMode result={result} onHunted={(done) => saveHunt(result.id, done)} /></div>
      </main>
    </div>
  );
}
