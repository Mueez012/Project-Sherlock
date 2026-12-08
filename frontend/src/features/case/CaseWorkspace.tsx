"use client";

import { ArrowsInSimple, ArrowsOutSimple, Graph, WarningCircle } from "@phosphor-icons/react";
import Link from "next/link";
import { useRouter } from "next/navigation";
import { useEffect, useMemo, useState } from "react";

import { AppBar } from "@/components/AppBar";
import { AttributionCard } from "@/features/analysis/AttributionCard";
import { ReportViewer } from "@/features/analysis/ReportViewer";
import { TechniqueTable } from "@/features/analysis/TechniqueTable";
import { CskgCard } from "@/features/knowledge-graph/KnowledgeGraphCards";
import { IndicatorList } from "@/features/analysis/IndicatorList";
import { useStoredHunt } from "@/lib/huntStore";
import { clearResult, useStoredResult } from "@/lib/useStoredResult";
import type { AnalysisResult, Attribution, KnowledgeGraph } from "@/types/analysis";

import { TechniqueBoard } from "./TechniqueBoard";

export const FOCUS_KEY = "sherlock:show-sentences";
type Tab = "techniques" | "indicators" | "graph" | "attribution";
const pct = (x: number) => `${(100 * x).toFixed(1)}%`;

/** /case: the open case, or the way back to the start when this tab holds none. */
export function CaseScreen() {
  const result = useStoredResult();
  const router = useRouter();
  useEffect(() => { if (result === null) router.replace("/"); }, [result, router]);
  if (!result) {
    return (
      <div className="app">
        <AppBar />
        <main className="start" id="main">{result === null && <p>No case is open. <Link href="/">Put a report on the desk.</Link></p>}</main>
      </div>
    );
  }
  return <Case key={result.id} result={result} />;
}

/** The answer first: the group the attribution model ranks highest, and the next four. */
function Verdict({ attribution, onOpen }: { attribution: Attribution | null | undefined; onOpen: () => void }) {
  const [best, ...rest] = attribution?.ranked ?? [];
  if (!best) {
    return <div className="verdict none"><p>No attribution for this report. The attribution model did not return a ranking.</p></div>;
  }
  return (
    <div className="verdict">
      <p className="verdict-main">
        <span>Most likely behind this report</span>
        <button type="button" onClick={onOpen} aria-label={`${best.actor}, ${pct(best.score)}. Open the attribution.`}>
          <strong>{best.actor}</strong><em className="tabular">{pct(best.score)}</em>
        </button>
      </p>
      {rest.length > 0 && (
        <ol className="verdict-rest" start={2} aria-label="The next most likely groups">
          {rest.slice(0, 4).map((r) => <li key={r.actor}><span>{r.actor}</span> <span className="tabular">{pct(r.score)}</span></li>)}
        </ol>
      )}
    </div>
  );
}

/** The sentences the Indicators screen asked to show (IndicatorsScreen saves them before it navigates here), or null. */
function askedSentences(): number[] | null {
  try {
    const picked = JSON.parse(sessionStorage.getItem(FOCUS_KEY) ?? "null") as unknown;
    return Array.isArray(picked) && picked.length > 0 ? picked.map(Number) : null;
  } catch { return null; }
}

function Case({ result }: { result: AnalysisResult }) {
  const router = useRouter();
  const [tab, setTabState] = useState<Tab>("techniques");
  const [graphSeen, setGraphSeen] = useState(false);     // the graph is laid out the first time its tab is visible
  const setTab = (t: Tab) => { setTabState(t); if (t === "graph") setGraphSeen(true); };
  const [wide, setWide] = useState(false);
  const [technique, setTechnique] = useState<string | null>(null);
  const [sentences, setSentences] = useState<number[] | null>(askedSentences);
  const [nonce, setNonce] = useState(() => (askedSentences() ? 1 : 0));
  const hunt = useStoredHunt(result.id);
  // Coming back from the Indicators screen with "Show in report": the sentences to mark wait in this tab's storage.
  // They are read once into the first state above, then cleared.
  useEffect(() => { try { sessionStorage.removeItem(FOCUS_KEY); } catch { /* nothing stored */ } }, []);

  const toSheet = () => {
    setWide(false);
    // Stacked layout (narrow screens): bring the sheet into view. Side by side this does nothing.
    document.getElementById("sheet")?.scrollIntoView({ behavior: "smooth", block: "nearest" });
  };
  const show = (id: string) => { setTechnique(id); setSentences(null); setNonce((n) => n + 1); toSheet(); };
  const showSentences = (indices: number[]) => { setTechnique(null); setSentences(indices); setNonce((n) => n + 1); toSheet(); };

  // The report's graph with what Hunter mode found added to the picture. The hub built the graph (and the
  // attribution) before the hunt, so the hunted indicators have no vector and did not reach the attribution model.
  const graph = useMemo((): KnowledgeGraph | null => {
    const base = result.knowledge_graph ?? null;
    if (!base || !hunt) return base;
    const known = new Set(base.nodes.map((n) => n.id));
    const nodes = hunt.hunted.filter((h) => !known.has(h.id)).map((h) => (
      { id: h.id, kind: "ioc" as const, label: h.value, title: `${h.type}, found by ${h.hunted_by}`, sentence_indices: [] }));
    const all = new Set([...known, ...nodes.map((n) => n.id)]);
    // one line per pair of indicators, whichever lookup or direction found it, and none the graph already has
    const pair = (a: string, b: string) => [a, b].sort().join("|");
    const drawn = new Set(base.edges.filter((e) => e.rel === "ioc_ioc").map((e) => pair(e.src, e.dst)));
    const edges = hunt.edges.filter((e) => all.has(e.src) && all.has(e.dst) && !drawn.has(pair(e.src, e.dst)) && !!drawn.add(pair(e.src, e.dst)))
      .map((e) => ({ src: e.src, dst: e.dst, rel: "ioc_ioc" as const }));
    return { nodes: [...base.nodes, ...nodes], edges: [...base.edges, ...edges] };
  }, [result, hunt]);

  const { document: doc, summary } = result;
  const indicators = result.indicators ?? [];
  const tabs: { id: Tab; label: string; count?: number }[] = [
    { id: "techniques", label: "Techniques", count: summary.n_techniques },
    { id: "indicators", label: "Indicators", count: indicators.length },
    { id: "graph", label: "Graph", count: graph?.nodes.length },
    { id: "attribution", label: "Attribution" },
  ];
  const added = hunt ? hunt.hunted.length + hunt.edges.length : 0;

  return (
    <div className="app case">
      <AppBar>
        <h1 className="case-name" title={doc.filename ?? "Pasted report"}>{doc.filename ?? "Pasted report"}</h1>
        <p className="case-facts hide-sm">
          <span><b className="tabular">{doc.n_sentences}</b> sentences</span>
          <span>read in <b className="tabular">{(result.processing_ms / 1000).toFixed(1)} s</b></span>
        </p>
        <button type="button" className="button secondary small" onClick={() => { clearResult(); router.push("/"); }}>New case</button>
      </AppBar>

      <Verdict attribution={result.attribution} onOpen={() => setTab("attribution")} />

      {result.warnings.length > 0 && (
        <ul className="case-warnings" aria-label="Warnings">
          {result.warnings.map((w) => <li key={w}><WarningCircle aria-hidden="true" /> {w}</li>)}
        </ul>
      )}

      <main className={`desk${wide ? " wide" : ""}`} id="main">
        <section className="doc-pane" id="sheet" aria-label="The report" hidden={wide}>
          <div className="sheet">
            <ReportViewer result={result} focusTechnique={technique} focusSentences={sentences} focusNonce={nonce} />
          </div>
        </section>

        <section className="findings" aria-label="Findings">
          <div className="tabs" role="tablist" aria-label="Findings">
            {tabs.map((t) => (
              <button key={t.id} type="button" role="tab" id={`tab-${t.id}`} aria-selected={tab === t.id} aria-controls={`panel-${t.id}`}
                className={tab === t.id ? "active" : ""} onClick={() => setTab(t.id)}>
                {t.label}{t.count !== undefined && <span className="tabular">{t.count}</span>}
              </button>
            ))}
            <button type="button" className="icon-button tabs-wide" onClick={() => setWide((w) => !w)}
              aria-pressed={wide} title={wide ? "Show the report again" : "Use the full width"}>
              {wide ? <ArrowsInSimple aria-hidden="true" /> : <ArrowsOutSimple aria-hidden="true" />}
              <span className="sr-only">{wide ? "Show the report again" : "Use the full width"}</span>
            </button>
          </div>

          {/* Every panel stays mounted, so a running hunt or an open lookup survives a change of tab. */}
          <div className="panel" role="tabpanel" id="panel-techniques" aria-labelledby="tab-techniques" hidden={tab !== "techniques"}>
            <p className="panel-lead">Each sentence is labelled with the ATT&amp;CK tactics and techniques it describes. Pick one to see its sentences marked on the report.</p>
            {result.techniques.length === 0
              ? <p className="empty-note">{doc.n_sentences_analyzed} sentences read, no ATT&amp;CK technique found in them.</p>
              : (
                <>
                  <TechniqueBoard tactics={result.tactics} techniques={result.techniques} selected={technique} onSelect={show} />
                  <details className="fold">
                    <summary>All {result.techniques.length} techniques as a table</summary>
                    <TechniqueTable techniques={result.techniques} selected={technique} onShowInReport={show} />
                  </details>
                </>
              )}
          </div>

          <div className="panel" role="tabpanel" id="panel-indicators" aria-labelledby="tab-indicators" hidden={tab !== "indicators"}>
            <IndicatorList indicators={indicators} />
            {indicators.length > 0 && (
              <div className="ioc-cta">
                <p><b>See how they connect.</b> Look the indicators up online, by hand or with the automatic hunter, and watch the graph grow.</p>
                <Link className="button primary" href="/case/indicators"><Graph aria-hidden="true" /> Open the indicator graph</Link>
              </div>
            )}
          </div>

          <div className="panel" role="tabpanel" id="panel-graph" aria-labelledby="tab-graph" hidden={tab !== "graph"}>
            {added > 0 && hunt && (
              <p className="panel-note">
                Showing {hunt.hunted.length} hunted indicator{hunt.hunted.length === 1 ? "" : "s"} and {hunt.edges.length} indicator-to-indicator
                link{hunt.edges.length === 1 ? "" : "s"} from the last hunter run. The attribution was computed before the hunt and does not use them.
              </p>
            )}
            {graph
              ? graphSeen && <CskgCard graph={graph} onShowSentences={showSentences} />
              : <p className="empty-note">No graph came back for this report.</p>}
          </div>

          <div className="panel" role="tabpanel" id="panel-attribution" aria-labelledby="tab-attribution" hidden={tab !== "attribution"}>
            {result.attribution
              ? <AttributionCard attribution={result.attribution} sentences={result.sentences} onShowSentences={showSentences} />
              : <p className="empty-note">No attribution for this report. The attribution model did not return a ranking.</p>}
          </div>
        </section>
      </main>
    </div>
  );
}
