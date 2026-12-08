"use client";

import { ArrowCounterClockwise, WarningCircle } from "@phosphor-icons/react";
import { useMemo, useState, useSyncExternalStore } from "react";

import { AttributionCard } from "@/features/analysis/AttributionCard";
import { ReportViewer } from "@/features/analysis/ReportViewer";
import { TacticMatrix } from "@/features/analysis/TacticMatrix";
import { TechniqueTable } from "@/features/analysis/TechniqueTable";
import { CskgCard } from "@/features/knowledge-graph/KnowledgeGraphCards";
import { RESULT_KEY, parseResult, readStoredResult, subscribeToResult } from "@/lib/resultStore";
import type { HuntDone } from "@/lib/api/hunt";
import type { AnalysisResult, KnowledgeGraph } from "@/types/analysis";

import { IocStep } from "./IocStep";
import { UploadPanel } from "./UploadPanel";

const STEPS = [
  { id: "step-ttp", label: "Sentences and TTPs" },
  { id: "step-ioc", label: "IOCs" },
  { id: "step-cskg", label: "Graph" },
  { id: "step-who", label: "Attribution" },
] as const;

function useStoredResult(): AnalysisResult | null {
  const raw = useSyncExternalStore(subscribeToResult, readStoredResult, () => null);
  return useMemo(() => parseResult(raw), [raw]);
}

function clearResult() {
  try { sessionStorage.removeItem(RESULT_KEY); } catch { /* nothing stored */ }
  // The same event saveResult fires, so every reader of the store sees the empty state.
  window.dispatchEvent(new Event("sherklock:result-saved"));
}

/** The live run: upload a report, then walk down the pipeline's four outputs. */
export function LiveDemo() {
  const result = useStoredResult();
  if (!result) {
    return (
      <>
        <section className="lead">
          <h1>Try it on a real report</h1>
          <p className="lead-text">Upload a threat report. Every step you saw runs on it, live, on this laptop.</p>
        </section>
        <UploadPanel />
      </>
    );
  }
  return <Run key={result.id} result={result} />;
}

function Run({ result }: { result: AnalysisResult }) {
  const [technique, setTechnique] = useState<string | null>(null);
  const [sentences, setSentences] = useState<number[] | null>(null);
  const [nonce, setNonce] = useState(0);
  const show = (id: string) => { setTechnique(id); setSentences(null); setNonce((n) => n + 1); };
  const showSentences = (indices: number[]) => {
    setTechnique(null);
    setSentences(indices);
    setNonce((n) => n + 1);
    document.getElementById("report-view")?.scrollIntoView({ behavior: "smooth", block: "start" });
  };
  const [hunt, setHunt] = useState<HuntDone | null>(null);
  // The report's graph with what Hunter mode found added to the picture. The hub built the graph (and the
  // attribution) before the hunt, so the hunted indicators have no vector and did not reach the attribution model.
  const graph = useMemo((): KnowledgeGraph | null => {
    const base = result.knowledge_graph ?? null;
    if (!base || !hunt) return base;
    const known = new Set(base.nodes.map((n) => n.id));
    const nodes = hunt.hunted.filter((h) => !known.has(h.id)).map((h) => (
      { id: h.id, kind: "ioc" as const, label: h.value, title: `${h.type}, found by ${h.hunted_by}`, sentence_indices: [] }));
    const all = new Set([...known, ...nodes.map((n) => n.id)]);
    const edges = hunt.edges.filter((e) => all.has(e.src) && all.has(e.dst)).map((e) => ({ src: e.src, dst: e.dst, rel: "ioc_ioc" as const }));
    return { nodes: [...base.nodes, ...nodes], edges: [...base.edges, ...edges] };
  }, [result, hunt]);
  const { document: doc, summary } = result;
  const facts: [string, string][] = [
    ["Sentences", String(doc.n_sentences)],
    ["Tactics", String(summary.n_tactics)],
    ["Techniques", String(summary.n_techniques)],
    ["Indicators", String(result.indicators?.length ?? 0)],
    ["Time", `${(result.processing_ms / 1000).toFixed(1)} s`],
  ];

  return (
    <div className="run">
      <div className="run-head">
        <div>
          <h1>{doc.filename ?? "Pasted report"}</h1>
          <dl className="run-facts">
            {facts.map(([k, v]) => <div key={k}><dt>{k}</dt><dd className="tabular">{v}</dd></div>)}
          </dl>
        </div>
        <button type="button" className="button secondary" onClick={clearResult}>
          <ArrowCounterClockwise aria-hidden="true" /> Another report
        </button>
      </div>
      <nav className="run-steps" aria-label="Steps of this run">
        {STEPS.map((s, i) => <a key={s.id} href={`#${s.id}`}><span aria-hidden="true">{i + 1}</span> {s.label}</a>)}
      </nav>
      {result.warnings.length > 0 && (
        <ul className="notice-list" aria-label="Warnings">
          {result.warnings.map((w) => <li key={w}><WarningCircle aria-hidden="true" /> {w}</li>)}
        </ul>
      )}

      <section className="run-step" id="step-ttp" aria-labelledby="step-ttp-title">
        <h2 id="step-ttp-title"><span aria-hidden="true">1</span> Sentences and TTPs</h2>
        <p className="muted">The report is cut into sentences. The TTP Extractor labels each one with ATT&amp;CK tactics and techniques. Pick a technique to see its sentences.</p>
        {result.techniques.length === 0
          ? <p className="empty-note">The model read {doc.n_sentences_analyzed} sentences and found no ATT&amp;CK technique in them.</p>
          : <TacticMatrix tactics={result.tactics} techniques={result.techniques} selected={technique} onSelect={show} />}
        <div id="report-view"><ReportViewer result={result} focusTechnique={technique} focusSentences={sentences} focusNonce={nonce} /></div>
        {result.techniques.length > 0 && (
          <details className="fold">
            <summary>All {result.techniques.length} techniques as a table</summary>
            <TechniqueTable techniques={result.techniques} selected={technique} onShowInReport={show} />
          </details>
        )}
      </section>

      <section className="run-step" id="step-ioc" aria-labelledby="step-ioc-title">
        <h2 id="step-ioc-title"><span aria-hidden="true">2</span> IOCs</h2>
        <p className="muted">IOCFinder pulls the indicators out of the text: domains, URLs, IP addresses and file hashes.</p>
        <IocStep result={result} onShowSentences={showSentences} onHunted={setHunt} />
      </section>

      <section className="run-step" id="step-cskg" aria-labelledby="step-cskg-title">
        <h2 id="step-cskg-title"><span aria-hidden="true">3</span> This report&apos;s graph</h2>
        {hunt && (hunt.hunted.length > 0 || hunt.edges.length > 0) && (
          <p className="notice">
            Now showing {hunt.hunted.length} hunted indicator{hunt.hunted.length === 1 ? "" : "s"} and {hunt.edges.length} indicator-to-indicator
            link{hunt.edges.length === 1 ? "" : "s"} from the Hunter run. The attribution below was computed before the hunt and does not use them.
          </p>
        )}
        {graph
          ? <CskgCard graph={graph} onShowSentences={showSentences} />
          : <p className="empty-note">The hub returned no graph for this report.</p>}
      </section>

      <section className="run-step" id="step-who" aria-labelledby="step-who-title">
        <h2 id="step-who-title"><span aria-hidden="true">4</span> Who is behind it</h2>
        {result.attribution
          ? <AttributionCard attribution={result.attribution} sentences={result.sentences} onShowSentences={showSentences} />
          : <p className="empty-note">No attribution for this run. The attribution model needs the real TTP service and a graph with vectors; in stub mode the hub returns none instead of a made-up answer.</p>}
      </section>
    </div>
  );
}
