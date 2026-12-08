"use client";

import { DownloadSimple, Play, Stop, WarningCircle } from "@phosphor-icons/react";
import { useEffect, useMemo, useRef, useState } from "react";

import recordedRun from "@/data/recorded-hunt.json";
import { GraphView } from "@/features/investigation/GraphView";
import type { Graph } from "@/lib/api/investigations";
import { iocId, streamHunt, type HuntDone, type HuntEvent, type HuntRecording, type HuntStep } from "@/lib/api/hunt";
import type { AnalysisResult } from "@/types/analysis";

interface Props {
  result: AnalysisResult;
  /** Tell the page what the hunt found, so the report's graph below can show it. */
  onHunted: (done: HuntDone | null) => void;
}

// Time budgets offered (seconds). A choice for the demo, not from the paper: Algorithm 1 has no time limit there.
const BUDGETS = [60, 120, 300] as const;
const RECORDING = recordedRun as HuntRecording | null;

/** Plain words for the reasons Algorithm 1 gives when it does not look an indicator up (algorithm1.py). */
const SKIPPED: Record<string, string> = {
  "O - O_used is empty: line 26 cannot pass": "no other indicator is left to match, so nothing could be admitted",
  "no implemented method for this type": "no lookup exists for this type of indicator",
};

type Phase = "idle" | "running" | "done" | "failed";
interface Line { at: number; event: HuntEvent }

const value = (id: string) => id.replace(/^IOC:[^:]+:/, "");
const clock = (s: number) => `${String(Math.floor(s / 60)).padStart(2, "0")}:${String(Math.floor(s % 60)).padStart(2, "0")}`;

/** One log row in plain words: what was tried, what came back, and whether line 26 let it into the graph. */
function describe(step: HuntStep): { what: string; result: string; verdict: "in" | "out" | "info" } {
  if (step.rating !== undefined) {
    return { what: `LLM (${step.model}) rates the lookups for ${step.rating} indicator${step.rating === 1 ? "" : "s"}`, result: "", verdict: "info" };
  }
  const ioc = value(step.ioc ?? "");
  if (step.skipped) return { what: ioc, result: `Skipped: ${SKIPPED[step.skipped] ?? step.skipped}`, verdict: "info" };
  const what = `${ioc} · round ${(step.round ?? 0) + 1} · ${step.method}`;
  if (step.error) return { what, result: `Lookup failed: ${step.error.replaceAll("_", " ")}`, verdict: "out" };
  const found = (step.found ?? []).map(value);
  const more = (step.outputs ?? 0) - found.length;
  const got = step.outputs ? `${step.outputs} result${step.outputs === 1 ? "" : "s"}: ${found.join(", ")}${more > 0 ? ` and ${more} more` : ""}` : "nothing found";
  const again = step.cached ? " (same answer as an earlier round)" : "";
  if (step.admitted) return { what, result: `${got}${again}. Matches ${(step.matched ?? []).map(value).join(", ")}, an indicator of this report`, verdict: "in" };
  return { what, result: `${got}${again}${step.outputs ? ". None is another indicator of this report" : ""}`, verdict: "out" };
}

/**
 * Hunter mode: Algorithm 1 runs on the report's indicators by itself (POST /api/hunt/stream) and reports every step
 * while it works. Nothing here is simulated. A saved run can be shown again, and is then labelled "recorded".
 */
export function HunterMode({ result, onHunted }: Props) {
  const indicators = useMemo(() => result.indicators ?? [], [result]);
  const [budget, setBudget] = useState<number>(120);
  const [phase, setPhase] = useState<Phase>("idle");
  const [lines, setLines] = useState<Line[]>([]);
  const [elapsed, setElapsed] = useState(0);
  const [failure, setFailure] = useState("");
  const [recorded, setRecorded] = useState(false);
  const controller = useRef<AbortController | null>(null);
  const timers = useRef<number[]>([]);
  const logEnd = useRef<HTMLTableRowElement>(null);
  const started = useRef(0);

  useEffect(() => () => { controller.current?.abort(); timers.current.forEach(window.clearTimeout); }, []);
  useEffect(() => {
    if (phase !== "running") return;
    const timer = window.setInterval(() => setElapsed((Date.now() - started.current) / 1000), 500);
    return () => window.clearInterval(timer);
  }, [phase]);
  useEffect(() => { logEnd.current?.scrollIntoView({ block: "nearest" }); }, [lines.length]);

  const take = (event: HuntEvent, at: number) => {
    setLines((all) => [...all, { at, event }]);
    if (event.event === "done") { setPhase("done"); onHunted(event); }
    if (event.event === "error") { setPhase("failed"); setFailure(event.detail); }
  };

  const begin = (isRecorded: boolean) => {
    timers.current.forEach(window.clearTimeout);
    timers.current = [];
    setLines([]);
    setFailure("");
    setElapsed(0);
    setRecorded(isRecorded);
    setPhase("running");
    onHunted(null);
    started.current = Date.now();
  };

  const run = async () => {
    begin(false);
    controller.current = new AbortController();
    try {
      await streamHunt(indicators, budget, (e) => take(e, (Date.now() - started.current) / 1000), controller.current.signal);
      setPhase((p) => (p === "running" ? "failed" : p));   // the stream ended with neither done nor error
    } catch (e) {
      if (e instanceof DOMException && e.name === "AbortError") { setPhase("idle"); return; }
      setPhase("failed");
      setFailure(e instanceof Error ? e.message : "The hunt could not be started.");
    }
  };

  /** Show the saved run again at 8x its real speed. The label on screen says "recorded" the whole time. */
  const replay = () => {
    if (!RECORDING) return;
    begin(true);
    RECORDING.events.forEach(({ at, event }) => {
      timers.current.push(window.setTimeout(() => take(event, at), (at * 1000) / 8));
    });
  };

  const stop = () => { controller.current?.abort(); timers.current.forEach(window.clearTimeout); setPhase("idle"); };

  const done = lines.map((l) => l.event).find((e): e is HuntDone => e.event === "done") ?? null;
  const graph = useMemo((): Graph | null => {
    if (!done) return null;
    const used = new Set(lines.map((l) => (l.event.event === "step" ? l.event.ioc : undefined)).filter(Boolean));
    const base = { context: [], sources: [], passage_ids: [], evidence_ids: [], lookup_ids: [] };
    const own = [...new Map(indicators.map((i) => [iocId(i), i])).entries()].map(([id, i]) => (
      { ...base, id, type: i.type, value: i.value, origin: "report" as const, used: used.has(id) }));
    const hunted = done.hunted.map((h) => ({ ...base, id: h.id, type: h.type, value: h.value, origin: "lookup" as const, used: used.has(h.id) }));
    const edges = done.edges.map((e) => ({ id: `${e.src}|${e.dst}|${e.rel}`, left: e.src, right: e.dst, method_id: e.rel, ontology_label: e.rel, evidence_ids: [], lookup_ids: [] }));
    return { nodes: [...own, ...hunted], edges } as Graph;
  }, [done, lines, indicators]);
  const fresh = useMemo(() => new Set([...(done?.hunted ?? []).map((h) => h.id), ...(graph?.edges ?? []).map((e) => e.id)]), [done, graph]);

  const save = () => {
    const file: HuntRecording = {
      recorded_at: new Date().toISOString(), report: result.document.filename ?? result.incident_name, budget_seconds: budget,
      events: lines.map((l) => ({ at: Math.round(l.at * 10) / 10, event: l.event })),
    };
    const url = URL.createObjectURL(new Blob([JSON.stringify(file, null, 1)], { type: "application/json" }));
    const a = Object.assign(document.createElement("a"), { href: url, download: "recorded-hunt.json" });
    document.body.append(a);
    a.click();
    a.remove();
    window.setTimeout(() => URL.revokeObjectURL(url), 30_000);
  };

  if (indicators.length < 2 && !RECORDING) {
    return <p className="empty-note">Algorithm 1 needs at least two indicators: a lookup result only counts when it is another indicator of the same report.</p>;
  }

  const steps = lines.filter((l): l is { at: number; event: HuntStep } => l.event.event === "step");
  const shownBudget = recorded && RECORDING ? RECORDING.budget_seconds : budget;
  return (
    <div className="hunter">
      <div className="hunter-bar">
        {phase === "running" ? (
          <button type="button" className="button secondary" onClick={stop}><Stop aria-hidden="true" weight="fill" /> Stop watching</button>
        ) : (
          <button type="button" className="button primary" onClick={run} disabled={indicators.length < 2}>
            <Play aria-hidden="true" weight="fill" /> Run Algorithm 1 on {indicators.length} indicators
          </button>
        )}
        <label className="hunter-budget">
          Time budget
          <select value={budget} disabled={phase === "running"} onChange={(e) => setBudget(Number(e.target.value))}>
            {BUDGETS.map((b) => <option key={b} value={b}>{b < 120 ? `${b} s` : `${b / 60} min`}</option>)}
          </select>
        </label>
        {RECORDING && phase !== "running" && (
          <button type="button" className="button ghost" onClick={replay}>Show the recorded run</button>
        )}
        {phase !== "idle" && (
          <p className="hunter-clock" aria-live="off">
            {recorded && <span className="recorded-mark">Recorded</span>}
            <span className="tabular">{clock(phase === "running" && !recorded ? elapsed : lines.at(-1)?.at ?? elapsed)}</span> of {clock(shownBudget)}
          </p>
        )}
      </div>
      {recorded && RECORDING && (
        <p className="notice small">
          Recorded run, not live: a real hunt on “{RECORDING.report}”, saved on {RECORDING.recorded_at.slice(0, 10)} and
          played back 8 times faster. Every line is what the IOC service reported then.
        </p>
      )}
      {failure && <p className="form-error" role="alert"><WarningCircle aria-hidden="true" weight="fill" /> The hunt stopped: {failure}</p>}

      {phase !== "idle" && (
        <div className="hunt-log table-scroll" role="log" aria-label="Algorithm 1, step by step">
          <table className="data-table">
            <thead><tr><th scope="col">Time</th><th scope="col">Indicator, round, lookup</th><th scope="col">Result</th><th scope="col">Graph</th></tr></thead>
            <tbody>
              {steps.map((l, i) => {
                const d = describe(l.event);
                return (
                  <tr key={i} className={`verdict-${d.verdict}`}>
                    <td className="tabular">{clock(l.at)}</td>
                    <td className={d.verdict === "info" && !d.result ? "" : "mono"}>{d.what}</td>
                    <td>{d.result}</td>
                    <td>{d.verdict === "in" ? <span className="admit yes">Admitted</span> : d.verdict === "out" ? <span className="admit no">Not admitted</span> : ""}</td>
                  </tr>
                );
              })}
              {phase === "running" && <tr ref={logEnd} className="waiting"><td className="tabular">{clock(elapsed)}</td><td colSpan={3}>{steps.length ? "Working…" : "Starting the hunt…"} Lookups are paced, so a step can take 10 to 15 s.</td></tr>}
            </tbody>
          </table>
        </div>
      )}

      {done && graph && (
        <div className="hunt-result">
          <p className="hunt-summary">
            <b>{done.hunted.length}</b> new indicator{done.hunted.length === 1 ? "" : "s"} and <b>{done.edges.length}</b> connection{done.edges.length === 1 ? "" : "s"} from{" "}
            <b>{done.lookups}</b> lookup{done.lookups === 1 ? "" : "s"}.{" "}
            {done.stopped ? `Stopped early: ${done.stopped}. This is the graph found so far.` : "Every indicator had its five rounds."}
          </p>
          {done.edges.length === 0 && (
            <p className="muted small">No lookup returned another indicator of this report, so line 26 admitted nothing. That is the rule working, not an error.</p>
          )}
          <GraphView graph={graph} selectedId={null} onSelect={() => undefined} fresh={fresh} />
          {!recorded && <button type="button" className="button ghost" onClick={save}><DownloadSimple aria-hidden="true" /> Save this run as JSON</button>}
        </div>
      )}
    </div>
  );
}
