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
// What the recorded run found online. Later rounds match against these too, so they are not that report's own indicators.
const RECORDED_HUNTED = new Set((RECORDING?.events ?? []).flatMap((l) => (l.event.event === "done" ? l.event.hunted.map((h) => h.id) : [])));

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
  const logEnd = useRef<HTMLLIElement>(null);
  const started = useRef(0);
  const replaying = useRef(false);

  useEffect(() => () => { controller.current?.abort(); timers.current.forEach(window.clearTimeout); }, []);
  useEffect(() => {
    if (phase !== "running") return;
    const timer = window.setInterval(() => setElapsed((Date.now() - started.current) / 1000), 500);
    return () => window.clearInterval(timer);
  }, [phase]);
  useEffect(() => { logEnd.current?.scrollIntoView({ block: "nearest" }); }, [lines.length]);

  const take = (event: HuntEvent, at: number) => {
    setLines((all) => [...all, { at, event }]);
    // A replayed recording is another run, maybe of another report: it never becomes this case's result.
    if (event.event === "done") { setPhase("done"); if (!replaying.current) onHunted(event); }
    if (event.event === "error") { setPhase("failed"); setFailure(event.detail); }
  };

  const begin = (isRecorded: boolean) => {
    timers.current.forEach(window.clearTimeout);
    timers.current = [];
    setLines([]);
    setFailure("");
    setElapsed(0);
    setRecorded(isRecorded);
    replaying.current = isRecorded;
    setPhase("running");
    if (!isRecorded) onHunted(null);   // a replay leaves the case's own hunt result alone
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
  // The picture beside the log. It starts as the report's own indicators and grows while the hunt runs: each admitted
  // step adds the results the stream names (at most 6 per step). When the hunt ends, the exact final graph replaces it.
  const { graph, fresh } = useMemo((): { graph: Graph; fresh: Set<string> } => {
    const steps = lines.map((l) => l.event).filter((e): e is HuntStep => e.event === "step");
    const used = new Set(steps.map((e) => e.ioc).filter(Boolean));
    const base = { context: [], sources: [], passage_ids: [], evidence_ids: [], lookup_ids: [] };
    // A recording brings its own report: its starting nodes are the indicators that run worked on or matched.
    const start = recorded
      ? [...new Set(steps.flatMap((e) => [e.ioc, ...(e.matched ?? [])]).filter((id): id is string => !!id && !RECORDED_HUNTED.has(id)))].map((id) => ({ id, type: id.split(":")[1] ?? "", value: value(id) }))
      : [...new Map(indicators.map((i) => [iocId(i), i])).entries()].map(([id, i]) => ({ id, type: i.type, value: i.value }));
    const own = start.map((n) => ({ ...base, ...n, origin: "report" as const, used: used.has(n.id) }));
    const known = new Set(own.map((n) => n.id));
    const edge = (src: string, dst: string, rel: string) => (
      { id: `${src}|${dst}|${rel}`, left: src, right: dst, method_id: rel, ontology_label: rel, evidence_ids: [], lookup_ids: [] });
    if (done) {
      const hunted = done.hunted.map((h) => ({ ...base, id: h.id, type: h.type, value: h.value, origin: "lookup" as const, used: used.has(h.id) }));
      const edges = done.edges.map((e) => edge(e.src, e.dst, e.rel));
      return { graph: { nodes: [...own, ...hunted], edges } as Graph, fresh: new Set([...hunted.map((h) => h.id), ...edges.map((e) => e.id)]) };
    }
    const admitted = steps.filter((e) => e.admitted && e.ioc);
    const grown = new Map<string, Omit<(typeof own)[number], "origin"> & { origin: "lookup" }>();
    const edges = new Map<string, ReturnType<typeof edge>>();
    for (const step of admitted) {
      for (const id of step.found ?? []) {
        if (!known.has(id) && !grown.has(id)) grown.set(id, { ...base, id, type: id.split(":")[1] ?? "", value: value(id), origin: "lookup" as const, used: false });
        const e = edge(step.ioc as string, id, step.method ?? "");
        edges.set(e.id, e);
      }
    }
    const last = admitted.at(-1);
    const latest = new Set(last ? (last.found ?? []).flatMap((id) => [id, `${last.ioc}|${id}|${last.method ?? ""}`]) : []);
    return { graph: { nodes: [...own, ...grown.values()], edges: [...edges.values()] } as Graph, fresh: latest };
  }, [done, lines, indicators, recorded]);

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
        <p className="recorded-note">
          Recorded run, not live: a real hunt on “{RECORDING.report}”, saved on {RECORDING.recorded_at.slice(0, 10)} and
          played back 8 times faster. Every line is what the IOC service reported then.
        </p>
      )}
      {failure && <p className="form-error" role="alert"><WarningCircle aria-hidden="true" weight="fill" /> The hunt stopped: {failure}</p>}

      <div className="hunter-body">
        <div className="hunter-graph">
          {done && (
            <p className="hunt-summary">
              <b>{done.hunted.length}</b> new indicator{done.hunted.length === 1 ? "" : "s"} and <b>{done.edges.length}</b> connection{done.edges.length === 1 ? "" : "s"} from{" "}
              <b>{done.lookups}</b> lookup{done.lookups === 1 ? "" : "s"}.{" "}
              {done.stopped ? `Stopped early: ${done.stopped}.` : "Every indicator had its five rounds."}
              {done.edges.length === 0 && " No lookup returned another indicator of this report, so nothing was admitted. That is the rule working, not an error."}
            </p>
          )}
          <GraphView graph={graph} selectedId={null} onSelect={() => undefined} fresh={fresh} />
          {done && !recorded && <button type="button" className="button ghost" onClick={save}><DownloadSimple aria-hidden="true" /> Save this run as JSON</button>}
        </div>

        <div className="hunt-feed" role="log" aria-label="Algorithm 1, step by step">
          <h3>Live log</h3>
          {phase === "idle" && <p className="muted">Nothing has run yet. Every step shows up here the moment it happens: the indicator, the round, the lookup, and whether its result matched another indicator of this report.</p>}
          <ol>
            {steps.map((l, i) => {
              const d = describe(l.event);
              return (
                <li key={i} className={`feed-${d.verdict}`}>
                  <span className="feed-time tabular">{clock(l.at)}</span>
                  <span className={d.verdict === "info" && !d.result ? "feed-what" : "feed-what mono"}>{d.what}</span>
                  {d.verdict !== "info" && <span className={`admit ${d.verdict === "in" ? "yes" : "no"}`}>{d.verdict === "in" ? "Match" : "No match"}</span>}
                  {d.result && <span className="feed-result">{d.result}</span>}
                </li>
              );
            })}
            {phase === "running" && (
              <li ref={logEnd} className="feed-waiting">
                <span className="feed-time tabular">{clock(recorded ? lines.at(-1)?.at ?? 0 : elapsed)}</span>
                <span className="feed-what">{steps.length ? "Working…" : "Starting the hunt…"} Lookups are paced, so a step can take 10 to 15 s.</span>
              </li>
            )}
          </ol>
        </div>
      </div>
    </div>
  );
}
