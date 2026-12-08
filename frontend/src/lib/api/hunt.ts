// Hunter mode: POST /api/hunt/stream. The hub passes on the IOC service's JSON lines while Algorithm 1 runs:
// start, one "step" per thing the algorithm does, then "done" with the hunted indicators and edges, or "error".
import type { Indicator } from "@/types/analysis";

export const HUNT_STREAM_PATH = "/api/hunt/stream";

export interface HuntStart { event: "start"; iocs: number; max_seconds: number; max_lookups: number }
/** One step. A lookup has method/round/status/outputs/admitted; a skipped indicator has skipped; a failed lookup has
 *  error; an LLM rating call has rating (how many indicators) and model. */
export interface HuntStep {
  event: "step";
  ioc?: string;
  round?: number;
  method?: string;
  status?: string;
  outputs?: number;
  admitted?: boolean;
  cached?: boolean;
  found?: string[];
  matched?: string[];
  skipped?: string;
  error?: string;
  rating?: number;
  model?: string;
}
export interface HuntedNode { id: string; type: string; value: string; context: string[]; hunted_by: string }
export interface HuntEdge { src: string; dst: string; rel: string }
export interface HuntDone { event: "done"; hunted: HuntedNode[]; edges: HuntEdge[]; lookups: number; llm_model: string; stopped: string }
export interface HuntFailure { event: "error"; detail: string }
export type HuntEvent = HuntStart | HuntStep | HuntDone | HuntFailure;

/** A saved run: every event with the second it arrived at. Shown again only under the label "recorded". */
export interface HuntRecording { recorded_at: string; report: string; budget_seconds: number; events: { at: number; event: HuntEvent }[] }

/** The CSKG's id of an indicator (hub: cskg.builder.ioc_id). */
export const iocId = (i: { type: string; value: string }) => `IOC:${i.type}:${i.value}`;

/** Run Algorithm 1 on these indicators and call onEvent for every line as it arrives. Rejects on a failed request. */
export async function streamHunt(indicators: Indicator[], maxSeconds: number, onEvent: (e: HuntEvent) => void, signal?: AbortSignal): Promise<void> {
  const iocs = indicators.map((i) => ({ type: i.type, value: i.value, context: i.context ?? [] }));
  const response = await fetch(HUNT_STREAM_PATH, {
    method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ iocs, max_seconds: maxSeconds }), signal,
  });
  if (!response.ok || !response.body) {
    let detail = `HTTP ${response.status}`;
    try {
      const told: unknown = (await response.json()).detail;
      // FastAPI's 422 detail is a list of problems, each with a msg
      if (Array.isArray(told)) detail = told.map((t) => String((t as { msg?: unknown }).msg ?? JSON.stringify(t))).join("; ");
      else if (told) detail = String(told);
    } catch { /* keep the status */ }
    throw new Error(detail);
  }
  const reader = response.body.getReader();
  const decoder = new TextDecoder();
  let rest = "";
  for (;;) {
    const { done, value } = await reader.read();
    rest += decoder.decode(value, { stream: !done });
    const lines = rest.split("\n");
    rest = lines.pop() ?? "";
    for (const line of lines) if (line.trim()) onEvent(JSON.parse(line) as HuntEvent);
    if (done) break;
  }
  if (rest.trim()) onEvent(JSON.parse(rest) as HuntEvent);
}
