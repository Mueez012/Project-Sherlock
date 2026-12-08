"use client";

import { WarningCircle } from "@phosphor-icons/react";
import Link from "next/link";
import { useRouter } from "next/navigation";
import { useEffect, useId, useRef, useState, type DragEvent, type FormEvent } from "react";

import { toAnalysisResult } from "@/lib/adapt";
import { ApiError, MAX_TEXT_CHARS, analyze, analyzeFile } from "@/lib/api/client";
import { saveResult } from "@/lib/resultStore";
import { ACCEPT_ATTR, MAX_UPLOAD_MB, formatBytes, validateUpload } from "@/lib/upload";
import { useStoredResult } from "@/lib/useStoredResult";

type Source = "file" | "text";

// What happens to a report, in the order it happens (hub workflow, src/threatmamba/pipeline).
const STEPS = [
  ["Reads every sentence", "and labels it with the ATT&CK techniques it describes."],
  ["Pulls out the indicators", "domains, URLs, IP addresses and file hashes."],
  ["Builds the case graph", "sentences, techniques and indicators, linked."],
  ["Names the likely group", "one of 25 known threat groups, with the evidence."],
] as const;

/** The start screen: put a report on the desk. The blank sheet is the drop zone; the result opens as a case. */
export function NewCase() {
  const ids = useId();
  const router = useRouter();
  const open = useStoredResult();
  const [source, setSource] = useState<Source>("file");
  const [file, setFile] = useState<File | null>(null);
  const [text, setText] = useState("");
  const [dragging, setDragging] = useState(false);
  const [busy, setBusy] = useState(false);
  const [seconds, setSeconds] = useState(0);
  const [error, setError] = useState("");
  const controller = useRef<AbortController | null>(null);

  useEffect(() => () => controller.current?.abort(), []);
  useEffect(() => {
    if (!busy) return;
    const started = Date.now();
    const timer = window.setInterval(() => setSeconds(Math.round((Date.now() - started) / 1000)), 1000);
    return () => window.clearInterval(timer);
  }, [busy]);

  const pick = (picked: File | null) => { setFile(picked); setError(""); };
  const onDrop = (event: DragEvent) => {
    event.preventDefault();
    setDragging(false);
    if (!busy) { setSource("file"); pick(event.dataTransfer.files?.[0] ?? null); }
  };

  const submit = async (event: FormEvent) => {
    event.preventDefault();
    const name = source === "file" ? file?.name ?? "" : "Pasted report";
    let problem = "";
    if (source === "file") problem = validateUpload({ file, incidentName: name || "report" }).file ?? "";
    else if (!text.trim()) problem = "Paste the report text first.";
    else if (text.length > MAX_TEXT_CHARS) problem = "The text is longer than 200,000 characters. Upload it as a file instead.";
    setError(problem);
    if (problem) return;

    setBusy(true);
    setSeconds(0);
    controller.current = new AbortController();
    const started = performance.now();
    try {
      const response = source === "file" && file
        ? await analyzeFile(file, controller.current.signal)
        : await analyze(text, controller.current.signal);
      saveResult(toAnalysisResult({
        text, incidentName: name, response, processingMs: Math.round(performance.now() - started),
        filename: source === "file" ? file?.name : null, sizeBytes: source === "file" ? file?.size : null,
      }));
      router.push("/case");
    } catch (e) {
      if (e instanceof DOMException && e.name === "AbortError") return;
      setError(e instanceof ApiError ? e.message : "The analysis failed. Check that the engine is running, then try again.");
      setBusy(false);
    }
  };

  return (
    <div className="start-grid">
      <form onSubmit={submit} noValidate className={`sheet blank${dragging ? " dragging" : ""}${busy ? " reading" : ""}`}
        onDragOver={(e) => { e.preventDefault(); setDragging(true); }} onDragLeave={() => setDragging(false)} onDrop={onDrop}>
        <h1>Put a threat report on the desk.</h1>
        {busy ? (
          <p className="sheet-busy" aria-live="polite">
            Reading {source === "file" ? file?.name : "the pasted text"}. <span className="tabular">{seconds} s</span>
            <small>The models run on this machine&apos;s processor, so a long report takes a few minutes.</small>
          </p>
        ) : source === "file" ? (
          <div className="sheet-drop">
            <input id={`${ids}-file`} type="file" className="sr-only" accept={ACCEPT_ATTR} onChange={(e) => pick(e.target.files?.[0] ?? null)} />
            <label htmlFor={`${ids}-file`} className="button secondary large">{file ? "Choose another file" : "Choose a file"}</label>
            <p>{file
              ? <><b>{file.name}</b> {formatBytes(file.size)}</>
              : <>or drop it anywhere on this sheet. PDF, DOCX, HTML, Markdown, TXT or STIX 2.1 JSON, up to {MAX_UPLOAD_MB} MB.</>}</p>
          </div>
        ) : (
          <div className="sheet-write">
            <label htmlFor={`${ids}-text`} className="sr-only">Report text</label>
            <textarea id={`${ids}-text`} value={text} placeholder="Paste the report text here." onChange={(e) => setText(e.target.value)} />
          </div>
        )}
        {error && <p className="form-error" role="alert"><WarningCircle aria-hidden="true" weight="fill" /> {error}</p>}
        {!busy && (
          <div className="sheet-actions">
            <button type="submit" className="button primary large">Open the case</button>
            <button type="button" className="link-button" onClick={() => { setSource(source === "file" ? "text" : "file"); setError(""); }}>
              {source === "file" ? "Paste text instead" : "Upload a file instead"}
            </button>
          </div>
        )}
      </form>

      <aside className="start-side">
        <h2>What Sherlock does with it</h2>
        <ol className="start-steps">
          {STEPS.map(([what, detail]) => <li key={what}><b>{what}</b> {detail}</li>)}
        </ol>
        <p className="muted small">Then look the indicators up online yourself, or let the hunter do it and watch every step.</p>
        {open && !busy && (
          <p className="start-open"><Link href="/case">Back to the open case: {open.document.filename ?? "Pasted report"}</Link></p>
        )}
        <Engine />
      </aside>
    </div>
  );
}

interface Health { status: string; services?: Record<string, string> }

/** One line on whether the analysis engine answers: GET /health on the hub, proxied at /hub-health. */
function Engine() {
  const [state, setState] = useState<"asking" | "ready" | "partly" | "down">("asking");
  useEffect(() => {
    let live = true;
    fetch("/hub-health")
      .then((r) => (r.ok ? r.json() : Promise.reject(new Error(String(r.status)))))
      .then((h: Health) => {
        const all = h.status === "ok" && Object.values(h.services ?? {}).every((s) => s === "ok" || s === "stub");
        if (live) setState(all ? "ready" : "partly");
      })
      .catch(() => { if (live) setState("down"); });
    return () => { live = false; };
  }, []);
  const text = { asking: "Checking the engine…", ready: "Engine ready", partly: "Engine running, one service is not answering", down: "Engine not reachable" }[state];
  return <p className={`engine engine-${state}`}><span aria-hidden="true" /> {text}</p>;
}
