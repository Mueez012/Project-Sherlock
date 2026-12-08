"use client";

import { ArrowRight, FileText, UploadSimple, WarningCircle } from "@phosphor-icons/react";
import { useEffect, useId, useRef, useState, type DragEvent, type FormEvent } from "react";

import { toAnalysisResult } from "@/lib/adapt";
import { ApiError, MAX_TEXT_CHARS, analyze, analyzeFile } from "@/lib/api/client";
import { saveResult } from "@/lib/resultStore";
import { ACCEPT_ATTR, MAX_UPLOAD_MB, formatBytes, validateUpload } from "@/lib/upload";

type Source = "file" | "text";

/** Upload a report (or paste its text) and send it to the hub. The result is kept for this browser tab. */
export function UploadPanel() {
  const ids = useId();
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
    if (!busy) pick(event.dataTransfer.files?.[0] ?? null);
  };

  const submit = async (event: FormEvent) => {
    event.preventDefault();
    const name = source === "file" ? file?.name ?? "" : "Pasted report";
    let problem = "";
    if (source === "file") problem = validateUpload({ file, incidentName: name || "report" }).file ?? "";
    else if (!text.trim()) problem = "Paste some report text first.";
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
    } catch (e) {
      if (e instanceof DOMException && e.name === "AbortError") return;
      setError(e instanceof ApiError ? e.message : "The analysis failed. Please try again.");
    } finally {
      setBusy(false);
    }
  };

  return (
    <form onSubmit={submit} noValidate className="upload-panel card">
      <div className="segmented" role="tablist" aria-label="Report source">
        {(["file", "text"] as const).map((s) => (
          <button key={s} type="button" role="tab" aria-selected={source === s} disabled={busy}
            className={source === s ? "active" : ""} onClick={() => { setSource(s); setError(""); }}>
            {s === "file" ? "Upload a file" : "Paste text"}
          </button>
        ))}
      </div>

      {source === "file" ? (
        <div className="field">
          <label htmlFor={`${ids}-file`} className={`drop-zone ${dragging ? "dragging" : ""}`}
            onDragOver={(e) => { e.preventDefault(); setDragging(true); }} onDragLeave={() => setDragging(false)} onDrop={onDrop}>
            {file ? <FileText size={32} aria-hidden="true" /> : <UploadSimple size={32} aria-hidden="true" />}
            <span>
              <strong>{file ? file.name : "Drop a threat report here, or choose a file"}</strong>
              <small>{file ? formatBytes(file.size) : `PDF, DOCX, HTML, Markdown, TXT or STIX 2.1 JSON, up to ${MAX_UPLOAD_MB} MB`}</small>
            </span>
          </label>
          <input id={`${ids}-file`} type="file" className="sr-only" accept={ACCEPT_ATTR} disabled={busy}
            onChange={(e) => pick(e.target.files?.[0] ?? null)} />
        </div>
      ) : (
        <div className="field">
          <label htmlFor={`${ids}-text`}>Report text</label>
          <textarea id={`${ids}-text`} rows={8} value={text} disabled={busy}
            placeholder="Paste the report text here." onChange={(e) => setText(e.target.value)} />
        </div>
      )}

      {error && <p className="form-error" role="alert"><WarningCircle aria-hidden="true" weight="fill" /> {error}</p>}
      <div className="upload-go">
        <button type="submit" className="button primary" disabled={busy}>
          {busy ? "Analysing…" : <>Analyse report <ArrowRight aria-hidden="true" weight="bold" /></>}
        </button>
        <p className="small muted" aria-live="polite">
          {busy
            ? `Working for ${seconds} s. The models run on this laptop's CPU, so a long report takes a few minutes.`
            : "Runs the fast path: sentences, TTPs, IOCs, graph and attribution. Hunting online is a separate step below."}
        </p>
      </div>
    </form>
  );
}
