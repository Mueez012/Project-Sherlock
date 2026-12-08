"use client";

import { Graph, WarningCircle } from "@phosphor-icons/react";
import { useState } from "react";

import { Workspace } from "@/features/investigation/Workspace";
import { InvestigationError, createInvestigation, newRequestId, type GraphNode, type Snapshot } from "@/lib/api/investigations";
import { readLink, saveLink } from "@/lib/investigationStore";
import type { AnalysisResult } from "@/types/analysis";

interface Props {
  result: AnalysisResult;
  onShowSentences: (indices: number[]) => void;
}

/**
 * Finder mode: the presenter picks an indicator, picks a lookup and runs it. The graph grows only when a result
 * is another indicator of the same report (paper Algorithm 1, line 26); the workspace shows that reason.
 * Same engine as the main site's investigation: the hub forwards /api/investigations/* to the IOC service.
 */
export function FinderMode({ result, onShowSentences }: Props) {
  const [runId, setRunId] = useState<string | null>(() => readLink(result.id)?.runId ?? null);
  const [initial, setInitial] = useState<Snapshot | null>(null);
  const [creating, setCreating] = useState(false);
  const [error, setError] = useState("");
  const indicators = result.indicators ?? [];

  const start = async () => {
    setCreating(true);
    setError("");
    // Keep the key until the investigation exists: a retry after a lost answer returns the same investigation.
    const key = readLink(result.id)?.creationKey ?? newRequestId();
    saveLink(result.id, { creationKey: key });
    try {
      const source = result.document.filename || result.incident_name || "cti report";
      const snapshot = await createInvestigation(result.document.text, source, key);
      saveLink(result.id, { runId: snapshot.run.id });
      setInitial(snapshot);
      setRunId(snapshot.run.id);
    } catch (e) {
      setError(e instanceof InvestigationError ? e.message : "The lookup workspace could not be started.");
    } finally {
      setCreating(false);
    }
  };

  const showInReport = (node: GraphNode) => {
    const match = indicators.find((i) => i.type === node.type && i.value === node.value);
    onShowSentences(match?.sentence_indices ?? []);
  };

  if (runId) return <Workspace runId={runId} initial={initial} onShowInReport={showInReport} />;
  if (indicators.length === 0) return <p className="empty-note">This report has no indicators to look up.</p>;
  return (
    <div className="investigation-start">
      <button type="button" className="button primary" disabled={creating} onClick={start}>
        <Graph aria-hidden="true" /> {creating ? "Opening…" : `Open the ${indicators.length} indicators for lookup`}
      </button>
      {error && <p className="form-error" role="alert"><WarningCircle aria-hidden="true" weight="fill" /> {error}</p>}
    </div>
  );
}
