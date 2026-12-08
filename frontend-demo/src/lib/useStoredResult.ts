"use client";

import { useMemo, useSyncExternalStore } from "react";

import { RESULT_KEY, parseResult, readStoredResult, subscribeToResult } from "@/lib/resultStore";
import type { AnalysisResult } from "@/types/analysis";

/** The case kept for this browser tab, or null. Undefined until the page has loaded in the browser. */
export function useStoredResult(): AnalysisResult | null | undefined {
  const raw = useSyncExternalStore(subscribeToResult, readStoredResult, () => undefined);
  return useMemo(() => (raw === undefined ? undefined : parseResult(raw)), [raw]);
}

export function clearResult() {
  try { sessionStorage.removeItem(RESULT_KEY); } catch { /* nothing stored */ }
  // The same event saveResult fires, so every reader of the store sees the empty state.
  window.dispatchEvent(new Event("sherklock:result-saved"));
}
