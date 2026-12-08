"use client";

// What the last Hunter run found for a case, kept for this browser tab so the case's graph can show it after the
// visitor comes back from the Indicators screen.
import { useMemo, useSyncExternalStore } from "react";

import type { HuntDone } from "@/lib/api/hunt";

const EVENT = "sherlock:hunt-saved";
const key = (caseId: string) => `sherlock:hunt:${caseId}`;

export function saveHunt(caseId: string, done: HuntDone | null): void {
  try {
    if (done) sessionStorage.setItem(key(caseId), JSON.stringify(done));
    else sessionStorage.removeItem(key(caseId));
  } catch { /* storage blocked: the case's graph then shows no hunted indicators */ }
  window.dispatchEvent(new Event(EVENT));
}

function subscribe(onChange: () => void): () => void {
  window.addEventListener(EVENT, onChange);
  return () => window.removeEventListener(EVENT, onChange);
}

export function useStoredHunt(caseId: string): HuntDone | null {
  const raw = useSyncExternalStore(subscribe, () => { try { return sessionStorage.getItem(key(caseId)); } catch { return null; } }, () => null);
  return useMemo(() => { try { return raw ? (JSON.parse(raw) as HuntDone) : null; } catch { return null; } }, [raw]);
}
