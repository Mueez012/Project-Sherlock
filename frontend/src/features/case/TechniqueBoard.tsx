"use client";

import { ATTACK_TACTICS } from "@/lib/attack";
import { BAND_LABEL, percent } from "@/lib/confidence";
import type { Tactic, Technique } from "@/types/analysis";

interface Props {
  tactics: Tactic[];
  techniques: Technique[];
  selected: string | null;
  onSelect: (techniqueId: string) => void;
}

/** The report's techniques, grouped under their ATT&CK tactic in kill-chain order. Tactics with nothing found
 * are named in a line at the end. Picking a technique marks its sentences on the sheet. */
export function TechniqueBoard({ tactics, techniques, selected, onSelect }: Props) {
  const found = new Map(tactics.map((t) => [t.id, t]));
  const rows = ATTACK_TACTICS.map((tactic) => ({ tactic, info: found.get(tactic.id), items: techniques.filter((t) => t.tactic_ids.includes(tactic.id)) }));
  const bare = rows.filter((r) => r.items.length === 0 && r.info);
  const empty = rows.filter((r) => r.items.length === 0 && !r.info);
  return (
    <div className="board">
      <ol className="board-rows">
        {rows.filter((r) => r.items.length > 0).map(({ tactic, info, items }) => (
          <li key={tactic.id} className="board-row">
            <div className="board-tactic">
              <b>{tactic.name}</b>
              <span className="mono-small">{tactic.id}{info ? ` ${percent(info.confidence)}` : ""}</span>
            </div>
            <ul className="board-chips">
              {items.map((t) => (
                <li key={t.id}>
                  <button type="button" className={`tech band-${t.band}${selected === t.id ? " selected" : ""}`} aria-pressed={selected === t.id}
                    onClick={() => onSelect(t.id)}
                    aria-label={`${t.id} ${t.name}, ${BAND_LABEL[t.band]} confidence ${percent(t.confidence)}. Show its sentences.`}>
                    <span className="mono">{t.id}</span> {t.name} <span className="tech-p tabular">{percent(t.confidence)}</span>
                  </button>
                </li>
              ))}
            </ul>
          </li>
        ))}
      </ol>
      {bare.length > 0 && (
        <p className="board-empty small muted">
          Tactic seen, but no technique above the threshold: {bare.map((r) => `${r.tactic.name} ${percent(r.info?.confidence ?? 0)}`).join(", ")}.
        </p>
      )}
      {empty.length > 0 && <p className="board-empty small muted">Nothing found for: {empty.map((r) => r.tactic.name).join(", ")}.</p>}
    </div>
  );
}
