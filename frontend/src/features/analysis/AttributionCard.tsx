"use client";

import { TACTIC_INFO, TECHNIQUE } from "@/lib/attack";
import type { Attribution, Sentence } from "@/types/analysis";

interface Props {
  attribution: Attribution;
  sentences: Sentence[];
  onShowSentences: (indices: number[]) => void;
}

const pct = (x: number) => `${(100 * x).toFixed(1)}%`;

/** The paper's explanation nodes (III-B): tactics, techniques and IOCs. Any other node id is not shown. */
export const isPaperNode = (id: string) => id.startsWith("IOC:") || /^T(A)?\d{4}(\.\d{3})?$/.test(id);

/** Readable name of an explanation node: a tactic, technique or IOC. */
export function nodeLabel(id: string): string {
  if (id.startsWith("IOC:")) {
    const [, type, ...rest] = id.split(":");
    return `${type} ${rest.join(":")}`;
  }
  const name = TACTIC_INFO[id]?.name ?? TECHNIQUE[id]?.name;
  return name ? `${id} ${name}` : id;
}

/** The CTA model's answer (paper III-B): which of the 25 known groups the report most resembles, and why. */
export function AttributionCard({ attribution, sentences, onShowSentences }: Props) {
  const [best] = attribution.ranked;
  if (!best) return null;
  const why = attribution.explanation;
  const nodes = (why?.nodes ?? []).filter((n) => isPaperNode(n.id));
  const text =(i: number) => sentences.find((s) => s.index === i)?.text ?? `sentence ${i + 1}`;
  return (
    <section className="card" aria-labelledby="attribution-title">
      <div className="card-head">
        <h2 id="attribution-title">Threat actor attribution</h2>
        <p className="muted">
          The attribution model reads this report&apos;s knowledge graph and scores each of the 25 threat groups it was
          trained on (D2). It can only name one of those 25 groups.
        </p>
      </div>
      <p className="attr-top">
        <span className="muted">Most likely</span> <strong>{best.actor}</strong> <span>{pct(best.score)}</span>
      </p>
      <ol className="attr-list" aria-label="Ranked threat groups">
        {attribution.ranked.slice(0, 5).map((r) => (
          <li key={r.actor} className="attr-row">
            <span>{r.actor}</span>
            <span className="attr-bar" aria-hidden="true"><span style={{ width: pct(r.score) }} /></span>
            <span className="attr-score">{pct(r.score)}</span>
          </li>
        ))}
      </ol>
      {why && (why.sentences.length > 0 || nodes.length > 0) && (
        <div className="attr-why">
          <div>
            <h3>Sentences that point at {why.actor}</h3>
            <ol>
              {why.sentences.slice(0, 5).map((s) => (
                <li key={s.sentence_index}>
                  <button type="button" onClick={() => onShowSentences([s.sentence_index])}>
                    {text(s.sentence_index).slice(0, 110)}{text(s.sentence_index).length > 110 ? "…" : ""}
                  </button>{" "}
                  <span className="muted">({pct(s.score)})</span>
                </li>
              ))}
            </ol>
          </div>
          <div>
            <h3>Graph nodes that count most</h3>
            <ol>
              {nodes.slice(0, 8).map((n) => (
                <li key={n.id}>
                  <button type="button" onClick={() => onShowSentences([n.sentence_index])}>{nodeLabel(n.id)}</button>{" "}
                  <span className="muted">({n.contribution.toFixed(3)})</span>
                </li>
              ))}
            </ol>
          </div>
        </div>
      )}
    </section>
  );
}
