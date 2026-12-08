// Building blocks of a phase screen: the opening, key numbers, "how we built it", "paper vs ours", and plain
// SVG/CSS charts. No chart library: every chart is a few boxes with its values written next to them.
import type { ReactNode } from "react";

const nf = new Intl.NumberFormat("en-US");
export const fmt = (n: number) => nf.format(n);

export function PhaseHead({ title, children }: { title: string; children: ReactNode }) {
  return (
    <section className="lead">
      <h1>{title}</h1>
      <p className="lead-text">{children}</p>
    </section>
  );
}

export function Block({ title, note, children }: { title: string; note?: ReactNode; children: ReactNode }) {
  return (
    <section className="block">
      <h2>{title}</h2>
      {note && <p className="block-note">{note}</p>}
      {children}
    </section>
  );
}

/** Says whose number it is. "none" = we have no such number. */
export function Tag({ kind }: { kind: "paper" | "ours" | "none" }) {
  return <span className={`tag tag-${kind}`}>{kind === "none" ? "not measured" : kind}</span>;
}

export interface NumberItem { value: number | string | null; label: string; tag?: "paper" | "ours" }

export function Numbers({ items }: { items: NumberItem[] }) {
  return (
    <dl className="numbers">
      {items.map((it) => (
        <div key={it.label}>
          <dd className={it.value === null ? "none" : "tabular"}>
            {it.value === null ? "not measured" : typeof it.value === "number" ? fmt(it.value) : it.value}
          </dd>
          <dt>{it.label} {it.tag && <Tag kind={it.tag} />}</dt>
        </div>
      ))}
    </dl>
  );
}

export function Built({ items }: { items: ReactNode[] }) {
  return <ul className="built">{items.map((it, i) => <li key={i}>{it}</li>)}</ul>;
}

export interface CompareRow { what: string; paper: ReactNode; ours: ReactNode; same?: boolean }

/** The small "Paper vs ours" box. Rows marked same are where we match the paper. */
export function PaperVsOurs({ rows }: { rows: CompareRow[] }) {
  return (
    <section className="pvo" aria-labelledby="pvo-title">
      <h2 id="pvo-title">Paper vs ours</h2>
      <div className="table-scroll">
        <table>
          <thead><tr><th scope="col"><span className="sr-only">What</span></th><th scope="col">Paper</th><th scope="col">Ours</th></tr></thead>
          <tbody>
            {rows.map((r) => (
              <tr key={r.what} className={r.same ? "same" : ""}>
                <th scope="row">{r.what}</th>
                <td>{r.paper}</td>
                <td>{r.ours}{r.same && <span className="same-mark"> same</span>}</td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </section>
  );
}

/** Horizontal bars, one series: label, bar, value. The value is always written, so colour carries nothing alone. */
export function Bars({ rows, caption, dense = false }: { rows: readonly { label: string; value: number }[]; caption: string; dense?: boolean }) {
  const max = Math.max(...rows.map((r) => r.value));
  return (
    <table className={`bars${dense ? " dense" : ""}`}>
      <caption className="sr-only">{caption}</caption>
      <tbody>
        {rows.map((r) => (
          <tr key={r.label} title={`${r.label}: ${fmt(r.value)}`}>
            <th scope="row">{r.label}</th>
            <td className="bar-cell"><span className="bar" style={{ width: `${(100 * r.value) / max}%` }} /></td>
            <td className="tabular bar-value">{fmt(r.value)}</td>
          </tr>
        ))}
      </tbody>
    </table>
  );
}

/** One bar cut into named parts (a split), each part labelled with its count. */
export function SplitBar({ who, parts }: { who: "paper" | "ours"; parts: { label: string; value: number }[] }) {
  const total = parts.reduce((s, p) => s + p.value, 0);
  return (
    <div className={`split split-${who}`}>
      <p className="split-who"><Tag kind={who} /> <span className="tabular">{fmt(total)} in total</span></p>
      <div className="split-bar" role="img" aria-label={`${who}: ${parts.map((p) => `${p.label} ${fmt(p.value)}`).join(", ")}`}>
        {parts.map((p) => <span key={p.label} style={{ flexGrow: p.value }} />)}
      </div>
      <div className="split-labels" aria-hidden="true">
        {parts.map((p) => <span key={p.label} style={{ flexGrow: p.value }}><b className="tabular">{fmt(p.value)}</b> {p.label}</span>)}
      </div>
    </div>
  );
}

/** Paper next to ours for the same measure, on one 0-100 scale. ours = null shows "not measured" instead of a bar. */
export function PairBars({ rows, caption }: { rows: { label: string; paper: number; ours: number | null }[]; caption: string }) {
  return (
    <div className="pairs" role="group" aria-label={caption}>
      {rows.map((r) => (
        <div key={r.label} className="pair">
          <p className="pair-label">{r.label}</p>
          <div className="pair-row" title={`paper: ${r.paper}`}>
            <Tag kind="paper" />
            <span className="bar-cell"><span className="bar paper" style={{ width: `${r.paper}%` }} /></span>
            <span className="tabular bar-value">{r.paper.toFixed(2)}</span>
          </div>
          <div className="pair-row" title={r.ours === null ? "ours: not measured" : `ours: ${r.ours}`}>
            <Tag kind="ours" />
            {r.ours === null
              ? <><span className="bar-cell"><span className="bar missing" /></span><span className="bar-value none">not measured</span></>
              : <><span className="bar-cell"><span className="bar" style={{ width: `${r.ours}%` }} /></span><span className="tabular bar-value">{r.ours.toFixed(2)}</span></>}
          </div>
        </div>
      ))}
    </div>
  );
}

/** A left-to-right pipeline: boxes joined by arrows. */
export function Flow({ steps, label }: { steps: { title: string; sub?: string; kind?: "model" | "data" | "ours" }[]; label: string }) {
  return (
    <ol className="flow" aria-label={label}>
      {steps.map((s) => (
        <li key={s.title} className={s.kind ? `flow-${s.kind}` : ""}>
          <b>{s.title}</b>
          {s.sub && <span>{s.sub}</span>}
        </li>
      ))}
    </ol>
  );
}

export function Problems({ rows }: { rows: { problem: string; fix: string }[] }) {
  return (
    <dl className="problems">
      {rows.map((r) => <div key={r.problem}><dt>{r.problem}</dt><dd>{r.fix}</dd></div>)}
    </dl>
  );
}
