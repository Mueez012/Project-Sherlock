"use client";

import type { KnowledgeGraph } from "@/types/analysis";

import { KnowledgeGraphView } from "./KnowledgeGraphView";

interface Props {
  graph: KnowledgeGraph;
  onShowSentences: (indices: number[]) => void;
}

/** The TTP part's own graph: the report's tactics and techniques and how ATT&CK and the text link them. */
export function TtpGraphCard({ graph, onShowSentences }: Props) {
  const ttps = graph.nodes.filter((n) => n.kind === "tactic" || n.kind === "technique");
  return (
    <section className="card kg-card" aria-labelledby="ttp-graph-title">
      <div className="card-head">
        <h2 id="ttp-graph-title">TTP graph</h2>
        <p className="muted">
          The tactics and techniques of this report and how they link: a tactic contains its techniques (ATT&amp;CK v14),
          tactics follow ATT&amp;CK&apos;s order, techniques follow the order the report mentions them. Built with one
          model at probability 0.5, the same rule as the training graphs, so it can differ slightly from the table above.
        </p>
      </div>
      {ttps.length === 0
        ? <p className="muted">The model accepted no tactic or technique in this report.</p>
        : <KnowledgeGraphView graph={graph} view="ttp" onShowSentences={onShowSentences} />}
    </section>
  );
}

/** The whole CSKG (paper Fig. 1, Event Graphs): timeline, TTPs and indicators with all six relations. */
export function CskgCard({ graph, onShowSentences }: Props) {
  const count = (kind: string) => graph.nodes.filter((n) => n.kind === kind).length;
  return (
    <section className="card kg-card" aria-labelledby="cskg-title">
      <div className="card-head">
        <h2 id="cskg-title">Knowledge graph (CSKG)</h2>
        <p className="muted">
          The event graph the attribution model reads: {count("sentence")} timeline sentences in story order,{" "}
          {count("tactic") + count("technique")} tactics and techniques and {count("ioc")} indicators. Each sentence
          links to what it contains; each indicator links to its 3 nearest techniques. Indicator-to-indicator links
          come from IOCHunter: lookups whose results lead back to another indicator of this report.
        </p>
      </div>
      <KnowledgeGraphView graph={graph} view="full" onShowSentences={onShowSentences} />
    </section>
  );
}
