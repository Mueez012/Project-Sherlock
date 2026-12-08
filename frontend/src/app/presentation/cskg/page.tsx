import { DemoShell } from "@/components/DemoShell";
import { CSKG } from "@/data/facts";
import { Block, Numbers, PaperVsOurs, PhaseHead, fmt } from "@/features/phases/parts";
import { EdgeFigure, type EdgeFigureProps } from "@/features/phases/EdgeFigure";

const EDGES: EdgeFigureProps[] = [
  {
    rel: "temporal", title: "Sentence to next sentence", directed: true,
    rule: "The story order of the report. The only link with a direction.",
    nodes: [{ kind: "sentence", x: 50, y: 50, label: "S1" }, { kind: "sentence", x: 150, y: 50, label: "S2" }, { kind: "sentence", x: 250, y: 50, label: "S3" }],
    edges: [{ from: 0, to: 1 }, { from: 1, to: 2 }],
  },
  {
    rel: "dependency", title: "Sentence to what it contains",
    rule: "A sentence links to the techniques and indicators found in it.",
    nodes: [{ kind: "sentence", x: 150, y: 36, label: "S2", up: true }, { kind: "technique", x: 70, y: 82, label: "T1566" }, { kind: "ioc", x: 230, y: 82, label: "evil.example" }],
    edges: [{ from: 0, to: 1 }, { from: 0, to: 2 }],
  },
  {
    rel: "tactic_order", title: "Tactic to tactic",
    rule: "Tactics follow the order of an attack in ATT&CK.",
    nodes: [{ kind: "tactic", x: 50, y: 50, label: "Initial Access" }, { kind: "tactic", x: 150, y: 50, label: "Execution" }, { kind: "tactic", x: 250, y: 50, label: "Persistence" }],
    edges: [{ from: 0, to: 1 }, { from: 1, to: 2 }],
  },
  {
    rel: "subsumption", title: "Tactic to technique",
    rule: "A tactic links to the techniques that belong to it in ATT&CK.",
    nodes: [{ kind: "tactic", x: 150, y: 40, label: "Execution", up: true }, { kind: "technique", x: 80, y: 92, label: "T1059" }, { kind: "technique", x: 220, y: 92, label: "T1053" }],
    edges: [{ from: 0, to: 1 }, { from: 0, to: 2 }],
  },
  {
    rel: "technique_order", title: "Technique to technique",
    rule: "Techniques link in the order the report mentions them.",
    nodes: [{ kind: "technique", x: 50, y: 50, label: "T1566" }, { kind: "technique", x: 150, y: 50, label: "T1059" }, { kind: "technique", x: 250, y: 50, label: "T1053" }],
    edges: [{ from: 0, to: 1 }, { from: 1, to: 2 }],
  },
  {
    rel: "ioc_ttp", title: "Indicator to technique",
    rule: "An indicator links to the 3 techniques mentioned nearest to it.",
    nodes: [{ kind: "ioc", x: 150, y: 86, label: "91.193.18.120" }, { kind: "technique", x: 50, y: 40, label: "T1071", up: true }, { kind: "technique", x: 150, y: 36, label: "T1105", up: true }, { kind: "technique", x: 250, y: 40, label: "T1041", up: true }],
    edges: [{ from: 0, to: 1 }, { from: 0, to: 2 }, { from: 0, to: 3 }],
  },
  {
    rel: "ioc_ioc", title: "Indicator to indicator",
    rule: "Found by IOC Hunter: a lookup on one indicator returned the other.",
    nodes: [{ kind: "ioc", x: 80, y: 50, label: "evil.example" }, { kind: "ioc", x: 220, y: 50, label: "91.193.18.120" }],
    edges: [{ from: 0, to: 1 }],
  },
];

export default function CskgPage() {
  return (
    <DemoShell>
      <PhaseHead title="Connecting everything: one graph per report">
        Everything found in a report is joined into one graph, the CSKG. It has three kinds of nodes: the
        sentences in story order, the tactics and techniques, and the indicators. Seven kinds of links connect them.
      </PhaseHead>

      <Block title="The links, one at a time" note="The node values below are examples, not results.">
        <div className="edge-grid">
          {EDGES.map((e) => <EdgeFigure key={e.rel} {...e} />)}
        </div>
      </Block>

      <Block title="Every node carries numbers" note="The attribution model reads vectors, not words.">
        <dl className="vectors">
          <div><dt>Sentence</dt><dd><b className="tabular">48</b> numbers: its technique vectors, weighted by how sure the model is (Eq. 6)</dd></div>
          <div><dt>Tactic or technique</dt><dd><b className="tabular">48</b> numbers from the TTP Extractor (Eq. 4)</dd></div>
          <div><dt>Indicator</dt><dd><b className="tabular">768</b> numbers: SecureBERT reading the text around it</dd></div>
        </dl>
      </Block>

      <Block title="How big the graphs are">
        <Numbers items={[
          { value: CSKG.paper.graphs, label: "graphs", tag: "paper" },
          { value: CSKG.paper.nodes, label: "nodes", tag: "paper" },
          { value: CSKG.paper.edges, label: "edges", tag: "paper" },
          { value: CSKG.ours ? CSKG.ours.nodes : null, label: "our totals over D2" },
        ]} />
        <p className="block-note">The paper averages {CSKG.paper.nodesPerGraph} nodes and {CSKG.paper.edgesPerGraph} edges per graph. We build the graph for every report the system analyses, but we never counted our totals over all of D2.</p>
      </Block>

      <PaperVsOurs rows={[
        { what: "Sentence chain", paper: "sentences in order, vector from Eq. 6", ours: "the same", same: true },
        { what: "Indicator vector", paper: "SecureBERT on its context, averaged", ours: "the same", same: true },
        { what: "TTP nodes", paper: "the figure suggests one per sentence", ours: "one per label per report" },
        { what: "TTP node vector", paper: "Eq. 4", ours: "the mean of Eq. 4 over the sentences that have the label" },
        { what: "Indicator to technique", paper: "the 3 nearest TTP tags", ours: "the 3 nearest techniques, by sentence distance" },
        { what: "Indicator to indicator label", paper: "the name of the hunting function", ours: "one link type; the function name is kept on the hunted node" },
        { what: "Indicators in tables and lists", paper: "not addressed", ours: "kept as nodes, but with no sentence link" },
        { what: "Totals", paper: `${fmt(CSKG.paper.nodes)} nodes, ${fmt(CSKG.paper.edges)} edges`, ours: "not measured" },
      ]} />
    </DemoShell>
  );
}
