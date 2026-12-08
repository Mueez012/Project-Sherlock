import { DemoShell } from "@/components/DemoShell";
import { CTA } from "@/data/facts";
import { Block, Flow, PairBars, PaperVsOurs, PhaseHead, Tag } from "@/features/phases/parts";

/** A timeline strip: one square per sentence. kind picks how each square is drawn. */
function Strip({ cells, label }: { cells: ("a" | "b" | "noise" | "gone")[]; label: string }) {
  return (
    <div className="strip" role="img" aria-label={label}>
      {cells.map((c, i) => <span key={i} className={`cell cell-${c}`} />)}
    </div>
  );
}

export default function AttributionPage() {
  const share = CTA.served;
  return (
    <DemoShell>
      <PhaseHead title="Attribution: which group does this graph look like?">
        The model reads a report&apos;s graph and scores each of the 25 threat groups. A graph attention network
        reads the links, MAMBA reads the story in order, and contrastive learning teaches it what makes one
        group&apos;s reports differ from another&apos;s.
      </PhaseHead>

      <Block title="The paper's model">
        <Flow label="Attribution model" steps={[
          { title: "The report's graph", sub: "nodes with vectors, 7 link types", kind: "data" },
          { title: "GAT", sub: "each node listens to its neighbours, with a learned weight per link type (Eq. 9-11)", kind: "model" },
          { title: "MAMBA", sub: "reads the sentence nodes in story order (Eq. 12-14)", kind: "model" },
          { title: "Pooling", sub: "one vector for the whole report", kind: "model" },
          { title: "25 scores", sub: "one per threat group", kind: "data" },
        ]} />
      </Block>

      <Block title="Contrastive learning: same story, different story" note="During training the model sees changed copies of each graph. It must keep the true copies close and push the false ones away.">
        <div className="samples">
          <figure>
            <Strip label="The original timeline of group A" cells={["a", "a", "a", "a", "a", "a", "a", "a"]} />
            <figcaption><b>Original</b>One report by group A.</figcaption>
          </figure>
          <figure>
            <Strip label="Positive sample: the same timeline with noise" cells={["noise", "a", "noise", "a", "a", "noise", "a", "noise"]} />
            <figcaption><b>Positive sample</b>Still group A: random noise on the node vectors, and some links hidden at random.</figcaption>
          </figure>
          <figure>
            <Strip label="Negative sample, TimeCut: part of the timeline removed" cells={["a", "a", "a", "gone", "gone", "gone", "a", "a"]} />
            <figcaption><b>Negative: TimeCut</b>A piece of the story is cut out, so it is no longer the same attack.</figcaption>
          </figure>
          <figure>
            <Strip label="Negative sample, TimeConcat: another group's timeline joined on" cells={["a", "a", "a", "a", "b", "b", "b", "b"]} />
            <figcaption><b>Negative: TimeConcat</b>Part of another group&apos;s story is joined on.</figcaption>
          </figure>
        </div>
        <p className="block-note">Loss = classification loss + λ × contrastive loss.</p>
      </Block>

      <Block title="Settings (paper Table V)" note="Our code uses the same values.">
        <dl className="settings">
          {CTA.tableV.map(([k, v]) => <div key={k}><dt>{k}</dt><dd className="mono">{v}</dd></div>)}
        </dl>
      </Block>

      <Block title="What the website really runs" note="The model behind the live demo is not the paper's model alone. We say so plainly.">
        <div className="split split-ours served">
          <div className="split-bar" role="img" aria-label={`Final score: ${share.graphShare * 100}% from ${share.graphModels} graph models, ${share.wordShare * 100}% from a word classifier`}>
            <span style={{ flexGrow: share.graphShare }} /><span className="quiet" style={{ flexGrow: share.wordShare }} />
          </div>
          <div className="split-labels" aria-hidden="true">
            <span style={{ flexGrow: share.graphShare }}><b>{share.graphShare * 100}%</b> {share.graphModels} graph models (GAT + MAMBA)</span>
            <span style={{ flexGrow: share.wordShare }}><b>{share.wordShare * 100}%</b> a word classifier that reads the report&apos;s words directly</span>
          </div>
        </div>
        <p className="block-note">The served bundle, cta-v3, averages 5 graph models and mixes that with a word classifier. The graph models also read extra node types the paper does not have (victims, software, words). A paper-only model has not been published by us yet.</p>
      </Block>

      <Block title="Results" note={<>F1 on the D2 test set, higher is better. Picking a group at random is right {CTA.randomGuess}% of the time.</>}>
        <PairBars caption="Attribution F1, paper and ours" rows={[
          { label: "Micro F1", paper: CTA.paper.microF1, ours: CTA.ours?.microF1 ?? null },
          { label: "Macro F1", paper: CTA.paper.macroF1, ours: CTA.ours?.macroF1 ?? null },
        ]} />
        <p className="block-note">We have no accuracy numbers of our own. The evaluation code is written; it has not produced results we can show.</p>
        <table className="data-table ablation">
          <caption>What each part adds, from the paper (Table VII) <Tag kind="paper" /></caption>
          <thead><tr><th scope="col">Model</th><th scope="col">Micro F1</th><th scope="col">Macro F1</th></tr></thead>
          <tbody>
            {CTA.ablations.map((a) => <tr key={a.label}><th scope="row">{a.label}</th><td className="tabular">{a.micro.toFixed(2)}</td><td className="tabular">{a.macro.toFixed(2)}</td></tr>)}
          </tbody>
        </table>
      </Block>

      <PaperVsOurs rows={[
        { what: "GAT, MAMBA, pooling (Eq. 9-16)", paper: "as described", ours: "the same, equation by equation", same: true },
        { what: "Table V settings", paper: "size 48, 4 heads, 3 layers, Adam, 1e-4", ours: "the same", same: true },
        { what: "Positive and negative samples", paper: "noise and hidden links; TimeCut and TimeConcat", ours: "the same", same: true },
        { what: "Similarity in the contrastive loss", paper: "as written in Eq. 20", ours: "cosine similarity" },
        { what: "Loss weight λ and temperature τ", paper: "not given", ours: "λ = 0.1, τ = 0.5" },
        { what: "D2 split", paper: "3,015 train / 336 test", ours: "2,660 / 296 / 329" },
        { what: "Model served", paper: "ThreatMAMBA", ours: "cta-v3: 20% graph models, 80% word classifier" },
        { what: "Micro F1 / macro F1", paper: "72.01 / 55.91", ours: "not measured" },
      ]} />
    </DemoShell>
  );
}
