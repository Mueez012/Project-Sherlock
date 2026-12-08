import { DemoShell } from "@/components/DemoShell";
import { D1, TTP } from "@/data/facts";
import { Block, Built, Flow, Numbers, PairBars, PaperVsOurs, PhaseHead } from "@/features/phases/parts";

export default function TtpPage() {
  return (
    <DemoShell>
      <PhaseHead title="Reading the behaviour: TTP Extractor">
        Footprints look alike; the way a burglar works does not. The extractor reads one sentence and says which ATT&amp;CK tactics and techniques it describes. A sentence
        can carry several labels at once, out of {TTP.labels}.
      </PhaseHead>

      <Block title="How one sentence becomes labels">
        <Flow label="TTP Extractor pipeline" steps={[
          { title: "Sentence", sub: "from the report", kind: "data" },
          { title: "SecureBERT", sub: "a language model trained on security text", kind: "model" },
          { title: "S6 state-space layer", sub: "reads the words in order (Eq. 2)", kind: "model" },
          { title: "Gaussian prototypes", sub: "one per label; how close is the sentence? (Eq. 3-4)", kind: "model" },
          { title: `${TTP.labels} probabilities`, sub: `${D1.tactics} tactics + ${D1.techniques} techniques (Eq. 5)`, kind: "data" },
        ]} />
      </Block>

      <Block title="Results on the D1 test set" note="Micro F1, higher is better. Ours is the score reported for the model we serve; the result file is not on this laptop.">
        <PairBars caption="TTP Extractor micro F1, paper and ours" rows={[
          { label: "Tactics", paper: TTP.paper.tactics, ours: TTP.ours.tactics },
          { label: "Techniques", paper: TTP.paper.techniques, ours: TTP.ours.techniques },
        ]} />
      </Block>

      <Block title="How we trained it">
        <Numbers items={[
          { value: D1.ours.train, label: "training sentences", tag: "ours" },
          { value: D1.ours.test, label: "test sentences", tag: "ours" },
          { value: 2, label: "models that vote together", tag: "ours" },
        ]} />
        <Built items={[
          "SecureBERT is fine-tuned together with the rest of the model.",
          "The loss is focal loss, which pays more attention to rare techniques.",
          "30 epochs with the AdamW optimiser.",
          `A label is accepted at probability ${TTP.thresholds.tactics} for tactics and ${TTP.thresholds.techniques} for techniques.`,
        ]} />
      </Block>

      <Block title="What we improved">
        <Built items={[
          "Retrained on the cleaned D1 with labels matched by ATT&CK id, never by column position.",
          "The model ships as one checked bundle that loads with no internet.",
          "It runs on a CPU, so the whole system works on a laptop.",
        ]} />
        <p className="block-note">Known weakness: on story-like prose the right technique often scores below the 0.6 cut and is dropped. The model has not been measured on real reports.</p>
      </Block>

      <PaperVsOurs rows={[
        { what: "Prototypes and probabilities (Eq. 3-5)", paper: "one Gaussian prototype per label", ours: "the same", same: true },
        { what: "Labels", paper: "14 tactics + 189 techniques", ours: "14 tactics + 189 techniques", same: true },
        { what: "SecureBERT", paper: "as published", ours: "fine-tuned on D1" },
        { what: "State-space layer", paper: "S6 (Eq. 2)", ours: "S6 on a 768 to 48 projection, with extra layers around it" },
        { what: "Training", paper: "Adam, one model", ours: "AdamW, focal loss, 30 epochs, 2 models voting" },
        { what: "D1 split", paper: "11,165 / 1,241", ours: "10,035 / 1,109 / 1,262" },
      ]} />
    </DemoShell>
  );
}
