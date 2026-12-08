import { DemoShell } from "@/components/DemoShell";
import { D1, D2, D2_GROUPS } from "@/data/facts";
import { Bars, Block, Built, Numbers, PaperVsOurs, PhaseHead, SplitBar, fmt } from "@/features/phases/parts";

export default function DatasetPage() {
  return (
    <DemoShell>
      <PhaseHead title="The case files: two datasets, cleaned and locked">
        The paper trains on two datasets. D1 teaches the model to spot attack techniques in a sentence. D2 teaches it
        which threat group wrote a whole report. We rebuilt both from the raw files and locked them with checksums.
      </PhaseHead>

      <Block title="D1: sentences with ATT&CK labels" note="Each sentence is tagged with the tactics and techniques it describes.">
        <Numbers items={[
          { value: D1.sentences, label: "sentences" },
          { value: D1.tactics, label: "tactics" },
          { value: D1.techniques, label: "techniques" },
        ]} />
        <div className="splits">
          <SplitBar who="ours" parts={[{ label: "train", value: D1.ours.train }, { label: "validation", value: D1.ours.valid }, { label: "test", value: D1.ours.test }]} />
          <SplitBar who="paper" parts={[{ label: "train", value: D1.paper.train }, { label: "test", value: D1.paper.test }]} />
        </div>
      </Block>

      <Block title="D2: reports with the group behind them" note="Reports per threat group. Three groups hold 43% of the reports; the smallest have about 2 test reports each.">
        <Numbers items={[
          { value: D2.reports, label: "reports" },
          { value: D2.groups, label: "threat groups" },
          { value: D2.sentences, label: "timeline sentences" },
        ]} />
        <Bars dense rows={D2_GROUPS.map((g) => ({ label: g.group, value: g.reports }))} caption="Reports per threat group in D2" />
        <div className="splits">
          <SplitBar who="ours" parts={[{ label: "train", value: D2.ours.train }, { label: "validation", value: D2.ours.valid }, { label: "test", value: D2.ours.test }]} />
          <SplitBar who="paper" parts={[{ label: "train", value: D2.paper.train }, { label: "test", value: D2.paper.test }]} />
        </div>
      </Block>

      <Block title="Most reports have no indicators" note="Two thirds of D2 are news-style articles with no domain, URL, IP or hash in them. Their graphs have no indicator part. That is the data, not a bug.">
        <div className="splits">
          <div className="split split-ours">
            <div className="split-bar" role="img" aria-label={`${fmt(D2.withIocs)} reports with indicators, ${fmt(D2.withoutIocs)} without`}>
              <span style={{ flexGrow: D2.withIocs }} /><span className="quiet" style={{ flexGrow: D2.withoutIocs }} />
            </div>
            <div className="split-labels" aria-hidden="true">
              <span style={{ flexGrow: D2.withIocs }}><b className="tabular">{fmt(D2.withIocs)}</b> with indicators</span>
              <span style={{ flexGrow: D2.withoutIocs }}><b className="tabular">{fmt(D2.withoutIocs)}</b> with none</span>
            </div>
          </div>
        </div>
      </Block>

      <Block title="The dataset gate" note={`${D2.gateChecks} checks run on every push. If one fails, the build fails.`}>
        <Built items={[
          "Every dataset file matches its SHA-256 checksum.",
          `D1 has exactly ${fmt(D1.sentences)} rows, ${D1.tactics} tactics and ${D1.techniques} techniques, and every technique appears in both train and test.`,
          "Every D2 report parses, has a unique id, and its group matches its label.",
          "Every group has reports in train, validation and test.",
          "The sentences stored in D2 equal what the live system cuts today, for all 3,285 reports.",
        ]} />
      </Block>

      <PaperVsOurs rows={[
        { what: "D1 sentences", paper: fmt(D1.sentences), ours: fmt(D1.sentences), same: true },
        { what: "D1 split", paper: "11,165 train / 1,241 test", ours: "10,035 train / 1,109 validation / 1,262 test" },
        { what: "D2 reports", paper: "3,338 stated; its own split adds up to 3,351", ours: "3,285 after dropping exact duplicates" },
        { what: "D2 split", paper: "3,015 train / 336 test", ours: "2,660 train / 296 validation / 329 test" },
        { what: "Threat groups", paper: "25, never named", ours: "the 25 largest groups in the raw file" },
        { what: "Timeline", paper: "the order of sentences", ours: "the order of sentences, after our own filters drop headings and fragments" },
      ]} />
    </DemoShell>
  );
}
