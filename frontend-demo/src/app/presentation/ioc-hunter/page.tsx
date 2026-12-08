import { DemoShell } from "@/components/DemoShell";
import { D2, IOC, IOC_TYPES } from "@/data/facts";
import { Bars, Block, Built, Flow, Numbers, PaperVsOurs, PhaseHead, Problems, fmt } from "@/features/phases/parts";

export default function IocHunterPage() {
  return (
    <DemoShell>
      <PhaseHead title="Finding the traces: IOC Hunter">
        Indicators are the footprints a burglar leaves. IOCFinder pulls them out of the report: domains, URLs, IP addresses and file hashes. Then Algorithm 1
        looks each one up online. A lookup result is kept only when it leads back to another indicator of the same
        report, so the graph grows only with infrastructure that is truly connected.
      </PhaseHead>

      <Block title="Algorithm 1, one indicator at a time">
        <Flow label="Algorithm 1" steps={[
          { title: "Pick an indicator", sub: "one not hunted yet", kind: "data" },
          { title: "Score the lookups", sub: "Eq. 1: what worked before, plus exploring" },
          { title: "LLM chooses", sub: "which lookups to run", kind: "model" },
          { title: "Run the lookup", sub: "VirusTotal, RapidDNS, AlienVault OTX" },
          { title: "Line 26", sub: "keep it only if a result is another indicator of this report", kind: "ours" },
        ]} />
        <p className="block-note">Five rounds per indicator. Every kept result becomes a new node with an edge named after the lookup.</p>
      </Block>

      <Block title="What IOCFinder found in D2">
        <Numbers items={[
          { value: IOC.total, label: "indicators", tag: "ours" },
          { value: D2.withIocs, label: "reports with indicators", tag: "ours" },
          { value: D2.connectable, label: "reports that can form a connection", tag: "ours" },
        ]} />
        <Bars rows={IOC_TYPES} caption="Indicators found in D2, by type" />
        <p className="block-note">File hashes cannot connect to anything: no lookup takes a hash and returns a domain or IP we could match.</p>
      </Block>

      <Block title="Results">
        <Numbers items={[
          { value: `${IOC.liveProof.passed} / ${IOC.liveProof.of}`, label: "live proof: RapidDNS lookups that formed the expected connection", tag: "ours" },
          { value: IOC.directRapidDns + IOC.directVirusTotal, label: "connections found in D2 by direct lookups with the paper's rule", tag: "ours" },
          { value: IOC.algorithm1OnD2, label: "connections found in D2 by Algorithm 1 itself" },
        ]} />
        <p className="block-note">
          The {fmt(IOC.directRapidDns + IOC.directVirusTotal)} connections ({IOC.directRapidDns} RapidDNS, {IOC.directVirusTotal} VirusTotal) come
          from running the lookups directly, not from Algorithm 1. The full Algorithm 1 run over D2 never finished:
          on free provider limits one indicator takes about {IOC.minutesPerIoc} minutes.
        </p>
      </Block>

      <Block title="Tests">
        <Numbers items={[
          { value: IOC.testsPassed, label: "offline tests pass", tag: "ours" },
          { value: IOC.testFiles, label: "test files", tag: "ours" },
        ]} />
        <Built items={[
          "Regression tests replay saved provider pages, so a provider changing its site is caught without going online.",
          "A control run: the same report gets 2 edges with its IP sentence, and 0 edges once that sentence is removed.",
          "A time-budget test: when the budget runs out the hunt stops and keeps the graph it has.",
        ]} />
      </Block>

      <Block title="Problems we hit">
        <Problems rows={[
          { problem: "Providers limit free use. VirusTotal allows 4 requests a minute; AlienVault blocked us for 15 minutes after one fast lookup.", fix: "Each provider is paced (10 to 15 s), every result is cached, and a provider that keeps refusing is paused." },
          { problem: "Algorithm 1 is slow by design: 5 rounds per indicator, with an LLM call and several lookups each.", fix: "A cap of 60 lookups and a time budget per report. When time runs out, the graph found so far is returned." },
          { problem: "Shared hosting blows the graph up: one IP returned 99 unrelated domains.", fix: "Private addresses and well-known public sites are not used as a starting point." },
          { problem: "The LLM service rejected our requests, then answered in a format we could not read.", fix: "Two fixes to the selector: a proper client name, and reading JSON out of a wrapped answer." },
          { problem: "Extraction noise: version numbers read as IPs, file names read as domains.", fix: "Still open. They stay in the graph but rarely connect." },
        ]} />
      </Block>

      <PaperVsOurs rows={[
        { what: "Rounds per indicator", paper: "5", ours: "5", same: true },
        { what: "Admission rule (line 26)", paper: "a result must match an unused indicator of the report", ours: "the same rule", same: true },
        { what: "LLM", paper: "DeepSeek-R1-70B, run locally", ours: "openai/gpt-oss-120b, hosted by Groq" },
        { what: "When the LLM is asked", paper: "every round", ours: "once per 8 indicators; its ratings are reused for all 5 rounds" },
        { what: "Score (Eq. 1)", paper: "exploration weight not given", ours: "same formula, weight √2" },
        { what: "Sources", paper: "VirusTotal, RapidDNS, AlienVault OTX", ours: "the same three, plus Hybrid Analysis" },
        { what: "Limits", paper: "none stated", ours: "60 lookups and a time budget per report" },
      ]} />
    </DemoShell>
  );
}
