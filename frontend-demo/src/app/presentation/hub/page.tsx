import { DemoShell } from "@/components/DemoShell";
import { HUB } from "@/data/facts";
import { Block, Numbers, PhaseHead } from "@/features/phases/parts";
import { HubStatus } from "@/features/phases/HubStatus";

const STEPS: { who: "hub" | "ttp" | "ioc"; what: string; how: string }[] = [
  { who: "hub", what: "Read the file and cut it into sentences", how: "PDF, DOCX, HTML, Markdown, TXT, STIX" },
  { who: "ttp", what: "Label every sentence", how: "POST /api/v1/predict" },
  { who: "ioc", what: "Find the indicators", how: "POST /v1/extract" },
  { who: "ttp", what: "Give each sentence and label its vector", how: "POST /api/v1/graph" },
  { who: "ioc", what: "Hunt online (optional)", how: "POST /v1/hunt" },
  { who: "ioc", what: "Give each indicator its vector", how: "POST /v1/encode" },
  { who: "hub", what: "Join everything into one graph", how: "the CSKG" },
  { who: "ttp", what: "Name the threat group", how: "POST /api/v1/attribute" },
];

export default function HubPage() {
  return (
    <DemoShell>
      <PhaseHead title="How it runs: one hub, two services">
        The website talks only to the hub. The hub reads the report, calls the TTP service and the IOC service, and
        joins their answers. The services never call each other, so each one can be built and tested alone.
      </PhaseHead>

      <Block title="Architecture">
        <svg className="arch" viewBox="0 0 880 420" role="img" aria-label="Architecture: the browser talks to the website, the website to the hub, and the hub to the TTP service and the IOC service. The IOC service reaches the lookup providers and the LLM.">
          <defs>
            <marker id="arch-arrow" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="7" markerHeight="7" orient="auto-start-reverse">
              <path d="M 0 0 L 10 5 L 0 10 z" className="arch-head" />
            </marker>
          </defs>
          <g className="arch-box"><rect x="340" y="8" width="200" height="56" rx="8" /><text x="440" y="32" className="arch-name">Browser</text><text x="440" y="50" className="arch-sub">the panel&apos;s screen</text></g>
          <g className="arch-box"><rect x="340" y="104" width="200" height="56" rx="8" /><text x="440" y="128" className="arch-name">Website</text><text x="440" y="146" className="arch-sub">Next.js</text></g>
          <g className="arch-box main"><rect x="300" y="200" width="280" height="72" rx="8" /><text x="440" y="230" className="arch-name">Hub</text><text x="440" y="250" className="arch-sub">FastAPI: reads, cuts, builds the graph</text></g>
          <g className="arch-box"><rect x="60" y="328" width="260" height="72" rx="8" /><text x="190" y="358" className="arch-name">TTP service</text><text x="190" y="378" className="arch-sub">TTP Extractor + attribution model</text></g>
          <g className="arch-box"><rect x="560" y="328" width="260" height="72" rx="8" /><text x="690" y="358" className="arch-name">IOC service</text><text x="690" y="378" className="arch-sub">IOCFinder + Algorithm 1</text></g>
          <g className="arch-box out"><rect x="700" y="200" width="170" height="72" rx="8" /><text x="785" y="230" className="arch-name">Internet</text><text x="785" y="250" className="arch-sub">lookup providers, LLM</text></g>
          <g className="arch-line">
            <line x1="440" y1="64" x2="440" y2="102" markerEnd="url(#arch-arrow)" />
            <line x1="440" y1="160" x2="440" y2="198" markerEnd="url(#arch-arrow)" />
            <line x1="360" y1="272" x2="230" y2="326" markerEnd="url(#arch-arrow)" />
            <line x1="520" y1="272" x2="650" y2="326" markerEnd="url(#arch-arrow)" />
            <line x1="740" y1="328" x2="770" y2="274" markerEnd="url(#arch-arrow)" />
          </g>
        </svg>
        <HubStatus />
      </Block>

      <Block title="What happens to one report" note="Top to bottom. The colour says who does the step.">
        <ol className="workflow">
          {STEPS.map((s) => (
            <li key={s.what} className={`by-${s.who}`}>
              <span className="who">{s.who === "hub" ? "Hub" : s.who === "ttp" ? "TTP service" : "IOC service"}</span>
              <b>{s.what}</b>
              <span className="mono how">{s.how}</span>
            </li>
          ))}
        </ol>
      </Block>

      <Block title="Checked on every push">
        <Numbers items={[{ value: HUB.testsPassed, label: "hub tests pass", tag: "ours" }]} />
        <p className="block-note">If a service is down, the hub says which one. It never swaps in a fake answer on its own.</p>
      </Block>
    </DemoShell>
  );
}
