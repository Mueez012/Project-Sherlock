import { ArrowRight } from "@phosphor-icons/react/dist/ssr";
import Link from "next/link";

import { DemoShell } from "@/components/DemoShell";
import { D1, D2 } from "@/data/facts";
import { fmt } from "@/features/phases/parts";

const STAGES: { href: string; name: string; does: string }[] = [
  { href: "/dataset", name: "Dataset", does: `${fmt(D1.sentences)} labelled sentences and ${fmt(D2.reports)} reports from ${D2.groups} threat groups.` },
  { href: "/ioc-hunter", name: "IOC Hunter", does: "Finds domains, URLs, IPs and hashes, then hunts online for connected infrastructure." },
  { href: "/ttp", name: "TTP Extractor", does: "Labels every sentence with the ATT&CK tactics and techniques it describes." },
  { href: "/hub", name: "Hub", does: "Reads the report, calls both services and joins their answers." },
  { href: "/cskg", name: "CSKG", does: "One graph per report: sentences, techniques and indicators, linked." },
  { href: "/attribution", name: "Attribution", does: "Reads the graph and scores each of the 25 threat groups." },
  { href: "/demo", name: "Live demo", does: "Upload a report and watch every step run on it." },
];

export default function OverviewPage() {
  return (
    <DemoShell>
      <section className="lead">
        <h1>From a threat report to the group behind it</h1>
        <p className="lead-text">
          We rebuilt ThreatMAMBA (IEEE TIFS 2026). It reads a cyber threat report, finds the attack techniques and the
          indicators in it, joins them into one graph, and names the most likely threat group.
        </p>
        <p><Link className="button primary" href="/dataset">Start with the dataset <ArrowRight aria-hidden="true" weight="bold" /></Link></p>
      </section>
      <ol className="stages">
        {STAGES.map((s) => (
          <li key={s.href}>
            <Link href={s.href}>
              <b>{s.name}</b>
              <span>{s.does}</span>
            </Link>
          </li>
        ))}
      </ol>
    </DemoShell>
  );
}
