import { ArrowRight } from "@phosphor-icons/react/dist/ssr";
import Link from "next/link";

import { DemoShell } from "@/components/DemoShell";
import { Story } from "@/components/Story";
import { D1, D2 } from "@/data/facts";
import { fmt } from "@/features/phases/parts";

const STAGES: { href: string; name: string; does: string }[] = [
  { href: "/presentation/dataset", name: "The case files", does: `${fmt(D1.sentences)} labelled sentences and ${fmt(D2.reports)} reports from ${D2.groups} threat groups.` },
  { href: "/presentation/ioc-hunter", name: "Finding the traces", does: "IOC Hunter finds domains, URLs, IPs and hashes, then hunts online for connected infrastructure." },
  { href: "/presentation/ttp", name: "Reading the behaviour", does: "The TTP Extractor labels every sentence with the ATT&CK tactics and techniques it describes." },
  { href: "/presentation/cskg", name: "Connecting everything", does: "The CSKG: one graph per report, with sentences, techniques and indicators linked." },
  { href: "/presentation/attribution", name: "Naming the burglar", does: "The attribution model reads the graph and scores each of the 25 threat groups." },
  { href: "/presentation/hub", name: "How it runs", does: "The hub reads the report, calls both services and joins their answers." },
];

export default function OverviewPage() {
  return (
    <DemoShell>
      <section className="lead lead-story">
        <div>
          <h1>Five burglars, the same footprints</h1>
          <p className="lead-text">
            They use the same tools and leave the same traces, so the traces alone can&apos;t tell them apart. ThreatMAMBA
            (IEEE TIFS 2026) tells them apart by how they act, in what order, and how their traces connect. We rebuilt it.
          </p>
          <p><Link className="button primary" href="/presentation/dataset">Start with the case files <ArrowRight aria-hidden="true" weight="bold" /></Link></p>
        </div>
        <Story />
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
