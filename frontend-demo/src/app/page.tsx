import { DemoShell } from "@/components/DemoShell";

export default function OverviewPage() {
  return (
    <DemoShell>
      <section className="lead">
        <h1>From a threat report to the group behind it</h1>
        <p className="lead-text">
          We rebuilt ThreatMAMBA (IEEE TIFS 2026). It reads a cyber threat report, finds the attack techniques and the
          indicators in it, joins them into one graph, and names the most likely threat group.
        </p>
      </section>
    </DemoShell>
  );
}
