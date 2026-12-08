"use client";

import { ArrowLeft, ArrowRight, Crosshair } from "@phosphor-icons/react";
import Link from "next/link";
import { usePathname } from "next/navigation";
import type { ReactNode } from "react";

import { ThemeToggle } from "@/components/ThemeToggle";
import { PHASES } from "@/lib/phases";

/** The frame of every screen: the name, the progress bar through the phases, and previous / next. */
export function DemoShell({ children, wide = false }: { children: ReactNode; wide?: boolean }) {
  const path = usePathname();
  const at = Math.max(0, PHASES.findIndex((p) => p.href === path));
  const open = PHASES.filter((p) => p.ready);
  const here = open.findIndex((p) => p.href === path);
  const previous = here > 0 ? open[here - 1] : null;
  const next = here >= 0 && here < open.length - 1 ? open[here + 1] : null;
  return (
    <>
      <header className="site-header">
        <div className="site-nav">
          <Link className="brand" href="/" aria-label="Project Sherlock, overview">
            <span className="brand-mark" aria-hidden="true"><Crosshair weight="bold" /></span>
            <span>Project <b>Sherlock</b></span>
          </Link>
          <span className="shell-sub hide-sm">ThreatMAMBA, reproduced</span>
          <div className="nav-actions"><ThemeToggle /></div>
        </div>
        <nav className="phase-bar" aria-label="Phases">
          <ol style={{ ["--done" as string]: PHASES.length > 1 ? at / (PHASES.length - 1) : 0 }}>
            {PHASES.map((p, i) => {
              const state = i === at ? "current" : i < at ? "done" : "todo";
              const body = <><span className="phase-dot" aria-hidden="true">{i + 1}</span><span className="phase-name">{p.label}</span></>;
              return (
                <li key={p.href} className={state}>
                  {p.ready
                    ? <Link href={p.href} aria-current={i === at ? "step" : undefined}>{body}</Link>
                    : <span className="phase-off">{body}</span>}
                </li>
              );
            })}
          </ol>
        </nav>
      </header>
      <main className={`app-main shell-main${wide ? " wide" : ""}`} id="main">
        {children}
        <div className="phase-turn">
          {previous ? <Link className="button secondary" href={previous.href}><ArrowLeft aria-hidden="true" /> {previous.label}</Link> : <span />}
          {next && <Link className="button primary" href={next.href}>{next.label} <ArrowRight aria-hidden="true" weight="bold" /></Link>}
        </div>
      </main>
    </>
  );
}
