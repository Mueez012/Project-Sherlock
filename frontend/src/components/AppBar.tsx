import Link from "next/link";
import type { ReactNode } from "react";

import { ThemeToggle } from "@/components/ThemeToggle";

/** The product's top bar: the name, whatever the screen puts in the middle, and the theme switch. */
export function AppBar({ children }: { children?: ReactNode }) {
  return (
    <header className="app-bar">
      <Link className="wordmark" href="/" aria-label="Sherlock, start">
        <svg viewBox="0 0 20 20" aria-hidden="true"><path d="M5 5 15 9 7 16" /><circle cx="5" cy="5" r="3" /><circle cx="15" cy="9" r="3" /><circle cx="7" cy="16" r="2.4" /></svg>
        Sherlock
      </Link>
      <div className="app-bar-mid">{children}</div>
      <ThemeToggle />
    </header>
  );
}
