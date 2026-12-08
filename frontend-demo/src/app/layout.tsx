import "@fontsource-variable/inter";
import "@fontsource-variable/geist-mono";
import type { Metadata } from "next";

import { THEME_INIT_SCRIPT } from "@/components/ThemeToggle";

import "../styles/tokens.css";
import "../styles/base.css";
import "../styles/components.css";
import "../styles/analysis.css";
import "../styles/investigation.css";
import "../styles/knowledge-graph.css";
import "../styles/attribution.css";
import "../styles/demo.css";

export const metadata: Metadata = {
  title: "Project Sherlock: ThreatMAMBA, reproduced",
  description: "A guided demo of our ThreatMAMBA reproduction: dataset, IOC Hunter, TTP Extractor, hub, CSKG, attribution and a live run.",
};

export default function RootLayout({ children }: Readonly<{ children: React.ReactNode }>) {
  return (
    <html lang="en" suppressHydrationWarning>
      <head>
        {/* Sets data-theme before the first paint so a saved theme never flashes. */}
        <script dangerouslySetInnerHTML={{ __html: THEME_INIT_SCRIPT }} />
      </head>
      <body>
        <a className="skip-link" href="#main">Skip to content</a>
        {children}
      </body>
    </html>
  );
}
