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
import "../styles/app.css";

export const metadata: Metadata = {
  title: "Sherlock",
  description: "Reads a cyber threat report: ATT&CK techniques per sentence, indicators, the case graph and the most likely threat group.",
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
