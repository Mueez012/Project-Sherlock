// The guided flow: one screen per phase, in the order the panel sees them.
export interface Phase { href: string; label: string; ready: boolean }

export const PHASES: readonly Phase[] = [
  { href: "/", label: "Overview", ready: true },
  { href: "/dataset", label: "Dataset", ready: true },
  { href: "/ioc-hunter", label: "IOC Hunter", ready: true },
  { href: "/ttp", label: "TTP Extractor", ready: true },
  { href: "/hub", label: "Hub", ready: true },
  { href: "/cskg", label: "CSKG", ready: true },
  { href: "/attribution", label: "Attribution", ready: true },
  { href: "/demo", label: "Live demo", ready: true },
];
