// The guided flow: one screen per phase, in the order the panel sees them.
export interface Phase { href: string; label: string; ready: boolean }

export const PHASES: readonly Phase[] = [
  { href: "/", label: "Overview", ready: true },
  { href: "/dataset", label: "Dataset", ready: false },
  { href: "/ioc-hunter", label: "IOC Hunter", ready: false },
  { href: "/ttp", label: "TTP Extractor", ready: false },
  { href: "/hub", label: "Hub", ready: false },
  { href: "/cskg", label: "CSKG", ready: false },
  { href: "/attribution", label: "Attribution", ready: false },
  { href: "/demo", label: "Live demo", ready: true },
];
