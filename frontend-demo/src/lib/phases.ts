// The presentation: one screen per phase, in the order the panel sees them. It lives under /presentation,
// apart from the product (the app at / and /case).
export interface Phase { href: string; label: string; ready: boolean }

export const PHASES: readonly Phase[] = [
  { href: "/presentation", label: "Overview", ready: true },
  { href: "/presentation/dataset", label: "Dataset", ready: true },
  { href: "/presentation/ioc-hunter", label: "IOC Hunter", ready: true },
  { href: "/presentation/ttp", label: "TTP Extractor", ready: true },
  { href: "/presentation/hub", label: "Hub", ready: true },
  { href: "/presentation/cskg", label: "CSKG", ready: true },
  { href: "/presentation/attribution", label: "Attribution", ready: true },
];
