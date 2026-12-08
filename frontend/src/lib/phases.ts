// The presentation: one screen per phase, in the order of the story (five burglars who leave the same traces).
// It lives under /presentation, apart from the product (the app at / and /case).
export interface Phase { href: string; label: string; ready: boolean }

export const PHASES: readonly Phase[] = [
  { href: "/presentation", label: "The story", ready: true },
  { href: "/presentation/dataset", label: "The case files", ready: true },
  { href: "/presentation/ioc-hunter", label: "Finding the traces", ready: true },
  { href: "/presentation/ttp", label: "Reading the behaviour", ready: true },
  { href: "/presentation/cskg", label: "Connecting everything", ready: true },
  { href: "/presentation/attribution", label: "Naming the burglar", ready: true },
  { href: "/presentation/hub", label: "How it runs", ready: true },
];
