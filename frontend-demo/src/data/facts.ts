// Every number the phase screens show, with where it comes from. Nothing here is estimated.
// "CONTEXT n" = SHERLOCK_CONTEXT.md section n (the project's record, state of 8 Dec 2026).
// A value we do not have is null and is shown as "not measured".

/** datasets/d2_model_ready/groups.json (reports per group after duplicates were dropped; sum 3,285). */
export const D2_GROUPS: readonly { group: string; reports: number }[] = [
  { group: "FIN7", reports: 576 }, { group: "Waterbug", reports: 498 }, { group: "SEA", reports: 353 },
  { group: "APT28", reports: 248 }, { group: "Hidden Cobra", reports: 187 }, { group: "Silence", reports: 182 },
  { group: "MageCart", reports: 177 }, { group: "Rocke", reports: 149 }, { group: "TwoForOne", reports: 126 },
  { group: "Patchwork", reports: 123 }, { group: "Tick", reports: 110 }, { group: "Quedagh", reports: 102 },
  { group: "Scarab", reports: 59 }, { group: "MuddyWater", reports: 49 }, { group: "APT29", reports: 45 },
  { group: "Energetic Bear", reports: 39 }, { group: "Nitro", reports: 37 }, { group: "TA505", reports: 36 },
  { group: "APT1", reports: 34 }, { group: "Darkhotel", reports: 32 }, { group: "Winnti Group", reports: 28 },
  { group: "蔓灵花 (Bitter)", reports: 28 }, { group: "Molerats", reports: 24 }, { group: "APT10", reports: 22 },
  { group: "Lamberts", reports: 21 },
];

export const D1 = {
  sentences: 12_406,                              // datasets/d1_proof.txt; paper Table II (CONTEXT 19)
  tactics: 14, techniques: 189,                   // datasets/d1_model_ready/labels.json
  ours: { train: 10_035, valid: 1_109, test: 1_262 },   // datasets/d1_proof.txt step [7]
  paper: { train: 11_165, test: 1_241 },          // paper Table II (CONTEXT 19)
};

export const D2 = {
  reports: 3_285, groups: 25,                     // datasets/d2_model_ready/groups.json
  ours: { train: 2_660, valid: 296, test: 329 },  // line counts of datasets/d2_model_ready/*.jsonl
  paper: { reports: 3_338, train: 3_015, test: 336 },   // paper Table II (CONTEXT 19); 3,015 + 336 = 3,351
  sentences: 124_838,                             // CONTEXT 6.3
  withIocs: 1_092, withoutIocs: 2_193,            // CONTEXT 23.4
  connectable: 713, cannotConnect: 2_572,         // CONTEXT 23.4 (2+ distinct domain/URL/IP in the report, or not)
  gateChecks: 17,                                 // CONTEXT 6.6: the rows of the gate's check table
};

/** IOC occurrences found in D2 by type (CONTEXT 23.4; total 5,834). */
export const IOC_TYPES: readonly { label: string; value: number }[] = [
  { label: "Domains", value: 3_257 }, { label: "URLs", value: 1_254 },
  { label: "File hashes", value: 997 }, { label: "IP addresses", value: 326 },
];

export const IOC = {
  total: 5_834,                                   // CONTEXT 23.4
  queryable: 4_476,                               // CONTEXT 23.4: IOCs in the 713 connectable reports
  testsPassed: 510, testsSkipped: 3,              // CONTEXT 26.6: IOC service suite, offline, 8 Dec
  testFiles: 42,                                  // services/ioc/tests/test_*.py
  liveProof: { passed: 6, of: 6 },                // CONTEXT 23.5 item 4: final boss stage 2, RapidDNS
  directRapidDns: 401, directVirusTotal: 257,     // CONTEXT 0.2: direct lookups with the paper's rule, NOT Algorithm 1
  algorithm1OnD2: null as number | null,          // CONTEXT 26.1: 0 reports finished, so no number exists
  minutesPerIoc: 14,                              // CONTEXT 23.6 item 2: one IOC, 27 lookups, about 14 minutes
};

export const TTP = {
  labels: 203,                                    // 14 tactics + 189 techniques
  paper: { tactics: 88.26, techniques: 81.85 },   // paper, micro F1 (CONTEXT 19)
  // CONTEXT 8: test micro F1 of bundle ttp-v3 at the 0.5 rule, reported by Khalid. No result file is on this machine.
  ours: { tactics: 91.53, techniques: 84.9 },
  thresholds: { tactics: 0.5, techniques: 0.6 },  // CONTEXT 8: the bundle's report_tuned mode
};

export const HUB = { testsPassed: 165 };          // CONTEXT 26.6: hub unit tests, 8 Dec

export const CSKG = {
  paper: { graphs: 3_338, nodes: 177_918, edges: 492_262, nodesPerGraph: 53.3, edgesPerGraph: 147.5 },  // CONTEXT 19
  ours: null as null | { nodes: number; edges: number },   // never counted over D2
};

export const CTA = {
  // paper Table VII (CONTEXT 19)
  paper: { microF1: 72.01, macroF1: 55.91, top1: 72.01, top3: 84.28, top5: 89.22 },
  ablations: [
    { label: "ThreatMAMBA", micro: 72.01, macro: 55.91 },
    { label: "without MAMBA", micro: 67.37, macro: 49.24 },
    { label: "without contrastive learning", micro: 66.92, macro: 47.43 },
    { label: "without IOCHunter", micro: 63.3, macro: 28.65 },
  ],
  ours: null as null | { microF1: number; macroF1: number },   // CONTEXT 26.3: evaluation code exists, no results
  // paper Table V (CONTEXT 19)
  tableV: [
    ["GAT size", "48"], ["GAT heads", "4"], ["GAT layers", "3"], ["MAMBA size", "48"], ["MAMBA heads", "4"],
    ["MAMBA layers", "3"], ["Optimiser", "Adam"], ["Learning rate", "1e-4"], ["Dropout", "0.1"], ["Epochs", "100"],
    ["Validation split", "0.1"],
  ] as const,
  // CONTEXT 26.5: models/cta-v3 pool.json (w_text 0.8, 5 members), services/ttp/cta/serve.py:296-298
  served: { graphShare: 0.2, wordShare: 0.8, graphModels: 5 },
  randomGuess: 4,                                 // 1 of 25 groups, in percent (CONTEXT 19)
};
