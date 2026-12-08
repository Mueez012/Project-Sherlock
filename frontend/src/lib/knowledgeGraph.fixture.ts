import type { HubCskg } from "./knowledgeGraph";

// The hub's CSKG for: S0 phishing (+ Initial Access), S1 the C2 domain, S2 PowerShell (+ Execution)
export const HUB_CSKG: HubCskg = {
  doc_id: "analysis",
  nodes: [
    { id: "S0", type: "SEQ", attrs: { sentence_index: 0 } },
    { id: "S1", type: "SEQ", attrs: { sentence_index: 1 } },
    { id: "S2", type: "SEQ", attrs: { sentence_index: 2 } },
    { id: "TA0001", type: "TTP", attrs: { kind: "tactic", first_sentence: 0, n_sentences: 1, max_score: 0.9 } },
    { id: "TA0002", type: "TTP", attrs: { kind: "tactic", first_sentence: 2, n_sentences: 1, max_score: 0.8 } },
    { id: "T1566", type: "TTP", attrs: { kind: "technique", first_sentence: 0, n_sentences: 1, max_score: 0.95 } },
    { id: "T1059", type: "TTP", attrs: { kind: "technique", first_sentence: 2, n_sentences: 1, max_score: 0.7 } },
    { id: "IOC:domain:evil.example", type: "IOC", attrs: { ioc_type: "domain", value: "evil.example", n_sentences: 1, first_sentence: 1 } },
  ],
  edges: [
    { src: "S0", dst: "S1", rel: "temporal" },
    { src: "S1", dst: "S2", rel: "temporal" },
    { src: "S0", dst: "TA0001", rel: "dependency" },
    { src: "S0", dst: "T1566", rel: "dependency" },
    { src: "S2", dst: "TA0002", rel: "dependency" },
    { src: "S2", dst: "T1059", rel: "dependency" },
    { src: "S1", dst: "IOC:domain:evil.example", rel: "dependency" },
    { src: "TA0001", dst: "T1566", rel: "subsumption" },
    { src: "TA0002", dst: "T1059", rel: "subsumption" },
    { src: "TA0001", dst: "TA0002", rel: "tactic_order" },
    { src: "T1566", dst: "T1059", rel: "technique_order" },
    { src: "IOC:domain:evil.example", dst: "T1566", rel: "ioc_ttp" },
    { src: "IOC:domain:evil.example", dst: "T1059", rel: "ioc_ttp" },
  ],
  vectors: { S0: [0.5, 0.25, 0.125, 1, 2], "IOC:domain:evil.example": Array.from({ length: 768 }, () => 0.01) },
};
export const SENTENCES = ["A phishing email arrived.", "It called evil.example.", "PowerShell ran."];
