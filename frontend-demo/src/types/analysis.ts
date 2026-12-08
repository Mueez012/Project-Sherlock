// Two kinds of types live here.
//
// 1. What the hub's HTTP API accepts and returns. These come from the hub's OpenAPI schema
//    (`npm run gen:api` regenerates src/lib/api/schema.d.ts); never edit them by hand.
// 2. The result screen's own view model (AnalysisResult and friends). src/lib/adapt.ts turns the
//    hub's answer into it, so the matrix, technique table and report viewer stay simple. The
//    offline sample in src/mocks/analysis-result.json has the same shape.
import type { components } from "@/lib/api/schema";

type Schemas = components["schemas"];

export type AnalyzeRequest = Schemas["AnalyzeRequest"];
export type AnalyzeResponse = Schemas["AnalyzeResponse"];
export type TTPHit = Schemas["TTPHit"];
export type HubIOC = Schemas["IOC"];

export type ConfidenceBand = "high" | "medium" | "low";

export interface SentenceLabel {
  id: string;
  p: number;
  passed: boolean;
}

export interface Sentence {
  index: number;
  text: string;
  char_start: number;
  char_end: number;
  page?: number | null;
  skipped?: string | null;
  labels: SentenceLabel[];
}

export interface Evidence {
  sentence_index: number;
  text: string;
  probability: number;
  char_start: number;
  char_end: number;
  page?: number | null;
}

export interface Technique {
  id: string;
  name: string;
  tactic_ids: string[];
  url: string;
  confidence: number;
  band: ConfidenceBand;
  mean_confidence: number;
  sentence_count: number;
  /** Only known when the service reports it; the hub does not pass thresholds on. */
  threshold?: number | null;
  evidence: Evidence[];
}

export interface Tactic {
  id: string;
  name: string;
  order?: number;
  url?: string;
  confidence: number;
  /** "model" when predicted directly, "implied_by_technique" when a found technique belongs to it. */
  source: string;
  sentence_count: number;
  technique_ids: string[];
  evidence: Evidence[];
}

/** One indicator of compromise with every sentence it appears in. */
export interface Indicator {
  type: string;
  value: string;
  sentence_indices: number[];
  /** Every place it appears (its sentences, table rows or lines); the only location when sentence_indices is empty. */
  context?: string[];
}

export interface DocumentInfo {
  filename?: string | null;
  size_bytes: number;
  pages?: number | null;
  n_sentences: number;
  n_sentences_analyzed: number;
  text: string;
}

export interface ModelInfo {
  name: string;
  version: string;
  threshold_mode: string;
}

export interface Summary {
  n_tactics: number;
  n_techniques: number;
  top_tactic?: string | null;
  confidence_bands: Partial<Record<ConfidenceBand, number>>;
}

/** The CSKG's node kinds: timeline sentences, ATT&CK labels and indicators (paper section III-A). */
export type KnowledgeNodeKind = "sentence" | "tactic" | "technique" | "ioc";

/** One CSKG node, ready to draw. */
export interface KnowledgeNode {
  id: string;
  kind: KnowledgeNodeKind;
  /** Short text drawn under the node: "S4", "T1566", the indicator value. */
  label: string;
  /** Long name: the sentence text, the ATT&CK name, the indicator type. */
  title: string;
  /** Timeline sentences it belongs to (a sentence node: itself). */
  sentence_indices: number[];
  /** ATT&CK matrix position of a tactic (1 = Reconnaissance). */
  order?: number;
  /** Highest probability of a TTP node, in the single model used for the graph. */
  score?: number;
  /** Length of its vector: 48 (Eq. 6 / Eq. 4) or 768 (SecureBERT); absent in stub mode. */
  vector_size?: number;
  /** The first numbers of its vector, to show that it exists. */
  vector_head?: number[];
}

/** The six CSKG relations; only temporal (sentence i -> i + 1) is directed. */
export type KnowledgeRelation = "temporal" | "dependency" | "subsumption" | "tactic_order" | "technique_order" | "ioc_ttp" | "ioc_ioc";

export interface KnowledgeEdge {
  src: string;
  dst: string;
  rel: KnowledgeRelation;
}

export interface KnowledgeGraph {
  nodes: KnowledgeNode[];
  edges: KnowledgeEdge[];
}

/** One threat group and the CTA model's probability for it (paper Eq. 17). */
export interface ActorScore {
  actor: string;
  score: number;
}

/** Why the model chose its top group (paper Eq. 21-23). */
export interface AttributionExplanation {
  actor: string;
  /** TTP and IOC nodes, strongest first; contribution = attention to the sentence x that sentence's score. */
  nodes: { id: string; contribution: number; sentence_index: number }[];
  /** Timeline sentences, strongest first: D(s, A) for the top group. */
  sentences: { sentence_index: number; score: number }[];
}

export interface Attribution {
  ranked: ActorScore[];
  model: string;
  explanation?: AttributionExplanation | null;
}

export interface AnalysisResult {
  id: string;
  incident_name: string;
  processing_ms: number;
  timings_ms?: Record<string, number>;
  document: DocumentInfo;
  model: ModelInfo;
  summary: Summary;
  tactics: Tactic[];
  techniques: Technique[];
  sentences: Sentence[];
  indicators?: Indicator[];
  /** The report's CSKG from the hub; absent for results that predate it (the offline sample). */
  knowledge_graph?: KnowledgeGraph | null;
  /** The CTA model's ranking of the 25 D2 threat groups; absent when no trained model is installed. */
  attribution?: Attribution | null;
  warnings: string[];
}

/** Labels for the stage timings some results carry (the offline sample does). */
export const STAGES: readonly { id: string; label: string }[] = [
  { id: "extracting_text", label: "Extracting text" },
  { id: "splitting", label: "Splitting into sentences" },
  { id: "encoding", label: "Encoding sentences" },
  { id: "classifying", label: "Applying thresholds" },
  { id: "aggregating", label: "Building the report" },
];
