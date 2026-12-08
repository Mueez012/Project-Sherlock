"""Build the TTP part of one report's CSKG (paper section III-A): timeline nodes, TTP nodes and their edges.

Plain Python on purpose: it decides the graph's STRUCTURE only. The vectors (Eq. 4 and Eq. 6) come from the TTP
model (services/ttp/ttp_extraction/inference/graph_features.py) and are joined to the nodes by node id.

Nodes
  SEQ  "S<i>"   one per timeline sentence, in report order                         [paper III-A3]
  TTP  "<id>"   one per distinct tactic/technique accepted anywhere in the report  [our choice: paper is silent]
  IOC  "IOC:<type>:<value>"  one per distinct indicator; kept even when it is in no sentence   [paper III-A1]

Edges (relation name -> what the paper says)
  temporal         S_i -> S_i+1, the only directed relation          [paper: "directional temporal"]
  dependency       S_i -- TTP accepted in sentence i                 [paper: "bidirectional dependency"]
  subsumption      tactic -- technique it contains (ATT&CK v14)      [paper III-A1 (1)]
  tactic_order     consecutive tactics of the report in ATT&CK order [paper III-A1 (2)]
  technique_order  consecutive techniques in text order              [paper III-A1 (3)]
  dependency       S_i -- IOC found in sentence i                    [paper III-A]
  ioc_ttp          IOC -- its 3 nearest technique tags               [paper III-A1; "nearest" is our reading]

"Nearest" (paper silent on the distance): number of sentences between the IOC and the technique (same sentence =
0; an IOC in several sentences uses its closest mention); ties go to the higher probability, then the id. Only
techniques count ("technique tags"). Undirected relations are stored once, in the direction shown above
(sentence -> TTP/IOC, tactic -> technique, earlier -> later, IOC -> technique); RELATIONS says which relations are
directed.
  ioc_ioc          IOC -- IOC found by IOCHunter (Algorithm 1)       [paper III-A1, Fig. 3: "relationships among IOCs
                   are undirected"; the paper labels each edge with its hunting function, which is kept on the
                   hunted node as attrs["hunted_by"]; one relation name keeps the hub, website and model in step]
"""

from __future__ import annotations

from collections.abc import Iterable, Mapping, Sequence

from threatmamba.contracts import CSKG, IOC, Edge, IOCEdge, Node, NodeType, TTPHit

TEMPORAL = "temporal"
DEPENDENCY = "dependency"
SUBSUMPTION = "subsumption"
TACTIC_ORDER = "tactic_order"
TECHNIQUE_ORDER = "technique_order"
IOC_TTP = "ioc_ttp"
IOC_IOC = "ioc_ioc"
NEAREST_TTPS = 3  # paper III-A1: "each IOC is associated only with the three nearest TTP tags"

# relation -> directed?  (paper: "directional temporal, bidirectional dependency, and bidirectional contextual")
RELATIONS: dict[str, bool] = {
    TEMPORAL: True,
    DEPENDENCY: False,
    SUBSUMPTION: False,
    TACTIC_ORDER: False,
    TECHNIQUE_ORDER: False,
    IOC_TTP: False,
    IOC_IOC: False,
}

NO_TACTIC = 10_000  # sort key for a technique with no known tactic: after every real tactic


def seq_id(sentence_index: int) -> str:
    return f"S{sentence_index}"


def is_tactic(label_id: str) -> bool:
    return label_id.startswith("TA")


def ioc_id(ioc: IOC) -> str:
    return f"IOC:{ioc.type}:{ioc.value}"


def nearest_techniques(
    sentence_indices: Sequence[int], technique_hits: Sequence[TTPHit], k: int = NEAREST_TTPS
) -> list[str]:
    """The k techniques closest to an indicator, counted in sentences (see the module docstring)."""
    best: dict[str, tuple[int, float]] = {}
    for h in technique_hits:
        distance = min(abs(h.sentence_index - i) for i in sentence_indices)
        current = best.get(h.technique_id)
        if current is None or (distance, -h.score) < (current[0], -current[1]):
            best[h.technique_id] = (distance, h.score)
    return [t for t, _ in sorted(best.items(), key=lambda x: (x[1][0], -x[1][1], x[0]))[:k]]


def build_cskg(
    doc_id: str,
    n_sentences: int,
    hits: Iterable[TTPHit],
    technique_to_tactics: Mapping[str, Sequence[str]],
    tactic_order: Mapping[str, int],
    iocs: Iterable[IOC] = (),
    ioc_edges: Iterable[IOCEdge] = (),
    hunted_by: Mapping[str, str] | None = None,
) -> CSKG:
    """The CSKG of one report from its accepted TTP labels and its indicators.

    hits: every (label, sentence) pair that passed the threshold; score is the model's probability.
    technique_to_tactics: ATT&CK v14 technique id -> its tactic ids.
    tactic_order: ATT&CK tactic id -> position in the matrix (Reconnaissance = 1 ... Impact = 14).
    iocs: the report's indicators; sentence_indices are timeline sentence numbers (empty = in no sentence, e.g.
        an IOC found by IOCHunter).
    ioc_edges: IOCHunter's IOC-IOC edges between node ids of iocs; edges to unknown ids are ignored.
    hunted_by: node id -> hunting method, for IOCs that IOCHunter added.
    """
    if n_sentences < 1:
        raise ValueError("a report needs at least one timeline sentence")
    hits = sorted(hits, key=lambda h: (h.sentence_index, h.technique_id))
    for h in hits:
        if h.sentence_index >= n_sentences:
            raise ValueError(f"{h.technique_id} points at sentence {h.sentence_index}, report has {n_sentences}")
        if is_tactic(h.technique_id) and h.technique_id not in tactic_order:
            raise ValueError(f"unknown tactic {h.technique_id}")

    # ---- TTP nodes: one per distinct label; remember where it is first seen and how strongly
    sentences_of: dict[str, list[int]] = {}
    best_score: dict[str, float] = {}
    for h in hits:
        rows = sentences_of.setdefault(h.technique_id, [])
        if not rows or rows[-1] != h.sentence_index:
            rows.append(h.sentence_index)
        best_score[h.technique_id] = max(best_score.get(h.technique_id, 0.0), h.score)

    nodes = [Node(id=seq_id(i), type=NodeType.SEQ, attrs={"sentence_index": i}) for i in range(n_sentences)]
    for label in sorted(sentences_of, key=lambda x: (not is_tactic(x), x)):
        nodes.append(
            Node(
                id=label,
                type=NodeType.TTP,
                attrs={
                    "kind": "tactic" if is_tactic(label) else "technique",
                    "first_sentence": sentences_of[label][0],
                    "n_sentences": len(sentences_of[label]),
                    "max_score": round(best_score[label], 6),
                },
            )
        )

    edges: list[Edge] = []
    # temporal: the timeline, sentence order = attack order (III-A3)
    edges += [Edge(src=seq_id(i), dst=seq_id(i + 1), rel=TEMPORAL) for i in range(n_sentences - 1)]
    # dependency: each sentence to the TTPs accepted in it
    edges += [Edge(src=seq_id(h.sentence_index), dst=h.technique_id, rel=DEPENDENCY) for h in hits]

    tactics = sorted((x for x in sentences_of if is_tactic(x)), key=lambda t: tactic_order[t])
    techniques = [x for x in sentences_of if not is_tactic(x)]
    present_tactics = set(tactics)

    # (1) subsumption: technique to the tactics it belongs to, only tactics that are nodes of this report
    for tech in sorted(techniques):
        for tac in technique_to_tactics.get(tech, ()):
            if tac in present_tactics:
                edges.append(Edge(src=tac, dst=tech, rel=SUBSUMPTION))

    # (2) tactic order: each tactic of the report to the next one present, in ATT&CK order
    edges += [Edge(src=a, dst=b, rel=TACTIC_ORDER) for a, b in zip(tactics, tactics[1:], strict=False)]

    # (3) technique order: by first sentence; ties inside one sentence by ATT&CK tactic order, then id
    def text_key(tech: str) -> tuple[int, int, str]:
        orders = [tactic_order[t] for t in technique_to_tactics.get(tech, ()) if t in tactic_order]
        return (sentences_of[tech][0], min(orders, default=NO_TACTIC), tech)

    ordered = sorted(techniques, key=text_key)
    edges += [Edge(src=a, dst=b, rel=TECHNIQUE_ORDER) for a, b in zip(ordered, ordered[1:], strict=False)]

    # ---- IOC nodes: one per distinct indicator, its dependency edges and its 3 nearest techniques
    merged: dict[str, list[int]] = {}
    kinds: dict[str, IOC] = {}
    for ioc in iocs:
        key = ioc_id(ioc)
        kinds.setdefault(key, ioc)
        merged[key] = sorted(set(merged.get(key, [])) | set(ioc.sentence_indices))
    technique_hits = [h for h in hits if not is_tactic(h.technique_id)]
    for key in sorted(merged):
        rows = merged[key]
        if rows and rows[-1] >= n_sentences:
            raise ValueError(f"{key} points at sentence {rows[-1]}, report has {n_sentences}")
        nodes.append(
            Node(
                id=key,
                type=NodeType.IOC,
                attrs={
                    "ioc_type": str(kinds[key].type),
                    "value": kinds[key].value,
                    "n_sentences": len(rows),
                    "first_sentence": rows[0] if rows else -1,
                    **({"hunted_by": hunted_by[key]} if hunted_by and key in hunted_by else {}),
                },
            )
        )
        edges += [Edge(src=seq_id(i), dst=key, rel=DEPENDENCY) for i in rows]
        if rows:
            edges += [Edge(src=key, dst=t, rel=IOC_TTP) for t in nearest_techniques(rows, technique_hits)]

    pairs = {tuple(sorted((e.src, e.dst))) for e in ioc_edges if e.src in merged and e.dst in merged and e.src != e.dst}
    edges += [Edge(src=a, dst=b, rel=IOC_IOC) for a, b in sorted(pairs)]
    return CSKG(doc_id=doc_id, nodes=nodes, edges=edges)
