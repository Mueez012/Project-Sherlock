"""Assemble one report's CSKG for the hub: the builder's structure plus every node's vector.

    TTP part   from the TTP service's /api/v1/graph (member 0, threshold 0.5): hits, Eq. 6 timeline vectors,
               Eq. 4 TTP vectors and the ATT&CK facts for the TTP-TTP edges
    IOC part   the IOCs on the timeline, the IOCs IOCHunter added (IOC service /v1/hunt) with their IOC-IOC
               edges, and every IOC's SecureBERT vector from the IOC service's /v1/encode
In stub mode there is no model: the stub's hits give the structure and no node has a vector.
"""

from __future__ import annotations

from collections.abc import Sequence
from dataclasses import dataclass, field

from threatmamba.contracts import CSKG, IOC, IOCEdge, TTPHit
from threatmamba.cskg.builder import build_cskg, seq_id

# ATT&CK v14 Enterprise matrix order, used when no service sends it (stub mode)
TACTIC_ORDER: dict[str, int] = {
    t: i
    for i, t in enumerate(
        [
            "TA0043",
            "TA0042",
            "TA0001",
            "TA0002",
            "TA0003",
            "TA0004",
            "TA0005",
            "TA0006",
            "TA0007",
            "TA0008",
            "TA0009",
            "TA0011",
            "TA0010",
            "TA0040",
        ],
        start=1,
    )
}


@dataclass
class TTPPart:
    hits: list[TTPHit]
    tactic_order: dict[str, int] = field(default_factory=lambda: dict(TACTIC_ORDER))
    technique_tactics: dict[str, list[str]] = field(default_factory=dict)
    seq_vectors: dict[int, list[float]] = field(default_factory=dict)
    ttp_vectors: dict[str, list[float]] = field(default_factory=dict)


def assemble_cskg(
    doc_id: str,
    n_sentences: int,
    ttp: TTPPart,
    iocs: Sequence[IOC],
    ioc_vectors: dict[str, list[float]] | None = None,
    ioc_edges: Sequence[IOCEdge] = (),
    hunted_by: dict[str, str] | None = None,
) -> CSKG | None:
    """The report's CSKG, or None when it has no timeline sentence (nothing to build on)."""
    if n_sentences < 1:
        return None
    graph = build_cskg(
        doc_id, n_sentences, ttp.hits, ttp.technique_tactics, ttp.tactic_order, iocs, ioc_edges, hunted_by
    )
    vectors: dict[str, list[float]] = {}
    for i in range(n_sentences):
        if i in ttp.seq_vectors:
            vectors[seq_id(i)] = ttp.seq_vectors[i]
    for node in graph.nodes:
        if node.id in ttp.ttp_vectors:
            vectors[node.id] = ttp.ttp_vectors[node.id]
        elif ioc_vectors and node.id in ioc_vectors:
            vectors[node.id] = ioc_vectors[node.id]
    return graph.model_copy(update={"vectors": vectors})
