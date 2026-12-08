"""Threat actor attribution (GAT + MAMBA + contrastive learning, paper Sec. III-B).

The trained model runs in the TTP service (POST /api/v1/attribute, code in services/ttp/cta), which already has
PyTorch. The hub sends the CSKG it built and the report's sentences; the model needs every node's vector, so a
stub-mode graph (no vectors) gets no attribution rather than a fake one.

What the hub passes on is the paper's answer only (III-B): the ranked groups, and the sentences and TTP/IOC nodes that
point at the top group, under the public model name. Bundle internals (the service's own model name and any per-model
breakdown it sends) are not passed on.
"""

import re

from threatmamba.contracts import CSKG, ActorScore, Attribution
from threatmamba.settings import Mode, ttp_mode, ttp_timeout_s, ttp_url

MODEL_NAME = "threatmamba-cta"
_PAPER_NODE = re.compile(r"^(IOC:|T(A)?\d{4}(\.\d{3})?$)")


def _paper_explanation(explanation: dict | None) -> dict | None:
    """The explanation with only the paper's node types (tactics, techniques, IOCs)."""
    if not explanation:
        return explanation
    nodes = [n for n in explanation.get("nodes") or [] if _PAPER_NODE.match(str(n.get("id", "")))]
    return {"actor": explanation.get("actor"), "nodes": nodes, "sentences": explanation.get("sentences") or []}


def attribute(graph: CSKG | None, client=None, sentences: list[str] | None = None) -> Attribution | None:
    """client: the hub's TTPServiceExtractor (tests pass one with a mock transport)."""
    if graph is None or not graph.vectors or ttp_mode() is not Mode.real:
        return None
    if client is None:
        from threatmamba.clients import TTPServiceExtractor

        client = TTPServiceExtractor(ttp_url(), ttp_timeout_s())
    answer = client.attribute(graph.model_dump(mode="json"), top=25, sentences=sentences)  # all 25; the site shows 5
    if answer is None:
        return None
    return Attribution(
        ranked=[ActorScore(**r) for r in answer["ranked"]],
        model=MODEL_NAME,
        explanation=_paper_explanation(answer.get("explanation")),
    )
