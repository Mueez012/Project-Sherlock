"""POST /api/v1/graph: the TTP part of the CSKG for the sentences the hub sends.

Uses ONE model (member 0 of the bundle, run finetune_v2_d1), not the ensemble: Eq. 6 multiplies each label's
probability by that same label's vector, so both must come from one model. A label is accepted in a sentence when
its probability is above 0.5 (the paper names no threshold; 0.5 is the rule its evaluation uses).

Answer:
  hits         every accepted (sentence index, label, probability)
  seq_vectors  Eq. 6 timeline vector of every sentence, S_i = sum over all labels of Y_i^l * T_i^l (48 numbers)
  ttp_vectors  each accepted label's Eq. 4 vector, averaged over the sentences where it was accepted
The same rules as ttp_extraction/inference/graph_features.py, which builds the D2 graphs.
"""
from __future__ import annotations

import asyncio

import numpy as np
from fastapi import APIRouter, Depends

from ttp_api.deps import get_catalog, get_predictor
from ttp_api.routes.predict import PredictRequest

router = APIRouter(tags=["hub"])
MEMBER = 0
THRESHOLD = 0.5
DIGITS = 6


def graph_answer(indices: list[int], labels: list[str], Y: np.ndarray, T: np.ndarray) -> dict:
    accepted = Y > THRESHOLD
    S = np.einsum("nl,nld->nd", Y, T) if len(indices) else np.zeros((0, T.shape[-1] if T.ndim == 3 else 0))
    hits = [{"index": indices[i], "id": labels[j], "p": round(float(Y[i, j]), 4)} for i, j in zip(*np.nonzero(accepted))]
    ttp_vectors = {labels[j]: np.round(T[accepted[:, j], j].mean(axis=0), DIGITS).tolist()
                   for j in np.flatnonzero(accepted.any(axis=0))}
    return {"hits": hits,
            "seq_vectors": [{"index": indices[i], "vector": np.round(S[i], DIGITS).tolist()} for i in range(len(indices))],
            "ttp_vectors": ttp_vectors}


@router.post("/graph", summary="TTP part of the CSKG: one model's hits at 0.5, Eq. 6 and TTP node vectors (hub)")
async def graph(req: PredictRequest, predictor=Depends(get_predictor), catalog: dict = Depends(get_catalog)) -> dict:
    texts = [s.text for s in req.sentences]
    Y, T = await asyncio.to_thread(predictor.member_outputs, texts, MEMBER)
    member = (predictor.manifest.get("members") or [{}])[MEMBER]
    answer = graph_answer([s.index for s in req.sentences], predictor.labels, Y, T)
    techniques = sorted({h["id"] for h in answer["hits"] if not h["id"].startswith("TA")})
    # ATT&CK v14 facts the graph's TTP-TTP edges need: the matrix order of tactics, each hit technique's tactics
    attack = {"tactic_order": {t: v["order"] for t, v in catalog["tactics"].items()},
              "technique_tactics": {t: list(predictor.technique_to_tactics.get(t, [])) for t in techniques}}
    return {"model": {"bundle": predictor.manifest.get("version"), "member": MEMBER, "run_id": member.get("run_id"),
                      "threshold": THRESHOLD, "vector_size": int(T.shape[-1]) if T.ndim == 3 else 0},
            "attack": attack, **answer}
