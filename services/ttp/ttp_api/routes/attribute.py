"""POST /api/v1/attribute: which threat group most likely wrote the report, from its CSKG (paper III-B).

The hub sends the CSKG it built (contracts.CSKG with vectors). The answer ranks the 25 D2 groups by the CTA model's
probability (Eq. 17) and explains the top group with Eq. 21-23: the sentences and the TTP/IOC nodes that pushed
the model towards it. 503 when no trained CTA model is installed (TTP_API_CTA_DIR).

sentences: the report's timeline sentences. A fusion bundle (models/cta-v2-fusion, [ours]) then also reads the words and
mixes the word classifier in; the answer's "components" shows both models' own rankings. The graph-pool bundle
(models/cta-v3-graphpool, [ours]) needs them: it builds its victim, word and software nodes and sentence vectors from
them, and "components" also lists the pool members' answers and the entities found.
"""
from __future__ import annotations

import asyncio
import threading

from fastapi import APIRouter, HTTPException, Request
from pydantic import BaseModel

router = APIRouter(tags=["hub"])
_lock = threading.Lock()


class AttributeRequest(BaseModel):
    cskg: dict
    top: int = 5
    sentences: list[str] | None = None


def get_attributor(request: Request):
    state = request.app.state
    if getattr(state, "attributor", None) is None:
        with _lock:
            if getattr(state, "attributor", None) is None:
                settings = state.settings
                folder = settings.cta_dir
                # a single-model / fusion bundle has model.pt; the graph-pool bundle ([ours]) has pool.json + members/
                if not folder or not ((folder / "model.pt").exists() or (folder / "pool.json").exists()):
                    raise HTTPException(503, f"no CTA model at {folder}")
                import sys
                from pathlib import Path

                sys.path.insert(0, str(Path(__file__).resolve().parents[2]))      # the cta package
                from cta.serve import Attributor

                enc = settings.sentence_encoder
                state.attributor = Attributor.load(folder, settings.device, str(enc) if enc and enc.exists() else None)
    return state.attributor


@router.post("/attribute", summary="Threat actor attribution from the report's CSKG (hub)")
async def attribute(req: AttributeRequest, request: Request) -> dict:
    attributor = get_attributor(request)
    try:
        return await asyncio.to_thread(attributor.attribute, req.cskg, req.top, 8, req.sentences)
    except ValueError as exc:
        raise HTTPException(422, str(exc)) from exc
