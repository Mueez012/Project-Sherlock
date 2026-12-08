"""Client for the TTP service (services/ttp). It satisfies the TTPExtractor protocol, so the hub uses it exactly
like the keyword stub.

    POST {TM_TTP_URL}/api/v1/predict
    request   {"sentences": [{"index": 0, "text": "..."}, ...]}
    response  {"sentences": [{"index": 0, "labels": [{"id": "T1566", "p": 0.93, "passed": true}, ...]}, ...], ...}

Every label the service marks as passed becomes one TTPHit: techniques (T####) and tactics (TA####) alike.
Extra fields in the response (model name, thresholds, ...) are ignored.

    POST {TM_TTP_URL}/api/v1/graph        (the TTP part of the CSKG)
    response  {"hits": [{"index", "id", "p"}], "seq_vectors": [{"index", "vector"}], "ttp_vectors": {id: vector},
               "attack": {"tactic_order": {...}, "technique_tactics": {...}}, "model": {...}}
One model (member 0) at threshold 0.5, so its hits can differ from /predict's (the ensemble's).
"""

from dataclasses import dataclass, field

import httpx
from pydantic import BaseModel, ValidationError

from threatmamba.clients.errors import ServiceError
from threatmamba.contracts import TTPHit

PREDICT_PATH = "/api/v1/predict"
GRAPH_PATH = "/api/v1/graph"
ATTRIBUTE_PATH = "/api/v1/attribute"
HEALTH_PATH = "/api/v1/health"
# The hub sets no time limit on a service's work: each service decides how long its work may take (the IOC
# service stops hunting at IOC_HUNTER_MAX_SECONDS). Only connecting is limited, so a service that is down fails fast.
WORK_TIMEOUT = httpx.Timeout(None, connect=10.0)
HEALTH_TIMEOUT_S = 2.0  # the hub's /health probes each service; together they must stay under its healthcheck timeout


class _Label(BaseModel):
    id: str
    p: float
    passed: bool


class _Sentence(BaseModel):
    index: int
    labels: list[_Label]


class _PredictResponse(BaseModel):
    sentences: list[_Sentence]


class _GraphHit(BaseModel):
    index: int
    id: str
    p: float


class _SeqVector(BaseModel):
    index: int
    vector: list[float]


class _Attack(BaseModel):
    tactic_order: dict[str, int]
    technique_tactics: dict[str, list[str]]


class _GraphResponse(BaseModel):
    hits: list[_GraphHit]
    seq_vectors: list[_SeqVector]
    ttp_vectors: dict[str, list[float]]
    attack: _Attack
    model: dict[str, object] = {}


@dataclass
class TTPGraph:
    """What the CSKG builder needs from the TTP model: hits, vectors and the ATT&CK facts for the edges."""

    hits: list[TTPHit]
    tactic_order: dict[str, int]
    technique_tactics: dict[str, list[str]]
    seq_vectors: dict[int, list[float]] = field(default_factory=dict)
    ttp_vectors: dict[str, list[float]] = field(default_factory=dict)
    model: dict[str, object] = field(default_factory=dict)


class TTPServiceExtractor:
    def __init__(self, base_url: str, transport: httpx.BaseTransport | None = None) -> None:
        self._base_url = base_url.rstrip("/")
        self._transport = transport  # tests pass httpx.MockTransport; production uses the network

    def _client(self, timeout: float | httpx.Timeout = WORK_TIMEOUT) -> httpx.Client:
        return httpx.Client(base_url=self._base_url, timeout=timeout, transport=self._transport)

    def predict(self, sentences: list[str]) -> list[TTPHit]:
        payload = {"sentences": [{"index": i, "text": s} for i, s in enumerate(sentences)]}
        try:
            with self._client() as client:
                response = client.post(PREDICT_PATH, json=payload)
                response.raise_for_status()
            body = _PredictResponse.model_validate_json(response.content)
            hits: list[TTPHit] = []
            for sentence in body.sentences:
                if not 0 <= sentence.index < len(sentences):
                    raise ServiceError("ttp", f"answer refers to sentence {sentence.index}, only {len(sentences)} sent")
                for label in sentence.labels:
                    if label.passed:
                        hits.append(TTPHit(technique_id=label.id, score=label.p, sentence_index=sentence.index))
        except httpx.HTTPError as e:
            raise ServiceError("ttp", f"{type(e).__name__}: {e}") from e
        except ValidationError as e:
            raise ServiceError("ttp", f"malformed answer: {e.errors()[0]['msg']}") from e
        return hits

    def graph(self, sentences: list[str]) -> TTPGraph:
        payload = {"sentences": [{"index": i, "text": s} for i, s in enumerate(sentences)]}
        try:
            with self._client() as client:
                response = client.post(GRAPH_PATH, json=payload)
                response.raise_for_status()
            body = _GraphResponse.model_validate_json(response.content)
        except httpx.HTTPError as e:
            raise ServiceError("ttp", f"{type(e).__name__}: {e}") from e
        except ValidationError as e:
            raise ServiceError("ttp", f"malformed graph answer: {e.errors()[0]['msg']}") from e
        if any(not 0 <= h.index < len(sentences) for h in body.hits):
            raise ServiceError("ttp", "graph answer refers to a sentence that was not sent")
        return TTPGraph(
            hits=[TTPHit(technique_id=h.id, score=h.p, sentence_index=h.index) for h in body.hits],
            tactic_order=body.attack.tactic_order,
            technique_tactics=body.attack.technique_tactics,
            seq_vectors={s.index: s.vector for s in body.seq_vectors},
            ttp_vectors=body.ttp_vectors,
            model=body.model,
        )

    def attribute(self, cskg: dict, top: int = 5, sentences: list[str] | None = None) -> dict | None:
        """The CTA model's ranking of the 25 D2 groups for this CSKG (paper III-B), or None when the service has
        no trained CTA model installed (it answers 503)."""
        try:
            with self._client() as client:
                body = {"cskg": cskg, "top": top} | ({"sentences": sentences} if sentences else {})
                response = client.post(ATTRIBUTE_PATH, json=body)
                if response.status_code == 503:
                    return None
                response.raise_for_status()
            return response.json()
        except httpx.HTTPError as e:
            raise ServiceError("ttp", f"{type(e).__name__}: {e}") from e

    def health(self) -> str:
        """'ok' when the service answers its health check with 200, otherwise 'down'."""
        try:
            with self._client(HEALTH_TIMEOUT_S) as client:
                return "ok" if client.get(HEALTH_PATH).status_code == 200 else "down"
        except httpx.HTTPError:
            return "down"
