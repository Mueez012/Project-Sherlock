"""Client for the IOC service (services/ioc: IOC-hunter behind a thin HTTP door). It satisfies the IOCExtractor
protocol, so the hub uses it exactly like the regex stub.

    POST {TM_IOC_URL}/v1/extract
    request   {"text": "<the report>", "sentences": ["<hub sentence 0>", ...], "extended_types": false}
    response  IOC-hunter's extract_report() result unchanged ("iocs", "sentences", "excluded_sections", ...), plus
              "sentence_matches": one list of [type, value] pairs per hub sentence, from IOC-hunter's own matcher

IOC-hunter numbers sentences with its own splitter, so the hub cannot reuse its numbering. Instead it keeps
exactly the indicators IOC-hunter kept (its reference-section filter and software-version check stay in force)
and gives each one every hub sentence whose matches contain it, skipping hub sentences that lie inside a
section IOC-hunter excluded. IOC-hunter's values, types, context and source are passed on unchanged.
"""

import json
from collections.abc import Iterator

import httpx
from pydantic import BaseModel, ValidationError

from threatmamba.clients.errors import ServiceError
from threatmamba.contracts import IOC, IOCEdge, IOCType

EXTRACT_PATH = "/v1/extract"
HUNT_PATH = "/v1/hunt"  # IOCHunter, paper Algorithm 1: IOCs found by online lookups and the IOC-IOC edges
HUNT_STREAM_PATH = "/v1/hunt/stream"  # the same hunt, reported while it runs (JSON lines)
ENCODE_PATH = "/v1/encode"  # the SecureBERT step after the IOC graph (paper Fig. 1): one vector per IOC
HEALTH_PATH = "/health"
# The hub sets no time limit on a service's work: each service decides how long its work may take (the IOC
# service stops hunting at IOC_HUNTER_MAX_SECONDS). Only connecting is limited, so a service that is down fails fast.
WORK_TIMEOUT = httpx.Timeout(None, connect=10.0)
HEALTH_TIMEOUT_S = 2.0  # the hub's /health probes each service; together they must stay under its healthcheck timeout


class _NativeIOC(BaseModel):
    value: str
    type: str
    context: list[str] = []
    source: str = ""


class _ExcludedSection(BaseModel):
    heading: str = ""
    text: str = ""


class _ExtractResponse(BaseModel):
    iocs: list[_NativeIOC]
    excluded_sections: list[_ExcludedSection] = []
    sentence_matches: list[list[tuple[str, str]]]


class _HuntedIOC(BaseModel):
    id: str
    type: str
    value: str
    context: list[str] = []
    hunted_by: str = ""


class _HuntResponse(BaseModel):
    hunted: list[_HuntedIOC]
    edges: list[IOCEdge]


class _EncodeResponse(BaseModel):
    vectors: dict[str, list[float]]


class IOCServiceExtractor:
    def __init__(
        self,
        base_url: str,
        transport: httpx.BaseTransport | None = None,
        *,
        extended_types: bool = False,
    ) -> None:
        self._base_url = base_url.rstrip("/")
        self._extended_types = extended_types  # IOC-hunter's switch for emails and CVEs
        self._transport = transport  # tests pass httpx.MockTransport; production uses the network

    def _client(self, timeout: float | httpx.Timeout = WORK_TIMEOUT) -> httpx.Client:
        return httpx.Client(base_url=self._base_url, timeout=timeout, transport=self._transport)

    def extract(self, sentences: list[str], text: str | None = None) -> list[IOC]:
        # Pre-split input (a D2 report sent as sentences) has no original text; one sentence per line keeps every
        # heading on its own line, which is what IOC-hunter's section filter reads.
        payload = {
            "text": text if text is not None else "\n".join(sentences),
            "sentences": sentences,
            "extended_types": self._extended_types,
        }
        try:
            with self._client() as client:
                response = client.post(EXTRACT_PATH, json=payload)
                response.raise_for_status()
            body = _ExtractResponse.model_validate_json(response.content)
            if len(body.sentence_matches) != len(sentences):
                matched, sent = len(body.sentence_matches), len(sentences)
                raise ServiceError("ioc", f"answer matched {matched} sentences, {sent} sent")
            return self._join(sentences, body)
        except httpx.HTTPError as e:
            raise ServiceError("ioc", f"{type(e).__name__}: {e}") from e
        except ValidationError as e:
            raise ServiceError("ioc", f"malformed answer: {e.errors()[0]['msg']}") from e

    def hunt(
        self, items: list[tuple[str, IOC]], max_lookups: int = 60
    ) -> tuple[list[tuple[str, IOC, str]], list[IOCEdge]]:
        """IOCHunter on one report's IOCs (keyed by node id): (node id, IOC, hunting method) for every IOC it added
        (no sentence of its own), and the IOC-IOC edges between node ids. Types the hub does not know are dropped."""
        if len(items) < 2:  # Algorithm 1 line 26 needs another unused candidate: nothing can be admitted
            return [], []
        payload = {
            "iocs": [{"id": key, "type": str(i.type), "value": i.value, "context": i.context} for key, i in items],
            "max_lookups": max_lookups,
        }
        try:
            with self._client() as client:
                response = client.post(HUNT_PATH, json=payload)
                response.raise_for_status()
            body = _HuntResponse.model_validate_json(response.content)
        except httpx.HTTPError as e:
            raise ServiceError("ioc", f"{type(e).__name__}: {e}") from e
        except ValidationError as e:
            raise ServiceError("ioc", f"malformed hunt answer: {e.errors()[0]['msg']}") from e
        known = {t.value for t in IOCType}
        hunted = [
            (h.id, IOC(type=h.type, value=h.value, context=h.context, source="IOCHunter"), h.hunted_by)
            for h in body.hunted
            if h.type in known
        ]
        return hunted, body.edges

    def hunt_stream(
        self, items: list[tuple[str, IOC]], max_lookups: int = 60, max_seconds: float | None = None
    ) -> Iterator[bytes]:
        """IOCHunter on one report's IOCs, reported while it runs: the IOC service's JSON lines, passed on unchanged
        (start, one line per step, then done or error). Raises ServiceError when the hunt cannot start; a connection
        lost later ends the stream with an error line."""
        payload: dict = {
            "iocs": [{"id": key, "type": str(i.type), "value": i.value, "context": i.context} for key, i in items],
            "max_lookups": max_lookups,
        }
        if max_seconds is not None:
            payload["max_seconds"] = max_seconds
        client = self._client()
        try:
            response = client.send(client.build_request("POST", HUNT_STREAM_PATH, json=payload), stream=True)
            response.raise_for_status()
        except httpx.HTTPError as e:
            client.close()
            raise ServiceError("ioc", f"{type(e).__name__}: {e}") from e

        def lines() -> Iterator[bytes]:
            try:
                yield from response.iter_bytes()
            except httpx.HTTPError as e:
                # the connection can drop in the middle of a line: end that line first, so this one stays readable
                lost = {"event": "error", "detail": f"connection to the IOC service lost: {e}"}
                yield b"\n" + json.dumps(lost).encode() + b"\n"
            finally:
                response.close()
                client.close()

        return lines()

    def encode(self, items: list[tuple[str, IOC]]) -> dict[str, list[float]]:
        """SecureBERT vector of each IOC from its context, keyed by the id given with it."""
        if not items:
            return {}
        payload = {
            "iocs": [{"id": key, "type": str(i.type), "value": i.value, "context": i.context} for key, i in items]
        }
        try:
            with self._client() as client:
                response = client.post(ENCODE_PATH, json=payload)
                response.raise_for_status()
            vectors = _EncodeResponse.model_validate_json(response.content).vectors
        except httpx.HTTPError as e:
            raise ServiceError("ioc", f"{type(e).__name__}: {e}") from e
        except ValidationError as e:
            raise ServiceError("ioc", f"malformed encode answer: {e.errors()[0]['msg']}") from e
        missing = [key for key, _ in items if key not in vectors]
        if missing:
            raise ServiceError("ioc", f"encode answer has no vector for {missing[0]}")
        return vectors

    @staticmethod
    def _join(sentences: list[str], body: _ExtractResponse) -> list[IOC]:
        excluded = [s.text for s in body.excluded_sections if s.text]
        skipped = {i for i, s in enumerate(sentences) if s.strip() and any(s.strip() in text for text in excluded)}
        where: dict[tuple[str, str], list[int]] = {(i.type, i.value): [] for i in body.iocs}
        for index, pairs in enumerate(body.sentence_matches):
            if index in skipped:
                continue
            for pair in dict.fromkeys(pairs):
                if pair in where:
                    where[pair].append(index)
        return [
            IOC(
                type=i.type,
                value=i.value,
                sentence_indices=where[(i.type, i.value)],
                context=i.context,
                source=i.source,
            )
            for i in body.iocs
        ]

    def health(self) -> str:
        """'ok' when the service answers its health check with 200, otherwise 'down'."""
        try:
            with self._client(HEALTH_TIMEOUT_S) as client:
                return "ok" if client.get(HEALTH_PATH).status_code == 200 else "down"
        except httpx.HTTPError:
            return "down"
