"""Thin HTTP door for the hub (Project-Sherlock).

All logic stays in the ioc_hunter library; this file only exposes it, the
same way mcp_server.py does for MCP.

POST /v1/extract: extract_report() result unchanged via dataclasses.asdict,
plus sentence_matches from find_sentence_iocs() when hub sentences are sent.
POST /v1/encode: SecureBERT vector of each IOC from its context (paper Fig. 1, after the IOC graph).
POST /v1/lookup: one directed lookup with its exact call-scoped stored record.
POST /v1/hunt: IOCHunter (paper Algorithm 1, algorithm1.hunt) on one report's IOCs: hunted IOCs and IOC-IOC edges.
POST /v1/hunt/stream: the same hunt, reported while it runs: one JSON line per step, then the result.
GET /v1/methods: the method catalogue, as the CLI and MCP list it.
GET /health: 200 when the extraction dependencies are loaded.

Run: uvicorn ioc_hunter.http_api:app --host 0.0.0.0 --port 8002
Needs the extraction extra, plus fastapi and uvicorn; lookups also need the
browser extra.
"""

from __future__ import annotations

import asyncio
import json
import os
import queue
import threading
from dataclasses import asdict
from importlib.metadata import PackageNotFoundError, version

from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse, StreamingResponse
from pydantic import BaseModel, Field

from . import encoding
from .extraction import extract_report
from .config import resolve_store_directory
from .extraction.pipeline import find_sentence_iocs
from .lookup import LookupClient
from .methods import list_methods
from .models import IOC
from .storage import EvidenceStore
from .transport import LookupError

try:
    VERSION = version("threatmamba-ioc-hunter")
except PackageNotFoundError:
    VERSION = "0.0.0"

app = FastAPI(title="IOC Hunter", version=VERSION)
_client: LookupClient | None = None


def lookup_client() -> LookupClient:
    """Create on first lookup using the shared application-store resolver."""
    global _client
    if _client is None:
        _client = LookupClient(
            store=EvidenceStore(resolve_store_directory())
        )
    return _client


class ExtractRequest(BaseModel):
    text: str = Field(max_length=2_000_000)
    # When the hub supplies its sentences, sentence_matches is returned.
    sentences: list[str] | None = None
    source: str = "cti report"
    include_references: bool = False
    extended_types: bool = False


class LookupRequest(BaseModel):
    value: str
    type: str
    method: str


class EncodeItem(BaseModel):
    id: str = Field(min_length=1, max_length=4096)
    type: str
    value: str = Field(max_length=4096)
    context: list[str] = Field(default_factory=list, max_length=1000)


class EncodeRequest(BaseModel):
    iocs: list[EncodeItem] = Field(max_length=5000)


class HuntRequest(BaseModel):
    iocs: list[EncodeItem] = Field(max_length=500)   # id = the hub's node id, kept for the report's own IOCs
    max_lookups: int = Field(default=60, ge=0, le=500)


@app.get("/health")
def health() -> dict:
    return {"status": "ok", "service": "ioc", "version": VERSION}


@app.post("/v1/extract")
def extract(req: ExtractRequest) -> dict:
    try:
        result = asdict(
            extract_report(
                req.text,
                source=req.source,
                include_references=req.include_references,
                extended_types=req.extended_types,
            )
        )
    except ValueError as exc:
        return JSONResponse(status_code=422, content={"detail": str(exc)})
    if req.sentences is not None:
        result["sentence_matches"] = find_sentence_iocs(
            req.sentences, extended=req.extended_types
        )
    return result


@app.post("/v1/encode")
def encode(req: EncodeRequest) -> dict:
    """The SecureBERT step after the IOC graph (paper Fig. 1): one vector per IOC from its context."""
    encoder = encoding.default_encoder()
    try:
        vectors = {item.id: encoder.encode(encoding.passages_of(item.context, item.value)) for item in req.iocs}
        dim = encoder.dim if req.iocs else None
    except encoding.EncoderUnavailable as exc:
        return JSONResponse(status_code=503, content={"detail": str(exc)})
    return {"model": "SecureBERT (unchanged, ehsanaghaei/SecureBERT)", "pooling": "mean over tokens, then passages",
            "dim": dim, "vectors": vectors}


def hunt_max_seconds() -> float:
    """IOC_HUNTER_MAX_SECONDS: how long one report's hunt may take (default 30 min); then the graph found so far is
    returned. The hub sets no time limit of its own, so this service decides."""
    return float(os.environ.get("IOC_HUNTER_MAX_SECONDS", "1800"))


def run_hunt(req: HuntRequest, max_seconds: float, on_step=None, should_stop=None) -> dict:
    """Algorithm 1 over the report's IOCs, answered with the hub's node ids. on_step gets every step as it happens;
    should_stop ends the hunt early (see algorithm1.hunt)."""
    from .algorithm1 import GroqSelector, hunt, key

    given, iocs = {}, []
    for item in req.iocs:
        ioc = IOC(item.value, item.type, list(item.context), "hub report")
        try:
            given[key(ioc)] = item.id
        except ValueError:
            continue
        iocs.append(ioc)

    def named(step: dict) -> None:                    # the report's own IOCs keep the ids the hub gave them
        step = {**step, **({"ioc": given.get(step["ioc"], step["ioc"])} if "ioc" in step else {})}
        for field in ("found", "matched"):
            if field in step:
                step[field] = [given.get(k, k) for k in step[field]]
        on_step(step)

    g = hunt(iocs, lookup_client(), GroqSelector(), max_lookups=req.max_lookups, max_seconds=max_seconds,
             wait_budget=False, on_step=named if on_step else None, should_stop=should_stop)
    ids = {n["id"]: given.get(n["id"], n["id"]) for n in g["nodes"]}
    hunted = [{"id": n["id"], "type": n["type"], "value": n["value"], "context": n["context"][:8],
               "hunted_by": n["origin"].removeprefix("hunted:")} for n in g["nodes"] if n["origin"] != "report"]
    edges = [{"src": ids[e["src"]], "dst": ids[e["dst"]], "rel": e["method"]} for e in g["edges"]]
    return {"hunted": hunted, "edges": edges, "lookups": g["lookups"], "llm_model": g["llm"]["model"],
            "stopped": g["stopped"]}


@app.post("/v1/hunt")
async def hunt_report(req: HuntRequest):
    """Algorithm 1 over the report's IOCs. Lookups are cached in the local store, so a repeated report is fast."""
    try:
        return await asyncio.to_thread(run_hunt, req, hunt_max_seconds())
    except RuntimeError as exc:                       # no GROQ_API_KEY, or Groq unreachable
        return JSONResponse(status_code=503, content={"detail": str(exc)})


class HuntStreamRequest(HuntRequest):
    max_seconds: float | None = Field(default=None, gt=0)   # a shorter budget than IOC_HUNTER_MAX_SECONDS, never longer


@app.post("/v1/hunt/stream")
def hunt_stream(req: HuntStreamRequest, request: Request) -> StreamingResponse:
    """The same hunt as /v1/hunt, reported while it runs, as JSON lines:
    {"event": "start", ...}, then {"event": "step", ...} for every step Algorithm 1 records (and for each LLM
    rating call), then {"event": "done", ...} with /v1/hunt's answer, or {"event": "error", "detail": ...}.
    When the reader goes away (page closed, "stop watching"), the hunt stops before its next lookup."""
    budget = min(req.max_seconds or hunt_max_seconds(), hunt_max_seconds())
    events: queue.Queue = queue.Queue()
    gone = threading.Event()                          # set when nobody reads the stream any more

    def work() -> None:
        try:
            events.put({"event": "start", "iocs": len(req.iocs), "max_seconds": budget, "max_lookups": req.max_lookups})
            result = run_hunt(req, budget, on_step=lambda step: events.put({"event": "step", **step}),
                              should_stop=gone.is_set)
            events.put({"event": "done", **result})
        except Exception as exc:                      # no GROQ_API_KEY, Groq unreachable, or a bug: say so in the stream
            events.put({"event": "error", "detail": str(exc) or type(exc).__name__})
        finally:
            events.put(None)

    async def lines():
        threading.Thread(target=work, daemon=True).start()
        try:
            while True:
                try:
                    event = await asyncio.to_thread(events.get, True, 1.0)
                except queue.Empty:                   # a quiet second: is the reader still there?
                    if await request.is_disconnected():
                        break
                    continue
                if event is None:
                    break
                yield json.dumps(event, ensure_ascii=False) + "\n"
        finally:
            gone.set()                                # also when the server cancels this stream on a disconnect

    return StreamingResponse(lines(), media_type="application/x-ndjson")


@app.post("/v1/lookup")
async def lookup(req: LookupRequest):
    def run() -> dict:
        client = lookup_client()
        query = IOC(req.value, req.type)
        record = client.lookup_detailed(query, req.method)
        return {"iocs": [asdict(i) for i in record.outputs], "lookup": record.to_dict()}

    try:
        # Synchronous Playwright must not run inside the event loop.
        return await asyncio.to_thread(run)
    except LookupError as exc:
        return JSONResponse(
            status_code=502,
            content={
                "status": exc.status,
                "error": str(exc),
                "lookup_id": exc.lookup_id,
            },
        )
    except ValueError as exc:
        return JSONResponse(status_code=422, content={"detail": str(exc)})


@app.get("/v1/methods")
def methods(input_type: str = "", implemented_only: bool = False) -> list[dict]:
    return [
        {**asdict(m), "implemented": m.implemented, "description": m.description}
        for m in list_methods(input_type or None, implemented_only=implemented_only)
    ]


# Keep the historical entry point and primitive contracts; new HTTP adapters live
# separately from the shared workflow application and persistence code.
from .api.errors import install_error_handlers  # noqa: E402
from .api.investigations import router as investigation_router  # noqa: E402

app.include_router(investigation_router)
install_error_handlers(app)
