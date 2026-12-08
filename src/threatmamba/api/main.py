"""HTTP API and the live interface. Run locally: uv run uvicorn threatmamba.api.main:app --reload

A report comes in as text (POST /api/analyze) or as a file (POST /api/analyze/file: PDF, DOCX, HTML, Markdown, TXT or
a STIX bundle, read by threatmamba.documents). threatmamba.text cuts it into units; the real sentences, in order, are
the timeline. TTP runs on the timeline sentences; IOC extraction reads the whole report, and an indicator found
outside a sentence (an indicator list, a heading) attaches to the nearest sentence before it (paper section III-A).

Each module runs in stub mode (baseline extractor in this process) or real mode (its service container), chosen per
request from TM_TTP_MODE / TM_IOC_MODE (default TM_MODEL_MODE). A real-mode service that fails is an HTTP 503 that
names it; the hub never falls back to a stub on its own.
"""

import logging
from collections.abc import Callable
from pathlib import Path

from fastapi import FastAPI, HTTPException, UploadFile
from fastapi.concurrency import run_in_threadpool
from fastapi.responses import FileResponse, StreamingResponse
from fastapi.staticfiles import StaticFiles

from threatmamba import __version__
from threatmamba.api.investigations import router as investigation_router
from threatmamba.attribution import attribute
from threatmamba.clients import IOCServiceExtractor, ServiceError, TTPServiceExtractor
from threatmamba.contracts import CSKG, IOC, AnalyzeRequest, AnalyzeResponse, HuntRequest, SentenceSpan
from threatmamba.cskg.assemble import TTPPart, assemble_cskg
from threatmamba.cskg.builder import ioc_id
from threatmamba.documents import DocumentError, extract_text
from threatmamba.ioc import IOCExtractor, RegexIOCExtractor
from threatmamba.settings import (
    Mode,
    ioc_extended_types,
    ioc_hunt,
    ioc_hunt_max_lookups,
    ioc_mode,
    ioc_url,
    ttp_mode,
    ttp_url,
)
from threatmamba.text import Unit, attach, segment
from threatmamba.ttp import KeywordTTPExtractor, TTPExtractor

logger = logging.getLogger(__name__)
WEB_DIR = Path(__file__).resolve().parent.parent / "web"
MAX_UPLOAD_BYTES = 20 * 1024 * 1024
MAX_DOCUMENT_CHARS = 1_000_000

app = FastAPI(title="ThreatMAMBA", version=__version__)
app.include_router(investigation_router)
_ioc_stub = RegexIOCExtractor()
_ttp_stub = KeywordTTPExtractor()


def _ttp() -> TTPExtractor:
    if ttp_mode() is Mode.real:
        return TTPServiceExtractor(ttp_url())
    return _ttp_stub


def _ttp_client() -> TTPServiceExtractor | None:
    return TTPServiceExtractor(ttp_url()) if ttp_mode() is Mode.real else None


def _ioc() -> IOCExtractor:
    if ioc_mode() is Mode.real:
        return IOCServiceExtractor(ioc_url(), extended_types=ioc_extended_types())
    return _ioc_stub


def _mode() -> str:
    modes = {ttp_mode(), ioc_mode()}
    return modes.pop().value if len(modes) == 1 else "mixed"


@app.get("/health")
def health() -> dict[str, object]:
    if ttp_mode() is Mode.stub and ioc_mode() is Mode.stub:
        return {"status": "ok", "mode": "stub", "version": __version__}
    services = {
        "ttp": TTPServiceExtractor(ttp_url()).health() if ttp_mode() is Mode.real else "stub",
        "ioc": IOCServiceExtractor(ioc_url()).health() if ioc_mode() is Mode.real else "stub",
    }
    status = "ok" if all(s in ("ok", "stub") for s in services.values()) else "degraded"
    return {"status": status, "mode": _mode(), "version": __version__, "services": services}


def _service_error(e: ServiceError) -> HTTPException:
    return HTTPException(status_code=503, detail=f"{e.service} service unavailable: {e.detail}")


def _passage(text: str, unit: Unit) -> str:
    """Where an indicator appears: its sentence or line, or for a table cell the whole row (its passage)."""
    if unit.kind != "table_row":
        return unit.text
    start = text.rfind("\n", 0, unit.start) + 1
    end = text.find("\n", unit.end)
    return text[start : end if end >= 0 else len(text)]


def _onto_timeline(iocs: list[IOC], units: list[Unit], timeline: list[int | None], text: str) -> list[IOC]:
    """The extractor reports the units an indicator appears in. Its sentence_indices become the timeline sentences
    among them (none if it appears only in table cells, headings or list lines), and its context becomes exactly
    those passages, the paper's "original text passage in which they appeared"."""
    out = []
    for ioc in iocs:
        found = sorted(set(ioc.sentence_indices))
        numbers = sorted({timeline[i] for i in found if timeline[i] is not None})
        context = list(dict.fromkeys(_passage(text, units[i]) for i in found)) or ioc.context
        out.append(ioc.model_copy(update={"sentence_indices": numbers, "context": context}))
    return out


def _cskg(sentences: list[str], iocs: list[IOC], stub_hits: list) -> CSKG | None:
    """The report's CSKG (paper III-A): TTP part from the TTP service's single model, IOC vectors from the IOC
    service's SecureBERT step. In stub mode the stub's hits give the structure, with no vectors."""
    if not sentences:
        return None
    if ttp_mode() is Mode.real:
        g = TTPServiceExtractor(ttp_url()).graph(sentences)
        ttp = TTPPart(g.hits, g.tactic_order, g.technique_tactics, g.seq_vectors, g.ttp_vectors)
    else:
        ttp = TTPPart(stub_hits)
    vectors: dict[str, list[float]] = {}
    edges: list = []
    hunted_by: dict[str, str] = {}
    if ioc_mode() is Mode.real:
        service = IOCServiceExtractor(ioc_url())
        unique = {ioc_id(i): i for i in iocs}
        if ioc_hunt():
            # IOCHunter (paper III-A1, Algorithm 1): IOCs found online join the graph with their IOC-IOC edges. A
            # failure (no Groq key, a site down) leaves the report's own IOCs, as the paper's "w/o IOCHunter".
            try:
                found, edges = service.hunt(list(unique.items()), ioc_hunt_max_lookups())
            except ServiceError as e:
                logger.warning("IOCHunter skipped: %s", e.detail)
                found = []
            for node_id, ioc, method in found:
                if node_id not in unique:
                    unique[node_id] = ioc
                    hunted_by[node_id] = method
            iocs = list(iocs) + [unique[n] for n in hunted_by]
        vectors = service.encode(list(unique.items()))
    return assemble_cskg("analysis", len(sentences), ttp, iocs, vectors, edges, hunted_by)


def _analyze_text(
    text: str, page_of: Callable[[int], int | None] | None = None, declared_ttps=(), warnings=(), regions=None
) -> AnalyzeResponse:
    units = segment(text, regions)
    timeline = attach(units)
    kept = [u for u in units if u.kind == "sentence"]
    sentences = [u.text for u in kept]
    try:
        ttps = _ttp().predict(sentences) if sentences else []
        iocs = _ioc().extract([u.text for u in units], text=text) if units else []
        iocs = _onto_timeline(iocs, units, timeline, text)
        cskg = _cskg(sentences, iocs, ttps)
        attribution = attribute(cskg, _ttp_client(), sentences)
    except ServiceError as e:
        raise _service_error(e) from e
    return AnalyzeResponse(
        mode=_mode(),
        sentences=sentences,
        ttps=ttps,
        iocs=iocs,
        cskg=cskg,
        attribution=attribution,
        text=text,
        spans=[SentenceSpan(start=u.start, end=u.end, page=page_of(u.start) if page_of else None) for u in kept],
        declared_ttps=list(declared_ttps),
        warnings=list(warnings),
    )


@app.post("/api/analyze")
def analyze(req: AnalyzeRequest) -> AnalyzeResponse:
    if req.sentences is None:
        return _analyze_text(req.text or "")
    # Pre-split input (e.g. a D2 report's timeline) is used unchanged; text, if given, is what IOC extraction reads.
    try:
        ttps = _ttp().predict(req.sentences)
        iocs = _ioc().extract(req.sentences, text=req.text)
        cskg = _cskg(req.sentences, iocs, ttps)
        attribution = attribute(cskg, _ttp_client(), req.sentences)
    except ServiceError as e:
        raise _service_error(e) from e
    return AnalyzeResponse(
        mode=_mode(), sentences=req.sentences, ttps=ttps, iocs=iocs, cskg=cskg, attribution=attribution
    )


@app.post("/api/analyze/file")
async def analyze_file(file: UploadFile) -> AnalyzeResponse:
    """A report file: PDF, DOCX, HTML, Markdown, TXT or a STIX 2.1 bundle, up to 20 MB."""
    data = await file.read(MAX_UPLOAD_BYTES + 1)
    if len(data) > MAX_UPLOAD_BYTES:
        raise HTTPException(status_code=413, detail="the file is larger than 20 MB")
    try:
        doc = extract_text(data, file.filename or "")
    except DocumentError as e:
        raise HTTPException(status_code=422, detail=f"{e.code}: {e}") from e
    if len(doc.text) > MAX_DOCUMENT_CHARS:
        raise HTTPException(status_code=413, detail=f"the file's text is longer than {MAX_DOCUMENT_CHARS:,} characters")
    return await run_in_threadpool(_analyze_text, doc.text, doc.page_of, doc.declared_ttps, doc.warnings, doc.regions)


class _RelayedStream(StreamingResponse):
    """A stream passed on from a service. When the reader goes away (page closed, "stop watching") the connection to
    the service is closed straight away, so the service sees it and stops its work; left to Python's clean-up, that
    connection stays open and the hunt runs on with nobody reading."""

    def __init__(self, source, **kwargs) -> None:
        super().__init__(source, **kwargs)
        self._source = source

    async def __call__(self, scope, receive, send) -> None:
        try:
            await super().__call__(scope, receive, send)
        finally:
            self._source.close()


@app.post("/api/hunt/stream")
def hunt_stream(req: HuntRequest) -> StreamingResponse:
    """IOCHunter (paper Algorithm 1) on a report's indicators, reported while it runs: the IOC service's JSON lines
    (start, one per step, then done with the hunted IOCs and IOC-IOC edges, or error). Node ids are the CSKG's.
    The analysis itself is not changed by this; it is the website's "Hunter" view of the same algorithm."""
    if ioc_mode() is not Mode.real:
        raise HTTPException(status_code=503, detail="ioc service unavailable: the IOC module is in stub mode")
    unique = {ioc_id(i): i for i in req.iocs}
    try:
        lines = IOCServiceExtractor(ioc_url()).hunt_stream(
            list(unique.items()), ioc_hunt_max_lookups(), req.max_seconds
        )
    except ServiceError as e:
        raise _service_error(e) from e
    return _RelayedStream(lines, media_type="application/x-ndjson")


@app.get("/", include_in_schema=False)
def index() -> FileResponse:
    return FileResponse(WEB_DIR / "index.html")


app.mount("/static", StaticFiles(directory=WEB_DIR), name="static")
