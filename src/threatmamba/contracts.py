"""Shared data contracts between modules. Change these only by PR reviewed by every module owner.

Flow:  D2Report (datasets/d2_model_ready) -> TTPExtractor -> [TTPHit]
                                          -> IOCExtractor/IOCHunter -> [IOC], [IOCEdge]
                                          -> CSKG builder -> CSKG  -> attribution -> Attribution
"""

from __future__ import annotations

from enum import StrEnum
from typing import Annotated

from pydantic import BaseModel, Field, model_validator


class D2Report(BaseModel):
    """One line of datasets/d2_model_ready/{train,valid,test}.jsonl (written by datasets/scripts/clean_d2.py)."""

    report_id: int = Field(ge=1, description="line number of the report in the raw CTI2Attacker.csv")
    group: str = Field(min_length=1)
    label: int = Field(ge=0, le=24)
    cut_by_excel: bool
    text: str = Field(min_length=1)
    sentences: list[str] = Field(min_length=1, description="the report split by threatmamba.text.split_sentences")
    spans: list[tuple[int, int]] = Field(
        min_length=1, description="where each sentence is in text: text[start:end] (character positions, end exclusive)"
    )


class IOCType(StrEnum):
    """Every type IOC-hunter can produce (ioc_hunter.models.normalize), so nothing it returns is rejected.

    Its extraction emits ipv4, ipv6, domain, url, md5, sha1, sha256 (plus email and cve with extended types);
    lookups add port, protocol, geo_location, filename and the rest.
    """

    ipv4 = "ipv4"
    ipv6 = "ipv6"
    domain = "domain"
    url = "url"
    md5 = "md5"
    sha1 = "sha1"
    sha256 = "sha256"
    email = "email"
    cve = "cve"
    port = "port"
    protocol = "protocol"
    geo_location = "geo_location"
    filename = "filename"
    registry = "registry"
    command_api = "command_api"
    account = "account"
    header = "header"
    fingerprint = "fingerprint"
    path = "path"
    time = "time"
    mac = "mac"
    technique = "technique"
    tactic = "tactic"


class IOC(BaseModel):
    """One indicator of compromise.

    sentence_indices are timeline sentence numbers: every sentence the indicator appears in, sorted. They are empty
    when it appears only outside sentences (a table row, a heading, a list line) or was found by an online lookup.
    context is the text of every place it appears: its sentences, table rows or lines (the paper's "original text
    passage"). source names the extractor.
    """

    type: IOCType
    value: str = Field(min_length=1)
    sentence_indices: list[Annotated[int, Field(ge=0)]] = Field(default_factory=list)
    context: list[str] = Field(default_factory=list)
    source: str = ""


class IOCEdge(BaseModel):
    """IOC-to-IOC relation found by IOCHunter; rel is the hunting function name (paper Fig. 3)."""

    src: str
    dst: str
    rel: str


class TTPHit(BaseModel):
    """One ATT&CK label found in one sentence: a technique (T1566) or a tactic (TA0001), never a sub-technique."""

    technique_id: str = Field(pattern=r"^TA?\d{4}$")
    score: float = Field(ge=0.0, le=1.0)
    sentence_index: int = Field(ge=0)


class NodeType(StrEnum):
    IOC = "IOC"
    TTP = "TTP"
    SEQ = "SEQ"


class Node(BaseModel):
    id: str
    type: NodeType
    attrs: dict[str, str | float | int] = {}


class Edge(BaseModel):
    src: str
    dst: str
    rel: str


class CSKG(BaseModel):
    """Phase 2 output: graphs/<doc_id>.json. vectors, when present, maps a node id to its vector: 48 numbers for
    timeline (Eq. 6) and TTP (Eq. 4) nodes, 768 for IOC nodes (SecureBERT on the IOC's context)."""

    doc_id: str
    nodes: list[Node]
    edges: list[Edge]
    vectors: dict[str, list[float]] = Field(default_factory=dict)


class ActorScore(BaseModel):
    actor: str
    score: float = Field(ge=0.0, le=1.0)


class Attribution(BaseModel):
    ranked: list[ActorScore]
    model: str
    explanation: dict | None = Field(
        default=None, description="paper Eq. 21-23: the sentences and TTP/IOC nodes that point at the top actor"
    )


class AnalyzeRequest(BaseModel):
    """Raw text, which the hub splits, or sentences already split (e.g. a D2 report), which are used unchanged."""

    text: str | None = Field(default=None, min_length=1, max_length=200_000)
    sentences: list[str] | None = Field(default=None, min_length=1, max_length=20_000)

    @model_validator(mode="after")
    def _text_or_sentences(self) -> AnalyzeRequest:
        if self.text is None and self.sentences is None:
            raise ValueError("send text or sentences")
        return self


class HuntRequest(BaseModel):
    """A report's indicators to hunt with IOCHunter (POST /api/hunt/stream). max_seconds asks for a shorter time
    budget than the IOC service's own; the service never allows a longer one."""

    iocs: list[IOC] = Field(min_length=1, max_length=500)
    max_seconds: float | None = Field(default=None, gt=0)


class SentenceSpan(BaseModel):
    """Where a timeline sentence sits in the analysed text: text[start:end], and its page for a PDF."""

    start: int = Field(ge=0)
    end: int = Field(ge=0)
    page: int | None = Field(default=None, ge=1)


class AnalyzeResponse(BaseModel):
    """sentences is the timeline: real sentences only, in order (headings, indicator lists and fragments are left
    out). TTP sentence_index and IOC sentence_indices count into it. text is the text that spans index (the file's
    extracted text, or the text sent); both are None for pre-split input. declared_ttps lists the ATT&CK ids a STIX
    bundle declares, which the model never sees. warnings are the file reader's notes (e.g. page headers removed).
    """

    mode: str
    sentences: list[str]
    ttps: list[TTPHit]
    iocs: list[IOC]
    cskg: CSKG | None = None
    attribution: Attribution | None = None
    text: str | None = None
    spans: list[SentenceSpan] | None = None
    declared_ttps: list[str] = Field(default_factory=list)
    warnings: list[str] = Field(default_factory=list)
