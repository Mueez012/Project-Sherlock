import json
import re
from pathlib import Path

import httpx
import pytest
from fastapi.testclient import TestClient

from threatmamba.api import main
from threatmamba.api.main import app
from threatmamba.clients import IOCServiceExtractor, TTPServiceExtractor

client = TestClient(app)
NOBODY = "http://127.0.0.1:9"  # nothing listens here: connection refused at once, no network needed
FIXTURES = Path(__file__).parent.parent / "fixtures"
FIXTURE = json.loads((FIXTURES / "ttp_predict_response.json").read_text())
IOC_FIXTURE = json.loads((FIXTURES / "ioc_extract_response.json").read_text(encoding="utf-8"))
TACTIC_ORDER = {"TA0001": 3, "TA0002": 4, "TA0011": 12}


def no_cta():  # the TTP service without a trained CTA model
    return httpx.Response(503, json={"detail": "no CTA model"})


def encode_answer(request):
    """The IOC service's SecureBERT step: a 3-number fake vector per IOC id."""
    ids = [i["id"] for i in json.loads(request.content)["iocs"]]
    return httpx.Response(200, json={"dim": 3, "vectors": {i: [0.1, 0.2, 0.3] for i in ids}})


def graph_answer(request):
    """The TTP service's /api/v1/graph: member 0 finds phishing (+ its tactic) in sentence 0."""
    n = len(json.loads(request.content)["sentences"])
    return httpx.Response(
        200,
        json={
            "hits": [{"index": 0, "id": "T1566", "p": 0.9}, {"index": 0, "id": "TA0001", "p": 0.8}],
            "seq_vectors": [{"index": i, "vector": [float(i), 1.0]} for i in range(n)],
            "ttp_vectors": {"T1566": [5.0, 5.0], "TA0001": [6.0, 6.0]},
            "attack": {"tactic_order": TACTIC_ORDER, "technique_tactics": {"T1566": ["TA0001"]}},
            "model": {"member": 0, "threshold": 0.5},
        },
    )


def test_health_stub_mode(monkeypatch):
    monkeypatch.setenv("TM_MODEL_MODE", "stub")
    r = client.get("/health")
    assert r.status_code == 200
    assert r.json()["mode"] == "stub"


def test_health_real_mode_reports_each_service(monkeypatch):
    monkeypatch.setenv("TM_MODEL_MODE", "real")
    monkeypatch.setenv("TM_TTP_URL", NOBODY)
    monkeypatch.setenv("TM_IOC_URL", NOBODY)
    r = client.get("/health")
    assert r.status_code == 200
    assert r.json()["status"] == "degraded"
    assert r.json()["services"] == {"ttp": "down", "ioc": "down"}


def test_real_ttp_that_is_down_is_a_503_naming_it(monkeypatch):
    monkeypatch.setenv("TM_TTP_MODE", "real")
    monkeypatch.setenv("TM_TTP_URL", NOBODY)
    r = client.post("/api/analyze", json={"text": "A spear-phishing email reached the finance team."})
    assert r.status_code == 503
    assert r.json()["detail"].startswith("ttp service unavailable")


def test_real_ioc_that_is_down_is_a_503_naming_it(monkeypatch):
    monkeypatch.setenv("TM_IOC_MODE", "real")
    monkeypatch.setenv("TM_IOC_URL", NOBODY)
    r = client.post("/api/analyze", json={"text": "A spear-phishing email reached the finance team."})
    assert r.status_code == 503
    assert r.json()["detail"].startswith("ioc service unavailable")


def test_real_ioc_with_stub_ttp_sends_the_original_text(monkeypatch):
    monkeypatch.setenv("TM_IOC_MODE", "real")
    seen = {}

    def handler(request):
        if request.url.path == "/v1/encode":
            return encode_answer(request)
        if request.url.path == "/v1/hunt":
            return httpx.Response(200, json={"hunted": [], "edges": []})
        seen["body"] = json.loads(request.content)
        return httpx.Response(200, json=IOC_FIXTURE["response"])

    transport = httpx.MockTransport(handler)
    monkeypatch.setattr(main, "IOCServiceExtractor", lambda url, **kw: IOCServiceExtractor(url, transport, **kw))
    text = IOC_FIXTURE["request"]["text"]
    r = client.post("/api/analyze", json={"text": text})
    assert r.status_code == 200
    body = r.json()
    assert body["mode"] == "mixed"
    # IOC-hunter reads the whole report and is asked about every unit, kept or not
    assert seen["body"] == {"text": text, "sentences": IOC_FIXTURE["request"]["sentences"], "extended_types": False}
    assert len(body["sentences"]) == 4  # the timeline: real sentences only
    indices = {i["value"]: i["sentence_indices"] for i in body["iocs"]}
    contexts = {i["value"]: i["context"] for i in body["iocs"]}
    assert indices["185.220.101.4"] == [1, 3]
    # only in the indicator list: no timeline sentence, and its context is that list line, not a nearby sentence
    assert indices["d41d8cd98f00b204e9800998ecf8427e"] == []
    assert contexts["d41d8cd98f00b204e9800998ecf8427e"] == ["d41d8cd98f00b204e9800998ecf8427e"]


def test_iochunter_adds_hunted_iocs_and_ioc_ioc_edges_to_the_cskg(monkeypatch):
    monkeypatch.setenv("TM_IOC_MODE", "real")
    hunted_ip = "IOC:ipv4:198.51.100.7"
    asked = {}

    def handler(request):
        if request.url.path == "/v1/encode":
            return encode_answer(request)
        if request.url.path == "/v1/hunt":
            asked["hunt"] = json.loads(request.content)
            first = asked["hunt"]["iocs"][0]["id"]
            return httpx.Response(
                200,
                json={
                    "hunted": [
                        {
                            "id": hunted_ip,
                            "type": "ipv4",
                            "value": "198.51.100.7",
                            "context": ["A record"],
                            "hunted_by": "rapiddns.domain_to_ipv4",
                        }
                    ],
                    "edges": [{"src": first, "dst": hunted_ip, "rel": "rapiddns.domain_to_ipv4"}],
                },
            )
        return httpx.Response(200, json=IOC_FIXTURE["response"])

    transport = httpx.MockTransport(handler)
    monkeypatch.setattr(main, "IOCServiceExtractor", lambda url, **kw: IOCServiceExtractor(url, transport, **kw))
    r = client.post("/api/analyze", json={"text": IOC_FIXTURE["request"]["text"]})
    assert r.status_code == 200
    cskg = r.json()["cskg"]
    node = next(n for n in cskg["nodes"] if n["id"] == hunted_ip)
    assert node["attrs"]["hunted_by"] == "rapiddns.domain_to_ipv4" and node["attrs"]["n_sentences"] == 0
    assert [e for e in cskg["edges"] if e["rel"] == "ioc_ioc"]
    assert hunted_ip in cskg["vectors"]


def test_real_ttp_with_stub_ioc_is_mixed_mode(monkeypatch):
    monkeypatch.setenv("TM_TTP_MODE", "real")
    transport = httpx.MockTransport(
        lambda request: (
            graph_answer(request)
            if request.url.path == "/api/v1/graph"
            else no_cta()
            if request.url.path == "/api/v1/attribute"
            else httpx.Response(200, json=FIXTURE)
        )
    )
    monkeypatch.setattr(main, "TTPServiceExtractor", lambda url: TTPServiceExtractor(url, transport))
    r = client.post("/api/analyze", json={"sentences": ["Spear-phishing email arrived.", "C2 was 10.0.0[.]1."]})
    assert r.status_code == 200
    body = r.json()
    assert body["mode"] == "mixed"
    assert {(t["technique_id"], t["sentence_index"]) for t in body["ttps"]} == {
        ("T1566", 0),
        ("TA0001", 0),
        ("TA0002", 0),
    }
    assert body["iocs"][0]["value"] == "10.0.0.1"
    assert body["iocs"][0]["sentence_indices"] == [1]


def test_analyze_returns_contract_shape():
    text = "Spear-phishing led to PowerShell. The C2 server was 10.0.0[.]1."
    r = client.post("/api/analyze", json={"text": text})
    assert r.status_code == 200
    body = r.json()
    assert body["sentences"] == ["Spear-phishing led to PowerShell.", "The C2 server was 10.0.0[.]1."]
    assert body["text"] == text
    assert [text[s["start"] : s["end"]] for s in body["spans"]] == body["sentences"]
    assert {t["technique_id"] for t in body["ttps"]} == {"T1566", "T1059", "T1071"}
    assert body["iocs"][0]["value"] == "10.0.0.1"
    assert body["attribution"] is None


def test_stub_mode_builds_the_cskg_structure_without_vectors():
    text = "Spear-phishing led to PowerShell. The C2 server was 10.0.0[.]1."
    g = client.post("/api/analyze", json={"text": text}).json()["cskg"]
    ids = {n["id"]: n["type"] for n in g["nodes"]}
    assert ids["S0"] == ids["S1"] == "SEQ" and ids["T1566"] == "TTP" and ids["IOC:ipv4:10.0.0.1"] == "IOC"
    rels = {(e["src"], e["dst"], e["rel"]) for e in g["edges"]}
    assert ("S0", "S1", "temporal") in rels
    assert ("S1", "IOC:ipv4:10.0.0.1", "dependency") in rels
    assert {e["dst"] for e in g["edges"] if e["src"] == "IOC:ipv4:10.0.0.1" and e["rel"] == "ioc_ttp"} == {
        "T1566",
        "T1059",
        "T1071",
    }  # 3 nearest techniques
    assert g["vectors"] == {}  # no model in stub mode


def test_real_mode_cskg_uses_the_single_model_and_secure_bert_vectors(monkeypatch):
    monkeypatch.setenv("TM_MODEL_MODE", "real")
    ttp = httpx.MockTransport(
        lambda request: (
            graph_answer(request)
            if request.url.path == "/api/v1/graph"
            else no_cta()
            if request.url.path == "/api/v1/attribute"
            else httpx.Response(200, json=FIXTURE)
        )
    )
    ioc = httpx.MockTransport(
        lambda request: (
            encode_answer(request)
            if request.url.path == "/v1/encode"
            else httpx.Response(200, json=IOC_FIXTURE["response"])
        )
    )
    monkeypatch.setattr(main, "TTPServiceExtractor", lambda url: TTPServiceExtractor(url, ttp))
    monkeypatch.setattr(main, "IOCServiceExtractor", lambda url, **kw: IOCServiceExtractor(url, ioc, **kw))
    body = client.post("/api/analyze", json={"text": IOC_FIXTURE["request"]["text"]}).json()
    g = body["cskg"]
    # the graph's TTPs come from /graph (member 0), not from /predict's ensemble labels
    assert {n["id"] for n in g["nodes"] if n["type"] == "TTP"} == {"T1566", "TA0001"}
    assert ("TA0001", "T1566", "subsumption") in {(e["src"], e["dst"], e["rel"]) for e in g["edges"]}
    assert g["vectors"]["S1"] == [1.0, 1.0] and g["vectors"]["T1566"] == [5.0, 5.0]
    iocs = [n["id"] for n in g["nodes"] if n["type"] == "IOC"]
    assert iocs and all(g["vectors"][i] == [0.1, 0.2, 0.3] for i in iocs)  # every IOC got its SecureBERT vector


def test_analyze_uses_given_sentences_unchanged():
    sents = ["J", "Spear-phishing email arrived"]
    r = client.post("/api/analyze", json={"sentences": sents})
    assert r.status_code == 200
    body = r.json()
    assert body["sentences"] == sents
    assert {(t["technique_id"], t["sentence_index"]) for t in body["ttps"]} == {("T1566", 1)}


@pytest.mark.parametrize("payload", [{"text": ""}, {"sentences": []}, {}])
def test_analyze_rejects_empty_input(payload):
    assert client.post("/api/analyze", json=payload).status_code == 422


def test_interface_is_served():
    r = client.get("/")
    assert r.status_code == 200
    assert "Analyze report" in r.text


def test_openapi_lists_endpoints():
    paths = client.get("/openapi.json").json()["paths"]
    assert "/api/analyze" in paths and "/health" in paths


def test_real_mode_attribution_comes_from_the_ttp_service(monkeypatch):
    monkeypatch.setenv("TM_MODEL_MODE", "real")
    sent = {}

    def ttp_handler(request):
        if request.url.path == "/api/v1/graph":
            return graph_answer(request)
        if request.url.path == "/api/v1/attribute":
            sent.update(json.loads(request.content))
            return httpx.Response(
                200,
                json={
                    "ranked": [{"actor": "APT29", "score": 0.81}, {"actor": "APT28", "score": 0.1}],
                    "model": "threatmamba-cta graph pool of 5 + word classifier [ours]",
                    "explanation": {
                        "actor": "APT29",
                        "sentences": [],
                        "nodes": [
                            {"id": "WORD:turla", "contribution": 0.3, "sentence_index": 0},
                            {"id": "SW:S0126:ComRAT", "contribution": 0.2, "sentence_index": 1},
                            {"id": "VICTIM:Russia", "contribution": 0.1, "sentence_index": 0},
                            {"id": "T1566", "contribution": 0.05, "sentence_index": 0},
                            {"id": "IOC:domain:evil.example", "contribution": 0.04, "sentence_index": 1},
                        ],
                    },
                    "components": {
                        "w_text": 0.8,
                        "T": 0.05,
                        "graph": [],
                        "text": [],
                        "graph_kind": "pool",
                        "members": [{"name": "m0", "top": {"actor": "APT29", "score": 0.6}}],
                    },
                },
            )
        return httpx.Response(200, json=FIXTURE)

    ttp = httpx.MockTransport(ttp_handler)
    monkeypatch.setattr(main, "TTPServiceExtractor", lambda url: TTPServiceExtractor(url, ttp))
    monkeypatch.setattr(main, "ioc_mode", lambda: main.Mode.stub)
    body = client.post("/api/analyze", json={"text": "They sent a phishing email. It ran a script."}).json()
    assert body["attribution"]["ranked"][0] == {"actor": "APT29", "score": 0.81}
    assert body["attribution"]["explanation"]["actor"] == "APT29"
    assert sent["cskg"]["vectors"]["S0"] == [0.0, 1.0]  # the hub sends the CSKG it built, vectors included
    assert sent["sentences"] == body["sentences"]  # and the timeline sentences, for the fusion's word model
    # only the paper's answer is passed on: public model name, no per-model breakdown, TTP/IOC nodes only
    assert body["attribution"]["model"] == "threatmamba-cta"
    assert "components" not in body["attribution"]
    assert [n["id"] for n in body["attribution"]["explanation"]["nodes"]] == ["T1566", "IOC:domain:evil.example"]
    assert not re.search(r"pool|member|classifier|fusion|ours", json.dumps(body["attribution"]), re.I)


def test_no_attribution_without_a_trained_cta_model(monkeypatch):
    monkeypatch.setenv("TM_MODEL_MODE", "real")
    ttp = httpx.MockTransport(
        lambda request: (
            graph_answer(request)
            if request.url.path == "/api/v1/graph"
            else no_cta()
            if request.url.path == "/api/v1/attribute"
            else httpx.Response(200, json=FIXTURE)
        )
    )
    monkeypatch.setattr(main, "TTPServiceExtractor", lambda url: TTPServiceExtractor(url, ttp))
    monkeypatch.setattr(main, "ioc_mode", lambda: main.Mode.stub)
    body = client.post("/api/analyze", json={"text": "They sent a phishing email. It ran a script."}).json()
    assert body["attribution"] is None


def test_stub_mode_has_no_attribution():
    assert client.post("/api/analyze", json={"text": "They sent a phishing email."}).json()["attribution"] is None


def test_hunt_stream_passes_the_ioc_services_lines_on_with_cskg_ids(monkeypatch):
    monkeypatch.setenv("TM_IOC_MODE", "real")
    monkeypatch.setenv("TM_IOC_HUNT_MAX_LOOKUPS", "7")
    asked = {}
    stream = (
        b'{"event": "start", "iocs": 2}\n'
        b'{"event": "step", "ioc": "IOC:domain:evil.example", "admitted": true}\n'
        b'{"event": "done", "hunted": [], "edges": [], "stopped": ""}\n'
    )

    def handler(request):
        asked["path"], asked["body"] = request.url.path, json.loads(request.content)
        return httpx.Response(200, content=stream, headers={"content-type": "application/x-ndjson"})

    transport = httpx.MockTransport(handler)
    monkeypatch.setattr(main, "IOCServiceExtractor", lambda url, **kw: IOCServiceExtractor(url, transport, **kw))
    iocs = [
        {"type": "domain", "value": "evil.example", "context": ["c2 domain"]},
        {"type": "ipv4", "value": "192.0.2.10"},
    ]
    r = client.post("/api/hunt/stream", json={"iocs": iocs, "max_seconds": 120})
    assert r.status_code == 200 and r.content == stream
    assert asked["path"] == "/v1/hunt/stream"
    assert asked["body"]["max_seconds"] == 120 and asked["body"]["max_lookups"] == 7
    assert [i["id"] for i in asked["body"]["iocs"]] == ["IOC:domain:evil.example", "IOC:ipv4:192.0.2.10"]


def test_hunt_stream_is_a_503_in_stub_mode_or_when_the_ioc_service_is_down(monkeypatch):
    body = {"iocs": [{"type": "domain", "value": "evil.example"}]}
    assert client.post("/api/hunt/stream", json=body).status_code == 503  # stub mode: there is no IOC service to ask
    monkeypatch.setenv("TM_IOC_MODE", "real")
    monkeypatch.setenv("TM_IOC_URL", NOBODY)
    r = client.post("/api/hunt/stream", json=body)
    assert r.status_code == 503 and r.json()["detail"].startswith("ioc service unavailable")


def test_hunt_stream_closes_the_ioc_services_stream_as_soon_as_the_reader_leaves():
    """The reader of /api/hunt/stream goes away mid-hunt: the stream from the IOC service is closed right then (that
    is what tells the service to stop hunting), also while something else still holds on to it."""
    import asyncio
    import time

    from threatmamba.api.main import _RelayedStream

    closed = []

    def lines():
        try:
            while True:  # a hunt that never ends by itself
                time.sleep(0.01)
                yield b'{"event": "step"}\n'
        finally:
            closed.append(True)

    source = lines()  # kept here on purpose: closing must not wait for Python to drop the last reference

    async def receive():
        await asyncio.sleep(0.05)
        return {"type": "http.disconnect"}

    async def send(message):
        pass

    scope = {"type": "http", "asgi": {"spec_version": "2.3"}}
    asyncio.run(_RelayedStream(source, media_type="application/x-ndjson")(scope, receive, send))
    assert closed == [True]
