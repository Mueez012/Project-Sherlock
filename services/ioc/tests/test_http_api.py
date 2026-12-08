"""The HTTP door the hub calls. Offline extraction and lookup validation."""

import pytest

pytest.importorskip("fastapi")
pytest.importorskip("ioc_finder")

from fastapi.testclient import TestClient  # noqa: E402

from ioc_hunter import http_api  # noqa: E402
from ioc_hunter.http_api import app  # noqa: E402

client = TestClient(app)
REPORT = (
    "The loader beaconed to 185.220.101[.]4 every hour.\n"
    "It ran on Adobe Flash Player 11.2.202.228 and later versions.\n"
    "References\n"
    "https://www.vendor-blog.com/analysis/report.html\n"
)


@pytest.fixture(autouse=True)
def isolated_lookup_store(tmp_path, monkeypatch):
    """Use a temporary evidence store instead of the container's /data path."""
    monkeypatch.setenv("IOC_HUNTER_STORE", str(tmp_path))
    monkeypatch.setattr(http_api, "_client", None)


def test_health():
    assert client.get("/health").json()["status"] == "ok"


def test_extract_returns_extract_report_unchanged():
    body = client.post("/v1/extract", json={"text": REPORT}).json()
    assert set(body) == {
        "source",
        "original_text",
        "retained_text",
        "excluded_sections",
        "sentences",
        "matches",
        "iocs",
    }
    assert {(i["type"], i["value"]) for i in body["iocs"]} == {
        ("ipv4", "185.220.101.4")
    }
    assert body["excluded_sections"][0]["heading"] == "References"


def test_extract_matches_the_hubs_sentences_one_list_each():
    sentences = REPORT.strip().split("\n")
    body = client.post(
        "/v1/extract", json={"text": REPORT, "sentences": sentences}
    ).json()
    assert len(body["sentence_matches"]) == len(sentences)
    assert body["sentence_matches"][0] == [["ipv4", "185.220.101.4"]]
    assert body["sentence_matches"][1] == []  # A software version, not an IP.


def test_bad_input_is_422(monkeypatch):
    def unexpected_request(*args, **kwargs):
        raise AssertionError("Invalid lookup input must not make a provider request")

    monkeypatch.setattr(http_api.LookupClient, "_run", unexpected_request)
    assert client.post("/v1/extract", json={"text": 5}).status_code == 422
    wrong_type = {
        "value": "evil.com",
        "type": "ipv4",
        "method": "rapiddns.domain_to_ipv4",
    }
    assert client.post("/v1/lookup", json=wrong_type).status_code == 422


def test_methods_lists_the_catalogue():
    ids = {
        m["id"]
        for m in client.get(
            "/v1/methods", params={"implemented_only": True}
        ).json()
    }
    assert "rapiddns.domain_to_ipv4" in ids


def test_hunt_stream_reports_steps_then_the_result(monkeypatch):
    """POST /v1/hunt/stream: JSON lines (start, steps, done) with the hub's ids; the budget is capped by the service."""
    import json as _json

    from ioc_hunter import algorithm1

    def fake_hunt(iocs, client, selector, *, max_lookups, max_seconds, wait_budget, on_step, should_stop):
        fake_hunt.max_seconds = max_seconds
        on_step({"rating": 2, "model": "fake"})
        on_step({"ioc": "IOC:domain:evil.example", "round": 0, "method": "rapiddns.domain_to_ipv4", "status": "ok",
                 "outputs": 1, "admitted": True, "lookup_id": "x", "cached": False,
                 "found": ["IOC:ipv4:192.0.2.10"], "matched": ["IOC:ipv4:192.0.2.10"]})
        return {"nodes": [{"id": "IOC:domain:evil.example", "type": "domain", "value": "evil.example", "context": [],
                           "origin": "report"},
                          {"id": "IOC:ipv4:192.0.2.10", "type": "ipv4", "value": "192.0.2.10", "context": [],
                           "origin": "report"}],
                "edges": [{"src": "IOC:domain:evil.example", "dst": "IOC:ipv4:192.0.2.10",
                           "method": "rapiddns.domain_to_ipv4"}],
                "lookups": 1, "stopped": "", "llm": {"model": "fake"}}

    monkeypatch.setattr(algorithm1, "hunt", fake_hunt)
    monkeypatch.setenv("IOC_HUNTER_MAX_SECONDS", "300")
    body = {"iocs": [{"id": "a", "type": "domain", "value": "evil.example"},
                     {"id": "b", "type": "ipv4", "value": "192.0.2.10"}], "max_seconds": 9999}
    response = client.post("/v1/hunt/stream", json=body)
    events = [_json.loads(line) for line in response.text.splitlines()]
    assert [e["event"] for e in events] == ["start", "step", "step", "done"]
    assert fake_hunt.max_seconds == 300 and events[0]["max_seconds"] == 300          # never longer than the service's own
    assert events[2]["ioc"] == "a" and events[2]["matched"] == ["b"] and events[2]["admitted"]
    assert events[3]["edges"] == [{"src": "a", "dst": "b", "rel": "rapiddns.domain_to_ipv4"}] and events[3]["stopped"] == ""


def test_hunt_stream_reports_a_failure_in_the_stream(monkeypatch):
    from ioc_hunter import algorithm1

    def broken(*args, **kwargs):
        raise RuntimeError("GROQ_API_KEY is not set")

    monkeypatch.setattr(algorithm1, "hunt", broken)
    response = client.post("/v1/hunt/stream", json={"iocs": [{"id": "a", "type": "domain", "value": "evil.example"}]})
    assert response.text.splitlines()[-1] == '{"event": "error", "detail": "GROQ_API_KEY is not set"}'


def test_hunt_stream_stops_the_hunt_when_the_reader_leaves(monkeypatch):
    """A real server and a real connection: the client reads two lines and closes; the hunt must end soon after."""
    import socket
    import threading
    import time

    import httpx
    uvicorn = pytest.importorskip("uvicorn")

    from ioc_hunter import algorithm1

    state = {"ended": None}

    def slow_hunt(iocs, client, selector, *, max_lookups, max_seconds, wait_budget, on_step, should_stop):
        started = time.monotonic()
        while not should_stop() and time.monotonic() - started < 30:      # 30 s: a hunt nobody stops
            on_step({"ioc": "IOC:domain:evil.example", "skipped": "test step"})
            time.sleep(0.05)
        state["ended"] = "stopped" if should_stop() else "ran to the end"
        return {"nodes": [], "edges": [], "lookups": 0, "stopped": "stopped by the caller", "llm": {"model": "fake"}}

    monkeypatch.setattr(algorithm1, "hunt", slow_hunt)
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        port = s.getsockname()[1]
    server = uvicorn.Server(uvicorn.Config(app, host="127.0.0.1", port=port, log_level="error"))
    thread = threading.Thread(target=server.run, daemon=True)
    thread.start()
    try:
        for _ in range(100):
            if server.started:
                break
            time.sleep(0.05)
        body = {"iocs": [{"id": "a", "type": "domain", "value": "evil.example"}]}
        with httpx.stream("POST", f"http://127.0.0.1:{port}/v1/hunt/stream", json=body, timeout=10) as response:
            lines = response.iter_lines()
            assert '"start"' in next(lines) and '"step"' in next(lines)
        for _ in range(100):                                               # up to 5 s for the service to notice
            if state["ended"]:
                break
            time.sleep(0.05)
        assert state["ended"] == "stopped"
    finally:
        server.should_exit = True
        thread.join(timeout=5)
