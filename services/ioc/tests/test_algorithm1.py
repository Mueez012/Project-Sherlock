"""Algorithm 1 (ioc_hunter.algorithm1) with a fake lookup client and a fake LLM: no network."""
from types import SimpleNamespace

from ioc_hunter.algorithm1 import T_TRY, eq1, hunt
from ioc_hunter.models import IOC


class FakeClient:
    def __init__(self, answers):
        self.answers, self.calls = answers, []

    def lookup_detailed(self, ioc, method):
        self.calls.append((ioc.value, method))
        outs = [IOC(v, t, [f"page says {v}"]) for t, v in self.answers.get((ioc.value, method), [])]
        return SimpleNamespace(outputs=outs, status="ok" if outs else "empty", id=f"{ioc.value}|{method}")


class FakeSelector:
    model, calls = "fake", 0

    def __init__(self, keep):
        self.keep = keep

    def rate(self, items):
        self.calls += 1
        return {(it["key"], m): (90 if m in self.keep else 10) for it in items for m in it["methods"]}


def test_eq1_ties_before_any_try_and_explores_untried_after():
    assert eq1({"a": 0, "b": 0}, {"a": 0, "b": 0}, ["a", "b"]) == {"a": 0.0, "b": 0.0}
    s = eq1({"a": 3, "b": 0}, {"a": 3, "b": 0}, ["a", "b"])
    assert s["b"] > s["a"]


def test_admission_adds_all_outputs_and_edges_when_one_is_a_known_candidate():
    # evil.example resolves to the report's own IP 192.0.2.10 (known, unused) plus a new IP: both are added
    client = FakeClient({("evil.example", "rapiddns.domain_to_ipv4"): [("ipv4", "192.0.2.10"), ("ipv4", "198.51.100.7")]})
    g = hunt([IOC("evil.example", "domain", ["c2 domain"]), IOC("192.0.2.10", "ipv4", ["c2 ip"])], client,
             FakeSelector({"rapiddns.domain_to_ipv4"}))
    ids = {n["id"]: n for n in g["nodes"]}
    assert "IOC:ipv4:198.51.100.7" in ids and ids["IOC:ipv4:198.51.100.7"]["origin"] == "hunted:rapiddns.domain_to_ipv4"
    assert {(e["src"], e["dst"]) for e in g["edges"]} == {
        ("IOC:domain:evil.example", "IOC:ipv4:192.0.2.10"), ("IOC:domain:evil.example", "IOC:ipv4:198.51.100.7")}
    assert g["history"]["coverage"]["rapiddns.domain_to_ipv4"] == T_TRY        # every round admitted (line 34)
    assert g["history"]["tried"]["rapiddns.domain_to_ipv4"] == T_TRY           # line 37
    assert client.calls.count(("evil.example", "rapiddns.domain_to_ipv4")) == 1  # later rounds reuse the result


def test_no_admission_when_outputs_miss_every_candidate():
    client = FakeClient({("evil.example", "rapiddns.domain_to_ipv4"): [("ipv4", "203.0.113.9")]})
    g = hunt([IOC("evil.example", "domain"), IOC("192.0.2.10", "ipv4")], client,
             FakeSelector({"rapiddns.domain_to_ipv4"}))
    assert len(g["nodes"]) == 2 and g["edges"] == []


def test_single_ioc_report_needs_no_lookup():
    client = FakeClient({})
    g = hunt([IOC("evil.example", "domain")], client, FakeSelector(set()))
    assert client.calls == [] and g["lookups"] == 0


def test_llm_choice_limits_the_methods_run():
    client = FakeClient({})
    hunt([IOC("evil.example", "domain"), IOC("192.0.2.10", "ipv4")], client, FakeSelector({"alienvault.domain_to_url"}))
    assert {m for v, m in client.calls if v == "evil.example"} == {"alienvault.domain_to_url"}


def test_private_ips_and_well_known_sites_are_not_hunted():
    from ioc_hunter.algorithm1 import unhuntable
    assert unhuntable("ipv4", "192.168.56.101") and unhuntable("ipv4", "127.0.0.1")
    assert unhuntable("url", "http://192.168.56.103/Check-VM.ps1")
    assert unhuntable("domain", "www.google.com") and unhuntable("url", "https://github.com/lightos/Panoptic")
    assert not unhuntable("ipv4", "91.193.18.120") and not unhuntable("domain", "buy-new-car.com")
    client = FakeClient({("192.168.1.1", "rapiddns.ipv4_to_domain"): [("domain", "evil.example")]})
    g = hunt([IOC("192.168.1.1", "ipv4"), IOC("evil.example", "domain")], client, FakeSelector(set()))
    assert not [c for c in client.calls if c[0] == "192.168.1.1"]
    assert any(s.get("skipped") == "private or reserved address" for s in g["steps"])


def test_time_budget_stops_the_hunt_and_keeps_the_graph():
    client = FakeClient({("evil.example", "rapiddns.domain_to_ipv4"): [("ipv4", "192.0.2.10")]})
    iocs = [IOC("evil.example", "domain"), IOC("192.0.2.10", "ipv4")]
    g = hunt(iocs, client, FakeSelector({"rapiddns.domain_to_ipv4"}), max_seconds=0, log=lambda _: None)
    assert g["stopped"] == "time budget used up" and client.calls == [] and len(g["nodes"]) == 2
    g = hunt(iocs, client, FakeSelector({"rapiddns.domain_to_ipv4"}), max_seconds=600)
    assert g["stopped"] == "" and g["edges"]


def test_on_step_reports_every_step_live_and_changes_nothing():
    answers = {("evil.example", "rapiddns.domain_to_ipv4"): [("ipv4", "192.0.2.10"), ("ipv4", "198.51.100.7")]}
    iocs = [IOC("evil.example", "domain"), IOC("192.0.2.10", "ipv4")]
    quiet = hunt(iocs, FakeClient(answers), FakeSelector({"rapiddns.domain_to_ipv4"}))
    seen = []
    live = hunt(iocs, FakeClient(answers), FakeSelector({"rapiddns.domain_to_ipv4"}), on_step=seen.append)
    assert live["steps"] == quiet["steps"] and live["edges"] == quiet["edges"]
    assert seen[0] == {"rating": 2, "model": "fake"}                        # the LLM call is announced first
    first = next(s for s in seen if s.get("method") == "rapiddns.domain_to_ipv4")
    assert first["admitted"] and first["matched"] == ["IOC:ipv4:192.0.2.10"] and not first["cached"]
    assert set(first["found"]) == {"IOC:ipv4:192.0.2.10", "IOC:ipv4:198.51.100.7"}
    assert [s for s in seen if "rating" not in s] == [
        {**a, **{k: b[k] for k in ("cached", "found", "matched") if k in b}}
        for a, b in zip(live["steps"], [s for s in seen if "rating" not in s])]


def test_should_stop_ends_the_hunt_before_the_next_lookup_and_keeps_the_graph():
    answers = {("evil.example", "rapiddns.domain_to_ipv4"): [("ipv4", "192.0.2.10")]}
    iocs = [IOC("evil.example", "domain"), IOC("other.example", "domain"), IOC("192.0.2.10", "ipv4")]
    client = FakeClient(answers)
    g = hunt(iocs, client, FakeSelector({"rapiddns.domain_to_ipv4"}), log=lambda _: None,
             should_stop=lambda: bool(client.calls))                       # the caller leaves after the first lookup
    assert g["stopped"] == "stopped by the caller"
    assert client.calls == [("evil.example", "rapiddns.domain_to_ipv4")]    # other.example is never looked up
    assert g["edges"] and len(g["nodes"]) == 3                              # what that lookup found is kept
    g = hunt(iocs, FakeClient(answers), FakeSelector({"rapiddns.domain_to_ipv4"}), should_stop=lambda: False)
    assert g["stopped"] == "" and g["edges"]
