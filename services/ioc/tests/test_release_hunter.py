"""release_hunter: Algorithm 1 with the authors' released policy, tested offline with a fake web."""
from ioc_hunter import release_hunter as rh

H1, H2, H3 = "a" * 32, "b" * 32, "c" * 32


def fake(table):
    calls = []

    def lookup(method, kind, value):
        calls.append((method, value))
        return table.get((method, value), [])
    return lookup, calls


def seeds(*vals):
    return [{"value": v, "type": t, "context": ""} for t, v in vals]


def test_closed_loop_edges_between_seeds_and_one_call_per_hash():
    lookup, calls = fake({("pulse_cooccurrence_lookup", H1): [("md5", H2, {"pulse_count": 1, "pulses": ["p"]}),
                                                               ("md5", H3, {"pulse_count": 1, "pulses": ["p"]})]})
    g = rh.hunt(seeds(("md5", H1), ("md5", H2), ("md5", H3)), lookup=lookup)
    assert g["stats"]["edges"] == 2 and g["stats"]["closed_loop_edges"] == 2
    assert g["stats"]["edges_between_seeds"] == 2 and g["stats"]["novel_nodes"] == 0
    assert [m for m, _ in calls] == ["pulse_cooccurrence_lookup"] * 3          # hashes: one method each


def test_max_edges_per_call_prefers_seeds_then_most_shared_pulses():
    outs = [("md5", f"{i:032x}", {"pulse_count": i, "pulses": []}) for i in range(1, 9)] + \
           [("md5", H2, {"pulse_count": 1, "pulses": []})]
    lookup, _ = fake({("pulse_cooccurrence_lookup", H1): outs})
    g = rh.hunt(seeds(("md5", H1), ("md5", H2)), lookup=lookup)
    first = [e for e in g["edges"] if e["src"] == H1]
    assert len(first) == 5
    assert first[0]["dst"] == H2 and first[0]["closed_loop"]                     # the seed comes first
    assert [e["dst"] for e in first[1:]] == [f"{i:032x}" for i in (8, 7, 6, 5)]  # then most shared pulses
    assert all(not e["closed_loop"] for e in first[1:])


def test_line26_admission_novel_nodes_and_budgets():
    S2 = "d" * 32
    table = {("pulse_cooccurrence_lookup", H1): [("md5", S2, {"pulse_count": 1, "pulses": []}),
                                                  ("md5", H2, {"pulse_count": 1, "pulses": []})],
             ("pulse_cooccurrence_lookup", H2): [("md5", H3, {"pulse_count": 1, "pulses": []})]}
    lookup, calls = fake(table)
    g = rh.hunt(seeds(("md5", H1), ("md5", S2)), lookup=lookup)
    assert {n["value"] for n in g["nodes"]} == {H1, S2, H2}      # H2 admitted with S2; H3 not (nothing waiting)
    assert ("pulse_cooccurrence_lookup", H2) in calls             # the new IOC is hunted in turn
    lookup, _ = fake(table)
    g = rh.hunt(seeds(("md5", H1)), lookup=lookup)                # H1's outputs meet no waiting IOC: no growth
    assert g["stats"]["nodes"] == 1 and g["stats"]["edges"] == 0
    lookup, _ = fake(table)
    g = rh.hunt(seeds(("md5", H1), ("md5", S2)), lookup=lookup, policy=rh.Policy(max_calls=1))
    assert g["stats"]["calls"] == 1 and g["stats"]["stopped"] == "max_calls"
    lookup, _ = fake(table)
    g = rh.hunt(seeds(("md5", H1), ("md5", S2)), lookup=lookup, policy=rh.Policy(max_nodes=2))
    assert g["stats"]["nodes"] == 2 and g["stats"]["novel_dropped"] == 1
    lookup, _ = fake(table)
    g = rh.hunt(seeds(("md5", H1), ("md5", S2)), lookup=lookup, policy=rh.Policy(novel_policy="none"))
    assert g["stats"]["nodes"] == 2 and g["stats"]["edges"] == 1


def test_domain_tries_every_method_cve_and_private_ips_are_not_looked_up():
    lookup, calls = fake({("passive_dns_lookup", "evil.example"): [("ipv4", "8.8.4.4", {})]})
    g = rh.hunt(seeds(("domain", "evil.example"), ("ipv4", "8.8.4.4"), ("ipv4", "10.0.0.1"),
                      ("cve", "CVE-2017-0199")), lookup=lookup)
    assert [m for m, v in calls if v == "evil.example"] == ["pulse_cooccurrence_lookup", "passive_dns_lookup",
                                                            "url_list_lookup", "subdomain_lookup",
                                                            "domain_dns_lookup"]
    assert not any(v in {"10.0.0.1", "CVE-2017-0199"} for _, v in calls)
    assert [e["method"] for e in g["edges"]] == ["passive_dns_lookup"]


def test_rapiddns_table_parsing():
    body = ("<table><tr><th>Domain</th></tr><tr><td>1</td></tr>"
            "<tr><td>a.evil.example</td><td>1.2.3.4</td><td>A</td><td>2026-01-01</td></tr></table>")
    rows = rh._rapiddns_rows(body)
    assert rows[-1] == ["a.evil.example", "1.2.3.4", "A", "2026-01-01"]
