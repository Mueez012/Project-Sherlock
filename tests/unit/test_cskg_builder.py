"""CSKG builder: the TTP part of the graph (timeline, TTP nodes, their edges) on a hand-made report."""

import pytest

from threatmamba.contracts import IOC, NodeType, TTPHit
from threatmamba.cskg.builder import RELATIONS, build_cskg, nearest_techniques

ORDER = {"TA0043": 1, "TA0001": 3, "TA0002": 4, "TA0003": 5, "TA0011": 12}
TECH = {
    "T1566": ["TA0001"],  # Phishing: Initial Access
    "T1059": ["TA0002"],  # Command and Scripting Interpreter: Execution
    "T1078": ["TA0001", "TA0003"],  # Valid Accounts: several tactics
    "T1071": ["TA0011"],  # Application Layer Protocol: Command and Control
}


def hit(label, sentence, score=0.9):
    return TTPHit(technique_id=label, score=score, sentence_index=sentence)


# sentence 0: phishing; 1: nothing; 2: script + valid accounts; 3: phishing again + C2 (tactic C2 not found)
HITS = [
    hit("TA0001", 0),
    hit("T1566", 0),
    hit("TA0002", 2),
    hit("T1059", 2, 0.7),
    hit("T1078", 2, 0.6),
    hit("T1566", 3, 0.95),
    hit("T1071", 3),
]


def edges(graph, rel):
    return [(e.src, e.dst) for e in graph.edges if e.rel == rel]


@pytest.fixture
def graph():
    return build_cskg("r1", 4, HITS, TECH, ORDER)


def test_one_timeline_node_per_sentence_even_without_ttps(graph):
    seq = [n.id for n in graph.nodes if n.type == NodeType.SEQ]
    assert seq == ["S0", "S1", "S2", "S3"]


def test_one_ttp_node_per_distinct_label(graph):
    ttp = {n.id: n.attrs for n in graph.nodes if n.type == NodeType.TTP}
    assert set(ttp) == {"TA0001", "TA0002", "T1566", "T1059", "T1078", "T1071"}
    assert ttp["T1566"] == {"kind": "technique", "first_sentence": 0, "n_sentences": 2, "max_score": 0.95}
    assert ttp["TA0002"]["kind"] == "tactic"


def test_temporal_edges_follow_the_sentence_order(graph):
    assert edges(graph, "temporal") == [("S0", "S1"), ("S1", "S2"), ("S2", "S3")]


def test_dependency_links_each_sentence_to_its_accepted_labels(graph):
    assert sorted(edges(graph, "dependency")) == sorted(
        [
            ("S0", "TA0001"),
            ("S0", "T1566"),
            ("S2", "TA0002"),
            ("S2", "T1059"),
            ("S2", "T1078"),
            ("S3", "T1566"),
            ("S3", "T1071"),
        ]
    )


def test_subsumption_only_to_tactics_present_in_the_report(graph):
    # T1078 belongs to TA0001 and TA0003; TA0003 is not a node, so only TA0001. T1071's tactic is absent: no edge.
    assert sorted(edges(graph, "subsumption")) == [("TA0001", "T1078"), ("TA0001", "T1566"), ("TA0002", "T1059")]


def test_tactic_order_links_consecutive_present_tactics(graph):
    assert edges(graph, "tactic_order") == [("TA0001", "TA0002")]


def test_technique_order_by_first_appearance_ties_by_tactic_order(graph):
    # sentence 2 holds T1059 (Execution, 4) and T1078 (Initial Access, 3): T1078 comes first
    assert edges(graph, "technique_order") == [("T1566", "T1078"), ("T1078", "T1059"), ("T1059", "T1071")]


def test_every_edge_points_at_existing_nodes_and_known_relations(graph):
    ids = {n.id for n in graph.nodes}
    assert all(e.src in ids and e.dst in ids and e.rel in RELATIONS for e in graph.edges)
    assert [r for r, directed in RELATIONS.items() if directed] == ["temporal"]


def test_report_with_no_ttps_is_just_the_timeline():
    g = build_cskg("r2", 3, [], TECH, ORDER)
    assert [n.id for n in g.nodes] == ["S0", "S1", "S2"]
    assert {e.rel for e in g.edges} == {"temporal"}


def test_bad_input_is_rejected():
    with pytest.raises(ValueError):
        build_cskg("r3", 2, [hit("T1566", 5)], TECH, ORDER)
    with pytest.raises(ValueError):
        build_cskg("r3", 2, [hit("TA0099", 0)], TECH, ORDER)
    with pytest.raises(ValueError):
        build_cskg("r3", 0, [], TECH, ORDER)


def test_output_is_deterministic():
    assert build_cskg("r1", 4, HITS, TECH, ORDER) == build_cskg("r1", 4, list(reversed(HITS)), TECH, ORDER)


# ---------------------------------------------------------------- IOC part
IOCS = [
    IOC(type="domain", value="evil.example", sentence_indices=[1], context=["s1"]),
    IOC(type="ipv4", value="185.12.45.201", sentence_indices=[0, 3], context=["s0", "s3"]),
    IOC(type="sha256", value="a" * 64, sentence_indices=[], context=[]),  # only in a table: no sentence
]


@pytest.fixture
def ioc_graph():
    return build_cskg("r1", 4, HITS, TECH, ORDER, IOCS)


def test_one_ioc_node_per_indicator_even_outside_sentences(ioc_graph):
    ioc = {n.id: n.attrs for n in ioc_graph.nodes if n.type == NodeType.IOC}
    assert set(ioc) == {"IOC:domain:evil.example", "IOC:ipv4:185.12.45.201", "IOC:sha256:" + "a" * 64}
    assert ioc["IOC:ipv4:185.12.45.201"] == {
        "ioc_type": "ipv4",
        "value": "185.12.45.201",
        "n_sentences": 2,
        "first_sentence": 0,
    }
    assert ioc["IOC:sha256:" + "a" * 64]["first_sentence"] == -1


def test_ioc_dependency_edges_to_every_sentence_it_is_in(ioc_graph):
    dep = [(s, d) for s, d in edges(ioc_graph, "dependency") if d.startswith("IOC:")]
    assert sorted(dep) == [
        ("S0", "IOC:ipv4:185.12.45.201"),
        ("S1", "IOC:domain:evil.example"),
        ("S3", "IOC:ipv4:185.12.45.201"),
    ]


def test_ioc_links_to_its_three_nearest_techniques(ioc_graph):
    links = edges(ioc_graph, "ioc_ttp")
    # from S1: T1566 (S0, distance 1, 0.9), T1059 (S2, 1, 0.7), T1078 (S2, 1, 0.6); T1071 (S3, 2) is 4th, dropped
    assert [d for s, d in links if s == "IOC:domain:evil.example"] == ["T1566", "T1059", "T1078"]
    # S0 and S3: T1566 and T1071 at distance 0; T1059 (0.7) before T1078 (0.6) at distance 1
    assert [d for s, d in links if s == "IOC:ipv4:185.12.45.201"] == ["T1566", "T1071", "T1059"]
    # an indicator in no sentence gets no nearest-TTP link; tactics are never targets
    assert all(s != "IOC:sha256:" + "a" * 64 and not d.startswith("TA") for s, d in links)


def test_nearest_uses_closest_mention_and_breaks_ties_by_probability_then_id():
    hits = [hit("T1001", 5, 0.5), hit("T1002", 5, 0.9), hit("T1001", 1, 0.2), hit("T1003", 9, 0.99)]
    # T1001's closest mention (sentence 1) is 1 away from sentence 2; T1002 is 3 away; T1003 is 7 away
    assert nearest_techniques([2], hits) == ["T1001", "T1002", "T1003"]
    assert nearest_techniques([5], [hit("T1002", 5, 0.4), hit("T1001", 5, 0.4)]) == ["T1001", "T1002"]


def test_ioc_part_leaves_the_ttp_part_unchanged(ioc_graph, graph):
    no_ioc = [e for e in ioc_graph.edges if not (e.dst.startswith("IOC:") or e.src.startswith("IOC:"))]
    assert no_ioc == graph.edges


def test_ioc_pointing_past_the_report_is_rejected():
    with pytest.raises(ValueError):
        build_cskg("r1", 2, [], TECH, ORDER, [IOC(type="domain", value="x.example", sentence_indices=[7])])
