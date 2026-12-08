"""POST /api/v1/graph: one model's hits at 0.5, Eq. 6 timeline vectors and averaged TTP vectors (fake predictor)."""
import pytest

from tests.api.test_analyses import make_client
from tests.fakes import LABELS


@pytest.fixture
def client(tmp_path):
    c, _, _ = make_client(tmp_path)
    with c:
        yield c


SENTENCES = [
    {"index": 3, "text": "The actor sent spearphishing emails."},        # T1566 0.85, TA0001 0.93
    {"index": 4, "text": "Files were compressed."},                      # T1560 0.42: below 0.5, not a hit
    {"index": 9, "text": "Then spearphishing again, and powershell."},   # T1566, TA0001, T1059, TA0002
]


def test_hits_are_labels_above_half_with_the_hub_indices(client):
    body = client.post("/api/v1/graph", json={"sentences": SENTENCES}).json()
    hits = {(h["index"], h["id"]) for h in body["hits"]}
    assert hits == {(3, "T1566"), (3, "TA0001"), (9, "T1566"), (9, "TA0001"), (9, "T1059"), (9, "TA0002")}
    assert body["model"]["member"] == 0 and body["model"]["threshold"] == 0.5


def test_seq_vectors_are_eq6_over_all_labels(client):
    body = client.post("/api/v1/graph", json={"sentences": SENTENCES[:1]}).json()
    (seq,) = body["seq_vectors"]
    # fake T[i, l] = (i + 1, l); every label weighs in with its probability, accepted or not
    probs = {"T1566": 0.85, "TA0001": 0.93}
    p = [probs.get(label, 0.01) for label in LABELS]
    expected = [sum(p), sum(pl * col for col, pl in enumerate(p))]
    assert seq["index"] == 3
    assert seq["vector"] == pytest.approx(expected, rel=1e-4)


def test_ttp_vector_is_the_mean_over_sentences_where_it_was_accepted(client):
    body = client.post("/api/v1/graph", json={"sentences": SENTENCES}).json()
    # T1566 accepted in rows 0 and 2 -> first number (1 + 3) / 2 = 2; T1059 only in row 2 -> 3
    assert body["ttp_vectors"]["T1566"] == pytest.approx([2.0, LABELS.index("T1566")])
    assert body["ttp_vectors"]["T1059"][0] == pytest.approx(3.0)
    assert "T1560" not in body["ttp_vectors"]


def test_attack_facts_for_the_edges(client):
    attack = client.post("/api/v1/graph", json={"sentences": SENTENCES}).json()["attack"]
    assert attack["tactic_order"]["TA0043"] == 1 and attack["tactic_order"]["TA0040"] == 14
    assert attack["technique_tactics"] == {"T1059": ["TA0002"], "T1566": ["TA0001"]}


def test_no_sentences(client):
    body = client.post("/api/v1/graph", json={"sentences": []}).json()
    assert body["hits"] == [] and body["seq_vectors"] == [] and body["ttp_vectors"] == {}
