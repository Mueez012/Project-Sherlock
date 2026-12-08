"""CTA (attribution) checks: the tensor graph equals the CSKG builder's graph, the time operations of Eq. 8 keep
the right sentences, the model runs forward/backward, and attention is a proper softmax over each node's neighbours.

Synthetic records are used, so these tests need no prepared D2 data; test_matches_builder_on_prepared_d2 also
runs on real prepared reports when they exist.
"""
from __future__ import annotations

import sys
from pathlib import Path

import numpy as np
import pytest
import torch

SERVICE = Path(__file__).resolve().parents[1]
REPO = SERVICE.parents[1]
sys.path.insert(0, str(SERVICE))
sys.path.insert(0, str(REPO / "src"))

from cta.graph import REL_ID, RELATIONS, Ontology, Record, build, collate, negative_sample, structure, time_cut  # noqa: E402
from cta.model import ThreatMambaCTA, scatter_softmax  # noqa: E402
from cta.train import cl_loss, metrics, positive, separation  # noqa: E402

ONTO = Ontology()


def col(label: str) -> int:
    return ONTO.labels.index(label)


def record(n=6, label=3, seed=0) -> Record:
    rng = np.random.default_rng(seed)
    hits = [(0, "TA0001"), (0, "T1566"), (1, "TA0002"), (1, "T1059"), (2, "T1059"), (3, "T1071"), (5, "TA0011"),
            (5, "T1071"), (4, "T1027")]
    hits = [(i, c) for i, c in hits if i < n]
    hi = np.array([i for i, _ in hits])
    hl = np.array([col(c) for _, c in hits])
    return Record(S=rng.normal(size=(n, 48)).astype(np.float32), hit_i=hi, hit_l=hl,
                  hit_p=rng.uniform(0.5, 1, len(hits)).astype(np.float32),
                  hit_T=rng.normal(size=(len(hits), 48)).astype(np.float32),
                  ioc_key=["IOC:ipv4:192.0.2.10", "IOC:domain:evil.example"],
                  ioc_rows=[np.array([3]), np.array([0, 5])][: 2],
                  ioc_X=rng.normal(size=(2, 768)).astype(np.float32), label=label, report_id=str(seed))


def builder_edges(rec: Record):
    from threatmamba.contracts import IOC, TTPHit
    from threatmamba.cskg.builder import build_cskg

    hits = [TTPHit(technique_id=ONTO.labels[c], score=float(p), sentence_index=int(i))
            for i, c, p in zip(rec.hit_i, rec.hit_l, rec.hit_p, strict=True)]
    iocs = [IOC(type=k.split(":")[1], value=k.split(":", 2)[2], sentence_indices=r.tolist())
            for k, r in zip(rec.ioc_key, rec.ioc_rows, strict=True)]
    t2t = {ONTO.labels[t]: [ONTO.labels[x] for x in v] for t, v in ONTO.tech_tactic_cols.items()}
    g = build_cskg("x", rec.n, hits, t2t, ONTO.tactic_order, iocs)
    ids = [n.id for n in g.nodes]
    return ids, sorted((ids.index(e.src), ids.index(e.dst), e.rel) for e in g.edges)


def our_edges(rec: Record):
    present, edges = structure(rec, ONTO)
    keys = sorted(rec.ioc_key)
    ids = [f"S{i}" for i in range(rec.n)] + [ONTO.labels[c] for c in present] + keys
    return ids, sorted(edges)


def test_matches_builder_on_synthetic_report():
    rec = record()
    assert our_edges(rec) == builder_edges(rec)


@pytest.mark.parametrize("frac", [(0, 0.5), (0.3, 1.0), (0.2, 0.6)])
def test_matches_builder_after_time_cut(frac):
    rec = time_cut(record(), *frac)
    assert our_edges(rec) == builder_edges(rec)


def test_matches_builder_on_prepared_d2():
    from cta.graph import load_record

    root = SERVICE / "runs" / "cta_full" / "prepared" / "train"
    paths = sorted(root.glob("*.npz"))[:40] if root.exists() else []
    if not paths:
        pytest.skip("no prepared D2 records")
    for p in paths:
        rec = load_record(p)
        for frac in [(0, 1), (0, 0.4)]:
            r = time_cut(rec, *frac)
            assert our_edges(r) == builder_edges(r), p.name


def test_time_cut_keeps_requested_sentences_and_drops_orphan_iocs():
    rec = record(n=10)
    cut = time_cut(rec, 0.0, 0.2)                    # sentences 0, 1
    assert cut.n == 2
    assert set(cut.hit_i.tolist()) <= {0, 1}
    assert cut.ioc_key == ["IOC:domain:evil.example"]   # 192.0.2.10 was only in sentence 3
    later = time_cut(rec, 0.5, 1.0)                  # sentences 5..9, renumbered from 0
    assert later.n == 5 and later.hit_i.min() == 0
    assert time_cut(rec, 0.0, 1.0) is rec


def test_negative_sample_joins_two_reports_in_order():
    a, b = record(n=10, label=1, seed=1), record(n=10, label=2, seed=2)
    g = negative_sample(a, b, 30)                    # first 70% of a, then the last 70% of b
    assert g.n == 7 + 7 and g.label == 1
    np.testing.assert_array_equal(g.S[:7], a.S[:7])
    np.testing.assert_array_equal(g.S[7:], b.S[3:])
    assert negative_sample(a, b, 0) is None
    g2 = negative_sample(a, b, -30)                  # first 70% of b, then the last 70% of a
    np.testing.assert_array_equal(g2.S[:7], b.S[:7])


def test_temporal_edges_send_messages_forward_only():
    g = build(record(), ONTO)
    t = g.rel == REL_ID["temporal"]
    assert torch.all(g.dst[t] == g.src[t] + 1)
    d = g.rel == REL_ID["dependency"]
    pairs = set(zip(g.src[d].tolist(), g.dst[d].tolist()))
    assert all((b, a) in pairs for a, b in pairs)    # undirected relations go both ways


def test_scatter_softmax_sums_to_one_per_receiver():
    e = torch.randn(7, 4)
    dst = torch.tensor([0, 0, 1, 2, 2, 2, 1])
    a = scatter_softmax(e, dst, 3)
    sums = torch.zeros(3, 4).index_add(0, dst, a)
    assert torch.allclose(sums, torch.ones(3, 4), atol=1e-6)


@pytest.mark.parametrize("use_mamba", [True, False])
def test_model_forward_backward(use_mamba):
    graphs = [build(record(n=6, seed=s), ONTO) for s in range(3)] + [build(record(n=3, seed=9), ONTO)]
    b = collate(graphs)
    model = ThreatMambaCTA(25, use_mamba=use_mamba)
    logits, vg, vs, alphas = model(b)
    assert logits.shape == (4, 25) and vg.shape == (4, 2 * model.state_dim)
    assert len(alphas) == 3 and alphas[0].shape == (len(b.src), 4)
    logits.sum().backward()
    assert all(p.grad is not None for p in model.parameters() if p.requires_grad)


def test_padding_does_not_change_a_graphs_output():
    model = ThreatMambaCTA(25).eval()
    small = build(record(n=3, seed=4), ONTO)
    alone = model(collate([small]))[0]
    padded = model(collate([small, build(record(n=6, seed=5), ONTO)]))[0][:1]
    assert torch.allclose(alone, padded, atol=1e-5)


def test_positive_sample_keeps_self_loops_and_shape():
    g = build(record(), ONTO)
    p = positive(g, eps=0.1, theta=0.5, keep_edge=0.5)
    assert p.x48.shape == g.x48.shape
    assert (p.rel == REL_ID["self"]).sum() == (g.rel == REL_ID["self"]).sum()


def test_cl_loss_prefers_close_positives():
    v = torch.randn(4, 8)
    near = v.unsqueeze(1).repeat(1, 2, 1)
    far = -v.unsqueeze(1).repeat(1, 2, 1)
    assert cl_loss(v, near, far, 0.5) < cl_loss(v, far, near, 0.5)


def test_metrics_and_separation():
    y = np.array([0, 1, 2, 0])
    prob = np.zeros((4, 25))
    prob[[0, 1, 2, 3], [0, 1, 2, 1]] = 1
    m = metrics(prob, y)
    assert m["micro_top1_acc"] == 75.0 and m["micro_top5_acc"] == 100.0
    s = separation(np.array([[0.0], [10.0], [20.0], [1.0]]), y)
    assert s["D_intra"] == 1.0 and s["D_separ"] > 1


def test_every_relation_is_known():
    assert set(RELATIONS) >= {"temporal", "dependency", "subsumption", "tactic_order", "technique_order", "ioc_ttp"}


def test_website_cskg_gives_the_same_graph_as_training():
    """The hub's CSKG (builder + vectors, as /api/v1/attribute receives it) must give the model the same input as the
    training graph built from the D2 record, so a website report is scored exactly like a D2 test report."""
    from threatmamba.contracts import IOC, TTPHit
    from threatmamba.cskg.assemble import TTPPart, assemble_cskg

    from cta.serve import graph_from_cskg

    rec = record(n=6)
    hits = [TTPHit(technique_id=ONTO.labels[c], score=float(p), sentence_index=int(i))
            for i, c, p in zip(rec.hit_i, rec.hit_l, rec.hit_p, strict=True)]
    ttp_vectors = {ONTO.labels[c]: rec.hit_T[rec.hit_l == c].mean(0).tolist() for c in set(rec.hit_l.tolist())}
    t2t = {ONTO.labels[t]: [ONTO.labels[x] for x in v] for t, v in ONTO.tech_tactic_cols.items()}
    iocs = [IOC(type=k.split(":")[1], value=k.split(":", 2)[2], sentence_indices=r.tolist())
            for k, r in zip(rec.ioc_key, rec.ioc_rows, strict=True)]
    ioc_vectors = {k: x.tolist() for k, x in zip(rec.ioc_key, rec.ioc_X, strict=True)}
    cskg = assemble_cskg("x", rec.n, TTPPart(hits, ONTO.tactic_order, t2t, {i: rec.S[i].tolist() for i in range(rec.n)},
                                             ttp_vectors), iocs, ioc_vectors)
    web, _ = graph_from_cskg(cskg.model_dump(mode="json"))
    train = build(rec, ONTO)
    model = ThreatMambaCTA(25).eval()
    with torch.no_grad():
        a = model(collate([web]))[0]
        b = model(collate([train]))[0]
    assert torch.allclose(a, b, atol=1e-5)
    edges = lambda g: sorted(zip(g.src.tolist(), g.dst.tolist(), g.rel.tolist()))  # noqa: E731
    assert edges(web) == edges(train)



def hunted_record(n=10) -> Record:
    """record() plus one hunted IP (no sentence) linked by IOCHunter to evil.example (sentences 0 and 5)."""
    rec = record(n=n)
    rec.ioc_key = rec.ioc_key + ["IOC:ipv4:198.51.100.7"]
    rec.ioc_rows = rec.ioc_rows + [np.array([], dtype=np.int32)]
    rec.ioc_X = np.concatenate([rec.ioc_X, np.ones((1, 768), np.float32)])
    rec.ioc_edges = [(1, 2)]
    return rec


def test_iochunter_edges_become_ioc_ioc_relations():
    rec = hunted_record()
    _, edges = structure(rec, ONTO)
    ioc_ioc = [e for e in edges if e[2] == "ioc_ioc"]
    assert len(ioc_ioc) == 1
    g = build(rec, ONTO)
    assert int((g.rel == REL_ID["ioc_ioc"]).sum()) == 2          # undirected: both directions
    assert len(g.ioc_keys) == 3


def test_time_cut_keeps_hunted_iocs_only_with_their_anchor():
    rec = hunted_record()
    early = time_cut(rec, 0.0, 0.2)                 # evil.example (sentence 0) stays, so its hunted IP stays
    assert early.ioc_key == ["IOC:domain:evil.example", "IOC:ipv4:198.51.100.7"] and early.ioc_edges == [(0, 1)]
    middle = time_cut(rec, 0.3, 0.45)               # sentence 3 only: 192.0.2.10; evil.example gone -> IP gone
    assert middle.ioc_key == ["IOC:ipv4:192.0.2.10"] and middle.ioc_edges == []


def test_cosine_cl_loss_is_bounded_but_dot_is_not():
    v = torch.randn(4, 8)
    near, far = v.unsqueeze(1).repeat(1, 2, 1), -v.unsqueeze(1).repeat(1, 2, 1)
    assert cl_loss(v, near, far, 0.5, "cosine") < cl_loss(v, far, near, 0.5, "cosine")
    big = 100 * v
    bound = 2 / 0.5                                  # |cos| <= 1 on both sides of Eq. 20
    assert cl_loss(big, 100 * near, 100 * far, 0.5, "cosine") >= -bound - 1e-4
    assert cl_loss(big, 100 * near, 100 * far, 0.5, "dot") < -bound
