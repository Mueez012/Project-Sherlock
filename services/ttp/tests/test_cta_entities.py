"""Checks for [ours] extensions V (victim nodes) and W (word nodes), cta.entities, and the APT-MMF-style view fusion.
All off by default: without them the graph, the relation types and the model are unchanged."""
from __future__ import annotations

import sys
from dataclasses import replace
from pathlib import Path

import numpy as np
import pytest
import torch

SERVICE = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(SERVICE))
sys.path.insert(0, str(SERVICE.parents[1] / "src"))

from cta.entities import VICTIMS, victim_pattern, victims_in  # noqa: E402
from cta.graph import ENTITY_KINDS, REL_ID, build, collate, negative_sample, structure, time_cut  # noqa: E402
from cta.model import ThreatMambaCTA  # noqa: E402
from cta.train import positive  # noqa: E402
from tests.test_cta import ONTO, record  # noqa: E402
from tests.test_cta_software import with_sw  # noqa: E402


def with_ent(rec, victims=((3, [0, 4]), (7, [2])), words=((10, 0.5, [1, 2]), (42, 0.9, [5]))):
    return replace(rec, ent={"victim": ([v for v, _ in victims], [1.0] * len(victims), [np.array(r) for _, r in victims]),
                             "word": ([w for w, _, _ in words], [x for _, x, _ in words], [np.array(r) for _, _, r in words])})


def test_relations_and_old_model_sizes_are_unchanged():
    assert REL_ID["targets"] == 10 and REL_ID["has_word"] == 11
    assert ThreatMambaCTA(25).gat[0].a.shape[0] == 8
    assert ThreatMambaCTA(25, use_sw=True).gat[0].a.shape[0] == 10
    assert ThreatMambaCTA(25, n_words=50).gat[0].a.shape[0] == 12
    assert not any(k.startswith(("ent_emb", "view_")) for k in ThreatMambaCTA(25).state_dict())
    g = build(record(), ONTO)
    assert g.ent_ids == {} and int((collate([g]).kind >= 4).sum()) == 0


def test_entity_nodes_follow_software_nodes_with_their_edges():
    rec = with_ent(with_sw(record()))
    present, edges = structure(rec, ONTO)
    base = rec.n + len(present) + len(rec.ioc_key) + len(rec.sw_idx)
    assert (0, base, "targets") in edges and (4, base, "targets") in edges and (2, base + 1, "targets") in edges
    assert (1, base + 2, "has_word") in edges and (2, base + 2, "has_word") in edges and (5, base + 3, "has_word") in edges
    g = build(rec, ONTO)
    assert g.n_nodes == base + 4 and g.ent_ids["victim"].tolist() == [3, 7] and g.ent_ids["word"].tolist() == [10, 42]
    assert torch.allclose(g.ent_w["word"], torch.tensor([0.5 / 0.9, 1.0]))     # report's top word = 1
    b = collate([g, build(record(seed=4), ONTO), g])
    assert b.kind.tolist().count(ENTITY_KINDS["word"][0]) == 4 and b.ent_ids["word"].tolist() == [10, 42, 10, 42]
    assert int(b.src.max()) < len(b.kind) and b.node_graph.tolist().count(1) == build(record(seed=4), ONTO).n_nodes


def test_entities_follow_time_cut_and_concat():
    rec = with_ent(record(n=6))
    first = time_cut(rec, 0.0, 0.5)                                        # sentences 0-2
    assert first.ent["victim"][0] == [3, 7] and first.ent["victim"][2][0].tolist() == [0]
    assert first.ent["word"][0] == [10] and first.ent["word"][2][0].tolist() == [1, 2]
    other = with_ent(record(n=6, label=7, seed=2), victims=((3, [5]),), words=((10, 0.8, [4]),))
    neg = negative_sample(rec, other, 50)                                  # rec 0-2 + other 3-5 (renumbered 3-5)
    assert neg.ent["victim"][0] == [3, 7] and neg.ent["victim"][2][0].tolist() == [0, 5]
    assert neg.ent["word"][0] == [10] and neg.ent["word"][1] == [0.8] and neg.ent["word"][2][0].tolist() == [1, 2, 4]


@pytest.mark.parametrize("fusion", [False, True])
def test_entity_model_uses_the_nodes_and_trains(fusion):
    torch.manual_seed(0)
    recs = [with_ent(record(n=6, seed=s)) for s in range(3)] + [replace(record(n=6, seed=9), ent={"victim": ([], [], []),
                                                                                                   "word": ([], [], [])})]
    model = ThreatMambaCTA(25, n_victims=10, n_words=50, view_fusion=fusion).eval()
    graphs = [build(r, ONTO) for r in recs]
    out = model(collate(graphs))[0]
    other = [build(with_ent(r, victims=((1, [0]),), words=((20, 1.0, [0]),)), ONTO) for r in recs[:3]] + graphs[3:]
    assert not torch.allclose(out[:3], model(collate(other))[0][:3])       # the entities reach the prediction
    assert torch.isfinite(out).all()                                       # incl. the graph with no entity nodes
    model.train()
    pos = positive(graphs[0], 0.5, 0.0, 0.9)
    assert pos.ent_ids["word"].tolist() == graphs[0].ent_ids["word"].tolist()
    model(collate([pos, *graphs]))[0].sum().backward()
    assert model.ent_emb["word"].weight.grad.abs().sum() > 0
    if fusion:
        assert model.view_att.weight.grad is not None


def test_model_without_entities_refuses_graphs_with_them():
    with pytest.raises(ValueError, match="word"):
        ThreatMambaCTA(25, n_victims=10)(collate([build(with_ent(record()), ONTO)]))


def test_victim_words_are_case_aware():
    pat, row_of, names = victim_pattern()
    found = victims_in(["Banks in Ukraine were hit.", "The BANK of Ukrainian origin", "us and turkey for dinner",
                        "The US and Turkey."], pat, row_of)
    named = {names[k]: v for k, v in found.items()}
    assert named["Ukraine"] == [0, 1] and named["finance"] == [0, 1]
    assert named["United States"] == [3] and named["Turkey"] == [3]          # "us" / "turkey" (lower case) do not count
    assert set(VICTIMS) == set(names)


def test_bag_view_reads_the_input_embeddings_and_trains():
    torch.manual_seed(0)
    recs = [with_ent(record(n=6, seed=s)) for s in range(3)]
    model = ThreatMambaCTA(25, n_victims=10, n_words=50, view_fusion=True, bag_view=True).train()
    out = model(collate([build(r, ONTO) for r in recs]))[0]
    out.sum().backward()
    assert model.bag_proj["word"].weight.grad.abs().sum() > 0
    assert not ThreatMambaCTA(25, n_words=50, bag_view=True).bag_view          # needs view_fusion
    assert not any(k.startswith("bag_") for k in ThreatMambaCTA(25, n_words=50, view_fusion=True).state_dict())
