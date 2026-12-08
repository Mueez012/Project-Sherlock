"""Checks for [ours] extension E, software (malware / tool) nodes from MITRE ATT&CK (cta.software). Off by default:
without them the graph, the relation types and the model are exactly the paper's."""
from __future__ import annotations

import re
import sys
from dataclasses import replace
from pathlib import Path

import numpy as np
import pytest
import torch

SERVICE = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(SERVICE))
sys.path.insert(0, str(SERVICE.parents[1] / "src"))

from cta.graph import (REL_ID, RELATIONS, SoftwareCatalog, build, collate, negative_sample,  # noqa: E402
                       structure, time_cut)
from cta.model import ThreatMambaCTA  # noqa: E402
from cta.software import clean_description, find_mentions, load_catalog, matcher  # noqa: E402
from cta.train import positive  # noqa: E402
from tests.test_cta import ONTO, col, record  # noqa: E402

CAT = SoftwareCatalog.get()
USES_T1071 = next(k for k, u in enumerate(CAT.uses) if col("T1071") in u)          # some software that uses T1071
UNRELATED = next(k for k, u in enumerate(CAT.uses) if not {col("T1071"), col("T1059"), col("T1566"),
                                                            col("T1027")} & set(u))


def with_sw(rec, rows=((3, 5), (1,))):
    return replace(rec, sw_idx=[USES_T1071, UNRELATED][: len(rows)], sw_rows=[np.array(r) for r in rows])


def test_paper_graph_and_model_are_unchanged_without_software():
    rec = record()
    assert rec.sw_idx == [] and build(rec, ONTO).sw_ids == []
    assert len(RELATIONS) == 8 and REL_ID["mention"] == 8 and REL_ID["uses"] == 9
    assert ThreatMambaCTA(25).gat[0].a.shape[0] == 8                      # saved paper models keep loading
    assert ThreatMambaCTA(25, use_sw=True).gat[0].a.shape[0] == 10
    torch.manual_seed(0)
    paper = ThreatMambaCTA(25).eval()
    b = collate([build(rec, ONTO)])
    assert b.x_sw is None and int((b.kind == 3).sum()) == 0
    torch.manual_seed(0)
    assert torch.equal(paper(b)[0], ThreatMambaCTA(25).eval()(b)[0])


def test_software_nodes_get_mention_and_uses_edges():
    rec = with_sw(record())
    present, edges = structure(rec, ONTO)
    base = rec.n + len(present) + len(rec.ioc_key)
    node = {USES_T1071: base + sorted(rec.sw_idx).index(USES_T1071), UNRELATED: base + sorted(rec.sw_idx).index(UNRELATED)}
    tech = rec.n + present.index(col("T1071"))
    assert (3, node[USES_T1071], "mention") in edges and (5, node[USES_T1071], "mention") in edges
    assert (1, node[UNRELATED], "mention") in edges
    assert (node[USES_T1071], tech, "uses") in edges                       # ATT&CK link to a technique present
    assert not [e for e in edges if e[0] == node[UNRELATED] and e[2] == "uses"]
    g = build(rec, ONTO)
    assert g.n_nodes == base + 2 and g.x_sw.shape == (2, 768)
    assert torch.allclose(g.x_sw[0], torch.from_numpy(CAT.X[sorted(rec.sw_idx)[0]]))
    assert int(g.src.max()) < g.n_nodes and int(g.dst.max()) < g.n_nodes


def test_software_follows_time_cut_and_concat():
    rec = with_sw(record(n=6))
    first = time_cut(rec, 0.0, 0.5)                                         # sentences 0-2: only the one at row 1
    assert first.sw_idx == [UNRELATED] and first.sw_rows[0].tolist() == [1]
    last = time_cut(rec, 0.5, 1.0)                                          # sentences 3-5, renumbered 0-2
    assert last.sw_idx == [USES_T1071] and last.sw_rows[0].tolist() == [0, 2]
    other = with_sw(record(n=6, label=7, seed=2), rows=((4,),))
    neg = negative_sample(rec, other, 50)                                   # rec's first half + other's second half
    assert neg.sw_idx == sorted([UNRELATED, USES_T1071])
    assert neg.sw_rows[neg.sw_idx.index(USES_T1071)].tolist() == [4]
    assert neg.sw_rows[neg.sw_idx.index(UNRELATED)].tolist() == [1]


@pytest.mark.parametrize("use_mamba", [True, False])
def test_software_model_uses_the_nodes_and_trains(use_mamba):
    recs = [with_sw(record(n=6, seed=s)) for s in range(3)] + [record(n=6, seed=9)]   # one graph without software
    model = ThreatMambaCTA(25, use_mamba=use_mamba, use_sw=True).eval()
    graphs = [build(r, ONTO) for r in recs]
    b = collate(graphs)
    assert int((b.kind == 3).sum()) == 6 and b.x_sw.shape == (6, 768)
    out = model(b)[0]
    changed = [replace(g, x_sw=g.x_sw * 0 if g.x_sw is not None else None) for g in graphs]
    assert not torch.allclose(out[:3], model(collate(changed))[0][:3])      # the software reaches the prediction
    pos = positive(graphs[0], 0.5, 0.0, 1.0)
    assert pos.sw_ids == graphs[0].sw_ids and not torch.equal(pos.x_sw, graphs[0].x_sw)   # Eq. 7 noise on them too
    model.train()
    model(collate([pos, *graphs]))[0].sum().backward()
    assert model.lin_sw.weight.grad is not None and model.lin_sw.weight.grad.abs().sum() > 0


def test_model_without_software_refuses_graphs_with_software():
    with pytest.raises(ValueError, match="software"):
        ThreatMambaCTA(25)(collate([build(with_sw(record()), ONTO)]))


def test_mentions_are_whole_words_case_sensitive_and_maskable():
    cat = load_catalog()
    pattern, row_of = matcher(cat)
    plugx = next(k for k, s in enumerate(cat) if s["name"] == "PlugX")
    sents = ["The PlugX backdoor was used.", "plugx in lower case", "XPlugX is not it", "Korplug, an alias.",
             "Nothing here."]
    found = find_mentions(sents, pattern, row_of)
    assert found[plugx] == [0, 3]
    assert all(cat[k]["name"] not in ("Agent", "Royal") for k in find_mentions(["Agent Royal"], pattern, row_of))
    mask = re.compile("Korplug")
    assert find_mentions(sents, pattern, row_of, mask)[plugx] == [0]


def test_descriptions_never_name_a_group():
    groups = re.compile(r"(?<![\w-])(APT28|Sofacy)(?![\w-])")
    text = "[CHOPSTICK](https://attack.mitre.org/software/S0023) is used by [APT28](https://attack.mitre.org/groups/G0007)" \
           " (Citation: FireEye APT28). Sofacy again."
    out = clean_description(text, groups)
    assert out.startswith("CHOPSTICK is used by") and "APT28" not in out and "Sofacy" not in out and "Citation" not in out
    for s in load_catalog():
        assert "attack.mitre.org/groups" not in s["description"] and "(Citation:" not in s["description"]
