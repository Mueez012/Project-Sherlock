"""Checks for the [ours] extensions of the CTA model (all off by default, so the paper model is unchanged):
A same-group positives, B sentence text vectors, C cross-report IOC vote."""
from __future__ import annotations

import random
import sys
from dataclasses import replace
from pathlib import Path
from types import SimpleNamespace

import numpy as np
import pytest
import torch

SERVICE = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(SERVICE))
sys.path.insert(0, str(SERVICE.parents[1] / "src"))

from cta.graph import build, collate, load_record, negative_sample, time_cut  # noqa: E402
from cta.ioc_vote import fuse, ioc_index, votes  # noqa: E402
from cta.model import ThreatMambaCTA  # noqa: E402
from cta.train import positive, positives  # noqa: E402
from tests.test_cta import ONTO, record  # noqa: E402


def with_sent(rec, seed=0):
    rng = np.random.default_rng(100 + seed)
    return replace(rec, X_sent=rng.normal(size=(rec.n, 768)).astype(np.float32))


# ------------------------------------------------------------------ B: sentence vectors
def test_sentence_vectors_follow_time_cut_and_concat():
    a, b = with_sent(record(n=6, seed=1), 1), with_sent(record(n=6, label=7, seed=2), 2)
    cut = time_cut(a, 0.5, 1.0)
    assert np.array_equal(cut.X_sent, a.X_sent[3:])
    neg = negative_sample(a, b, 50)
    assert neg.n == len(neg.X_sent)
    assert np.array_equal(neg.X_sent[:3], a.X_sent[:3]) and np.array_equal(neg.X_sent[3:], b.X_sent[3:])


def test_paper_input_is_unchanged_without_sentence_vectors():
    g = build(record(), ONTO)
    assert g.x_sent is None and collate([g]).x_sent is None
    torch.manual_seed(0)
    paper = ThreatMambaCTA(25).eval()
    torch.manual_seed(0)
    same = ThreatMambaCTA(25, use_sent=False).eval()
    b = collate([g])
    assert torch.equal(paper(b)[0], same(b)[0])


@pytest.mark.parametrize("use_mamba", [True, False])
def test_sentence_model_uses_the_text_and_trains(use_mamba):
    recs = [with_sent(record(n=6, seed=s), s) for s in range(3)]
    model = ThreatMambaCTA(25, use_mamba=use_mamba, use_sent=True).eval()
    b = collate([build(r, ONTO) for r in recs])
    out = model(b)[0]
    changed = collate([build(replace(r, X_sent=r.X_sent * 0), ONTO) for r in recs])
    assert not torch.allclose(out, model(changed)[0])           # the text reaches the prediction
    model.train()
    model(b)[0].sum().backward()
    assert model.lin_sent.weight.grad is not None


def test_sentence_model_refuses_graphs_without_text():
    with pytest.raises(ValueError):
        ThreatMambaCTA(25, use_sent=True)(collate([build(record(), ONTO)]))


def test_sentence_vectors_are_padded_correctly():
    model = ThreatMambaCTA(25, use_sent=True).eval()
    small = build(with_sent(record(n=3, seed=4), 4), ONTO)
    alone = model(collate([small]))[0]
    padded = model(collate([small, build(with_sent(record(n=6, seed=5), 5), ONTO)]))[0][:1]
    assert torch.allclose(alone, padded, atol=1e-5)


def test_load_record_reads_matching_sentence_vectors(tmp_path):
    src = sorted((SERVICE / "runs" / "cta_full" / "prepared_whole" / "test").glob("*.npz"))[:1]
    if not src:
        pytest.skip("prepared D2 records not present")
    rec = load_record(src[0])
    (tmp_path / "test").mkdir()
    np.save(tmp_path / "test" / f"{src[0].stem}.npy", np.zeros((rec.n, 768), np.float16))
    assert load_record(src[0], tmp_path).X_sent.shape == (rec.n, 768)
    np.save(tmp_path / "test" / f"{src[0].stem}.npy", np.zeros((rec.n + 1, 768), np.float16))
    with pytest.raises(ValueError):
        load_record(src[0], tmp_path)


def test_positive_noise_also_reaches_sentence_vectors():
    g = build(with_sent(record()), ONTO)
    p = positive(g, eps=0.5, theta=0.0, keep_edge=1.0)
    assert p.x_sent.shape == g.x_sent.shape and not torch.equal(p.x_sent, g.x_sent)


# ------------------------------------------------------------------ A: same-group positives
def args(cl_pos, K=4):
    return SimpleNamespace(cl_pos=cl_pos, K=K, eps=0.0, theta=1.0, keep_edge=1.0)   # no noise: sources are visible


def test_self_positives_are_copies_of_the_report():
    gs = [build(record(n=6, seed=s), ONTO) for s in range(3)]
    for p in positives(0, gs, {3: [0, 1, 2]}, args("self")):
        assert torch.equal(p.x48, gs[0].x48)


def test_actor_positives_come_from_other_reports_of_the_same_group():
    random.seed(0)
    gs = [build(record(n=6, label=3, seed=0), ONTO), build(record(n=6, label=3, seed=1), ONTO),
          build(record(n=6, label=9, seed=2), ONTO)]
    by_label = {3: [0, 1], 9: [2]}
    for p in positives(0, gs, by_label, args("actor")):
        assert torch.equal(p.x48, gs[1].x48) and p.label == 3
    # a group with a single training report falls back to the paper's self positives
    for p in positives(2, gs, by_label, args("actor")):
        assert torch.equal(p.x48, gs[2].x48)


def test_mix_positives_alternate_self_and_group():
    gs = [build(record(n=6, seed=0), ONTO), build(record(n=6, seed=1), ONTO)]
    ps = positives(0, gs, {3: [0, 1]}, args("mix"))
    assert [torch.equal(p.x48, gs[0].x48) for p in ps] == [True, False, True, False]


# ------------------------------------------------------------------ C: cross-report IOC vote
def test_ioc_vote_counts_training_reports_and_skips_hubs():
    train = [replace(record(label=1, seed=0), ioc_key=["IOC:domain:a.example", "IOC:domain:hub.example"]),
             replace(record(label=1, seed=1), ioc_key=["IOC:domain:a.example"]),
             replace(record(label=2, seed=2), ioc_key=["IOC:domain:hub.example"]),
             replace(record(label=4, seed=3), ioc_key=["IOC:domain:hub.example"])]
    index = ioc_index(train)
    query = [replace(record(label=1, seed=5), ioc_key=["IOC:domain:a.example", "IOC:domain:hub.example"]),
             replace(record(label=1, seed=6), ioc_key=["IOC:domain:none.example"])]
    v = votes(query, index, max_groups=1)
    assert v[0, 1] == 1.0 and v[0].sum() == 1.0 and v[1].sum() == 0
    v3 = votes(query, index, max_groups=3)
    assert v3[0].argmax() == 1 and v3[0, 2] > 0 and np.isclose(v3[0].sum(), 1.0)


def test_fusion_leaves_reports_without_a_vote_alone():
    prob = np.array([[0.2, 0.6, 0.2], [0.5, 0.25, 0.25]])
    vote = np.array([[1.0, 0.0, 0.0], [0.0, 0.0, 0.0]])
    out = fuse(prob, vote, 0.7)
    assert out[0].argmax() == 0 and np.allclose(out[1], prob[1] / prob[1].sum())
    assert np.allclose(fuse(prob, vote, 0.0), prob / prob.sum(1, keepdims=True))


# ------------------------------------------------------------------ D: text fusion
def test_text_fusion_softmax_and_weight_choice():
    from cta.text_fusion import choose_text, norm, softmax
    z = np.array([[2.0, 0.0, -1.0], [0.0, 1.0, 0.0]])
    s = softmax(z, 0.5)
    assert np.allclose(s.sum(1), 1) and (s.argmax(1) == z.argmax(1)).all()
    graph = np.array([[0.1, 0.8, 0.1], [0.1, 0.8, 0.1]])     # graph says 1 for both
    y = np.array([0, 1])                                      # text is right on both
    T, w, acc = choose_text(graph, z, y)
    assert acc == 1.0 and w > 0
    assert np.allclose(norm(graph).sum(1), 1)


def test_name_masking_removes_group_names_and_aliases():
    from cta.text_fusion import name_pattern
    if not (SERVICE.parents[1] / "datasets" / "d2_model_ready" / "groups.json").exists():
        pytest.skip("D2 not present")
    out = name_pattern().sub(" ", "APT28 (Fancy Bear) and Turla hit FIN7 targets; the lazarus group too.")
    for word in ("APT28", "Fancy Bear", "Turla", "FIN7", "lazarus"):
        assert word.lower() not in out.lower()
    assert "targets" in out


def test_lookup_expansion_adds_only_outside_values(tmp_path):
    from cta.ioc_vote import expand, expansion
    f = tmp_path / "all.csv"
    f.write_text("report_id,to_type,to_ioc,in_report\n7,ipv4,203.0.113.9,no\n7,domain,a.example,yes\n", encoding="utf-8")
    extra = expansion(f)
    assert extra == {"7": {"IOC:ipv4:203.0.113.9"}}
    r = replace(record(seed=7), report_id="7")
    assert "IOC:ipv4:203.0.113.9" in expand([r], extra)[0].ioc_key


# ------------------------------------------------------------------ D: the website's fusion bundle
CORPUS = ["Fancy phishing emails from APT28, with X-Agent.", "The Lazarus group stole SWIFT money; Lazarus again.",
          "FIN7 used Carbanak against restaurants and Carbanak tools.", "Phishing lures and money theft by FIN7",
          "APT28 X-Agent implant, Sofacy phishing", "SWIFT banks hit, Lazarus North Korea"]
CORPUS_Y = [0, 1, 2, 2, 0, 1]


def sklearn_text_model():
    pytest.importorskip("sklearn")
    from sklearn.feature_extraction.text import TfidfVectorizer
    from sklearn.svm import LinearSVC
    vec = TfidfVectorizer(sublinear_tf=True, ngram_range=(1, 2))
    svm = LinearSVC(C=1.0).fit(vec.fit_transform(CORPUS), CORPUS_Y)
    return vec, svm


def test_word_model_equals_sklearn_after_save_and_load(tmp_path):
    from cta.word_model import WordModel
    vec, svm = sklearn_text_model()
    WordModel.from_sklearn(vec, svm).save(tmp_path)
    word = WordModel.load(tmp_path)
    queries = ["APT28 phishing with X-Agent", "lazarus SWIFT", "nothing known here", "Carbanak carbanak CARBANAK"]
    want = svm.decision_function(vec.transform(queries))
    got = np.stack([word.scores(q) for q in queries])
    assert np.allclose(got, want, atol=1e-5)


def fusion_attributor(tmp_path, w):
    import json as _json

    from cta.serve import Attributor
    from cta.word_model import WordModel
    vec, svm = sklearn_text_model()
    word = WordModel.from_sklearn(vec, svm)
    # three classes in the toy text model; pad to 25 groups with very low scores
    pad = lambda a, fill: np.concatenate([a, np.full((25 - a.shape[0],) + a.shape[1:], fill)])  # noqa: E731
    word.coef, word.intercept = pad(word.coef, 0.0), pad(word.intercept, -50.0)
    groups = [f"G{i}" for i in range(25)]
    torch.manual_seed(0)
    return Attributor(ThreatMambaCTA(25).eval(), groups, {"name": "fusion"}, torch.device("cpu"), word,
                      {"T": 0.05, "w_text": w})


def toy_cskg():
    from tests.test_cta import ONTO as onto
    from threatmamba.contracts import IOC, TTPHit
    from threatmamba.cskg.assemble import TTPPart, assemble_cskg
    rec = record(n=6)
    hits = [TTPHit(technique_id=onto.labels[c], score=float(p), sentence_index=int(i))
            for i, c, p in zip(rec.hit_i, rec.hit_l, rec.hit_p, strict=True)]
    ttp_vectors = {onto.labels[c]: rec.hit_T[rec.hit_l == c].mean(0).tolist() for c in set(rec.hit_l.tolist())}
    t2t = {onto.labels[t]: [onto.labels[x] for x in v] for t, v in onto.tech_tactic_cols.items()}
    iocs = [IOC(type=k.split(":")[1], value=k.split(":", 2)[2], sentence_indices=r.tolist())
            for k, r in zip(rec.ioc_key, rec.ioc_rows, strict=True)]
    ioc_vectors = {k: x.tolist() for k, x in zip(rec.ioc_key, rec.ioc_X, strict=True)}
    return assemble_cskg("x", rec.n, TTPPart(hits, onto.tactic_order, t2t, {i: rec.S[i].tolist() for i in range(rec.n)},
                                             ttp_vectors), iocs, ioc_vectors).model_dump(mode="json")


def test_fusion_bundle_mixes_words_into_the_ranking(tmp_path):
    cskg = toy_cskg()
    sentences = ["Lazarus stole SWIFT money.", "Lazarus again, North Korea."]
    words_only = fusion_attributor(tmp_path, 1.0).attribute(cskg, top=3, sentences=sentences)
    assert words_only["ranked"][0]["actor"] == "G1"                        # the word classifier's answer
    assert words_only["components"]["text"][0]["actor"] == "G1"
    graph_only = fusion_attributor(tmp_path, 0.0).attribute(cskg, top=3, sentences=sentences)
    plain = fusion_attributor(tmp_path, 0.5).attribute(cskg, top=3)        # no sentences: the graph model alone
    assert "components" not in plain
    assert [r["actor"] for r in graph_only["ranked"]] == [r["actor"] for r in plain["ranked"]]
    assert graph_only["components"]["graph"][0]["actor"] == plain["ranked"][0]["actor"]
    assert words_only["explanation"]["actor"] == "G1"                       # explained for the fused top group


def test_exported_bundle_loads_when_present():
    folder = SERVICE.parents[1] / "models" / "cta-v2-fusion"
    if not (folder / "fusion.json").exists():
        pytest.skip("fusion bundle not exported")
    from cta.serve import Attributor
    a = Attributor.load(folder)
    assert a.word is not None and a.fusion["w_text"] > 0 and len(a.groups) == 25
