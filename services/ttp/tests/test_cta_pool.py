"""[ours] The website's graph-pool path (models/cta-v3-graphpool: cta.live_nodes + cta.serve.PoolAttributor) must give
the models exactly the inputs and scores of training (cta.entities / cta.software / cta.sent_vectors + cta.graph).
Checked on real D2 test reports; skipped when the bundle or the prepared data are not on this computer."""
from __future__ import annotations

import json
import sys
from pathlib import Path

import numpy as np
import pytest
import torch

SERVICE = Path(__file__).resolve().parents[1]
REPO = SERVICE.parents[1]
sys.path.insert(0, str(SERVICE))
sys.path.insert(0, str(REPO / "src"))

BUNDLE = REPO / "models" / "cta-v3-graphpool"
RUNS = SERVICE / "runs" / "cta_full"
ENCODER = REPO / "models" / "securebert-base"
N_REPORTS = 12

pytestmark = pytest.mark.skipif(not (BUNDLE / "pool.json").exists() or not (RUNS / "word_nodes").exists(),
                                reason="graph-pool bundle or prepared D2 data not present")


def d2_test(n=N_REPORTS):
    rows = [json.loads(x) for x in (REPO / "datasets" / "d2_model_ready" / "test.jsonl").read_text(encoding="utf-8").splitlines()]
    return rows[:: max(1, len(rows) // n)][:n]


def npz(folder, rid):
    z = np.load(RUNS / folder / "test" / f"{rid}.npz")
    p = z["ptr"] if "ptr" in z else z["sw_ptr"]
    rows = z["rows"] if "rows" in z else z["sw_rows"]
    idx = z["idx"] if "idx" in z else z["sw_idx"]
    return idx.tolist(), (z["w"].tolist() if "w" in z else None), [rows[p[k]:p[k + 1]].tolist() for k in range(len(p) - 1)]


@pytest.fixture(scope="module")
def live():
    from cta.live_nodes import LiveNodes

    return LiveNodes(BUNDLE, str(ENCODER) if ENCODER.exists() else None)


def test_live_nodes_equal_the_training_files(live):
    for r in d2_test():
        s, rid = r["sentences"], r["report_id"]
        ids, w, rows = live.word_nodes(s)
        t_ids, t_w, t_rows = npz("word_nodes", rid)
        assert ids == t_ids and [x.tolist() for x in rows] == t_rows, rid
        assert np.allclose(w, t_w, rtol=0, atol=1e-7), rid
        ids, _, rows = live.victims(s)
        t_ids, _, t_rows = npz("victim_nodes", rid)
        assert ids == t_ids and [x.tolist() for x in rows] == t_rows, rid
        ids, rows = live.software(s)
        t_ids, _, t_rows = npz("sw_nodes", rid)
        assert ids == t_ids and [x.tolist() for x in rows] == t_rows, rid


@pytest.mark.skipif(not ENCODER.exists(), reason="unchanged SecureBERT not present")
def test_live_sentence_vectors_equal_the_training_files(live):
    for r in d2_test(3):
        x = live.sentence_vectors(r["sentences"])
        t = np.load(RUNS / "sent_vec" / "test" / f"{r['report_id']}.npy").astype(np.float32)
        assert x.shape == t.shape
        assert np.abs(x - t).max() < 2e-3, r["report_id"]       # float16 storage; CPU vs GPU encoder


def cskg_of(rec):
    """The hub's CSKG for a prepared D2 record (builder + vectors), as /api/v1/attribute receives it."""
    from threatmamba.contracts import IOC, TTPHit
    from threatmamba.cskg.assemble import TTPPart, assemble_cskg

    from cta.graph import Ontology

    onto = Ontology()
    hits = [TTPHit(technique_id=onto.labels[c], score=float(p), sentence_index=int(i))
            for i, c, p in zip(rec.hit_i, rec.hit_l, rec.hit_p, strict=True)]
    ttp_vectors = {onto.labels[c]: rec.hit_T[rec.hit_l == c].mean(0).tolist() for c in set(rec.hit_l.tolist())}
    t2t = {onto.labels[t]: [onto.labels[x] for x in v] for t, v in onto.tech_tactic_cols.items()}
    iocs = [IOC(type=k.split(":")[1], value=k.split(":", 2)[2], sentence_indices=r.tolist())
            for k, r in zip(rec.ioc_key, rec.ioc_rows, strict=True)]
    ioc_vectors = {k: x.tolist() for k, x in zip(rec.ioc_key, rec.ioc_X, strict=True)}
    return assemble_cskg("x", rec.n, TTPPart(hits, onto.tactic_order, t2t, {i: rec.S[i].tolist() for i in range(rec.n)},
                                             ttp_vectors), iocs, ioc_vectors).model_dump(mode="json")


@pytest.mark.skipif(not ENCODER.exists(), reason="unchanged SecureBERT not present")
def test_website_pool_scores_equal_training_scores():
    from cta.graph import Ontology, build, collate, load_record
    from cta.serve import Attributor

    pool = Attributor.load(BUNDLE, "cpu", str(ENCODER))
    onto = Ontology()
    for r in d2_test(6):
        rid = str(r["report_id"])
        web = pool.graph_probabilities(cskg_of(load_record(RUNS / "prepared_whole" / "test" / f"{rid}.npz")), r["sentences"])
        ps = []
        for name, model, _ in pool.members:
            st = json.loads((RUNS / "models" / name / "result.json").read_text(encoding="utf-8"))["settings"]
            ent = {k: Path(st[f"{k}_nodes"]) for k in ("victim", "word") if st.get(f"{k}_nodes")}
            rec = load_record(Path(st["prepared"]) / "test" / f"{rid}.npz",
                              Path(st["sent_vectors"]) if st.get("sent_vectors") else None,
                              Path(st["sw_nodes"]) if st.get("sw_nodes") else None, ent or None)
            with torch.no_grad():
                p = torch.sigmoid(model(collate([build(rec, onto)]))[0])[0].double().numpy()
            ps.append(p / p.sum())
        train = np.mean(ps, axis=0)
        assert np.abs(web - train).max() < 2e-3, (rid, np.abs(web - train).max())
        assert int(web.argmax()) == int(train.argmax()), rid


@pytest.mark.skipif(not ENCODER.exists(), reason="unchanged SecureBERT not present")
def test_pool_answer_has_components_entities_and_explanation():
    from cta.graph import load_record
    from cta.serve import Attributor

    pool = Attributor.load(BUNDLE, "cpu", str(ENCODER))
    r = d2_test(1)[0]
    ans = pool.attribute(cskg_of(load_record(RUNS / "prepared_whole" / "test" / f"{r['report_id']}.npz")), 5, 8,
                         r["sentences"])
    assert len(ans["ranked"]) == 5 and abs(sum(x["score"] for x in ans["ranked"])) <= 1.0 + 1e-6
    c = ans["components"]
    assert c["graph_kind"] == "pool" and len(c["members"]) == 5 and {"software", "victims", "words"} <= set(c["entities"])
    assert ans["explanation"]["sentences"] and all(0 <= s["sentence_index"] < len(r["sentences"])
                                                   for s in ans["explanation"]["sentences"])
    # only the paper's nodes (TTP, IOC) are named in the explanation, never the extension nodes
    assert ans["explanation"]["nodes"] and not any(n["id"].startswith(("SW:", "VICTIM:", "WORD:"))
                                                   for n in ans["explanation"]["nodes"])
    with pytest.raises(ValueError, match="sentences"):
        pool.attribute(cskg_of(load_record(RUNS / "prepared_whole" / "test" / f"{r['report_id']}.npz")), 5, 8, None)


@pytest.mark.skipif(not ENCODER.exists(), reason="unchanged SecureBERT not present")
def test_attribute_route_serves_the_pool_bundle(tmp_path):
    """The service route must accept the pool bundle (pool.json + members/, no top-level model.pt)."""
    from cta.graph import load_record
    from tests.api.test_analyses import make_client

    r = d2_test(1)[0]
    cskg = cskg_of(load_record(RUNS / "prepared_whole" / "test" / f"{r['report_id']}.npz"))
    client, _, _ = make_client(tmp_path, cta_dir=BUNDLE, sentence_encoder=ENCODER)
    with client:
        res = client.post("/api/v1/attribute", json={"cskg": cskg, "top": 5, "sentences": r["sentences"]})
        assert res.status_code == 200, res.text
        body = res.json()
        assert body["components"]["graph_kind"] == "pool" and len(body["ranked"]) == 5
        bad = client.post("/api/v1/attribute", json={"cskg": cskg, "top": 5})
        assert bad.status_code == 422                                   # the pool needs the sentences
