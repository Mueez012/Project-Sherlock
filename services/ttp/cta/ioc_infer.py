"""[ours, improvement I2] Connect the isolated IOC nodes of the CSKG by inference.

  cd services/ttp
  python -m cta.ioc_infer --out runs/cta_full/prepared_whole_inf          (train, check, write new prepared records)

Why: 59% of D2's IOC nodes (and 83% in our real reports) have no edge, because the IOC is not in any sentence of the
timeline (it is in a table or list). The paper links an IOC only to the 3 techniques nearest to its sentences.

How (structure after CTINexus, IEEE EuroS&P 2025, Phase 3 "long-distance relation prediction": find the parts of the
graph that are cut off and link them to the report's important nodes; the link itself is predicted. CTINexus asks an
LLM; we learn it offline from the graph, as the link-prediction papers do: Kaiser et al., IEEE TDSC 2023, infer
ATT&CK techniques from IOCs by link prediction):
  1. Training pairs: every CONNECTED IOC of the training reports with every technique of its report. Label 1 when the
     paper's rule links them (one of the 3 nearest techniques), else 0.
  2. Features use nothing about where the IOC sits in the text, so they exist for isolated IOCs too:
     IOC type; the IOC context vector (PCA); the technique (id, its first tactic); how strongly the report shows the
     technique (max probability, number of sentences, share of the report, first position, rank); and how close the
     IOC's context is to the technique's sentences (cosine of SecureBERT vectors, the IOC's own sentences left out).
  3. A gradient-boosted tree model (scikit-learn HistGradientBoosting) scores every (IOC, technique) pair.
  4. Check: hide the edges of the connected IOCs of VALID and TEST, predict, and compare with the hidden edges
     (recall@3), against two baselines: the report's most frequent techniques (CTINexus' degree-central "topic" node)
     and its most confident techniques.
  5. Each isolated IOC (in a report with techniques) is then attached to the sentence that best shows its top
     predicted technique, if the score passes a threshold chosen on VALID. The unchanged graph builder then gives it
     the paper's own dependency and ioc_ttp edges, so the model code, Eq. 8 timeline cuts and saved models are
     untouched. The new records also store `ioc_inferred` (1 for an attached IOC) for checking.
Valid and test labels are never used for training; only the threshold is chosen on valid.
"""
from __future__ import annotations

import argparse
import json
import shutil
import time
from pathlib import Path

import numpy as np

from cta.graph import NEAREST_TTPS, Ontology, load_record
from cta.train import PREPARED

SERVICE = Path(__file__).resolve().parents[1]
SENT = SERVICE / "runs" / "cta_full" / "sent_vec"
TYPES = ["domain", "url", "ipv4", "ipv6", "md5", "sha1", "sha256", "email", "cve", "other"]
PCA_DIM = 16
FEATURES = ["type", "tech", "tactic", "max_p", "n_hits", "share", "first", "rank", "n_tech", "n_ioc", "cos_max",
            "cos_mean"] + [f"pc{i}" for i in range(PCA_DIM)]
CATEGORICAL = [0, 1, 2]


def ioc_type(key: str) -> int:
    t = key.split(":")[1] if key.count(":") >= 2 else "other"
    return TYPES.index(t) if t in TYPES else TYPES.index("other")


def unit(x: np.ndarray) -> np.ndarray:
    return x / np.linalg.norm(x, axis=-1, keepdims=True).clip(1e-8)


def nearest(rec, onto: Ontology, rows: np.ndarray) -> list[int]:
    """The paper's rule (cta.graph.structure): the 3 techniques nearest to the IOC's sentences."""
    m = rec.hit_l >= onto.n_tactics
    th_i, th_l, th_p = rec.hit_i[m], rec.hit_l[m], rec.hit_p[m]
    if not len(rows) or not len(th_i):
        return []
    dist = np.abs(th_i[:, None] - rows[None, :]).min(axis=1)
    best: dict[int, tuple[int, float]] = {}
    for d, c, p in zip(dist.tolist(), th_l.tolist(), th_p.tolist(), strict=True):
        cur = best.get(c)
        if cur is None or (d, -p) < (cur[0], -cur[1]):
            best[c] = (d, p)
    top = sorted(best.items(), key=lambda x: (x[1][0], -x[1][1], onto.labels[x[0]]))[:NEAREST_TTPS]
    return [c for c, _ in top]


class Report:
    """One report's techniques and their statistics (all position-free for an IOC)."""

    def __init__(self, rec, onto: Ontology, sent: np.ndarray):
        m = rec.hit_l >= onto.n_tactics
        self.hit_i, self.hit_l, self.hit_p = rec.hit_i[m], rec.hit_l[m], rec.hit_p[m]
        self.techs = sorted(set(self.hit_l.tolist()))
        self.n = rec.n
        self.sent = unit(sent.astype(np.float32))
        counts = {c: int((self.hit_l == c).sum()) for c in self.techs}
        order = sorted(self.techs, key=lambda c: -counts[c])
        self.stats = {}
        for c in self.techs:
            sel = self.hit_l == c
            rows = self.hit_i[sel]
            self.stats[c] = dict(max_p=float(self.hit_p[sel].max()), n_hits=counts[c], share=counts[c] / max(1, self.n),
                                 first=float(rows.min()) / max(1, self.n), rank=order.index(c),
                                 rows=np.unique(rows), best_row=int(rows[np.argmax(self.hit_p[sel])]))


def pair_rows(rep: Report, onto: Ontology, x_ioc: np.ndarray, t: int, own_rows: np.ndarray, n_ioc: int, pcs: np.ndarray):
    v = unit(x_ioc.astype(np.float32))
    own = set(own_rows.tolist())
    out = []
    for c in rep.techs:
        s = rep.stats[c]
        rows = [r for r in s["rows"].tolist() if r not in own]
        cos = rep.sent[rows] @ v if rows else np.zeros(1, np.float32)
        tac = onto.tech_tactic_cols.get(c, [])
        out.append([t, c - onto.n_tactics, (min(tac) if tac else -1) + 1, s["max_p"], s["n_hits"], s["share"],
                    s["first"], s["rank"], len(rep.techs), n_ioc, float(cos.max()), float(cos.mean()), *pcs.tolist()])
    return np.array(out, np.float32)


def records(split: str, root: Path):
    for f in sorted((root / split).glob("*.npz"), key=lambda p: int(p.stem)):
        yield f, load_record(f)


def main() -> None:
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--prepared", default=str(PREPARED))
    p.add_argument("--out", required=True)
    a = p.parse_args()
    from sklearn.decomposition import PCA
    from sklearn.ensemble import HistGradientBoostingClassifier

    t0 = time.perf_counter()
    root, out = Path(a.prepared), Path(a.out)
    onto = Ontology()
    data = {s: [(f, r, Report(r, onto, np.load(SENT / s / f"{f.stem}.npy"))) for f, r in records(s, root)]
            for s in ("train", "valid", "test")}
    pca = PCA(PCA_DIM, random_state=0).fit(np.concatenate([r.ioc_X for _, r, _ in data["train"] if len(r.ioc_key)]))

    def examples(split: str, connected: bool):
        """(features, labels, groups) for the connected IOCs, or (features, (report, ioc)) for the isolated ones."""
        X, y, g = [], [], []
        for ri, (_, r, rep) in enumerate(data[split]):
            if not rep.techs or not len(r.ioc_key):
                continue
            pcs = pca.transform(r.ioc_X.astype(np.float32))
            for k, key in enumerate(r.ioc_key):
                rows = r.ioc_rows[k]
                if bool(len(rows)) != connected:
                    continue
                F = pair_rows(rep, onto, r.ioc_X[k], ioc_type(key), rows, len(r.ioc_key), pcs[k])
                X.append(F)
                if connected:
                    pos = set(nearest(r, onto, rows))
                    y.append(np.array([c in pos for c in rep.techs], np.int8))
                g.append((ri, k))
        return X, y, g

    Xtr, ytr, _ = examples("train", True)
    model = HistGradientBoostingClassifier(max_iter=400, learning_rate=0.05, max_leaf_nodes=31, l2_regularization=1.0,
                                           categorical_features=CATEGORICAL, random_state=0)
    model.fit(np.concatenate(Xtr), np.concatenate(ytr))

    def check(split: str):
        X, y, g = examples(split, True)
        res = {"iocs": len(X)}
        for name, fn in [("ours", lambda F: model.predict_proba(F)[:, 1]),
                         ("baseline_most_frequent (CTINexus topic node)", lambda F: F[:, 4] - 1e-3 * F[:, 7]),
                         ("baseline_most_confident", lambda F: F[:, 3])]:
            rec3, rec1, p1 = [], [], []
            for F, lab in zip(X, y, strict=True):
                s = fn(F)
                top = np.argsort(-s, kind="stable")
                rec3.append(lab[top[:3]].sum() / max(1, lab.sum()))
                rec1.append(float(lab[top[0]]))
            res[name] = {"recall@3": round(100 * float(np.mean(rec3)), 2), "top1_is_linked": round(100 * float(np.mean(rec1)), 2)}
        # random: expected recall@3 = min(3, n)/n per IOC
        res["baseline_random"] = {"recall@3": round(100 * float(np.mean([min(3, len(l)) / len(l) for l in y])), 2),
                                  "top1_is_linked": round(100 * float(np.mean([l.mean() for l in y])), 2)}
        return res, X, y

    checks = {}
    for s in ("valid", "test"):
        checks[s], Xs, ys = check(s)
        if s == "valid":
            sc = np.array([model.predict_proba(F)[:, 1].max() for F in Xs])
            ok = np.array([lab[np.argmax(model.predict_proba(F)[:, 1])] for F, lab in zip(Xs, ys, strict=True)])
    # threshold on VALID: the lowest top score whose links are right at least as often as the paper's own rule is
    # for its 1st link (by definition 100%) is too strict; we keep links that are right >= 50% of the time
    thr = 0.0
    for t in np.round(np.arange(0.0, 0.96, 0.05), 2):
        sel = sc >= t
        if sel.sum() and ok[sel].mean() >= 0.5:
            thr = float(t)
            break
    checks["threshold"] = {"value": thr, "valid_share_kept": round(100 * float((sc >= thr).mean()), 1),
                           "valid_top1_right_when_kept": round(100 * float(ok[sc >= thr].mean()), 1)}

    # write the new prepared records: isolated IOCs attached to the sentence of their top technique
    summary = {}
    for s in ("train", "valid", "test"):
        (out / s).mkdir(parents=True, exist_ok=True)
        n_iso = n_att = 0
        for f, r, rep in data[s]:
            z = dict(np.load(f))
            rows = [np.asarray(x, np.int32) for x in r.ioc_rows]
            flag = np.zeros(len(r.ioc_key), np.int8)
            if rep.techs and len(r.ioc_key):
                pcs = pca.transform(r.ioc_X.astype(np.float32))
                for k, key in enumerate(r.ioc_key):
                    if len(rows[k]):
                        continue
                    n_iso += 1
                    sc_k = model.predict_proba(pair_rows(rep, onto, r.ioc_X[k], ioc_type(key), rows[k],
                                                         len(r.ioc_key), pcs[k]))[:, 1]
                    j = int(np.argmax(sc_k))
                    if sc_k[j] >= thr:
                        rows[k] = np.array([rep.stats[rep.techs[j]]["best_row"]], np.int32)
                        flag[k] = 1
                        n_att += 1
            else:
                n_iso += sum(1 for x in rows if not len(x))
            z["ioc_ptr"] = np.cumsum([0] + [len(x) for x in rows]).astype(z["ioc_ptr"].dtype)
            z["ioc_rows"] = (np.concatenate(rows) if rows else np.zeros(0)).astype(z["ioc_rows"].dtype)
            z["ioc_inferred"] = flag
            np.savez_compressed(out / s / f.name, **z)
        summary[s] = {"reports": len(data[s]), "isolated_iocs": n_iso, "attached": n_att}
    for extra in ("cskg_stats.json",):
        if (root / extra).exists():
            shutil.copy(root / extra, out / f"source_{extra}")
    imp = dict(zip(FEATURES, [None] * len(FEATURES)))
    result = {"source": str(root), "sent_vectors": str(SENT), "model": "HistGradientBoostingClassifier(max_iter 400, lr 0.05)",
              "train_pairs": int(sum(len(x) for x in Xtr)), "train_connected_iocs": len(Xtr), "check": checks,
              "written": summary, "features": list(imp), "seconds": round(time.perf_counter() - t0, 1)}
    (out / "manifest.json").write_text(json.dumps(result, indent=1), encoding="utf-8")
    print(json.dumps(result, indent=1), flush=True)


if __name__ == "__main__":
    main()
