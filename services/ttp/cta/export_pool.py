"""[ours] Export the website bundle of the graph-model opinion pool (models/cta-v3-graphpool).

  cd services/ttp
  python -m cta.export_pool --pool-result runs/cta_full/extensions_vw/pool_final.json --out ../../models/cta-v3-graphpool

What goes in:
  pool.json              the members (in pool order), equal weights, the word-model fusion (T, w_text chosen on
                         validation by cta.pool_eval), and the test numbers, for the record
  members/<name>/        each member's model.pt and config.json, plus its training settings (inputs.json)
  groups.json, word_model.npz, word_vocab.json
                         from the fusion bundle cta-v2-fusion: the same 25 groups and the same word classifier
                         (TF-IDF + LinearSVC, C=3, refitted here and checked to be identical)
  entities/              what serving needs to rebuild the extension nodes (cta.live_nodes): the victim list, the
                         word-node vocabulary and IDF (TF-IDF refitted on D2 train exactly as cta.entities words, and
                         checked against runs/cta_full/word_nodes/vocab.json), the word top-N, and the software
                         names dropped as too common on D2 train (runs/cta_full/sw_nodes/manifest.json)
"""
from __future__ import annotations

import argparse
import json
import shutil
from pathlib import Path

import numpy as np

SERVICE = Path(__file__).resolve().parents[1]
RUNS = SERVICE / "runs" / "cta_full"


def main() -> None:
    from sklearn.feature_extraction.text import TfidfVectorizer

    from cta.entities import VICTIMS, _reports
    from cta.train import OUT

    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--pool-result", type=Path, required=True)
    p.add_argument("--fusion-bundle", type=Path, default=SERVICE.parents[1] / "models" / "cta-v2-fusion")
    p.add_argument("--out", type=Path, required=True)
    a = p.parse_args()
    res = json.loads(a.pool_result.read_text(encoding="utf-8"))
    if a.out.exists():
        raise SystemExit(f"{a.out} exists; remove it first (nothing is overwritten)")
    (a.out / "members").mkdir(parents=True)
    members = []
    for name in res["pool"]:
        src, dst = OUT / name, a.out / "members" / name
        dst.mkdir()
        for f in ("model.pt", "config.json"):
            shutil.copy2(src / f, dst / f)
        settings = json.loads((src / "result.json").read_text(encoding="utf-8"))["settings"]
        inputs = {k: settings.get(k) for k in ("sent_vectors", "sw_nodes", "victim_nodes", "word_nodes", "view_fusion",
                                               "bag_view", "ent_init", "select", "seed", "tag")}
        (dst / "inputs.json").write_text(json.dumps(inputs, indent=1), encoding="utf-8")
        for d in ("victim_nodes", "word_nodes", "sw_nodes"):
            if inputs[d] and "masked" in str(inputs[d]):
                raise SystemExit(f"{name} was trained on masked inputs; the website reads real text")
        members.append({"name": name, "valid": res["members"][name]["valid"]["micro_top1_acc"],
                        "test": res["members"][name]["test"]["micro_top1_acc"]})
    for f in ("groups.json", "word_model.npz", "word_vocab.json"):
        shutil.copy2(a.fusion_bundle / f, a.out / f)
    old = json.loads((a.fusion_bundle / "fusion.json").read_text(encoding="utf-8"))
    wt = res["with_text"]
    if float(old["svm_C"]) != 3.0:
        raise SystemExit("the fusion bundle's word classifier is not the C=3 model cta.pool_eval used")

    # entities: victims, word vocabulary + IDF (refit on train, as cta.entities words), software filter
    ent = a.out / "entities"
    ent.mkdir()
    tv = TfidfVectorizer(sublinear_tf=True, min_df=2, max_df=0.9, max_features=20000)
    tv.fit([" ".join(r["sentences"]) for r in _reports()["train"]])
    words = [w for w, _ in sorted(tv.vocabulary_.items(), key=lambda kv: kv[1])]
    if words != json.loads((RUNS / "word_nodes" / "vocab.json").read_text(encoding="utf-8")):
        raise SystemExit("refitted word vocabulary differs from the training word nodes")
    (ent / "words_vocab.json").write_text(json.dumps(words, ensure_ascii=False), encoding="utf-8")
    np.save(ent / "words_idf.npy", tv.idf_.astype(np.float64))
    word_top = json.loads((RUNS / "word_nodes" / "manifest.json").read_text(encoding="utf-8"))["top"]
    dropped = json.loads((RUNS / "sw_nodes" / "manifest.json").read_text(encoding="utf-8"))["dropped_as_common"]
    (ent / "entities.json").write_text(json.dumps({"victims": list(VICTIMS), "word_top": word_top,
                                                   "software_dropped": dropped}, indent=1), encoding="utf-8")
    pool = {"members": members, "weights": "equal (linear opinion pool, ref [17])",
            "rule": "the 5 unmasked graph-extension runs with the highest validation top-1 (POOL_RULE.md)",
            "T": wt["T"], "w_text": wt["w_text"], "chosen_on": "D2 validation top-1 (cta.pool_eval)",
            "test": {"graph_pool": {k: res["opinion_pool"]["test"][k] for k in ("micro_top1_acc", "macro_f1", "micro_top3_acc")},
                     "graph_pool_plus_words": {k: wt["test"][k] for k in ("micro_top1_acc", "macro_f1", "micro_top3_acc")},
                     "words_only": {k: wt["text_only_test"][k] for k in ("micro_top1_acc", "macro_f1", "micro_top3_acc")}},
            "sentence_encoder": "unchanged SecureBERT (TTP_API_SENTENCE_ENCODER, e.g. /models/securebert-base)"}
    (a.out / "pool.json").write_text(json.dumps(pool, indent=1), encoding="utf-8")
    (a.out / "config.json").write_text(json.dumps({"kind": "graph_pool", "n_actors": 25}, indent=1), encoding="utf-8")
    print(json.dumps(pool, indent=1))


if __name__ == "__main__":
    main()
