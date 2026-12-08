"""[ours] Opinion pools of trained CTA models, after Teuwen's modular attribution with opinion pools (paper ref [17]).

  cd services/ttp
  python -m cta.pool_eval --pool full_seed0_extALLL full_seed1_extALLL full_seed2_extALLL --out runs/.../pool.json \
      [--with-text]

Each model is scored on exactly the graphs it was trained on: its saved settings (result.json) say which prepared
records, sentence vectors and software / victim / word nodes it used, and those are rebuilt for valid and test.
Linear opinion pool: the average of the models' normalised probabilities (equal weights, so nothing is tuned on test).
--with-text: the pool is then fused with the word classifier of extension D (cta.text_fusion: TF-IDF + linear SVM; the
temperature and weight chosen on VALIDATION only), as the paper's own late-fusion reference [17] does with modules.
"""
from __future__ import annotations

import argparse
import json
from pathlib import Path

import numpy as np
import torch

from cta.eval_on import load_model
from cta.graph import Ontology, build
from cta.train import OUT, load_split, metrics, predict


def records_for(settings: dict, split: str):
    ent = {k: Path(settings[f"{k}_nodes"]) for k in ("victim", "word", "ioa")
           if settings.get(f"{k}_nodes")}
    return load_split(split, Path(settings["prepared"]), Path(settings["split"]) if settings.get("split") else None,
                      Path(settings["sent_vectors"]) if settings.get("sent_vectors") else None,
                      Path(settings["sw_nodes"]) if settings.get("sw_nodes") else None, ent or None)


def norm(p: np.ndarray) -> np.ndarray:
    return p / p.sum(1, keepdims=True).clip(1e-12)


def main() -> None:
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--pool", nargs="+", required=True, help="model names under runs/cta_full/models")
    p.add_argument("--with-text", action="store_true")
    p.add_argument("--mask-names", action="store_true", help="word model on group-name-masked text (masked check)")
    p.add_argument("--out", required=True)
    a = p.parse_args()
    device = torch.device("cuda" if torch.cuda.is_available() else "cpu")
    onto = Ontology()
    probs, y, ids = {}, {}, {}
    for name in a.pool:
        settings = json.loads((OUT / name / "result.json").read_text(encoding="utf-8"))["settings"]
        model = load_model(name, device)
        probs[name] = {}
        for split in ("valid", "test"):
            recs = records_for(settings, split)
            got_ids = [r.report_id for r in recs]
            if split in ids and got_ids != ids[split]:
                raise SystemExit(f"{name}: its {split} reports differ from the other models'")
            ids[split], y[split] = got_ids, np.array([r.label for r in recs])
            probs[name][split] = predict(model, [build(r, onto) for r in recs], device)[0]
        print(f"{name:34s} valid top1 {metrics(probs[name]['valid'], y['valid'])['micro_top1_acc']:6.2f}  "
              f"test top1 {metrics(probs[name]['test'], y['test'])['micro_top1_acc']:6.2f}", flush=True)
    pool = {s: np.mean([norm(probs[n][s]) for n in a.pool], axis=0) for s in ("valid", "test")}
    res = {"pool": a.pool,
           "members": {n: {s: metrics(probs[n][s], y[s]) for s in ("valid", "test")} for n in a.pool},
           "opinion_pool": {s: metrics(pool[s], y[s]) for s in ("valid", "test")},
           "predictions": {"test_ids": ids["test"], "test_label": y["test"].tolist(),
                           "pool_top5": np.argsort(-pool["test"], 1)[:, :5].tolist(),
                           "members_top1": {n: probs[n]["test"].argmax(1).tolist() for n in a.pool}}}
    print(f"{'opinion pool of ' + str(len(a.pool)):34s} valid top1 {res['opinion_pool']['valid']['micro_top1_acc']:6.2f}  "
          f"test top1 {res['opinion_pool']['test']['micro_top1_acc']:6.2f}  macroF1 "
          f"{res['opinion_pool']['test']['macro_f1']:.2f}  top3 {res['opinion_pool']['test']['micro_top3_acc']:.2f}", flush=True)
    if a.with_text:
        from cta.text_fusion import TextModel, choose_text, name_pattern, softmax, texts

        tx = {s: texts(s, name_pattern() if a.mask_names else None) for s in ("train", "valid", "test")}
        train_ids = sorted(tx["train"], key=int)
        tm = TextModel([tx["train"][i][0] for i in train_ids], np.array([tx["train"][i][1] for i in train_ids]),
                       [tx["valid"][i][0] for i in ids["valid"]], y["valid"])
        ts = {s: tm.scores([tx[s][i][0] for i in ids[s]]) for s in ("valid", "test")}
        T, w, vacc = choose_text(pool["valid"], ts["valid"], y["valid"])
        fused = (1 - w) * norm(pool["test"]) + w * softmax(ts["test"], T)
        res["predictions"]["fused_top5"] = np.argsort(-fused, 1)[:, :5].tolist()
        res["predictions"]["text_top1"] = ts["test"].argmax(1).tolist()
        res["with_text"] = {"T": T, "w_text": w, "valid_top1": round(100 * vacc, 2), "test": metrics(fused, y["test"]),
                            "text_only_test": metrics(softmax(ts["test"], 1.0), y["test"])}
        print(f"{'pool + word model (D)':34s} valid top1 {100 * vacc:6.2f}  test top1 "
              f"{res['with_text']['test']['micro_top1_acc']:6.2f}  (T={T}, w={w})", flush=True)
    Path(a.out).parent.mkdir(parents=True, exist_ok=True)
    Path(a.out).write_text(json.dumps(res, indent=1), encoding="utf-8")


if __name__ == "__main__":
    main()
