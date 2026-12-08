"""[ours, extension D] Build the website bundle of the fusion model: the graph model + the word classifier + the fusion
weights chosen on validation (cta.text_fusion), in a NEW folder; models/cta-v1 is left as it is.

  cd services/ttp
  python -m cta.export_fusion --graph full_seed0_whole --fusion runs/cta_full/extensions/text_fusion.json \
      --out ../../models/cta-v2-fusion

Before writing anything it re-scores the D2 test reports with the exported arrays and checks the result equals
text_fusion's (so the website gives the same answers as the evaluation).
"""
from __future__ import annotations

import argparse
import json
import shutil
from pathlib import Path

import numpy as np
import torch

from cta.eval_on import load_model
from cta.graph import Ontology, build
from cta.text_fusion import D2, TextModel, norm, texts
from cta.train import OUT, SERVICE, load_split, metrics, predict
from cta.word_model import WordModel, softmax


def main() -> None:
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--graph", default="full_seed0_whole")
    p.add_argument("--fusion", default=str(SERVICE / "runs" / "cta_full" / "extensions" / "text_fusion.json"))
    p.add_argument("--prepared", default=str(SERVICE / "runs" / "cta_full" / "prepared_whole"))
    p.add_argument("--out", default=str(SERVICE.parents[1] / "models" / "cta-v2-fusion"))
    a = p.parse_args()
    fusion = json.loads(Path(a.fusion).read_text(encoding="utf-8"))
    if fusion["settings"]["mask_names"]:
        raise SystemExit("export the full-text fusion (the website reads reports as they are)")
    chosen = fusion["models"][a.graph]["chosen"]
    T, w = chosen["T"], chosen["w_text"]
    cfg = json.loads((OUT / a.graph / "config.json").read_text(encoding="utf-8"))
    if cfg.get("use_sent"):
        raise SystemExit("the website has no sentence vectors yet: export a graph model trained without them")

    root = Path(a.prepared)
    train_r, valid_r, test_r = (load_split(s, root) for s in ("train", "valid", "test"))
    tx = {s: texts(s, None) for s in ("train", "valid", "test")}
    tm = TextModel([tx["train"][str(r.report_id)][0] for r in train_r], np.array([r.label for r in train_r]),
                   [tx["valid"][str(r.report_id)][0] for r in valid_r], np.array([r.label for r in valid_r]))
    word = WordModel.from_sklearn(tm.vec, tm.svm)
    test_text = [tx["test"][str(r.report_id)][0] for r in test_r]
    ours = np.stack([word.scores(t) for t in test_text])
    sk = tm.scores(test_text)
    diff = float(np.abs(ours - sk).max())
    if diff > 1e-6:
        raise SystemExit(f"exported word model differs from scikit-learn by {diff}")

    device = torch.device("cuda" if torch.cuda.is_available() else "cpu")
    onto = Ontology()
    graph = predict(load_model(a.graph, device), [build(r, onto) for r in test_r], device)[0]
    y = np.array([r.label for r in test_r])
    fused = (1 - w) * norm(graph) + w * softmax(ours, T)
    got = metrics(fused, y)["micro_top1_acc"]
    want = fusion["models"][a.graph]["test_graph_text"]["micro_top1_acc"]
    if abs(got - want) > 1e-6:
        raise SystemExit(f"re-scored test top-1 {got} differs from text_fusion's {want}")

    out = Path(a.out)
    out.mkdir(parents=True, exist_ok=True)
    shutil.copy2(OUT / a.graph / "model.pt", out / "model.pt")
    shutil.copy2(D2 / "groups.json", out / "groups.json")
    word.save(out)
    info = {"graph_model": a.graph, "T": T, "w_text": w, "svm_C": tm.C,
            "chosen_on": "D2 validation top-1 (cta.text_fusion)", "test_top1_fused": got,
            "test_top1_graph_only": metrics(graph, y)["micro_top1_acc"],
            "test_top1_text_only": metrics(softmax(ours, 1.0), y)["micro_top1_acc"],
            "max_abs_diff_vs_sklearn": diff}
    (out / "fusion.json").write_text(json.dumps(info, indent=1), encoding="utf-8")
    (out / "config.json").write_text(json.dumps(cfg | {
        "name": f"threatmamba-cta + word classifier (fusion, w_text={w}) [ours]"}, indent=1), encoding="utf-8")
    print(json.dumps(info, indent=1))


if __name__ == "__main__":
    main()
