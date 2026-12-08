"""Side-by-side comparison of the final runs with the paper (Tables VII, VIII, X), mean and spread over seeds.

  python -m cta.compare            -> runs/cta_full/final/comparison.json  (and a printed table)

Reads models/<variant>_seed<0,1,2>_paper/result.json (cta.train) and models/baselines.json (cta.baselines).
[Ours] mean +/- sample standard deviation over the 3 seeds; the paper reports single numbers.
"""
from __future__ import annotations

import json
from pathlib import Path

import numpy as np

from cta.train import OUT, SERVICE

FINAL = SERVICE / "runs" / "cta_full" / "final"
TAG = "paper"
SEEDS = (0, 1, 2)
VARIANTS = {"full": "Full model", "no_mamba": "w/o MAMBA", "no_cl": "w/o CL"}
KEYS = ["micro_f1", "macro_f1", "micro_top1_acc", "micro_top3_acc", "micro_top5_acc", "macro_top1_acc",
        "macro_top3_acc", "macro_top5_acc"]
# Paper Table VII (D2)
PAPER_VII = {
    "Full model": [72.01, 55.91, 72.01, 84.28, 89.22, 55.19, 69.98, 77.19],
    "w/o MAMBA": [67.37, 49.24, 67.37, 82.49, 88.62, 48.30, 63.42, 72.19],
    "w/o CL": [66.92, 47.43, 66.92, 83.53, 88.77, 46.47, 71.59, 80.62],
    "w/o IOCHunter": [63.30, 28.65, 63.30, 81.91, 91.49, 30.96, 60.98, 78.58],
}
PAPER_BASE = {"DT": (5.86, 2.22), "RF": (5.33, 1.96), "GradientBoosting": (29.25, 3.49), "SVC": (46.05, 14.28),
              "MLP": (40.70, 5.88)}
KEEP = (20, 40, 60, 80, 100)
# Paper Table VIII, ThreatMAMBA row (keep 20..100%, then A, B) and Table X, ThreatMAMBA row
PAPER_VIII = {"micro_top1_acc": [39.03, 45.82, 52.41, 54.93, 72.01, 37.54, 30.32],
              "macro_f1": [32.62, 37.12, 41.22, 43.69, 55.91, 26.58, 26.17],
              "micro_top3_acc": [60.08, 67.82, 71.09, 72.46, 84.28, 26.52, 55.23]}
PAPER_X = {"D_intra": 10.862, "D_inter": 33.436, "D_separ": 3.078}


def stat(values) -> dict:
    a = np.array(values, float)
    return {"mean": round(float(a.mean()), 2), "std": round(float(a.std(ddof=1)) if len(a) > 1 else 0.0, 2),
            "runs": [round(float(x), 2) for x in a]}


def main() -> None:
    global TAG, FINAL
    import argparse
    ap = argparse.ArgumentParser()
    ap.add_argument("--tag", default=TAG)
    ap.add_argument("--out", type=Path, default=FINAL)
    a = ap.parse_args()
    TAG, FINAL = a.tag, a.out
    out = {"table_vii": {}, "table_viii": {}, "table_x": {}, "validation": {}, "paper_vii": PAPER_VII,
           "paper_baselines": PAPER_BASE, "paper_viii": PAPER_VIII, "paper_x": PAPER_X, "baselines": json.loads((OUT / "baselines.json").read_text("utf-8"))}
    for v, label in VARIANTS.items():
        rs = [json.loads((OUT / f"{v}_seed{s}_{TAG}" / "result.json").read_text("utf-8")) for s in SEEDS]
        out["table_vii"][label] = {k: stat([r["test"]["keep_100"][k] for r in rs]) for k in KEYS + ["macro_auc"]}
        out["table_viii"][label] = {
            "by_keep": {p: {k: stat([r["test"][f"keep_{p}"][k] for r in rs]).get("mean") for k in
                            ("micro_top1_acc", "macro_f1", "micro_top3_acc")} for p in KEEP},
            "line_fit": {k: {"A": stat([r["test"]["line_fit"][k]["A"] for r in rs]),
                             "B": stat([r["test"]["line_fit"][k]["B"] for r in rs])}
                         for k in ("micro_top1_acc", "macro_f1", "micro_top3_acc")}}
        out["table_x"][label] = {k: stat([r["test"]["separation"][k] for r in rs])
                                 for k in ("D_intra", "D_inter", "D_separ")}
        out["validation"][label] = [{"seed": s, "best_epoch": r["best_epoch"],
                                     "valid_loss": min(h["valid_loss"] for h in r["history"]),
                                     "valid_top1": r["valid"]["keep_100"]["micro_top1_acc"]}
                                    for s, r in zip(SEEDS, rs, strict=True)]
    FINAL.mkdir(parents=True, exist_ok=True)
    (FINAL / "comparison.json").write_text(json.dumps(out, indent=1), encoding="utf-8")
    names = ["micro-F1", "macro-F1", "top1", "top3", "top5", "mTop1", "mTop3", "mTop5"]
    print(f"{'':22s}" + "".join(f"{n:>14s}" for n in names))
    for label, vals in PAPER_VII.items():
        print(f"{'paper ' + label:22s}" + "".join(f"{x:14.2f}" for x in vals))
    for label, d in out["table_vii"].items():
        print(f"{'ours ' + label:22s}" + "".join(f"{d[k]['mean']:8.2f}+-{d[k]['std']:<4.2f}" for k in KEYS))
    for label, d in out["table_x"].items():
        print(label, {k: d[k]["mean"] for k in d})
    for label, d in out["table_viii"].items():
        print(label, {p: d["by_keep"][p]["micro_top1_acc"] for p in KEEP}, d["line_fit"]["micro_top1_acc"]["A"]["mean"])


if __name__ == "__main__":
    main()
