"""Choose the settings the paper leaves open, on the VALIDATION split only (paper IV-A3: "We employed KerasTuner").

  python -m cta.tune --trials 16 --parallel 4        -> runs/cta_full/tune/summary.json, models/tune_XX/

[Paper] Table V fixes: dims 48, 4 GAT heads, 4 SSM heads (state size), 3+3 layers, Adam, lr 1e-4, dropout 0.1,
100 epochs, valid-split 0.1, early stopping after 5 epochs without improvement.
[Ours, what is searched] everything Table V does not fix: batch size, K (CL pairs per graph), lambda (Eq. 18),
tau (Eq. 20), eps and theta (Eq. 7), the Bernoulli keep probability (Eq. 7) and the hidden size of MLP_A (Eq. 17).
[Ours, how] KerasTuner's default search, RandomSearch, with a fixed seed: each trial draws one value per setting
from the grid below and trains the full model with the paper's rules. Objective: the lowest validation loss
(KerasTuner's default objective, "val_loss"); the validation loss is the BCE of Eq. 19, the same number the
paper's early stopping watches. The CL term is not part of it because it needs random samples, so it would differ
from run to run on the same model.
Why these ranges: Eq. 20 uses a raw dot product, which has no lower bound, so tau must be allowed to be large and
lambda small enough to keep the CL term from swamping the BCE term; the other ranges bracket common values.
The test split is never looked at here.
"""
from __future__ import annotations

import argparse
import json
import random
import subprocess
import sys
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

SERVICE = Path(__file__).resolve().parents[1]
OUT = SERVICE / "runs" / "cta_full" / "tune"
MODELS = SERVICE / "runs" / "cta_full" / "models"
SPACE = {
    "batch-size": [8, 16, 32],
    "K": [1, 2, 4],
    "lam": [0.001, 0.01, 0.05, 0.1, 0.5],
    "tau": [0.5, 1.0, 2.0, 5.0, 10.0],
    "eps": [0.01, 0.05, 0.1, 0.5],
    "theta": [0.3, 0.5, 0.7],
    "keep-edge": [0.8, 0.9, 0.95],
    "mlp-hidden": [48, 96, 192],
}
# Second search (2026-11-22, cosine Eq. 20, Table II split): only the CL settings change meaning when the vectors are
# normalised, so only they are searched; the rest stay at the first search's winner (trial 5), chosen on validation.
FIXED_CL = {"batch-size": 8, "eps": 0.5, "theta": 0.7, "keep-edge": 0.95, "mlp-hidden": 192, "cl-sim": "cosine"}
SPACE_CL = {"K": [2, 4], "lam": [0.01, 0.05, 0.1, 0.5, 1.0], "tau": [0.05, 0.1, 0.2, 0.5, 1.0]}


def run(trial: dict) -> dict:
    tag = f"{trial.get('prefix', 't')}{trial['id']:02d}"
    cmd = [sys.executable, "-m", "cta.train", "--variant", "full", "--seed", "0", "--tag", f"tune_{tag}"]
    for k, v in trial["params"].items():
        cmd += [f"--{k}", str(v)]
    log = OUT / f"{tag}.log"
    with log.open("w", encoding="utf-8") as f:
        subprocess.run(cmd, cwd=SERVICE, stdout=f, stderr=subprocess.STDOUT, env={**__import__("os").environ,
                       "PYTHONUTF8": "1"}, check=False)
    res_path = MODELS / f"full_seed0_tune_{tag}" / "result.json"
    if not res_path.exists():
        return {**trial, "failed": True}
    r = json.loads(res_path.read_text(encoding="utf-8"))
    best = min(h["valid_loss"] for h in r["history"])
    v = r["valid"]["keep_100"]
    out = {**trial, "val_loss": best, "best_epoch": r["best_epoch"], "valid_top1": v["micro_top1_acc"],
           "valid_macro_f1": v["macro_f1"]}
    print(json.dumps(out), flush=True)
    return out


def main() -> None:
    p = argparse.ArgumentParser()
    p.add_argument("--trials", type=int, default=16)
    p.add_argument("--parallel", type=int, default=4)
    p.add_argument("--seed", type=int, default=0)
    p.add_argument("--space", default="all", choices=("all", "cl"))
    a = p.parse_args()
    OUT.mkdir(parents=True, exist_ok=True)
    rng = random.Random(a.seed)
    space, fixed, prefix = (SPACE, {}, "t") if a.space == "all" else (SPACE_CL, FIXED_CL, "c")
    trials, seen = [], set()
    while len(trials) < a.trials:                      # distinct combinations only
        params = {k: rng.choice(v) for k, v in space.items()}
        key = tuple(sorted(params.items()))
        if key not in seen:
            seen.add(key)
            trials.append({"id": len(trials), "prefix": prefix, "params": {**fixed, **params}})
    with ThreadPoolExecutor(a.parallel) as pool:
        results = list(pool.map(run, trials))
    ok = sorted((r for r in results if not r.get("failed")), key=lambda r: r["val_loss"])
    summary = {"objective": "lowest validation loss (BCE, Eq. 19)", "space": space, "fixed": fixed, "trials": results,
               "best": ok[0] if ok else None}
    (OUT / ("summary.json" if a.space == "all" else "summary_cl.json")).write_text(json.dumps(summary, indent=1), encoding="utf-8")
    print("BEST", json.dumps(summary["best"]), flush=True)


if __name__ == "__main__":
    main()
