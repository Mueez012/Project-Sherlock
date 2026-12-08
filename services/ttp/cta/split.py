"""The paper's split of D2 for attribution: train : test = 8 : 2 (IV-A2), and 10% of train for validation (Table V).

  python -m cta.split        -> runs/cta_full/split_8_2.json  {"train": [...], "valid": [...], "test": [...]}

[Paper] "All datasets were divided into training and testing sets at a ratio of 8:2"; Table V "Valid-split 0.1".
[Ours, how]: the split is stratified by group (each group 20% test, then 10% of the rest valid, rounded, at least
one test report when a group has 2 or more), with a fixed seed. Why: D2's groups range from 21 to 576 reports, and
a purely random split could leave a small group out of the test or validation set, so its scores could not be
measured. Keras' validation_split takes the LAST 10% of the training array, which depends on file order; a
stratified random choice gives the same size without that accident.
Only reports that cta.prepare produced are used (report 11805 is missing: its file is blocked by the antivirus).
The TTP model was trained on D1, not D2, so re-splitting D2 leaks nothing into the attribution test.
"""
from __future__ import annotations

import json
import random
from collections import defaultdict
from pathlib import Path

SERVICE = Path(__file__).resolve().parents[1]
REPO = SERVICE.parents[1]
D2 = REPO / "datasets" / "d2_model_ready"
PREPARED = SERVICE / "runs" / "cta_full" / "prepared"
OUT = SERVICE / "runs" / "cta_full" / "split_8_2.json"
SEED = 0


def main() -> None:
    have = {p.stem for p in PREPARED.glob("*/*.npz")}
    by_group: dict[int, list[str]] = defaultdict(list)
    for split in ("train", "valid", "test"):
        for line in (D2 / f"{split}.jsonl").read_text(encoding="utf-8").splitlines():
            d = json.loads(line)
            if str(d["report_id"]) in have:
                by_group[int(d["label"])].append(str(d["report_id"]))
    rng = random.Random(SEED)
    out = {"train": [], "valid": [], "test": []}
    for label in sorted(by_group):
        ids = sorted(by_group[label], key=int)
        rng.shuffle(ids)
        n_test = max(1, round(0.2 * len(ids))) if len(ids) >= 2 else 0
        rest = ids[n_test:]
        n_valid = max(1, round(0.1 * len(rest))) if len(rest) >= 2 else 0
        out["test"] += ids[:n_test]
        out["valid"] += rest[:n_valid]
        out["train"] += rest[n_valid:]
    for k in out:
        out[k] = sorted(out[k], key=int)
    out["about"] = {"rule": "stratified 8:2 train:test, then 10% of train as validation", "seed": SEED,
                    "sizes": {k: len(out[k]) for k in ("train", "valid", "test")}}
    OUT.write_text(json.dumps(out, indent=1), encoding="utf-8")
    print(out["about"])


if __name__ == "__main__":
    main()
