"""Re-rank the 34 real-world reports with other trained models, offline, from the CSKGs the website already built.

  python -m cta.realworld_rescore full_seed0 clean_full_seed0 ...   -> runs/realworld/rescore.json
  python -m cta.realworld_rescore --out x.json name ...

realworld_eval.py stored each report's full website answer (results/<id>.json, including the CSKG with its vectors),
so another model can be tried on exactly the same graphs without running the website again.
"""
from __future__ import annotations

import json
import shutil
import sys
import tempfile
from pathlib import Path

import numpy as np

from cta.serve import Attributor
from cta.train import OUT

SERVICE = Path(__file__).resolve().parents[1]
RW = SERVICE / "runs" / "realworld"
GROUPS = SERVICE.parents[1] / "datasets" / "d2_model_ready" / "groups.json"


def main() -> None:
    args = sys.argv[1:]
    out_path = RW / "rescore.json"
    if args[:1] == ["--out"]:
        out_path, args = Path(args[1]), args[2:]
    names = args
    summary = json.loads((RW / "summary.json").read_text(encoding="utf-8"))
    answers = {s["id"]: json.loads((RW / "results" / f"{s['id']}.json").read_text(encoding="utf-8")) for s in summary}
    out = {}
    for name in names:
        with tempfile.TemporaryDirectory() as tmp:
            folder = Path(tmp)
            for f in ("model.pt", "config.json"):
                shutil.copy2(OUT / name / f, folder / f)
            shutil.copy2(GROUPS, folder / "groups.json")
            att = Attributor.load(folder, "cpu")
            ranks, rows = [], []
            for s in summary:
                ranked = att.attribute(answers[s["id"]]["cskg"], top=25, explain=0)["ranked"]
                order = [r["actor"] for r in ranked]
                rank = order.index(s["group"]) + 1
                ranks.append(rank)
                rows.append({"id": s["id"], "group": s["group"], "rank": rank, "top3": order[:3]})
        r = np.array(ranks)
        out[name] = {"top1": int((r == 1).sum()), "top3": int((r <= 3).sum()), "top5": int((r <= 5).sum()),
                     "median_rank": float(np.median(r)), "n": len(r), "reports": rows}
        print(f"{name:28s} top1 {out[name]['top1']:2d}/34  top3 {out[name]['top3']:2d}/34  "
              f"top5 {out[name]['top5']:2d}/34  median rank {out[name]['median_rank']}", flush=True)
    out_path.write_text(json.dumps(out, indent=1, ensure_ascii=False), encoding="utf-8")


if __name__ == "__main__":
    main()
