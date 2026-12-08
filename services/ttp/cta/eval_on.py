"""Evaluate saved CTA models on another set of test reports (same metrics as cta.train's evaluate).

  python -m cta.eval_on --models full_seed0 ... --prepared runs/cta_full/prepared_clean --split-file "" --out x.json
"""
from __future__ import annotations

import argparse
import json
from pathlib import Path

import torch

from cta.graph import Ontology
from cta.model import ThreatMambaCTA
from cta.train import N_ACTORS, OUT, evaluate, load_split


def load_model(name: str, device) -> ThreatMambaCTA:
    cfg = json.loads((OUT / name / "config.json").read_text(encoding="utf-8"))
    from cta.link_rule import use_rule
    use_rule(cfg.get("ioc_link", "paper"))     # graphs built after this call use the model's own link rule
    m = ThreatMambaCTA(N_ACTORS, use_mamba=cfg["use_mamba"], score=cfg["score"], mlp_hidden=cfg.get("mlp_hidden", 48),
                       use_sent=cfg.get("use_sent", False), use_sw=cfg.get("use_sw", False),
                       n_victims=cfg.get("n_victims", 0), n_words=cfg.get("n_words", 0),
                       view_fusion=cfg.get("view_fusion", False), bag_view=cfg.get("bag_view", False),
                       n_ioa=cfg.get("n_ioa", 0))
    m.load_state_dict(torch.load(OUT / name / "model.pt", map_location=device))
    return m.to(device).eval()


def main() -> None:
    p = argparse.ArgumentParser()
    p.add_argument("--models", nargs="+", required=True)
    p.add_argument("--prepared", required=True)
    p.add_argument("--split", default="test")
    p.add_argument("--split-file", default="", help="'' = the prepared folders' own split (Table II, default)")
    p.add_argument("--out", required=True)
    a = p.parse_args()
    device = torch.device("cuda" if torch.cuda.is_available() else "cpu")
    onto = Ontology()
    records = load_split(a.split, Path(a.prepared), Path(a.split_file) if a.split_file else None)
    res = {}
    for name in a.models:
        r = evaluate(load_model(name, device), records, onto, device)
        r.pop("predictions")
        res[name] = r
        k = r["keep_100"]
        print(f"{name:28s} n={len(records)} top1 {k['micro_top1_acc']:6.2f} top3 {k['micro_top3_acc']:6.2f} "
              f"macroF1 {k['macro_f1']:6.2f} macroAUC {k['macro_auc']:6.2f}", flush=True)
    Path(a.out).write_text(json.dumps({"prepared": a.prepared, "split": a.split, "n": len(records), "results": res},
                                      indent=1), encoding="utf-8")


if __name__ == "__main__":
    main()
