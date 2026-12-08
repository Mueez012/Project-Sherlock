"""[ours, extension C] Cross-report IOC vote: combine a trained CTA model with the groups of the training reports that
share an IOC with the report being attributed.

  cd services/ttp
  python -m cta.ioc_vote --models full_seed0_whole full_seed1_whole full_seed2_whole \
      --prepared runs/cta_full/prepared_whole --out runs/cta_full/extensions/ioc_vote_paper.json

The paper's CSKG is one graph per report, so the model never sees that two reports name the same IOC. Here:
  vote(r)  = sum over r's IOCs k that also occur in training reports of at most G groups of
             (share of k's training reports that belong to each group)         -> normalised to sum 1
  final(r) = (1 - w) * model(r) / sum(model(r)) + w * vote(r)       if r has a vote, else the model alone
G (how many groups an IOC may point to before it counts as a shared "hub", e.g. a vendor's website) and w are chosen
on the VALIDATION reports by top-1 accuracy (ties: smaller w, then smaller G); the test reports are scored once.
Only training reports vote, so no test label is used.

--expand <all_results.csv> (the teammate's RapidDNS lookups, columns report_id, to_type, to_ioc, in_report): each
report's IOC set is widened with the values its own IOCs resolved to (e.g. a domain's IP), so two reports whose
domains share an IP now share a key. The same G and w rules apply; it changes nothing for reports without lookups.
"""
from __future__ import annotations

import argparse
import csv
import json
from collections import Counter, defaultdict
from pathlib import Path

import numpy as np
import torch

from cta.eval_on import load_model
from cta.graph import Ontology, Record, build
from cta.train import N_ACTORS, OUT, PREPARED, metrics, predict, load_split

GROUPS = (1, 2, 3, N_ACTORS)
WEIGHTS = tuple(round(0.1 * i, 1) for i in range(11))


def ioc_index(train: list[Record]) -> dict[str, Counter]:
    """IOC key -> how many training reports of each group mention it (a report counts once)."""
    index: dict[str, Counter] = defaultdict(Counter)
    for r in train:
        for key in set(r.ioc_key):
            index[key][r.label] += 1
    return dict(index)


def expansion(path: Path) -> dict[str, set[str]]:
    """report id -> extra IOC keys from the lookups ("IOC:<type>:<value>", the CSKG key form)."""
    extra: dict[str, set[str]] = defaultdict(set)
    with open(path, encoding="utf-8") as f:
        for row in csv.DictReader(f):
            if row.get("in_report") == "no" and row["to_ioc"]:
                extra[str(row["report_id"])].add(f"IOC:{row['to_type']}:{row['to_ioc'].strip().lower()}")
    return dict(extra)


def expand(records: list[Record], extra: dict[str, set[str]]) -> list[Record]:
    from dataclasses import replace
    return [replace(r, ioc_key=sorted(set(r.ioc_key) | extra.get(str(r.report_id), set()))) for r in records]


def votes(records: list[Record], index: dict[str, Counter], max_groups: int) -> np.ndarray:
    """(n, 25) vote distribution per report; an all-zero row means no usable shared IOC."""
    out = np.zeros((len(records), N_ACTORS))
    for i, r in enumerate(records):
        for key in set(r.ioc_key):
            c = index.get(key)
            if c and len(c) <= max_groups:
                total = sum(c.values())
                for label, n in c.items():
                    out[i, label] += n / total
        if out[i].sum():
            out[i] /= out[i].sum()
    return out


def fuse(prob: np.ndarray, vote: np.ndarray, w: float) -> np.ndarray:
    p = prob / prob.sum(1, keepdims=True).clip(1e-12)
    has = vote.sum(1) > 0
    return np.where(has[:, None], (1 - w) * p + w * vote, p)


def choose(prob_v, y_v, records_v, index) -> tuple[int, float, float]:
    best = None
    for g in GROUPS:
        vote = votes(records_v, index, g)
        for w in WEIGHTS:
            acc = float((fuse(prob_v, vote, w).argmax(1) == y_v).mean())
            if best is None or acc > best[2] + 1e-12:
                best = (g, w, acc)
    return best


def coverage(records, vote, y) -> dict:
    has = vote.sum(1) > 0
    return {"reports": len(records), "with_vote": int(has.sum()), "with_vote_pct": round(100 * has.mean(), 2),
            "vote_top1_on_those": round(100 * float((vote[has].argmax(1) == y[has]).mean()), 2) if has.any() else None}


def main() -> None:
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--models", nargs="+", required=True)
    p.add_argument("--prepared", default=str(PREPARED))
    p.add_argument("--sent-vectors", default="", help="needed for models trained with --sent-vectors")
    p.add_argument("--expand", default="", help="lookup results CSV that widens each report's IOC set (see above)")
    p.add_argument("--out", required=True)
    a = p.parse_args()
    device = torch.device("cuda" if torch.cuda.is_available() else "cpu")
    onto = Ontology()
    root = Path(a.prepared)
    sent = Path(a.sent_vectors) if a.sent_vectors else None
    train_r = load_split("train", root)
    split_r = {s: load_split(s, root, None, sent) for s in ("valid", "test")}
    graphs = {s: [build(r, onto) for r in rs] for s, rs in split_r.items()}   # the model sees the report as it is
    if a.expand:
        extra = expansion(Path(a.expand))
        train_r = expand(train_r, extra)
        split_r = {s: expand(rs, extra) for s, rs in split_r.items()}
    index = ioc_index(train_r)
    y = {s: np.array([r.label for r in rs]) for s, rs in split_r.items()}
    res = {"settings": {"prepared": a.prepared, "sent_vectors": a.sent_vectors, "expand": a.expand, "groups_grid": GROUPS,
                        "weights_grid": WEIGHTS, "train_reports": len(train_r), "indexed_iocs": len(index)},
           "models": {}}
    for name in a.models:
        cfg = json.loads((OUT / name / "config.json").read_text(encoding="utf-8"))
        if cfg.get("use_sent") and sent is None:
            raise SystemExit(f"{name} needs --sent-vectors")
        model = load_model(name, device)
        prob = {s: predict(model, graphs[s], device)[0] for s in split_r}
        g, w, vacc = choose(prob["valid"], y["valid"], split_r["valid"], index)
        vote_t = votes(split_r["test"], index, g)
        before, after = metrics(prob["test"], y["test"]), metrics(fuse(prob["test"], vote_t, w), y["test"])
        res["models"][name] = {"chosen": {"max_groups": g, "w": w, "valid_top1": round(100 * vacc, 2)},
                               "test_model_only": before, "test_with_vote": after,
                               "coverage_valid": coverage(split_r["valid"], votes(split_r["valid"], index, g), y["valid"]),
                               "coverage_test": coverage(split_r["test"], vote_t, y["test"])}
        print(f"{name:32s} G={g:2d} w={w:.1f}  test top1 {before['micro_top1_acc']:6.2f} -> {after['micro_top1_acc']:6.2f}"
              f"  macroF1 {before['macro_f1']:6.2f} -> {after['macro_f1']:6.2f}", flush=True)
    Path(a.out).parent.mkdir(parents=True, exist_ok=True)
    Path(a.out).write_text(json.dumps(res, indent=1), encoding="utf-8")


if __name__ == "__main__":
    main()
