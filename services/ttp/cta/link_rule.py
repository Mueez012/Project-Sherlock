"""[Ours, Track A5] A stricter IOC-to-technique link rule, kept beside the paper's rule (which stays the default).

Paper rule (cta.graph.structure): every IOC that sits in a sentence is linked to its NEAREST_TTPS = 3 nearest
techniques by sentence distance, however far away they are and whatever the IOC is. On D2 test 31% of these links
are 6 or more sentences away, and vendor, news and publisher links get technique edges like attacker C2s.

A5 rule, fixed BEFORE any link was labelled:
  1. an IOC whose role (Track A3, services/ioc/.../roles.py) is benign-reference gets no technique link;
  2. the other IOCs keep the paper's 3 nearest techniques, but only those within WINDOW = 2 sentences.
So A5 links are a subset of the paper's links, and it is measured by labelling the paper's links: kept links should
be right more often than removed ones.

  cd services/ttp && python -m cta.link_rule export          -> runs/cta_full/link_a5/iocs.json
  cd services/ioc && .venv/Scripts/python.exe ../ttp/cta/link_rule.py roles
                                                              -> runs/cta_full/link_a5/roles.json (+ benign_keys.json)
  cd services/ttp && python -m cta.link_rule links           -> data/annotated_v1/main/link_rows.json
  cd services/ttp && python -m cta.link_rule score           -> data/annotated_v1/main/link_score.json
  ... links --split valid / score --split valid               -> main/link_rows_valid.json, link_score_valid.json
      (fresh D2-valid links: the check of A5-strict, a variant found after looking at the test-link labels)

A role is decided per report; the graph needs one answer per IOC key (records are cut and joined in training), so a
key counts as benign when benign-reference is its role in most of the reports it appears in (benign_keys.json).
"""
from __future__ import annotations

import argparse
import json
import sys
from collections import Counter
from pathlib import Path

SERVICE = Path(__file__).resolve().parents[1]
REPO = SERVICE.parents[1]
D2 = REPO / "datasets" / "d2_model_ready"
OUT = SERVICE / "runs" / "cta_full" / "link_a5"
A1 = SERVICE / "data" / "annotated_v1" / "main"
PREPARED = SERVICE / "runs" / "cta_full" / "prepared_whole"
WINDOW = 2
NEAREST = 3


def nearest_links(hit_i, hit_l, hit_p, rows, n_tactics: int, labels, k: int = NEAREST) -> list[tuple[int, int, float]]:
    """The paper's rule for one IOC: [(label column, sentence distance, probability)] of its k nearest techniques
    (distance, then higher probability, then label id), as cta.graph.structure."""
    import numpy as np
    tm = hit_l >= n_tactics
    hi, hl, hp = hit_i[tm], hit_l[tm], hit_p[tm]
    if not len(rows) or not len(hi):
        return []
    dist = np.abs(hi[:, None] - np.asarray(rows)[None, :]).min(axis=1)
    best: dict[int, tuple[int, float]] = {}
    for d, c, p in zip(dist.tolist(), hl.tolist(), hp.tolist(), strict=True):
        cur = best.get(c)
        if cur is None or (d, -p) < (cur[0], -cur[1]):
            best[c] = (d, p)
    top = sorted(best.items(), key=lambda x: (x[1][0], -x[1][1], labels[x[0]]))[:k]
    return [(c, d, p) for c, (d, p) in top]


def a5_keeps(key: str, dist: int, benign: set[str], window: int = WINDOW) -> bool:
    return key not in benign and dist <= window


def use_rule(rule: str = "paper") -> None:
    """Switch cta.graph to `rule` ("paper" or "a5"; A5 reads benign_keys.json written by `roles`)."""
    from cta.graph import set_ioc_link_rule
    if rule == "a5":
        set_ioc_link_rule("a5", WINDOW, json.loads((OUT / "benign_keys.json").read_text(encoding="utf-8")))
    else:
        set_ioc_link_rule(rule)


def strict_keeps(role: str, dist: int, window: int = WINDOW) -> bool:
    """A5-strict: only IOCs whose role in this report is attacker, within `window` sentences. Found AFTER looking
    at the test-link labels (38.5% there), so it is checked on fresh D2-valid links before any use."""
    return role == "attacker" and dist <= window


def _d2(split: str) -> dict[str, dict]:
    return {str(json.loads(x)["report_id"]): json.loads(x) for x in (D2 / f"{split}.jsonl").open(encoding="utf-8")}


def export() -> None:
    sys.path.insert(0, str(SERVICE))
    from cta.train import load_split
    out = {}
    for split in ("train", "valid", "test"):
        d2 = _d2(split)
        for r in load_split(split, PREPARED, None):
            sents = d2[str(r.report_id)]["sentences"]
            out[str(r.report_id)] = [[key, key.split(":", 2)[1], key.split(":", 2)[2], [sents[int(i)] for i in rows]]
                                     for key, rows in zip(r.ioc_key, r.ioc_rows)]
    OUT.mkdir(parents=True, exist_ok=True)
    (OUT / "iocs.json").write_text(json.dumps(out, ensure_ascii=False), encoding="utf-8")
    print(len(out), "reports,", sum(len(v) for v in out.values()), "IOCs")


def roles() -> None:
    """Run with the IOC service's Python (services/ioc/.venv): roles.py needs ioc_finder."""
    sys.path.insert(0, str(REPO / "services" / "ioc"))
    from ioc_hunter.extraction.roles import role_of
    iocs = json.loads((OUT / "iocs.json").read_text(encoding="utf-8"))
    res, per_key = {}, {}
    for rid, items in iocs.items():
        res[rid] = {}
        for key, typ, value, ctx in items:
            r = role_of(typ, value, ctx)
            res[rid][key] = [r.role, r.reason]
            per_key.setdefault(key, []).append(r.role)
    benign = sorted(k for k, v in per_key.items() if v.count("benign-reference") * 2 > len(v))
    (OUT / "roles.json").write_text(json.dumps(res, ensure_ascii=False), encoding="utf-8")
    (OUT / "benign_keys.json").write_text(json.dumps(benign, ensure_ascii=False, indent=0), encoding="utf-8")
    print(Counter(r for v in res.values() for r, _ in v.values()), len(benign), "benign keys")


def _suffix(split: str) -> str:
    return "" if split == "test" else f"_{split}"


def pick_valid_reports(recs, d2, onto, target: int, seed: int = 2) -> list[str]:
    """D2-valid reports with at least one paper-rule link, round-robin over groups, until `target` links."""
    import random
    from collections import defaultdict
    rng = random.Random(seed)
    by = defaultdict(list)
    for rid, r in sorted(recs.items()):
        n = sum(len(nearest_links(r.hit_i, r.hit_l, r.hit_p, rows, onto.n_tactics, onto.labels))
                for rows in r.ioc_rows)
        if n:
            by[d2[rid]["group"]].append((rid, n))
    for g in by:
        rng.shuffle(by[g])
    order = sorted(by, key=lambda g: rng.random())
    out, total, i = [], 0, 0
    while total < target and any(by.values()):
        g = order[i % len(order)]
        i += 1
        if by[g]:
            rid, n = by[g].pop()
            out.append(rid)
            total += n
    return out


def links(split: str = "test", target: int = 150) -> None:
    """Every paper-rule link of a set of IOC reports, with what a labeller needs to judge it.
    test: the 30 A1 IOC reports (main/ioc_reports.json). valid: D2-valid reports picked by pick_valid_reports
    until about `target` links (the fresh check of the A5-strict variant)."""
    sys.path.insert(0, str(SERVICE))
    from cta.graph import Ontology
    from cta.train import load_split
    onto = Ontology()
    cat = json.loads((SERVICE / "data" / "attack" / "catalog-v14.json").read_text(encoding="utf-8"))
    name = {k: v["name"] for k, v in cat["techniques"].items()}
    roles_ = json.loads((OUT / "roles.json").read_text(encoding="utf-8"))
    benign = set(json.loads((OUT / "benign_keys.json").read_text(encoding="utf-8")))
    d2 = _d2(split)
    recs = {str(r.report_id): r for r in load_split(split, PREPARED, None)}
    if split == "test":
        ids = [r["report"] for r in json.loads((A1 / "ioc_reports.json").read_text(encoding="utf-8"))]
    else:
        ids = pick_valid_reports(recs, d2, onto, target)
    rows, n = [], 0
    for rid in ids:
        r, sents = recs[rid], d2[rid]["sentences"]
        tm = r.hit_l >= onto.n_tactics
        for key, irows in zip(r.ioc_key, r.ioc_rows):
            for c, d, p in nearest_links(r.hit_i, r.hit_l, r.hit_p, irows, onto.n_tactics, onto.labels):
                tech = onto.labels[c]
                ts = sorted({int(i) for i, l in zip(r.hit_i[tm], r.hit_l[tm]) if l == c},
                            key=lambda i: (min(abs(i - j) for j in irows), i))[0]
                n += 1
                role = roles_[rid][key][0]
                rows.append({"id": f"{'L' if split == 'test' else 'V'}{n:03d}", "report": rid,
                             "group": d2[rid]["group"], "ioc": key.split(":", 2)[2], "ioc_type": key.split(":")[1],
                             "ioc_sentences": [sents[int(i)] for i in sorted(irows)[:2]],
                             "technique": tech, "technique_name": name.get(tech, ""), "distance": d,
                             "probability": round(float(p), 3), "technique_sentence": sents[ts],
                             "role": role, "a5_keeps": a5_keeps(key, d, benign),
                             "strict_keeps": strict_keeps(role, d)})
    (A1 / f"link_rows{_suffix(split)}.json").write_text(json.dumps(rows, indent=1, ensure_ascii=False),
                                                        encoding="utf-8")
    print(len(ids), "reports,", len(rows), "links;", sum(x["a5_keeps"] for x in rows), "kept by A5,",
          sum(x["strict_keeps"] for x in rows), "by A5-strict")


def score(split: str = "test") -> None:
    """Precision of the paper rule, A5, A5-strict and the links A5 removes, from main/link_labels[_valid].txt
    (id | correct/wrong/unsure | why)."""
    benign = set(json.loads((OUT / "benign_keys.json").read_text(encoding="utf-8")))
    rows = {x["id"]: x for x in json.loads((A1 / f"link_rows{_suffix(split)}.json").read_text(encoding="utf-8"))}
    for x in rows.values():                      # older row files lack these fields
        x.setdefault("strict_keeps", strict_keeps(x["role"], x["distance"]))
        x["a5_keeps"] = a5_keeps(f"IOC:{x['ioc_type']}:{x['ioc']}", x["distance"], benign)
    lab = {}
    for line in (A1 / f"link_labels{_suffix(split)}.txt").read_text(encoding="utf-8").splitlines():
        if line.strip() and not line.startswith("#"):
            f = [x.strip() for x in line.split("|")]
            lab[f[0]] = f[1]

    def prec(ids):
        c = sum(lab[i] == "correct" for i in ids)
        w = sum(lab[i] == "wrong" for i in ids)
        return {"links": len(ids), "correct": c, "wrong": w, "unsure": len(ids) - c - w,
                "precision": round(100 * c / (c + w), 1) if c + w else None}

    all_ = [i for i in rows if i in lab]
    all_c = sum(lab[i] == "correct" for i in all_)

    def rule(field):
        r = prec([i for i in all_ if rows[i][field]])
        r["share_of_correct_links_kept"] = round(100 * r["correct"] / all_c, 1) if all_c else None
        return r

    res = {"split": split, "labels": "drafts by Claude unless the labels file says otherwise", "window": WINDOW,
           "reports": len({rows[i]["report"] for i in all_}), "groups": len({rows[i].get("group") for i in all_}),
           "paper rule": prec(all_), "A5 rule (kept)": rule("a5_keeps"),
           "removed by A5": prec([i for i in all_ if not rows[i]["a5_keeps"]]),
           "A5-strict (attacker role, <= 2 sentences)": rule("strict_keeps"), "by distance": {}, "by role": {}}
    for d in ("0", "1", "2", "3-5", "6+"):
        lo, hi = {"0": (0, 0), "1": (1, 1), "2": (2, 2), "3-5": (3, 5), "6+": (6, 10 ** 9)}[d]
        res["by distance"][d] = prec([i for i in all_ if lo <= rows[i]["distance"] <= hi])
    for role in ("attacker", "victim", "benign-reference", "unclear"):
        res["by role"][role] = prec([i for i in all_ if rows[i]["role"] == role])
    (A1 / f"link_score{_suffix(split)}.json").write_text(json.dumps(res, indent=1), encoding="utf-8")
    print(json.dumps(res, indent=1))


def main() -> None:
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("cmd", choices=["export", "roles", "links", "score"])
    p.add_argument("--split", choices=["test", "valid"], default="test")
    p.add_argument("--target", type=int, default=150, help="valid only: about this many links")
    a = p.parse_args()
    if a.cmd == "links":
        links(a.split, a.target)
    elif a.cmd == "score":
        score(a.split)
    else:
        {"export": export, "roles": roles}[a.cmd]()


if __name__ == "__main__":
    main()
