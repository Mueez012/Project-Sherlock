"""Real-world test: public CTI reports (cta.realworld_fetch) through the whole Sherlock system, scored against
their known authors' attribution.

  python -m cta.realworld_eval --hub http://127.0.0.1:8080

For each report:
  1. overlap with D2: the share of its sentences (40+ characters) that appear word for word in a D2 report, and
     which D2 report shares the most. A report the model was trained on would flatter the result.
  2. POST the text to the hub's /api/analyze (the same call the website makes): TTPs, IOCs, CSKG, attribution.
  3. scores: rank of the true group in the attribution (1 = top); techniques the report itself names with ATT&CK ids
     (T1566, T1059.001 -> T1059) against the techniques Sherlock found.
Writes runs/realworld/results/<id>.json and runs/realworld/summary.json.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import re
import sys
import time
from pathlib import Path

import requests

SERVICE = Path(__file__).resolve().parents[1]
REPO = SERVICE.parents[1]
OUT = SERVICE / "runs" / "realworld"
sys.path.insert(0, str(REPO / "src"))


def norm(s: str) -> str:
    return re.sub(r"[^a-z0-9]+", " ", s.lower()).strip()


def d2_index() -> tuple[dict[str, str], dict[str, str]]:
    from threatmamba.text import segment  # noqa: F401  (same splitter as the hub)

    index, group_of = {}, {}
    for split in ("train", "valid", "test"):
        for line in (REPO / "datasets" / "d2_model_ready" / f"{split}.jsonl").read_text(encoding="utf-8").splitlines():
            d = json.loads(line)
            rid = f"{split}:{d['report_id']}"
            group_of[rid] = d["group"]
            for s in d["sentences"]:
                n = norm(s)
                if len(n) >= 40:
                    index.setdefault(hashlib.blake2b(n.encode(), digest_size=8).hexdigest(), rid)
    return index, group_of


def overlap(text: str, index: dict[str, str], group_of: dict[str, str]) -> dict:
    from threatmamba.text import segment

    sents = [norm(u.text) for u in segment(text) if u.kind == "sentence"]
    sents = [s for s in sents if len(s) >= 40]
    hits = [index.get(hashlib.blake2b(s.encode(), digest_size=8).hexdigest()) for s in sents]
    found = [h for h in hits if h]
    top = max(set(found), key=found.count) if found else None
    return {"sentences_checked": len(sents), "found_in_d2": len(found),
            "share_pct": round(100 * len(found) / max(1, len(sents)), 1),
            "most_shared_d2_report": top, "its_group": group_of.get(top) if top else None,
            "sentences_shared_with_it": found.count(top) if top else 0}


def stated_techniques(text: str) -> list[str]:
    return sorted({m.group(1) for m in re.finditer(r"\b(T1\d{3})(?:\.\d{3})?\b", text)})


def main() -> None:
    p = argparse.ArgumentParser()
    p.add_argument("--hub", default="http://127.0.0.1:8080")
    p.add_argument("--only", nargs="*", default=[])
    args = p.parse_args()
    sources = json.loads((OUT / "sources.json").read_text(encoding="utf-8"))
    (OUT / "results").mkdir(parents=True, exist_ok=True)
    print("indexing D2 sentences ...", flush=True)
    index, group_of = d2_index()
    rows = []
    for rid, meta in sources.items():
        if not meta["ok"] or (args.only and rid not in args.only):
            continue
        text = (OUT / "reports" / f"{rid}.txt").read_text(encoding="utf-8")
        ov = overlap(text, index, group_of)
        t0 = time.perf_counter()
        r = requests.post(f"{args.hub}/api/analyze", json={"text": text[:200_000]}, timeout=1800)
        r.raise_for_status()
        answer = r.json()
        seconds = round(time.perf_counter() - t0, 1)
        (OUT / "results" / f"{rid}.json").write_text(json.dumps(answer), encoding="utf-8")
        ranked = [x["actor"] for x in (answer.get("attribution") or {}).get("ranked", [])]
        found = sorted({h["technique_id"] for h in answer["ttps"] if not h["technique_id"].startswith("TA")})
        stated = stated_techniques(text)
        both = sorted(set(found) & set(stated))
        row = {"id": rid, "group": meta["group"], "publisher": meta["publisher"], "url": meta["url"],
               "chars": len(text), "sentences": len(answer["sentences"]), "seconds": seconds,
               "overlap_with_d2": ov,
               "predicted_top5": ranked[:5],
               "rank_of_true_group": ranked.index(meta["group"]) + 1 if meta["group"] in ranked else None,
               "top1_score": (answer.get("attribution") or {}).get("ranked", [{}])[0].get("score"),
               "explanation": (answer.get("attribution") or {}).get("explanation"),
               "techniques_found": found, "techniques_stated_in_report": stated, "stated_and_found": both,
               "iocs": len(answer["iocs"]),
               "cskg": {"nodes": len(answer["cskg"]["nodes"]), "edges": len(answer["cskg"]["edges"])}
               if answer.get("cskg") else None}
        rows.append(row)
        print(f"{rid:30s} true {meta['group']:14s} -> {ranked[:3]}  rank {row['rank_of_true_group']}  "
              f"D2 overlap {ov['share_pct']}%  {seconds}s", flush=True)
    (OUT / "summary.json").write_text(json.dumps(rows, indent=1, ensure_ascii=False), encoding="utf-8")


if __name__ == "__main__":
    main()
