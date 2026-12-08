"""[Paper data] The authors' own IOCHunter output (github.com/MuscleFish/ThreatMAMBA, ioc_graphs_final.jsonl,
uploaded 2026-12-05) turned into our hunt format, so cta.add_hunted can put it into the D2 graphs unchanged.

  python -m cta.authors_ioc --out runs/cta_full/authors_hunt
  python -m cta.add_hunted --hunt runs/cta_full/authors_hunt --src runs/cta_full/prepared_whole \
                           --out runs/cta_full/prepared_whole_aioc

The authors' file covers their 1,207 cleaned reports (cleaned_CTI2Attacker). A record is matched to a D2 report when
the first 300 letters and digits of the two texts are the same (the group must agree too). Every D2 report with that
text gets the graph (D2 holds some reports twice).

What is kept:
  * every IOC-IOC edge, with the authors' method name (pulse_cooccurrence_lookup, passive_dns_lookup, ...);
  * the IOCs those edges touch. An IOC of the report that our extractor also found becomes the same node. [Ours] One
    our extractor did not find, or one the authors hunted on the web, is added like a hunted IOC (no sentence of its
    own). Its context vector is made from its own value, not from the authors' web evidence: OTX pulse titles often
    name the group (765 of 7,213 pulse edges), which would leak the answer into the graph.
Nothing in the source folders is changed.
"""
from __future__ import annotations

import argparse
import json
import re
import sys
from collections import Counter
from pathlib import Path

SERVICE = Path(__file__).resolve().parents[1]
REPO = SERVICE.parents[1]
sys.path.insert(0, str(SERVICE.parent / "ioc"))

from ioc_hunter.models import normalize  # noqa: E402

SRC = SERVICE / "data" / "authors_ioc" / "ioc_graphs_final.jsonl"
D2 = REPO / "datasets" / "d2_model_ready"
KIND = {"md5": "md5", "sha1": "sha1", "sha256": "sha256", "domain": "domain", "url": "url", "ipv4": "ipv4",
        "ipv6": "ipv6", "cve": "cve", "email": "email"}


def head(text: str) -> str:
    return re.sub(r"[^a-z0-9]+", " ", text.lower()).strip()[:300]


def our_key(kind: str, value: str) -> str:
    kind = KIND.get(kind.lower(), kind.lower())
    try:
        value = normalize(kind, value)
    except (ValueError, KeyError):
        value = value.strip().lower() if kind in {"cve", "email"} else value.strip()
    return f"IOC:{kind}:{value}"


def d2_index() -> dict[str, list[tuple[str, int, str]]]:
    out: dict[str, list] = {}
    for split in ("train", "valid", "test"):
        for line in (D2 / f"{split}.jsonl").open(encoding="utf-8"):
            r = json.loads(line)
            out.setdefault(head(r["text"]), []).append((split, r["report_id"], r["group"]))
    return out


def convert(rec: dict) -> dict:
    by_value = {n["value"]: n for n in rec["nodes"]}
    nodes, edges = {}, []
    for e in rec["edges"]:
        ends = []
        for v in (e["src"], e["dst"]):
            n = by_value.get(v)
            kind = n["ioc_type"] if n else ("url" if "://" in v else "domain")
            k = our_key(kind, n["value"] if n else v)
            ends.append(k)
            if k not in nodes:
                nodes[k] = {"id": k, "value": n["value"] if n else v, "type": kind,
                            "origin": "authors_cti" if n and n["origin"] == "cti" else "authors_hunted",
                            "context": [n["value"] if n else v]}
        if ends[0] != ends[1]:
            edges.append({"src": ends[0], "dst": ends[1], "method": e["method"]})
    return {"nodes": list(nodes.values()), "edges": edges, "source": "authors ioc_graphs_final.jsonl",
            "authors_index": rec["index"], "authors_stats": rec["stats"]}


def main() -> None:
    p = argparse.ArgumentParser()
    p.add_argument("--src", type=Path, default=SRC)
    p.add_argument("--out", type=Path, default=SERVICE / "runs" / "cta_full" / "authors_hunt")
    a = p.parse_args()
    a.out.mkdir(parents=True, exist_ok=True)
    idx = d2_index()
    stats: Counter = Counter()
    matches = []
    for line in a.src.open(encoding="utf-8"):
        rec = json.loads(line)
        stats["authors_records"] += 1
        hits = [h for h in idx.get(head(rec["cti_content"]), []) if h[2] == rec["group_name"]]
        if not hits:
            stats["not_in_d2"] += 1
            continue
        stats["matched_records"] += 1
        g = convert(rec) if rec["edges"] else None
        for split, rid, _ in hits:
            matches.append({"authors_index": rec["index"], "report_id": rid, "split": split,
                            "edges": len(g["edges"]) if g else 0})
            stats[f"{split}_reports_matched"] += 1
            if g and g["edges"]:
                (a.out / f"{rid}.json").write_text(json.dumps(g, ensure_ascii=False), encoding="utf-8")
                stats[f"{split}_reports_with_edges"] += 1
                stats["edges_written"] += len(g["edges"])
    (a.out / "_matches.json").write_text(json.dumps({"stats": stats, "matches": matches}, indent=1),
                                         encoding="utf-8")
    print(json.dumps(stats, indent=1))


if __name__ == "__main__":
    main()
