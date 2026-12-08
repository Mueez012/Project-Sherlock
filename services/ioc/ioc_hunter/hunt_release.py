"""Run release_hunter live (OTX + RapidDNS).

  python -m ioc_hunter.hunt_release validate --n 40          # the authors' reports, from the authors' seed IOCs
  python -m ioc_hunter.hunt_release realworld                # the 120 real reports (services/ttp/runs/realworld120)

validate: a fixed random sample (seed 0) of n reports with edges in the authors' file and n without; each one is
hunted from exactly the authors' seed IOCs, and our edges are compared with theirs (as unordered IOC pairs).
Out: output/release_validate/<index>.json and summary.json. Resumable: a finished report is not hunted again.
"""
from __future__ import annotations

import argparse
import json
import random
import sys
from pathlib import Path

from .release_hunter import Fetcher, Policy, hunt, ioc_key

HERE = Path(__file__).resolve().parents[1]
REPO = HERE.parents[1]
AUTHORS = REPO / "services" / "ttp" / "data" / "authors_ioc" / "ioc_graphs_final.jsonl"
RW = REPO / "services" / "ttp" / "runs" / "realworld120"
SEED_TYPE = {"MD5": "md5", "SHA1": "sha1", "SHA256": "sha256", "Domain": "domain", "URL": "url", "IPv4": "ipv4",
             "IPv6": "ipv6", "CVE": "cve", "Email": "email"}


def pairs(edges, type_of) -> set[frozenset]:
    out = set()
    for e in edges:
        try:
            a = ioc_key(type_of(e, "src"), e["src"])
            b = ioc_key(type_of(e, "dst"), e["dst"])
        except (ValueError, KeyError):
            continue
        if a != b:
            out.add(frozenset((a, b)))
    return out


def validate(n: int) -> None:
    out = HERE / "output" / "release_validate"
    out.mkdir(parents=True, exist_ok=True)
    recs = [json.loads(x) for x in AUTHORS.open(encoding="utf-8")]
    rng = random.Random(0)
    with_e = [r for r in recs if r["edges"]]
    without = [r for r in recs if not r["edges"] and r["seed_iocs"]]
    sample = rng.sample(with_e, min(n, len(with_e))) + rng.sample(without, min(n, len(without)))
    f = Fetcher()
    rows = []
    for i, r in enumerate(sample, 1):
        path = out / f"{r['index']}.json"
        if path.exists():
            g = json.loads(path.read_text(encoding="utf-8"))
        else:
            seeds = [{"value": s["IOC"], "type": SEED_TYPE.get(s["Type"], s["Type"].lower()), "context": s["Context"]}
                     for s in r["seed_iocs"]]
            g = hunt(seeds, f, Policy())
            path.write_text(json.dumps(g, ensure_ascii=False), encoding="utf-8")
        a_type = {n["value"]: n["ioc_type"] for n in r["nodes"]}
        ours = pairs(g["edges"], lambda e, s: e[f"{s}_type"])
        theirs = pairs(r["edges"], lambda e, s: a_type.get(e[s], "url" if "://" in e[s] else "domain"))
        seeds_a = {ioc_key(SEED_TYPE.get(s["Type"], s["Type"].lower()), s["IOC"]) for s in r["seed_iocs"]
                   if _ok(s)}
        ss = lambda P: {p for p in P if p <= seeds_a}
        row = {"index": r["index"], "group": r["group_name"], "seeds": len(r["seed_iocs"]),
               "authors_edges": len(theirs), "our_edges": len(ours), "shared_edges": len(ours & theirs),
               "authors_seed_edges": len(ss(theirs)), "our_seed_edges": len(ss(ours)),
               "shared_seed_edges": len(ss(ours) & ss(theirs)), "our_calls": g["stats"]["calls"],
               "authors_calls": r["stats"]["calls"], "our_novel": g["stats"]["novel_nodes"],
               "authors_novel": r["stats"]["novel_nodes"], "our_methods": g["stats"]["edges_by_method"],
               "authors_methods": r["stats"]["edges_by_method"]}
        rows.append(row)
        print(f"{i:3d}/{len(sample)} idx {r['index']:5d} {r['group_name'][:14]:14s} authors {len(theirs):4d} ours "
              f"{len(ours):4d} shared {len(ours & theirs):4d} | seed-seed {row['authors_seed_edges']:4d} / "
              f"{row['our_seed_edges']:4d} / {row['shared_seed_edges']:4d}  calls {g['stats']['calls']} "
              f"(web {f.calls})", flush=True)
    s = lambda k, rs=rows: sum(r[k] for r in rs)
    summary = {
        "reports": len(rows), "with_authors_edges": sum(r["authors_edges"] > 0 for r in rows),
        "with_our_edges": sum(r["our_edges"] > 0 for r in rows),
        "agree_has_edges": sum((r["authors_edges"] > 0) == (r["our_edges"] > 0) for r in rows),
        "authors_edges": s("authors_edges"), "our_edges": s("our_edges"), "shared_edges": s("shared_edges"),
        "authors_seed_edges": s("authors_seed_edges"), "our_seed_edges": s("our_seed_edges"),
        "shared_seed_edges": s("shared_seed_edges"),
        "edge_recall_pct": round(100 * s("shared_edges") / max(1, s("authors_edges")), 1),
        "edge_precision_pct": round(100 * s("shared_edges") / max(1, s("our_edges")), 1),
        "seed_edge_recall_pct": round(100 * s("shared_seed_edges") / max(1, s("authors_seed_edges")), 1),
        "seed_edge_precision_pct": round(100 * s("shared_seed_edges") / max(1, s("our_seed_edges")), 1),
        "our_calls": s("our_calls"), "authors_calls": s("authors_calls"), "web_requests": f.calls,
        "rows": rows}
    (out / "summary.json").write_text(json.dumps(summary, indent=1, ensure_ascii=False), encoding="utf-8")
    print(json.dumps({k: v for k, v in summary.items() if k != "rows"}, indent=1))


def _ok(s) -> bool:
    try:
        ioc_key(SEED_TYPE.get(s["Type"], s["Type"].lower()), s["IOC"])
        return True
    except (ValueError, KeyError):
        return False


def realworld() -> None:
    """Hunt the 120 real reports from the IOCs the website extracted (results/<id>.json, names visible; the IOCs
    are the same with names blanked)."""
    out = RW / "hunt"
    out.mkdir(exist_ok=True)
    kept = json.loads((RW / "selected.json").read_text(encoding="utf-8"))["kept"]
    f = Fetcher()
    tot = {"reports": 0, "with_iocs": 0, "with_edges": 0, "edges": 0, "calls": 0}
    for i, rid in enumerate(kept, 1):
        path = out / f"{rid}.json"
        a = json.loads((RW / "results" / f"{rid}.json").read_text(encoding="utf-8"))
        seeds = [{"value": x["value"], "type": x["type"], "context": (x.get("context") or [""])[0][:300]}
                 for x in a["iocs"]]
        if path.exists():
            g = json.loads(path.read_text(encoding="utf-8"))
        else:
            g = hunt(seeds, f, Policy())
            g["report"] = rid
            path.write_text(json.dumps(g, ensure_ascii=False), encoding="utf-8")
        tot["reports"] += 1
        tot["with_iocs"] += bool(seeds)
        tot["with_edges"] += bool(g["edges"])
        tot["edges"] += len(g["edges"])
        tot["calls"] += g["stats"]["calls"]
        print(f"{i:3d}/120 {rid:36s} iocs {len(seeds):4d} edges {len(g['edges']):4d} calls {g['stats']['calls']:3d} "
              f"(web {f.calls})", flush=True)
    tot["web_requests"] = f.calls
    (out / "summary.json").write_text(json.dumps(tot, indent=1), encoding="utf-8")
    print(tot)


def main() -> None:
    p = argparse.ArgumentParser()
    p.add_argument("cmd", choices=["validate", "realworld"])
    p.add_argument("--n", type=int, default=40)
    a = p.parse_args()
    validate(a.n) if a.cmd == "validate" else realworld()


if __name__ == "__main__":
    sys.exit(main())
