"""Run IOCHunter (algorithm1.hunt) over every D2 report's IOCs, once, resumable.

  python -m ioc_hunter.hunt_d2 --prepared ../ttp/runs/cta_full/ioc_prepared --out output/hunt_d2 [--limit N]

One JSON per report: out/<report_id>.json = hunt()'s nodes, edges, steps, history and LLM ratings.
Reports already in --out are skipped, so the run can be stopped and started again at any time.
Reports with two or more IOCs go first: with fewer, Algorithm 1's line 26 can never admit anything (no lookups).
Every lookup is stored and cached in the local IOC Hunter store (cache kept 30 days for this batch).
"""
from __future__ import annotations

import argparse
import json
import time
from pathlib import Path

from .algorithm1 import GroqSelector, hunt
from .lookup import LookupClient
from .models import IOC


def load(path: Path) -> tuple[str, list[IOC]]:
    d = json.loads(path.read_text(encoding="utf-8"))
    rid = str(d["report"]["report_id"])
    return rid, [IOC(i["value"], i["type"], list(i.get("context") or []), "d2 report") for i in d.get("iocs", [])]


def main() -> None:
    p = argparse.ArgumentParser()
    p.add_argument("--prepared", type=Path, required=True)
    p.add_argument("--out", type=Path, default=Path("output/hunt_d2"))
    p.add_argument("--limit", type=int, default=0, help="stop after this many reports (0 = all)")
    p.add_argument("--max-lookups", type=int, default=60)
    p.add_argument("--only", nargs="*", default=[])
    a = p.parse_args()
    a.out.mkdir(parents=True, exist_ok=True)
    jobs = [load(f) for f in sorted((a.prepared / "reports").glob("*.json"))]
    if a.only:
        jobs = [j for j in jobs if j[0] in set(a.only)]
    jobs.sort(key=lambda j: (len(j[1]) < 2, int(j[0])))
    client = LookupClient(cache_ttl=30 * 86400)
    selector = GroqSelector()
    done = 0
    for rid, iocs in jobs:
        target = a.out / f"{rid}.json"
        if target.exists():
            continue
        t0 = time.time()
        g = hunt(iocs, client, selector, max_lookups=a.max_lookups)
        g["report_id"], g["seconds"] = rid, round(time.time() - t0, 1)
        target.write_text(json.dumps(g, ensure_ascii=False, indent=1), encoding="utf-8")
        done += 1
        hunted = sum(n["origin"] != "report" for n in g["nodes"])
        print(f"{rid}: {len(iocs)} IOCs -> {len(g['nodes'])} nodes (+{hunted} hunted), {len(g['edges'])} IOC-IOC "
              f"edges, {g['lookups']} lookups, {g['seconds']}s, LLM calls so far {selector.calls}", flush=True)
        if a.limit and done >= a.limit:
            break


if __name__ == "__main__":
    main()
