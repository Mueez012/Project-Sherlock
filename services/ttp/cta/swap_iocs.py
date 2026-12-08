"""Replace the IOC part of every prepared D2 record with the IOCs of another IOC Hunter build.

  python -m cta.swap_iocs --ioc-build runs/cta_full/ioc_build_whole --src runs/cta_full/prepared \
                          --out runs/cta_full/prepared_whole [--device cpu]

Why: the first D2 IOC build matched IOCs only inside D2's saved sentences; the paper runs IOCFinder on the whole CTI
(III-A1), so IOC lists and tables were missed. `dataset prepare --whole-text` adds those IOCs (no sentence of their
own, their line as context). The timeline vectors and TTP hits (the expensive TTP-model part) are copied unchanged;
only ioc_key / ioc_ptr / ioc_rows / ioc_X are rebuilt, exactly as cta.prepare builds them (same merge rule, the
unchanged SecureBERT on each IOC's context, mean pooled). The source folder is never modified.
"""
from __future__ import annotations

import argparse
import json
import sys
import time
from pathlib import Path

import numpy as np

SERVICE = Path(__file__).resolve().parents[1]
REPO = SERVICE.parents[1]
sys.path.insert(0, str(SERVICE))
sys.path.insert(0, str(REPO / "src"))

from ttp_extraction.inference.graph_features import IOCEncoder, load_iocs  # noqa: E402


def main() -> None:
    p = argparse.ArgumentParser()
    p.add_argument("--ioc-build", type=Path, required=True)
    p.add_argument("--src", type=Path, default=SERVICE / "runs" / "cta_full" / "prepared")
    p.add_argument("--out", type=Path, default=SERVICE / "runs" / "cta_full" / "prepared_whole")
    p.add_argument("--device", default="cpu")
    a = p.parse_args()
    import torch

    from threatmamba.cskg.builder import ioc_id

    encoder = IOCEncoder(torch.device(a.device))
    stats = {"reports": 0, "iocs_before": 0, "iocs_after": 0, "outside_sentences": 0, "missing_ioc_record": []}
    t0 = time.perf_counter()
    for k, src in enumerate(sorted(a.src.glob("*/*.npz")), 1):
        dst = a.out / src.parent.name / src.name
        if dst.exists():
            continue
        dst.parent.mkdir(parents=True, exist_ok=True)
        z = dict(np.load(src, allow_pickle=False))
        if not (a.ioc_build / "reports" / f"{src.stem}.json").exists():
            stats["missing_ioc_record"].append(src.stem)
            continue
        iocs, _ = load_iocs(a.ioc_build, int(src.stem), int(z["n"]))
        merged: dict[str, tuple[list[int], list[str]]] = {}
        for ioc in iocs:                                   # the same merge as cta.prepare
            rows, ctx = merged.setdefault(ioc_id(ioc), ([], []))
            rows.extend(ioc.sentence_indices)
            ctx.extend(c for c in ioc.context if c not in ctx)
        keys = sorted(merged)
        rows = [sorted(set(merged[x][0])) for x in keys]
        X = (np.stack([encoder.encode(merged[x][1][:8] or [x.split(":", 2)[2]]) for x in keys])
             if keys else np.zeros((0, 768), np.float32))
        stats["iocs_before"] += len(z["ioc_key"])
        stats["iocs_after"] += len(keys)
        stats["outside_sentences"] += sum(not r for r in rows)
        z["ioc_key"] = np.array(keys, dtype=object).astype(str) if keys else np.zeros(0, dtype="<U1")
        z["ioc_ptr"] = np.cumsum([0] + [len(x) for x in rows]).astype(np.int32)
        z["ioc_rows"] = np.array([i for x in rows for i in x], dtype=np.int32)
        z["ioc_X"] = X.astype(np.float16)
        np.savez_compressed(dst, **z)
        stats["reports"] += 1
        if k % 200 == 0:
            print(f"{k} reports, {stats['iocs_after']} IOCs, {time.perf_counter() - t0:.0f}s", flush=True)
    stats["seconds"] = round(time.perf_counter() - t0, 1)
    (a.out / "manifest.json").write_text(json.dumps({"src": str(a.src), "ioc_build": str(a.ioc_build), **stats},
                                                    indent=1), encoding="utf-8")
    print(stats)


if __name__ == "__main__":
    main()
