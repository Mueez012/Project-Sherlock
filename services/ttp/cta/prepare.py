"""Turn every D2 report into what the CTA model needs, once, so training never runs SecureBERT again.

  cd services/ttp
  python -m cta.prepare --ioc-build runs/cta_full/ioc_prepared --out runs/cta_full/prepared

Per report (one .npz under --out/<split>/<report_id>.npz):
  S        (n, 48)    timeline vectors, Eq. 6 over all 203 labels                      [paper III-A3]
  hit_i    (h,)       sentence of each accepted label (probability > 0.5, member 0)    [as in the CSKG builder]
  hit_l    (h,)       label column of each accepted label (0-13 tactics, 14-202 techniques)
  hit_p    (h,)       its probability
  hit_T    (h, 48)    its Eq. 4 vector in that sentence; a TTP node = mean over its sentences (builder rule)
  ioc_key  (c,)       "IOC:<type>:<value>"
  ioc_rows (c, ...)   its sentence numbers, as a ragged list (ioc_ptr gives the offsets)
  ioc_X    (c, 768)   unchanged SecureBERT on its context, mean pooled                  [paper III-A1]
  label    ()         the threat group (0-24)

Keeping the per-sentence hits (not only the finished graph) is what lets graph.py cut a report's timeline at any
percentage and rebuild exactly the graph the builder would have made from the kept sentences (Eq. 8, Table VIII).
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

from ttp_extraction.inference.graph_features import D2, IOCEncoder, SingleModel, eq6, load_iocs  # noqa: E402


def main() -> None:
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--ioc-build", type=Path, nargs="+", required=True,
                   help="one or more `ioc_hunter dataset prepare` folders; each report is read from the first that has it")
    p.add_argument("--out", type=Path, default=SERVICE / "runs" / "cta_full" / "prepared")
    p.add_argument("--splits", nargs="+", default=["train", "valid", "test"])
    p.add_argument("--threshold", type=float, default=0.5)
    p.add_argument("--batch-size", type=int, default=64)
    args = p.parse_args()

    from threatmamba.contracts import D2Report
    from threatmamba.cskg.builder import ioc_id

    model = SingleModel(member=0)
    encoder = IOCEncoder(model.device)
    print(f"model {model.run_id} on {model.device}", flush=True)
    t0, summary = time.perf_counter(), {}
    for split in args.splits:
        out = args.out / split
        out.mkdir(parents=True, exist_ok=True)
        lines = (D2 / f"{split}.jsonl").read_text(encoding="utf-8").splitlines()
        reports = [D2Report.model_validate_json(x) for x in lines if x.strip()]
        n_iocs = 0
        for k, r in enumerate(reports, 1):
            target = out / f"{r.report_id}.npz"
            if target.exists():
                continue
            build = next((d for d in args.ioc_build if (d / "reports" / f"{r.report_id}.json").exists()), None)
            if build is None:
                missing = summary.setdefault("missing_ioc_record", [])
                missing.append(r.report_id)                       # IOC preparation not done yet: rerun later
                continue
            Y, T = model.run(r.sentences, args.batch_size)
            S = eq6(Y, T)
            hi, hl = np.nonzero(Y > args.threshold)
            iocs, _ = load_iocs(build, r.report_id, len(r.sentences))
            merged: dict[str, tuple[list[int], list[str]]] = {}
            for ioc in iocs:
                rows, ctx = merged.setdefault(ioc_id(ioc), ([], []))
                rows.extend(ioc.sentence_indices)
                ctx.extend(c for c in ioc.context if c not in ctx)
            keys = sorted(merged)
            rows = [sorted(set(merged[x][0])) for x in keys]
            X_ioc = (np.stack([encoder.encode(merged[x][1] or [x.split(":", 2)[2]]) for x in keys])
                     if keys else np.zeros((0, 768), np.float32))
            n_iocs += len(keys)
            np.savez_compressed(
                target, S=S.astype(np.float32), hit_i=hi.astype(np.int32), hit_l=hl.astype(np.int16),
                hit_p=Y[hi, hl].astype(np.float32), hit_T=T[hi, hl].astype(np.float32),
                ioc_key=np.array(keys, dtype=object).astype(str) if keys else np.zeros(0, dtype="<U1"),
                ioc_ptr=np.cumsum([0] + [len(x) for x in rows]).astype(np.int32),
                ioc_rows=np.array([i for x in rows for i in x], dtype=np.int32),
                ioc_X=X_ioc.astype(np.float16), label=np.int16(r.label), n=np.int32(len(r.sentences)))
            if k % 100 == 0:
                print(f"{split} {k}/{len(reports)}  {time.perf_counter() - t0:.0f}s", flush=True)
        summary[split] = {"reports": len(reports), "iocs_new": n_iocs}
    manifest = {"model": {"run_id": model.run_id, "checkpoint_sha256": model.checkpoint_sha256},
                "threshold": args.threshold, "ioc_build": [str(d) for d in args.ioc_build], "ioc_encoder": encoder.name,
                "labels": model.labels, "technique_to_tactics": model.technique_to_tactics,
                "splits": summary, "seconds": round(time.perf_counter() - t0, 1)}
    (args.out / "manifest.json").write_text(json.dumps(manifest, indent=1), encoding="utf-8")
    print("done", summary, flush=True)


if __name__ == "__main__":
    main()
