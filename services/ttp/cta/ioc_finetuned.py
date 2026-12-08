"""Variant asked for by the user: IOC vectors from member 0's FINE-TUNED SecureBERT instead of the unchanged one.

  python -m cta.ioc_finetuned        -> runs/cta_full/prepared_ft/<split>/<id>.npz (same records, new ioc_X)

Rule (user, 2026-11-19): "if attribution results are lower, try the fine-tuned member-0 encoder instead". Same
pooling as paper III-A1: every context passage is encoded, its token vectors are averaged over real tokens, then the
passages are averaged (768 numbers). Only ioc_X changes; everything else is copied from runs/cta_full/prepared.
"""
from __future__ import annotations

import json
import sys
from pathlib import Path

import numpy as np
import torch

SERVICE = Path(__file__).resolve().parents[1]
REPO = SERVICE.parents[1]
sys.path.insert(0, str(SERVICE))
sys.path.insert(0, str(REPO / "src"))

from ttp_extraction.inference.graph_features import D2, SingleModel, load_iocs  # noqa: E402

SRC = SERVICE / "runs" / "cta_full" / "prepared"
DST = SERVICE / "runs" / "cta_full" / "prepared_ft"
IOC_BUILDS = [SERVICE / "runs" / "cta_full" / d for d in
              ("ioc_prepared_fix", "ioc_prepared", "ioc_prepared_valid", "ioc_prepared_test")]


@torch.inference_mode()
def encode(model: SingleModel, passages: list[str]) -> np.ndarray:
    batch = model.tokenizer(passages, padding=True, truncation=True, max_length=512, return_tensors="pt").to(model.device)
    hidden = model.encoder(input_ids=batch["input_ids"], attention_mask=batch["attention_mask"]).last_hidden_state
    mask = batch["attention_mask"].unsqueeze(-1).to(hidden.dtype)
    return ((hidden * mask).sum(1) / mask.sum(1)).mean(0).float().cpu().numpy()


def main() -> None:
    from threatmamba.contracts import D2Report
    from threatmamba.cskg.builder import ioc_id

    model = SingleModel(member=0)
    for split in ("train", "valid", "test"):
        (DST / split).mkdir(parents=True, exist_ok=True)
        reports = {str(r.report_id): r for r in (D2Report.model_validate_json(x) for x in
                   (D2 / f"{split}.jsonl").read_text(encoding="utf-8").splitlines() if x.strip())}
        for path in sorted((SRC / split).glob("*.npz")):
            z = dict(np.load(path, allow_pickle=False))
            keys = [str(k) for k in z["ioc_key"]]
            if keys:
                r = reports[path.stem]
                build = next(d for d in IOC_BUILDS if (d / "reports" / f"{r.report_id}.json").exists())
                iocs, _ = load_iocs(build, r.report_id, len(r.sentences))
                ctx: dict[str, list[str]] = {}
                for ioc in iocs:
                    c = ctx.setdefault(ioc_id(ioc), [])
                    c.extend(x for x in ioc.context if x not in c)
                z["ioc_X"] = np.stack([encode(model, ctx.get(k) or [k.split(":", 2)[2]]) for k in keys]).astype(np.float16)
            np.savez_compressed(DST / split / path.name, **z)
        print(split, "done", flush=True)
    (DST / "manifest.json").write_text(json.dumps({"ioc_encoder": f"member 0 fine-tuned ({model.run_id})",
                                                   "copied_from": str(SRC)}, indent=1), encoding="utf-8")


if __name__ == "__main__":
    main()
