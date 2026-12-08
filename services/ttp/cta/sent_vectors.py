"""[ours, extension B] One SecureBERT vector per D2 sentence, for the optional sentence-text input of the CTA model.

  cd services/ttp
  python -m cta.sent_vectors --out runs/cta_full/sent_vec

The paper's timeline node is only the 48-number TTP mix of Eq. 6, so the model never sees a sentence's words. This
adds, as a separate file next to the prepared records (they are not changed), the unchanged SecureBERT vector of
each sentence: mean over its real tokens, the same pooling the paper uses for IOC contexts (III-A1).
Output: <out>/<split>/<report_id>.npy, shape (n_sentences, 768), float16, rows in the report's sentence order.
--mask-names [ours]: the 25 group names (cta.text_fusion.name_pattern) are blanked in every sentence first, for the
check that a gain is not just a group's name (python -m cta.sent_vectors --mask-names --out runs/cta_full/sent_vec_masked).
"""
from __future__ import annotations

import argparse
import json
import sys
import time
from pathlib import Path

import numpy as np
import torch

SERVICE = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(SERVICE))


OUT = SERVICE / "runs" / "cta_full" / "sent_vec"


class SentenceEncoder:
    def __init__(self, device, name: str = "ehsanaghaei/SecureBERT", max_length: int = 128):
        from transformers import AutoModel, AutoTokenizer

        self.name, self.device, self.max_length = name, device, max_length
        self.tokenizer = AutoTokenizer.from_pretrained(name, local_files_only=True)   # never downloads
        self.model = AutoModel.from_pretrained(name, local_files_only=True).to(device).eval()
        if device.type == "cuda":
            self.model.half()

    @torch.inference_mode()
    def encode(self, sentences: list[str], batch_size: int = 128) -> np.ndarray:
        """(n, 768): mean over the real tokens of each sentence. Sorted by length so batches pad little."""
        out = np.zeros((len(sentences), 768), np.float32)
        order = sorted(range(len(sentences)), key=lambda i: len(sentences[i]))
        for s in range(0, len(order), batch_size):
            idx = order[s:s + batch_size]
            batch = self.tokenizer([sentences[i] for i in idx], padding=True, truncation=True,
                                   max_length=self.max_length, return_tensors="pt").to(self.device)
            hidden = self.model(**batch).last_hidden_state.float()
            mask = batch["attention_mask"].unsqueeze(-1).float()
            out[idx] = ((hidden * mask).sum(1) / mask.sum(1)).cpu().numpy()
        return out


def main() -> None:
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--out", type=Path, default=OUT)
    p.add_argument("--splits", nargs="+", default=["train", "valid", "test"])
    p.add_argument("--mask-names", action="store_true")
    args = p.parse_args()
    mask = None
    if args.mask_names:
        from cta.text_fusion import name_pattern
        mask = name_pattern()
    from ttp_extraction.inference.graph_features import D2   # here, not at import: the service imports only SentenceEncoder

    device = torch.device("cuda" if torch.cuda.is_available() else "cpu")
    enc = SentenceEncoder(device)
    t0, summary = time.perf_counter(), {}
    for split in args.splits:
        (args.out / split).mkdir(parents=True, exist_ok=True)
        rows = [json.loads(x) for x in (D2 / f"{split}.jsonl").read_text(encoding="utf-8").splitlines() if x.strip()]
        n_sent = 0
        for k, r in enumerate(rows, 1):
            target = args.out / split / f"{r['report_id']}.npy"
            n_sent += len(r["sentences"])
            if not target.exists():
                sents = [mask.sub(" ", s) for s in r["sentences"]] if mask else r["sentences"]
                np.save(target, enc.encode(sents).astype(np.float16))
            if k % 200 == 0:
                print(f"{split} {k}/{len(rows)}  {time.perf_counter() - t0:.0f}s", flush=True)
        summary[split] = {"reports": len(rows), "sentences": n_sent}
    (args.out / "manifest.json").write_text(json.dumps(
        {"encoder": enc.name, "pooling": "mean over real tokens", "max_length": enc.max_length, "mask_names": args.mask_names,
         "splits": summary, "seconds": round(time.perf_counter() - t0, 1)}, indent=1), encoding="utf-8")
    print("done", summary, flush=True)


if __name__ == "__main__":
    main()
