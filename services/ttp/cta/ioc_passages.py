"""[Paper III-A1, Track A4] IOC context = the whole text passage, not only the IOC's own sentences.

The paper encodes each IOC from "the original text passage" with the unchanged SecureBERT. Our prepared records
(cta.prepare) used the IOC's own sentences. Here a passage is the paragraph around each sentence the IOC is in: D2's
plain text marks paragraphs with newlines, so a passage = the newline-delimited block(s) holding those sentences.
Nothing existing changes: vectors are written to a separate folder, aligned row by row with each record's ioc_key, and
cta.graph / cta.train can read them later behind an option (A7).

  cd services/ttp && python -m cta.ioc_passages build            -> runs/cta_full/ioc_passage_X/<split>/<id>.npy
  cd services/ttp && python -m cta.ioc_passages probe            -> runs/cta_full/ioc_passage_X/probe.json

probe: the linear probe of runs/cskg_gap/graph_probe.py ("IOC SecureBERT mean": logistic regression, C 0.1, train +
valid -> test) on the sentence vectors and on the passage vectors, over the same reports.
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
D2 = REPO / "datasets" / "d2_model_ready"
PREPARED = SERVICE / "runs" / "cta_full" / "prepared_whole"
OUT = SERVICE / "runs" / "cta_full" / "ioc_passage_X"
MAX_CHARS = 4000                     # SecureBERT reads 512 tokens; a longer passage is cut around the sentence


def blocks(text: str) -> list[tuple[int, int]]:
    """(start, end) of every newline-delimited block of `text` that has any non-space character."""
    out, start = [], 0
    for i, ch in enumerate(text + "\n"):
        if ch == "\n":
            if text[start:i].strip():
                out.append((start, i))
            start = i + 1
    return out


def passages(text: str, spans: list[tuple[int, int]], rows) -> list[str]:
    """The passages (paragraphs) that hold the sentences `rows`, in text order, each once."""
    bl = blocks(text)
    chosen = []
    for r in sorted(set(int(x) for x in rows)):
        a, b = spans[r]
        for s, e in bl:
            if s < b and a < e:                      # the block overlaps this sentence
                if (s, e) not in chosen:
                    chosen.append((s, e))
    out = []
    for s, e in sorted(chosen):
        p = text[s:e].strip()
        if len(p) > MAX_CHARS:                       # keep the part around the IOC's first sentence in this block
            a = next(spans[r][0] for r in sorted(set(int(x) for x in rows)) if s <= spans[r][0] < e)
            lo = max(s, a - MAX_CHARS // 2)
            p = text[lo:lo + MAX_CHARS].strip()
        out.append(p)
    return out


def _records(split: str):
    sys.path.insert(0, str(SERVICE))
    from cta.train import load_split
    return load_split(split, PREPARED, None)


def build() -> None:
    import torch
    sys.path.insert(0, str(SERVICE))
    from ttp_extraction.inference.graph_features import IOCEncoder
    enc = IOCEncoder(torch.device("cuda" if torch.cuda.is_available() else "cpu"))
    t0, n = time.perf_counter(), 0
    for split in ("train", "valid", "test"):
        d2 = {str(json.loads(x)["report_id"]): json.loads(x) for x in (D2 / f"{split}.jsonl").open(encoding="utf-8")}
        out = OUT / split
        out.mkdir(parents=True, exist_ok=True)
        for r in _records(split):
            if not len(r.ioc_key):
                continue
            path = out / f"{r.report_id}.npy"
            if path.exists():
                continue
            d = d2[str(r.report_id)]
            X = np.stack([enc.encode(passages(d["text"], d["spans"], rows) or [k.split(":", 2)[2]])
                          for k, rows in zip(r.ioc_key, r.ioc_rows)])
            np.save(path, X.astype(np.float16))
            n += 1
        print(split, "done", n, f"{time.perf_counter() - t0:.0f}s", flush=True)


def probe() -> None:
    from sklearn.linear_model import LogisticRegression
    from sklearn.preprocessing import StandardScaler

    def mean(rs, passage: bool):
        rows = []
        for split, r in rs:
            if not len(r.ioc_key):
                rows.append(np.zeros(768))
            elif passage:
                rows.append(np.load(OUT / split / f"{r.report_id}.npy").astype(np.float32).mean(0))
            else:
                rows.append(r.ioc_X.astype(np.float32).mean(0))
        return np.stack(rows)

    tr = [(s, r) for s in ("train", "valid") for r in _records(s)]
    te = [("test", r) for r in _records("test")]
    ytr, yte = np.array([r.label for _, r in tr]), np.array([r.label for _, r in te])
    res = {"reports_train_valid": len(tr), "reports_test": len(te),
           "test_reports_with_iocs": int(sum(len(r.ioc_key) > 0 for _, r in te))}
    for name, passage in (("sentence context (current)", False), ("passage context (A4)", True)):
        Xa, Xb = mean(tr, passage), mean(te, passage)
        sc = StandardScaler().fit(Xa)
        m = LogisticRegression(C=0.1, max_iter=1000).fit(sc.transform(Xa), ytr)
        cls = m.classes_[np.argsort(-m.decision_function(sc.transform(Xb)), 1)]
        has = np.array([len(r.ioc_key) > 0 for _, r in te])
        res[name] = {"top1": round(100 * float(np.mean(cls[:, 0] == yte)), 2),
                     "top3": round(100 * float(np.mean([y in c[:3] for y, c in zip(yte, cls)])), 2),
                     "top1_reports_with_iocs": round(100 * float(np.mean(cls[has, 0] == yte[has])), 2)}
        print(name, res[name], flush=True)
    (OUT / "probe.json").write_text(json.dumps(res, indent=1), encoding="utf-8")


def main() -> None:
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("cmd", choices=["build", "probe"])
    build() if p.parse_args().cmd == "build" else probe()


if __name__ == "__main__":
    main()
