"""[ours] The extension node inputs of ONE report at serving time, made exactly as the training data was made:

  B  sentence vectors   unchanged SecureBERT, mean over real tokens, max 128 tokens        (as cta.sent_vectors)
  E  software nodes     ATT&CK software names/aliases in the sentences, minus the names
                        dropped as too common on D2 train                                 (as cta.software mentions)
  V  victim nodes       cta.entities.VICTIMS words in the sentences                       (as cta.entities victims)
  W  word nodes         the report's 100 highest-TF-IDF words (training vocabulary and
                        IDF), each with the sentences containing it                       (as cta.entities words)

numpy only for E/V/W (no scikit-learn or pickles in the service); W reproduces scikit-learn's TfidfVectorizer
(lowercase, token_pattern (?u)\\b\\w\\w+\\b, sublinear tf, l2) and the same top-N tie-break (lower column first).
tests/test_cta_pool.py checks these against the training files on real D2 reports.

Bundle files (cta.export_pool): <bundle>/entities/entities.json, words_vocab.json, words_idf.npy.
"""
from __future__ import annotations

import json
import re
from collections import Counter
from pathlib import Path

import numpy as np

TOKEN = re.compile(r"(?u)\b\w\w+\b")


class LiveNodes:
    def __init__(self, folder: Path, encoder_path: str | None = None, device: str = "cpu") -> None:
        from cta.entities import victim_pattern
        from cta.software import load_catalog, matcher

        ent = Path(folder) / "entities"
        cfg = json.loads((ent / "entities.json").read_text(encoding="utf-8"))
        self.words = json.loads((ent / "words_vocab.json").read_text(encoding="utf-8"))   # column order
        self.word_col = {w: i for i, w in enumerate(self.words)}
        self.idf = np.load(ent / "words_idf.npy").astype(np.float64)
        self.top = int(cfg["word_top"])
        self.v_pat, self.v_row, self.victim_names = victim_pattern()
        if self.victim_names != cfg["victims"]:
            raise ValueError("the bundle's victim list differs from cta.entities.VICTIMS")
        self.catalog = load_catalog()
        self.sw_pat, self.sw_row = matcher(self.catalog)
        names = set(cfg["software_dropped"])
        self.sw_drop = {k for k, s in enumerate(self.catalog) if s["name"] in names}
        self.encoder_path, self.device, self._enc = encoder_path, device, None

    # ---------------------------------------------------------------- E, V, W
    def software(self, sentences: list[str]) -> tuple[list[int], list[np.ndarray]]:
        from cta.software import find_mentions

        found = find_mentions(sentences, self.sw_pat, self.sw_row)
        keep = sorted(k for k in found if k not in self.sw_drop)
        return keep, [np.array(found[k], dtype=np.int64) for k in keep]

    def victims(self, sentences: list[str]) -> tuple[list[int], list[float], list[np.ndarray]]:
        from cta.entities import victims_in

        found = victims_in(sentences, self.v_pat, self.v_row)
        keep = sorted(found)
        return keep, [1.0] * len(keep), [np.array(found[k], dtype=np.int64) for k in keep]

    def word_nodes(self, sentences: list[str]) -> tuple[list[int], list[float], list[np.ndarray]]:
        counts = Counter(self.word_col[t] for t in TOKEN.findall(" ".join(sentences).lower()) if t in self.word_col)
        if not counts:
            return [], [], []
        cols = np.array(sorted(counts), dtype=np.int64)                 # scikit-learn keeps columns sorted
        x = (1.0 + np.log(np.array([counts[c] for c in cols], dtype=np.float64))) * self.idf[cols]
        x /= np.linalg.norm(x)
        x = x.astype(np.float32).astype(np.float64)    # the training files store float32; ties as there
        top = np.argsort(-x, kind="stable")[: self.top]
        keep = {int(cols[i]): float(x[i]) for i in top}
        rows: dict[int, list[int]] = {c: [] for c in keep}
        for i, s in enumerate(sentences):
            for c in {self.word_col[t] for t in TOKEN.findall(s.lower()) if t in self.word_col}:
                if c in rows:
                    rows[c].append(i)
        ids = sorted(c for c in keep if rows[c])
        return ids, [np.float32(keep[c]).item() for c in ids], [np.array(rows[c], dtype=np.int64) for c in ids]

    # ---------------------------------------------------------------- B
    def sentence_vectors(self, sentences: list[str]) -> np.ndarray:
        if self._enc is None:
            import torch

            from cta.sent_vectors import SentenceEncoder

            if not self.encoder_path:
                raise ValueError("this bundle needs sentence vectors, but no SecureBERT folder is configured")
            self._enc = SentenceEncoder(torch.device(self.device), name=self.encoder_path)
        # the training files store float16; round the same way so the model sees the same numbers
        return self._enc.encode(sentences).astype(np.float16).astype(np.float32)

    # ---------------------------------------------------------------- what the website shows
    def describe(self, sw, victims, words, n: int = 12) -> dict:
        w_ids, w_w, _ = words
        top_words = [self.words[c] for c, _ in sorted(zip(w_ids, w_w, strict=True), key=lambda x: -x[1])[:n]]
        return {"software": [{"id": self.catalog[k]["id"], "name": self.catalog[k]["name"]} for k in sw[0]],
                "victims": [self.victim_names[k] for k in victims[0]], "words": top_words}
