"""[ours, extension D] The word-level text classifier of the fusion (cta.text_fusion), stored as plain arrays so the
website's TTP service can run it with numpy alone (no scikit-learn or pickles in the service).

It reproduces scikit-learn's TfidfVectorizer(lowercase, token_pattern r"(?u)\\b\\w\\w+\\b", ngram_range=(1, 2),
sublinear_tf, norm="l2") followed by LinearSVC.decision_function exactly (tests/test_cta_extensions.py checks it).

Files in a bundle folder:
  word_vocab.json      {term: column}
  word_model.npz       idf (V,), coef (25, V), intercept (25,)
"""
from __future__ import annotations

import json
import re
from collections import Counter
from pathlib import Path

import numpy as np

TOKEN = re.compile(r"(?u)\b\w\w+\b")


def terms(text: str) -> list[str]:
    """scikit-learn's analyzer: lowercase, tokens of 2+ word characters, then unigrams followed by bigrams."""
    tokens = TOKEN.findall(text.lower())
    return tokens + [f"{a} {b}" for a, b in zip(tokens, tokens[1:])]


class WordModel:
    def __init__(self, vocab: dict[str, int], idf: np.ndarray, coef: np.ndarray, intercept: np.ndarray):
        self.vocab, self.idf, self.coef, self.intercept = vocab, idf, coef, intercept

    @classmethod
    def from_sklearn(cls, vectorizer, svm) -> WordModel:
        vocab = {t: int(i) for t, i in vectorizer.vocabulary_.items()}
        return cls(vocab, vectorizer.idf_.astype(np.float64), svm.coef_.astype(np.float64),
                   svm.intercept_.astype(np.float64))

    def save(self, folder: Path) -> None:
        folder = Path(folder)
        folder.mkdir(parents=True, exist_ok=True)
        (folder / "word_vocab.json").write_text(json.dumps(self.vocab, ensure_ascii=False), encoding="utf-8")
        np.savez_compressed(folder / "word_model.npz", idf=self.idf, coef=self.coef.astype(np.float32),
                            intercept=self.intercept)

    @classmethod
    def load(cls, folder: Path) -> WordModel:
        folder = Path(folder)
        vocab = json.loads((folder / "word_vocab.json").read_text(encoding="utf-8"))
        z = np.load(folder / "word_model.npz")
        return cls(vocab, z["idf"], z["coef"].astype(np.float64), z["intercept"])

    def scores(self, text: str) -> np.ndarray:
        """(25,) SVM decision scores for one report's text."""
        counts = Counter(self.vocab[t] for t in terms(text) if t in self.vocab)
        if not counts:
            return self.intercept.copy()
        cols = np.fromiter(counts.keys(), dtype=np.int64)
        tf = 1.0 + np.log(np.fromiter(counts.values(), dtype=np.float64))     # sublinear_tf
        x = tf * self.idf[cols]
        x /= np.linalg.norm(x)                                                 # l2
        return self.coef[:, cols] @ x + self.intercept


def softmax(z: np.ndarray, T: float) -> np.ndarray:
    z = np.asarray(z, dtype=np.float64) / T
    z = z - z.max(-1, keepdims=True)
    e = np.exp(z)
    return e / e.sum(-1, keepdims=True)
