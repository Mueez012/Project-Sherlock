"""[ours, extension D] Late fusion of the CTA graph model with a word-level text classifier (TF-IDF + linear SVM).

  cd services/ttp
  python -m cta.text_fusion --models full_seed0_extB full_seed1_extB full_seed2_extB \
      --sent-vectors runs/cta_full/sent_vec --out runs/cta_full/extensions/text_fusion.json [--mask-names]

Why: on D2 a plain TF-IDF word classifier is far stronger than the graph model, because D2's reports were collected
and labelled largely by keyword, and their wording (topics, publisher, boilerplate) identifies the group even when
the group's name is removed. The graph model passes each sentence through 48 numbers and loses most of that.

  text(r)   = softmax(SVM decision scores(r) / T)                      word classifier, trained on the TRAIN reports only
  fused(r)  = (1 - w) * graph(r) / sum(graph(r)) + w * text(r)
  then optionally the cross-report IOC vote of cta.ioc_vote on top (its own G and w).
C of the SVM, T and w (and the vote's G and w) are all chosen on the VALIDATION reports by top-1 accuracy; the test
reports are scored once. --mask-names removes the 25 group names (and common aliases) from every report first, to show
how much of the result depends on the name itself.
"""
from __future__ import annotations

import argparse
import json
import re
from pathlib import Path

import numpy as np
import torch

from cta.eval_on import load_model
from cta.graph import Ontology, build
from cta.ioc_vote import GROUPS, WEIGHTS, fuse as vote_fuse, ioc_index, votes
from cta.train import N_ACTORS, OUT, PREPARED, SERVICE, load_split, metrics, predict

D2 = SERVICE.parents[1] / "datasets" / "d2_model_ready"
TEMPS = (0.05, 0.1, 0.2, 0.5, 1.0)
SVM_C = (0.3, 1.0, 3.0)
ALIASES = ["Turla", "Snake", "Uroburos", "Lazarus", "Fancy Bear", "Sofacy", "Sednit", "Strontium", "Carbanak",
           "Platinum", "Cozy Bear", "The Dukes", "Bitter", "Winnti", "Syrian Electronic Army", "Dragonfly",
           "Comment Crew", "Comment Panda", "Stone Panda", "MenuPass", "Equinox", "Longhorn", "Static Kitten",
           "BlackEnergy", "Sandworm", "Hangover", "Dropping Elephant", "Gaza Cybergang", "Bronze Butler"]


def name_pattern() -> re.Pattern:
    names = [g["group"] for g in json.loads((D2 / "groups.json").read_text(encoding="utf-8"))]
    words = sorted(set(names + ALIASES), key=len, reverse=True)
    return re.compile("|".join(re.escape(w) for w in words), re.I)


def texts(split: str, mask: re.Pattern | None) -> dict[str, tuple[str, int]]:
    out = {}
    for line in (D2 / f"{split}.jsonl").read_text(encoding="utf-8").splitlines():
        if line.strip():
            r = json.loads(line)
            t = " ".join(r["sentences"])
            out[str(r["report_id"])] = (mask.sub(" ", t) if mask else t, int(r["label"]))
    return out


def softmax(z: np.ndarray, T: float) -> np.ndarray:
    z = z / T
    z = z - z.max(1, keepdims=True)
    e = np.exp(z)
    return e / e.sum(1, keepdims=True)


def norm(p: np.ndarray) -> np.ndarray:
    return p / p.sum(1, keepdims=True).clip(1e-12)


class TextModel:
    """TF-IDF (1-2 grams) + one-vs-rest linear SVM; C chosen on validation."""

    def __init__(self, train_text: list[str], train_y: np.ndarray, valid_text: list[str], valid_y: np.ndarray):
        from sklearn.feature_extraction.text import TfidfVectorizer
        from sklearn.svm import LinearSVC

        self.vec = TfidfVectorizer(sublinear_tf=True, min_df=2, max_df=0.9, ngram_range=(1, 2), max_features=200_000)
        Xtr, Xv = self.vec.fit_transform(train_text), None
        Xv = self.vec.transform(valid_text)
        best = None
        for C in SVM_C:
            m = LinearSVC(C=C).fit(Xtr, train_y)
            acc = float((m.predict(Xv) == valid_y).mean())
            if best is None or acc > best[0] + 1e-12:
                best = (acc, C, m)
        self.valid_top1, self.C, self.svm = best
        assert list(self.svm.classes_) == list(range(N_ACTORS)), "every group must be in the training reports"

    def scores(self, text: list[str]) -> np.ndarray:
        return self.svm.decision_function(self.vec.transform(text))


def choose_text(graph_v, text_v, y_v):
    best = None
    for T in TEMPS:
        t = softmax(text_v, T)
        for w in WEIGHTS:
            acc = float((((1 - w) * norm(graph_v) + w * t).argmax(1) == y_v).mean())
            if best is None or acc > best[2] + 1e-12:
                best = (T, w, acc)
    return best


def choose_vote(prob_v, y_v, records_v, index):
    best = None
    for g in GROUPS:
        v = votes(records_v, index, g)
        for w in WEIGHTS:
            acc = float((vote_fuse(prob_v, v, w).argmax(1) == y_v).mean())
            if best is None or acc > best[2] + 1e-12:
                best = (g, w, acc)
    return best


def main() -> None:
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--models", nargs="+", required=True)
    p.add_argument("--prepared", default=str(SERVICE / "runs" / "cta_full" / "prepared_whole"))
    p.add_argument("--sent-vectors", default="")
    p.add_argument("--mask-names", action="store_true")
    p.add_argument("--out", required=True)
    a = p.parse_args()
    device = torch.device("cuda" if torch.cuda.is_available() else "cpu")
    onto, root = Ontology(), Path(a.prepared)
    sent = Path(a.sent_vectors) if a.sent_vectors else None
    mask = name_pattern() if a.mask_names else None
    train_r = load_split("train", root)
    split_r = {s: load_split(s, root, None, sent) for s in ("valid", "test")}
    y = {s: np.array([r.label for r in rs]) for s, rs in split_r.items()}
    graphs = {s: [build(r, onto) for r in rs] for s, rs in split_r.items()}
    index = ioc_index(train_r)

    tx = {s: texts(s, mask) for s in ("train", "valid", "test")}
    # the text model uses exactly the reports the graph model uses (same ids, same labels)
    train_ids = [str(r.report_id) for r in train_r]
    assert all(tx["train"][i][1] == r.label for i, r in zip(train_ids, train_r, strict=True))
    for s, rs in split_r.items():
        assert all(tx[s][str(r.report_id)][1] == r.label for r in rs)
    text_of = {s: [tx[s][str(r.report_id)][0] for r in rs] for s, rs in split_r.items()}
    tm = TextModel([tx["train"][i][0] for i in train_ids], np.array([r.label for r in train_r]),
                   text_of["valid"], y["valid"])
    tscore = {s: tm.scores(text_of[s]) for s in split_r}
    res = {"settings": {"prepared": a.prepared, "sent_vectors": a.sent_vectors, "mask_names": a.mask_names,
                        "svm_C": tm.C, "temps": TEMPS, "weights": WEIGHTS},
           "text_only": {"valid_top1": round(100 * tm.valid_top1, 2),
                         "test": metrics(softmax(tscore["test"], 1.0), y["test"])},
           "models": {}}
    print(f"text only (C={tm.C}): test top1 {res['text_only']['test']['micro_top1_acc']:.2f} "
          f"macroF1 {res['text_only']['test']['macro_f1']:.2f}", flush=True)
    for name in a.models:
        cfg = json.loads((OUT / name / "config.json").read_text(encoding="utf-8"))
        if cfg.get("use_sent") and sent is None:
            raise SystemExit(f"{name} needs --sent-vectors")
        model = load_model(name, device)
        graph = {s: predict(model, graphs[s], device)[0] for s in split_r}
        T, w, vacc = choose_text(graph["valid"], tscore["valid"], y["valid"])
        fused = {s: (1 - w) * norm(graph[s]) + w * softmax(tscore[s], T) for s in split_r}
        g, w2, vacc2 = choose_vote(fused["valid"], y["valid"], split_r["valid"], index)
        final_t = vote_fuse(fused["test"], votes(split_r["test"], index, g), w2)
        row = {"chosen": {"T": T, "w_text": w, "valid_top1_fused": round(100 * vacc, 2),
                          "vote_max_groups": g, "w_vote": w2, "valid_top1_fused_vote": round(100 * vacc2, 2)},
               "test_graph_only": metrics(graph["test"], y["test"]),
               "test_graph_text": metrics(fused["test"], y["test"]),
               "test_graph_text_vote": metrics(final_t, y["test"])}
        res["models"][name] = row
        print(f"{name:28s} T={T} w={w:.1f} G={g} w2={w2:.1f}  test top1 graph {row['test_graph_only']['micro_top1_acc']:.2f}"
              f" -> +text {row['test_graph_text']['micro_top1_acc']:.2f} -> +vote {row['test_graph_text_vote']['micro_top1_acc']:.2f}"
              f"   macroF1 {row['test_graph_text_vote']['macro_f1']:.2f}", flush=True)
    Path(a.out).parent.mkdir(parents=True, exist_ok=True)
    Path(a.out).write_text(json.dumps(res, indent=1), encoding="utf-8")


if __name__ == "__main__":
    main()
