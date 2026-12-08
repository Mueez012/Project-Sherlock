"""Simple baselines from paper Table IV ("Tabular classification: only one-hot TTPs matrix"), for context.

  python -m cta.baselines                                   -> models/baselines.json
  python -m cta.baselines runs/cta_full/prepared_clean clean -> models/baselines_clean.json

Each report becomes one row: 203 columns, 1 when the TTP model accepted that tactic/technique in any sentence.
Models: Decision Tree, Random Forest (10 trees, as Table IV), gradient boosting, linear SVC, MLP (sklearn defaults
otherwise). Trained on train, scored on test with the same metrics as the CTA model.
"""
from __future__ import annotations

import json
import sys
from pathlib import Path

import numpy as np

SERVICE = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(SERVICE))

from cta.train import OUT, PREPARED, SPLIT, load_split, metrics  # noqa: E402


def one_hot(records) -> tuple[np.ndarray, np.ndarray]:
    X = np.zeros((len(records), 203), np.float32)
    for k, r in enumerate(records):
        X[k, np.unique(r.hit_l)] = 1
    return X, np.array([r.label for r in records])


def main() -> None:
    from sklearn.calibration import CalibratedClassifierCV
    from sklearn.ensemble import HistGradientBoostingClassifier, RandomForestClassifier
    from sklearn.neural_network import MLPClassifier
    from sklearn.svm import LinearSVC
    from sklearn.tree import DecisionTreeClassifier

    # default: D2's own Table II split (SPLIT = None); with arguments, another prepared folder and its own split
    root = Path(sys.argv[1]) if len(sys.argv) > 1 else PREPARED
    suffix = f"_{sys.argv[2]}" if len(sys.argv) > 2 else ""
    split = None if len(sys.argv) > 1 else SPLIT
    Xtr, ytr = one_hot(load_split("train", root, split))
    Xte, yte = one_hot(load_split("test", root, split))
    models = {
        "DT": DecisionTreeClassifier(random_state=0),
        "RF": RandomForestClassifier(n_estimators=10, random_state=0),
        "GradientBoosting": HistGradientBoostingClassifier(random_state=0),
        # calibration needs 3 reports per group; the clean D2 has groups with 1-2, then plain SVC + softmax
        "SVC": (CalibratedClassifierCV(LinearSVC(random_state=0), cv=3) if np.bincount(ytr).min(initial=99) >= 3
                and len(np.unique(ytr)) == len(np.bincount(ytr)) else LinearSVC(random_state=0)),
        "MLP": MLPClassifier(hidden_layer_sizes=(48,), max_iter=500, random_state=0),
    }
    out = {}
    for name, m in models.items():
        m.fit(Xtr, ytr)
        prob = np.zeros((len(yte), 25))
        if hasattr(m, "predict_proba"):
            prob[:, m.classes_] = m.predict_proba(Xte)
        else:
            z = m.decision_function(Xte)
            z = np.exp(z - z.max(1, keepdims=True))
            prob[:, m.classes_] = z / z.sum(1, keepdims=True)
        out[name] = metrics(prob, yte)
        print(name, out[name]["micro_top1_acc"], out[name]["macro_f1"], flush=True)
    OUT.mkdir(parents=True, exist_ok=True)
    (OUT / f"baselines{suffix}.json").write_text(json.dumps(out, indent=1), encoding="utf-8")


if __name__ == "__main__":
    main()
