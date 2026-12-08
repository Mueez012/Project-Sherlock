"""TTP features for the CSKG: one model's probabilities (Eq. 5), label vectors (Eq. 4) and timeline vectors (Eq. 6).

  cd services/ttp
  python -m ttp_extraction.inference.graph_features --split train --limit 10

Paper, section III-A:
  Eq. 4   T_i^l = sum_t S(H_i^t, P^l) H_i^t       one 48-number vector per label for sentence i  (head "label_repr")
  Eq. 5   Y_i   = sigmoid(Linear(T_i))           203 label probabilities                         (head "probabilities")
  Eq. 6   S_i   = sum_l Y_i^l * T_i^l             the timeline node of sentence i, over ALL 203 labels

ONE model, not the ensemble (the paper has one model; the two members' vectors live in different spaces).
Member 0 of models/ttp-v3 (run finetune_v2_d1) is used: it is better on the VALIDATION split (techniques 86.24 vs
84.64 micro-F1). Labels are accepted with probability > threshold, fixed 0.5 by default (the paper's evaluation rule;
per-label thresholds fitted on validation did not help on test: 83.78 vs 83.77).

A TTP node's vector is the mean of its T over the sentences where it was accepted (our choice; the paper is silent).
The graph structure comes from threatmamba.cskg.builder; this script joins the vectors to its nodes.

IOC nodes (optional, --ioc-build): the indicators come from the IOC service's offline D2 preparation
(`ioc_hunter dataset prepare`, run on the same D2 sentences). Paper III-A1: C = AvgPool(SecureBERT(IOC.Context)).
The UNCHANGED pretrained SecureBERT is used (user's decision: switch to member-0's fine-tuned encoder only if
attribution results are lower). Each context passage (a sentence the IOC is in) is encoded on its own, its token
vectors are averaged over the real tokens, and the passages are averaged: 768 numbers per IOC.

Outputs (under --out, which is inside the git-ignored runs/ folder):
  manifest.json            what was run: model, checkpoint sha256, thresholds, relations, counts
  thresholds.json          the 203 thresholds used, plus the alternative per-label ones
  graphs/<report_id>.json  contracts.CSKG
  vectors/<report_id>.npz  node_ids (all nodes, graph order); ids_48 + X (SEQ and TTP nodes, 48 numbers);
                           ids_ioc + X_ioc (IOC nodes, 768 numbers); Y (sentences x 203)
  stats.json               per-report counts (nodes, edges by relation, sentences with no TTP, ...)
"""
from __future__ import annotations

import argparse
import json
import sys
import time
from pathlib import Path

import numpy as np
import torch

SERVICE = Path(__file__).resolve().parents[2]          # services/ttp
REPO = SERVICE.parents[1]
BUNDLE = REPO / "models" / "ttp-v3"
D2 = REPO / "datasets" / "d2_model_ready"
CATALOG = SERVICE / "data" / "attack" / "catalog-v14.json"
RUNS = {0: SERVICE / "runs" / "finetune_v2_d1", 1: SERVICE / "runs" / "finetune_v2b_d1"}


def eq6(Y: np.ndarray, T: np.ndarray) -> np.ndarray:
    """Eq. 6: S_i = sum over labels of Y_i^l * T_i^l.  Y (n, L), T (n, L, D) -> S (n, D)."""
    return np.einsum("nl,nld->nd", Y, T)


def node_vectors(T: np.ndarray, accepted: np.ndarray) -> dict[int, np.ndarray]:
    """Label column -> mean of T over the sentences where that label was accepted."""
    return {int(label): T[accepted[:, label], label].mean(axis=0) for label in np.flatnonzero(accepted.any(axis=0))}


class SingleModel:
    """One (SecureBERT, head) member of a bundle, returning Eq. 4 and Eq. 5 outputs."""

    def __init__(self, bundle: Path = BUNDLE, member: int = 0, device: str | None = None):
        from ttp_extraction.inference.predictor import TTPPredictor, file_sha256
        from ttp_extraction.preprocessing.tokenization import load_tokenizer

        self.device = torch.device(device or ("cuda" if torch.cuda.is_available() else "cpu"))
        manifest = json.loads((bundle / "manifest.json").read_text(encoding="utf-8"))
        vocab = json.loads((bundle / "label_vocab.json").read_text(encoding="utf-8"))
        self.labels = vocab["tactics"] + vocab["techniques"]
        self.n_tactics = len(vocab["tactics"])
        spec = manifest["members"][member]
        self.checkpoint = bundle / spec["checkpoint"]
        self.run_id = spec["run_id"]
        encoder_name = str(bundle / manifest["encoder"]) if (bundle / manifest["encoder"]).is_dir() else manifest["encoder"]
        self.head, self.encoder = TTPPredictor._load_member("finetuned_e2e", self.checkpoint, spec["config"],
                                                             self.labels, encoder_name, self.device)
        self.head.eval()
        self.encoder.eval()
        self.tokenizer = load_tokenizer(encoder_name)
        self.max_length = int(manifest.get("max_length", 160))
        self.checkpoint_sha256 = file_sha256(self.checkpoint)
        self.technique_to_tactics = json.loads((bundle / "technique_to_tactics.json").read_text(encoding="utf-8"))

    def token_lengths(self, sentences: list[str]) -> list[int]:
        return [len(x) for x in self.tokenizer(list(sentences), add_special_tokens=True, truncation=False)["input_ids"]]

    @torch.inference_mode()
    def run(self, sentences: list[str], batch_size: int = 32) -> tuple[np.ndarray, np.ndarray]:
        """Y (n, 203) probabilities and T (n, 203, 48) label vectors, rows in input order. float32, no autocast."""
        from ttp_extraction.preprocessing.tokenization import encode

        n = len(sentences)
        Y = np.zeros((n, len(self.labels)), dtype=np.float32)
        T = None
        order = np.argsort(self.token_lengths(sentences), kind="stable")   # shortest first: less padding
        for start in range(0, n, batch_size):
            idx = order[start : start + batch_size]
            batch = encode(self.tokenizer, [sentences[i] for i in idx], self.max_length)
            ids = torch.from_numpy(batch["input_ids"]).to(self.device)
            mask = torch.from_numpy(batch["attention_mask"]).to(self.device)
            hidden = self.encoder(input_ids=ids, attention_mask=mask).last_hidden_state
            out = self.head(hidden, mask.bool())                    # same path as TTPExtractorE2E.forward
            Y[idx] = out["probabilities"].float().cpu().numpy()
            rep = out["label_repr"].float().cpu().numpy()
            if T is None:
                T = np.zeros((n, *rep.shape[1:]), dtype=np.float32)
            T[idx] = rep
        return Y, T


class IOCEncoder:
    """Paper III-A1: C = AvgPool(SecureBERT(IOC.Context)) with the original, unchanged SecureBERT."""

    def __init__(self, device: torch.device, name: str = "ehsanaghaei/SecureBERT", max_length: int = 512):
        from transformers import AutoModel, AutoTokenizer

        self.name, self.device, self.max_length = name, device, max_length
        self.tokenizer = AutoTokenizer.from_pretrained(name, local_files_only=True)   # never downloads
        self.model = AutoModel.from_pretrained(name, local_files_only=True).to(device).eval()

    @torch.inference_mode()
    def encode(self, passages: list[str]) -> np.ndarray:
        """Mean over real tokens of each passage, then mean over passages. (768,) float32."""
        batch = self.tokenizer(passages, padding=True, truncation=True, max_length=self.max_length,
                               return_tensors="pt").to(self.device)
        hidden = self.model(**batch).last_hidden_state                       # (P, tokens, 768)
        mask = batch["attention_mask"].unsqueeze(-1).to(hidden.dtype)
        per_passage = (hidden * mask).sum(1) / mask.sum(1)                   # AvgPool over tokens
        return per_passage.mean(0).float().cpu().numpy()


def load_iocs(ioc_build: Path | None, report_id: int, n_sentences: int):
    """The report's indicators from the IOC service's prepared D2 record, as contracts.IOC; [] if none."""
    from threatmamba.contracts import IOC, IOCType

    if ioc_build is None:
        return [], {}
    path = ioc_build / "reports" / f"{report_id}.json"
    if not path.exists():
        raise SystemExit(f"no prepared IOC record for report {report_id}: run ioc_hunter dataset prepare first")
    artifact = json.loads(path.read_text(encoding="utf-8"))
    if len(artifact["sentences"]) != n_sentences:
        raise SystemExit(f"report {report_id}: IOC record has {len(artifact['sentences'])} sentences, "
                         f"D2 has {n_sentences}: they were prepared from different D2 versions")
    known = {t.value for t in IOCType}
    iocs, skipped = [], {}
    for item in artifact["iocs"]:
        if item["type"] not in known:
            skipped[item["type"]] = skipped.get(item["type"], 0) + 1
            continue
        iocs.append(IOC(type=item["type"], value=item["value"], sentence_indices=sorted(item["sentence_indices"]),
                        context=list(item["context"]), source="ioc_hunter d2 preparation"))
    return iocs, skipped


def load_thresholds(model: SingleModel, mode: str) -> tuple[np.ndarray, dict]:
    """The thresholds to use and a record of both options (fixed 0.5, and per-label fitted on D1 validation)."""
    from ttp_extraction.evaluation.decision import fit_thresholds
    from ttp_extraction.inference.build_bundle import d1_dir_of, d1_probs

    run = RUNS[0] if model.run_id == "finetune_v2_d1" else RUNS[1]
    _, y_val, p_val, _, _ = d1_probs([run], d1_dir_of([run]))
    per_label = fit_thresholds(y_val, p_val, model.n_tactics, "per_label").round(4)
    fixed = np.full(len(model.labels), 0.5)
    record = {"mode": mode, "labels": model.labels, "fixed": fixed.tolist(), "per_label": per_label.tolist(),
              "per_label_fitted_on": f"D1 validation split, probabilities of {model.run_id} alone",
              "rule": "accepted when probability > threshold"}
    return (fixed if mode == "fixed" else per_label), record


def check_against_training_run(model: SingleModel, n: int = 64) -> float:
    """Largest difference between our probabilities and the ones the training run saved for D1 test sentences."""
    import pandas as pd

    run = RUNS[0] if model.run_id == "finetune_v2_d1" else RUNS[1]
    stored = np.load(run / "probabilities.npz")
    test = pd.read_csv(REPO / "datasets" / "d1_model_ready" / "test.csv")
    text_col = next(c for c in ("Text", "text", "sentence") if c in test.columns)
    Y, _ = model.run(test[text_col].astype(str).tolist()[:n])
    return float(np.abs(Y - stored["test"][:n]).max())


def main() -> None:
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--split", default="train", choices=("train", "valid", "test"))
    p.add_argument("--limit", type=int, default=10, help="first N reports of the split (0 = all)")
    p.add_argument("--member", type=int, default=0)
    p.add_argument("--threshold-mode", default="fixed", choices=("fixed", "per_label"))
    p.add_argument("--out", type=Path, default=SERVICE / "runs" / "cskg_member0")
    p.add_argument("--batch-size", type=int, default=32)
    p.add_argument("--ioc-build", type=Path, default=None,
                   help="output folder of `ioc_hunter dataset prepare` for the same reports (adds IOC nodes)")
    args = p.parse_args()

    sys.path.insert(0, str(REPO / "src"))
    from threatmamba.contracts import D2Report, TTPHit
    from threatmamba.cskg.builder import RELATIONS, build_cskg, ioc_id

    catalog = json.loads(CATALOG.read_text(encoding="utf-8"))
    tactic_order = {t: v["order"] for t, v in catalog["tactics"].items()}

    model = SingleModel(member=args.member)
    print(f"model {model.run_id} ({model.checkpoint.name}) on {model.device}")
    diff = check_against_training_run(model)
    print(f"check: max |p - training run's saved p| on 64 D1 test sentences = {diff:.2e}")
    thresholds, threshold_record = load_thresholds(model, args.threshold_mode)
    ioc_encoder = IOCEncoder(model.device) if args.ioc_build else None

    lines = (D2 / f"{args.split}.jsonl").read_text(encoding="utf-8").splitlines()
    reports = [D2Report.model_validate_json(x) for x in lines if x.strip()]
    reports = reports[: args.limit] if args.limit else reports

    (args.out / "graphs").mkdir(parents=True, exist_ok=True)
    (args.out / "vectors").mkdir(parents=True, exist_ok=True)
    (args.out / "thresholds.json").write_text(json.dumps(threshold_record, indent=1), encoding="utf-8")

    stats, t0 = [], time.perf_counter()
    for k, report in enumerate(reports, 1):
        Y, T = model.run(report.sentences, args.batch_size)
        S = eq6(Y, T)
        accepted = Y > thresholds
        hits = [TTPHit(technique_id=model.labels[label], score=float(Y[i, label]), sentence_index=int(i))
                for i, label in zip(*np.nonzero(accepted), strict=True)]
        iocs, skipped = load_iocs(args.ioc_build, report.report_id, len(report.sentences))
        graph = build_cskg(str(report.report_id), len(report.sentences), hits,
                           model.technique_to_tactics, tactic_order, iocs)
        ttp_vec = {model.labels[c]: v for c, v in node_vectors(T, accepted).items()}
        small = [n for n in graph.nodes if n.type != "IOC"]
        X = np.stack([S[n.attrs["sentence_index"]] if n.type == "SEQ" else ttp_vec[n.id] for n in small])
        by_id = {ioc_id(i): i for i in iocs}
        ioc_nodes = [n for n in graph.nodes if n.type == "IOC"]
        # an indicator in no sentence has no context; its own value is encoded instead (none of D2's so far)
        X_ioc = (np.stack([ioc_encoder.encode(by_id[n.id].context or [by_id[n.id].value]) for n in ioc_nodes])
                 if ioc_nodes else np.zeros((0, 768), dtype=np.float32))
        (args.out / "graphs" / f"{report.report_id}.json").write_text(graph.model_dump_json(), encoding="utf-8")
        np.savez_compressed(args.out / "vectors" / f"{report.report_id}.npz",
                            node_ids=np.array([n.id for n in graph.nodes]),
                            ids_48=np.array([n.id for n in small]), X=X.astype(np.float32),
                            ids_ioc=np.array([n.id for n in ioc_nodes]), X_ioc=X_ioc.astype(np.float32), Y=Y)
        lengths = model.token_lengths(report.sentences)
        stats.append({
            "report_id": report.report_id, "split": args.split, "sentences": len(report.sentences),
            "sentences_without_ttp": int((~accepted.any(axis=1)).sum()),
            "sentences_truncated": int(sum(x > model.max_length for x in lengths)),
            "tactic_nodes": sum(1 for n in graph.nodes if n.attrs.get("kind") == "tactic"),
            "technique_nodes": sum(1 for n in graph.nodes if n.attrs.get("kind") == "technique"),
            "techniques_without_tactic_node": sum(
                1 for n in graph.nodes if n.attrs.get("kind") == "technique"
                and not any(e.rel == "subsumption" and e.dst == n.id for e in graph.edges)),
            "ioc_nodes": len(ioc_nodes),
            "iocs_without_sentence": sum(1 for n in ioc_nodes if n.attrs["n_sentences"] == 0),
            "iocs_without_technique": sum(1 for n in ioc_nodes
                                          if not any(e.rel == "ioc_ttp" and e.src == n.id for e in graph.edges)),
            "ioc_types_skipped": skipped,
            "edges": {rel: sum(e.rel == rel for e in graph.edges) for rel in RELATIONS},
        })
        print(f"[{k}/{len(reports)}] report {report.report_id}: {len(report.sentences)} sentences, "
              f"{len(graph.nodes)} nodes, {len(graph.edges)} edges")

    manifest = {
        "what": "TTP part of the CSKG (no IOC nodes yet), paper section III-A",
        "model": {"bundle": "models/ttp-v3", "member": args.member, "run_id": model.run_id,
                  "checkpoint": model.checkpoint.name, "checkpoint_sha256": model.checkpoint_sha256,
                  "max_length_tokens": model.max_length, "check_max_abs_diff_vs_training_run": diff},
        "threshold_mode": args.threshold_mode, "vector_size": int(T.shape[-1]) if reports else None,
        "relations": {rel: ("directed" if d else "undirected, stored once") for rel, d in RELATIONS.items()},
        "node_vectors": {"SEQ": "Eq. 6 over all 203 labels", "TTP": "mean of Eq. 4 vector over accepted sentences",
                         "IOC": "unchanged SecureBERT, mean over tokens of each context passage, then over passages"
                         if args.ioc_build else "no IOC nodes in this run"},
        "ioc_build": str(args.ioc_build) if args.ioc_build else None,
        "ioc_encoder": ioc_encoder.name if ioc_encoder else None,
        "dataset": f"datasets/d2_model_ready/{args.split}.jsonl", "reports": len(reports),
        "seconds": round(time.perf_counter() - t0, 1),
    }
    (args.out / "manifest.json").write_text(json.dumps(manifest, indent=1), encoding="utf-8")
    (args.out / "stats.json").write_text(json.dumps(stats, indent=1), encoding="utf-8")
    print(f"written to {args.out}")


if __name__ == "__main__":
    main()
