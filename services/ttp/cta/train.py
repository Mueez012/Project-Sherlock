"""Train and evaluate the ThreatMAMBA CTA model on D2 (paper III-B, IV).

  cd services/ttp
  python -m cta.train --variant full --seed 0
  python -m cta.train --variant no_mamba --seed 0     # Table VII ablation "w/o MAMBA" (GAT only)
  python -m cta.train --variant no_cl --seed 0        # Table VII ablation "w/o CL"

Loss (Eq. 18-20):  L = BCE(Y_A, one-hot group) + lambda * L_CL
  L_CL = sum_G -1/K sum_k log( exp(V_G . V_G+_k / tau) / sum_m exp(V_G . V_G-_m / tau) )
  positives G+ (Eq. 7): Gaussian noise eps*N(0, I) on a node when Random() >= theta, and a Bernoulli mask on edges
  negatives G- (Eq. 8): the report's timeline cut at phi% and joined with a report of a different group
Settings from Table V: dim 48, 4 heads, 3 GAT + 3 SSM layers, Adam, lr 1e-4, dropout 0.1, 100 epochs, 10% valid.
Early stopping (IV-A3): stop when the validation loss has not improved for 5 epochs; keep the best checkpoint
(the one 5 epochs before the stop).
Evaluation: Table VII/VIII metrics at 20/40/60/80/100% of the timeline, m = A t + B fitted over t, and the
intra/inter-class distances of Eq. 24-26 (Table X).
"""
from __future__ import annotations

import argparse
import json
import random
import sys
import time
from pathlib import Path

import numpy as np
import torch
import torch.nn.functional as F

SERVICE = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(SERVICE))

from cta.graph import REL_ID, Graph, Ontology, Record, build, collate, load_record, negative_sample, time_cut  # noqa: E402
from cta.model import ThreatMambaCTA  # noqa: E402

PREPARED = SERVICE / "runs" / "cta_full" / "prepared"
OUT = SERVICE / "runs" / "cta_full" / "models"
KEEP = [0.2, 0.4, 0.6, 0.8, 1.0]
N_ACTORS = 25


SPLIT_8_2 = SERVICE / "runs" / "cta_full" / "split_8_2.json"   # the text's 8:2 reading (cta.split), kept for reference
# [Paper] Table II: D2 train 3,015 / test 336 = about 9:1, and Table V valid-split 0.1. D2's own folders are exactly
# that (stratified 10% test, then 10% of the rest for validation; datasets/scripts/clean_d2.py), so they are the default.
SPLIT = None


def load_split(split: str, root: Path = PREPARED, split_file: Path | None = None,
               sent_dir: Path | None = None, sw_dir: Path | None = None,
               ent_dirs: dict[str, Path] | None = None) -> list[Record]:
    """Records of one split. Without split_file: D2's own folders (Table II). With a cta.split file: the ids listed there are
    looked up in any of root's train/valid/test folders (where cta.prepare first put them). sent_dir [ours, extension
    B]: also load each report's sentence vectors (cta.sent_vectors). sw_dir [ours, extension E]: also load each
    report's software nodes (cta.software mentions). ent_dirs [ours, extensions V and W]: kind -> cta.entities folder."""
    if split_file is None:
        return [load_record(p, sent_dir, sw_dir, ent_dirs)
                for p in sorted((root / split).glob("*.npz"), key=lambda p: int(p.stem))]
    ids = json.loads(Path(split_file).read_text(encoding="utf-8"))[split]
    where = {p.stem: p for p in root.glob("*/*.npz")}
    return [load_record(where[str(i)], sent_dir, sw_dir, ent_dirs) for i in sorted(ids, key=int)]


# ----------------------------------------------------------------- contrastive samples (Eq. 7 and Eq. 8)
def positive(g: Graph, eps: float, theta: float, keep_edge: float) -> Graph:
    """Eq. 7: V+ = V + eps N(0, I) where Random() >= theta (per node); R+ = R * Bernoulli(keep_edge)."""
    def noisy(x: torch.Tensor) -> torch.Tensor:
        if not len(x):
            return x
        on = (torch.rand(x.shape[0], 1) >= theta).float()
        return x + eps * torch.randn_like(x) * on
    keep = (torch.rand(len(g.src)) < keep_edge) | (g.rel == REL_ID["self"])
    return Graph(x48=noisy(g.x48), x_ioc=noisy(g.x_ioc), n_seq=g.n_seq, n_ttp=g.n_ttp, src=g.src[keep],
                 dst=g.dst[keep], rel=g.rel[keep], label=g.label, ttp_labels=g.ttp_labels, ioc_keys=g.ioc_keys,
                 x_sent=None if g.x_sent is None else noisy(g.x_sent),
                 x_sw=None if g.x_sw is None else noisy(g.x_sw), sw_ids=g.sw_ids,
                 ent_ids=g.ent_ids, ent_w=g.ent_w)   # id-only nodes: Eq. 7 acts on them through the edge mask


def positives(i: int, train_g: list[Graph], by_label: dict[int, list[int]], args) -> list[Graph]:
    """The K positives of training report i.
      self  [Paper, Eq. 7]: K noisy copies of report i itself.
      actor [ours, extension A]: K other training reports of the same group, each with Eq. 7's noise (supervised
            contrastive learning, as in SupCon); a group with no other training report falls back to self.
      mix   [ours, extension A]: alternately one of each (self first)."""
    g = train_g[i]
    same = [j for j in by_label[g.label] if j != i]
    out = []
    for k in range(args.K):
        use_actor = same and (args.cl_pos == "actor" or (args.cl_pos == "mix" and k % 2 == 1))
        src = train_g[random.choice(same)] if use_actor else g
        out.append(positive(src, args.eps, args.theta, args.keep_edge))
    return out


def negative(rec: Record, pool: list[Record], by_label: dict[int, list[int]], onto: Ontology) -> Graph:
    """Eq. 8: phi uniform in (-100, 100) without 0; G' from a different group."""
    others = [i for lab, idx in by_label.items() if lab != rec.label for i in idx]
    other = pool[random.choice(others)]
    phi = 0
    while phi == 0:
        phi = random.randint(-99, 99)
    return build(negative_sample(rec, other, phi), onto)


def cl_loss(vg: torch.Tensor, vpos: torch.Tensor, vneg: torch.Tensor, tau: float, sim: str = "cosine") -> torch.Tensor:
    """Eq. 20 exactly: -1/K sum_k log( exp(V_G . V_G+_k / tau) / sum_m exp(V_G . V_G-_m / tau) ), raw dot
    products [Paper], the denominator over the K negatives only [Paper]. Shapes (B, D), (B, K, D), (B, K, D).
    Eq. 20 sums over the graphs G; we average over the graphs of a batch, like the BCE term [ours: Adam does not
    care about a constant factor, and the average keeps lambda's meaning independent of the batch size]."""
    # sim="dot" is Eq. 20 as printed. sim="cosine" [ours, user-approved 2026-11-22]: the vectors are L2-normalised
    # first. Reason: a raw dot product has no lower bound, so the model can shrink L_CL without limit just by
    # making V_G longer (seen in tuning: |L_CL| up to 1e9, CL weight forced down to 0.001 so it did nothing).
    # Normalising is how SimCLR/SupCon, whose loss Eq. 20 follows, keep it bounded; the formula is otherwise kept.
    if sim == "cosine":
        vg, vpos, vneg = F.normalize(vg, dim=-1), F.normalize(vpos, dim=-1), F.normalize(vneg, dim=-1)
    pos = (vg.unsqueeze(1) * vpos).sum(-1) / tau                                    # (B, K)
    neg = torch.logsumexp((vg.unsqueeze(1) * vneg).sum(-1) / tau, dim=1, keepdim=True)  # (B, 1)
    return (-(pos - neg)).mean(dim=1).mean()


# ----------------------------------------------------------------- metrics (Table VII / VIII)
def metrics(prob: np.ndarray, y: np.ndarray) -> dict[str, float]:
    from sklearn.metrics import f1_score, roc_auc_score

    order = np.argsort(-prob, axis=1)
    rank = (order == y[:, None]).argmax(axis=1)                                     # 0 = top-1
    out = {"micro_top1_acc": float((rank < 1).mean()), "micro_top3_acc": float((rank < 3).mean()),
           "micro_top5_acc": float((rank < 5).mean())}
    pred = order[:, 0]
    out["micro_f1"] = float(f1_score(y, pred, average="micro"))
    present = np.unique(y)
    out["macro_f1"] = float(f1_score(y, pred, labels=present, average="macro", zero_division=0))
    for k in (1, 3, 5):
        out[f"macro_top{k}_acc"] = float(np.mean([(rank[y == c] < k).mean() for c in present]))
    onehot = np.eye(N_ACTORS)[y]
    cols = [c for c in present if 0 < onehot[:, c].sum() < len(y)]
    out["macro_auc"] = float(roc_auc_score(onehot[:, cols], prob[:, cols], average="macro"))
    return {k: round(100 * v, 2) for k, v in out.items()}


def separation(vg: np.ndarray, y: np.ndarray) -> dict[str, float]:
    """Eq. 24-26: average Euclidean distance between CSKG vectors of the same / of different groups."""
    d = np.sqrt(((vg[:, None, :] - vg[None, :, :]) ** 2).sum(-1))
    iu = np.triu_indices(len(y), 1)
    same = (y[:, None] == y[None, :])[iu]
    dist = d[iu]
    intra, inter = float(dist[same].mean()), float(dist[~same].mean())
    return {"D_intra": round(intra, 4), "D_inter": round(inter, 4), "D_separ": round(inter / intra, 4)}


def fit_line(values: list[float]) -> dict[str, float]:
    """m = A t + B over t = 0.2 ... 1.0 (Table VIII's last two columns)."""
    A, B = np.polyfit(np.array(KEEP), np.array(values), 1)
    return {"A": round(float(A), 2), "B": round(float(B), 2)}


@torch.no_grad()
def predict(model: ThreatMambaCTA, graphs: list[Graph], device, batch_size: int = 32):
    model.eval()
    probs, vgs, loss = [], [], 0.0
    for s in range(0, len(graphs), batch_size):
        b = collate(graphs[s:s + batch_size]).to(device)
        logits, vg, _, _ = model(b)
        target = F.one_hot(b.labels, N_ACTORS).float()
        loss += F.binary_cross_entropy_with_logits(logits, target, reduction="sum").item()     # Eq. 19 per report
        probs.append(torch.sigmoid(logits).cpu().numpy())
        vgs.append(vg.cpu().numpy())
    return np.concatenate(probs), np.concatenate(vgs), loss / len(graphs)


def evaluate(model, records: list[Record], onto: Ontology, device) -> dict:
    y = np.array([r.label for r in records])
    result, curves = {}, {}
    for keep in KEEP:
        graphs = [build(time_cut(r, 0.0, keep), onto) for r in records]
        prob, vg, _ = predict(model, graphs, device)
        result[f"keep_{int(keep * 100)}"] = metrics(prob, y)
        if keep == 1.0:
            result["separation"] = separation(vg, y)
            result["predictions"] = {"report_id": [r.report_id for r in records], "label": y.tolist(),
                                     "top5": np.argsort(-prob, axis=1)[:, :5].tolist(),
                                     "top1_score": prob.max(1).round(4).tolist(),
                                     "prob": prob.round(5).tolist()}   # all 25 scores, for cta.ioc_vote (C)
    for name in result["keep_100"]:
        curves[name] = fit_line([result[f"keep_{int(k * 100)}"][name] for k in KEEP])
    result["line_fit"] = curves
    return result


def train(args) -> dict:
    random.seed(args.seed)
    np.random.seed(args.seed)
    torch.manual_seed(args.seed)
    device = torch.device("cuda" if torch.cuda.is_available() else "cpu")
    onto = Ontology()
    from cta.link_rule import use_rule
    use_rule(args.ioc_link)                     # [ours, Track A5] IOC-technique link rule; "paper" = unchanged
    t0 = time.perf_counter()
    root = Path(args.prepared)
    split_file = Path(args.split) if args.split else None
    sent_dir = Path(args.sent_vectors) if args.sent_vectors else None
    sw_dir = Path(args.sw_nodes) if args.sw_nodes else None
    ent_dirs = {k: Path(d) for k, d in (("victim", args.victim_nodes), ("word", args.word_nodes),
                                        ("ioa", args.ioa_nodes)) if d}
    n_ent = {k: len(json.loads((d / "vocab.json").read_text(encoding="utf-8"))) for k, d in ent_dirs.items()}
    train_r, valid_r, test_r = (load_split(s, root, split_file, sent_dir, sw_dir, ent_dirs)
                                for s in ("train", "valid", "test"))
    print(f"loaded {len(train_r)}/{len(valid_r)}/{len(test_r)} reports in {time.perf_counter() - t0:.0f}s", flush=True)
    train_g = [build(r, onto) for r in train_r]
    valid_g = [build(r, onto) for r in valid_r]
    by_label: dict[int, list[int]] = {}
    for i, r in enumerate(train_r):
        by_label.setdefault(r.label, []).append(i)

    use_cl = args.variant != "no_cl"
    model = ThreatMambaCTA(N_ACTORS, use_mamba=args.variant != "no_mamba", score=args.score,
                           mlp_hidden=args.mlp_hidden, use_sent=sent_dir is not None,
                           use_sw=sw_dir is not None, n_victims=n_ent.get("victim", 0), n_words=n_ent.get("word", 0),
                           ent_dropout=args.ent_dropout, view_fusion=args.view_fusion,
                           bag_view=args.bag_view, n_ioa=n_ent.get("ioa", 0)).to(device)
    # [ours] word embeddings may start from LSA vectors (cta.entities lsa) or class profile + LSA vectors
    # (cta.entities profile, from the training reports only) instead of random numbers
    if args.ent_init in ("lsa", "nblsa") and "word" in ent_dirs:
        init = torch.from_numpy(np.load(ent_dirs["word"] / f"init_{args.ent_init}.npy"))
        with torch.no_grad():
            model.ent_emb["word"].weight.copy_(init.to(device))
    # [ours] the new entity embeddings may learn faster than the paper's lr (Table V: 1e-4 for the paper's model)
    ent_params = [p for n, p in model.named_parameters() if n.startswith("ent_emb.")]
    rest = [p for n, p in model.named_parameters() if not n.startswith("ent_emb.")]
    if ent_params and args.ent_lr > 0:
        opt = torch.optim.Adam([{"params": rest}, {"params": ent_params, "lr": args.ent_lr}], lr=args.lr)
    else:
        opt = torch.optim.Adam(model.parameters(), lr=args.lr)
    name = f"{args.variant}_seed{args.seed}" + (f"_{args.tag}" if args.tag else "")
    out = OUT / name
    out.mkdir(parents=True, exist_ok=True)
    best, best_epoch, history = float("inf"), -1, []
    for epoch in range(1, args.epochs + 1):
        model.train()
        order = np.random.permutation(len(train_g))
        tot = {"bce": 0.0, "cl": 0.0}
        te = time.perf_counter()
        for s in range(0, len(order), args.batch_size):
            idx = order[s:s + args.batch_size]
            anchors = [train_g[i] for i in idx]
            graphs = list(anchors)
            if use_cl:
                graphs += [p for i in idx for p in positives(i, train_g, by_label, args)]
                graphs += [negative(train_r[i], train_r, by_label, onto) for i in idx for _ in range(args.K)]
            b = collate(graphs).to(device)
            logits, vg, _, _ = model(b)
            B = len(anchors)
            target = F.one_hot(b.labels[:B], N_ACTORS).float()
            # Eq. 19: sum over the 25 actors of one report [Paper]; average over the reports of the batch
            bce = F.binary_cross_entropy_with_logits(logits[:B], target, reduction="none").sum(1).mean()
            loss = bce
            if use_cl:
                cl = cl_loss(vg[:B], vg[B:B + B * args.K].view(B, args.K, -1), vg[B + B * args.K:].view(B, args.K, -1),
                             args.tau, args.cl_sim)
                loss = bce + args.lam * cl
                tot["cl"] += cl.item() * B
            opt.zero_grad()
            loss.backward()
            opt.step()
            tot["bce"] += bce.item() * B
        prob, _, vloss = predict(model, valid_g, device)
        vm = metrics(prob, np.array([g.label for g in valid_g]))
        row = {"epoch": epoch, "train_bce": round(tot["bce"] / len(order), 5), "train_cl": round(tot["cl"] / len(order), 5),
               "valid_loss": round(vloss, 5), "valid_top1": vm["micro_top1_acc"], "valid_macro_f1": vm["macro_f1"],
               "seconds": round(time.perf_counter() - te, 1)}
        history.append(row)
        print(json.dumps(row), flush=True)
        # Table V: keep the epoch with the lowest validation loss [Paper]. --select top1 [ours]: the highest validation
        # top-1 instead (ties: the lower loss); patience then counts epochs without a better top-1.
        crit = vloss if args.select == "loss" else (-vm["micro_top1_acc"], vloss)
        if (crit < best - 1e-6) if args.select == "loss" else (best == float("inf") or crit < best):
            best, best_epoch = crit, epoch
            torch.save(model.state_dict(), out / "model.pt")
        elif epoch - best_epoch >= args.patience:
            print(f"early stop at epoch {epoch}; best epoch {best_epoch}", flush=True)
            break
    model.load_state_dict(torch.load(out / "model.pt", map_location=device))
    result = {"variant": args.variant, "seed": args.seed, "best_epoch": best_epoch, "epochs_run": len(history),
              "settings": vars(args) | {"out": str(out)}, "history": history,
              "valid": evaluate(model, valid_r, onto, device), "test": evaluate(model, test_r, onto, device),
              "seconds": round(time.perf_counter() - t0, 1)}
    result["settings"].pop("func", None)
    (out / "result.json").write_text(json.dumps(result, indent=1, default=str), encoding="utf-8")
    (out / "config.json").write_text(json.dumps({"n_actors": N_ACTORS, "use_mamba": args.variant != "no_mamba",
                                                 "score": args.score, "mlp_hidden": args.mlp_hidden,
                                                 "use_sent": sent_dir is not None,
                                                 "use_sw": sw_dir is not None, "n_victims": n_ent.get("victim", 0),
                                                 "n_words": n_ent.get("word", 0), "ent_dropout": args.ent_dropout,
                                                 "view_fusion": args.view_fusion, "bag_view": args.bag_view,
                                                 "n_ioa": n_ent.get("ioa", 0), "ioc_link": args.ioc_link},
                                                indent=1),
                                     encoding="utf-8")
    t = result["test"]["keep_100"]
    print(f"TEST {name}: top1 {t['micro_top1_acc']} macroF1 {t['macro_f1']} top3 {t['micro_top3_acc']}", flush=True)
    return result


def main() -> None:
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--variant", default="full", choices=("full", "no_mamba", "no_cl"))
    p.add_argument("--seed", type=int, default=0)
    p.add_argument("--epochs", type=int, default=100)
    p.add_argument("--patience", type=int, default=5)
    p.add_argument("--lr", type=float, default=1e-4)
    p.add_argument("--batch-size", type=int, default=16)        # [ours: paper silent]
    p.add_argument("--K", type=int, default=2)                  # CL pairs per graph [ours]
    p.add_argument("--lam", type=float, default=0.1)            # lambda of Eq. 18 [ours]
    p.add_argument("--tau", type=float, default=0.5)            # temperature of Eq. 20 [ours]
    p.add_argument("--eps", type=float, default=0.1)            # noise size of Eq. 7 [ours]
    p.add_argument("--theta", type=float, default=0.5)          # noise gate of Eq. 7 [ours]
    p.add_argument("--keep-edge", type=float, default=0.9)      # Bernoulli keep probability of Eq. 7 [ours]
    p.add_argument("--cl-sim", default="cosine", choices=("cosine", "dot"))  # Eq. 20 similarity: dot = as printed
    p.add_argument("--score", default="sigmoid", choices=("sigmoid", "leaky_relu"))  # Eq. 10: sigmoid [Paper]
    p.add_argument("--mlp-hidden", type=int, default=48)        # hidden size of MLP_A, Eq. 17 [ours: tuned]
    p.add_argument("--split", default="", help="'' = D2's own Table II split (default); a cta.split file for 8:2")
    p.add_argument("--cl-pos", default="self", choices=("self", "actor", "mix"))  # self = Eq. 7 [Paper]; A [ours]
    p.add_argument("--sent-vectors", default="", help="[ours, extension B] cta.sent_vectors folder; '' = paper input")
    p.add_argument("--sw-nodes", default="", help="[ours, extension E] cta.software mentions folder; '' = paper graph")
    p.add_argument("--victim-nodes", default="", help="[ours, extension V] cta.entities victims folder")
    p.add_argument("--word-nodes", default="", help="[ours, extension W] cta.entities words folder")
    p.add_argument("--ioa-nodes", default="", help="[ours, I1] cta.ioa folder (IoA nodes)")
    p.add_argument("--ent-dropout", type=float, default=0.1, help="[ours] drop rate of victim/word node inputs")
    p.add_argument("--view-fusion", action="store_true", help="[ours, after APT-MMF [8]] attention fusion of views")
    p.add_argument("--select", default="loss", choices=("loss", "top1"),
                   help="checkpoint by lowest validation loss [Paper] or highest validation top-1 [ours]")
    p.add_argument("--bag-view", action="store_true", help="[ours, after APT-MMF [8]] bag-of-entities view (needs --view-fusion)")
    p.add_argument("--ent-init", default="random", choices=("random", "lsa", "nblsa"), help="[ours] start of the word embeddings")
    p.add_argument("--ent-lr", type=float, default=0.0, help="[ours] learning rate of the entity embeddings; 0 = --lr")
    p.add_argument("--ioc-link", default="paper", choices=("paper", "a5"),
                   help="IOC-technique links: the paper's 3 nearest techniques, or [ours, Track A5] (cta.link_rule)")
    p.add_argument("--tag", default="")
    p.add_argument("--prepared", default=str(PREPARED), help="prepared records (prepared_ft = fine-tuned IOC encoder)")
    train(p.parse_args())


if __name__ == "__main__":
    main()
