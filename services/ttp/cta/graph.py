"""CSKG tensors for the CTA model, and the timeline operations of paper Eq. 7-8 and Table VIII.

A prepared record (cta.prepare) keeps every accepted (sentence, label) hit and every IOC's sentences, so any part of
a report's timeline can be turned back into the graph the CSKG builder (threatmamba.cskg.builder) would have built
from just those sentences. build() reproduces the builder's nodes and edges exactly (tests/test_cta_graph.py checks
this against build_cskg on real D2 reports).

Node order inside one graph: timeline sentences S0..S(n-1), then TTP nodes (tactics first, then techniques, by id,
as the builder orders them), then IOC nodes (by id).

Relations and message direction (paper III-B: "directional temporal, bidirectional dependency, and bidirectional
contextual relationships"):
  temporal          S_i -> S_i+1 only: a sentence hears the sentences before it, never the ones after
  dependency, subsumption, tactic_order, technique_order, ioc_ttp: both directions
  self              every node to itself                                     [our addition, as in standard GAT]
  ioc_ioc           IOCHunter edges (paper III-A1, Algorithm 1), both directions; one relation type for all hunting
                    methods [ours: 21 methods with few edges each would each need their own attention vector]
"""
from __future__ import annotations

import json
import math
import os
from dataclasses import dataclass, field, replace
from pathlib import Path

import numpy as np
import torch

SERVICE = Path(__file__).resolve().parents[1]
REPO = SERVICE.parents[1] if len(SERVICE.parents) > 1 else SERVICE   # inside the container the service is /app
CATALOG = SERVICE / "data" / "attack" / "catalog-v14.json"
# the TTP bundle (label list, technique -> tactics); in the container the service sets TTP_API_BUNDLE_DIR=/models/ttp-v3
BUNDLE = Path(os.environ.get("TTP_API_BUNDLE_DIR") or REPO / "models" / "ttp-v3")

RELATIONS = ["temporal", "dependency", "subsumption", "tactic_order", "technique_order", "ioc_ttp", "self", "ioc_ioc"]
# [ours, extension E] software nodes (cta.software): "mention" sentence <-> software, "uses" software <-> a technique
# of the report that ATT&CK says the software uses. Kept apart from RELATIONS so a model without software nodes keeps
# exactly the paper's 8 relation types (and the saved models keep loading).
SW_RELATIONS = ["mention", "uses"]
# [ours, extensions V and W] entity nodes with a learned embedding per entity (cta.entities): victims (countries and
# sectors, "targets" sentence <-> victim) and words ("has_word" sentence <-> word). Node kind numbers 4 and 5.
ENTITY_KINDS = {"victim": (4, "targets"), "word": (5, "has_word")}
ENTITY_RELATIONS = [rel for _, rel in ENTITY_KINDS.values()]
# [ours, I1] IoA nodes (cta.ioa): node kind 6; "performs" sentence <-> IoA, "implements" IoA <-> a technique of the
# report that the behaviour implements (ATT&CK), "then" IoA -> next IoA in order of first occurrence (directed).
# Kept apart (relation ids after all others) so every earlier model keeps its relation count and loads unchanged.
IOA_KIND = ("ioa", 6, "performs")
IOA_RELATIONS = ["performs", "implements", "then"]
ALL_ENT_KINDS = {**ENTITY_KINDS, IOA_KIND[0]: IOA_KIND[1:]}
DIRECTED = {"temporal", "then"}
REL_ID = {r: i for i, r in enumerate(RELATIONS + SW_RELATIONS + ENTITY_RELATIONS + IOA_RELATIONS)}
NEAREST_TTPS = 3
# [ours, Track A5] optional stricter IOC-technique link rule (cta.link_rule); "paper" (the default) is unchanged.
# "a5": IOC keys in no_link get no technique link; the others keep their nearest techniques within `window` sentences.
IOC_LINK: dict = {"rule": "paper", "window": 2, "no_link": frozenset()}


def set_ioc_link_rule(rule: str = "paper", window: int = 2, no_link=()) -> None:
    if rule not in ("paper", "a5"):
        raise ValueError(f"unknown IOC link rule {rule!r}")
    IOC_LINK.update(rule=rule, window=int(window), no_link=frozenset(no_link))
NO_TACTIC = 10_000


class Ontology:
    """Label ids, ATT&CK tactic order and technique -> tactics (the same files the CSKG builder uses)."""

    def __init__(self) -> None:
        vocab = json.loads((BUNDLE / "label_vocab.json").read_text(encoding="utf-8"))
        self.labels: list[str] = vocab["tactics"] + vocab["techniques"]
        self.n_tactics = len(vocab["tactics"])
        catalog = json.loads(CATALOG.read_text(encoding="utf-8"))
        self.tactic_order = {t: v["order"] for t, v in catalog["tactics"].items()}
        t2t = json.loads((BUNDLE / "technique_to_tactics.json").read_text(encoding="utf-8"))
        self.tech_tactic_cols = {}
        col = {lab: i for i, lab in enumerate(self.labels)}
        for tech, tacs in t2t.items():
            if tech in col:
                self.tech_tactic_cols[col[tech]] = [col[t] for t in tacs if t in col]
        # text-order tie key of the builder: lowest ATT&CK order among the technique's tactics
        self.tech_key = {c: min((self.tactic_order[self.labels[t]] for t in tacs), default=NO_TACTIC)
                         for c, tacs in self.tech_tactic_cols.items()}


@dataclass
class Record:
    """One report (or a cut / concatenation of reports) before it becomes a graph."""

    S: np.ndarray            # (n, 48)
    hit_i: np.ndarray        # (h,)
    hit_l: np.ndarray        # (h,)
    hit_p: np.ndarray        # (h,)
    hit_T: np.ndarray        # (h, 48)
    ioc_key: list[str]
    ioc_rows: list[np.ndarray]
    ioc_X: np.ndarray        # (c, 768)
    label: int
    report_id: str = ""
    ioc_edges: list[tuple[int, int]] = field(default_factory=list)   # IOCHunter edges, indices into ioc_key
    X_sent: np.ndarray | None = None   # (n, 768) sentence text vectors [ours, extension B]; None = paper input only
    # [ours, extension E] software nodes: rows of the cta.software catalog, and the sentences mentioning each
    sw_idx: list[int] = field(default_factory=list)
    sw_rows: list[np.ndarray] = field(default_factory=list)
    # [ours, extensions V and W] kind -> (entity ids, weights, sentences of each), kinds from ENTITY_KINDS
    ent: dict[str, tuple[list[int], list[float], list[np.ndarray]]] = field(default_factory=dict)

    @property
    def n(self) -> int:
        return len(self.S)


class SoftwareCatalog:
    """[ours, extension E] node vectors and technique columns of the cta.software catalog (loaded once)."""

    _cached: SoftwareCatalog | None = None

    def __init__(self, onto: Ontology | None = None) -> None:
        attack = SERVICE / "data" / "attack"
        cat = json.loads((attack / "software-v14.json").read_text(encoding="utf-8"))["software"]
        self.ids = [s["id"] for s in cat]
        self.X = np.load(attack / "software-v14-vectors.npy").astype(np.float32)
        col = {lab: i for i, lab in enumerate((onto or Ontology()).labels)}
        self.uses = [sorted(col[t] for t in s["uses"] if t in col) for s in cat]

    @classmethod
    def get(cls) -> SoftwareCatalog:
        if cls._cached is None:
            cls._cached = cls()
        return cls._cached


class IoaCatalog:
    """[ours, I1] technique label columns of each IoA behaviour id (cta.ioa.BEHAVIOURS order; artefact ids have none)."""

    _cached: IoaCatalog | None = None

    def __init__(self, onto: Ontology) -> None:
        from cta.ioa import BEHAVIOURS

        col = {lab: i for i, lab in enumerate(onto.labels)}
        self.tech_cols = [[col[t] for t in techs if t in col] for _, techs in BEHAVIOURS.values()]

    @classmethod
    def get(cls, onto: Ontology) -> IoaCatalog:
        if cls._cached is None:
            cls._cached = cls(onto)
        return cls._cached


def load_entities(folder: Path, split: str, report_id: str, n: int) -> tuple[list[int], list[float], list[np.ndarray]]:
    """[ours, extensions V and W] one report's entity nodes from a cta.entities folder."""
    z = np.load(Path(folder) / split / f"{report_id}.npz")
    if int(z["n"]) != n:
        raise ValueError(f"report {report_id}: entities made for {int(z['n'])} sentences, not {n}")
    p = z["ptr"]
    return (z["idx"].astype(np.int64).tolist(), z["w"].astype(np.float32).tolist(),
            [z["rows"][p[k]:p[k + 1]].astype(np.int64) for k in range(len(p) - 1)])


def load_record(path: Path, sent_dir: Path | None = None, sw_dir: Path | None = None,
                ent_dirs: dict[str, Path] | None = None) -> Record:
    """sent_dir [ours, extension B]: a cta.sent_vectors folder; the record then also carries its sentence vectors.
    sw_dir [ours, extension E]: a `cta.software mentions` folder; the record then also carries its software nodes.
    ent_dirs [ours, extensions V and W]: kind ("victim" / "word") -> cta.entities folder."""
    z = np.load(path, allow_pickle=False)
    ptr = z["ioc_ptr"]
    rows = [z["ioc_rows"][ptr[k]:ptr[k + 1]] for k in range(len(ptr) - 1)]
    X_sent = None
    if sent_dir is not None:
        X_sent = np.load(Path(sent_dir) / path.parent.name / f"{path.stem}.npy").astype(np.float32)
        if len(X_sent) != len(z["S"]):
            raise ValueError(f"report {path.stem}: {len(X_sent)} sentence vectors for {len(z['S'])} sentences")
    sw_idx, sw_rows = [], []
    if sw_dir is not None:
        w = np.load(Path(sw_dir) / path.parent.name / f"{path.stem}.npz")
        if int(w["n"]) != len(z["S"]):
            raise ValueError(f"report {path.stem}: software mentions made for {int(w['n'])} sentences, not {len(z['S'])}")
        p = w["sw_ptr"]
        sw_idx = w["sw_idx"].astype(np.int64).tolist()
        sw_rows = [w["sw_rows"][p[k]:p[k + 1]].astype(np.int64) for k in range(len(p) - 1)]
    return Record(S=z["S"], hit_i=z["hit_i"].astype(np.int64), hit_l=z["hit_l"].astype(np.int64), hit_p=z["hit_p"],
                  hit_T=z["hit_T"], ioc_key=[str(x) for x in z["ioc_key"]], ioc_rows=rows,
                  ioc_X=z["ioc_X"].astype(np.float32), label=int(z["label"]), report_id=path.stem,
                  ioc_edges=list(zip(z["ioc_edge_a"].tolist(), z["ioc_edge_b"].tolist(), strict=True))
                  if "ioc_edge_a" in z else [], X_sent=X_sent, sw_idx=sw_idx, sw_rows=sw_rows,
                  ent={k: load_entities(d, path.parent.name, path.stem, len(z["S"])) for k, d in (ent_dirs or {}).items()})


def time_cut(rec: Record, start: float, end: float) -> Record:
    """TimeCut(G, (start, end)): keep the sentences in [start, end) of the timeline (fractions of n), at least one.

    TTP hits and IOC mentions of the removed sentences go with them; an IOC left with no sentence is dropped
    (paper Eq. 8: "All IOCs and TTPs associated with the masked timeline segments are discarded"). The full
    timeline returns the record unchanged, so indicators that are in no sentence stay in the full graph.
    """
    n = rec.n
    lo = min(int(math.floor(start * n + 1e-9)), n - 1)
    hi = max(int(math.ceil(end * n - 1e-9)), lo + 1)
    if lo == 0 and hi >= n:
        return rec
    keep = (rec.hit_i >= lo) & (rec.hit_i < hi)
    keys, rows, idx = [], [], []
    kept_rows = {}
    for k, r in enumerate(rec.ioc_rows):
        r = r[(r >= lo) & (r < hi)] - lo
        if len(r):
            kept_rows[k] = r
    # [ours] a hunted IOC has no sentence: it stays while it is linked (through IOCHunter edges) to a kept IOC
    grow = True
    while grow:
        grow = False
        for a, b in rec.ioc_edges:
            for x, y in ((a, b), (b, a)):
                if x in kept_rows and y not in kept_rows and not len(rec.ioc_rows[y]):
                    kept_rows[y], grow = rec.ioc_rows[y], True
    new_pos = {}
    for k in sorted(kept_rows):
        new_pos[k] = len(keys)
        keys.append(rec.ioc_key[k])
        rows.append(kept_rows[k])
        idx.append(k)
    edges = [(new_pos[a], new_pos[b]) for a, b in rec.ioc_edges if a in new_pos and b in new_pos]
    # [ours, extension E] a software node goes with its sentences, like an IOC (it always has at least one)
    sw = [(s, r[(r >= lo) & (r < hi)] - lo) for s, r in zip(rec.sw_idx, rec.sw_rows, strict=True)]
    sw = [(s, r) for s, r in sw if len(r)]
    # [ours, extensions V and W] entity nodes go with their sentences too
    ent = {}
    for kind, (ids, ws, rws) in rec.ent.items():
        kept = [(e, w, r[(r >= lo) & (r < hi)] - lo) for e, w, r in zip(ids, ws, rws, strict=True)]
        kept = [x for x in kept if len(x[2])]
        ent[kind] = ([e for e, _, _ in kept], [w for _, w, _ in kept], [r for _, _, r in kept])
    return replace(rec, S=rec.S[lo:hi], hit_i=rec.hit_i[keep] - lo, hit_l=rec.hit_l[keep], hit_p=rec.hit_p[keep],
                   hit_T=rec.hit_T[keep], ioc_key=keys, ioc_rows=rows,
                   ioc_X=rec.ioc_X[idx] if idx else rec.ioc_X[:0], ioc_edges=edges,
                   X_sent=None if rec.X_sent is None else rec.X_sent[lo:hi],
                   sw_idx=[s for s, _ in sw], sw_rows=[r for _, r in sw], ent=ent)


def time_concat(first: Record, second: Record, label: int) -> Record:
    """TimeConcat: the second timeline continues after the first. A shared IOC becomes one node (mean vector)."""
    off = first.n
    keys = list(first.ioc_key)
    rows = [r.copy() for r in first.ioc_rows]
    X = list(first.ioc_X)
    count = [1] * len(keys)
    where = {k: i for i, k in enumerate(keys)}
    second_pos = []
    for key, r, x in zip(second.ioc_key, second.ioc_rows, second.ioc_X, strict=True):
        second_pos.append(where.get(key, len(keys)))
        if key in where:
            i = where[key]
            rows[i] = np.union1d(rows[i], r + off)
            X[i] = X[i] + x
            count[i] += 1
        else:
            where[key] = len(keys)
            keys.append(key)
            rows.append(r + off)
            X.append(x)
            count.append(1)
    ioc_X = np.stack([x / c for x, c in zip(X, count, strict=True)]) if X else first.ioc_X[:0]
    # [ours, extension E] software mentioned in both parts becomes one node
    sw = {s: r.copy() for s, r in zip(first.sw_idx, first.sw_rows, strict=True)}
    for s, r in zip(second.sw_idx, second.sw_rows, strict=True):
        sw[s] = np.union1d(sw[s], r + off) if s in sw else r + off
    # [ours, extensions V and W] an entity in both parts becomes one node (its sentences joined, the larger weight)
    ent = {}
    for kind in sorted(set(first.ent) | set(second.ent)):
        acc: dict[int, list] = {}
        for part, shift in ((first, 0), (second, off)):
            ids, ws, rws = part.ent.get(kind, ([], [], []))
            for e, w, r in zip(ids, ws, rws, strict=True):
                if e in acc:
                    acc[e] = [max(acc[e][0], w), np.union1d(acc[e][1], r + shift)]
                else:
                    acc[e] = [w, r + shift]
        ent[kind] = (sorted(acc), [acc[e][0] for e in sorted(acc)], [acc[e][1] for e in sorted(acc)])
    return Record(sw_idx=sorted(sw), sw_rows=[sw[s] for s in sorted(sw)], ent=ent,
                  S=np.concatenate([first.S, second.S]), hit_i=np.concatenate([first.hit_i, second.hit_i + off]),
                  hit_l=np.concatenate([first.hit_l, second.hit_l]),
                  hit_p=np.concatenate([first.hit_p, second.hit_p]),
                  hit_T=np.concatenate([first.hit_T, second.hit_T]), ioc_key=keys, ioc_rows=rows, ioc_X=ioc_X,
                  label=label, report_id=f"{first.report_id}+{second.report_id}",
                  ioc_edges=sorted(set(first.ioc_edges) | {(second_pos[a], second_pos[b]) for a, b in second.ioc_edges}),
                  X_sent=None if first.X_sent is None or second.X_sent is None
                  else np.concatenate([first.X_sent, second.X_sent]))


def negative_sample(rec: Record, other: Record, phi: int) -> Record | None:
    """Paper Eq. 8 with phi in (-100, 100); phi = 0 gives no sample. The result keeps rec's label (it is a
    confusing graph the model must push away from rec's own representation)."""
    if phi > 0:
        return time_concat(time_cut(rec, 0.0, (100 - phi) / 100), time_cut(other, phi / 100, 1.0), rec.label)
    if phi < 0:
        a = abs(phi)
        return time_concat(time_cut(other, 0.0, (100 - a) / 100), time_cut(rec, a / 100, 1.0), rec.label)
    return None


@dataclass
class Graph:
    """Tensors of one CSKG. Node order: n_seq sentences, then TTP nodes, then IOC nodes."""

    x48: torch.Tensor        # (n_seq + n_ttp, 48)
    x_ioc: torch.Tensor      # (n_ioc, 768)
    n_seq: int
    n_ttp: int
    src: torch.Tensor        # (E,) message sender
    dst: torch.Tensor        # (E,) message receiver
    rel: torch.Tensor        # (E,) relation id
    label: int
    ttp_labels: list[int]    # label column of each TTP node
    ioc_keys: list[str]
    x_sent: torch.Tensor | None = None   # (n_seq, 768) sentence text vectors [ours, extension B]
    x_sw: torch.Tensor | None = None     # (n_sw, 768) software node vectors, after the IOC nodes [ours, extension E]
    sw_ids: list[str] = field(default_factory=list)
    # [ours, extensions V and W] kind -> entity ids (n_k,) and weights (n_k,), after the software nodes, kinds in
    # ENTITY_KINDS order
    ent_ids: dict[str, torch.Tensor] = field(default_factory=dict)
    ent_w: dict[str, torch.Tensor] = field(default_factory=dict)

    @property
    def n_ent(self) -> int:
        return sum(len(v) for v in self.ent_ids.values())

    @property
    def n_nodes(self) -> int:
        return self.n_seq + self.n_ttp + len(self.ioc_keys) + len(self.sw_ids) + self.n_ent


def structure(rec: Record, onto: Ontology) -> tuple[list[int], list[tuple[int, int, str]]]:
    """The builder's TTP node list (label columns) and edges as (src, dst, relation) in node numbers."""
    n = rec.n
    order = np.lexsort((rec.hit_l, rec.hit_i))            # builder sorts hits by (sentence, label id)
    hit_i, hit_l, hit_p = rec.hit_i[order], rec.hit_l[order], rec.hit_p[order]
    present = sorted(set(hit_l.tolist()), key=lambda c: (c >= onto.n_tactics, onto.labels[c]))
    node_of = {c: n + k for k, c in enumerate(present)}
    first = {}
    for i, c in zip(hit_i.tolist(), hit_l.tolist(), strict=True):
        first.setdefault(c, i)
    edges: list[tuple[int, int, str]] = [(i, i + 1, "temporal") for i in range(n - 1)]
    edges += [(i, node_of[c], "dependency") for i, c in zip(hit_i.tolist(), hit_l.tolist(), strict=True)]
    tactics = sorted((c for c in present if c < onto.n_tactics),
                     key=lambda c: onto.tactic_order[onto.labels[c]])
    techniques = [c for c in present if c >= onto.n_tactics]
    tset = set(tactics)
    for tech in sorted(techniques, key=lambda c: onto.labels[c]):
        for tac in onto.tech_tactic_cols.get(tech, []):
            if tac in tset:
                edges.append((node_of[tac], node_of[tech], "subsumption"))
    edges += [(node_of[a], node_of[b], "tactic_order") for a, b in zip(tactics, tactics[1:])]
    ordered = sorted(techniques, key=lambda c: (first[c], onto.tech_key.get(c, NO_TACTIC), onto.labels[c]))
    edges += [(node_of[a], node_of[b], "technique_order") for a, b in zip(ordered, ordered[1:])]

    # IOC nodes in id order, dependency edges, and the 3 nearest techniques (sentence distance, then probability)
    base = n + len(present)
    tech_mask = hit_l >= onto.n_tactics
    th_i, th_l, th_p = hit_i[tech_mask], hit_l[tech_mask], hit_p[tech_mask]
    keys_sorted = sorted(range(len(rec.ioc_key)), key=lambda k: rec.ioc_key[k])
    for pos, k in enumerate(keys_sorted):
        rows = rec.ioc_rows[k]
        node = base + pos
        edges += [(int(i), node, "dependency") for i in rows]
        if len(rows) and len(th_i):
            dist = np.abs(th_i[:, None] - rows[None, :]).min(axis=1)
            best: dict[int, tuple[int, float]] = {}
            for d, c, p in zip(dist.tolist(), th_l.tolist(), th_p.tolist(), strict=True):
                cur = best.get(c)
                if cur is None or (d, -p) < (cur[0], -cur[1]):
                    best[c] = (d, p)
            top = sorted(best.items(), key=lambda x: (x[1][0], -x[1][1], onto.labels[x[0]]))[:NEAREST_TTPS]
            if IOC_LINK["rule"] == "a5":
                top = [] if rec.ioc_key[k] in IOC_LINK["no_link"] else [x for x in top if x[1][0] <= IOC_LINK["window"]]
            edges += [(node, node_of[c], "ioc_ttp") for c, _ in top]
    node_of_ioc = {k: base + pos for pos, k in enumerate(keys_sorted)}
    edges += [(node_of_ioc[a], node_of_ioc[b], "ioc_ioc") for a, b in sorted(set(rec.ioc_edges)) if a != b]
    # [ours, extension E] software nodes after the IOC nodes, in catalog order
    if rec.sw_idx:
        uses = SoftwareCatalog.get().uses
        base_sw = base + len(keys_sorted)
        for pos, k in enumerate(sorted(range(len(rec.sw_idx)), key=lambda k: rec.sw_idx[k])):
            node = base_sw + pos
            edges += [(int(i), node, "mention") for i in rec.sw_rows[k]]
            edges += [(node, node_of[c], "uses") for c in uses[rec.sw_idx[k]] if c in node_of]
    # [ours, extensions V and W] entity nodes after the software nodes: kinds in ENTITY_KINDS order, ids ascending
    node = base + len(keys_sorted) + len(rec.sw_idx)
    for kind, (_, rel) in ENTITY_KINDS.items():
        ids, _, rws = rec.ent.get(kind, ([], [], []))
        for k in sorted(range(len(ids)), key=lambda k: ids[k]):
            edges += [(int(i), node, rel) for i in rws[k]]
            node += 1
    # [ours, I1] IoA nodes last, ids ascending
    if IOA_KIND[0] in rec.ent:
        ids, _, rws = rec.ent[IOA_KIND[0]]
        tech = IoaCatalog.get(onto).tech_cols
        first = []
        for k in sorted(range(len(ids)), key=lambda k: ids[k]):
            edges += [(int(i), node, "performs") for i in rws[k]]
            if ids[k] < len(tech):
                edges += [(node, node_of[c], "implements") for c in tech[ids[k]] if c in node_of]
            first.append((int(rws[k].min()), ids[k], node))
            node += 1
        chain = [nd for _, _, nd in sorted(first)]
        edges += [(a, b, "then") for a, b in zip(chain, chain[1:])]
    return present, edges


def build(rec: Record, onto: Ontology, self_loops: bool = True) -> Graph:
    present, edges = structure(rec, onto)
    n = rec.n
    ttp_x = np.zeros((len(present), rec.S.shape[1]), np.float32)
    for k, c in enumerate(present):
        ttp_x[k] = rec.hit_T[rec.hit_l == c].mean(axis=0)   # builder rule: mean over accepted sentences
    keys_sorted = sorted(range(len(rec.ioc_key)), key=lambda k: rec.ioc_key[k])
    src, dst, rel = [], [], []
    for a, b, r in edges:
        src.append(a)
        dst.append(b)
        rel.append(REL_ID[r])
        if r not in DIRECTED:
            src.append(b)
            dst.append(a)
            rel.append(REL_ID[r])
    sw_sorted = sorted(rec.sw_idx)
    ent_ids, ent_w = {}, {}
    for kind in ALL_ENT_KINDS:
        if kind in rec.ent:
            ids, ws, _ = rec.ent[kind]
            order = sorted(range(len(ids)), key=lambda k: ids[k])
            w = np.array([ws[k] for k in order], np.float32)
            ent_ids[kind] = torch.tensor([ids[k] for k in order], dtype=torch.long)
            ent_w[kind] = torch.from_numpy(w / w.max() if len(w) and w.max() > 0 else w)   # top entity of a report = 1
    total = n + len(present) + len(keys_sorted) + len(sw_sorted) + sum(len(v) for v in ent_ids.values())
    if self_loops:
        src += range(total)
        dst += range(total)
        rel += [REL_ID["self"]] * total
    return Graph(x48=torch.from_numpy(np.concatenate([rec.S, ttp_x]).astype(np.float32)),
                 x_ioc=torch.from_numpy(rec.ioc_X[keys_sorted].astype(np.float32)) if keys_sorted
                 else torch.zeros((0, rec.ioc_X.shape[1] if rec.ioc_X.ndim == 2 else 768)),
                 n_seq=n, n_ttp=len(present), src=torch.tensor(src, dtype=torch.long),
                 dst=torch.tensor(dst, dtype=torch.long), rel=torch.tensor(rel, dtype=torch.long),
                 label=rec.label, ttp_labels=present, ioc_keys=[rec.ioc_key[k] for k in keys_sorted],
                 x_sent=None if rec.X_sent is None else torch.from_numpy(rec.X_sent.astype(np.float32)),
                 x_sw=torch.from_numpy(SoftwareCatalog.get().X[sw_sorted]) if sw_sorted else None,
                 sw_ids=[SoftwareCatalog.get().ids[s] for s in sw_sorted], ent_ids=ent_ids, ent_w=ent_w)


@dataclass
class Batch:
    """Several graphs as one big disconnected graph, plus a padded (B, T, 48) view of their timelines."""

    x48: torch.Tensor
    x_ioc: torch.Tensor
    kind: torch.Tensor       # (N,) 0 = timeline, 1 = TTP, 2 = IOC, 3 = software [ours, extension E]
    src: torch.Tensor
    dst: torch.Tensor
    rel: torch.Tensor
    seq_index: torch.Tensor  # (B, T) node number of each timeline position (padding -> 0)
    seq_mask: torch.Tensor   # (B, T) True on real positions
    labels: torch.Tensor     # (B,)
    graphs: list[Graph]
    x_sent: torch.Tensor | None = None   # (sum n_seq, 768), timeline nodes in node order [ours, extension B]
    x_sw: torch.Tensor | None = None     # (sum n_sw, 768), software nodes in node order [ours, extension E]
    # [ours, extensions V and W] kind -> ids / weights of that kind's nodes, in node order (kind codes ENTITY_KINDS)
    ent_ids: dict[str, torch.Tensor] = field(default_factory=dict)
    ent_w: dict[str, torch.Tensor] = field(default_factory=dict)
    node_graph: torch.Tensor | None = None   # (N,) which graph of the batch each node belongs to

    def to(self, device) -> Batch:
        def move(v):
            if isinstance(v, torch.Tensor):
                return v.to(device)
            if isinstance(v, dict):
                return {k: x.to(device) for k, x in v.items()}
            return v
        return Batch(**{k: move(v) for k, v in self.__dict__.items()})


def collate(graphs: list[Graph]) -> Batch:
    """Node layout of the batch: for each graph, its timeline+TTP nodes, its IOC nodes, then its software nodes
    [ours, extension E; none without it], graph after graph."""
    xs, xi, xw, kinds, src, dst, rel, seq_rows = [], [], [], [], [], [], [], []
    e_ids: dict[str, list[torch.Tensor]] = {}
    e_w: dict[str, list[torch.Tensor]] = {}
    owner: list[torch.Tensor] = []
    offset = 0
    for g in graphs:
        n48 = g.n_seq + g.n_ttp
        xs.append(g.x48)
        xi.append(g.x_ioc)
        if g.sw_ids:
            xw.append(g.x_sw)
        parts = [torch.zeros(g.n_seq, dtype=torch.long), torch.ones(g.n_ttp, dtype=torch.long),
                 torch.full((len(g.ioc_keys),), 2, dtype=torch.long), torch.full((len(g.sw_ids),), 3, dtype=torch.long)]
        for kind, (code, _) in ALL_ENT_KINDS.items():
            if kind in g.ent_ids:
                parts.append(torch.full((len(g.ent_ids[kind]),), code, dtype=torch.long))
                e_ids.setdefault(kind, []).append(g.ent_ids[kind])
                e_w.setdefault(kind, []).append(g.ent_w[kind])
        kinds.append(torch.cat(parts))
        owner.append(torch.full((len(kinds[-1]),), len(owner), dtype=torch.long))
        src.append(g.src + offset)
        dst.append(g.dst + offset)
        rel.append(g.rel)
        seq_rows.append(torch.arange(g.n_seq) + offset)
        offset += n48 + len(g.ioc_keys) + len(g.sw_ids) + g.n_ent
    T = max(len(r) for r in seq_rows)
    seq_index = torch.zeros(len(graphs), T, dtype=torch.long)
    seq_mask = torch.zeros(len(graphs), T, dtype=torch.bool)
    for b, r in enumerate(seq_rows):
        seq_index[b, :len(r)] = r
        seq_mask[b, :len(r)] = True
    has_sent = [g.x_sent is not None for g in graphs]
    if any(has_sent) and not all(has_sent):
        raise ValueError("a batch mixes graphs with and without sentence vectors")
    return Batch(x48=torch.cat(xs), x_ioc=torch.cat(xi), kind=torch.cat(kinds), src=torch.cat(src),
                 dst=torch.cat(dst), rel=torch.cat(rel), seq_index=seq_index, seq_mask=seq_mask,
                 labels=torch.tensor([g.label for g in graphs]), graphs=graphs,
                 x_sent=torch.cat([g.x_sent for g in graphs]) if all(has_sent) else None,
                 x_sw=torch.cat(xw) if xw else None,
                 ent_ids={k: torch.cat(v) for k, v in e_ids.items()}, ent_w={k: torch.cat(v) for k, v in e_w.items()},
                 node_graph=torch.cat(owner))
