"""Attribution for one CSKG as the website builds it (the hub's contracts.CSKG JSON), with explanations.

The hub already has the whole graph (nodes, edges, vectors); graph_from_cskg turns it into the same tensors that
cta.graph.build makes from a D2 record, so the website's report is scored exactly like a D2 test report.

Explanations, paper Eq. 21-23:
  D(s, A)          = sigmoid(MLP_A(V_s))                         how strongly sentence s points at actor A
  alpha(x, s)      = max over the GAT layers of the attention s pays to node x (x a TTP or IOC)  [heads: mean, ours]
  D(x, A)          = alpha(x, s) * D(s, A)                       x's contribution; over several s: the largest [ours]

Fusion bundle [ours, extension D; cta.export_fusion]: when the folder also holds word_model.npz, word_vocab.json and
fusion.json, and the request carries the report's sentences, the ranking is
  (1 - w) * graph / sum(graph) + w * softmax(word scores / T)
and the answer also lists the graph model's and the word model's own top groups ("components"). The explanation is
still the graph model's (Eq. 21-23) for the fused top group. Without sentences the graph model alone answers.
"""
from __future__ import annotations

import json
from dataclasses import dataclass
from pathlib import Path

import numpy as np
import torch

from cta.graph import DIRECTED, REL_ID, Graph, collate
from cta.model import ThreatMambaCTA


def graph_from_cskg(cskg: dict, label: int = 0) -> tuple[Graph, list[str]]:
    """contracts.CSKG (dict) -> Graph. Every timeline and TTP node needs its 48-number vector, every IOC its 768."""
    nodes, vectors = cskg["nodes"], cskg.get("vectors") or {}
    seq = sorted((n for n in nodes if n["type"] == "SEQ"), key=lambda n: int(n["attrs"]["sentence_index"]))
    ttp = [n for n in nodes if n["type"] == "TTP"]
    ioc = sorted((n for n in nodes if n["type"] == "IOC"), key=lambda n: n["id"])
    order = [n["id"] for n in seq + ttp + ioc]
    pos = {x: i for i, x in enumerate(order)}
    missing = [x for x in order if x not in vectors]
    if missing:
        raise ValueError(f"{len(missing)} nodes have no vector (e.g. {missing[0]}): the CSKG was built without models")
    small = [vectors[n["id"]] for n in seq + ttp]
    src, dst, rel = [], [], []
    for e in cskg["edges"]:
        if e["rel"] not in REL_ID or e["src"] not in pos or e["dst"] not in pos:
            continue
        a, b, r = pos[e["src"]], pos[e["dst"]], REL_ID[e["rel"]]
        src.append(a), dst.append(b), rel.append(r)
        if e["rel"] not in DIRECTED:
            src.append(b), dst.append(a), rel.append(r)
    total = len(order)
    src += range(total)
    dst += range(total)
    rel += [REL_ID["self"]] * total
    return Graph(x48=torch.tensor(small, dtype=torch.float32),
                 x_ioc=torch.tensor([vectors[n["id"]] for n in ioc], dtype=torch.float32) if ioc
                 else torch.zeros((0, 768)),
                 n_seq=len(seq), n_ttp=len(ttp), src=torch.tensor(src, dtype=torch.long),
                 dst=torch.tensor(dst, dtype=torch.long), rel=torch.tensor(rel, dtype=torch.long), label=label,
                 ttp_labels=[], ioc_keys=[n["id"] for n in ioc]), order


@dataclass
class Attributor:
    model: ThreatMambaCTA
    groups: list[str]
    info: dict
    device: torch.device
    word: object | None = None       # cta.word_model.WordModel of a fusion bundle
    fusion: dict | None = None       # {"T", "w_text", ...} of a fusion bundle

    @classmethod
    def load(cls, folder: Path, device: str = "cpu", sentence_encoder: str | None = None) -> Attributor | PoolAttributor:
        folder = Path(folder)
        if (folder / "pool.json").exists():                       # [ours] graph-model opinion pool (cta.export_pool)
            return PoolAttributor.load(folder, device, sentence_encoder)
        config = json.loads((folder / "config.json").read_text(encoding="utf-8"))
        groups = [g["group"] for g in sorted(json.loads((folder / "groups.json").read_text(encoding="utf-8")),
                                            key=lambda g: g["label"])]
        dev = torch.device(device if device != "cuda" or torch.cuda.is_available() else "cpu")
        model = ThreatMambaCTA(config["n_actors"], use_mamba=config["use_mamba"], score=config["score"],
                               mlp_hidden=config.get("mlp_hidden", 48))
        model.load_state_dict(torch.load(folder / "model.pt", map_location=dev))
        word = fusion = None
        if (folder / "fusion.json").exists():
            from cta.word_model import WordModel

            word = WordModel.load(folder)
            fusion = json.loads((folder / "fusion.json").read_text(encoding="utf-8"))
        return cls(model.to(dev).eval(), groups, config, dev, word, fusion)

    @torch.no_grad()
    def attribute(self, cskg: dict, top: int = 5, explain: int = 8, sentences: list[str] | None = None) -> dict:
        g, order = graph_from_cskg(cskg)
        b = collate([g]).to(self.device)
        logits, _, vs, alphas = self.model(b)
        graph_prob = torch.sigmoid(logits)[0]
        prob, components = graph_prob, None
        if self.word is not None and sentences:
            from cta.word_model import softmax

            T, w = float(self.fusion["T"]), float(self.fusion["w_text"])
            gp = graph_prob.double().cpu().numpy()
            word_prob = softmax(self.word.scores(" ".join(sentences)), T)
            fused = (1 - w) * gp / max(gp.sum(), 1e-12) + w * word_prob
            prob = torch.from_numpy(fused)
            components = {"w_text": w, "T": T,
                          "graph": self._top(gp, top), "text": self._top(word_prob, top)}
        ranked = torch.argsort(prob, descending=True)
        best = int(ranked[0])
        d_state = self.model.state_scores(vs[0, : g.n_seq])[:, best]               # Eq. 21, (n_seq,)
        att = torch.stack([a.mean(-1) for a in alphas]).max(0).values              # Eq. 22, per edge
        contrib: dict[int, tuple[float, int]] = {}
        for e in range(len(b.src)):
            s, x = int(b.dst[e]), int(b.src[e])
            if s < g.n_seq <= x and int(b.rel[e]) == REL_ID["dependency"]:
                value = float(att[e] * d_state[s])                                  # Eq. 23
                if value > contrib.get(x, (-1.0, 0))[0]:
                    contrib[x] = (value, s)
        nodes = sorted(contrib.items(), key=lambda kv: -kv[1][0])[:explain]
        top_sentences = torch.argsort(d_state, descending=True)[:explain].tolist()
        answer = {
            "ranked": [{"actor": self.groups[int(i)], "score": round(float(prob[i]), 4)} for i in ranked[:top]],
            "model": self.info.get("name", "threatmamba-cta"),
            "explanation": {
                "actor": self.groups[best],
                "nodes": [{"id": order[x], "contribution": round(v, 4), "sentence_index": s} for x, (v, s) in nodes],
                "sentences": [{"sentence_index": int(s), "score": round(float(d_state[s]), 4)} for s in top_sentences],
            },
        }
        if components is not None:
            answer["components"] = components
        return answer

    def _top(self, p: np.ndarray, top: int) -> list[dict]:
        return [{"actor": self.groups[int(i)], "score": round(float(p[i]), 4)} for i in np.argsort(-p)[:top]]


# ----------------------------------------------------------------------------------------------------------------
# [ours] Graph-model opinion pool bundle (cta.export_pool, models/cta-v3-graphpool)
#
# Five CTA models with the extension inputs (B sentence vectors, E software, V victims, W words; cta.live_nodes builds
# them from the report's sentences exactly as the training data was built). Each scores the hub's CSKG plus its own
# extension nodes; the pool is the average of their normalised probabilities (linear opinion pool, paper ref [17]),
# then mixed with the word classifier as in the fusion bundle: (1 - w) * pool + w * softmax(word scores / T).
# Explanation: Eq. 21-23 averaged over the members, over the sentence -> node relations "dependency", "mention",
# "targets", "has_word"; the answer lists only the paper's nodes (TTP and IOC), never software, victim or word nodes.

EXPLAIN_RELS = ("dependency", "mention", "targets", "has_word")
EXTENSION_PREFIXES = ("SW:", "VICTIM:", "WORD:")


def extend_graph(g: Graph, order: list[str], onto, x_sent=None, sw=None, ent=None,
                 names: dict | None = None) -> tuple[Graph, list[str]]:
    """g (graph_from_cskg) + the extension inputs, in the node order and with the edges of cta.graph.build:
    software nodes after the IOC nodes (catalog order), then victim nodes, then word nodes (ids ascending)."""
    from dataclasses import replace

    from cta.graph import ENTITY_KINDS, SoftwareCatalog

    names = names or {}
    n0 = g.n_nodes
    col = {lab: i for i, lab in enumerate(onto.labels)}
    node_of = {col[order[g.n_seq + k]]: g.n_seq + k for k in range(g.n_ttp) if order[g.n_seq + k] in col}
    ids, edges, node = list(order), [], n0
    x_sw, sw_ids = None, []
    if sw is not None and sw[0]:
        cat = SoftwareCatalog.get()
        for s, rows in zip(*sw, strict=True):
            edges += [(int(i), node, "mention") for i in rows]
            edges += [(node, node_of[c], "uses") for c in cat.uses[s] if c in node_of]
            sw_ids.append(cat.ids[s])
            ids.append(f"SW:{cat.ids[s]}:{names.get('software', {}).get(s, '')}")
            node += 1
        x_sw = torch.from_numpy(cat.X[list(sw[0])])
    ent_ids, ent_w = {}, {}
    for kind, (_, rel) in ENTITY_KINDS.items():
        if not ent or kind not in ent:
            continue
        e, w, rows = ent[kind]
        order_k = sorted(range(len(e)), key=lambda k: e[k])
        for k in order_k:
            edges += [(int(i), node, rel) for i in rows[k]]
            ids.append(f"{kind.upper()}:{names.get(kind, {}).get(e[k], e[k])}")
            node += 1
        wv = np.array([w[k] for k in order_k], np.float32)
        ent_ids[kind] = torch.tensor([e[k] for k in order_k], dtype=torch.long)
        ent_w[kind] = torch.from_numpy(wv / wv.max() if len(wv) and wv.max() > 0 else wv)
    src, dst, rel = [], [], []
    for a, b, r in edges:                                         # all extension relations are undirected
        src += [a, b]
        dst += [b, a]
        rel += [REL_ID[r], REL_ID[r]]
    src += range(n0, node)
    dst += range(n0, node)
    rel += [REL_ID["self"]] * (node - n0)

    def t(v):
        return torch.tensor(v, dtype=torch.long)

    return replace(g, src=torch.cat([g.src, t(src)]), dst=torch.cat([g.dst, t(dst)]), rel=torch.cat([g.rel, t(rel)]),
                   x_sw=x_sw, sw_ids=sw_ids, ent_ids=ent_ids, ent_w=ent_w,
                   x_sent=None if x_sent is None else torch.from_numpy(np.asarray(x_sent, np.float32))), ids


@dataclass
class PoolAttributor:
    members: list[tuple[str, ThreatMambaCTA, dict]]
    groups: list[str]
    info: dict
    device: torch.device
    word: object
    live: object
    onto: object

    @classmethod
    def load(cls, folder: Path, device: str = "cpu", sentence_encoder: str | None = None) -> PoolAttributor:
        from cta.graph import Ontology
        from cta.live_nodes import LiveNodes
        from cta.word_model import WordModel

        folder = Path(folder)
        info = json.loads((folder / "pool.json").read_text(encoding="utf-8"))
        groups = [g["group"] for g in sorted(json.loads((folder / "groups.json").read_text(encoding="utf-8")),
                                            key=lambda g: g["label"])]
        dev = torch.device(device if device != "cuda" or torch.cuda.is_available() else "cpu")
        members = []
        for m in info["members"]:
            d = folder / "members" / m["name"]
            cfg = json.loads((d / "config.json").read_text(encoding="utf-8"))
            model = ThreatMambaCTA(cfg["n_actors"], use_mamba=cfg["use_mamba"], score=cfg["score"],
                                   mlp_hidden=cfg.get("mlp_hidden", 48), use_sent=cfg.get("use_sent", False),
                                   use_sw=cfg.get("use_sw", False), n_victims=cfg.get("n_victims", 0),
                                   n_words=cfg.get("n_words", 0), view_fusion=cfg.get("view_fusion", False),
                                   bag_view=cfg.get("bag_view", False))
            model.load_state_dict(torch.load(d / "model.pt", map_location=dev))
            members.append((m["name"], model.to(dev).eval(), cfg))
        live = LiveNodes(folder, sentence_encoder, "cuda" if dev.type == "cuda" else "cpu")
        name = f"threatmamba-cta graph pool of {len(members)} + word classifier (fusion, w_text={info['w_text']}) [ours]"
        return cls(members, groups, {"name": name, **info}, dev, WordModel.load(folder), live, Ontology())

    def member_graphs(self, cskg: dict, sentences: list[str]):
        """(name, model, graph, node ids) for every member, and what the extension nodes found."""
        g0, order = graph_from_cskg(cskg)
        if not sentences or len(sentences) != g0.n_seq:
            raise ValueError(f"the graph-pool model needs the report's {g0.n_seq} timeline sentences "
                             f"(got {len(sentences or [])})")

        def need(key):
            return any(c.get(key) for _, _, c in self.members)

        sw = self.live.software(sentences) if need("use_sw") else ([], [])
        vic = self.live.victims(sentences) if need("n_victims") else ([], [], [])
        words = self.live.word_nodes(sentences) if need("n_words") else ([], [], [])
        xs = self.live.sentence_vectors(sentences) if need("use_sent") else None
        names = {"software": {k: self.live.catalog[k]["name"] for k in sw[0]},
                 "victim": {k: self.live.victim_names[k] for k in vic[0]},
                 "word": {k: self.live.words[k] for k in words[0]}}
        out = []
        for name, model, cfg in self.members:
            ent = {}
            if cfg.get("n_victims"):
                ent["victim"] = vic
            if cfg.get("n_words"):
                ent["word"] = words
            g, ids = extend_graph(g0, order, self.onto, x_sent=xs if cfg.get("use_sent") else None,
                                  sw=sw if cfg.get("use_sw") else None, ent=ent or None, names=names)
            out.append((name, model, g, ids))
        return out, self.live.describe(sw, vic, words)

    @torch.no_grad()
    def graph_probabilities(self, cskg: dict, sentences: list[str]) -> np.ndarray:
        """(25,) the pool's average normalised probability (what cta.pool_eval averages)."""
        graphs, _ = self.member_graphs(cskg, sentences)
        ps = []
        for _, model, g, _ in graphs:
            p = torch.sigmoid(model(collate([g]).to(self.device))[0])[0].double().cpu().numpy()
            ps.append(p / max(p.sum(), 1e-12))
        return np.mean(ps, axis=0)

    def _pick(self, p: np.ndarray, top: int) -> list[dict]:
        return [{"actor": self.groups[int(i)], "score": round(float(p[i]), 4)} for i in np.argsort(-p)[:top]]

    @torch.no_grad()
    def attribute(self, cskg: dict, top: int = 5, explain: int = 8, sentences: list[str] | None = None) -> dict:
        from cta.word_model import softmax

        graphs, found = self.member_graphs(cskg, sentences or [])
        ps, runs = [], []
        for name, model, g, ids in graphs:
            b = collate([g]).to(self.device)
            logits, _, vs, alphas = model(b)
            p = torch.sigmoid(logits)[0].double().cpu().numpy()
            ps.append(p / max(p.sum(), 1e-12))
            runs.append((name, model, g, ids, b, vs, alphas))
        pool = np.mean(ps, axis=0)
        T, w = float(self.info["T"]), float(self.info["w_text"])
        word_prob = softmax(self.word.scores(" ".join(sentences)), T)
        prob = (1 - w) * pool + w * word_prob
        ranked = np.argsort(-prob)
        best = int(ranked[0])
        # Eq. 21-23, averaged over the members
        n_seq = graphs[0][2].n_seq
        d_state = np.zeros(n_seq)
        contrib: dict[str, list] = {}
        rels = [REL_ID[r] for r in EXPLAIN_RELS]
        for _, model, g, ids, b, vs, alphas in runs:
            d = model.state_scores(vs[0, :n_seq])[:, best].cpu().numpy()
            d_state += d / len(runs)
            att = torch.stack([a.mean(-1) for a in alphas]).max(0).values.cpu().numpy()
            src, dst, rel = b.src.cpu().numpy(), b.dst.cpu().numpy(), b.rel.cpu().numpy()
            best_of: dict[str, tuple[float, int]] = {}
            for e in np.nonzero((dst < n_seq) & (src >= n_seq) & np.isin(rel, rels))[0]:
                s, x = int(dst[e]), int(src[e])
                v = float(att[e] * d[s])
                if v > best_of.get(ids[x], (-1.0, 0))[0]:
                    best_of[ids[x]] = (v, s)
            for node_id, (v, s) in best_of.items():
                acc = contrib.setdefault(node_id, [0.0, s, -1.0])
                acc[0] += v / len(runs)
                if v > acc[2]:
                    acc[1], acc[2] = s, v
        # the explanation names the paper's own nodes (techniques, tactics, IOCs) only, as in paper III-B Eq. 21-23
        paper_nodes = {k: v for k, v in contrib.items() if not k.startswith(EXTENSION_PREFIXES)}
        nodes = sorted(paper_nodes.items(), key=lambda kv: -kv[1][0])[:explain]
        top_sentences = np.argsort(-d_state)[:explain].tolist()
        return {
            "ranked": [{"actor": self.groups[int(i)], "score": round(float(prob[i]), 4)} for i in ranked[:top]],
            "model": self.info["name"],
            "explanation": {
                "actor": self.groups[best],
                "nodes": [{"id": k, "contribution": round(v[0], 4), "sentence_index": v[1]} for k, v in nodes],
                "sentences": [{"sentence_index": int(s), "score": round(float(d_state[s]), 4)} for s in top_sentences],
            },
            "components": {
                "w_text": w, "T": T, "graph": self._pick(pool, top), "text": self._pick(word_prob, top),
                "graph_kind": "pool",
                "members": [{"name": r[0], "top": self._pick(p, 1)[0]} for r, p in zip(runs, ps, strict=True)],
                "entities": found,
            },
        }
