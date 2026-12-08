"""The ThreatMAMBA CTA classifier, paper section III-B2, Eq. 9-17 (explanations Eq. 21-23).

  Eq. 9    V_GAT^0 = Linear_IOC(C) U Linear_TTP(T) U Linear_Time(S)          (three input maps into 48 numbers)
  Eq. 10   alpha_jk = softmax over neighbours k of node j of  act(a_RT(j,k) . [W h_j || W h_k])
           one attention vector a per relation type and layer, 4 heads            (Table V: GAT dim 48, head 4)
  Eq. 11   V_GAT^l_j = LayerNorm(tanh(sum_k alpha_jk W h_k))
  Eq. 12   V_MAMBA^0 = Linear_Time(S)
  Eq. 13   V_SSM^l = SSM(sigmoid(Conv1D(Linear([V_MAMBA^l-1 || V_GAT^l of the timeline nodes]))))
  Eq. 14   V_MAMBA^l = V_SSM^l + Linear_Res(V_MAMBA^l-1)
  Eq. 15   V_s = [V_GAT^N_s || V_MAMBA^N_s]           for every timeline node s
  Eq. 16   V_G = [AvgPool(V_s) || MaxPool(V_s)]
  Eq. 17   Y_A = sigmoid(MLP_A(V_G))                  (the sigmoid is applied in the loss / at prediction)

The SSM is the same S6 block as the TTP model (ttp_extraction.mamba.s6), state size 4 (Table V: SSM head 4).
Our readings where the paper is silent are marked [ours] and listed in the report.
"""
from __future__ import annotations

import torch
import torch.nn.functional as F
from torch import nn

from cta.graph import ALL_ENT_KINDS, ENTITY_RELATIONS, IOA_KIND, IOA_RELATIONS, RELATIONS, SW_RELATIONS, Batch
from ttp_extraction.mamba.s6 import S6, causal_conv


def scatter_softmax(e: torch.Tensor, index: torch.Tensor, n: int) -> torch.Tensor:
    """Softmax of e (E, H) over the edges that share a receiver (index)."""
    idx = index.unsqueeze(-1).expand_as(e)
    peak = e.new_full((n, e.shape[1]), float("-inf")).scatter_reduce(0, idx, e, "amax", include_self=True)
    w = torch.exp(e - peak[index])
    total = e.new_zeros((n, e.shape[1])).index_add(0, index, w)
    return w / total[index].clamp_min(1e-16)


class RelationGAT(nn.Module):
    """One GAT layer with a separate attention vector for each relation type (Eq. 10-11)."""

    def __init__(self, dim: int = 48, heads: int = 4, n_rel: int = len(RELATIONS), dropout: float = 0.1,
                 score: str = "sigmoid"):
        super().__init__()
        assert dim % heads == 0
        self.heads, self.dh = heads, dim // heads
        self.W = nn.Linear(dim, dim, bias=False)
        self.a = nn.Parameter(torch.empty(n_rel, heads, 2 * self.dh))
        nn.init.xavier_uniform_(self.a)
        self.norm = nn.LayerNorm(dim)
        self.drop = nn.Dropout(dropout)
        # Eq. 10: EdgeScore = exp(sigma(a . [AW || BW])), sigma = sigmoid as everywhere in the paper [Paper].
        # "leaky_relu" (the cited GAT [31]) is kept only so the earlier models can still be loaded.
        self.score = score

    def forward(self, h: torch.Tensor, src: torch.Tensor, dst: torch.Tensor, rel: torch.Tensor):
        n = h.shape[0]
        z = self.W(h).view(n, self.heads, self.dh)
        e = (torch.cat([z[dst], z[src]], dim=-1) * self.a[rel]).sum(-1)          # (E, H): receiver j, neighbour k
        e = F.leaky_relu(e, 0.2) if self.score == "leaky_relu" else torch.sigmoid(e)
        alpha = scatter_softmax(e, dst, n)
        msg = self.drop(alpha).unsqueeze(-1) * z[src]
        out = z.new_zeros(n, self.heads, self.dh).index_add(0, dst, msg).reshape(n, -1)
        return self.norm(torch.tanh(out)), alpha


class CTAMambaLayer(nn.Module):
    """Eq. 13-14: SSM(sigmoid(Conv1D(Linear([V_MAMBA^l-1 || V_GAT^l])))) + Linear_Res(V_MAMBA^l-1)."""

    def __init__(self, dim: int = 48, d_state: int = 4, kernel_size: int = 4, dropout: float = 0.1):
        super().__init__()
        self.linear = nn.Linear(2 * dim, dim)
        self.conv = nn.Conv1d(dim, dim, kernel_size, groups=dim, padding=kernel_size - 1)  # [ours: depthwise, k=4]
        self.ssm = S6(dim, d_state)
        self.residual = nn.Linear(dim, dim)
        self.drop = nn.Dropout(dropout)

    def forward(self, v_prev: torch.Tensor, v_gat: torch.Tensor) -> torch.Tensor:
        z = causal_conv(self.conv, self.linear(torch.cat([v_prev, v_gat], dim=-1)))
        return self.drop(self.ssm(torch.sigmoid(z))) + self.residual(v_prev)


class ThreatMambaCTA(nn.Module):
    def __init__(self, n_actors: int = 25, dim: int = 48, ioc_dim: int = 768, heads: int = 4, layers: int = 3,
                 d_state: int = 4, dropout: float = 0.1, use_mamba: bool = True, score: str = "sigmoid",
                 mlp_hidden: int = 48, use_sent: bool = False, sent_dim: int = 768, use_sw: bool = False,
                 n_victims: int = 0, n_words: int = 0, ent_dropout: float = 0.1, view_fusion: bool = False,
                 bag_view: bool = False, n_ioa: int = 0):
        super().__init__()
        self.use_mamba = use_mamba
        self.lin_time, self.lin_ttp, self.lin_ioc = nn.Linear(dim, dim), nn.Linear(dim, dim), nn.Linear(ioc_dim, dim)
        # [ours, extension E] software nodes: their own input map (as Eq. 9 gives each node type one) and the two
        # relation types "mention" and "uses" (each its own attention vector, Eq. 10). Off by default: then the
        # model has exactly the paper's node types and 8 relation types, and saved models load unchanged.
        self.use_sw = use_sw
        if use_sw:
            self.lin_sw = nn.Linear(ioc_dim, dim)
        # [ours, extensions V and W] victim and word nodes: one learned 48-number embedding per entity (Eq. 9's input
        # map for an id-only node type), times the node's weight (word: its TF-IDF in the report, the report's top
        # word = 1; victim: 1). ent_dropout: in training each such node's input is zeroed with this probability.
        self.ent_emb = nn.ModuleDict()
        if n_victims:
            self.ent_emb["victim"] = nn.Embedding(n_victims, dim)
        if n_words:
            self.ent_emb["word"] = nn.Embedding(n_words, dim)
        # [ours, I1] IoA nodes (cta.ioa): one learned embedding per behaviour / artefact, like the victim nodes
        if n_ioa:
            self.ent_emb[IOA_KIND[0]] = nn.Embedding(n_ioa, dim)
        self.ent_dropout = ent_dropout
        # relation types: the paper's 8; + "mention", "uses" with software; + "targets", "has_word" with V or W
        # (fixed ids, so the saved paper (8) and extension E (10) models keep their sizes)
        n_rel = len(RELATIONS) + (len(SW_RELATIONS) if use_sw or len(self.ent_emb) else 0) \
            + (len(ENTITY_RELATIONS) if len(self.ent_emb) else 0) \
            + (len(IOA_RELATIONS) if n_ioa else 0)       # [ours, I1] performs, implements, then
        # [ours, extension B] the sentence's own SecureBERT vector is added to its timeline node's input (GAT, Eq. 9)
        # and to the MAMBA branch's input (Eq. 12). Off by default: the paper's model reads only the Eq. 6 mix.
        self.use_sent = use_sent
        if use_sent:
            self.lin_sent = nn.Linear(sent_dim, dim)
            self.drop_sent = nn.Dropout(dropout)
            if use_mamba:
                self.mamba_sent = nn.Linear(sent_dim, dim)
        self.gat = nn.ModuleList(RelationGAT(dim, heads, n_rel, dropout, score) for _ in range(layers))
        if use_mamba:
            self.mamba_in = nn.Linear(dim, dim)                                     # Eq. 12
            self.mamba = nn.ModuleList(CTAMambaLayer(dim, d_state, dropout=dropout) for _ in range(layers))
        state = 2 * dim if use_mamba else dim
        self.state_dim = state
        # Eq. 17 MLP_A [ours: the paper only says "a MLP layer"; one hidden layer (size tuned, default 48) with
        # ReLU and dropout, because a single linear layer cannot combine features and a deep one overfits 2k reports]
        self.mlp = nn.Sequential(nn.Linear(2 * state, mlp_hidden), nn.ReLU(), nn.Dropout(dropout),
                                 nn.Linear(mlp_hidden, n_actors))
        # [ours, after APT-MMF [8]] attention fusion of views: the timeline view V_G (Eq. 16) and, per entity kind, the
        # average || maximum of that kind's final GAT states, mapped to V_G's size; view weights = softmax over the
        # views of q . tanh(W v) (attention over modalities, as APT-MMF fuses its feature views). A graph without nodes
        # of a kind leaves that view out. Off by default (then V_G goes straight to MLP_A, Eq. 17).
        self.view_fusion = view_fusion and len(self.ent_emb) > 0
        if self.view_fusion:
            self.view_proj = nn.ModuleDict({k: nn.Linear(2 * dim, 2 * state) for k in self.ent_emb})
            self.view_att = nn.Linear(2 * state, 64)
            self.view_q = nn.Linear(64, 1, bias=False)
        # [ours, after APT-MMF [8]: text features fused with graph features] bag view: per entity kind, the weighted
        # average of the nodes' INPUT embeddings (before the GAT), i.e. the report's TF-IDF-weighted bag of words /
        # victims, as one more view of the fusion. Needs view_fusion. It is a text classifier inside the graph model.
        self.bag_view = bag_view and self.view_fusion
        if self.bag_view:
            self.bag_proj = nn.ModuleDict({k: nn.Linear(dim, 2 * state) for k in self.ent_emb})
        self._h: torch.Tensor | None = None
        self._x_in: dict[str, torch.Tensor] = {}

    def states(self, b: Batch):
        """V_s for every timeline position (B, T, state_dim), and each GAT layer's attention (E, H)."""
        n = b.kind.shape[0]
        self._x_in = {}       # [ours, I1 fix] this batch's entity inputs only (a kind absent here must not reuse old ones)
        h = b.x48.new_zeros(n, self.lin_time.out_features)
        small = b.kind < 2
        x48_kind = b.kind[small]
        v48 = torch.where((x48_kind == 0).unsqueeze(-1), self.lin_time(b.x48), self.lin_ttp(b.x48))
        h = h.masked_scatter(small.unsqueeze(-1), v48)
        if b.x_ioc.shape[0]:
            h = h.masked_scatter((b.kind == 2).unsqueeze(-1), self.lin_ioc(b.x_ioc))
        if b.x_sw is not None and b.x_sw.shape[0]:
            if not self.use_sw:
                raise ValueError("these graphs have software nodes; this model was trained without them (--sw-nodes)")
            h = h.masked_scatter((b.kind == 3).unsqueeze(-1), self.lin_sw(b.x_sw))
        for kind, ids in b.ent_ids.items():
            if not len(ids):
                continue
            if kind not in self.ent_emb:
                raise ValueError(f"these graphs have {kind} nodes; this model was trained without them")
            x = self.ent_emb[kind](ids) * b.ent_w[kind].unsqueeze(-1)
            if self.training and self.ent_dropout > 0:
                x = x * (torch.rand(len(ids), 1, device=x.device) >= self.ent_dropout).float()
            self._x_in[kind] = x
            h = h.masked_scatter((b.kind == ALL_ENT_KINDS[kind][0]).unsqueeze(-1), x)
        seq_x = b.x48.new_zeros(n, b.x48.shape[1]).masked_scatter(small.unsqueeze(-1), b.x48)[b.seq_index]
        v_m = self.mamba_in(seq_x) if self.use_mamba else None
        if self.use_sent:
            if b.x_sent is None:
                raise ValueError("this model needs sentence vectors (train with --sent-vectors)")
            timeline = b.kind == 0
            xs = self.drop_sent(b.x_sent)
            h = h.masked_scatter(timeline.unsqueeze(-1), h[timeline] + self.lin_sent(xs))
            if self.use_mamba:
                node_xs = xs.new_zeros(n, xs.shape[1]).masked_scatter(timeline.unsqueeze(-1), xs)
                v_m = v_m + self.mamba_sent(node_xs[b.seq_index])
        alphas = []
        for layer, gat in enumerate(self.gat):
            h, alpha = gat(h, b.src, b.dst, b.rel)
            alphas.append(alpha)
            if self.use_mamba:
                v_m = self.mamba[layer](v_m, h[b.seq_index])
        g = h[b.seq_index]
        vs = torch.cat([g, v_m], dim=-1) if self.use_mamba else g
        self._h = h
        return vs, alphas

    def fuse_views(self, b: Batch, vg: torch.Tensor) -> torch.Tensor:
        """[ours, after APT-MMF [8]] attention over the timeline view and the entity-kind views (see __init__)."""
        B = vg.shape[0]
        views, present = [vg], [torch.ones(B, dtype=torch.bool, device=vg.device)]
        for kind, proj in self.view_proj.items():
            sel = b.kind == ALL_ENT_KINDS[kind][0]
            hk, gid = self._h[sel], b.node_graph[sel]
            cnt = torch.zeros(B, device=vg.device).index_add(0, gid, torch.ones(len(gid), device=vg.device))
            avg = hk.new_zeros(B, hk.shape[1]).index_add(0, gid, hk) / cnt.clamp_min(1).unsqueeze(-1)
            mx = hk.new_full((B, hk.shape[1]), float("-inf")).scatter_reduce(
                0, gid.unsqueeze(-1).expand_as(hk), hk, "amax", include_self=True)
            mx = torch.where(cnt.unsqueeze(-1) > 0, mx, torch.zeros_like(mx))
            views.append(proj(torch.cat([avg, mx], dim=-1)))
            present.append(cnt > 0)
            if self.bag_view and kind in self._x_in:
                w = b.ent_w[kind]
                tot = torch.zeros(B, device=vg.device).index_add(0, gid, w)
                bag = self._x_in[kind].new_zeros(B, self._x_in[kind].shape[1]).index_add(0, gid, self._x_in[kind])
                views.append(self.bag_proj[kind](bag / tot.clamp_min(1e-6).unsqueeze(-1)))
                present.append(cnt > 0)
        V = torch.stack(views, dim=1)                                          # (B, n_views, 2 * state)
        score = self.view_q(torch.tanh(self.view_att(V))).squeeze(-1)          # (B, n_views)
        score = score.masked_fill(~torch.stack(present, dim=1), float("-inf"))
        return (torch.softmax(score, dim=1).unsqueeze(-1) * V).sum(1)

    @staticmethod
    def pool(vs: torch.Tensor, mask: torch.Tensor) -> torch.Tensor:
        """Eq. 16 over the real timeline positions only."""
        m = mask.unsqueeze(-1)
        avg = (vs * m).sum(1) / m.sum(1).clamp_min(1)
        mx = vs.masked_fill(~m, float("-inf")).max(1).values
        return torch.cat([avg, mx], dim=-1)

    def forward(self, b: Batch):
        vs, alphas = self.states(b)
        vg = self.pool(vs, b.seq_mask)
        if self.view_fusion:
            vg = self.fuse_views(b, vg)
        return self.mlp(vg), vg, vs, alphas

    @torch.no_grad()
    def state_scores(self, vs: torch.Tensor) -> torch.Tensor:
        """Eq. 21: D(s, A) = sigmoid(MLP_A(V_s)); a single state is its own average and maximum."""
        return torch.sigmoid(self.mlp(torch.cat([vs, vs], dim=-1)))
