"""Add IOCHunter's results (services/ioc ioc_hunter.hunt_d2) to the prepared D2 records.

  python -m cta.add_hunted --hunt ../ioc/output/hunt_d2 --src runs/cta_full/prepared --out runs/cta_full/prepared_hunted

For every report: the hunted IOCs become extra IOC nodes (no sentence of their own) with the unchanged SecureBERT
vector of their web context (paper III-A1: "for IOCs obtained through external hunting, the source context consists
of the web content from which they were retrieved"), and every IOC-IOC edge is stored (ioc_edge_a/b = indices into
ioc_key, ioc_edge_m = hunting method). Reports without a hunt result are copied unchanged. The source folder is
never modified.
"""
from __future__ import annotations

import argparse
import json
import shutil
import sys
from pathlib import Path

import numpy as np

SERVICE = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(SERVICE.parent / "ioc"))           # ioc_hunter.models: stdlib only, for the same IOC identity

from ioc_hunter.models import normalize  # noqa: E402


def hunter_key(builder_key: str) -> str:
    """'IOC:<type>:<value>' from the CSKG builder -> the same IOC as IOC Hunter writes it."""
    _, kind, value = builder_key.split(":", 2)
    try:
        return f"IOC:{kind}:{normalize(kind, value)}"
    except ValueError:
        return builder_key


def main() -> None:
    p = argparse.ArgumentParser()
    p.add_argument("--hunt", type=Path, required=True)
    p.add_argument("--src", type=Path, default=SERVICE / "runs" / "cta_full" / "prepared")
    p.add_argument("--out", type=Path, default=SERVICE / "runs" / "cta_full" / "prepared_hunted")
    a = p.parse_args()
    import torch

    from ttp_extraction.inference.graph_features import IOCEncoder
    encoder = IOCEncoder(torch.device("cuda" if torch.cuda.is_available() else "cpu"))
    stats = {"reports": 0, "with_hunt": 0, "hunted_nodes": 0, "ioc_edges": 0}
    for src in sorted(a.src.glob("*/*.npz")):
        dst = a.out / src.parent.name / src.name
        dst.parent.mkdir(parents=True, exist_ok=True)
        stats["reports"] += 1
        hunt = a.hunt / f"{src.stem}.json"
        if not hunt.exists():
            shutil.copy2(src, dst)
            continue
        g = json.loads(hunt.read_text(encoding="utf-8"))
        z = dict(np.load(src, allow_pickle=False))
        keys = [str(x) for x in z["ioc_key"]]
        index = {hunter_key(k): i for i, k in enumerate(keys)}
        new_keys, new_X = [], []
        for node in g["nodes"]:
            if node["id"] in index or node["origin"] == "report":
                continue
            index[node["id"]] = len(keys) + len(new_keys)
            new_keys.append(node["id"])
            new_X.append(encoder.encode(node["context"][:8] or [node["value"]]))
        ea, eb, em = [], [], []
        for e in g["edges"]:
            if e["src"] in index and e["dst"] in index:
                ea.append(index[e["src"]]), eb.append(index[e["dst"]]), em.append(e["method"])
        if new_keys:
            z["ioc_key"] = np.array(keys + new_keys).astype(str)
            z["ioc_X"] = np.concatenate([z["ioc_X"].astype(np.float32), np.stack(new_X)]).astype(np.float16)
            z["ioc_ptr"] = np.concatenate([z["ioc_ptr"], np.full(len(new_keys), z["ioc_ptr"][-1], np.int32)])
        z["ioc_edge_a"], z["ioc_edge_b"] = np.array(ea, np.int32), np.array(eb, np.int32)
        z["ioc_edge_m"] = np.array(em).astype(str) if em else np.zeros(0, dtype="<U1")
        np.savez_compressed(dst, **z)
        stats["with_hunt"] += 1
        stats["hunted_nodes"] += len(new_keys)
        stats["ioc_edges"] += len(ea)
    (a.out / "manifest.json").write_text(json.dumps({"src": str(a.src), "hunt": str(a.hunt), **stats}, indent=1),
                                         encoding="utf-8")
    print(stats)


if __name__ == "__main__":
    main()
