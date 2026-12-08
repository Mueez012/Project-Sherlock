"""[ours, extension E] Software (malware and tool) nodes for the CSKG, from MITRE ATT&CK v14.

  cd services/ttp
  python -m cta.software catalog                      -> data/attack/software-v14.json + software-v14-vectors.npy
  python -m cta.software mentions --out runs/cta_full/sw_nodes [--mask-names]

Why: the paper's CSKG keeps a report's TTPs and IOCs. On D2, TTPs are shared by most groups and 72% of reports have no
IOC, so the graph loses what tells groups apart in the text: the malware and tools a report talks about
(reports/CSKG_Gap_Analysis.md). This adds them as a fourth node type, in the spirit of the knowledge graphs the paper
cites (CSKG4APT [9], APT-MMF [8]). The paper's graph and model are unchanged when this is not switched on.

Catalog (from data/attack/stix/enterprise-attack-14.1.json, MITRE's official STIX release):
  every malware and tool that is not revoked or deprecated: ATT&CK id (S....), name, aliases, the parent techniques it
  "uses" (ATT&CK relationships, sub-techniques mapped to their parent, as our 189 TTP labels are parents), and a
  description with citations removed AND every group name removed (all ATT&CK intrusion sets and their aliases, and
  the 25 D2 group names). So the node says WHAT the software is, never WHO uses it. Group -> software relationships
  and campaigns (already-attributed operations) are not used at all.
  Node vector: unchanged SecureBERT, mean over real tokens, of "<name>. <clean description>" (the same encoder and
  pooling as the paper's IOC vectors, III-A1).

Mentions (per D2 report, in the report's own sentences):
  a software is mentioned in a sentence when its name or an alias appears as a whole word, case-sensitive. Names
  shorter than 4 characters and the names in AMBIGUOUS (ordinary words; listed below) are not matched. Names found in
  more than MAX_DF of the TRAINING reports are dropped (too common to say anything; decided on train only).
  --mask-names: the 25 group names (cta.text_fusion.name_pattern) are blanked in the sentences first, for the check
  that the gain is not just a group name inside a software name or alias.
  Output: <out>/<split>/<report_id>.npz with sw_idx (catalog rows), sw_ptr / sw_rows (sentences of each, ragged).
"""
from __future__ import annotations

import argparse
import json
import re
import sys
import time
from collections import Counter
from pathlib import Path

import numpy as np

SERVICE = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(SERVICE))

ATTACK = SERVICE / "data" / "attack"
STIX = ATTACK / "stix" / "enterprise-attack-14.1.json"
CATALOG = ATTACK / "software-v14.json"
VECTORS = ATTACK / "software-v14-vectors.npy"
OUT = SERVICE / "runs" / "cta_full" / "sw_nodes"
MIN_LEN = 4
MAX_DF = 0.05
# Software names that are ordinary English words or generic terms; matched case-sensitively they still hit
# sentence starts and headings ("Agent", "Remote") far more often than the software. Chosen by reading the most
# frequent matches on D2 TRAIN (python -m cta.software mentions --inspect), never by looking at test reports.
AMBIGUOUS = {
    "Agent", "Remote", "Explosive", "Prestige", "Kevin", "Ninja", "Pony", "Mosquito", "Apostle", "Emissary",
    "Helminth", "Elise", "Small", "Mis-Type", "Cherry Picker", "Gold Dragon", "Zox", "Hydraq", "Ursnif",
    "James",   # alias of Milan (S1015); in D2 train it matches people's names 31 times, the malware 0 times
    "Royal",   # S1073; in D2 train mostly "The Royal Wedding", "Royal Navy"
}

_CITATION = re.compile(r"\(Citation:[^)]*\)")
_LINK = re.compile(r"\[([^\]]+)\]\((https?://[^)]+)\)")


def _external_id(obj: dict) -> str | None:
    for ref in obj.get("external_references", []):
        if ref.get("source_name") == "mitre-attack":
            return ref.get("external_id")
    return None


def _alive(obj: dict) -> bool:
    return not obj.get("revoked") and not obj.get("x_mitre_deprecated")


def group_names(objects: list[dict]) -> list[str]:
    """Every ATT&CK intrusion-set name and alias, plus the 25 D2 groups, longest first."""
    from cta.text_fusion import ALIASES, D2  # the 25 D2 groups and their common aliases (as --mask-names)
    names = {g["group"] for g in json.loads((D2 / "groups.json").read_text(encoding="utf-8"))} | set(ALIASES)
    for o in objects:
        if o["type"] == "intrusion-set":
            names.add(o["name"])
            names.update(o.get("aliases", []))
    return sorted((n for n in names if len(n) >= 3), key=len, reverse=True)


def clean_description(text: str, groups_re: re.Pattern) -> str:
    """Citations removed; links to groups and campaigns removed entirely, other links kept as their text;
    then every group name blanked."""
    text = _CITATION.sub("", text or "")
    text = _LINK.sub(lambda m: "" if re.search(r"/(groups|campaigns)/", m.group(2)) else m.group(1), text)
    text = groups_re.sub(" ", text)
    return re.sub(r"\s+", " ", text).strip()


def build_catalog(stix: Path = STIX) -> list[dict]:
    objects = json.loads(stix.read_text(encoding="utf-8"))["objects"]
    by_ref = {o["id"]: o for o in objects}
    groups = group_names(objects)
    groups_re = re.compile(r"(?<![\w-])(?:" + "|".join(re.escape(g) for g in groups) + r")(?![\w-])")
    uses: dict[str, set[str]] = {}
    for o in objects:
        if o["type"] == "relationship" and o.get("relationship_type") == "uses" and _alive(o):
            target = by_ref.get(o["target_ref"])
            if target and target["type"] == "attack-pattern" and _alive(target):
                tid = _external_id(target)
                if tid:
                    uses.setdefault(o["source_ref"], set()).add(tid.split(".")[0])
    out = []
    for o in objects:
        if o["type"] not in ("malware", "tool") or not _alive(o):
            continue
        sid = _external_id(o)
        aliases = sorted({a for a in o.get("x_mitre_aliases", []) if a and a != o["name"]})
        out.append({"id": sid, "name": o["name"], "aliases": aliases, "type": o["type"],
                    "uses": sorted(uses.get(o["id"], ())),
                    "description": clean_description(o.get("description", ""), groups_re)})
    out.sort(key=lambda s: int(s["id"][1:]))
    return out


def catalog_main(args) -> None:
    import torch

    from cta.sent_vectors import SentenceEncoder

    cat = build_catalog(args.stix)
    CATALOG.write_text(json.dumps({"source": str(args.stix.name), "attack_version": "14.1", "software": cat},
                                  indent=1, ensure_ascii=False), encoding="utf-8")
    device = torch.device("cuda" if torch.cuda.is_available() else "cpu")
    enc = SentenceEncoder(device, max_length=256)
    vec = enc.encode([f"{s['name']}. {s['description']}" for s in cat], batch_size=32)
    np.save(VECTORS, vec.astype(np.float16))
    n_uses = sum(bool(s["uses"]) for s in cat)
    print(f"{len(cat)} software ({sum(s['type'] == 'malware' for s in cat)} malware), {n_uses} with technique links; "
          f"vectors {vec.shape} -> {VECTORS.name}", flush=True)


# ----------------------------------------------------------------------------- mentions
def load_catalog() -> list[dict]:
    return json.loads(CATALOG.read_text(encoding="utf-8"))["software"]


def matcher(cat: list[dict]) -> tuple[re.Pattern, dict[str, int]]:
    """One regex over all usable names and aliases (longest first), and name -> catalog row."""
    row_of: dict[str, int] = {}
    for k, s in enumerate(cat):
        for name in [s["name"], *s["aliases"]]:
            name = name.strip()
            if len(name) >= MIN_LEN and name not in AMBIGUOUS and name not in row_of:
                row_of[name] = k
    names = sorted(row_of, key=len, reverse=True)
    return re.compile(r"(?<![\w-])(?:" + "|".join(re.escape(n) for n in names) + r")(?![\w-])"), row_of


def find_mentions(sentences: list[str], pattern: re.Pattern, row_of: dict[str, int],
                  mask: re.Pattern | None = None) -> dict[int, list[int]]:
    """catalog row -> sorted sentence numbers in which it is mentioned."""
    found: dict[int, set[int]] = {}
    for i, sent in enumerate(sentences):
        if mask is not None:
            sent = mask.sub(" ", sent)
        for m in pattern.finditer(sent):
            found.setdefault(row_of[m.group(0)], set()).add(i)
    return {k: sorted(v) for k, v in found.items()}


def mentions_main(args) -> None:
    from cta.text_fusion import name_pattern
    from ttp_extraction.inference.graph_features import D2

    cat = load_catalog()
    pattern, row_of = matcher(cat)
    mask = name_pattern() if args.mask_names else None
    reports = {s: [json.loads(x) for x in (D2 / f"{s}.jsonl").read_text(encoding="utf-8").splitlines() if x.strip()]
               for s in ("train", "valid", "test")}
    t0 = time.perf_counter()
    found = {s: [find_mentions(r["sentences"], pattern, row_of, mask) for r in rs] for s, rs in reports.items()}
    df = Counter(k for f in found["train"] for k in f)
    n_train = len(reports["train"])
    common = {k for k, c in df.items() if c / n_train > MAX_DF}
    if args.inspect:
        print("most frequent software in TRAIN reports (share of reports):")
        for k, c in df.most_common(60):
            print(f"  {cat[k]['id']:6s} {cat[k]['name']:28s} {100 * c / n_train:5.1f}%" + ("  [dropped]" if k in common else ""))
        return
    summary = {}
    for s, rs in reports.items():
        (args.out / s).mkdir(parents=True, exist_ok=True)
        with_sw, n_nodes = 0, 0
        for r, f in zip(rs, found[s], strict=True):
            keep = sorted(k for k in f if k not in common)
            rows = [f[k] for k in keep]
            np.savez_compressed(args.out / s / f"{r['report_id']}.npz", sw_idx=np.array(keep, dtype=np.int32),
                                sw_ptr=np.cumsum([0] + [len(x) for x in rows]).astype(np.int32),
                                sw_rows=np.array([i for x in rows for i in x], dtype=np.int32),
                                n=np.int32(len(r["sentences"])))
            with_sw += bool(keep)
            n_nodes += len(keep)
        summary[s] = {"reports": len(rs), "with_software_pct": round(100 * with_sw / len(rs), 1),
                      "software_nodes_per_report": round(n_nodes / len(rs), 2)}
    manifest = {"catalog": CATALOG.name, "min_len": MIN_LEN, "max_df": MAX_DF, "ambiguous": sorted(AMBIGUOUS),
                "dropped_as_common": [cat[k]["name"] for k in sorted(common)], "mask_names": args.mask_names,
                "splits": summary, "seconds": round(time.perf_counter() - t0, 1)}
    (args.out / "manifest.json").write_text(json.dumps(manifest, indent=1), encoding="utf-8")
    print(json.dumps(manifest, indent=1), flush=True)


def main() -> None:
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = p.add_subparsers(dest="cmd", required=True)
    c = sub.add_parser("catalog")
    c.add_argument("--stix", type=Path, default=STIX)
    m = sub.add_parser("mentions")
    m.add_argument("--out", type=Path, default=OUT)
    m.add_argument("--mask-names", action="store_true")
    m.add_argument("--inspect", action="store_true", help="print the most frequent matches on TRAIN and stop")
    args = p.parse_args()
    catalog_main(args) if args.cmd == "catalog" else mentions_main(args)


if __name__ == "__main__":
    main()
