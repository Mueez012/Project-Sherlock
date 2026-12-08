"""[ours, extensions V and W] Victim nodes and word nodes for the CSKG.

  cd services/ttp
  python -m cta.entities victims --out runs/cta_full/victim_nodes [--mask-names]
  python -m cta.entities words   --out runs/cta_full/word_nodes   [--mask-names] [--top 100]
  python -m cta.entities lsa     --out runs/cta_full/word_nodes   (starting vectors for the word embeddings)
  python -m cta.entities profile --out runs/cta_full/word_nodes   (class profile + LSA starting vectors; after lsa)

V, victim nodes: who is attacked, a classic attribution clue. These are the target entities of the knowledge graphs the
  paper cites: [9] CSKG4APT, and [4] Irshad & Siddiqui, attribution from report features that include the targets. It
  is also the "victim" vertex of the Diamond Model of intrusion analysis (Caltagirone et al., 2013).
  VICTIMS below is a fixed list (ours): countries with their adjectives and capitals, and sectors with their usual words.
  A victim is mentioned in a sentence when one of its words appears as a whole word. Country names and acronyms are
  matched case-sensitively, sector words in any case.
W, word nodes: the report's own words. Attribution from report text is the approach of [23] NO-DOUBT and [24] Naveen
  et al., with TF-IDF word weighting ([20] Ramos). As graph nodes this is the TextGCN idea (Yao et al., AAAI 2019):
  words linked to the text units that contain them.
  TF-IDF is fitted on the TRAINING reports only (sublinear tf, min_df 2, max_df 0.9, 20,000 words). Each report keeps
  its --top highest-TF-IDF words, each linked to the sentences that contain it; the node also keeps its TF-IDF weight.
--mask-names: the 25 group names (cta.text_fusion.name_pattern) are blanked first, for the check that a gain is not
  just a group's name.

Output: <out>/<split>/<report_id>.npz with idx (entity ids), w (weights), ptr / rows (sentences of each, ragged), n;
and <out>/vocab.json (the entity names, in id order).
"""
from __future__ import annotations

import argparse
import json
import re
import sys
import time
from pathlib import Path

import numpy as np

SERVICE = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(SERVICE))

# inside the container the service is /app and there is no D2 (serving only needs VICTIMS and the matching functions)
D2 = (SERVICE.parents[1] if len(SERVICE.parents) > 1 else SERVICE) / "datasets" / "d2_model_ready"

# name -> words that mean it. Countries / acronyms: case-sensitive. Sectors (lower-case words): any case.
VICTIMS: dict[str, list[str]] = {
    # countries and blocs
    "Afghanistan": ["Afghanistan", "Afghan", "Kabul"], "Algeria": ["Algeria", "Algerian"],
    "Armenia": ["Armenia", "Armenian", "Yerevan"], "Australia": ["Australia", "Australian", "Canberra"],
    "Austria": ["Austria", "Austrian", "Vienna"], "Azerbaijan": ["Azerbaijan", "Azerbaijani", "Baku"],
    "Bahrain": ["Bahrain", "Bahraini"], "Bangladesh": ["Bangladesh", "Bangladeshi", "Dhaka"],
    "Belarus": ["Belarus", "Belarusian", "Minsk"], "Belgium": ["Belgium", "Belgian", "Brussels"],
    "Brazil": ["Brazil", "Brazilian"], "Bulgaria": ["Bulgaria", "Bulgarian", "Sofia"],
    "Cambodia": ["Cambodia", "Cambodian"], "Canada": ["Canada", "Canadian", "Ottawa"],
    "Chile": ["Chile", "Chilean"], "China": ["China", "Chinese", "Beijing", "PRC"],
    "Colombia": ["Colombia", "Colombian"], "Czechia": ["Czech", "Czechia", "Prague"],
    "Denmark": ["Denmark", "Danish", "Copenhagen"], "Egypt": ["Egypt", "Egyptian", "Cairo"],
    "Estonia": ["Estonia", "Estonian", "Tallinn"], "Finland": ["Finland", "Finnish", "Helsinki"],
    "France": ["France", "French", "Paris"], "Georgia": ["Georgia", "Georgian", "Tbilisi"],
    "Germany": ["Germany", "German", "Berlin", "Bundestag"], "Greece": ["Greece", "Greek", "Athens"],
    "Hong Kong": ["Hong Kong"], "Hungary": ["Hungary", "Hungarian", "Budapest"],
    "India": ["India", "Indian", "New Delhi"], "Indonesia": ["Indonesia", "Indonesian", "Jakarta"],
    "Iran": ["Iran", "Iranian", "Tehran"], "Iraq": ["Iraq", "Iraqi", "Baghdad"], "Ireland": ["Ireland", "Irish"],
    "Israel": ["Israel", "Israeli", "Tel Aviv", "Jerusalem"], "Italy": ["Italy", "Italian", "Rome"],
    "Japan": ["Japan", "Japanese", "Tokyo"], "Jordan": ["Jordan", "Jordanian", "Amman"],
    "Kazakhstan": ["Kazakhstan", "Kazakh"], "Kenya": ["Kenya", "Kenyan"],
    "Kuwait": ["Kuwait", "Kuwaiti"], "Kyrgyzstan": ["Kyrgyzstan", "Kyrgyz"],
    "Latvia": ["Latvia", "Latvian"], "Lebanon": ["Lebanon", "Lebanese", "Beirut"], "Libya": ["Libya", "Libyan"],
    "Lithuania": ["Lithuania", "Lithuanian"], "Malaysia": ["Malaysia", "Malaysian", "Kuala Lumpur"],
    "Mexico": ["Mexico", "Mexican"], "Moldova": ["Moldova", "Moldovan"], "Mongolia": ["Mongolia", "Mongolian"],
    "Montenegro": ["Montenegro", "Montenegrin"], "Morocco": ["Morocco", "Moroccan"], "Myanmar": ["Myanmar", "Burma"],
    "Nepal": ["Nepal", "Nepali"], "Netherlands": ["Netherlands", "Dutch", "Amsterdam", "The Hague"],
    "Nigeria": ["Nigeria", "Nigerian"], "North Korea": ["North Korea", "North Korean", "DPRK", "Pyongyang"],
    "Norway": ["Norway", "Norwegian", "Oslo"], "Oman": ["Oman", "Omani"],
    "Pakistan": ["Pakistan", "Pakistani", "Islamabad"], "Palestine": ["Palestine", "Palestinian", "Gaza", "West Bank"],
    "Philippines": ["Philippines", "Filipino", "Manila"], "Poland": ["Poland", "Polish", "Warsaw"],
    "Portugal": ["Portugal", "Portuguese"], "Qatar": ["Qatar", "Qatari", "Doha"],
    "Romania": ["Romania", "Romanian", "Bucharest"], "Russia": ["Russia", "Russian", "Moscow", "Kremlin"],
    "Saudi Arabia": ["Saudi", "Saudi Arabia", "Riyadh"], "Serbia": ["Serbia", "Serbian", "Belgrade"],
    "Singapore": ["Singapore", "Singaporean"], "Slovakia": ["Slovakia", "Slovak"], "South Africa": ["South Africa"],
    "South Korea": ["South Korea", "South Korean", "Seoul"], "Spain": ["Spain", "Spanish", "Madrid"],
    "Sri Lanka": ["Sri Lanka", "Sri Lankan"], "Sweden": ["Sweden", "Swedish", "Stockholm"],
    "Switzerland": ["Switzerland", "Swiss", "Geneva"], "Syria": ["Syria", "Syrian", "Damascus"],
    "Taiwan": ["Taiwan", "Taiwanese", "Taipei"], "Tajikistan": ["Tajikistan", "Tajik"],
    "Thailand": ["Thailand", "Thai", "Bangkok"], "Turkey": ["Turkey", "Turkish", "Ankara", "Istanbul"],
    "Turkmenistan": ["Turkmenistan", "Turkmen"], "UAE": ["UAE", "United Arab Emirates", "Emirati", "Dubai", "Abu Dhabi"],
    "Ukraine": ["Ukraine", "Ukrainian", "Kyiv", "Kiev"], "United Kingdom": ["United Kingdom", "UK", "Britain", "British", "London"],
    "United States": ["United States", "US", "USA", "U.S.", "American", "Washington", "Pentagon"],
    "Uzbekistan": ["Uzbekistan", "Uzbek"], "Venezuela": ["Venezuela", "Venezuelan"],
    "Vietnam": ["Vietnam", "Vietnamese", "Hanoi"], "Yemen": ["Yemen", "Yemeni"],
    "Korea": ["Korea", "Korean"], "Middle East": ["Middle East", "Middle Eastern", "Gulf"],
    "Europe": ["Europe", "European", "EU"], "NATO": ["NATO", "OSCE"], "Asia": ["Asia", "Asian", "APAC"],
    "Latin America": ["Latin America", "South America"], "Africa": ["Africa", "African"],
    # sectors
    "finance": ["bank", "banks", "banking", "financial", "finance", "payment", "payments", "SWIFT", "ATM", "ATMs",
                "fintech", "credit card", "card data"],
    "cryptocurrency": ["cryptocurrency", "bitcoin", "crypto exchange", "blockchain", "wallet"],
    "retail-hospitality": ["restaurant", "restaurants", "hospitality", "hotel", "hotels", "retail", "retailer", "casino",
                           "point-of-sale", "POS", "PoS"],
    "e-commerce": ["e-commerce", "ecommerce", "online store", "checkout", "Magento", "skimmer", "skimming"],
    "government": ["government", "ministry", "ministries", "federal", "agency", "parliament"],
    "diplomatic": ["embassy", "embassies", "diplomatic", "diplomats", "foreign affairs"],
    "military-defense": ["military", "defense", "defence", "army", "navy", "armed forces", "air force"],
    "aerospace": ["aerospace", "aviation", "airline", "airlines", "satellite", "drone", "drones"],
    "energy": ["energy", "oil", "gas", "nuclear", "power grid", "electricity", "utility", "utilities", "petroleum"],
    "industrial": ["ICS", "SCADA", "industrial", "manufacturing", "factory", "factories"],
    "telecom": ["telecom", "telecommunications", "telecommunication", "mobile operator", "ISP"],
    "media": ["media", "news", "journalist", "journalists", "newspaper", "television", "broadcaster", "Twitter"],
    "healthcare": ["healthcare", "hospital", "hospitals", "pharmaceutical", "medical", "health"],
    "education-research": ["university", "universities", "academic", "research institute", "think tank", "think tanks"],
    "ngo-political": ["NGO", "NGOs", "election", "elections", "political party", "activists", "dissidents", "opposition"],
    "legal": ["law firm", "law firms", "legal"],
    "technology": ["software company", "technology company", "IT company", "cloud provider", "managed service provider", "MSP"],
    "maritime": ["maritime", "shipping", "port", "ports"],
}


def victim_pattern() -> tuple[re.Pattern, dict[str, int], list[str]]:
    names = list(VICTIMS)
    exact, fold = {}, {}
    for k, name in enumerate(names):
        for w in VICTIMS[name]:
            (fold if w.islower() else exact).setdefault(w if not w.islower() else w.lower(), k)
    alts = [re.escape(w) for w in sorted(exact, key=len, reverse=True)] + \
           ["(?i:" + re.escape(w) + ")" for w in sorted(fold, key=len, reverse=True)]
    pat = re.compile(r"(?<![\w-])(?:" + "|".join(alts) + r")(?![\w-])")
    return pat, {**exact, **fold}, names


def victims_in(sentences: list[str], pat: re.Pattern, row_of: dict[str, int], mask=None) -> dict[int, list[int]]:
    found: dict[int, set[int]] = {}
    for i, s in enumerate(sentences):
        if mask is not None:
            s = mask.sub(" ", s)
        for m in pat.finditer(s):
            w = m.group(0)
            k = row_of.get(w, row_of.get(w.lower()))
            if k is not None:
                found.setdefault(k, set()).add(i)
    return {k: sorted(v) for k, v in found.items()}


def _save(path: Path, idx, w, rows, n) -> None:
    np.savez_compressed(path, idx=np.array(idx, dtype=np.int32), w=np.array(w, dtype=np.float32),
                        ptr=np.cumsum([0] + [len(r) for r in rows]).astype(np.int32),
                        rows=np.array([i for r in rows for i in r], dtype=np.int32), n=np.int32(n))


def _reports():
    return {s: [json.loads(x) for x in (D2 / f"{s}.jsonl").read_text(encoding="utf-8").splitlines() if x.strip()]
            for s in ("train", "valid", "test")}


def victims_main(args) -> None:
    from cta.text_fusion import name_pattern

    pat, row_of, names = victim_pattern()
    mask = name_pattern() if args.mask_names else None
    summary = {}
    for s, rs in _reports().items():
        (args.out / s).mkdir(parents=True, exist_ok=True)
        with_v = nodes = 0
        for r in rs:
            f = victims_in(r["sentences"], pat, row_of, mask)
            keep = sorted(f)
            _save(args.out / s / f"{r['report_id']}.npz", keep, [1.0] * len(keep), [f[k] for k in keep], len(r["sentences"]))
            with_v += bool(keep)
            nodes += len(keep)
        summary[s] = {"reports": len(rs), "with_victim_pct": round(100 * with_v / len(rs), 1),
                      "victim_nodes_per_report": round(nodes / len(rs), 2)}
    (args.out / "vocab.json").write_text(json.dumps(names, indent=0), encoding="utf-8")
    (args.out / "manifest.json").write_text(json.dumps({"kind": "victim", "mask_names": args.mask_names,
                                                        "n_entities": len(names), "splits": summary}, indent=1),
                                            encoding="utf-8")
    print(json.dumps(summary, indent=1), flush=True)


def words_main(args) -> None:
    from sklearn.feature_extraction.text import TfidfVectorizer

    from cta.text_fusion import name_pattern

    mask = name_pattern() if args.mask_names else None
    clean = (lambda t: mask.sub(" ", t)) if mask else (lambda t: t)
    reports = _reports()
    t0 = time.perf_counter()
    tv = TfidfVectorizer(sublinear_tf=True, min_df=2, max_df=0.9, max_features=20000)
    tv.fit([clean(" ".join(r["sentences"])) for r in reports["train"]])           # TRAIN only
    vocab = tv.vocabulary_
    analyzer = tv.build_analyzer()
    summary = {}
    for s, rs in reports.items():
        (args.out / s).mkdir(parents=True, exist_ok=True)
        X = tv.transform([clean(" ".join(r["sentences"])) for r in rs]).tocsr()
        nodes = 0
        for k, r in enumerate(rs):
            a, b = X.indptr[k], X.indptr[k + 1]
            cols, vals = X.indices[a:b], X.data[a:b]
            top = np.argsort(-vals, kind="stable")[: args.top]
            keep = dict(zip(cols[top].tolist(), vals[top].tolist(), strict=True))
            rows: dict[int, list[int]] = {c: [] for c in keep}
            for i, sent in enumerate(r["sentences"]):
                for c in {vocab[t] for t in analyzer(clean(sent)) if t in vocab}:
                    if c in rows:
                        rows[c].append(i)
            ids = sorted(c for c in keep if rows[c])        # a word always occurs in some sentence; guard anyway
            _save(args.out / s / f"{r['report_id']}.npz", ids, [keep[c] for c in ids], [rows[c] for c in ids],
                  len(r["sentences"]))
            nodes += len(ids)
        summary[s] = {"reports": len(rs), "word_nodes_per_report": round(nodes / len(rs), 1)}
    names = [w for w, _ in sorted(vocab.items(), key=lambda kv: kv[1])]
    (args.out / "vocab.json").write_text(json.dumps(names, indent=0), encoding="utf-8")
    (args.out / "manifest.json").write_text(json.dumps(
        {"kind": "word", "mask_names": args.mask_names, "top": args.top, "n_entities": len(names),
         "tfidf": {"sublinear_tf": True, "min_df": 2, "max_df": 0.9, "max_features": 20000, "fitted_on": "train"},
         "splits": summary, "seconds": round(time.perf_counter() - t0, 1)}, indent=1), encoding="utf-8")
    print(json.dumps(summary, indent=1), flush=True)


def lsa_main(args) -> None:
    """[ours] LSA starting vectors for the word embeddings (Deerwester et al., 1990): truncated SVD of the TRAINING
    reports' TF-IDF matrix (the same TF-IDF as `words`), one 48-number row per vocabulary word, each column scaled to
    unit standard deviation (the scale of nn.Embedding's default start). Saved as <out>/init_lsa.npy."""
    from sklearn.decomposition import TruncatedSVD
    from sklearn.feature_extraction.text import TfidfVectorizer

    from cta.text_fusion import name_pattern

    manifest = json.loads((args.out / "manifest.json").read_text(encoding="utf-8"))
    mask = name_pattern() if manifest["mask_names"] else None
    clean = (lambda t: mask.sub(" ", t)) if mask else (lambda t: t)
    train = _reports()["train"]
    tv = TfidfVectorizer(sublinear_tf=True, min_df=2, max_df=0.9, max_features=20000)
    X = tv.fit_transform([clean(" ".join(r["sentences"])) for r in train])
    names = [w for w, _ in sorted(tv.vocabulary_.items(), key=lambda kv: kv[1])]
    if names != json.loads((args.out / "vocab.json").read_text(encoding="utf-8")):
        raise SystemExit("vocabulary differs from the word nodes' vocab.json")
    V = TruncatedSVD(args.dim, random_state=0).fit(X).components_.T                 # (vocab, dim)
    V = (V - V.mean(0)) / V.std(0).clip(1e-8)
    np.save(args.out / "init_lsa.npy", V.astype(np.float32))
    print(f"LSA vectors {V.shape} -> {args.out / 'init_lsa.npy'}", flush=True)


def profile_main(args) -> None:
    """[ours] supervised starting vectors for the word embeddings: supervised term weighting (Lan et al., TPAMI 2009;
    the NB log-count ratio of NBSVM, Wang & Manning 2012). For each word, from the TRAINING reports only: how its TF-IDF
    mass (as kept in the word nodes) spreads over the 25 groups, as log(share in group) - log(group prior), with 0.1
    smoothing. 25 numbers, then the first 23 LSA numbers (init_lsa.npy) = 48; each column scaled to unit standard
    deviation. Saved as <out>/init_nblsa.npy. Valid and test reports are never read."""
    lab = {str(r["report_id"]): int(r["label"]) for r in _reports()["train"]}
    n_words = len(json.loads((args.out / "vocab.json").read_text(encoding="utf-8")))
    C = np.full((n_words, 25), 0.1)
    for f in (args.out / "train").glob("*.npz"):
        z = np.load(f)
        C[z["idx"], lab[f.stem]] += z["w"]
    prior = np.bincount(list(lab.values()), minlength=25) + 1.0
    nb = np.log(C / C.sum(1, keepdims=True)) - np.log(prior / prior.sum())
    V = np.hstack([nb, np.load(args.out / "init_lsa.npy")[:, :23]])
    V = (V - V.mean(0)) / V.std(0).clip(1e-8)
    np.save(args.out / "init_nblsa.npy", V.astype(np.float32))
    print(f"class profile + LSA vectors {V.shape} -> {args.out / 'init_nblsa.npy'}", flush=True)


def main() -> None:
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = p.add_subparsers(dest="cmd", required=True)
    for name in ("victims", "words", "lsa", "profile"):
        q = sub.add_parser(name)
        q.add_argument("--out", type=Path, required=True)
        q.add_argument("--mask-names", action="store_true")
        if name == "words":
            q.add_argument("--top", type=int, default=100)
        if name == "lsa":
            q.add_argument("--dim", type=int, default=48)
    a = p.parse_args()
    {"victims": victims_main, "words": words_main, "lsa": lsa_main, "profile": profile_main}[a.cmd](a)


if __name__ == "__main__":
    main()
