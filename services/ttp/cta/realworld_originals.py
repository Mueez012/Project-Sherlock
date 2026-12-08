"""[ours] Real-world test on the ORIGINAL report files (PDF / HTML exactly as the publisher released them), sent
through the website's own upload route, scored for the fused attribution, the graph model alone and the word
classifier alone, with confusion matrices.

  python -m cta.realworld_originals fetch                      -> runs/realworld_originals/files/, sources.json
  python -m cta.realworld_originals eval --hub http://127.0.0.1:8080
                                                               -> results/<id>.json, summary.json
  python -m cta.realworld_originals report                     -> confusion matrices (PNG + CSV), report.md

The earlier test (cta.realworld_fetch / realworld_eval, runs/realworld/) saved our own plain-text copy of each web
page; it is left as it is. Here:
  * where the publisher released the report as a PDF (CISA / NSA / NCSC advisories, Mandiant APT1, vendor
    whitepapers), the PDF is downloaded; otherwise the publisher's web page is saved as the raw .html file;
  * each file goes to POST /api/analyze/file, the same call the website makes when a user uploads a report, so the
    hub's own PDF/HTML reader decides what the text is;
  * EXTRA adds further real reports on the same 25 D2 groups that the source pages link to (more rows for the
    confusion matrix);
  * every report is checked for word-for-word overlap with D2 (a report the models were trained on would flatter
    the result) and results are given for all reports and for the unseen ones.
Nothing is sent anywhere except the HTTP GET of each public file and the calls to the local hub.
"""
from __future__ import annotations

import argparse
import csv
import hashlib
import json
import sys
import time
from collections import Counter
from pathlib import Path

import requests

from cta.realworld_fetch import SOURCES, UA

SERVICE = Path(__file__).resolve().parents[1]
REPO = SERVICE.parents[1]
OUT = SERVICE / "runs" / "realworld_originals"
UNSEEN_MAX_OVERLAP = 20.0      # % of a report's sentences found word for word in D2; above this it counts as "seen"

# Same reports as cta.realworld_fetch, but the publisher's own PDF where one exists (same document, same id).
OFFICIAL_PDF = {
    "apt28_cisa_2025": "https://media.defense.gov/2025/May/21/2003719846/-1/-1/0/CSA_Russian_GRU_Target_Logistics_v1-1.PDF",
    "lazarus_cisa_2022": "https://www.cisa.gov/sites/default/files/publications/AA22-108A-TraderTraitor-North_Korea_APT_Targets_Blockchain_Companies.pdf",
    "muddywater_cisa_2022": "https://www.cisa.gov/sites/default/files/publications/AA22-055A_Iranian_Government-Sponsored_Actors_Conduct_Cyber_Operations.pdf",
    "apt29_cisa_2024": "https://www.ncsc.gov.uk/files/Advisory-SVR-cyber-actors-adapt-tactics-for-initial-cloud-access.pdf",
    "apt29_cisa_2023": "https://www.cisa.gov/sites/default/files/2023-12/aa23-347a-russian-foreign-intelligence-service-svr-exploiting-jetbrains-teamcity-cve-globally_0.pdf",
    "energeticbear_cisa_2020": "https://www.cisa.gov/sites/default/files/Joint_CISA_FBI_CSA-AA20-296A__Russian_State_Sponsored_APT_Actor_Compromise_US_Government_Targets.pdf",
    "ta505_cisa_2023": "https://www.cisa.gov/sites/default/files/2023-07/aa23-158a-stopransomware-cl0p-ransomware-gang-exploits-moveit-vulnerability_8.pdf",
}

# Further real reports on D2 groups, linked from the source pages above. (id, D2 group, publisher, url)
EXTRA = [
    ("fin7_prodaft_2022", "FIN7", "PRODAFT", "https://www.prodaft.com/m/reports/FIN7_TLPCLEAR.pdf"),
    ("turla_eset_mosquito_2018", "Waterbug", "ESET", "https://web-assets.esetstatic.com/wls/2018/01/ESET_Turla_Mosquito.pdf"),
    ("sea_intelcrawler_2014", "SEA", "IntelCrawler", "http://intelcrawler.com/ic-sea.pdf"),
    ("apt28_nsa_bruteforce_2021", "APT28", "NSA/CISA/FBI/NCSC", "https://media.defense.gov/2021/Jul/01/2002753896/-1/-1/0/CSA_GRU_GLOBAL_BRUTE_FORCE_CAMPAIGN_UOO158036-21.PDF"),
    ("apt28_fbi_routers_2024", "APT28", "FBI/NSA/partners", "https://media.defense.gov/2024/Feb/27/2003400753/-1/-1/0/CSA-Russian-Actors-Use-Routers-Facilitate-Cyber_Operations.PDF"),
    ("apt28_recordedfuture_2024", "APT28", "Recorded Future", "https://go.recordedfuture.com/hubfs/reports/CTA-RU-2024-0530.pdf"),
    ("quedagh_fsecure_2014", "Quedagh", "F-Secure", "https://www.f-secure.com/documents/996508/1030745/blackenergy_whitepaper.pdf"),
    ("muddywater_ncsc_smallsieve_2022", "MuddyWater", "NCSC-UK", "https://www.ncsc.gov.uk/files/NCSC-Malware-Analysis-Report-Small-Sieve.pdf"),
    ("apt29_ncsc_covid_2020", "APT29", "NCSC-UK/CSE/NSA", "https://www.ncsc.gov.uk/files/Advisory-APT29-targets-COVID-19-vaccine-development-V1-1.pdf"),
    ("apt29_nsa_svr_allies_2021", "APT29", "NSA/CISA/FBI", "https://media.defense.gov/2021/Apr/15/2002621240/-1/-1/0/CSA_SVR_TARGETS_US_ALLIES_UOO13234021.PDF"),
    ("apt29_nsa_svr_update_2024", "APT29", "FBI/NSA/partners", "https://media.defense.gov/2024/Oct/09/2003562611/-1/-1/0/CSA-UPDATE-ON-SVR-CYBER-OPS.PDF"),
    ("energeticbear_cisa_mifr_2018", "Energetic Bear", "CISA (MIFR)", "https://www.cisa.gov/sites/default/files/publications/MIFR-10127623_TLP_WHITE.pdf"),
    ("nitro_symantec_2011", "Nitro", "Symantec", "https://www.symantec.com/content/en/us/enterprise/media/security_response/whitepapers/the_nitro_attacks.pdf"),
    ("apt10_kaspersky_a41_2021", "APT10", "Kaspersky", "https://media.kasperskydaily.com/wp-content/uploads/sites/86/2021/02/25140359/greatidea_A41_v1.0.pdf"),
    ("apt10_adeo_2020", "APT10", "ADEO", "https://adeo.com.tr/wp-content/uploads/2020/02/APT10_Report.pdf"),
    ("tick_hitb_2019", "Tick", "AhnLab (HITB slides)", "https://gsec.hitb.org/materials/sg2019/D1%20COMMSEC%20-%20Tick%20Group%20-%20Activities%20Of%20The%20Tick%20Cyber%20Espionage%20Group%20In%20East%20Asia%20Over%20The%20Last%2010%20Years%20-%20Cha%20Minseok.pdf"),
]


def all_sources() -> list[tuple[str, str, str, str, list[str], bool]]:
    """(id, group, publisher, page url, file urls to try in order, extra) for every report. An official PDF that
    cannot be downloaded falls back to the publisher's web page of the same report; an EXTRA report counts only
    if its PDF itself is downloaded (its link may now lead to a landing page, a sign-up form or a parked domain)."""
    rows = [(rid, g, pub, url, [OFFICIAL_PDF[rid], url] if rid in OFFICIAL_PDF else [url], False)
            for rid, g, pub, url in SOURCES]
    return rows + [(rid, g, pub, url, [url], True) for rid, g, pub, url in EXTRA]


def kind_of(resp: requests.Response) -> str | None:
    ct = resp.headers.get("content-type", "").lower()
    if resp.content[:5] == b"%PDF-" or "application/pdf" in ct:
        return "pdf"
    if "html" in ct:
        return "html"
    return None


def fetch(only: set[str]) -> None:
    files = OUT / "files"
    files.mkdir(parents=True, exist_ok=True)
    path = OUT / "sources.json"
    record = json.loads(path.read_text(encoding="utf-8")) if path.exists() else {}
    for rid, group, pub, page, urls, extra in all_sources():
        if only and rid not in only:
            continue
        tried = []
        for url in urls:
            try:
                r = requests.get(url, headers=UA, timeout=90)
                kind, status = (kind_of(r) if r.ok else None), r.status_code
            except requests.RequestException as e:
                r, kind, status = None, None, type(e).__name__
            ok = kind is not None and len(r.content) > 3000 and (kind == "pdf" or not extra)
            tried.append({"url": url, "http": status, "format": kind})
            if ok:
                break
            time.sleep(1)
        for old in files.glob(f"{rid}.*"):
            old.unlink()
        name = f"{rid}.{kind}" if ok else None
        if ok:
            (files / name).write_bytes(r.content)
        record[rid] = {"group": group, "publisher": pub, "page": page, "url": url if ok else urls[0],
                       "tried": tried, "file": name, "format": kind if ok else None,
                       "bytes": len(r.content) if ok else 0,
                       "sha256": hashlib.sha256(r.content).hexdigest() if ok else None,
                       "extra": extra, "ok": ok, "downloaded": time.strftime("%Y-%m-%d")}
        print(f"{rid:34s} {tried[-1]['http']} {(kind if ok else '-') or '-':5s} {record[rid]['bytes']:9d} "
              f"{'ok' if ok else 'FAILED'}{'  (fell back to the web page)' if ok and len(tried) > 1 else ''}",
              flush=True)
        time.sleep(1)
    path.write_text(json.dumps(record, indent=1, ensure_ascii=False), encoding="utf-8")


def evaluate(hub: str, only: set[str]) -> None:
    sys.path.insert(0, str(REPO / "src"))
    from cta.realworld_eval import d2_index, overlap

    sources = json.loads((OUT / "sources.json").read_text(encoding="utf-8"))
    (OUT / "results").mkdir(parents=True, exist_ok=True)
    print("indexing D2 sentences ...", flush=True)
    index, group_of = d2_index()
    summary_path = OUT / "summary.json"
    rows = {r["id"]: r for r in json.loads(summary_path.read_text(encoding="utf-8"))} if summary_path.exists() else {}
    for rid, meta in sources.items():
        if not meta["ok"] or (only and rid not in only):
            continue
        data = (OUT / "files" / meta["file"]).read_bytes()
        mime = "application/pdf" if meta["format"] == "pdf" else "text/html"
        t0 = time.perf_counter()
        r = requests.post(f"{hub}/api/analyze/file", files={"file": (meta["file"], data, mime)}, timeout=3600)
        seconds = round(time.perf_counter() - t0, 1)
        if not r.ok:
            rows[rid] = {"id": rid, "group": meta["group"], "error": f"{r.status_code}: {r.text[:300]}"}
            print(f"{rid:34s} ERROR {r.status_code} {r.text[:200]}", flush=True)
            continue
        ans = r.json()
        (OUT / "results" / f"{rid}.json").write_text(json.dumps(ans), encoding="utf-8")
        att = ans.get("attribution") or {}
        comp = att.get("components") or {}
        fused = [x["actor"] for x in att.get("ranked", [])]
        graph = [x["actor"] for x in comp.get("graph", [])]
        text = [x["actor"] for x in comp.get("text", [])]
        rank = lambda lst: lst.index(meta["group"]) + 1 if meta["group"] in lst else None  # noqa: E731
        ov = overlap(ans.get("text") or "", index, group_of)
        rows[rid] = {"id": rid, "group": meta["group"], "publisher": meta["publisher"], "format": meta["format"],
                     "extra": meta["extra"], "url": meta["url"], "chars": len(ans.get("text") or ""),
                     "sentences": len(ans["sentences"]), "iocs": len(ans["iocs"]),
                     "techniques": len({h["technique_id"] for h in ans["ttps"]}), "seconds": seconds,
                     "overlap_with_d2": ov, "seen_in_d2": ov["share_pct"] > UNSEEN_MAX_OVERLAP,
                     "fused_top5": fused[:5], "graph_top5": graph[:5], "text_top5": text[:5],
                     "rank_fused": rank(fused), "rank_graph": rank(graph), "rank_text": rank(text),
                     "fused_top1_score": att.get("ranked", [{}])[0].get("score"),
                     "warnings": ans.get("warnings", [])}
        x = rows[rid]
        print(f"{rid:34s} true {meta['group']:14s} fused {fused[:1]} graph {graph[:1]} text {text[:1]} "
              f"D2 {ov['share_pct']}%  {seconds}s", flush=True)
        summary_path.write_text(json.dumps(list(rows.values()), indent=1, ensure_ascii=False), encoding="utf-8")
    summary_path.write_text(json.dumps(list(rows.values()), indent=1, ensure_ascii=False), encoding="utf-8")


MODELS = (("fused", "Fusion (website)"), ("graph", "Graph model alone (ThreatMAMBA)"), ("text", "Word classifier alone"))


def counts(rows: list[dict], m: str) -> dict:
    n = len(rows)
    top1 = sum(r[f"rank_{m}"] == 1 for r in rows)
    top3 = sum((r[f"rank_{m}"] or 99) <= 3 for r in rows)
    top5 = sum((r[f"rank_{m}"] or 99) <= 5 for r in rows)
    return {"reports": n, "correct": top1, "wrong": n - top1, "top1_pct": round(100 * top1 / max(1, n), 1),
            "top3": top3, "top3_pct": round(100 * top3 / max(1, n), 1),
            "top5": top5, "top5_pct": round(100 * top5 / max(1, n), 1)}


def report() -> None:
    import matplotlib
    matplotlib.use("Agg")
    import matplotlib.pyplot as plt
    import numpy as np

    groups = [g["group"] for g in json.loads((REPO / "datasets" / "d2_model_ready" / "groups.json")
                                             .read_text(encoding="utf-8"))]
    show = {"蔓灵花": "Bitter (蔓灵花)"}
    rows = [r for r in json.loads((OUT / "summary.json").read_text(encoding="utf-8")) if "error" not in r]
    sets = {"all": rows, "unseen": [r for r in rows if not r["seen_in_d2"]]}
    out = {"n_reports": len(rows), "unseen_max_overlap_pct": UNSEEN_MAX_OVERLAP, "sets": {}}
    figdir = OUT / "figures"
    figdir.mkdir(exist_ok=True)
    plt.rcParams["font.family"] = ["DejaVu Sans", "Microsoft YaHei", "SimHei", "sans-serif"]
    for sname, rs in sets.items():
        out["sets"][sname] = {}
        true_groups = [g for g in groups if any(r["group"] == g for r in rs)]
        for m, title in MODELS:
            pred = [(r[f"{m}_top5"] or ["(none)"])[0] for r in rs]
            cols = [g for g in groups if g in true_groups or g in pred]
            M = np.zeros((len(true_groups), len(cols)), dtype=int)
            for r, p in zip(rs, pred, strict=True):
                M[true_groups.index(r["group"]), cols.index(p)] += 1
            per_group = {g: {"reports": int(M[i].sum()), "correct": int(M[i, cols.index(g)]) if g in cols else 0}
                         for i, g in enumerate(true_groups)}
            confused = Counter((r["group"], p) for r, p in zip(rs, pred, strict=True) if r["group"] != p)
            out["sets"][sname][m] = counts(rs, m) | {"per_group": per_group,
                                                      "most_common_mistakes": [[a, b, c] for (a, b), c in
                                                                               confused.most_common(8)]}
            with (figdir / f"confusion_{sname}_{m}.csv").open("w", newline="", encoding="utf-8-sig") as f:
                w = csv.writer(f)
                w.writerow(["true \\ predicted"] + [show.get(c, c) for c in cols])
                for g, row in zip(true_groups, M, strict=True):
                    w.writerow([show.get(g, g)] + row.tolist())
            fig, ax = plt.subplots(figsize=(1.0 + 0.42 * len(cols), 1.2 + 0.36 * len(true_groups)))
            ax.imshow(M, cmap="Blues", vmin=0, vmax=max(1, M.max()))
            for i in range(M.shape[0]):
                for j in range(M.shape[1]):
                    if M[i, j]:
                        right = cols[j] == true_groups[i]
                        ax.text(j, i, M[i, j], ha="center", va="center", fontsize=9, fontweight="bold",
                                color=("white" if M[i, j] > M.max() / 2 else "black"))
                        if not right:
                            ax.add_patch(plt.Rectangle((j - .5, i - .5), 1, 1, fill=False, ec="#c0392b", lw=1.5))
            ax.set_xticks(range(len(cols)), [show.get(c, c) for c in cols], rotation=60, ha="right", fontsize=8)
            ax.set_yticks(range(len(true_groups)), [show.get(g, g) for g in true_groups], fontsize=8)
            ax.set_xlabel("predicted group (top-1)")
            ax.set_ylabel("true group (publisher's attribution)")
            c = out["sets"][sname][m]
            ax.set_title(f"{title}\n{'all' if sname == 'all' else 'unseen-by-D2'} real reports: {c['correct']} correct, "
                         f"{c['wrong']} wrong of {c['reports']} (top-1 {c['top1_pct']}%)", fontsize=10)
            fig.tight_layout()
            fig.savefig(figdir / f"confusion_{sname}_{m}.png", dpi=150)
            plt.close(fig)
        # correct / wrong 2x2 between graph and fusion
        both = Counter((r["rank_graph"] == 1, r["rank_fused"] == 1) for r in rs)
        out["sets"][sname]["graph_vs_fused"] = {"both_correct": both[(True, True)],
                                                "fusion_fixed_graph": both[(False, True)],
                                                "fusion_broke_graph": both[(True, False)],
                                                "both_wrong": both[(False, False)]}
        # correct / wrong per model (top-1 and top-3)
        fig, ax = plt.subplots(figsize=(8, 3.6))
        labels = [t for _, t in MODELS]
        y = np.arange(len(MODELS))
        right = [out["sets"][sname][m]["correct"] for m, _ in MODELS]
        wrong = [out["sets"][sname][m]["wrong"] for m, _ in MODELS]
        ax.barh(y, right, color="#2e7d32", label="correct (top-1)")
        ax.barh(y, wrong, left=right, color="#c62828", label="wrong")
        for i, (a, b) in enumerate(zip(right, wrong, strict=True)):
            ax.text(a / 2, i, str(a), ha="center", va="center", color="white", fontweight="bold")
            ax.text(a + b / 2, i, str(b), ha="center", va="center", color="white", fontweight="bold")
        ax.set_yticks(y, labels)
        ax.invert_yaxis()
        ax.set_xlabel("reports")
        ax.set_title(f"{'All' if sname == 'all' else 'Unseen-by-D2'} real reports ({len(rs)}): correct vs wrong top-1")
        ax.legend(loc="lower right", fontsize=8)
        fig.tight_layout()
        fig.savefig(figdir / f"correct_wrong_{sname}.png", dpi=150)
        plt.close(fig)
    (OUT / "metrics.json").write_text(json.dumps(out, indent=1, ensure_ascii=False), encoding="utf-8")
    print(json.dumps({s: {m: {k: v for k, v in out["sets"][s][m].items() if k not in ("per_group",)}
                          for m, _ in MODELS} | {"graph_vs_fused": out["sets"][s]["graph_vs_fused"]}
                      for s in out["sets"]}, indent=1, ensure_ascii=False))


def main() -> None:
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("step", choices=["fetch", "eval", "report"])
    p.add_argument("--hub", default="http://127.0.0.1:8080")
    p.add_argument("--only", nargs="*", default=[])
    a = p.parse_args()
    if a.step == "fetch":
        fetch(set(a.only))
    elif a.step == "eval":
        evaluate(a.hub, set(a.only))
    else:
        report()


if __name__ == "__main__":
    main()
