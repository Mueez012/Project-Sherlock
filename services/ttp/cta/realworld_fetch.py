"""Save public CTI reports as plain text for the real-world test (one per line of SOURCES; nothing is sent anywhere
except the HTTP GET of each public page).

  python -m cta.realworld_fetch            -> runs/realworld/reports/<id>.txt and runs/realworld/sources.json
"""
from __future__ import annotations

import json
import re
import sys
import time
from pathlib import Path

import requests
from bs4 import BeautifulSoup

SERVICE = Path(__file__).resolve().parents[1]
OUT = SERVICE / "runs" / "realworld"

# (id, D2 group the report is about, publisher, url)
SOURCES = [
    ("fin7_sentinelone_2024", "FIN7", "SentinelOne", "https://www.sentinelone.com/labs/fin7-reboot-cybercrime-gang-enhances-ops-with-new-edr-bypasses-and-automated-attacks/"),
    ("turla_talos_2024", "Waterbug", "Cisco Talos", "https://blog.talosintelligence.com/tinyturla-next-generation/"),
    ("turla_talos_2023", "Waterbug", "Cisco Talos", "https://blog.talosintelligence.com/tinyturla-full-kill-chain/"),
    ("sea_vigilance_2014", "SEA", "Vigilance (IntelCrawler summary)", "https://vigilance-securitymagazine.com/news/top-categories/viewpoints/4021-analysis-into-the-syrian-electronic-armys-activities-and-techniques"),
    ("sea_securityaffairs_2014", "SEA", "Security Affairs", "https://securityaffairs.com/23339/hacking/intelcrawler-profiled-syrian-electronic-army-group.html"),
    ("apt28_cisa_2025", "APT28", "CISA", "https://www.cisa.gov/news-events/cybersecurity-advisories/aa25-141a"),
    ("apt28_unit42_2024", "APT28", "Unit 42", "https://unit42.paloaltonetworks.com/fighting-ursa-car-for-sale-phishing-lure/"),
    ("lazarus_cisa_2022", "Hidden Cobra", "CISA", "https://www.cisa.gov/news-events/cybersecurity-advisories/aa22-108a"),
    ("lazarus_unit42_2023", "Hidden Cobra", "Unit 42", "https://unit42.paloaltonetworks.com/two-campaigns-by-north-korea-bad-actors-target-job-hunters/"),
    ("silence_groupib_2019", "Silence", "Group-IB", "https://www.group-ib.com/blog/silence/"),
    ("magecart_malwarebytes_2026", "MageCart", "Malwarebytes", "https://www.malwarebytes.com/blog/news/2026/01/online-shoppers-at-risk-as-magecart-skimming-hits-major-payment-networks"),
    ("magecart_silentpush_2025", "MageCart", "Silent Push", "https://www.silentpush.com/blog/magecart"),
    ("rocke_unit42_2019", "Rocke", "Unit 42", "https://unit42.paloaltonetworks.com/malware-used-by-rocke-group-evolves-to-evade-detection-by-cloud-security-products/"),
    ("rocke_intezer_2019", "Rocke", "Intezer", "https://research.intezer.com/blog/2019/05/technical-analysis-cryptocurrency-mining-war-on-the-cloud/"),
    ("patchwork_malwarebytes_2022", "Patchwork", "Malwarebytes", "https://www.malwarebytes.com/blog/threat-intelligence/2022/01/patchwork-apt-caught-in-its-own-web"),
    ("tick_eset_2023", "Tick", "ESET", "https://www.welivesecurity.com/2023/03/14/slow-ticking-time-bomb-tick-apt-group-dlp-software-developer-east-asia/"),
    ("quedagh_eset_2016", "Quedagh", "ESET", "https://www.welivesecurity.com/2016/01/03/blackenergy-sshbeardoor-details-2015-attacks-ukrainian-news-media-electric-industry/"),
    ("muddywater_cisa_2022", "MuddyWater", "CISA", "https://www.cisa.gov/news-events/cybersecurity-advisories/aa22-055a"),
    ("muddywater_checkpoint_2024", "MuddyWater", "Check Point", "https://research.checkpoint.com/2024/new-bugsleep-backdoor-deployed-in-recent-muddywater-campaigns/"),
    ("apt29_cisa_2024", "APT29", "CISA", "https://www.cisa.gov/news-events/cybersecurity-advisories/aa24-057a"),
    ("apt29_cisa_2023", "APT29", "CISA", "https://www.cisa.gov/news-events/cybersecurity-advisories/aa23-347a"),
    ("apt29_microsoft_2024", "APT29", "Microsoft", "https://www.microsoft.com/en-us/security/blog/2024/10/29/midnight-blizzard-conducts-large-scale-spear-phishing-campaign-using-rdp-files/"),
    ("energeticbear_cisa_2020", "Energetic Bear", "CISA", "https://www.cisa.gov/news-events/cybersecurity-advisories/aa20-296a"),
    ("energeticbear_cisa_2018", "Energetic Bear", "CISA", "https://www.cisa.gov/news-events/alerts/2018/03/15/russian-government-cyber-activity-targeting-energy-and-other-critical-infrastructure-sectors"),
    ("ta505_cisa_2023", "TA505", "CISA", "https://www.cisa.gov/news-events/cybersecurity-advisories/aa23-158a"),
    ("apt10_securelist_2021", "APT10", "Kaspersky", "https://securelist.com/apt10-sophisticated-multi-layered-loader-ecipekac-discovered-in-a41apt-campaign/101519/"),
    ("winnti_eset_2020", "Winnti Group", "ESET", "https://www.welivesecurity.com/2020/01/31/winnti-group-targeting-universities-hong-kong/"),
    ("bitter_proofpoint_2024", "蔓灵花", "Proofpoint", "https://www.proofpoint.com/us/blog/threat-insight/hidden-plain-sight-ta397s-new-attack-chain-delivers-espionage-rats"),
    ("molerats_proofpoint_2023", "Molerats", "Proofpoint", "https://www.proofpoint.com/us/blog/threat-insight/ta402-uses-complex-ironwind-infection-chains-target-middle-east-based-government"),
    ("darkhotel_ptsecurity_2024", "Darkhotel", "Positive Technologies", "https://global.ptsecurity.com/en/research/pt-esc-threat-intelligence/darkhotel-a-cluster-of-groups-united-by-common-techniques/"),
    ("darkhotel_securelist_2015", "Darkhotel", "Kaspersky", "https://securelist.com/darkhotels-attacks-in-2015/71713/"),
    ("lamberts_securelist_2017", "Lamberts", "Kaspersky", "https://securelist.com/unraveling-the-lamberts-toolkit/77990/"),
    ("scarab_malwarebytes_2018", "Scarab", "Malwarebytes", "https://www.malwarebytes.com/blog/news/2018/01/scarab-ransomware-new-variant-changes-tactics"),
    ("nitro_paloalto_2014", "Nitro", "Unit 42", "https://unit42.paloaltonetworks.com/new-indicators-compromise-apt-group-nitro-uncovered/"),
    ("apt1_mandiant_2013", "APT1", "Mandiant", "https://cs.brown.edu/courses/cs180/sources/2013_Mandiant_APT1_Report.pdf"),
    ("twoforone_securelist_2019", "TwoForOne", "Kaspersky", "https://securelist.com/platinum-is-back/91135/"),
]

UA = {"User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) "
                    "Chrome/124.0 Safari/537.36", "Accept-Language": "en"}


def text_of(html: str) -> str:
    soup = BeautifulSoup(html, "lxml")
    for tag in soup(["script", "style", "noscript", "nav", "header", "footer", "aside", "form", "svg", "button"]):
        tag.decompose()
    candidates = soup.find_all(["article", "main"]) + [soup.body or soup]
    root = max(candidates, key=lambda el: len(el.get_text(" ", strip=True)) if el.name == "body" else
               1.4 * len(el.get_text(" ", strip=True)))      # prefer the article when it holds most of the text
    blocks = []
    for el in root.find_all(["h1", "h2", "h3", "h4", "p", "li", "td", "pre", "blockquote"]):
        if el.find(["p", "li", "td"]):            # keep only the innermost text blocks
            continue
        t = re.sub(r"\s+", " ", el.get_text(" ", strip=True)).strip()
        if t:
            blocks.append(t)
    return "\n".join(dict.fromkeys(blocks))


def main() -> None:
    only = set(sys.argv[1:])
    (OUT / "reports").mkdir(parents=True, exist_ok=True)
    path = OUT / "sources.json"
    record = json.loads(path.read_text(encoding="utf-8")) if path.exists() else {}
    for rid, group, publisher, url in SOURCES:
        if only and rid not in only:
            continue
        try:
            r = requests.get(url, headers=UA, timeout=40)
            if r.ok and (url.endswith(".pdf") or r.headers.get("content-type", "").startswith("application/pdf")):
                import pymupdf
                doc = pymupdf.open(stream=r.content, filetype="pdf")
                text = "\n".join(page.get_text() for page in doc)
            elif r.ok and url.endswith(".txt"):
                r.encoding = r.encoding or "utf-8"
                text = r.text
            else:
                text = text_of(r.text) if r.ok else ""
            status = r.status_code
        except requests.RequestException as e:
            text, status = "", f"{type(e).__name__}"
        ok = len(text) > 1500
        if ok:
            (OUT / "reports" / f"{rid}.txt").write_text(text, encoding="utf-8")
        record[rid] = {"group": group, "publisher": publisher, "url": url, "http": status, "chars": len(text), "ok": ok}
        print(f"{rid:32s} {status} {len(text):7d} {'ok' if ok else 'FAILED'}", flush=True)
        time.sleep(1)
    path.write_text(json.dumps(record, indent=1, ensure_ascii=False), encoding="utf-8")


if __name__ == "__main__":
    main()
