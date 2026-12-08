"""Clean D2's labels: keep a report only if it names the group it is labelled with (user's choice, 2026-11-20).

  python -m cta.d2_clean      -> runs/cta_full/prepared_clean/{train,valid,test}/*.npz  + clean_labels.json

Why: d2_label_check showed many D2 labels were found by a shared word, not by the group. "Waterbug" holds Cisco
marketing posts, "TwoForOne" holds "Platinum Sponsor" news, "Silence" holds any text with the word "silence",
"Scarab" holds weekly ransomware news about the Scarab *ransomware*, "Tick" holds "a box to tick".
Rule [ours, the paper does not clean D2]: a report stays if its text matches one of the group's specific names
below (MITRE ATT&CK group names and well-known vendor names), written so that ordinary words do not match
("platinum" alone, "silence" alone, "snake" alone, "tick" alone do not count; "platinum group", "silence gang",
"snake malware", "tick group" do). The original train / valid / test split is kept: each split is filtered, so the
clean test set is a subset of the original test set and no report moves between splits. All 25 outputs stay
(paper Eq. 17), even for groups with almost no clean reports.
"""
from __future__ import annotations

import json
import re
import shutil
from collections import Counter
from pathlib import Path

SERVICE = Path(__file__).resolve().parents[1]
REPO = SERVICE.parents[1]
D2 = REPO / "datasets" / "d2_model_ready"
SRC = SERVICE / "runs" / "cta_full" / "prepared"
DST = SERVICE / "runs" / "cta_full" / "prepared_clean"

G = r"(?:group|apt|gang|hackers|crew|attackers|actors?|threat|campaigns?|operations?|team|malware)"
NAMES = {
    "FIN7": [r"fin7", "carbanak", "carbon spider", "navigator group"],
    "Waterbug": ["waterbug", "turla", "uroburos", "venomous bear", "secret blizzard", rf"snake {G}",
                 r"snake (?:rootkit|implant)", rf"krypton {G}"],
    "SEA": ["syrian electronic army"],
    "APT28": [r"apt ?28", "fancy bear", "sofacy", "sednit", "strontium", "pawn storm", "forest blizzard"],
    "Hidden Cobra": ["hidden cobra", "lazarus", r"apt ?38", "guardians of peace", "diamond sleet", "north korea"],
    "Silence": [rf"silence {G}", r"silence\.downloader", "truebot"],
    "MageCart": ["magecart", r"(?:card|web|payment|online|digital|credit card|e-commerce) skimm"],
    "Rocke": [r"\brocke\b", r"iron cybercrime group"],
    "Patchwork": [rf"patchwork {G}", "dropping elephant", "chinastrats", rf"monsoon {G}"],
    "TwoForOne": ["twoforone", rf"platinum {G}", r"platinum(?:'s)? (?:is|has|uses|was)\b"],
    "Tick": [rf"\btick {G}", "bronze butler", "redbaldknight"],
    "Quedagh": ["quedagh", "blackenergy", "sandworm"],
    "Scarab": [rf"scarab {G}"],
    "MuddyWater": ["muddywater", "muddy water", "seedworm", "static kitten", "mango sandstorm"],
    "APT29": [r"apt ?29", "cozy bear", "the dukes", "nobelium", "midnight blizzard", "cozyduke"],
    "Energetic Bear": ["energetic bear", "dragonfly", "crouching yeti", "berserk bear", "havex"],
    "Nitro": [r"nitro (?:attacks|group|apt|campaign|hackers)", "poison ivy"],
    "TA505": ["ta505", r"\bclop\b", "cl0p", "dridex", "evil corp", "flawedammyy"],
    "APT1": [r"apt ?1\b", "comment crew", "comment panda", "unit 61398"],
    "Darkhotel": ["darkhotel", "dark hotel", "dubnium", "tapaoux"],
    "Winnti Group": ["winnti", r"apt ?41", rf"barium {G}", "wicked panda", "shadowpad"],
    "蔓灵花": ["蔓灵花", rf"bitter {G}", "t-apt-17", "ta397"],
    "Molerats": ["molerats", "gaza cybergang", "gaza hackers", "ta402", "extreme jackal"],
    "APT10": [r"apt ?10\b", "menupass", "stone panda", "cloud hopper"],
    "Lamberts": ["lamberts", "longhorn", "vault 7"],
}


def names_group(group: str, text: str) -> bool:
    t = text.lower()
    return any(re.search(p, t) for p in NAMES[group])


def main() -> None:
    groups = [g["group"] for g in json.loads((D2 / "groups.json").read_text(encoding="utf-8"))]
    before, after, kept = Counter(), Counter(), {}
    for split in ("train", "valid", "test"):
        out = DST / split
        if out.exists():
            shutil.rmtree(out)
        out.mkdir(parents=True)
        kept[split] = []
        for line in (D2 / f"{split}.jsonl").read_text(encoding="utf-8").splitlines():
            d = json.loads(line)
            before[(split, d["group"])] += 1
            src = SRC / split / f"{d['report_id']}.npz"
            if names_group(d["group"], d["text"]) and src.exists():
                shutil.copy2(src, out / src.name)
                after[(split, d["group"])] += 1
                kept[split].append(d["report_id"])
    rows = [{"group": g, **{f"{s}_{k}": c[(s, g)] for s in ("train", "valid", "test")
                            for k, c in (("before", before), ("after", after))}} for g in groups]
    (SERVICE / "runs" / "cta_full" / "clean_labels.json").write_text(
        json.dumps({"rule": __doc__.split("\n\n")[1], "names": NAMES, "per_group": rows, "kept_ids": kept},
                   indent=1, ensure_ascii=False), encoding="utf-8")
    print(f"{'group':16s} train  valid  test   (before -> after)")
    for r in rows:
        print(f"{r['group']:16s} " + "  ".join(f"{r[s + '_before']:3d}->{r[s + '_after']:3d}" for s in ("train", "valid", "test")))
    print("total", {s: f"{sum(before[(s, g)] for g in groups)}->{len(kept[s])}" for s in kept})


if __name__ == "__main__":
    main()
