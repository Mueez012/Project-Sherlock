"""How often does a D2 report mention the group it is labelled with (by name or a well-known alias)?

  python -m cta.d2_label_check     -> runs/cta_full/d2_label_check.json

A report that never names its group is not necessarily wrong (a report can describe a group's malware without
the group name), but a label whose reports rarely name it, or are about something else that shares the word
(Discord "Nitro", the "sea"), suggests the dataset's labels were partly found by keyword. Aliases: MITRE ATT&CK
group pages and common vendor names.
"""
from __future__ import annotations

import json
import re
from collections import Counter
from pathlib import Path

SERVICE = Path(__file__).resolve().parents[1]
REPO = SERVICE.parents[1]

ALIASES = {
    "FIN7": ["fin7", "carbanak", "carbon spider", "sangria tempest", "navigator group"],
    "Waterbug": ["waterbug", "turla", "snake", "uroburos", "venomous bear", "krypton", "secret blizzard"],
    "SEA": ["syrian electronic army", r"\bsea\b hack", "syrian hackers"],
    "APT28": ["apt28", "apt 28", "fancy bear", "sofacy", "sednit", "strontium", "pawn storm", "forest blizzard"],
    "Hidden Cobra": ["hidden cobra", "lazarus", "apt38", "guardians of peace", "zinc", "diamond sleet", "north korea"],
    "Silence": ["silence group", "silence apt", "silence gang", "silence hackers", "truebot", r"\bsilence\b"],
    "MageCart": ["magecart", "skimmer", "skimming"],
    "Rocke": ["rocke", "iron group"],
    "Patchwork": ["patchwork", "dropping elephant", "chinastrats", "monsoon"],
    "TwoForOne": ["twoforone", "two for one", "platinum"],
    "Tick": [r"\btick\b", "bronze butler", "redbaldknight"],
    "Quedagh": ["quedagh", "blackenergy", "sandworm"],
    "Scarab": ["scarab"],
    "MuddyWater": ["muddywater", "muddy water", "seedworm", "static kitten", "mercury", "mango sandstorm"],
    "APT29": ["apt29", "apt 29", "cozy bear", "the dukes", "nobelium", "midnight blizzard", "cozyduke"],
    "Energetic Bear": ["energetic bear", "dragonfly", "crouching yeti", "berserk bear", "havex"],
    "Nitro": [r"\bnitro\b"],
    "TA505": ["ta505", "clop", "cl0p", "dridex", "evil corp", "flawedammyy"],
    "APT1": ["apt1", "apt 1", "comment crew", "comment panda", "unit 61398"],
    "Darkhotel": ["darkhotel", "dark hotel", "dubnium", "tapaoux"],
    "Winnti Group": ["winnti", "apt41", "barium", "wicked panda"],
    "蔓灵花": ["蔓灵花", "bitter", "t-apt-17", "ta397"],
    "Molerats": ["molerats", "gaza cybergang", "ta402", "extreme jackal"],
    "APT10": ["apt10", "apt 10", "menupass", "stone panda", "cloud hopper"],
    "Lamberts": ["lamberts", "longhorn", "the lambert"],
}
NARROW = {  # the exact meaning: the APT itself, not a word it shares with something else
    "Nitro": [r"nitro (?:attacks|group|apt|campaign|hackers)", "poison ivy"],
    "SEA": ["syrian electronic army"],
    "Lamberts": ["lamberts", "longhorn group", "longhorn malware", "vault 7"],
    "Scarab": ["scarab (?:apt|group|attackers)"],
    "Tick": ["tick group", "tick apt", "bronze butler", "redbaldknight"],
}


def main() -> None:
    groups = json.loads((REPO / "datasets" / "d2_model_ready" / "groups.json").read_text(encoding="utf-8"))
    total, named, narrow = Counter(), Counter(), Counter()
    for split in ("train", "valid", "test"):
        for line in (REPO / "datasets" / "d2_model_ready" / f"{split}.jsonl").read_text(encoding="utf-8").splitlines():
            d = json.loads(line)
            text = d["text"].lower()
            g = d["group"]
            total[g] += 1
            if any(re.search(a, text) for a in ALIASES[g]):
                named[g] += 1
            if any(re.search(a, text) for a in NARROW.get(g, ALIASES[g])):
                narrow[g] += 1
    rows = [{"group": x["group"], "reports": total[x["group"]],
             "mention_name_or_alias_pct": round(100 * named[x["group"]] / total[x["group"]], 1),
             "mention_the_apt_itself_pct": round(100 * narrow[x["group"]] / total[x["group"]], 1)} for x in groups]
    out = SERVICE / "runs" / "cta_full" / "d2_label_check.json"
    out.write_text(json.dumps(rows, indent=1, ensure_ascii=False), encoding="utf-8")
    for r in rows:
        print(f"{r['group']:16s} {r['reports']:4d}  any alias {r['mention_name_or_alias_pct']:5.1f}%   "
              f"the APT itself {r['mention_the_apt_itself_pct']:5.1f}%")


if __name__ == "__main__":
    main()
