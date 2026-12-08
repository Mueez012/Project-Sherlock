"""[ours, I1] IoA nodes (Indicators of Attack) for the CSKG: behaviour artefacts and the order they occur in.

  cd services/ttp
  python -m cta.ioa build --out runs/cta_full/ioa_nodes [--mask-names]

What an IoA node is (see reports/Graph_Improvement_Papers_IoA_and_More.md, I1). "IoA" is an industry term; the
peer-reviewed literature describes the same thing as behaviour beyond IoCs (Alam et al., LADDER, RAID 2023), attack-behaviour
graphs of system actions (Extractor, IEEE EuroS&P 2021; HOLMES, IEEE S&P 2019), ordered attack actions (ChronoCTI,
IEEE ICDM 2024) and behavioural event features for attribution (Trident, Computers & Security 171, 2026). Our design:

  1. BEHAVIOURS below: a fixed list of concrete attacker actions written in reports (a LOLBin or command, a registry
     autostart key, an API call, a file type the attacker runs ...). Each is a pattern over the sentence text and the
     ATT&CK techniques it implements (parent techniques, as our TTP labels; mapping from the ATT&CK technique pages).
  2. ARTEFACTS: concrete executable / script file names ("googleupdate.exe"), normalised to lower case, kept when they
     occur in at least 2 TRAINING reports and in at most 5% of them (a group's own tool names, not "cmd.exe").
     They have no technique mapping.
Edges (cta.graph): "performs" sentence <-> IoA (the sentences that show it), "implements" IoA <-> a technique node of
the report that the behaviour implements (ATT&CK mapping), "then" IoA -> IoA in the order they first occur (ChronoCTI's
before/after; directed like "temporal"). The vocabulary (behaviours, then artefacts) is the node id; each id gets a
learned embedding as the victim / word nodes do.
--mask-names: the 25 group names are blanked first (same check as V and W).

Output: <out>/<split>/<report_id>.npz in the cta.entities format (idx, w, ptr, rows, n), <out>/vocab.json (names in
id order), <out>/techniques.json (technique labels of each id), <out>/manifest.json.
"""
from __future__ import annotations

import argparse
import json
import re
import sys
from collections import Counter
from pathlib import Path

SERVICE = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(SERVICE))

from cta.entities import _reports, _save  # noqa: E402

# name -> (pattern, case-insensitive), techniques it implements (ATT&CK parent ids)
BEHAVIOURS: dict[str, tuple[str, list[str]]] = {
    # execution through interpreters
    "powershell": (r"\bpowershell(?:\.exe)?\b|\bpwsh\b|\.ps1\b", ["T1059"]),
    "powershell encoded command": (r"\s-(?:enc|encodedcommand|e)\s+[A-Za-z0-9+/=]{8,}|\s-encodedcommand\b|\s-enc\b", ["T1059", "T1027"]),
    "powershell hidden / bypass": (r"-w(?:indowstyle)?\s+hidden\b|-exec(?:utionpolicy)?\s+bypass\b|-nop\b", ["T1059", "T1564"]),
    "powershell download cradle": (r"downloadstring|downloadfile|invoke-webrequest|\biex\b|invoke-expression|net\.webclient", ["T1059", "T1105"]),
    "cmd.exe": (r"\bcmd(?:\.exe)?\s+/[ck]\b|\bcmd\.exe\b", ["T1059"]),
    "windows script host": (r"\b[wc]script(?:\.exe)?\b|\.vbs\b|\.vbe\b|\.jse?\b(?!on)|\.wsf\b", ["T1059"]),
    "batch file": (r"\.bat\b|\.cmd\b", ["T1059"]),
    "unix shell": (r"\b(?:bash|/bin/sh|sh -c|zsh)\b|\.sh\b", ["T1059"]),
    "python script": (r"\.py\b|\bpython(?:\d(?:\.\d+)?)?\s+-c\b", ["T1059"]),
    "office macro": (r"\bmacros?\b|\bvba\b|\.docm\b|\.xlsm\b|\.dotm\b|enable content", ["T1204", "T1059"]),
    "remote template injection": (r"template injection|\.dotm\b|attachedtemplate", ["T1221"]),
    "wmi": (r"\bwmic(?:\.exe)?\b|\bwmi\b|win32_process|windows management instrumentation", ["T1047"]),
    "wmi event subscription": (r"__eventfilter|commandlineeventconsumer|activescripteventconsumer|wmi (?:event )?subscription", ["T1546"]),
    # system binary proxy execution
    "mshta / hta": (r"\bmshta(?:\.exe)?\b|\.hta\b", ["T1218"]),
    "rundll32": (r"\brundll32(?:\.exe)?\b", ["T1218"]),
    "regsvr32": (r"\bregsvr32(?:\.exe)?\b|squiblydoo", ["T1218"]),
    "msiexec": (r"\bmsiexec(?:\.exe)?\b", ["T1218"]),
    "installutil / regasm / msbuild": (r"\b(?:installutil|regasm|regsvcs|msbuild)(?:\.exe)?\b", ["T1218", "T1127"]),
    # ingress / transfer
    "certutil": (r"\bcertutil(?:\.exe)?\b", ["T1105", "T1140"]),
    "bitsadmin": (r"\bbitsadmin(?:\.exe)?\b|\bbits job", ["T1197", "T1105"]),
    "curl / wget": (r"\b(?:curl|wget)\b", ["T1105"]),
    "urldownloadtofile": (r"urldownloadtofile|internetopenurl|winhttp|internetreadfile", ["T1105", "T1106"]),
    # persistence
    "scheduled task": (r"\bschtasks(?:\.exe)?\b|scheduled task|task scheduler", ["T1053"]),
    "cron": (r"\bcron(?:tab)?\b|/etc/cron", ["T1053"]),
    "service creation": (r"\bsc(?:\.exe)?\s+(?:create|config)\b|creates? (?:a )?(?:new )?service|installs? (?:itself as )?a service|new-service", ["T1543", "T1569"]),
    "run key": (r"\\currentversion\\run(?:once)?\b|\brun(?:once)? (?:registry )?keys?\b|registry run key", ["T1547"]),
    "startup folder": (r"startup folder|\\start menu\\programs\\startup", ["T1547"]),
    "winlogon key": (r"\\winlogon\b|\bwinlogon\b|userinit", ["T1547"]),
    "image file execution options": (r"image file execution options|\bifeo\b|accessibility features|sethc\.exe|utilman\.exe", ["T1546"]),
    "com hijacking": (r"inprocserver32|com hijack|\bclsid\b", ["T1546"]),
    "web shell": (r"web ?shells?|china chopper|\.aspx\b|\.jsp\b", ["T1505"]),
    "bootkit / mbr": (r"\bbootkit\b|master boot record|\bmbr\b|\buefi\b|\bvbr\b", ["T1542"]),
    # registry
    "registry modification": (r"\breg(?:\.exe)?\s+(?:add|delete)\b|\b(?:hklm|hkcu|hkey_[a-z_]+|hkcr)\\", ["T1112"]),
    "registry query": (r"\breg(?:\.exe)?\s+query\b", ["T1012"]),
    # defence evasion
    "dll side-loading": (r"side-?load(?:ing|ed|s)?|dll (?:search order )?hijack|search order hijack", ["T1574"]),
    "process injection": (r"process (?:hollowing|injection)|inject(?:s|ed|ing)? (?:itself |its code |code |a dll |the payload )?into|createremotethread|writeprocessmemory|virtualallocex|ntmapviewofsection|queueuserapc|reflective(?:ly)? (?:dll )?load", ["T1055"]),
    "native api": (r"\b(?:virtualalloc|loadlibrary[aw]?|getprocaddress|ntcreate\w+|zwcreate\w+|shellexecute\w*|createprocess[aw]?)\b", ["T1106"]),
    "base64 / xor encoding": (r"\bbase64\b|\bxor(?:ed)?\b|\brc4\b", ["T1027", "T1140"]),
    "uac bypass": (r"\buac bypass|bypass(?:es|ing)? (?:the )?uac|fodhelper|eventvwr\.exe|\bcmstp\b", ["T1548"]),
    "disable security tools": (r"set-mppreference|disablerealtimemonitoring|\bamsi\b|disables? (?:windows )?defender|tamper protection", ["T1562"]),
    "netsh": (r"\bnetsh(?:\.exe)?\b|portproxy", ["T1562", "T1090"]),
    "clear logs": (r"\bwevtutil\b|clear-eventlog|clears? (?:the )?(?:event |security )?logs?\b", ["T1070"]),
    "timestomp / file deletion": (r"timestomp|\bdel\s+/[fq]\b|\bsdelete\b|self-delet", ["T1070"]),
    "signed binary / certificate": (r"stolen (?:code[- ]signing )?certificate|code[- ]signing certificate|digitally signed", ["T1553"]),
    # credential access
    "lsass dump": (r"\blsass(?:\.exe)?\b|procdump|comsvcs\.dll|minidump|sekurlsa", ["T1003"]),
    "sam / ntds dump": (r"\bntds\.dit\b|\bsam hive\b|reg(?:\.exe)? save hklm\\sam|\bdcsync\b|secretsdump", ["T1003"]),
    "keylogging api": (r"getasynckeystate|setwindowshookex|getkeystate", ["T1056"]),
    # discovery
    "whoami": (r"\bwhoami\b", ["T1033"]),
    "systeminfo": (r"\bsysteminfo\b|\bhostname\b|\bver\b(?= &)", ["T1082"]),
    "network config discovery": (r"\bipconfig\b|\bifconfig\b|\barp -a\b|\broute print\b", ["T1016"]),
    "network connections discovery": (r"\bnetstat\b", ["T1049"]),
    "process discovery": (r"\btasklist\b|\bps aux\b|get-process", ["T1057"]),
    "account discovery": (r"\bnet(?:1)?\s+(?:user|group|localgroup|accounts)\b|get-aduser|\bdsquery\b", ["T1087", "T1069"]),
    "remote system discovery": (r"\bnet(?:1)?\s+view\b|\bnltest\b|\bping -n\b|\badfind\b", ["T1018", "T1482"]),
    "network share discovery": (r"\bnet(?:1)?\s+share\b|\bnet(?:1)?\s+use\b", ["T1135", "T1021"]),
    # lateral movement / execution remote
    "psexec": (r"\bpsexec(?:\.exe)?\b|\bpaexec\b", ["T1569", "T1570"]),
    "rdp": (r"\brdp\b|remote desktop|\bmstsc\b|\b3389\b", ["T1021"]),
    "winrm / remote powershell": (r"\bwinrm\b|enter-pssession|invoke-command", ["T1021"]),
    "ssh": (r"\bssh\b|authorized_keys", ["T1021"]),
    # impact / collection / exfiltration
    "shadow copy deletion": (r"\bvssadmin\b|shadow cop(?:y|ies)|wbadmin|bcdedit", ["T1490"]),
    "archive with password": (r"\b(?:rar|winrar|7-?zip|7z)(?:\.exe)?\b|\.rar\b|\.7z\b", ["T1560"]),
    "screen capture api": (r"bitblt|getdc\b|copyfromscreen", ["T1113"]),
    # command and control artefacts
    "named pipe": (r"named pipes?|\\\\\.\\pipe\\", ["T1559"]),
    "mutex": (r"\bmutex(?:es)?\b|\bmutant\b", []),
    "tor / proxy": (r"\btor\b|\.onion\b|\bsocks5?\b", ["T1090"]),
    "dns tunnelling / dga": (r"dns tunnel|domain generation algorithm|\bdga\b|txt records?", ["T1071", "T1568"]),
    "cloud / web service c2": (r"\bdropbox\b|google drive|onedrive|\bpastebin\b|\bgithub\b|telegram bot|\btwitter\b api", ["T1102"]),
    # user execution file types
    "lnk file": (r"\.lnk\b|shortcut file", ["T1204"]),
    "disk image file": (r"\.iso\b|\.img\b|\.vhdx?\b", ["T1204", "T1553"]),
    "screensaver / jar file": (r"\.scr\b|\.jar\b|\.chm\b", ["T1204"]),
}
FILE_RE = re.compile(r"(?<![\w.-])([\w-]{2,40}\.(?:exe|dll|sys|ps1|bat|vbs|js|hta|lnk|scr|jar|sh|py|ocx|cpl|tmp|dat))\b", re.I)
GENERIC_FILES = {"cmd.exe", "powershell.exe", "rundll32.exe", "regsvr32.exe", "explorer.exe", "svchost.exe", "mshta.exe",
                 "wscript.exe", "cscript.exe", "lsass.exe", "certutil.exe", "schtasks.exe", "msiexec.exe", "kernel32.dll",
                 "ntdll.dll", "user32.dll", "winword.exe", "excel.exe", "iexplore.exe", "chrome.exe", "node.js"}
MIN_DF, MAX_DF = 2, 0.05


def compiled() -> list[re.Pattern]:
    return [re.compile(p, re.I) for p, _ in BEHAVIOURS.values()]


def find(sentences: list[str], pats: list[re.Pattern], files: dict[str, int], mask=None) -> dict[int, list[int]]:
    """id -> sentences that show it; behaviours are ids 0..len(BEHAVIOURS)-1, artefact files after them."""
    out: dict[int, set[int]] = {}
    for i, s in enumerate(sentences):
        if mask is not None:
            s = mask.sub(" ", s)
        for k, p in enumerate(pats):
            if p.search(s):
                out.setdefault(k, set()).add(i)
        for m in FILE_RE.finditer(s):
            k = files.get(m.group(1).lower())
            if k is not None:
                out.setdefault(k, set()).add(i)
    return {k: sorted(v) for k, v in out.items()}


def file_vocab(train_reports: list[dict], mask=None) -> list[str]:
    df: Counter[str] = Counter()
    for r in train_reports:
        names = set()
        for s in r["sentences"]:
            if mask is not None:
                s = mask.sub(" ", s)
            names |= {m.group(1).lower() for m in FILE_RE.finditer(s)}
        df.update(names - GENERIC_FILES)
    hi = MAX_DF * len(train_reports)
    return sorted(f for f, c in df.items() if MIN_DF <= c <= hi)


def build_main(args) -> None:
    from cta.text_fusion import name_pattern

    mask = name_pattern() if args.mask_names else None
    reports = _reports()
    files = file_vocab(reports["train"], mask)
    names = list(BEHAVIOURS) + files
    file_id = {f: len(BEHAVIOURS) + k for k, f in enumerate(files)}
    pats = compiled()
    summary = {}
    for s, rs in reports.items():
        (args.out / s).mkdir(parents=True, exist_ok=True)
        with_ioa = nodes = beh = 0
        for r in rs:
            f = find(r["sentences"], pats, file_id, mask)
            keep = sorted(f)
            _save(args.out / s / f"{r['report_id']}.npz", keep, [1.0] * len(keep), [f[k] for k in keep],
                  len(r["sentences"]))
            with_ioa += bool(keep)
            nodes += len(keep)
            beh += sum(k < len(BEHAVIOURS) for k in keep)
        summary[s] = {"reports": len(rs), "with_ioa_pct": round(100 * with_ioa / len(rs), 1),
                      "ioa_nodes_per_report": round(nodes / len(rs), 2),
                      "behaviour_nodes_per_report": round(beh / len(rs), 2)}
    (args.out / "vocab.json").write_text(json.dumps(names, indent=0), encoding="utf-8")
    (args.out / "techniques.json").write_text(json.dumps([t for _, t in BEHAVIOURS.values()] + [[] for _ in files]),
                                              encoding="utf-8")
    (args.out / "manifest.json").write_text(json.dumps(
        {"kind": "ioa", "mask_names": args.mask_names, "n_behaviours": len(BEHAVIOURS), "n_files": len(files),
         "file_df": {"min_reports": MIN_DF, "max_share": MAX_DF, "fitted_on": "train"}, "splits": summary}, indent=1),
        encoding="utf-8")
    print(json.dumps(summary, indent=1), flush=True)


def main() -> None:
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = p.add_subparsers(dest="cmd", required=True)
    q = sub.add_parser("build")
    q.add_argument("--out", type=Path, required=True)
    q.add_argument("--mask-names", action="store_true")
    a = p.parse_args()
    {"build": build_main}[a.cmd](a)


if __name__ == "__main__":
    main()
