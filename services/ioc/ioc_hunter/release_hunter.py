"""IOCHunter as the authors ran it for their released IOC graphs (github.com/MuscleFish/ThreatMAMBA,
ioc_graphs_final.jsonl and ioc_aggregate_final.json, uploaded 2026-12-05).

    hunt(seeds, fetcher=Fetcher(), policy=Policy()) -> {"nodes": [...], "edges": [...], "stats": {...}, "steps": [...]}

The paper's Algorithm 1 is kept (algorithm1.py is not changed). This module is a second hunter, set up the way the
authors' release says their graphs were made:

[Paper data] taken from the authors' released files
  * sources: AlienVault OTX and RapidDNS only ("sources": ["rapiddns", "otx"]);
  * methods, by the names in the file: pulse_cooccurrence_lookup (94% of their edges), passive_dns_lookup,
    url_list_lookup (OTX); subdomain_lookup, reverse_ip_lookup, domain_dns_lookup (RapidDNS);
  * selector "prior" (no LLM call: selector_calls = 0 in every record);
  * what is looked up, from the node fields tried_time: hashes and URLs once (pulse co-occurrence), IPs and domains
    with every method that takes them; CVEs and e-mail addresses never (tried_time 0 for all 552 of them);
  * budget per report: max_calls_per_report 100, max_nodes_per_report 100, max_edges_per_call 5;
  * novel_policy "add_all": a new IOC found by a lookup is added (one edge each: their 1,228 novel nodes come with
    exactly 1,228 edges that are not closed-loop), and is hunted in turn while the budget lasts;
  * closed-loop edges: an edge whose two ends are both already in the graph (O); these are most of their edges;
  * node fields tried_time / coverage = Algorithm 1's T and C.
[Paper] Algorithm 1: IOCs are taken in report order (then the hunted ones), each one up to T_try = 5 rounds, and
  methods are ranked by Eq. 1, s = C_m/(T_m+1e-6) + alpha*sqrt(ln(sum T)/(T_m+1e-6)).
[Ours] where neither the paper nor the release says it:
  * the prior: one fixed rating per (IOC type, method), from how often each method gave the authors an edge; a method
    is ranked by Eq. 1 + rating/100, so the prior decides while Eq. 1 has no history yet;
  * line 26 as in the paper: a lookup is admitted only when its outputs meet O - O_used (an IOC still waiting); then
    its edges go to IOCs already in O first, then to new IOCs (add_all), at most max_edges_per_call in all;
  * pulse co-occurrence: the IOC's OTX pulses (at most MAX_PULSES, smallest first: a 10,000-indicator feed pulse
    links everything to everything) and up to MAX_PULSE_PAGES pages of each pulse's indicators. The edges of one
    call go to IOCs already in O first, then to the IOCs that share the most pulses with it;
  * private / reserved addresses and well-known public sites are not looked up (algorithm1.unhuntable);
  * every answer is cached on disk, so a rerun asks nobody again.
The OTX key is read from OTX_API_KEY at call time and never written anywhere.
"""
from __future__ import annotations

import hashlib
import html
import json
import math
import os
import re
import time
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass, field
from pathlib import Path

from .algorithm1 import unhuntable
from .models import normalize

ALPHA = math.sqrt(2)
T_TRY = 5
MAX_PULSES = 5
MAX_PULSE_PAGES = 2
OTX = "https://otx.alienvault.com/api/v1"
RAPIDDNS = "https://rapiddns.io"
CACHE = Path(__file__).resolve().parents[1] / "output" / "release_cache"

# The authors' node types (node_type in their file) and our IOC types.
NODE_TYPE = {"md5": "IOC-Fingerprint/Signature", "sha1": "IOC-Fingerprint/Signature",
             "sha256": "IOC-Fingerprint/Signature", "domain": "IOC-Domain", "url": "IOC-URL/Path",
             "ipv4": "IOC-IP Address", "ipv6": "IOC-IP Address", "cve": "IOC-Vulnerability", "email": "IOC-Email"}
OTX_TYPE = {"FileHash-MD5": "md5", "FileHash-SHA1": "sha1", "FileHash-SHA256": "sha256", "IPv4": "ipv4",
            "IPv6": "ipv6", "domain": "domain", "hostname": "domain", "URL": "url", "CVE": "cve", "email": "email"}
OTX_SECTION = {"md5": "file", "sha1": "file", "sha256": "file", "ipv4": "IPv4", "ipv6": "IPv6", "domain": "domain",
               "url": "url", "cve": "cve"}

# method -> (source, IOC types it takes)
METHODS = {
    "pulse_cooccurrence_lookup": ("AlienVault OTX", {"md5", "sha1", "sha256", "domain", "url", "ipv4", "ipv6"}),
    "passive_dns_lookup": ("AlienVault OTX", {"domain", "ipv4", "ipv6"}),
    "url_list_lookup": ("AlienVault OTX", {"domain", "ipv4", "ipv6"}),
    "subdomain_lookup": ("RapidDNS", {"domain"}),
    "reverse_ip_lookup": ("RapidDNS", {"ipv4"}),
    "domain_dns_lookup": ("RapidDNS", {"domain"}),
}
# [Ours] the prior, from the authors' edges by method (7,213 / 257 / 165 / 33 / 27 / 13)
PRIOR = {"pulse_cooccurrence_lookup": 90, "passive_dns_lookup": 70, "url_list_lookup": 60,
         "subdomain_lookup": 40, "reverse_ip_lookup": 40, "domain_dns_lookup": 40}


@dataclass
class Policy:
    """The authors' released policy (ioc_aggregate_final.json)."""
    max_calls: int = 100
    max_nodes: int = 100
    max_edges_per_call: int = 5
    novel_policy: str = "add_all"            # "add_all" or "none" (closed-loop edges only)
    sources: tuple[str, ...] = ("rapiddns", "otx")


def ioc_key(kind: str, value: str) -> tuple[str, str]:
    """(type, normalised value); CVE and e-mail are kept as written, upper / lower case."""
    if kind == "cve":
        return kind, value.strip().upper()
    if kind == "email":
        return kind, value.strip().lower()
    return kind, normalize(kind, value)


class FetchError(Exception):
    pass


@dataclass
class Fetcher:
    """HTTP GET with a disk cache. OTX needs OTX_API_KEY; RapidDNS is a public web page."""
    cache: Path = CACHE
    pause: float = 0.3
    calls: int = 0           # requests that really went out (cache misses)

    def get(self, url: str, *, otx: bool = False) -> str:
        path = self.cache / (hashlib.sha256(url.encode()).hexdigest() + ".json")
        if path.exists():
            return json.loads(path.read_text(encoding="utf-8"))["body"]
        headers = {"User-Agent": "Mozilla/5.0 (research IOC hunter)"}
        if otx:
            key = os.environ.get("OTX_API_KEY", "")
            if not key:
                raise FetchError("OTX_API_KEY is not set")
            headers["X-OTX-API-KEY"] = key
        for attempt in range(6):
            time.sleep(self.pause)
            try:
                with urllib.request.urlopen(urllib.request.Request(url, headers=headers), timeout=60) as r:
                    body = r.read().decode("utf-8", "replace")
                break
            except urllib.error.HTTPError as exc:
                if exc.code == 404:
                    body = ""
                    break
                if exc.code in (429, 500, 502, 503, 504):
                    time.sleep(min(float(exc.headers.get("retry-after") or 15 * (attempt + 1)), 600))
                    continue
                raise FetchError(f"HTTP {exc.code}") from None
            except (urllib.error.URLError, TimeoutError, ConnectionError):
                time.sleep(10 * (attempt + 1))
        else:
            raise FetchError("no answer after 6 attempts")
        self.calls += 1
        self.cache.mkdir(parents=True, exist_ok=True)
        path.write_text(json.dumps({"url": url.split("?")[0] if otx else url, "body": body}), encoding="utf-8")
        return body

    def json(self, url: str) -> dict:
        body = self.get(url, otx=True)
        try:
            return json.loads(body) if body else {}
        except json.JSONDecodeError:
            return {}


# ----------------------------------------------------------------- the six lookups: -> [(type, value, evidence)]
def _otx_general(f: Fetcher, kind: str, value: str) -> dict:
    sec = OTX_SECTION[kind]
    return f.json(f"{OTX}/indicators/{sec}/{urllib.parse.quote(value, safe='')}/general")


def pulse_cooccurrence(f: Fetcher, kind: str, value: str) -> list[tuple[str, str, dict]]:
    pulses = (_otx_general(f, kind, value).get("pulse_info") or {}).get("pulses") or []
    pulses = sorted(pulses, key=lambda p: (p.get("indicator_count") or 10 ** 9))[:MAX_PULSES]
    found: dict[tuple[str, str], list[str]] = {}
    for p in pulses:
        for page in range(1, MAX_PULSE_PAGES + 1):
            d = f.json(f"{OTX}/pulses/{p['id']}/indicators?limit=500&page={page}")
            for x in d.get("results") or []:
                t = OTX_TYPE.get(x.get("type", ""))
                if not t:
                    continue
                try:
                    k = ioc_key(t, x["indicator"])
                except (ValueError, KeyError):
                    continue
                names = found.setdefault(k, [])
                if p.get("name", "") not in names:
                    names.append(p.get("name", ""))
            if not d.get("next"):
                break
    return [(t, v, {"pulse_count": len(n), "pulses": n}) for (t, v), n in found.items()]


def passive_dns(f: Fetcher, kind: str, value: str) -> list[tuple[str, str, dict]]:
    sec = OTX_SECTION[kind]
    d = f.json(f"{OTX}/indicators/{sec}/{urllib.parse.quote(value, safe='')}/passive_dns")
    out = []
    for r in d.get("passive_dns") or []:
        ev = {"hostname": r.get("hostname"), "address": r.get("address"), "asn": r.get("asn")}
        for cand in (r.get("hostname"), r.get("address")):
            for t in ("ipv4", "ipv6", "domain"):
                try:
                    out.append((*ioc_key(t, str(cand)), ev))
                    break
                except (ValueError, TypeError):
                    continue
    return out


def url_list(f: Fetcher, kind: str, value: str) -> list[tuple[str, str, dict]]:
    sec = OTX_SECTION[kind]
    d = f.json(f"{OTX}/indicators/{sec}/{urllib.parse.quote(value, safe='')}/url_list?limit=100&page=1")
    out = []
    for r in d.get("url_list") or []:
        try:
            out.append((*ioc_key("url", r.get("url", "")), {"date": r.get("date"), "http_code": r.get("httpcode")}))
        except ValueError:
            continue
    return out


def _rapiddns_rows(body: str) -> list[list[str]]:
    rows = []
    for tr in re.findall(r"<tr[^>]*>(.*?)</tr>", body, re.S | re.I):
        cells = [html.unescape(re.sub(r"<[^>]+>", "", c)).strip() for c in re.findall(r"<td[^>]*>(.*?)</td>", tr, re.S | re.I)]
        if cells:
            rows.append(cells)
    return rows


def _rapiddns(f: Fetcher, route: str, value: str) -> list[list[str]]:
    return _rapiddns_rows(f.get(f"{RAPIDDNS}/{route}/{urllib.parse.quote(value, safe='')}?full=1"))


def _dns_cell(cell: str) -> tuple[str, str] | None:
    for t in ("ipv4", "ipv6", "domain"):
        try:
            return ioc_key(t, cell)
        except ValueError:
            continue
    return None


def subdomain(f: Fetcher, kind: str, value: str) -> list[tuple[str, str, dict]]:
    out = []
    for r in _rapiddns(f, "subdomain", value):          # columns: domain, address, type, date
        if len(r) >= 3 and (k := _dns_cell(r[0])) and k[0] == "domain" and k[1] != value:
            out.append((*k, {"address": r[1], "date": r[3] if len(r) > 3 else "", "record_type": r[2]}))
    return out


def reverse_ip(f: Fetcher, kind: str, value: str) -> list[tuple[str, str, dict]]:
    out = []
    for r in _rapiddns(f, "sameip", value):
        if len(r) >= 3 and (k := _dns_cell(r[0])) and k[0] == "domain":
            out.append((*k, {"address": value, "date": r[3] if len(r) > 3 else "", "record_type": r[2]}))
    return out


def domain_dns(f: Fetcher, kind: str, value: str) -> list[tuple[str, str, dict]]:
    out = []
    for r in _rapiddns(f, "s", value):
        if len(r) >= 3 and r[0].lower().rstrip(".") == value and (k := _dns_cell(r[1])) and k[0] in {"ipv4", "ipv6"}:
            out.append((*k, {"domain": value, "date": r[3] if len(r) > 3 else "", "record_type": r[2]}))
    return out


LOOKUP = {"pulse_cooccurrence_lookup": pulse_cooccurrence, "passive_dns_lookup": passive_dns,
          "url_list_lookup": url_list, "subdomain_lookup": subdomain, "reverse_ip_lookup": reverse_ip,
          "domain_dns_lookup": domain_dns}


# ----------------------------------------------------------------- Algorithm 1 with the released policy
def eq1(tried: dict[str, int], cover: dict[str, int], methods: list[str]) -> dict[str, float]:
    total = sum(tried[m] for m in methods)
    explore = math.log(total) if total > 0 else 0.0
    return {m: cover[m] / (tried[m] + 1e-6) + ALPHA * math.sqrt(explore / (tried[m] + 1e-6)) for m in methods}


def methods_for(kind: str, policy: Policy) -> list[str]:
    src = {"otx": "AlienVault OTX", "rapiddns": "RapidDNS"}
    allowed = {src[s] for s in policy.sources}
    return [m for m, (s, types) in METHODS.items() if kind in types and s in allowed]


def hunt(seeds: list[dict], fetcher: Fetcher | None = None, policy: Policy | None = None, lookup=None) -> dict:
    """seeds: [{"value", "type", "context"}] in report order. lookup(method, type, value) can replace the web."""
    f = fetcher or Fetcher()
    pol = policy or Policy()
    run = lookup or (lambda m, t, v: LOOKUP[m](f, t, v))
    nodes: dict[tuple[str, str], dict] = {}
    for i, s in enumerate(seeds):
        try:
            k = ioc_key(s["type"], s["value"])
        except (ValueError, KeyError):
            continue
        nodes.setdefault(k, {"value": k[1], "ioc_type": k[0], "node_type": NODE_TYPE.get(k[0], "IOC"),
                             "origin": "cti", "position": i, "tried_time": 0, "coverage": 0, "found_by": "",
                             "parent": "", "context": s.get("context", "")})
    order = list(nodes)
    used: set = set()
    tried = {m: 0 for m in METHODS}
    cover = {m: 0 for m in METHODS}
    edges: dict[tuple, dict] = {}
    steps, calls, stopped, dropped = [], 0, None, 0
    while stopped is None:
        o = next((x for x in order if x not in used), None)                      # line 5
        if o is None:
            break
        used.add(o)                                                               # line 11
        node = nodes[o]
        why = unhuntable(o[0], o[1]) if o[0] in {"ipv4", "ipv6", "domain", "url"} else ""
        avail = methods_for(o[0], pol)
        if why or not avail:
            steps.append({"ioc": o[1], "skipped": why or "no method for this type"})
            continue
        done: set[str] = set()
        for t in range(T_TRY):                                                    # line 13
            left = [m for m in avail if m not in done]
            if not left:
                break
            if calls >= pol.max_calls:
                stopped = "max_calls"
                break
            s = eq1(tried, cover, avail)                                          # lines 15-21 + prior
            m = max(left, key=lambda x: s[x] + PRIOR[x] / 100)
            done.add(m)
            try:
                outs = run(m, o[0], o[1])                                         # line 25
            except FetchError as exc:
                steps.append({"ioc": o[1], "method": m, "error": str(exc)})
                continue
            calls += 1
            tried[m] += 1                                                         # line 37
            node["tried_time"] += 1
            outs = [(tt, v, ev) for tt, v, ev in outs if (tt, v) != o]
            closed = [x for x in outs if (x[0], x[1]) in nodes]
            novel = [x for x in outs if (x[0], x[1]) not in nodes]
            if not any((x[0], x[1]) not in used for x in closed):                 # line 26: O' meets O - O_used?
                steps.append({"ioc": o[1], "method": m, "outputs": len(outs), "closed": len(closed), "edges": 0})
                continue
            rank = lambda x: -(x[2].get("pulse_count", 1) if isinstance(x[2], dict) else 1)
            closed.sort(key=rank)
            novel.sort(key=rank)
            picked = [x for x in closed if tuple(sorted([o, (x[0], x[1])])) + (m,) not in edges]
            picked = picked[:pol.max_edges_per_call]
            if pol.novel_policy == "add_all":
                for x in novel:
                    if len(picked) >= pol.max_edges_per_call:
                        break
                    if len(nodes) >= pol.max_nodes:
                        dropped += 1
                        continue
                    k = (x[0], x[1])
                    nodes[k] = {"value": x[1], "ioc_type": x[0], "node_type": NODE_TYPE.get(x[0], "IOC"),
                                "origin": "hunted", "position": -1, "tried_time": 0, "coverage": 0,
                                "found_by": m, "parent": o[1], "context": ""}
                    order.append(k)
                    picked.append(x)
            for x in picked:                                                      # line 31
                k = (x[0], x[1])
                a, b = sorted([o, k])
                edges[(a, b, m)] = {"src": o[1], "dst": x[1], "src_type": o[0], "dst_type": x[0], "method": m,
                                    "source": METHODS[m][0], "closed_loop": nodes[k]["origin"] != "hunted"
                                    or nodes[k]["parent"] != o[1],
                                    "src_origin": node["origin"], "dst_origin": nodes[k]["origin"], "evidence": x[2]}
            steps.append({"ioc": o[1], "method": m, "outputs": len(outs), "closed": len(closed), "edges": len(picked)})
            if picked:
                cover[m] += 1                                                     # line 34
                node["coverage"] += 1
    stats = {"nodes": len(nodes), "seed_nodes": sum(n["origin"] == "cti" for n in nodes.values()),
             "novel_nodes": sum(n["origin"] == "hunted" for n in nodes.values()), "edges": len(edges),
             "closed_loop_edges": sum(e["closed_loop"] for e in edges.values()),
             "edges_between_seeds": sum(e["src_origin"] == e["dst_origin"] == "cti" for e in edges.values()),
             "calls": calls, "novel_dropped": dropped, "stopped": stopped, "selector": "prior",
             "edges_by_method": {m: sum(e["method"] == m for e in edges.values()) for m in METHODS
                                 if any(e["method"] == m for e in edges.values())}}
    return {"nodes": [{"node_id": f"{n['node_type']}:{n['value']}", **n} for n in nodes.values()],
            "edges": list(edges.values()), "stats": stats, "steps": steps,
            "history": {"tried": tried, "coverage": cover}, "policy": pol.__dict__}
