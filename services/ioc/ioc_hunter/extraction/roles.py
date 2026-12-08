"""[Ours, Track A3] The role of each extracted IOC: attacker, victim, benign-reference or unclear.

The paper (III-A1) puts every IOC a report mentions into the graph. Real reports also name vendors, news sites,
victims and the publisher's own site, which are not attacker indicators. This module only LABELS each IOC; nothing
here removes an IOC or changes extraction. Callers decide what to do with the role (A5/A7: only attacker and unclear
IOCs become graph nodes, behind an option). Measured on the A1 annotated reports before it is switched on anywhere.

Order of the rules (the first one that fires wins):
  1. platform      the bare host of a public platform that attackers also abuse (github.com, pastebin.com,
                   drive.google.com ...)                                             -> benign-reference
                   A subdomain or a URL with a path on a platform skips the deny list and goes on to the cues.
  2. deny list     a well-known vendor, news, government, standards, sandbox or social site, or the report's own
                   publisher (host or any subdomain)                                 -> benign-reference
  3. private IP    private, loopback, link-local or reserved addresses               -> unclear
  4. attacker cue  within 100 characters of the IOC: "C2", "hosted on", "downloaded from", "beacons to",
                   "emails sent from" ...                                            -> attacker
  5. victim cue    within 40 characters BEFORE the IOC: "targeted", "victim", "customers of" ... -> victim
  6. IOC list      the IOC sits in a line or row that is mostly indicators (an appendix) -> attacker
  7. reference cue "according to", "blog", "published", a citation mark "[3]" ...   -> benign-reference
  8. file hash     a hash with no other cue: reports list hashes of malware samples   -> attacker
  9. otherwise                                                                         -> unclear
Defanged values need no work here: IOCFinder already refangs hxxp, [.], (.), {.}, [dot], [at], (at), [:]
(tests/test_roles.py checks this).
"""
from __future__ import annotations

import ipaddress
import re
from dataclasses import dataclass
from urllib.parse import urlsplit

from .pipeline import is_indicator_list_line

ROLES = ("attacker", "victim", "benign-reference", "unclear")

# Host and every subdomain are references: nobody but the owner controls them.
DENY = {
    # security vendors and research labs
    "kaspersky.com", "securelist.com", "symantec.com", "broadcom.com", "mcafee.com", "trellix.com", "fireeye.com",
    "mandiant.com", "crowdstrike.com", "paloaltonetworks.com", "unit42.paloaltonetworks.com", "trendmicro.com",
    "sophos.com", "eset.com", "welivesecurity.com", "talosintelligence.com", "cisco.com", "proofpoint.com",
    "checkpoint.com", "fortinet.com", "fortiguard.com", "bitdefender.com", "f-secure.com", "withsecure.com",
    "malwarebytes.com", "avast.com", "avg.com", "norton.com", "zscaler.com", "sentinelone.com", "recordedfuture.com",
    "secureworks.com", "rapid7.com", "tenable.com", "qualys.com", "group-ib.com", "positive.com", "ptsecurity.com",
    "drweb.com", "volexity.com", "citizenlab.ca", "clearskysec.com", "cybereason.com", "elastic.co", "lookout.com",
    "akamai.com", "cloudflare.com", "imperva.com", "netscout.com", "arbornetworks.com", "anomali.com", "intezer.com",
    "huntress.com", "redcanary.com", "deepinstinct.com", "cyble.com", "socradar.io", "darktrace.com", "vmware.com",
    "carbonblack.com", "blackberry.com", "cylance.com", "threatconnect.com", "mimecast.com", "abnormalsecurity.com",
    "sekoia.io", "nccgroup.com", "fox-it.com", "kroll.com", "ibm.com", "securityintelligence.com", "ahnlab.com",
    "microsoft.com", "google.com", "blog.google", "apple.com", "adobe.com", "oracle.com", "mozilla.org",
    # security news and blogs
    "bleepingcomputer.com", "threatpost.com", "securityaffairs.co", "securityaffairs.com", "thehackernews.com",
    "darkreading.com", "securityweek.com", "zdnet.com", "therecord.media", "krebsonsecurity.com", "wired.com",
    "arstechnica.com", "theregister.com", "theregister.co.uk", "infosecurity-magazine.com", "helpnetsecurity.com",
    "cyberscoop.com", "csoonline.com", "techcrunch.com", "reuters.com", "bbc.co.uk", "bbc.com", "nytimes.com",
    "washingtonpost.com", "theguardian.com", "bloomberg.com", "forbes.com", "cnn.com", "vice.com", "schneier.com",
    "sans.org", "isc.sans.edu", "packetstormsecurity.com", "exploit-db.com", "databreaches.net", "hackread.com",
    "scmagazine.com", "infosecinstitute.com", "govinfosecurity.com", "bankinfosecurity.com", "inforisktoday.com",
    # government, CERTs, standards and reference sites
    "cisa.gov", "us-cert.gov", "fbi.gov", "ic3.gov", "justice.gov", "nsa.gov", "ncsc.gov.uk", "cert.org",
    "cert.gov.ua", "jpcert.or.jp", "nist.gov", "mitre.org", "cve.org", "first.org", "europol.europa.eu",
    "enisa.europa.eu", "w3.org", "ietf.org", "iana.org", "wikipedia.org", "archive.org", "who.int",
    # sandboxes and scanners
    "virustotal.com", "hybrid-analysis.com", "any.run", "app.any.run", "joesandbox.com", "urlscan.io", "shodan.io",
    "censys.io", "abuse.ch", "malwarebazaar.abuse.ch", "urlhaus.abuse.ch", "otx.alienvault.com", "alienvault.com",
    "threatfox.abuse.ch", "malshare.com", "triage.hatching.io", "tria.ge",
    # social media and link shorteners (they point at the platform)
    "twitter.com", "x.com", "t.co", "facebook.com", "linkedin.com", "lnkd.in", "instagram.com", "youtube.com",
    "youtu.be", "reddit.com", "medium.com", "bit.ly", "goo.gl", "tinyurl.com", "ow.ly",
    # documentation placeholders
    "example.com", "example.org", "example.net",
}

# Platforms attackers abuse: only the bare host (or www.) counts as a reference; subdomains and URLs with a path are
# judged by the cue rules ("evil.blob.core.windows.net", "pastebin.com/raw/xyz" stay).
PLATFORMS = {
    "github.com", "github.io", "gitee.com", "githubusercontent.com", "raw.githubusercontent.com", "gitlab.com", "bitbucket.org",
    "pastebin.com", "paste.ee", "dropbox.com", "drive.google.com", "docs.google.com", "sites.google.com",
    "onedrive.live.com", "1drv.ms", "sharepoint.com", "amazonaws.com", "s3.amazonaws.com", "cloudfront.net",
    "azurewebsites.net", "blob.core.windows.net", "windows.net", "azureedge.net", "herokuapp.com", "firebaseapp.com",
    "appspot.com", "web.app", "netlify.app", "vercel.app", "workers.dev", "pages.dev", "telegram.org", "t.me",
    "discord.com", "discordapp.com", "cdn.discordapp.com", "mega.nz", "mediafire.com", "wetransfer.com",
    "gmail.com", "outlook.com", "hotmail.com", "yahoo.com", "protonmail.com", "proton.me", "mail.ru", "yandex.ru",
}

ATTACKER_CUES = re.compile(
    r"\bc2\b|\bc&c\b|\bcnc\b|command[- ]and[- ]control|\bbeacon|call[- ]?back|\bhosted (?:on|at)\b|\bhosting\b|"
    r"downloads? (?:from|a|the)\b|downloaded (?:from|by)\b|\bdrop(?:s|ped|per)?\b|\bpayloads?\b|\bmalicious\b|"
    r"\battacker|threat actor|actor[- ]controlled|attacker[- ]controlled|operated by|registered by|"
    r"\bphishing (?:domain|site|page|url|link|email)|\bexfiltrat|\bconnects? (?:to|back)|\bcontact(?:s|ed)?\b|"
    r"communicat\w* with|\bstaging\b|\binfrastructure\b|\blure\b|\bspoof|typo-?squat|\bimplant\b|\bbackdoor|"
    r"\bloader\b|\bweb ?shell|\bsinkhol|\bmalware\b|\bsamples?\b|\btrojan|\bransomware\b|\brat\b|"
    r"\bsimilar to\b|look-?alike|\bmimic|\b(?:e-?mails?|messages?) (?:were |was )?(?:sent )?from\b|\bsent from\b|\bactors? used\b|\bresolv\w* to\b|\b(?:curl|wget|certutil|bitsadmin|invoke-webrequest|iwr)\b|"
    r"\bindicators? of compromise\b|\bio[cs]s?\b|\bsha-?(?:1|256)\b|\bmd5\b|\bhash(?:es)?\b",
    re.I)
VICTIM_CUES = re.compile(
    r"\btarget(?:ed|ing|s)?\b|\bvictims?\b|\bbreach(?:ed)?\b|\bcustomers of\b|\bbelong(?:s|ing)? to the "
    r"(?:victim|target)|\bimpersonat|\blegitimate\b|\bcompromised (?:web)?sites?\b|\bcompromised (?:server|"
    r"organi[sz]ation|network|account)s?\b",
    re.I)
REFERENCE_CUES = re.compile(
    r"\baccording to\b|\breported by\b|\breport(?:ed)? (?:by|from|on)\b|\bblog\b|\bpublished\b|\bsee\b|"
    r"\bread more\b|\bsource:|\bvia\b|for more (?:information|details)|\badvisory\b|\bresearch(?:ers)?\b|"
    r"\[\s*\d{1,3}\s*\]|\bretrieved\b|\baccessed\b|\bvisit[ée]\b|\bwhite ?paper\b|\bpress release\b|\bcontact us\b|\bsubscribe\b|\bfollow us\b|\bcopyright\b",
    re.I)


@dataclass(frozen=True)
class Role:
    value: str
    type: str
    role: str
    reason: str


def host_of(ioc_type: str, value: str) -> tuple[str, bool]:
    """(host, has_path) for a domain, URL or email; ('', False) otherwise."""
    if ioc_type == "domain":
        return value.lower().rstrip("."), False
    if ioc_type == "email":
        return value.rsplit("@", 1)[-1].lower(), False
    if ioc_type == "url":
        parts = urlsplit(value if "://" in value else "http://" + value)
        has_path = bool(parts.path.strip("/") or parts.query)
        return (parts.hostname or "").lower(), has_path
    return "", False


def _under(host: str, domains) -> str:
    for d in domains:
        if host == d or host.endswith("." + d):
            return d
    return ""


WINDOW = 100                                            # characters on each side of the IOC that its cues come from
DOT = r"(?:\.|\[\.\]|\(\.\)|\{\.\}|\[dot\]|\(dot\))"


def near(value: str, context: str) -> str:
    """The text within WINDOW characters of each place the IOC is written (defanged or not) in this context, so a
    cue about another IOC in a long sentence does not decide this one. The whole context when it is not found."""
    pat = DOT.join(re.escape(part) for part in re.split(r"\.", value.split("://", 1)[-1]))
    spans = [m.span() for m in re.finditer(pat, context, re.I)]
    if not spans:
        return context
    return " ... ".join(context[max(0, a - WINDOW):b + WINDOW] for a, b in spans)


def publisher_domain(url_or_host: str) -> str:
    """The publisher's site from a report URL ('https://www.welivesecurity.com/2020/..' -> 'welivesecurity.com')."""
    host = (urlsplit(url_or_host if "://" in url_or_host else "http://" + url_or_host).hostname or "").lower()
    return host[4:] if host.startswith("www.") else host


VICTIM_WINDOW = 40                                      # a victim cue must sit just before the IOC ("targeted x.com")
IOC_TOKEN = re.compile(r"(?:h(?:tt|xx)ps?(?:\[:\]|:)//\S+|[\w.-]+@[\w.\[\]()-]+|[a-fA-F0-9]{32,64}|"
                       r"[\w-]+(?:(?:\.|\[\.\]|\(\.\)|\{\.\}|\[dot\])[\w-]+)+)", re.I)


def is_ioc_list(context: str) -> bool:
    """A line or table row that is mostly indicators (an IOC appendix row), with at most a short label."""
    if is_indicator_list_line(context):
        return True
    tokens = IOC_TOKEN.findall(context)
    rest = IOC_TOKEN.sub(" ", context)
    words = re.findall(r"[A-Za-z]{3,}", rest)
    return len(tokens) >= 2 and len(words) <= max(3, len(tokens) // 2)


def before(value: str, context: str, width: int) -> str:
    pat = DOT.join(re.escape(part) for part in re.split(r"\.", value.split("://", 1)[-1]))
    return " ... ".join(context[max(0, m.start() - width):m.start()] for m in re.finditer(pat, context, re.I))


def role_of(ioc_type: str, value: str, contexts: list[str], publisher: str = "") -> Role:
    host, has_path = host_of(ioc_type, value)
    if host:
        bare = host[4:] if host.startswith("www.") else host
        platform = _under(host, PLATFORMS)
        if bare in PLATFORMS and not has_path and ioc_type != "email":
            return Role(value, ioc_type, "benign-reference", f"public platform ({bare})")
        if not platform:                               # on a platform the deny list does not apply (drive.google.com)
            hit = _under(host, DENY | ({publisher} if publisher else set()))
            if hit:
                return Role(value, ioc_type, "benign-reference",
                            "publisher's own site" if hit == publisher else f"deny list ({hit})")
    if ioc_type in ("ipv4", "ipv6"):
        ip = ipaddress.ip_address(value)
        if ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_reserved or ip.is_multicast:
            return Role(value, ioc_type, "unclear", "private or reserved address")
    text = " ".join(near(value, c) for c in contexts)
    m = ATTACKER_CUES.search(text)
    if m:
        return Role(value, ioc_type, "attacker", f"cue '{m.group(0).lower()}'")
    m = VICTIM_CUES.search(" ".join(before(value, c, VICTIM_WINDOW) for c in contexts))
    if m:
        return Role(value, ioc_type, "victim", f"cue '{m.group(0).lower()}'")
    if any(is_ioc_list(c) for c in contexts):
        return Role(value, ioc_type, "attacker", "listed as an indicator")
    m = REFERENCE_CUES.search(text)
    if m:
        return Role(value, ioc_type, "benign-reference", f"cue '{m.group(0).lower()}'")
    if ioc_type in ("md5", "sha1", "sha256"):
        return Role(value, ioc_type, "attacker", "file hash with no other cue")
    return Role(value, ioc_type, "unclear", "no cue")


def assign_roles(iocs, publisher: str = "") -> list[Role]:
    """One Role per IOC (objects with .type, .value, .context, as ioc_hunter.models.IOC)."""
    return [role_of(i.type, i.value, list(i.context), publisher) for i in iocs]
