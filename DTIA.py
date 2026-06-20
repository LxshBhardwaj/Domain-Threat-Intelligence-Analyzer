#!/usr/bin/env python3
"""
DOMAIN THREAT INTELLIGENCE ANALYZER (DTIA) v1.0
Made by Lakshya Bhardwaj

DEPENDENCIES:
    pip install rich requests python-whois dnspython

INSTALLATION:
    pip install rich requests python-whois dnspython

USAGE:
    python3 main.py
"""

# ──────────────────────────────────────────────
# STANDARD LIBRARY
# ──────────────────────────────────────────────
import json
import re
import socket
import ssl
import sys
import time
import ipaddress
import hashlib
from datetime import datetime, timezone
from urllib.parse import urlencode, urlparse
from difflib import SequenceMatcher

# ──────────────────────────────────────────────
# THIRD-PARTY (install via pip)
# ──────────────────────────────────────────────
try:
    import requests
    import whois
    import dns.resolver
    import dns.rdatatype
    from rich.console import Console
    from rich.panel import Panel
    from rich.table import Table
    from rich.progress import Progress, SpinnerColumn, TextColumn, BarColumn
    from rich.text import Text
    from rich.columns import Columns
    from rich.rule import Rule
    from rich import box
    from rich.padding import Padding
    from rich.markup import escape
except ImportError as e:
    print(f"\n[ERROR] Missing dependency: {e}")
    print("\nInstall all dependencies with:\n")
    print("    pip install rich requests python-whois dnspython\n")
    sys.exit(1)

console = Console()

# ──────────────────────────────────────────────
# CONSTANTS
# ──────────────────────────────────────────────
VERSION = "1.0"
AUTHOR  = "Lakshya Bhardwaj"

SUSPICIOUS_KEYWORDS = [
    "urgent", "verify", "giveaway", "crypto", "bonus", "shocking",
    "breaking", "exclusive", "limited", "free", "winner", "claim",
    "alert", "warning", "suspended", "blocked", "confirm", "act now",
]

CDN_WAF_SIGNATURES = {
    "Cloudflare":  ["cloudflare", "cf-ray", "__cfduid", "cf-cache-status"],
    "Akamai":      ["akamai", "akamaiedge", "x-check-cacheable", "x-akamai"],
    "Fastly":      ["fastly", "x-fastly", "x-served-by", "x-cache-hits"],
    "Imperva":     ["incapsula", "x-iinfo", "visid_incap", "_incap_ses"],
    "Sucuri":      ["sucuri", "x-sucuri-id", "x-sucuri-cache"],
    "AWS CloudFront": ["cloudfront", "x-amz-cf-id", "x-amz-cf-pop"],
}

TYPO_OPERATIONS = ["omit", "double", "swap", "replace", "insert"]

COMMON_TLDS = [".com", ".net", ".org", ".info", ".biz", ".co", ".io",
               ".online", ".site", ".top", ".xyz", ".club", ".store"]

DISINFORMATION_PATTERNS = [
    r"\b(they|globalists?|deep state|elite|cabal)\b",
    r"\b(censored|banned|suppressed|hidden truth)\b",
    r"\b(wake up|sheeple|sheep|plandemic|scamdemic)\b",
    r"\b(100%|absolute|definitive|proven fact)\b",
    r"\b(mainstream media|fake news|lamestream)\b",
]

RISK_LABELS = {
    (0,  20):  ("TRUSTED",  "bright_green"),
    (21, 40):  ("LOW",      "green"),
    (41, 60):  ("MEDIUM",   "yellow"),
    (61, 80):  ("HIGH",     "red"),
    (81, 100): ("CRITICAL", "bold red"),
}

HEADERS = {
    "User-Agent": (
        "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 "
        "(KHTML, like Gecko) Chrome/124.0.0.0 Safari/537.36"
    )
}

SESSION = requests.Session()
SESSION.headers.update(HEADERS)

# ──────────────────────────────────────────────
# HELPERS
# ──────────────────────────────────────────────

def _get(url: str, timeout: int = 10, **kwargs):
    """Safe GET – returns Response or None."""
    try:
        r = SESSION.get(url, timeout=timeout, allow_redirects=True, **kwargs)
        return r
    except Exception:
        return None


def _safe_str(val) -> str:
    if val is None:
        return "N/A"
    if isinstance(val, list):
        return ", ".join(str(v) for v in val) if val else "N/A"
    return str(val)


def _domain_age_days(creation_date) -> int:
    if creation_date is None:
        return -1
    if isinstance(creation_date, list):
        creation_date = creation_date[0]
    try:
        if isinstance(creation_date, datetime):
            cd = creation_date
        else:
            cd = datetime.strptime(str(creation_date)[:10], "%Y-%m-%d")
        cd = cd.replace(tzinfo=timezone.utc) if cd.tzinfo is None else cd
        return (datetime.now(timezone.utc) - cd).days
    except Exception:
        return -1


def _risk_label(score: int):
    for (lo, hi), (label, color) in RISK_LABELS.items():
        if lo <= score <= hi:
            return label, color
    return "UNKNOWN", "white"


def _similarity(a: str, b: str) -> float:
    return SequenceMatcher(None, a, b).ratio()

# ──────────────────────────────────────────────
# 1. WHOIS INTELLIGENCE
# ──────────────────────────────────────────────

def gather_whois(domain: str) -> dict:
    result = {
        "registrar": "N/A", "creation_date": "N/A", "expiration_date": "N/A",
        "updated_date": "N/A", "name_servers": [], "country": "N/A",
        "privacy_protected": False, "domain_age_days": -1,
        "lifecycle": "Unknown", "status": [],
    }
    try:
        w = whois.whois(domain)
        result["registrar"]       = _safe_str(w.registrar)
        result["creation_date"]   = _safe_str(w.creation_date)
        result["expiration_date"] = _safe_str(w.expiration_date)
        result["updated_date"]    = _safe_str(w.updated_date)
        result["country"]         = _safe_str(w.country)
        result["name_servers"]    = [ns.lower() for ns in (w.name_servers or [])]
        result["status"]          = (
            w.status if isinstance(w.status, list) else [_safe_str(w.status)]
        )

        age = _domain_age_days(w.creation_date)
        result["domain_age_days"] = age

        # Privacy protection heuristics
        priv_keywords = ["privacy", "whoisguard", "redacted", "protected",
                         "domains by proxy", "withheld", "registrant redacted"]
        raw = str(w).lower()
        result["privacy_protected"] = any(k in raw for k in priv_keywords)

        # Lifecycle
        if age < 0:
            result["lifecycle"] = "Unknown"
        elif age <= 30:
            result["lifecycle"] = "Newly Registered (<30 days)"
        elif age <= 180:
            result["lifecycle"] = "Recent (30-180 days)"
        elif age <= 730:
            result["lifecycle"] = "Established (6mo-2yrs)"
        else:
            result["lifecycle"] = "Mature (>2 years)"
    except Exception:
        pass
    return result

# ──────────────────────────────────────────────
# 2. DNS INTELLIGENCE
# ──────────────────────────────────────────────

def _resolve(domain: str, rtype: str) -> list:
    try:
        answers = dns.resolver.resolve(domain, rtype, lifetime=8)
        return [str(r) for r in answers]
    except Exception:
        return []


def gather_dns(domain: str) -> dict:
    a     = _resolve(domain, "A")
    aaaa  = _resolve(domain, "AAAA")
    mx    = _resolve(domain, "MX")
    ns    = _resolve(domain, "NS")
    txt   = _resolve(domain, "TXT")

    spf   = [t for t in txt if "v=spf1" in t.lower()]
    dmarc = _resolve(f"_dmarc.{domain}", "TXT")
    dkim  = _resolve(f"default._domainkey.{domain}", "TXT")

    return {
        "a":     a,
        "aaaa":  aaaa,
        "mx":    mx,
        "ns":    ns,
        "txt":   txt,
        "spf":   spf,
        "dmarc": dmarc,
        "dkim":  dkim,
        "primary_ip": a[0] if a else "N/A",
    }

# ──────────────────────────────────────────────
# 3. SSL / CERTIFICATE TRANSPARENCY
# ──────────────────────────────────────────────

def gather_ssl_ct(domain: str) -> dict:
    result = {
        "cert_count": 0, "oldest_cert": "N/A",
        "subdomains": [], "error": None,
    }
    try:
        url  = f"https://crt.sh/?q=%.{domain}&output=json"
        resp = _get(url, timeout=20)
        if resp and resp.status_code == 200:
            certs = resp.json()
            result["cert_count"] = len(certs)
            subs  = set()
            dates = []
            for c in certs:
                name = c.get("name_value", "")
                for sub in name.split("\n"):
                    sub = sub.strip().lstrip("*.")
                    if sub and domain in sub:
                        subs.add(sub)
                nd = c.get("not_before", "")
                if nd:
                    dates.append(nd)
            result["subdomains"] = sorted(subs)
            if dates:
                result["oldest_cert"] = min(dates)[:10]
    except Exception as e:
        result["error"] = str(e)
    return result

# ──────────────────────────────────────────────
# 4. INFRASTRUCTURE MAPPING
# ──────────────────────────────────────────────

def gather_infrastructure(primary_ip: str) -> dict:
    result = {
        "ip": primary_ip, "asn": "N/A", "org": "N/A",
        "country": "N/A", "isp": "N/A", "reverse_dns": "N/A",
    }
    if primary_ip == "N/A":
        return result
    try:
        r = _get(f"https://ipwho.is/{primary_ip}", timeout=10)
        if r and r.status_code == 200:
            data = r.json()
            result["country"] = data.get("country", "N/A")
            result["org"]     = data.get("org", "N/A")
            result["isp"]     = data.get("connection", {}).get("isp", "N/A")
            result["asn"]     = str(data.get("connection", {}).get("asn", "N/A"))
    except Exception:
        pass
    try:
        rdns = socket.gethostbyaddr(primary_ip)
        result["reverse_dns"] = rdns[0]
    except Exception:
        pass
    return result

# ──────────────────────────────────────────────
# 5. CDN / WAF DETECTION
# ──────────────────────────────────────────────

def gather_cdn_waf(domain: str) -> dict:
    result = {"detected": [], "headers": {}, "server": "N/A"}
    for scheme in ("https", "http"):
        resp = _get(f"{scheme}://{domain}", timeout=10)
        if resp is None:
            continue
        h = {k.lower(): v.lower() for k, v in resp.headers.items()}
        result["headers"] = dict(resp.headers)
        result["server"]  = resp.headers.get("Server", "N/A")
        body = (resp.text or "").lower()
        for cdn, sigs in CDN_WAF_SIGNATURES.items():
            for sig in sigs:
                if sig in str(h) or sig in body:
                    if cdn not in result["detected"]:
                        result["detected"].append(cdn)
        break
    return result

# ──────────────────────────────────────────────
# 6. WAYBACK INTELLIGENCE
# ──────────────────────────────────────────────

def gather_wayback(domain: str) -> dict:
    result = {
        "first_snapshot": "N/A", "last_snapshot": "N/A",
        "snapshot_count": 0, "available": False,
    }
    try:
        url  = f"https://archive.org/wayback/available?url={domain}"
        resp = _get(url, timeout=10)
        if resp and resp.status_code == 200:
            data = resp.json()
            snap = data.get("archived_snapshots", {}).get("closest", {})
            if snap:
                result["available"]      = True
                result["last_snapshot"]  = snap.get("timestamp", "N/A")
    except Exception:
        pass

    try:
        cdx  = (
            f"http://web.archive.org/cdx/search/cdx?url={domain}&output=json"
            f"&limit=1&from=&to=&fl=timestamp&filter=statuscode:200&collapse=digest"
        )
        resp = _get(cdx, timeout=15)
        if resp and resp.status_code == 200:
            rows = resp.json()
            if len(rows) > 1:
                result["first_snapshot"] = rows[1][0] if rows[1] else "N/A"
    except Exception:
        pass

    try:
        cdx2 = (
            f"http://web.archive.org/cdx/search/cdx?url={domain}/*&output=json"
            f"&fl=timestamp&collapse=timestamp:6"
        )
        resp = _get(cdx2, timeout=20)
        if resp and resp.status_code == 200:
            rows = resp.json()
            result["snapshot_count"] = max(0, len(rows) - 1)
    except Exception:
        pass

    return result

# ──────────────────────────────────────────────
# 7. THREAT INTELLIGENCE (passive / no API key required)
# ──────────────────────────────────────────────

def gather_threat_intel(domain: str, primary_ip: str) -> dict:
    result = {
        "virustotal_flag": False, "abuse_reports": 0,
        "blocklists": [], "note": "Passive checks only (no API keys required)",
    }

    # urlhaus public feed check (passive)
    try:
        resp = _get(
            "https://urlhaus-api.abuse.ch/v1/host/",
            timeout=10,
        )
        # urlhaus requires POST; skip gracefully
    except Exception:
        pass

    # Check domain against Spamhaus DBL via DNS
    try:
        check = f"{domain}.dbl.spamhaus.org"
        dns.resolver.resolve(check, "A", lifetime=5)
        result["blocklists"].append("Spamhaus DBL")
    except dns.resolver.NXDOMAIN:
        pass
    except Exception:
        pass

    # SURBL check
    try:
        check = f"{domain}.multi.surbl.org"
        dns.resolver.resolve(check, "A", lifetime=5)
        result["blocklists"].append("SURBL")
    except dns.resolver.NXDOMAIN:
        pass
    except Exception:
        pass

    # URIBL check
    try:
        check = f"{domain}.black.uribl.com"
        dns.resolver.resolve(check, "A", lifetime=5)
        result["blocklists"].append("URIBL Black")
    except dns.resolver.NXDOMAIN:
        pass
    except Exception:
        pass

    return result

# ──────────────────────────────────────────────
# 8. TYPOSQUAT DETECTION
# ──────────────────────────────────────────────

def generate_typosquats(domain: str) -> list:
    parts   = domain.rsplit(".", 1)
    name    = parts[0] if len(parts) == 2 else domain
    tld     = "." + parts[1] if len(parts) == 2 else ""
    chars   = "abcdefghijklmnopqrstuvwxyz0123456789-"
    squats  = set()

    # Omit single character
    for i in range(len(name)):
        candidate = name[:i] + name[i+1:] + tld
        if len(candidate) > 2:
            squats.add(candidate)

    # Double single character
    for i in range(len(name)):
        candidate = name[:i] + name[i] + name[i] + name[i+1:] + tld
        squats.add(candidate)

    # Swap adjacent characters
    for i in range(len(name) - 1):
        lst = list(name)
        lst[i], lst[i+1] = lst[i+1], lst[i]
        squats.add("".join(lst) + tld)

    # Common lookalike replacements
    replacements = {
        "o": ["0"], "i": ["1", "l"], "l": ["1", "i"],
        "e": ["3"], "a": ["@", "4"], "s": ["5"],
        "t": ["7"], "g": ["9"],
    }
    for i, ch in enumerate(name):
        for rep in replacements.get(ch, []):
            squats.add(name[:i] + rep + name[i+1:] + tld)

    # TLD variations
    for alt_tld in COMMON_TLDS:
        if alt_tld != tld:
            squats.add(name + alt_tld)

    # Add hyphen / remove hyphen
    squats.add(name.replace("-", "") + tld)
    for i in range(1, len(name)):
        squats.add(name[:i] + "-" + name[i:] + tld)

    # Prepend/append common words
    for prefix in ["my", "the", "get", "buy", "free", "safe", "official"]:
        squats.add(prefix + name + tld)
        squats.add(name + prefix + tld)

    # Compute similarity scores
    results = []
    for sq in squats:
        if sq == domain:
            continue
        sim = _similarity(domain, sq)
        results.append({"domain": sq, "similarity": round(sim, 3)})

    results.sort(key=lambda x: -x["similarity"])
    return results[:30]

# ──────────────────────────────────────────────
# 9 & 10. DISINFORMATION SIGNALS + KEYWORD DETECTION
# ──────────────────────────────────────────────

def gather_content_signals(domain: str) -> dict:
    result = {
        "homepage_fetched": False,
        "missing_about": True,
        "missing_contact": True,
        "suspicious_keywords": [],
        "disinfo_patterns": [],
        "content_length": 0,
        "page_title": "N/A",
        "sensational_score": 0,
    }
    for scheme in ("https", "http"):
        resp = _get(f"{scheme}://{domain}", timeout=12)
        if resp is None:
            continue
        text = resp.text or ""
        result["homepage_fetched"] = True
        result["content_length"]   = len(text)
        lower = text.lower()

        # Page title
        m = re.search(r"<title[^>]*>(.*?)</title>", text, re.IGNORECASE | re.DOTALL)
        if m:
            result["page_title"] = re.sub(r"<[^>]+>", "", m.group(1)).strip()[:120]

        # About / Contact presence
        result["missing_about"]   = "about" not in lower
        result["missing_contact"] = not any(
            k in lower for k in ["contact", "reach us", "get in touch"]
        )

        # Suspicious keywords
        found_kws = []
        for kw in SUSPICIOUS_KEYWORDS:
            if kw in lower:
                found_kws.append(kw)
        result["suspicious_keywords"] = found_kws

        # Disinformation patterns
        found_dp = []
        for pat in DISINFORMATION_PATTERNS:
            if re.search(pat, lower):
                found_dp.append(pat)
        result["disinfo_patterns"] = found_dp

        # Sensational score (rough count of exclamation marks + CAPS words)
        excl = lower.count("!")
        caps_words = len(re.findall(r"\b[A-Z]{4,}\b", text))
        result["sensational_score"] = min(excl + caps_words, 100)
        break

    return result

# ──────────────────────────────────────────────
# 11. IOC EXTRACTION
# ──────────────────────────────────────────────

def build_iocs(domain: str, dns_data: dict, ssl_data: dict, infra: dict) -> dict:
    ips     = list({ip for ip in dns_data.get("a", []) if ip})
    domains = list({domain})
    for sub in ssl_data.get("subdomains", []):
        domains.append(sub)
    mx_list = dns_data.get("mx", [])
    ns_list = dns_data.get("ns", [])

    return {
        "ips":        ips,
        "domains":    list(set(domains)),
        "mx_records": mx_list,
        "ns_records": ns_list,
        "subdomains": ssl_data.get("subdomains", []),
        "asn":        infra.get("asn", "N/A"),
        "org":        infra.get("org", "N/A"),
    }

# ──────────────────────────────────────────────
# 12. INFRASTRUCTURE RELATIONSHIP GRAPH (terminal)
# ──────────────────────────────────────────────

def build_relationship_graph(domain: str, dns_data: dict,
                              infra: dict, ssl_data: dict) -> str:
    lines = [f"[bold cyan]{domain}[/bold cyan]"]
    ip    = infra.get("ip", "N/A")
    asn   = infra.get("asn", "N/A")
    org   = infra.get("org", "N/A")
    lines.append(f"  ├─ [yellow]IP[/yellow]  {ip}")
    lines.append(f"  ├─ [yellow]ASN[/yellow] {asn} ({org})")

    mx = dns_data.get("mx", [])
    if mx:
        lines.append(f"  ├─ [magenta]MX[/magenta]")
        for m in mx[:5]:
            lines.append(f"  │    └─ {m}")

    ns = dns_data.get("ns", [])
    if ns:
        lines.append(f"  ├─ [blue]NS[/blue]")
        for n in ns[:4]:
            lines.append(f"  │    └─ {n}")

    subs = ssl_data.get("subdomains", [])
    if subs:
        lines.append(f"  └─ [green]Subdomains[/green] ({len(subs)} found)")
        for s in subs[:8]:
            lines.append(f"       └─ {s}")
        if len(subs) > 8:
            lines.append(f"       └─ ... and {len(subs)-8} more")

    return "\n".join(lines)

# ──────────────────────────────────────────────
# 13. EVIDENCE TIMELINE
# ──────────────────────────────────────────────

def build_timeline(domain: str, whois_data: dict,
                   ssl_data: dict, wayback: dict) -> list:
    events = []

    cd = whois_data.get("creation_date", "N/A")
    if cd != "N/A":
        events.append({"date": cd[:10], "event": f"Domain registered ({domain})"})

    oc = ssl_data.get("oldest_cert", "N/A")
    if oc != "N/A":
        events.append({"date": oc[:10], "event": "First SSL certificate issued"})

    fs = wayback.get("first_snapshot", "N/A")
    if fs != "N/A" and len(fs) >= 8:
        fmtd = f"{fs[:4]}-{fs[4:6]}-{fs[6:8]}"
        events.append({"date": fmtd, "event": "First Wayback Machine snapshot"})

    ls = wayback.get("last_snapshot", "N/A")
    if ls != "N/A" and len(ls) >= 8:
        fmtd = f"{ls[:4]}-{ls[4:6]}-{ls[6:8]}"
        events.append({"date": fmtd, "event": "Most recent Wayback snapshot"})

    ed = whois_data.get("expiration_date", "N/A")
    if ed != "N/A":
        events.append({"date": ed[:10], "event": "Domain registration expires"})

    events.sort(key=lambda x: x["date"])
    return events

# ──────────────────────────────────────────────
# 16. RISK SCORING ENGINE
# ──────────────────────────────────────────────

def compute_risk_score(
    whois_data: dict, dns_data: dict, ssl_data: dict,
    cdn_data: dict, content: dict, threat: dict,
    wayback: dict,
) -> tuple[int, list]:
    score   = 0
    factors = []

    age = whois_data.get("domain_age_days", -1)
    if age < 0:
        score += 10; factors.append(("WHOIS unavailable / redacted", +10))
    elif age <= 30:
        score += 20; factors.append((f"Newly registered domain ({age} days old)", +20))
    elif age <= 180:
        score += 10; factors.append((f"Recently registered domain ({age} days old)", +10))

    if whois_data.get("privacy_protected"):
        score += 8; factors.append(("WHOIS privacy protection active", +8))

    if not dns_data.get("spf"):
        score += 5; factors.append(("Missing SPF record", +5))
    if not dns_data.get("dmarc"):
        score += 5; factors.append(("Missing DMARC record", +5))
    if not dns_data.get("dkim"):
        score += 3; factors.append(("Missing DKIM record", +3))

    cert_count = ssl_data.get("cert_count", 0)
    if cert_count == 0:
        score += 8; factors.append(("No SSL certificates found in CT logs", +8))
    elif cert_count > 100:
        score += 5; factors.append((f"Unusually high cert count ({cert_count})", +5))

    if not cdn_data.get("detected"):
        score += 3; factors.append(("No CDN/WAF detected (lower DDoS protection)", +3))

    if content.get("missing_about"):
        score += 6; factors.append(("No 'About' page detected", +6))
    if content.get("missing_contact"):
        score += 6; factors.append(("No 'Contact' page detected", +6))

    kws = content.get("suspicious_keywords", [])
    if kws:
        pts = min(len(kws) * 3, 15)
        score += pts
        factors.append((f"Suspicious keywords found: {', '.join(kws[:5])}", +pts))

    dp = content.get("disinfo_patterns", [])
    if dp:
        pts = min(len(dp) * 5, 20)
        score += pts
        factors.append((f"Disinformation language patterns detected ({len(dp)})", +pts))

    ss = content.get("sensational_score", 0)
    if ss > 20:
        score += 5; factors.append((f"Highly sensational content (score {ss})", +5))

    bl = threat.get("blocklists", [])
    if bl:
        pts = len(bl) * 15
        score += pts
        factors.append((f"Listed on blocklists: {', '.join(bl)}", +pts))

    if not wayback.get("available"):
        score += 4; factors.append(("No Wayback Machine archive found", +4))

    return min(score, 100), factors

# ──────────────────────────────────────────────
# 14 & 15. ANALYST VERDICT + EXECUTIVE SUMMARY
# ──────────────────────────────────────────────

def generate_verdict(score: int, factors: list,
                     whois_data: dict, content: dict,
                     threat: dict) -> tuple[str, str]:
    label, _ = _risk_label(score)
    age       = whois_data.get("domain_age_days", -1)
    bl        = threat.get("blocklists", [])
    kws       = content.get("suspicious_keywords", [])
    dp        = content.get("disinfo_patterns", [])

    # Build dynamic verdict
    parts = []
    if score <= 20:
        parts.append(
            "This domain presents minimal threat indicators. Infrastructure appears "
            "legitimate with proper email security controls and an established history."
        )
    elif score <= 40:
        parts.append(
            "This domain shows a few minor anomalies but is generally consistent with "
            "a legitimate operation. Continued monitoring is advised."
        )
    elif score <= 60:
        parts.append(
            "This domain exhibits a moderate number of suspicious characteristics "
            "that warrant investigative attention. Do not dismiss without further review."
        )
    elif score <= 80:
        parts.append(
            "Multiple high-confidence threat indicators are present. This domain "
            "displays patterns consistent with malicious or low-credibility operations."
        )
    else:
        parts.append(
            "CRITICAL: This domain is associated with a dense cluster of threat "
            "indicators suggesting active malicious use, disinformation campaigns, "
            "or infrastructure supporting cybercrime."
        )

    if age >= 0 and age <= 30:
        parts.append(f"The domain is only {age} days old — a strong indicator of a newly spun-up operation.")
    if bl:
        parts.append(f"The domain is actively listed on {len(bl)} public blocklist(s): {', '.join(bl)}.")
    if kws:
        parts.append(f"Homepage content includes high-risk keywords: {', '.join(kws[:5])}.")
    if dp:
        parts.append(f"Disinformation language patterns were detected ({len(dp)} pattern groups), suggesting potential influence operations.")
    if whois_data.get("privacy_protected"):
        parts.append("Registrant identity is concealed behind WHOIS privacy services — commonly used to avoid accountability.")

    verdict = " ".join(parts)

    # Executive summary
    top_factors = factors[:3]
    top_str     = "; ".join(f[0] for f in top_factors) if top_factors else "General risk profile"
    action_map  = {
        "TRUSTED":  "No immediate action required. Continue routine monitoring.",
        "LOW":      "Observe for changes; no immediate escalation needed.",
        "MEDIUM":   "Flag for further manual review. Do not share sensitive data.",
        "HIGH":     "Block access at network perimeter. Escalate to SOC team.",
        "CRITICAL": "Immediately block and report. Preserve evidence for incident response.",
    }
    action = action_map.get(label, "Review manually.")
    summary = (
        f"Trust Level: {label} | "
        f"Primary Concern: {top_factors[0][0] if top_factors else 'N/A'} | "
        f"Strongest Evidence: {top_str} | "
        f"Recommended Action: {action}"
    )

    return verdict, summary

# ──────────────────────────────────────────────
# RICH DISPLAY HELPERS
# ──────────────────────────────────────────────

def print_banner():
    banner = Panel(
        Text.assemble(
            ("  DOMAIN THREAT INTELLIGENCE ANALYZER v", "bold white"),
            (VERSION, "bold cyan"),
            "\n",
            ("       Disinformation Infrastructure OSINT\n", "italic white"),
            ("\n             Made by ", "dim white"),
            (AUTHOR, "bold yellow"),
        ),
        title="[bold red]⚠  DTIA[/bold red]",
        border_style="bright_blue",
        padding=(1, 4),
    )
    console.print(banner)
    console.print()


def print_section(title: str):
    console.print()
    console.rule(f"[bold cyan]{title}[/bold cyan]")
    console.print()


def risk_meter(score: int) -> str:
    label, color = _risk_label(score)
    filled  = int(score / 5)
    empty   = 20 - filled
    bar     = "█" * filled + "░" * empty
    return f"[{color}]{bar}[/{color}] [{color}]{score}/100 — {label}[/{color}]"


def display_whois(data: dict):
    print_section("① WHOIS INTELLIGENCE")
    t = Table(box=box.ROUNDED, border_style="blue", show_header=False,
              padding=(0, 1))
    t.add_column("Field",  style="bold cyan",  width=22)
    t.add_column("Value",  style="white")
    rows = [
        ("Registrar",          data["registrar"]),
        ("Creation Date",      data["creation_date"]),
        ("Expiration Date",    data["expiration_date"]),
        ("Last Updated",       data["updated_date"]),
        ("Country",            data["country"]),
        ("Domain Age",         f"{data['domain_age_days']} days" if data['domain_age_days'] >= 0 else "Unknown"),
        ("Lifecycle",          data["lifecycle"]),
        ("Privacy Protected",  "[red]YES[/red]" if data["privacy_protected"] else "[green]No[/green]"),
        ("Status",             _safe_str(data["status"])),
        ("Name Servers",       _safe_str(data["name_servers"][:4])),
    ]
    for field, val in rows:
        t.add_row(field, val)
    console.print(t)


def display_dns(data: dict):
    print_section("② DNS INTELLIGENCE")
    t = Table(box=box.ROUNDED, border_style="blue", show_header=False,
              padding=(0, 1))
    t.add_column("Record", style="bold cyan", width=12)
    t.add_column("Value",  style="white")

    dns_rows = [
        ("A",     _safe_str(data["a"])),
        ("AAAA",  _safe_str(data["aaaa"]) or "None"),
        ("MX",    _safe_str(data["mx"])),
        ("NS",    _safe_str(data["ns"])),
        ("SPF",   ("[green]PRESENT[/green]" if data["spf"] else "[red]MISSING[/red]")),
        ("DMARC", ("[green]PRESENT[/green]" if data["dmarc"] else "[red]MISSING[/red]")),
        ("DKIM",  ("[green]PRESENT[/green]" if data["dkim"] else "[yellow]NOT FOUND[/yellow]")),
    ]
    if data.get("txt"):
        dns_rows.append(("TXT Sample", data["txt"][0][:80] + "..." if len(data["txt"][0]) > 80 else data["txt"][0]))

    for r, v in dns_rows:
        t.add_row(r, v)
    console.print(t)


def display_ssl(data: dict):
    print_section("③ SSL / CERTIFICATE TRANSPARENCY")
    t = Table(box=box.ROUNDED, border_style="blue", show_header=False,
              padding=(0, 1))
    t.add_column("Field",    style="bold cyan", width=22)
    t.add_column("Value",    style="white")
    t.add_row("Total Certificates", str(data["cert_count"]))
    t.add_row("Oldest Certificate", data["oldest_cert"])
    t.add_row("Unique Subdomains",  str(len(data["subdomains"])))
    if data["subdomains"]:
        t.add_row("Sample Subdomains", ", ".join(data["subdomains"][:6]))
    console.print(t)


def display_infrastructure(data: dict):
    print_section("④ INFRASTRUCTURE MAPPING")
    t = Table(box=box.ROUNDED, border_style="blue", show_header=False,
              padding=(0, 1))
    t.add_column("Field",  style="bold cyan", width=18)
    t.add_column("Value",  style="white")
    for k, v in [
        ("Primary IP",    data["ip"]),
        ("ASN",           data["asn"]),
        ("Organization",  data["org"]),
        ("ISP",           data["isp"]),
        ("Country",       data["country"]),
        ("Reverse DNS",   data["reverse_dns"]),
    ]:
        t.add_row(k, v)
    console.print(t)


def display_cdn(data: dict):
    print_section("⑤ CDN / WAF DETECTION")
    detected = data.get("detected", [])
    if detected:
        console.print(f"  [green]✔ Detected:[/green] [bold]{', '.join(detected)}[/bold]")
    else:
        console.print("  [yellow]No known CDN/WAF fingerprints detected[/yellow]")
    server = data.get("server", "N/A")
    console.print(f"  [cyan]Server Header:[/cyan] {server}")


def display_wayback(data: dict):
    print_section("⑥ WAYBACK INTELLIGENCE")
    t = Table(box=box.ROUNDED, border_style="blue", show_header=False,
              padding=(0, 1))
    t.add_column("Field",   style="bold cyan", width=22)
    t.add_column("Value",   style="white")
    t.add_row("Archived",       "[green]YES[/green]" if data["available"] else "[red]NO[/red]")
    t.add_row("First Snapshot", data["first_snapshot"])
    t.add_row("Last Snapshot",  data["last_snapshot"])
    t.add_row("Snapshot Count", str(data["snapshot_count"]))
    console.print(t)


def display_threat_intel(data: dict):
    print_section("⑦ THREAT INTELLIGENCE")
    bl = data.get("blocklists", [])
    if bl:
        console.print(f"  [bold red]⚠ BLOCKLISTED:[/bold red] {', '.join(bl)}")
    else:
        console.print("  [green]✔ Not found on checked public blocklists[/green]")
    console.print(f"  [dim]{data.get('note', '')}[/dim]")


def display_typosquats(squats: list, domain: str):
    print_section("⑧ TYPOSQUAT DETECTION")
    t = Table(
        title=f"Top 15 typosquat candidates for [bold]{domain}[/bold]",
        box=box.ROUNDED, border_style="magenta",
    )
    t.add_column("Candidate Domain", style="yellow")
    t.add_column("Similarity",       style="cyan", justify="right")
    for sq in squats[:15]:
        sim = sq["similarity"]
        col = "red" if sim > 0.85 else "yellow" if sim > 0.7 else "white"
        t.add_row(sq["domain"], f"[{col}]{sim:.1%}[/{col}]")
    console.print(t)


def display_content_signals(data: dict):
    print_section("⑨ DISINFORMATION SIGNALS")
    t = Table(box=box.ROUNDED, border_style="blue", show_header=False,
              padding=(0, 1))
    t.add_column("Check",  style="bold cyan", width=28)
    t.add_column("Result", style="white")
    t.add_row("Homepage Fetched",
              "[green]YES[/green]" if data["homepage_fetched"] else "[red]FAILED[/red]")
    t.add_row("Page Title",       escape(data["page_title"]))
    t.add_row("Missing About Page",
              "[red]YES[/red]" if data["missing_about"] else "[green]No[/green]")
    t.add_row("Missing Contact Page",
              "[red]YES[/red]" if data["missing_contact"] else "[green]No[/green]")
    t.add_row("Sensational Score", str(data["sensational_score"]))
    kws = data.get("suspicious_keywords", [])
    t.add_row("Suspicious Keywords",
              f"[red]{', '.join(kws)}[/red]" if kws else "[green]None[/green]")
    dp = data.get("disinfo_patterns", [])
    t.add_row("Disinfo Patterns Found",
              f"[red]{len(dp)} pattern(s)[/red]" if dp else "[green]None[/green]")
    console.print(t)


def display_iocs(iocs: dict):
    print_section("⑪ IOC EXTRACTION")
    t = Table(box=box.ROUNDED, border_style="green")
    t.add_column("Type",   style="bold green")
    t.add_column("Value",  style="white")
    for ip in iocs["ips"]:
        t.add_row("IP", ip)
    for dom in iocs["domains"][:10]:
        t.add_row("Domain", dom)
    for mx in iocs["mx_records"][:5]:
        t.add_row("MX", mx)
    for ns in iocs["ns_records"][:5]:
        t.add_row("NS", ns)
    for sub in iocs["subdomains"][:10]:
        t.add_row("Subdomain", sub)
    if iocs["asn"] != "N/A":
        t.add_row("ASN", iocs["asn"])
    console.print(t)


def display_graph(graph_text: str):
    print_section("⑫ INFRASTRUCTURE RELATIONSHIP GRAPH")
    console.print(Panel(graph_text, border_style="cyan", padding=(0, 2)))


def display_timeline(events: list):
    print_section("⑬ EVIDENCE TIMELINE")
    if not events:
        console.print("  [dim]No timeline events available.[/dim]")
        return
    t = Table(box=box.SIMPLE, border_style="blue")
    t.add_column("Date",  style="bold yellow", width=14)
    t.add_column("Event", style="white")
    for e in events:
        t.add_row(e["date"], e["event"])
    console.print(t)


def display_risk_factors(factors: list):
    print_section("⑯ RISK SCORE BREAKDOWN")
    t = Table(box=box.ROUNDED, border_style="red")
    t.add_column("Factor",    style="white", min_width=50)
    t.add_column("Points",    style="bold red", justify="right")
    for factor, pts in factors:
        t.add_row(factor, f"+{pts}")
    console.print(t)


def display_final_assessment(score: int, factors: list, verdict: str, summary: str,
                              iocs: dict, events: list, confidence: int):
    console.print()
    console.rule("[bold white]FINAL ASSESSMENT[/bold white]", style="bold white")
    console.print()

    label, color = _risk_label(score)

    # Risk header
    console.print(Panel(
        Text.assemble(
            ("RISK SCORE: ", "bold white"), (f"{score}/100\n", f"bold {color}"),
            ("CLASSIFICATION: ", "bold white"), (f"{label}\n", f"bold {color}"),
            ("CONFIDENCE: ", "bold white"), (f"{confidence}%\n", "bold yellow"),
            ("\nRISK METER:\n", "dim white"),
            (risk_meter(score), ""),
        ),
        border_style=color,
        title=f"[{color}]● THREAT LEVEL: {label}[/{color}]",
        padding=(1, 3),
    ))

    # Analyst Verdict
    console.print()
    console.print(Panel(
        Text(verdict, style="white", justify="full"),
        title="[bold cyan]ANALYST VERDICT[/bold cyan]",
        border_style="cyan",
        padding=(1, 2),
    ))

    # Executive Summary
    console.print()
    for part in summary.split(" | "):
        console.print(f"  [bold yellow]▶[/bold yellow] {part}")

    # IOCs
    console.print()
    console.rule("[bold green]IOC SECTION[/bold green]")
    ioc_lines = []
    for ip in iocs["ips"]:
        ioc_lines.append(f"[green]IP[/green]:        {ip}")
    for dom in iocs["domains"][:5]:
        ioc_lines.append(f"[cyan]Domain[/cyan]:    {dom}")
    for sub in iocs["subdomains"][:5]:
        ioc_lines.append(f"[blue]Subdomain[/blue]: {sub}")
    for mx in iocs["mx_records"][:3]:
        ioc_lines.append(f"[magenta]MX[/magenta]:        {mx}")
    console.print("\n".join(ioc_lines) if ioc_lines else "  [dim]No IOCs extracted[/dim]")

    # Timeline
    console.print()
    console.rule("[bold yellow]TIMELINE[/bold yellow]")
    for e in events:
        console.print(f"  [yellow]{e['date']}[/yellow]  {e['event']}")

    console.print()
    console.rule(f"[dim]Made by {AUTHOR}[/dim]")
    console.print()

# ──────────────────────────────────────────────
# 17. REPORT EXPORT
# ──────────────────────────────────────────────

def export_json(report: dict, domain: str):
    filename = f"dtia_{domain.replace('.', '_')}_{int(time.time())}.json"
    with open(filename, "w", encoding="utf-8") as f:
        json.dump(report, f, indent=2, default=str)
    console.print(f"\n  [green]✔ JSON report saved:[/green] [bold]{filename}[/bold]")
    return filename


def export_html(report: dict, domain: str):
    filename = f"dtia_{domain.replace('.', '_')}_{int(time.time())}.html"
    score    = report.get("risk_score", 0)
    label, _ = _risk_label(score)
    verdict  = report.get("verdict", "")
    summary  = report.get("executive_summary", "")
    factors  = report.get("risk_factors", [])
    events   = report.get("timeline", [])
    iocs     = report.get("iocs", {})
    whois_d  = report.get("whois", {})
    dns_d    = report.get("dns", {})
    ssl_d    = report.get("ssl_ct", {})
    infra_d  = report.get("infrastructure", {})
    cdn_d    = report.get("cdn_waf", {})
    way_d    = report.get("wayback", {})
    content  = report.get("content_signals", {})
    threat   = report.get("threat_intel", {})

    score_color = {
        "TRUSTED": "#2ecc71", "LOW": "#27ae60",
        "MEDIUM": "#f39c12", "HIGH": "#e74c3c", "CRITICAL": "#8e44ad",
    }.get(label, "#ffffff")

    def row(k, v):
        return f"<tr><td><b>{k}</b></td><td>{escape(str(v))}</td></tr>"

    factors_rows = "".join(
        f"<tr><td>{escape(f[0])}</td><td class='pts'>+{f[1]}</td></tr>"
        for f in factors
    )
    timeline_rows = "".join(
        f"<tr><td class='date'>{e['date']}</td><td>{escape(e['event'])}</td></tr>"
        for e in events
    )
    ioc_rows = "".join(
        f"<tr><td class='ioc-type'>IP</td><td>{escape(ip)}</td></tr>"
        for ip in iocs.get("ips", [])
    ) + "".join(
        f"<tr><td class='ioc-type'>Domain</td><td>{escape(d)}</td></tr>"
        for d in iocs.get("domains", [])[:10]
    ) + "".join(
        f"<tr><td class='ioc-type'>Subdomain</td><td>{escape(s)}</td></tr>"
        for s in iocs.get("subdomains", [])[:10]
    )

    html = f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>DTIA Report — {escape(domain)}</title>
<style>
  :root {{
    --bg: #0d1117; --panel: #161b22; --border: #30363d;
    --text: #c9d1d9; --accent: #58a6ff; --risk: {score_color};
  }}
  body {{ background: var(--bg); color: var(--text); font-family: 'Courier New', monospace;
         margin: 0; padding: 20px; }}
  h1 {{ color: var(--accent); text-align: center; letter-spacing: 2px; }}
  .subtitle {{ text-align: center; color: #8b949e; margin-bottom: 30px; }}
  .badge {{ display: inline-block; background: var(--risk); color: #fff;
            padding: 4px 14px; border-radius: 4px; font-weight: bold; }}
  .risk-score {{ font-size: 2.5rem; color: var(--risk); font-weight: bold; }}
  .score-box {{ background: var(--panel); border: 2px solid var(--risk);
                border-radius: 8px; padding: 20px; text-align: center; margin: 20px 0; }}
  .meter-bar {{ background: #21262d; border-radius: 4px; height: 20px;
                margin: 10px auto; max-width: 400px; overflow: hidden; }}
  .meter-fill {{ height: 100%; background: var(--risk); width: {score}%; transition: width 1s; }}
  section {{ background: var(--panel); border: 1px solid var(--border);
             border-radius: 8px; padding: 20px; margin: 20px 0; }}
  h2 {{ color: var(--accent); border-bottom: 1px solid var(--border);
        padding-bottom: 8px; margin-top: 0; }}
  table {{ width: 100%; border-collapse: collapse; }}
  th {{ background: #1c2128; padding: 8px; text-align: left; color: var(--accent); }}
  td {{ padding: 7px 10px; border-bottom: 1px solid var(--border); vertical-align: top; }}
  .pts {{ color: #e74c3c; font-weight: bold; }}
  .date {{ color: #f39c12; white-space: nowrap; }}
  .ioc-type {{ color: #2ecc71; font-weight: bold; }}
  .verdict {{ background: #0d2137; border-left: 4px solid var(--accent);
              padding: 15px 20px; border-radius: 4px; line-height: 1.7; }}
  .summary-item {{ background: #0d2137; border-radius: 4px; padding: 10px 14px;
                   margin: 6px 0; border-left: 3px solid #f39c12; }}
  .tag {{ display: inline-block; background: #21262d; padding: 2px 8px;
          border-radius: 3px; margin: 2px; font-size: 0.85em; color: #79c0ff; }}
  footer {{ text-align: center; color: #484f58; margin-top: 40px; font-size: 0.85em; }}
</style>
</head>
<body>
<h1>🔍 DOMAIN THREAT INTELLIGENCE ANALYZER</h1>
<div class="subtitle">Disinformation Infrastructure OSINT &nbsp;|&nbsp; Made by {escape(AUTHOR)}</div>

<div class="score-box">
  <div class="risk-score">{score}/100</div>
  <div><span class="badge">{label}</span></div>
  <div class="meter-bar"><div class="meter-fill"></div></div>
  <div style="margin-top:8px;">Target: <b>{escape(domain)}</b> &nbsp;|&nbsp; Scanned: {escape(report.get('scan_time',''))}</div>
</div>

<section>
  <h2>ANALYST VERDICT</h2>
  <div class="verdict">{escape(verdict)}</div>
</section>

<section>
  <h2>EXECUTIVE SUMMARY</h2>
  {"".join(f'<div class="summary-item">{escape(p)}</div>' for p in summary.split(" | "))}
</section>

<section>
  <h2>① WHOIS INTELLIGENCE</h2>
  <table>
    {row("Registrar", whois_d.get("registrar","N/A"))}
    {row("Creation Date", whois_d.get("creation_date","N/A"))}
    {row("Expiration Date", whois_d.get("expiration_date","N/A"))}
    {row("Domain Age", f"{whois_d.get('domain_age_days',-1)} days")}
    {row("Lifecycle", whois_d.get("lifecycle","N/A"))}
    {row("Country", whois_d.get("country","N/A"))}
    {row("Privacy Protected", "YES" if whois_d.get("privacy_protected") else "No")}
  </table>
</section>

<section>
  <h2>② DNS INTELLIGENCE</h2>
  <table>
    {row("A Records", ", ".join(dns_d.get("a",[])))}
    {row("MX Records", ", ".join(dns_d.get("mx",[])))}
    {row("NS Records", ", ".join(dns_d.get("ns",[])))}
    {row("SPF", "PRESENT" if dns_d.get("spf") else "MISSING")}
    {row("DMARC", "PRESENT" if dns_d.get("dmarc") else "MISSING")}
    {row("DKIM", "PRESENT" if dns_d.get("dkim") else "NOT FOUND")}
  </table>
</section>

<section>
  <h2>③ SSL / CERTIFICATE TRANSPARENCY</h2>
  <table>
    {row("Total Certificates", ssl_d.get("cert_count",0))}
    {row("Oldest Certificate", ssl_d.get("oldest_cert","N/A"))}
    {row("Unique Subdomains", len(ssl_d.get("subdomains",[])))}
    {row("Sample Subdomains", ", ".join(ssl_d.get("subdomains",[])[:8]))}
  </table>
</section>

<section>
  <h2>④ INFRASTRUCTURE</h2>
  <table>
    {row("IP", infra_d.get("ip","N/A"))}
    {row("ASN", infra_d.get("asn","N/A"))}
    {row("Organization", infra_d.get("org","N/A"))}
    {row("Country", infra_d.get("country","N/A"))}
    {row("Reverse DNS", infra_d.get("reverse_dns","N/A"))}
  </table>
</section>

<section>
  <h2>⑤ CDN / WAF</h2>
  <table>
    {row("Detected", ", ".join(cdn_d.get("detected",[])) or "None")}
    {row("Server Header", cdn_d.get("server","N/A"))}
  </table>
</section>

<section>
  <h2>⑥ WAYBACK INTELLIGENCE</h2>
  <table>
    {row("Archived", "YES" if way_d.get("available") else "NO")}
    {row("First Snapshot", way_d.get("first_snapshot","N/A"))}
    {row("Last Snapshot", way_d.get("last_snapshot","N/A"))}
    {row("Snapshot Count", way_d.get("snapshot_count",0))}
  </table>
</section>

<section>
  <h2>⑨ CONTENT SIGNALS</h2>
  <table>
    {row("Missing About Page", "YES" if content.get("missing_about") else "No")}
    {row("Missing Contact Page", "YES" if content.get("missing_contact") else "No")}
    {row("Sensational Score", content.get("sensational_score",0))}
    {row("Suspicious Keywords", ", ".join(content.get("suspicious_keywords",[])) or "None")}
    {row("Disinfo Patterns", len(content.get("disinfo_patterns",[])))}
  </table>
</section>

<section>
  <h2>⑪ IOC EXTRACTION</h2>
  <table>
    <tr><th>Type</th><th>Value</th></tr>
    {ioc_rows}
  </table>
</section>

<section>
  <h2>⑬ TIMELINE</h2>
  <table>
    <tr><th>Date</th><th>Event</th></tr>
    {timeline_rows}
  </table>
</section>

<section>
  <h2>⑯ RISK SCORE FACTORS</h2>
  <table>
    <tr><th>Factor</th><th>Points</th></tr>
    {factors_rows}
    <tr><td><b>TOTAL RISK SCORE</b></td><td class="pts"><b>{score}/100</b></td></tr>
  </table>
</section>

<footer>
  <p>Generated by Domain Threat Intelligence Analyzer v{VERSION} &nbsp;|&nbsp; {escape(AUTHOR)}</p>
  <p>For defensive OSINT use only. All data sourced from public passive sources.</p>
</footer>
</body>
</html>"""

    with open(filename, "w", encoding="utf-8") as f:
        f.write(html)
    console.print(f"\n  [green]✔ HTML report saved:[/green] [bold]{filename}[/bold]")
    return filename

# ──────────────────────────────────────────────
# MAIN SCAN ORCHESTRATOR
# ──────────────────────────────────────────────

def run_scan(domain: str) -> dict:
    domain = domain.strip().lower()
    # Strip scheme if provided
    if "://" in domain:
        domain = urlparse(domain).netloc or domain
    # Strip path
    domain = domain.split("/")[0]

    console.print(f"\n  [bold cyan]Target:[/bold cyan] [bold]{domain}[/bold]")
    console.print(f"  [dim]Scan started: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}[/dim]\n")

    tasks = [
        ("WHOIS Intelligence",              lambda: gather_whois(domain)),
        ("DNS Intelligence",                lambda: gather_dns(domain)),
        ("SSL / Certificate Transparency",  lambda: gather_ssl_ct(domain)),
        ("CDN / WAF Detection",             lambda: gather_cdn_waf(domain)),
        ("Wayback Intelligence",            lambda: gather_wayback(domain)),
        ("Threat Intelligence",             lambda d=None: None),   # placeholder; called below
        ("Content Signals",                 lambda: gather_content_signals(domain)),
        ("Typosquat Generation",            lambda: generate_typosquats(domain)),
    ]

    results = {}
    with Progress(
        SpinnerColumn(),
        TextColumn("[progress.description]{task.description}"),
        BarColumn(bar_width=30),
        TextColumn("[cyan]{task.percentage:>3.0f}%"),
        console=console,
        transient=True,
    ) as progress:
        task = progress.add_task("Scanning...", total=len(tasks))
        for name, fn in tasks:
            progress.update(task, description=f"[cyan]{name}[/cyan]")
            results[name] = fn()
            progress.advance(task)

    whois_data  = results["WHOIS Intelligence"]
    dns_data    = results["DNS Intelligence"]
    ssl_data    = results["SSL / Certificate Transparency"]
    cdn_data    = results["CDN / WAF Detection"]
    wayback     = results["Wayback Intelligence"]
    content     = results["Content Signals"]
    typosquats  = results["Typosquat Generation"]

    primary_ip  = dns_data.get("primary_ip", "N/A")

    with Progress(SpinnerColumn(), TextColumn("[cyan]Infrastructure & Threat Intel…[/cyan]"),
                  transient=True, console=console) as p:
        p.add_task("", total=None)
        infra  = gather_infrastructure(primary_ip)
        threat = gather_threat_intel(domain, primary_ip)

    iocs   = build_iocs(domain, dns_data, ssl_data, infra)
    graph  = build_relationship_graph(domain, dns_data, infra, ssl_data)
    events = build_timeline(domain, whois_data, ssl_data, wayback)
    score, factors = compute_risk_score(
        whois_data, dns_data, ssl_data, cdn_data, content, threat, wayback
    )
    confidence = min(
        40 + (5 if whois_data.get("domain_age_days", -1) >= 0 else 0)
           + (5 if dns_data.get("a") else 0)
           + (10 if ssl_data.get("cert_count", 0) > 0 else 0)
           + (10 if content.get("homepage_fetched") else 0)
           + (10 if wayback.get("available") else 0)
           + (10 if infra.get("asn") != "N/A" else 0)
           + (5 if threat.get("blocklists") else 0),
        95,
    )
    verdict, summary = generate_verdict(score, factors, whois_data, content, threat)

    # ── DISPLAY ALL SECTIONS ──
    display_whois(whois_data)
    display_dns(dns_data)
    display_ssl(ssl_data)
    display_infrastructure(infra)
    display_cdn(cdn_data)
    display_wayback(wayback)
    display_threat_intel(threat)
    display_typosquats(typosquats, domain)
    display_content_signals(content)
    display_iocs(iocs)
    display_graph(graph)
    display_timeline(events)
    display_risk_factors(factors)
    display_final_assessment(score, factors, verdict, summary, iocs, events, confidence)

    # Build report dict
    report = {
        "tool":              f"DTIA v{VERSION}",
        "author":            AUTHOR,
        "scan_time":         datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
        "target":            domain,
        "risk_score":        score,
        "risk_label":        _risk_label(score)[0],
        "confidence":        confidence,
        "verdict":           verdict,
        "executive_summary": summary,
        "risk_factors":      factors,
        "whois":             whois_data,
        "dns":               dns_data,
        "ssl_ct":            ssl_data,
        "infrastructure":    infra,
        "cdn_waf":           cdn_data,
        "wayback":           wayback,
        "threat_intel":      threat,
        "content_signals":   content,
        "typosquats":        typosquats[:15],
        "iocs":              iocs,
        "timeline":          events,
    }
    return report

# ──────────────────────────────────────────────
# MENU LOOP
# ──────────────────────────────────────────────

def menu(report: dict, domain: str):
    while True:
        console.print("\n" + "─" * 60)
        console.print("  [bold cyan][1][/bold cyan] Save JSON Report")
        console.print("  [bold cyan][2][/bold cyan] Save HTML Report")
        console.print("  [bold cyan][3][/bold cyan] Search Another Domain")
        console.print("  [bold cyan][4][/bold cyan] Exit")
        console.print("─" * 60)
        choice = console.input("\n  [bold]Choice:[/bold] ").strip()

        if choice == "1":
            export_json(report, domain)
        elif choice == "2":
            export_html(report, domain)
        elif choice == "3":
            return True   # signal to re-run
        elif choice == "4":
            console.print("\n  [dim]Goodbye. Stay secure.[/dim]\n")
            sys.exit(0)
        else:
            console.print("  [red]Invalid choice.[/red]")


def main():
    print_banner()
    while True:
        domain = console.input(
            "\n  [bold yellow]Enter target domain:[/bold yellow]\n\n  [bold cyan]> [/bold cyan]"
        ).strip()
        if not domain:
            console.print("  [red]Please enter a valid domain.[/red]")
            continue
        try:
            report = run_scan(domain)
        except KeyboardInterrupt:
            console.print("\n\n  [yellow]Scan interrupted.[/yellow]")
            continue
        except Exception as e:
            console.print(f"\n  [red]Unexpected error during scan: {e}[/red]")
            continue

        again = menu(report, domain)
        if not again:
            break


if __name__ == "__main__":
    main()
