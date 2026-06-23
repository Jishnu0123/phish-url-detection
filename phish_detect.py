#!/usr/bin/env python3
"""
phish_detect.py

Simple phishing page detector (heuristic).
Usage:
    python phish_detect.py "http://example.com/path?x=1"

Optional:
    python phish_detect.py --brand-list brands.txt "http://micorsoft.com/login"
    python phish_detect.py --blacklist blacklist.txt "http://bad.example"
"""

import sys
import math
import re
import argparse
from urllib.parse import urlparse, parse_qs, unquote
from ipaddress import ip_address, IPv4Address, IPv6Address

# Minimal external dependency fallback: try to import tldextract for robust domain extraction.
try:
    import tldextract
    _HAVE_TLDEX = True
except Exception:
    _HAVE_TLDEX = False

# --- Config / thresholds ---
URL_LENGTH_SUSPICIOUS = 75
SUBDOMAIN_COUNT_SUSPICIOUS = 3
QUERY_PARAM_SUSPICIOUS = 4
ENTROPY_THRESHOLD = 4.0   # Shannon entropy threshold (heuristic)
SUSPICIOUS_TLDS = {".tk", ".ml", ".cf", ".gq", ".ga", ".pw", ".work", ".zip", ".top", ".info", ".biz"}

# high weight scoring per signal
WEIGHTS = {
    "has_at": 20,
    "long_url": 10,
    "ip_domain": 20,
    "punycode": 15,
    "many_subdomains": 12,
    "suspicious_tld": 10,
    "many_query": 8,
    "explicit_port": 6,
    "no_https": 8,
    "high_entropy": 12,
    "close_brand_spoof": 25,
    "blacklist": 50
}

# --- Utility functions ---
def extract_domain(url):
    """Return domain (host) and subdomain count. Uses tldextract if available for accuracy."""
    parsed = urlparse(url)
    host = parsed.netloc
    # Remove credentials part in netloc if any (user:pass@host)
    if "@" in host:
        host = host.split("@")[-1]
    # remove possible :port
    if ":" in host:
        host = host.split(":")[0]
    if _HAVE_TLDEX:
        ex = tldextract.extract(host)
        # registered_domain like example.com (or example.co.uk)
        reg = ".".join(x for x in (ex.domain, ex.suffix) if x)
        sub = ex.subdomain.split(".") if ex.subdomain else []
        sub_count = 0 if not ex.subdomain else len(sub)
        return host.lower(), reg.lower() if reg else host.lower(), sub_count
    else:
        # fallback: crude split
        host = host.lower()
        parts = host.split(".")
        sub_count = max(0, len(parts) - 2)
        reg = ".".join(parts[-2:]) if len(parts) >= 2 else host
        return host, reg, sub_count

def is_ip(host):
    try:
        _ = ip_address(host)
        return True
    except Exception:
        return False

def contains_punycode(host):
    return "xn--" in host

def shannon_entropy(s: str) -> float:
    if not s:
        return 0.0
    freq = {}
    for ch in s:
        freq[ch] = freq.get(ch, 0) + 1
    ent = 0.0
    L = len(s)
    for v in freq.values():
        p = v / L
        ent -= p * math.log2(p)
    return ent

def levenshtein(a: str, b: str) -> int:
    # small, efficient DP implementation
    if a == b:
        return 0
    if not a: return len(b)
    if not b: return len(a)
    prev = list(range(len(b) + 1))
    for i, ca in enumerate(a, start=1):
        cur = [i] + [0] * len(b)
        for j, cb in enumerate(b, start=1):
            add = prev[j] + 1
            delete = cur[j-1] + 1
            replace = prev[j-1] + (0 if ca == cb else 1)
            cur[j] = min(add, delete, replace)
        prev = cur
    return prev[-1]

def close_to_brand(domain_reg: str, brands: list, max_dist=2):
    """Return brand and dist if domain looks like a brand spoofing (e.g., micorsoft ~ microsoft)."""
    for brand in brands:
        b = brand.strip().lower()
        if not b: continue
        # consider only base domain part for comparison
        base = domain_reg.split(".")[0]
        dist = levenshtein(base, b)
        # scale tolerance by brand length
        tolerance = 1 if len(b) <= 5 else 2
        if dist <= tolerance:
            return {"brand": b, "distance": dist}
    return None

# --- Main scoring function ---
def analyze_url(url: str, brands=None, blacklist=None):
    reasons = []
    score = 0
    parsed = urlparse(url)
    scheme = parsed.scheme.lower()
    host_raw = parsed.netloc
    # split credentials and port
    credentials = None
    port_present = False
    if "@" in host_raw:
        credentials = host_raw.split("@")[0]
        reasons.append("URL contains '@' or credentials before host — classic trick.")
        score += WEIGHTS["has_at"]
    # port check
    if ":" in host_raw and not host_raw.count(":") > 1:  # naive: presence of ":" treating IPv6 separately
        # detect if it's host:port; if IPv6 e.g. [::1]:8080 will have brackets
        if re.search(r":[0-9]+", host_raw):
            port_present = True
            reasons.append("URL explicitly contains a port number.")
            score += WEIGHTS["explicit_port"]
    # URL length
    if len(url) > URL_LENGTH_SUSPICIOUS:
        reasons.append(f"URL length is long ({len(url)} chars).")
        score += WEIGHTS["long_url"]
    # parse domain/host
    host, reg_domain, sub_count = extract_domain(url)
    if is_ip(host):
        reasons.append("Host is an IP address (not a domain).")
        score += WEIGHTS["ip_domain"]
    if contains_punycode(host):
        reasons.append("Domain uses punycode/IDN (xn--) — possible homograph attempt.")
        score += WEIGHTS["punycode"]
    if sub_count >= SUBDOMAIN_COUNT_SUSPICIOUS:
        reasons.append(f"Many subdomains ({sub_count}) — could be used to impersonate (e.g., bank.example.com.attacker.com).")
        score += WEIGHTS["many_subdomains"]
    # suspicious TLD
    for tld in SUSPICIOUS_TLDS:
        if reg_domain.endswith(tld) or host.endswith(tld):
            reasons.append(f"Domain uses a suspicious TLD ({tld}).")
            score += WEIGHTS["suspicious_tld"]
            break
    # query params
    q = parsed.query or ""
    qs = parse_qs(q)
    if len(qs) >= QUERY_PARAM_SUSPICIOUS or len(q) > 150:
        reasons.append(f"Many or long query parameters ({len(qs)} params / {len(q)} chars).")
        score += WEIGHTS["many_query"]
    # https check
    if scheme != "https":
        reasons.append("URL is not HTTPS (no TLS).")
        score += WEIGHTS["no_https"]
    # entropy of domain label (detect DGA-like randomness)
    domain_label = reg_domain.split(".")[0] if reg_domain else host
    ent = shannon_entropy(domain_label)
    if ent >= ENTROPY_THRESHOLD or len(domain_label) >= 25:
        reasons.append(f"Domain label entropy high or unusually long (entropy={ent:.2f}).")
        score += WEIGHTS["high_entropy"]
    # blacklist check
    if blacklist and host in blacklist:
        reasons.append("Domain found in provided blacklist.")
        score += WEIGHTS["blacklist"]
    # brand similarity check
    if brands:
        spoof = close_to_brand(reg_domain, brands)
        if spoof:
            reasons.append(f"Domain looks similar to brand '{spoof['brand']}' (edit distance {spoof['distance']}).")
            score += WEIGHTS["close_brand_spoof"]

    # normalize final score to 0-100
    max_possible = sum(WEIGHTS.values())
    raw = min(score, max_possible)
    normalized = int((raw / max_possible) * 100)
    verdict = "clean"
    if normalized >= 70:
        verdict = "malicious/suspicious"
    elif normalized >= 35:
        verdict = "suspicious"
    else:
        verdict = "likely safe"
    return {
        "url": url,
        "score": normalized,
        "raw_score": raw,
        "verdict": verdict,
        "reasons": reasons,
        "domain": host,
        "registered_domain": reg_domain,
        "subdomain_count": sub_count,
        "domain_entropy": round(ent, 3)
    }

# --- CLI entrypoint ---
def load_list_file(path):
    try:
        with open(path, "r", encoding="utf-8", errors="ignore") as f:
            return set(line.strip().lower() for line in f if line.strip() and not line.startswith("#"))
    except Exception:
        return set()

def main():
    ap = argparse.ArgumentParser(description="Simple phishing URL heuristic detector")
    ap.add_argument("url", help="URL to analyze", nargs="+")
    ap.add_argument("--brand-list", help="file with brand names (one per line) to check for lookalikes")
    ap.add_argument("--blacklist", help="file with blacklisted domains (one per line)")
    args = ap.parse_args()
    brands = []
    blacklist = None
    if args.brand_list:
        brands = [b.strip().lower() for b in open(args.brand_list, encoding="utf-8", errors="ignore").read().splitlines() if b.strip()]
    if args.blacklist:
        blacklist = load_list_file(args.blacklist)

    for u in args.url:
        res = analyze_url(u, brands=brands, blacklist=blacklist)
        print("="*60)
        print(f"URL: {res['url']}")
        print(f"Registered domain: {res['registered_domain']}  Subdomains: {res['subdomain_count']}")
        print(f"Score: {res['score']}%  Verdict: {res['verdict']}")
        if res["reasons"]:
            print("Reasons:")
            for r in res["reasons"]:
                print("  -", r)
        else:
            print("No strong heuristics triggered.")
        print("Domain entropy:", res["domain_entropy"])
    print("="*60)

if __name__ == "__main__":
    main()
