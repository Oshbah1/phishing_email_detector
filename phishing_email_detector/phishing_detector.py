#!/usr/bin/env python3
"""
Phishing Email Detector (one-day project)
----------------------------------------
A lightweight CLI that scores an email body for phishing risk and explains why.

Usage:
  python phishing_detector.py --file samples/sample_phishing.txt
  python phishing_detector.py --text "paste email text here"

No external dependencies (Python 3.9+).
"""
import argparse
import re
import sys
import unicodedata
from urllib.parse import urlparse
from difflib import SequenceMatcher
from typing import List, Dict, Any

SUSPICIOUS_KEYWORDS = [
    "urgent", "immediately", "verify", "suspend", "suspended", "account",
    "password", "reset", "click", "login", "log in", "sign in", "confirm",
    "update", "invoice", "payment", "past due", "gift card", "winner",
    "prize", "refund", "limited time", "unusual activity", "security alert"
]

URL_SHORTENERS = {
    "bit.ly", "tinyurl.com", "goo.gl", "t.co", "ow.ly", "is.gd", "buff.ly",
    "rebrand.ly", "s.id", "cutt.ly", "rb.gy", "lnkd.in"
}

# Common brands for lookalike checks (very small demo list)
BRAND_DOMAINS = {
    "paypal.com": ["paypal", "pay pal", "pay-pal"],
    "microsoft.com": ["microsoft", "office 365", "outlook", "onedrive"],
    "google.com": ["google", "gmail", "google drive"],
    "apple.com": ["apple", "icloud"],
    "amazon.com": ["amazon", "aws"],
    "bankofamerica.com": ["bank of america"],
}

FREE_WEBMAIL = {"gmail.com", "yahoo.com", "outlook.com", "hotmail.com", "live.com", "proton.me", "icloud.com"}

URL_REGEX = re.compile(r'\b((?:https?://|www\.)[^\s<>\)"]+)', re.IGNORECASE)
ATTACHMENT_REGEX = re.compile(r'\.(zip|exe|htm|html|scr|bat|js|vbs)\b', re.IGNORECASE)
FROM_REGEX = re.compile(r'(?im)^from:\s*(.+?)\s*<([^>]+)>')

def normalize_domain(netloc: str) -> str:
    netloc = netloc.strip().lower()
    if netloc.startswith("www."):
        netloc = netloc[4:]
    # IDNA decode if punycode is present
    try:
        netloc = netloc.encode("ascii").decode("idna")
    except Exception:
        pass
    return netloc

def extract_domains(text: str) -> List[str]:
    domains = []
    for m in URL_REGEX.finditer(text):
        url = m.group(1)
        if url.lower().startswith("www."):
            url = "http://" + url
        try:
            parsed = urlparse(url)
            if parsed.netloc:
                domains.append(normalize_domain(parsed.netloc))
        except Exception:
            continue
    return list(dict.fromkeys(domains))  # unique, preserve order

def has_non_ascii(s: str) -> bool:
    try:
        s.encode("ascii")
        return False
    except UnicodeEncodeError:
        return True

def mixed_script(s: str) -> bool:
    # simple heuristic: detect more than one script category in domain label chars
    scripts = set()
    for ch in s:
        if ch.isalnum():
            name = unicodedata.name(ch, "")
            if "CYRILLIC" in name:
                scripts.add("CYRILLIC")
            elif "GREEK" in name:
                scripts.add("GREEK")
            elif "LATIN" in name:
                scripts.add("LATIN")
    return len(scripts) > 1

def looks_like(a: str, b: str) -> bool:
    # string similarity for lookalike domains (e.g., paypa1.com vs paypal.com)
    ratio = SequenceMatcher(None, a, b).ratio()
    return ratio >= 0.85 and a != b and not a.endswith("." + b) and not b.endswith("." + a)

def classify_score(points: int) -> str:
    if points >= 70:
        return "HIGH"
    if points >= 40:
        return "MEDIUM"
    return "LOW"

def analyze(text: str) -> Dict[str, Any]:
    findings = []
    score = 0
    lower = text.lower()

    # 1) Keywords (cap at 25)
    keyword_hits = []
    for kw in SUSPICIOUS_KEYWORDS:
        if kw in lower:
            keyword_hits.append(kw)
    if keyword_hits:
        pts = min(25, 5 * len(set(keyword_hits)))
        score += pts
        findings.append({"type": "keywords", "points": pts, "details": sorted(set(keyword_hits))})

    # 2) URLs
    domains = extract_domains(text)
    shorteners = [d for d in domains if d in URL_SHORTENERS]
    if shorteners:
        pts = 15 * len(shorteners)
        pts = min(30, pts)
        score += pts
        findings.append({"type": "url_shortener", "points": pts, "details": shorteners})

    idn_flags = []
    lookalikes = []
    for d in domains:
        if "xn--" in d or has_non_ascii(d) or mixed_script(d):
            idn_flags.append(d)

        for brand, terms in BRAND_DOMAINS.items():
            if looks_like(d, brand):
                lookalikes.append({"domain": d, "brand_domain": brand})

    if idn_flags:
        pts = 15
        score += pts
        findings.append({"type": "idn_or_non_ascii", "points": pts, "details": idn_flags})

    if lookalikes:
        pts = 30
        score += pts
        findings.append({"type": "brand_lookalike_domain", "points": pts, "details": lookalikes})

    # 3) Attachments
    attach_hits = ATTACHMENT_REGEX.findall(text)
    if attach_hits:
        pts = 20
        score += pts
        findings.append({"type": "risky_attachment_ref", "points": pts, "details": sorted(set(attach_hits))})

    # 4) Sender line + brand mismatch
    m = FROM_REGEX.search(text)
    if m:
        display_name, addr = m.group(1), m.group(2)
        sender_domain = addr.split("@")[-1].lower().strip()
        sender_domain = normalize_domain(sender_domain)
        # if brand mentioned but sender from free webmail, flag
        mentioned_brands = []
        for brand_domain, terms in BRAND_DOMAINS.items():
            for t in terms:
                if t in lower:
                    mentioned_brands.append((brand_domain, t))
                    break
        if mentioned_brands and sender_domain in FREE_WEBMAIL:
            pts = 15
            score += pts
            findings.append({
                "type": "brand_impersonation_from_free_webmail",
                "points": pts,
                "details": {"sender_domain": sender_domain, "mentioned": list(set(b for b,_ in mentioned_brands))}
            })

    # 5) Urgency punctuation / ALL CAPS
    exclamations = text.count("!")
    words = re.findall(r"[A-Za-z]{3,}", text)
    if words:
        upper_words = [w for w in words if w.isupper()]
        upper_ratio = len(upper_words) / max(1, len(words))
    else:
        upper_ratio = 0.0
    if exclamations >= 3 or upper_ratio >= 0.3:
        pts = 10
        score += pts
        findings.append({"type": "shouting_or_excessive_urgency", "points": pts,
                         "details": {"exclamations": exclamations, "upper_ratio": round(upper_ratio, 2)}})

    score = min(100, score)
    level = classify_score(score)
    return {"score": score, "level": level, "findings": findings, "domains": domains}

def cli() -> int:
    p = argparse.ArgumentParser(description="Phishing Email Detector (one-day project)")
    g = p.add_mutually_exclusive_group(required=True)
    g.add_argument("--file", help="Path to a text file containing the email body")
    g.add_argument("--text", help="Raw email text (quoted)")
    args = p.parse_args()

    if args.file:
        try:
            with open(args.file, "r", encoding="utf-8", errors="ignore") as f:
                content = f.read()
        except Exception as e:
            print(f"Error reading file: {e}", file=sys.stderr)
            return 2
    else:
        content = args.text or ""

    result = analyze(content)
    print("=== Phishing Risk Report ===")
    print(f"Risk score: {result['score']} / 100  ->  {result['level']}")
    if result["domains"]:
        print(f"Domains seen: {', '.join(result['domains'])}")
    if result["findings"]:
        print("\nReasons:")
        for f in result["findings"]:
            print(f" - [{f['type']}] +{f['points']} -> {f['details']}")
    else:
        print("No suspicious signals found.")
    print("\nNote: Heuristics only. Manually verify and report suspected phishing to relevant authorities.")
    return 0

if __name__ == "__main__":
    raise SystemExit(cli())
