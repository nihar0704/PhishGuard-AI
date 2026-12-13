from __future__ import annotations

from dataclasses import dataclass, field
from difflib import SequenceMatcher
import re
from typing import Any
from urllib.parse import urlparse


SUSPICIOUS_TLDS = {
    ".xyz",
    ".top",
    ".click",
    ".gq",
    ".tk",
    ".ml",
    ".ga",
    ".cf",
    ".buzz",
    ".rest",
    ".zip",
    ".mov",
}

SHORTENER_DOMAINS = {
    "bit.ly",
    "tinyurl.com",
    "t.co",
    "goo.gl",
    "ow.ly",
    "is.gd",
    "buff.ly",
    "cutt.ly",
    "rb.gy",
}

HIGH_TARGET_BRANDS = [
    "google",
    "microsoft",
    "apple",
    "amazon",
    "paypal",
    "netflix",
    "sbi",
    "hdfc",
    "icici",
    "axisbank",
    "paytm",
    "phonepe",
    "tcs",
    "linkedin",
    "instagram",
    "whatsapp",
]

LEET_MAP = str.maketrans({
    "0": "o",
    "1": "l",
    "3": "e",
    "4": "a",
    "5": "s",
    "7": "t",
    "8": "b",
})

URL_REGEX = re.compile(
    r"(?i)\b(?:https?://|www\.)[^\s<>\"')\]}]+",
)
IP_HOST_REGEX = re.compile(r"^(?:\d{1,3}\.){3}\d{1,3}$")


@dataclass
class URLFinding:
    url: str
    domain: str
    risk_score: int
    flags: list[str] = field(default_factory=list)
    impersonated_brand: str | None = None


def extract_urls(text: str) -> list[str]:
    """Extract unique URLs from free text or return a single URL input."""
    if not text or not text.strip():
        return []
    matches = URL_REGEX.findall(text)
    cleaned: list[str] = []
    for raw in matches:
        token = raw.rstrip(".,;:!?")
        if token.lower().startswith("www."):
            token = f"http://{token}"
        if token not in cleaned:
            cleaned.append(token)
    return cleaned


def _normalize_homoglyphs(label: str) -> str:
    """Normalize common leetspeak/homoglyph substitutions for brand comparison."""
    normalized = label.lower().translate(LEET_MAP)
    normalized = re.sub(r"rn", "m", normalized)
    return normalized


def _detect_brand_spoof(domain: str) -> tuple[str | None, int]:
    """Check if domain resembles a high-target brand without being the exact brand."""
    if not domain or IP_HOST_REGEX.match(domain):
        return None, 0

    parts = domain.lower().split(".")
    # Extract main second-level label (e.g., 'hdfc-kyc' from 'hdfc-kyc.com')
    core_label = parts[-2] if len(parts) >= 2 else parts[0]
    compact_label = re.sub(r"[^a-z0-9]", "", core_label)
    de_leeted = _normalize_homoglyphs(compact_label)

    best_brand: str | None = None
    best_score = 0

    for brand in HIGH_TARGET_BRANDS:
        # Exact root match is legitimate (e.g., 'google.com', 'sbi.co.in')
        if core_label == brand:
            return None, 0

        ratio_raw = SequenceMatcher(None, compact_label, brand).ratio()
        ratio_norm = SequenceMatcher(None, de_leeted, brand).ratio()
        similarity = max(ratio_raw, ratio_norm)

        # Brand appears inside a hyphenated or compound domain (e.g., 'tcs-hr-portal.com')
        if brand in de_leeted and de_leeted != brand:
            score = 22
            if score > best_score:
                best_score = score
                best_brand = brand
        elif similarity >= 0.78:
            score = 25 if similarity >= 0.88 else 16
            if score > best_score:
                best_score = score
                best_brand = brand

    return best_brand, best_score


def scan_url(raw_url: str) -> URLFinding:
    """Analyze a single URL and return a deterministic technical risk finding."""
    url = raw_url.strip()
    if not re.match(r"(?i)^https?://", url):
        url = f"http://{url}"

    parsed = urlparse(url)
    hostname = (parsed.hostname or "").lower().strip(".")
    full_path = f"{parsed.path or ''}?{parsed.query or ''}".lower()

    score = 0
    flags: list[str] = []

    if not hostname:
        return URLFinding(
            url=raw_url,
            domain="invalid",
            risk_score=20,
            flags=["Malformed or missing hostname"],
        )

    # 1. Raw IP address instead of domain name
    if IP_HOST_REGEX.match(hostname):
        score += 22
        flags.append(f"Uses raw IP address ({hostname}) instead of a domain name")

    # 2. '@' symbol in URL (credential/host obfuscation trick)
    if "@" in url:
        score += 18
        flags.append("Contains '@' symbol which can mask the true destination host")

    # 3. Punycode / Internationalized domain name (IDN homograph risk)
    if "xn--" in hostname:
        score += 20
        flags.append("Uses Punycode ('xn--') domain, often used in lookalike attacks")

    # 4. URL shortener
    if hostname in SHORTENER_DOMAINS:
        score += 14
        flags.append(f"Uses link shortener ({hostname}) that hides the final destination")

    # 5. Excessive subdomains
    subdomain_count = max(0, len(hostname.split(".")) - 2)
    if subdomain_count >= 3:
        score += 14
        flags.append(f"Excessive subdomains ({subdomain_count} levels deep)")
    elif subdomain_count == 2:
        score += 7
        flags.append("Multiple subdomains used to create deceptive host structure")

    # 6. Suspicious TLD
    for tld in SUSPICIOUS_TLDS:
        if hostname.endswith(tld):
            score += 14
            flags.append(f"Uses high-risk or free TLD ('{tld}')")
            break

    # 7. Suspicious keywords in path/query
    phish_path_terms = [
        "login",
        "verify",
        "update",
        "signin",
        "kyc",
        "wallet",
        "unlock",
        "confirm",
        "security",
    ]
    matched_terms = [term for term in phish_path_terms if term in full_path]
    if matched_terms:
        score += min(12, 4 * len(matched_terms))
        flags.append(
            f"Suspicious action terms in URL path/query: {', '.join(matched_terms)}"
        )

    # 8. Brand typosquatting / lookalike check
    spoofed_brand, spoof_points = _detect_brand_spoof(hostname)
    if spoofed_brand and spoof_points > 0:
        score += spoof_points
        flags.append(
            f"Possible typosquatting/impersonation of '{spoofed_brand}'"
        )

    return URLFinding(
        url=raw_url,
        domain=hostname,
        risk_score=min(50, score),
        flags=flags,
        impersonated_brand=spoofed_brand,
    )


def analyze_urls_in_text(text: str, direct_url: str | None = None) -> dict[str, Any]:
    """Scan all URLs found in text plus an optional direct URL."""
    targets: list[str] = []
    if direct_url and direct_url.strip():
        targets.append(direct_url.strip())
    for found in extract_urls(text):
        if found not in targets:
            targets.append(found)

    findings = [scan_url(item) for item in targets]
    max_url_score = max((f.risk_score for f in findings), default=0)

    all_flags: list[str] = []
    for f in findings:
        for flag in f.flags:
            entry = f"[{f.domain}] {flag}"
            if entry not in all_flags:
                all_flags.append(entry)

    return {
        "urls_scanned": len(findings),
        "technical_risk_score": min(50, max_url_score),
        "findings": [
            {
                "url": f.url,
                "domain": f.domain,
                "risk_score": f.risk_score,
                "impersonated_brand": f.impersonated_brand,
                "flags": f.flags,
            }
            for f in findings
        ],
        "technical_flags": all_flags,
    }


if __name__ == "__main__":
    sample_input = (
        "Urgent: Your SBI KYC expired. Verify immediately at "
        "http://sbi-kyc-update.xyz/login?user=test@example.com"
    )
    print(analyze_urls_in_text(sample_input))
