"""
PhishGuard AI — Domain Similarity Checker
Compares URL domains against known brands using fuzzy matching.

Detection methods:
1. Full hostname fuzzy match (fuzz.ratio)
2. Partial hostname fuzzy match (fuzz.partial_ratio) — catches substrings
3. Brand name presence in subdomain with a different registered domain
"""

from urllib.parse import urlparse
from rapidfuzz import fuzz
import tldextract


KNOWN_BRANDS = {
    # ─── Original brands ─────────────────────────────────
    "google": "google.com",
    "paypal": "paypal.com",
    "amazon": "amazon.com",
    "facebook": "facebook.com",
    "microsoft": "microsoft.com",
    "apple": "apple.com",
    "netflix": "netflix.com",
    "instagram": "instagram.com",
    "linkedin": "linkedin.com",
    "twitter": "twitter.com",
    "whatsapp": "whatsapp.com",
    "youtube": "youtube.com",
    "github": "github.com",
    "sbi": "sbi.co.in",
    "hdfc": "hdfcbank.com",
    "icici": "icicibank.com",
    # ─── Expanded brands ─────────────────────────────────
    "dropbox": "dropbox.com",
    "zoom": "zoom.us",
    "spotify": "spotify.com",
    "chase": "chase.com",
    "wellsfargo": "wellsfargo.com",
    "bankofamerica": "bankofamerica.com",
    "dhl": "dhl.com",
    "fedex": "fedex.com",
    "usps": "usps.com",
    "alibaba": "alibaba.com",
    "ebay": "ebay.com",
    "walmart": "walmart.com",
    "coinbase": "coinbase.com",
    "binance": "binance.com",
    "stripe": "stripe.com",
    "steam": "steampowered.com",
    "discord": "discord.com",
    "slack": "slack.com",
    "adobe": "adobe.com",
    "reddit": "reddit.com",
}


def check_similarity(url: str) -> dict:
    """
    Check if a URL's domain is suspiciously similar to a known brand.

    Returns:
        {
            "is_similar": bool,
            "matched_brand": str or None,
            "similarity_score": float,
            "impersonates": str or None
        }
    """
    result = {
        "is_similar": False,
        "matched_brand": None,
        "similarity_score": 0.0,
        "impersonates": None,
    }

    try:
        parsed = urlparse(url if "://" in url else "http://" + url)
        hostname = (parsed.hostname or "").lower()
    except Exception:
        return result

    if not hostname:
        return result

    # Extract domain components for subdomain-level analysis
    ext = tldextract.extract(hostname)
    registered_domain = ext.top_domain_under_public_suffix  # e.g., "evil.com"
    subdomain = ext.subdomain                   # e.g., "secure-paypal-login"

    best_score = 0.0
    best_brand = None
    best_brand_domain = None

    for brand_name, brand_domain in KNOWN_BRANDS.items():
        # Skip if hostname IS the brand or a legitimate subdomain of it
        if hostname == brand_domain or hostname.endswith("." + brand_domain):
            continue

        # Method 1: Full hostname vs brand domain (original approach)
        score_full = fuzz.ratio(hostname, brand_domain)

        # Method 2: Partial ratio — catches brand substrings in longer hostnames
        score_partial = fuzz.partial_ratio(hostname, brand_domain) * 0.9

        # Use the best fuzzy score
        score = max(score_full, score_partial)

        # Method 3: Brand name directly in subdomain with a different domain
        # e.g., "secure-paypal-login.evil.com" → "paypal" in subdomain, domain ≠ paypal.com
        if (
            subdomain
            and brand_name in subdomain
            and registered_domain != brand_domain
        ):
            score = max(score, 92)

        if score > best_score:
            best_score = score
            best_brand = brand_name
            best_brand_domain = brand_domain

    result["similarity_score"] = round(best_score, 2)

    # Flag if similarity > 80% (lowered from 85 to catch more typosquatting)
    # Exact/legitimate matches were already skipped above via `continue`
    if best_score > 80 and best_brand_domain:
        result["is_similar"] = True
        result["matched_brand"] = best_brand
        result["impersonates"] = best_brand_domain

    return result
