"""
PhishGuard AI — Domain Similarity Checker
Compares URL domains against known brands using fuzzy matching.
"""

from urllib.parse import urlparse
from rapidfuzz import fuzz


KNOWN_BRANDS = {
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

    best_score = 0.0
    best_brand = None
    best_brand_domain = None

    for brand_name, brand_domain in KNOWN_BRANDS.items():
        # Compare the full hostname against the brand domain
        score = fuzz.ratio(hostname, brand_domain)

        if score > best_score:
            best_score = score
            best_brand = brand_name
            best_brand_domain = brand_domain

    result["similarity_score"] = round(best_score, 2)

    # Flag only if similarity > 85% AND NOT an exact match
    if best_score > 85 and hostname != best_brand_domain:
        result["is_similar"] = True
        result["matched_brand"] = best_brand
        result["impersonates"] = best_brand_domain

    return result
