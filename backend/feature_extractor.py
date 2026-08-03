"""
PhishGuard AI — Feature Extractor
Extracts 55 URL-based features for phishing detection.
"""

import logging
import re
import math
from urllib.parse import urlparse, parse_qs

import tldextract

logger = logging.getLogger("phishguard")


# Known URL shortening services
SHORTENING_SERVICES = [
    "bit.ly", "goo.gl", "tinyurl.com", "ow.ly",
    "t.co", "buff.ly", "shorte.st"
]

# Phishing hint keywords
PHISH_HINTS_KEYWORDS = [
    "login", "verify", "secure", "account", "update",
    "banking", "confirm", "password", "signin", "otp",
    "webscr", "payment"
]

# Known brand domains
BRAND_LIST = [
    "google", "paypal", "amazon", "facebook", "microsoft",
    "apple", "netflix", "instagram", "linkedin", "twitter",
    "whatsapp", "youtube"
]

# Suspicious TLDs
SUSPICIOUS_TLDS = [
    ".zip", ".review", ".country", ".kim", ".cricket",
    ".science", ".work", ".party", ".gq", ".link",
    ".ml", ".cf", ".ga", ".tk"
]

# Standard ports
STANDARD_PORTS = {80, 443, 8080}

# Common TLDs for tld_in_path / tld_in_subdomain checks
COMMON_TLDS = [
    ".com", ".org", ".net", ".edu", ".gov", ".mil",
    ".co", ".io", ".info", ".biz", ".xyz", ".online",
    ".site", ".tech", ".store", ".app", ".dev"
]


def _is_ip_address(hostname: str) -> bool:
    """Check if the hostname is an IP address (IPv4 or IPv6)."""
    # IPv4
    ipv4_pattern = re.compile(
        r"^(\d{1,3}\.){3}\d{1,3}$"
    )
    if ipv4_pattern.match(hostname):
        return True
    # IPv6 (simplified — bracket-wrapped or raw hex groups)
    if ":" in hostname and all(c in "0123456789abcdefABCDEF:" for c in hostname.replace("[", "").replace("]", "")):
        return True
    return False


def _split_words(text: str) -> list:
    """Split text on common URL delimiters."""
    return [w for w in re.split(r"[/\-._?=&]", text) if w]


def _char_repeat(url: str) -> int:
    """Return max count of any single character repeated consecutively."""
    if not url:
        return 0
    max_repeat = 1
    current_repeat = 1
    for i in range(1, len(url)):
        if url[i] == url[i - 1]:
            current_repeat += 1
            max_repeat = max(max_repeat, current_repeat)
        else:
            current_repeat = 1
    return max_repeat


def _consonant_ratio(domain: str) -> float:
    """Calculate consonant ratio of domain (letters only)."""
    letters = re.sub(r"[^a-zA-Z]", "", domain)
    if not letters:
        return 0.0
    vowels = set("aeiouAEIOU")
    consonants = sum(1 for c in letters if c not in vowels)
    return consonants / len(letters)


def _get_tld(hostname: str) -> str:
    """Extract TLD from hostname using tldextract for multi-part TLD support."""
    ext = tldextract.extract(hostname)
    return "." + ext.suffix if ext.suffix else ""


def _get_subdomain(hostname: str) -> str:
    """Extract subdomain from hostname using tldextract."""
    ext = tldextract.extract(hostname)
    return ext.subdomain


def _get_domain_name(hostname: str) -> str:
    """Extract the registered domain name (without TLD) using tldextract."""
    ext = tldextract.extract(hostname)
    return ext.domain if ext.domain else hostname


def extract_features(url: str) -> dict:
    """
    Extract 55 features from a raw URL string.
    Returns a flat dictionary with float/int values.
    """
    features = {}

    try:
        parsed = urlparse(url if "://" in url else "http://" + url)
        hostname = parsed.hostname or ""
        path = parsed.path or ""
        query = parsed.query or ""
        full_url = url.lower()
        hostname_lower = hostname.lower()
    except Exception:
        # Return all zeros on parse failure
        return {name: 0 for name in _get_feature_names()}

    # --- Basic length features ---
    features["length_url"] = len(url)
    features["length_hostname"] = len(hostname)

    # --- IP address ---
    features["ip"] = 1 if _is_ip_address(hostname) else 0

    # --- Character counts ---
    features["nb_dots"] = url.count(".")
    features["nb_hyphens"] = url.count("-")
    features["nb_at"] = url.count("@")
    features["nb_qm"] = url.count("?")
    features["nb_and"] = url.count("&")
    features["nb_or"] = url.count("|")
    features["nb_eq"] = url.count("=")
    features["nb_underscore"] = url.count("_")
    features["nb_tilde"] = url.count("~")
    features["nb_percent"] = url.count("%")
    features["nb_slash"] = url.count("/")
    features["nb_star"] = url.count("*")
    features["nb_colon"] = url.count(":")
    features["nb_comma"] = url.count(",")
    features["nb_semicolumn"] = url.count(";")
    features["nb_dollar"] = url.count("$")
    features["nb_space"] = url.count(" ") + url.count("%20")

    # --- Keyword counts ---
    features["nb_www"] = full_url.count("www")
    features["nb_com"] = full_url.count(".com")
    features["nb_dslash"] = full_url.count("//")

    # --- HTTP in path ---
    features["http_in_path"] = 1 if "http" in path.lower() else 0

    # --- HTTPS token ---
    # 1 if the URL scheme is not https (i.e., uses http or no scheme)
    features["https_token"] = 0 if parsed.scheme == "https" else 1

    # --- Digit ratios ---
    url_chars = [c for c in url if c.isalnum()]
    url_digits = [c for c in url if c.isdigit()]
    features["ratio_digits_url"] = len(url_digits) / len(url_chars) if url_chars else 0

    host_chars = [c for c in hostname if c.isalnum()]
    host_digits = [c for c in hostname if c.isdigit()]
    features["ratio_digits_host"] = len(host_digits) / len(host_chars) if host_chars else 0

    # --- Punycode ---
    features["punycode"] = 1 if "xn--" in hostname_lower else 0

    # --- Port ---
    try:
        port = parsed.port
    except (ValueError, TypeError):
        port = None  # Out-of-range or unparseable port
    features["port"] = 1 if port and port not in STANDARD_PORTS else 0

    # --- TLD in path ---
    features["tld_in_path"] = 1 if any(tld in path.lower() for tld in COMMON_TLDS) else 0

    # --- TLD in subdomain ---
    subdomain = _get_subdomain(hostname)
    features["tld_in_subdomain"] = 1 if any(tld.strip(".") in subdomain.lower() for tld in COMMON_TLDS) else 0

    # --- Abnormal subdomain ---
    # Flag if subdomain has more than usual depth or contains suspicious patterns
    features["abnormal_subdomain"] = 1 if subdomain.count(".") > 1 else 0

    # --- Number of subdomains ---
    parts = hostname.split(".")
    features["nb_subdomains"] = max(0, len(parts) - 2)

    # --- Prefix/suffix (hyphen in domain) ---
    features["prefix_suffix"] = 1 if "-" in hostname else 0

    # --- Random domain ---
    domain_name = _get_domain_name(hostname)
    features["random_domain"] = 1 if _consonant_ratio(domain_name) > 0.6 else 0

    # --- Shortening service ---
    features["shortening_service"] = 1 if any(
        hostname_lower == s or hostname_lower.endswith("." + s)
        for s in SHORTENING_SERVICES
    ) else 0

    # --- Path extension ---
    ext_match = re.search(r"\.\w{2,4}$", path)
    features["path_extension"] = 1 if ext_match else 0

    # --- Redirections ---
    features["nb_redirection"] = full_url.count("//") - 1 if full_url.count("//") > 1 else 0
    # External redirections — detecting these requires following HTTP redirects,
    # which would add network latency to what should be pure URL parsing.
    # Kept as 0 (known limitation). The model was trained with this feature
    # in its column list; removing it would break feature alignment.
    # TODO: Consider implementing via async HEAD requests at the API layer.
    features["nb_external_redirection"] = 0

    # --- Word-based features ---
    words_raw = _split_words(url)
    words_host = _split_words(hostname)
    words_path = _split_words(path)

    word_lengths_raw = [len(w) for w in words_raw] if words_raw else [0]
    word_lengths_host = [len(w) for w in words_host] if words_host else [0]
    word_lengths_path = [len(w) for w in words_path] if words_path else [0]

    features["length_words_raw"] = len(words_raw)
    features["char_repeat"] = _char_repeat(url)

    features["shortest_words_raw"] = min(word_lengths_raw)
    features["shortest_word_host"] = min(word_lengths_host)
    features["shortest_word_path"] = min(word_lengths_path)

    features["longest_words_raw"] = max(word_lengths_raw)
    features["longest_word_host"] = max(word_lengths_host)
    features["longest_word_path"] = max(word_lengths_path)

    features["avg_words_raw"] = sum(word_lengths_raw) / len(word_lengths_raw) if word_lengths_raw else 0
    features["avg_word_host"] = sum(word_lengths_host) / len(word_lengths_host) if word_lengths_host else 0
    features["avg_word_path"] = sum(word_lengths_path) / len(word_lengths_path) if word_lengths_path else 0

    # --- Phish hints ---
    features["phish_hints"] = sum(
        full_url.count(keyword) for keyword in PHISH_HINTS_KEYWORDS
    )

    # --- Brand-based features ---
    features["domain_in_brand"] = 1 if domain_name.lower() in BRAND_LIST else 0

    features["brand_in_subdomain"] = 1 if any(
        brand in subdomain.lower() for brand in BRAND_LIST
    ) else 0

    features["brand_in_path"] = 1 if any(
        brand in path.lower() for brand in BRAND_LIST
    ) else 0

    # --- Suspicious TLD ---
    tld = _get_tld(hostname)
    features["suspecious_tld"] = 1 if tld.lower() in SUSPICIOUS_TLDS else 0

    # ─── Feature count validation ────────────────────────────
    expected = set(_get_feature_names())
    actual = set(features.keys())
    if expected != actual:
        missing = expected - actual
        extra = actual - expected
        if missing:
            logger.warning("Missing features: %s", missing)
        if extra:
            logger.warning("Extra features not in model: %s", extra)

    return features


def _get_feature_names() -> list:
    """Return the ordered list of all 55 feature names."""
    return [
        "length_url", "length_hostname", "ip", "nb_dots", "nb_hyphens",
        "nb_at", "nb_qm", "nb_and", "nb_or", "nb_eq", "nb_underscore",
        "nb_tilde", "nb_percent", "nb_slash", "nb_star", "nb_colon",
        "nb_comma", "nb_semicolumn", "nb_dollar", "nb_space", "nb_www",
        "nb_com", "nb_dslash", "http_in_path", "https_token",
        "ratio_digits_url", "ratio_digits_host", "punycode", "port",
        "tld_in_path", "tld_in_subdomain", "abnormal_subdomain",
        "nb_subdomains", "prefix_suffix", "random_domain",
        "shortening_service", "path_extension", "nb_redirection",
        "nb_external_redirection", "length_words_raw", "char_repeat",
        "shortest_words_raw", "shortest_word_host", "shortest_word_path",
        "longest_words_raw", "longest_word_host", "longest_word_path",
        "avg_words_raw", "avg_word_host", "avg_word_path", "phish_hints",
        "domain_in_brand", "brand_in_subdomain", "brand_in_path",
        "suspecious_tld"
    ]
