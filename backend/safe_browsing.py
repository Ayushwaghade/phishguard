"""
PhishGuard AI — Google Safe Browsing API Checker
Checks URLs against Google Safe Browsing threat lists.
Uses async httpx to avoid blocking the FastAPI event loop.
"""

import logging
import os
import httpx
from dotenv import load_dotenv

logger = logging.getLogger("phishguard")

# Load environment variables from .env file (explicit path)
_env_path = os.path.join(os.path.dirname(__file__), ".env")
load_dotenv(_env_path)


SAFE_BROWSING_URL = "https://safebrowsing.googleapis.com/v4/threatMatches:find"

THREAT_TYPES = [
    "MALWARE",
    "SOCIAL_ENGINEERING",
    "UNWANTED_SOFTWARE",
    "POTENTIALLY_HARMFUL_APPLICATION",
]


_client = None

def get_client() -> httpx.AsyncClient:
    global _client
    if _client is None:
        _client = httpx.AsyncClient(timeout=5.0)
    return _client


async def check_safe_browsing(url: str) -> dict:
    """
    Check a URL against Google Safe Browsing API v4.

    Uses a pooled async httpx client to avoid blocking and minimize overhead.

    Returns:
        {
            "is_flagged": bool,
            "threat_type": str or None
        }
    """
    result = {
        "is_flagged": False,
        "threat_type": None,
    }

    try:
        api_key = os.getenv("SAFE_BROWSING_API_KEY")

        # Silently return if no API key is configured
        if not api_key or api_key == "your_key_here":
            return result

        payload = {
            "client": {
                "clientId": "phishguard-ai",
                "clientVersion": "1.0.0",
            },
            "threatInfo": {
                "threatTypes": THREAT_TYPES,
                "platformTypes": ["ANY_PLATFORM"],
                "threatEntryTypes": ["URL"],
                "threatEntries": [{"url": url}],
            },
        }

        client = get_client()
        response = await client.post(
            SAFE_BROWSING_URL,
            params={"key": api_key},
            json=payload,
        )

        if response.status_code == 200:
            data = response.json()
            matches = data.get("matches", [])
            if matches:
                result["is_flagged"] = True
                result["threat_type"] = matches[0].get("threatType", "UNKNOWN")

    except Exception as e:
        # Never crash — log and return safe defaults
        logger.warning("Safe Browsing API error: %s", e)

    return result
