"""
PhishGuard AI — SSL Certificate Verifier
Checks SSL certificates of HTTPS websites to verify validity and extract issuer info.
"""

import socket
import ssl
import datetime
import logging
from urllib.parse import urlparse

logger = logging.getLogger("phishguard")


def verify_ssl(url: str) -> dict:
    """
    Establish a TLS handshake and check SSL certificate.

    Returns a dict with:
        {
            "has_ssl": bool,
            "expired": bool,
            "issuer": str,
            "days_to_expiry": int,
            "error": str or None
        }
    """
    result = {
        "has_ssl": False,
        "expired": False,
        "issuer": "None",
        "days_to_expiry": 0,
        "error": None,
    }

    try:
        parsed = urlparse(url if "://" in url else "https://" + url)
        if parsed.scheme != "https":
            return result

        hostname = parsed.hostname
        if not hostname:
            return result

        port = parsed.port or 443

        # Connect and perform handshake
        context = ssl.create_default_context()
        with socket.create_connection((hostname, port), timeout=3) as sock:
            with context.wrap_socket(sock, server_hostname=hostname) as ssock:
                cert = ssock.getpeercert()

        if cert:
            result["has_ssl"] = True

            # Expiry date parsing
            # format example: 'notAfter': 'May  5 12:00:00 2027 GMT'
            not_after_str = cert.get("notAfter")
            if not_after_str:
                try:
                    expiry_date = datetime.datetime.strptime(not_after_str, "%b %d %H:%M:%S %Y %Z")
                    now = datetime.datetime.utcnow()
                    days_to_expiry = (expiry_date - now).days
                    result["days_to_expiry"] = days_to_expiry
                    if days_to_expiry <= 0:
                        result["expired"] = True
                except Exception as ex:
                    logger.warning("Could not parse cert expiry date '%s': %s", not_after_str, ex)

            # Issuer details extraction
            issuer = cert.get("issuer")
            if issuer:
                try:
                    # issuer is represented as nested tuples
                    issuer_dict = {k: v for sub in issuer for k, v in sub}
                    result["issuer"] = issuer_dict.get("organizationName", issuer_dict.get("commonName", "Unknown"))
                except Exception as ex:
                    logger.warning("Could not extract cert issuer structure: %s", ex)

            logger.info(
                "[SSL Check] %s: Valid=%s, Issuer='%s', DaysRemaining=%d",
                hostname,
                not result["expired"],
                result["issuer"],
                result["days_to_expiry"],
            )

    except Exception as e:
        result["error"] = str(e)
        logger.warning("[SSL Check] Failed connection to %s: %s", urlparse(url).hostname or url, e)

    return result
