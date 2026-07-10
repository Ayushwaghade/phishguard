"""
PhishGuard AI — FastAPI Backend
Main application entry point with /analyze and /health endpoints.
"""

import logging
from contextlib import asynccontextmanager
from urllib.parse import urlparse

import os
import tldextract
from fastapi import FastAPI, Request, Header, HTTPException, Depends
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel, field_validator

ADMIN_API_KEY = os.getenv("ADMIN_API_KEY", "changeme")

async def verify_admin_key(x_api_key: str = Header(..., alias="x-api-key")):
    if x_api_key != ADMIN_API_KEY:
        raise HTTPException(status_code=403, detail="Invalid API key")
    return x_api_key
from slowapi import Limiter, _rate_limit_exceeded_handler
from slowapi.errors import RateLimitExceeded
from slowapi.util import get_remote_address

from feature_extractor import extract_features
from similarity import check_similarity
from safe_browsing import check_safe_browsing
from predictor import PhishingPredictor
from ssl_verifier import verify_ssl
import db


# ─── Logging Setup ────────────────────────────────────────────

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
)
logger = logging.getLogger("phishguard")


# ─── Trusted Domain Whitelist ─────────────────────────────────

TRUSTED_DOMAINS = [
    "google.com", "google.co.in", "googleapis.com", "gstatic.com",
    "youtube.com", "youtu.be", "ytimg.com",
    "microsoft.com", "live.com", "office.com", "office365.com",
    "outlook.com", "microsoftonline.com", "azure.com",
    "apple.com", "icloud.com",
    "amazon.com", "amazon.in", "amazonaws.com", "aws.amazon.com",
    "facebook.com", "fb.com", "instagram.com",
    "twitter.com", "x.com",
    "linkedin.com",
    "github.com", "githubusercontent.com",
    "stackoverflow.com", "stackexchange.com",
    "reddit.com",
    "wikipedia.org", "wikimedia.org",
    "cloudflare.com",
    "whatsapp.com", "whatsapp.net",
    "netflix.com",
    "paypal.com",
    "zoom.us",
    "dropbox.com",
    "notion.so",
    "figma.com",
    # NOTE: vercel.app, netlify.app, herokuapp.com removed — free hosting
    # platforms where anyone can deploy phishing pages.
    "sbi.co.in", "onlinesbi.sbi",
    "hdfcbank.com", "icicibank.com",
]


def _is_trusted_domain(url: str) -> bool:
    """Check if a URL belongs to a known trusted domain."""
    try:
        hostname = urlparse(url).hostname or ""
        hostname = hostname.lower()
        return any(
            hostname == domain or hostname.endswith("." + domain)
            for domain in TRUSTED_DOMAINS
        )
    except Exception:
        return False


# ─── App Setup ────────────────────────────────────────────────

@asynccontextmanager
async def lifespan(app: FastAPI):
    """Startup/shutdown lifecycle for the FastAPI app."""
    await db.init_db()
    logger.info("=" * 50)
    logger.info("  PhishGuard AI - Backend Server")
    logger.info("  Model loaded: %s", predictor.model_loaded)
    logger.info("  Endpoints: POST /analyze, GET /health")
    logger.info("  Server is ready!")
    logger.info("=" * 50)
    yield


app = FastAPI(
    title="PhishGuard AI",
    description="AI-powered phishing detection API",
    version="1.0.0",
    lifespan=lifespan,
)

# CORS — allow all origins (Chrome Extension needs this)
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=False,
    allow_methods=["*"],
    allow_headers=["*"],
)

# Rate limiting — 30 requests per minute per IP
limiter = Limiter(key_func=get_remote_address)
app.state.limiter = limiter
app.add_exception_handler(RateLimitExceeded, _rate_limit_exceeded_handler)


# ─── Load Model at Startup ───────────────────────────────────

predictor = PhishingPredictor()


# ─── Request / Response Models ────────────────────────────────

class DomFeatures(BaseModel):
    has_password_field: bool = False
    has_external_form_action: bool = False
    has_hidden_iframe: bool = False
    is_right_click_disabled: bool = False
    page_title: str = ""


class AnalyzeRequest(BaseModel):
    url: str
    skip_whitelist: bool = False
    dom_features: DomFeatures | None = None

    @field_validator("url")
    @classmethod
    def validate_url(cls, v: str) -> str:
        v = v.strip()
        if len(v) > 2048:
            raise ValueError("URL exceeds maximum length of 2048 characters")
        if not v.startswith(("http://", "https://")):
            raise ValueError("URL must start with http:// or https://")
        return v


class AnalyzeResponse(BaseModel):
    url: str
    prediction: str
    confidence: float
    risk_score: int
    risk_level: str
    reasons: list
    similar_to: str | None
    safe_browsing_flagged: bool
    recommendation: str
    ssl_issuer: str | None = None
    ssl_days_to_expiry: int | None = None
    ssl_valid: bool = False


# ─── Risk Level Mapping ──────────────────────────────────────

def _get_risk_level(score: int) -> tuple:
    """Return (risk_level, recommendation) based on risk score."""
    if score <= 40:
        return "safe", "This site appears safe"
    elif score <= 65:
        return "suspicious", "Proceed with caution"
    else:
        return "dangerous", "Leave this site immediately"


# ─── Endpoints ────────────────────────────────────────────────

@app.post("/analyze", response_model=AnalyzeResponse)
@limiter.limit("30/minute")
async def analyze_url(request: Request, body: AnalyzeRequest):
    """
    Analyze a URL for phishing indicators.

    Detection pipeline:
    1. Extract 55 URL features
    2. Run ML model prediction
    3. Run domain similarity check
    4. Calculate risk score
    5. If suspicious → check Google Safe Browsing
    6. Build reasons list
    7. Return structured response
    """
    url = body.url

    # Step 0: Trusted domain fast-path (eliminates false positives)
    if not body.skip_whitelist and (_is_trusted_domain(url) or await db.is_domain_trusted(url)):
        return AnalyzeResponse(
            url=url,
            prediction="legitimate",
            confidence=99.0,
            risk_score=0,
            risk_level="safe",
            reasons=[],
            similar_to=None,
            safe_browsing_flagged=False,
            recommendation="This site appears safe",
            ssl_issuer="Trusted Domain Authority",
            ssl_days_to_expiry=365,
            ssl_valid=True,
        )

    # Step 0.5: Local community threat blocklist check
    registered_domain = db.get_registered_domain(url)
    if await db.is_domain_flagged(registered_domain):
        logger.info("[PhishGuard] [Blacklist] Blocked community-confirmed threat: %s", registered_domain)
        return AnalyzeResponse(
            url=url,
            prediction="phishing",
            confidence=100.0,
            risk_score=100,
            risk_level="dangerous",
            reasons=["Domain is a community-confirmed phishing threat"],
            similar_to=None,
            safe_browsing_flagged=False,
            recommendation="Leave this site immediately",
            ssl_issuer="None",
            ssl_days_to_expiry=0,
            ssl_valid=False,
        )

    # Step 1: Extract features
    try:
        features = extract_features(url)
    except Exception as e:
        logger.warning("Feature extraction failed for %s: %s", url, e)
        features = {}

    # Step 2: ML model prediction
    ml_result = predictor.predict(features)
    prediction = ml_result["prediction"]
    confidence = ml_result["confidence"]

    # Step 3: Domain similarity check
    similarity = check_similarity(url)

    # Step 4: Calculate risk score
    # Base score from ML confidence
    if prediction == "phishing":
        risk_score = confidence * 0.6
    else:
        risk_score = (100 - confidence) * 0.3

    # Similarity bonus
    if similarity["is_similar"]:
        risk_score += 30

    # Phish hints bonus (+5 per keyword, max 20)
    phish_hints_count = features.get("phish_hints", 0)
    risk_score += min(phish_hints_count * 5, 20)

    # HTTPS penalty
    if features.get("https_token", 0) == 1:
        risk_score += 10

    # DOM Features penalty
    brand_mismatch = False
    matched_brand_domain = None
    matched_brand_name = None

    if body.dom_features:
        dom = body.dom_features
        if dom.has_password_field:
            risk_score += 15
        if dom.has_external_form_action:
            risk_score += 20
        if dom.has_hidden_iframe:
            risk_score += 10
        if dom.is_right_click_disabled:
            risk_score += 5

        # Brand mismatch check: title contains brand but host doesn't match
        if dom.page_title:
            title_lower = dom.page_title.lower()
            try:
                hostname = urlparse(url).hostname or ""
                hostname = hostname.lower()
            except Exception:
                hostname = ""

            from similarity import KNOWN_BRANDS
            for brand_name, brand_domain in KNOWN_BRANDS.items():
                if brand_name in title_lower:
                    is_brand_host = (hostname == brand_domain or hostname.endswith("." + brand_domain))
                    if not is_brand_host and not _is_trusted_domain(url):
                        brand_mismatch = True
                        matched_brand_domain = brand_domain
                        matched_brand_name = brand_name
                        break

        if brand_mismatch:
            risk_score += 25

        logger.info(
            "[DOM Check] %s: PasswordField=%s, ExtFormAction=%s, HiddenIframe=%s, RightClickDisabled=%s, Title='%s', BrandMismatch=%s",
            urlparse(url).hostname or url,
            dom.has_password_field,
            dom.has_external_form_action,
            dom.has_hidden_iframe,
            dom.is_right_click_disabled,
            dom.page_title,
            brand_mismatch
        )

    # SSL Certificate Check (HTTPS only)
    ssl_expired = False
    ssl_invalid = False
    if url.startswith("https://"):
        ssl_res = verify_ssl(url)
        if ssl_res["has_ssl"]:
            if ssl_res["expired"]:
                risk_score += 25
                ssl_expired = True
        elif ssl_res["error"]:
            risk_score += 15
            ssl_invalid = True

    # Cap at 100
    risk_score = min(int(risk_score), 100)

    # Step 5: Run Google Safe Browsing check (always, regardless of risk score)
    safe_browsing_result = {"is_flagged": False, "threat_type": None}
    try:
        safe_browsing_result = await check_safe_browsing(url)
    except Exception as e:
        logger.warning("Safe Browsing check failed for %s: %s", url, e)

    # Step 7: If Safe Browsing flags it → add 20 more points
    if safe_browsing_result["is_flagged"]:
        risk_score = min(risk_score + 20, 100)

    # ─── Build reasons list ───────────────────────────────────

    reasons = []

    if similarity["is_similar"]:
        reasons.append(
            f"Domain closely resembles {similarity['impersonates']}"
        )

    if phish_hints_count > 0:
        reasons.append(
            f"Contains {phish_hints_count} suspicious keyword(s)"
        )

    if features.get("ip", 0) == 1:
        reasons.append("URL uses IP address instead of domain name")

    if features.get("prefix_suffix", 0) == 1:
        reasons.append("Hyphen detected in domain name")

    if features.get("https_token", 0) == 1:
        reasons.append("HTTP used instead of HTTPS")

    if ssl_expired:
        reasons.append("SSL certificate is expired")

    if ssl_invalid:
        reasons.append("Invalid or unverified SSL certificate")

    if features.get("suspecious_tld", 0) == 1:
        reasons.append("Suspicious top-level domain detected")

    if safe_browsing_result["is_flagged"]:
        threat = safe_browsing_result["threat_type"]
        reasons.append(f"Flagged by Google Safe Browsing ({threat})")

    if features.get("shortening_service", 0) == 1:
        reasons.append("URL uses a shortening service")

    if body.dom_features:
        dom = body.dom_features
        if dom.has_password_field:
            reasons.append("Contains password/credentials form on untrusted site")
        if dom.has_external_form_action:
            reasons.append("Form submission action points to external domain")
        if dom.has_hidden_iframe:
            reasons.append("Hidden or zero-sized iframe detected")
        if dom.is_right_click_disabled:
            reasons.append("Right-click context menu or text copy is disabled")
        if brand_mismatch and matched_brand_domain and matched_brand_name:
            reasons.append(
                f"Page title references brand '{matched_brand_name.upper()}' but domain is not {matched_brand_domain}"
            )

    # ─── Final risk level & recommendation ────────────────────

    risk_level, recommendation = _get_risk_level(risk_score)

    # Extract SSL info to pass to the client for developer/inspector view
    res_ssl_issuer = "None"
    res_ssl_days_to_expiry = 0
    res_ssl_valid = False
    if url.startswith("https://") and "ssl_res" in locals():
        res_ssl_issuer = ssl_res.get("issuer", "None")
        res_ssl_days_to_expiry = ssl_res.get("days_to_expiry", 0)
        res_ssl_valid = ssl_res.get("has_ssl", False) and not ssl_expired and not ssl_invalid

    # Log scan asynchronously to database for admin panel statistics
    try:
        await db.log_scan(
            url=url,
            risk_score=risk_score,
            risk_level=risk_level,
            prediction=prediction
        )
    except Exception as db_err:
        logger.error("Failed to log scan to DB: %s", db_err)

    return AnalyzeResponse(
        url=url,
        prediction=prediction,
        confidence=round(confidence, 1),
        risk_score=risk_score,
        risk_level=risk_level,
        reasons=reasons,
        similar_to=similarity.get("impersonates"),
        safe_browsing_flagged=safe_browsing_result["is_flagged"],
        recommendation=recommendation,
        ssl_issuer=res_ssl_issuer,
        ssl_days_to_expiry=res_ssl_days_to_expiry,
        ssl_valid=res_ssl_valid,
    )


@app.get("/health")
async def health_check(admin_key: str = Depends(verify_admin_key)):
    """Health check endpoint."""
    return {
        "status": "ok",
        "model_loaded": predictor.model_loaded,
    }


@app.get("/trusted-domains")
async def get_trusted_domains():
    """Return the canonical trusted domains list.

    The Chrome extension fetches this on startup so that the backend
    is the single source of truth — no more duplicated whitelist.
    """
    return {"domains": TRUSTED_DOMAINS}


class FeedbackRequest(BaseModel):
    url: str
    predicted_label: str
    correct_label: str
    user_feedback: str


@app.post("/feedback")
async def receive_feedback(body: FeedbackRequest):
    """
    Receive user feedback (correct/wrong) on a scanned URL.
    Updates the local threat database dynamically.
    """
    success = await db.add_feedback(
        url=body.url,
        predicted_label=body.predicted_label,
        correct_label=body.correct_label,
        user_feedback=body.user_feedback
    )
    return {"success": success}

@app.get("/admin/stats")
async def get_admin_stats(admin_key: str = Depends(verify_admin_key)):
    """Return full statistical aggregates for admin overview."""
    stats = await db.get_admin_stats()
    return stats


@app.get("/admin/scans")
async def get_recent_scans(admin_key: str = Depends(verify_admin_key)):
    """Retrieve the most recent scanned URLs."""
    scans = await db.get_recent_scans(limit=10)
    return scans


@app.get("/admin/flagged")
async def get_flagged_domains(admin_key: str = Depends(verify_admin_key)):
    """Retrieve the active watch-list and confirmed threat domains."""
    database = db.get_db()
    cursor = database["flagged_domains"].find({}, {"_id": 0})
    records = await cursor.to_list(length=1000)
    return records


class FlagDomainRequest(BaseModel):
    domain: str
    confirmed: bool = True


@app.post("/admin/flag")
async def flag_domain_manually(body: FlagDomainRequest, admin_key: str = Depends(verify_admin_key)):
    """Manually flag or confirm a domain threat."""
    from datetime import datetime
    domain = body.domain.strip().lower()
    if not domain:
        raise HTTPException(status_code=400, detail="Domain cannot be empty")
    
    database = db.get_db()
    await database["flagged_domains"].update_one(
        {"domain": domain},
        {
            "$set": {
                "domain": domain,
                "confirmed": body.confirmed,
                "last_seen": datetime.utcnow(),
                "source": "admin_console"
            },
            "$setOnInsert": {
                "first_seen": datetime.utcnow(),
                "times_reported": 3 if body.confirmed else 1
            }
        },
        upsert=True
    )
    return {"success": True, "message": f"Successfully flagged {domain}"}


@app.delete("/admin/flagged/{domain}")
async def unflag_domain(domain: str, admin_key: str = Depends(verify_admin_key)):
    """Remove a domain from the flagged domains collection."""
    domain = domain.strip().lower()
    database = db.get_db()
    result = await database["flagged_domains"].delete_one({"domain": domain})
    if result.deleted_count == 0:
        raise HTTPException(status_code=404, detail="Domain not found in flagged list")
    return {"success": True, "message": f"Removed {domain} from flagged list"}


@app.get("/admin/feedback")
async def get_admin_feedback(admin_key: str = Depends(verify_admin_key)):
    """Retrieve all user feedback logs."""
    database = db.get_db()
    cursor = database["feedback"].find({}, {"_id": 0})
    records = await cursor.to_list(length=1000)
    return records


class InspectRequest(BaseModel):
    domain: str


class FlagRequest(BaseModel):
    domain: str
    risk_score: int = 100


class TrustRequest(BaseModel):
    domain: str


def normalize_domain_to_url(domain: str) -> str:
    domain = domain.strip()
    if domain.startswith(("http://", "https://")):
        return domain
    return f"https://{domain}"


@app.post("/admin/inspect")
async def inspect_domain(body: InspectRequest, admin_key: str = Depends(verify_admin_key)):
    """Inspect any domain using the feature extraction and ML pipeline."""
    domain = body.domain.strip()
    if not domain:
        raise HTTPException(status_code=400, detail="Domain cannot be empty")
        
    url = normalize_domain_to_url(domain)
    
    # Step 1: Extract features
    try:
        features = extract_features(url)
    except Exception as e:
        logger.warning("Feature extraction failed for %s: %s", url, e)
        features = {}

    # Step 2: ML model prediction
    ml_result = predictor.predict(features)
    prediction = ml_result["prediction"]
    confidence = ml_result["confidence"]

    # Step 3: Domain similarity check
    similarity = check_similarity(url)

    # Step 4: Calculate risk score
    if prediction == "phishing":
        risk_score = confidence * 0.6
    else:
        risk_score = (100 - confidence) * 0.3

    if similarity["is_similar"]:
        risk_score += 30

    phish_hints_count = features.get("phish_hints", 0)
    risk_score += min(phish_hints_count * 5, 20)

    if features.get("https_token", 0) == 1:
        risk_score += 10

    ssl_expired = False
    ssl_invalid = False
    if url.startswith("https://"):
        ssl_res = verify_ssl(url)
        if ssl_res["has_ssl"]:
            if ssl_res["expired"]:
                risk_score += 25
                ssl_expired = True
        elif ssl_res["error"]:
            risk_score += 15
            ssl_invalid = True

    risk_score = min(int(risk_score), 100)

    # Run Google Safe Browsing check
    safe_browsing_result = {"is_flagged": False, "threat_type": None}
    try:
        safe_browsing_result = await check_safe_browsing(url)
    except Exception as e:
        logger.warning("Safe Browsing check failed for %s: %s", url, e)

    if safe_browsing_result["is_flagged"]:
        risk_score = min(risk_score + 20, 100)

    # Build reasons
    reasons = []
    if similarity["is_similar"]:
        reasons.append(f"Domain closely resembles {similarity['impersonates']}")
    if phish_hints_count > 0:
        reasons.append(f"Contains {phish_hints_count} suspicious keyword(s)")
    if features.get("ip", 0) == 1:
        reasons.append("URL uses IP address instead of domain name")
    if features.get("prefix_suffix", 0) == 1:
        reasons.append("Hyphen detected in domain name")
    if features.get("https_token", 0) == 1:
        reasons.append("HTTP used instead of HTTPS")
    if ssl_expired:
        reasons.append("SSL certificate is expired")
    if ssl_invalid:
        reasons.append("Invalid or unverified SSL certificate")
    if features.get("suspecious_tld", 0) == 1:
        reasons.append("Suspicious top-level domain detected")
    if safe_browsing_result["is_flagged"]:
        threat = safe_browsing_result["threat_type"]
        reasons.append(f"Flagged by Google Safe Browsing ({threat})")
    if features.get("shortening_service", 0) == 1:
        reasons.append("URL uses a shortening service")

    risk_level, _ = _get_risk_level(risk_score)

    return {
        "domain": domain,
        "url": url,
        "prediction": prediction,
        "confidence": confidence,
        "risk_score": risk_score,
        "risk_level": risk_level,
        "features": features,
        "similarity": similarity,
        "reasons": reasons
    }


@app.post("/admin/flagged")
async def manually_flag_domain_route(body: FlagRequest, admin_key: str = Depends(verify_admin_key)):
    """Manually flag a domain as a community threat."""
    success = await db.manually_flag_domain(
        domain=body.domain,
        risk_score=body.risk_score,
        source="admin_manual"
    )
    if not success:
        raise HTTPException(status_code=500, detail="Database write failure")
    return {"status": "flagged", "domain": body.domain}


@app.post("/admin/trusted")
async def manually_trust_domain_route(body: TrustRequest, admin_key: str = Depends(verify_admin_key)):
    """Manually whitelist/trust a domain."""
    success = await db.manually_trust_domain(
        domain=body.domain,
        added_by="admin"
    )
    if not success:
        raise HTTPException(status_code=500, detail="Database write failure")
    return {"status": "trusted", "domain": body.domain}




