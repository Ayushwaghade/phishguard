"""
PhishGuard AI — FastAPI Backend
Main application entry point with /analyze and /health endpoints.
"""

import asyncio
import hmac
import logging
from contextlib import asynccontextmanager
from urllib.parse import urlparse

import os
import tldextract
from fastapi import FastAPI, Request, Header, HTTPException, Depends
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel, field_validator

ADMIN_API_KEY = os.getenv("ADMIN_API_KEY", "changeme")

# Allowed origins for admin panel (CORS)
# The Chrome extension uses fetch with mode 'cors' but doesn't send Origin
# for simple requests, so it works with any CORS config.
ADMIN_CORS_ORIGINS = [
    "http://localhost:5173",   # Vite dev server
    "http://localhost:4173",   # Vite preview
    "http://127.0.0.1:5173",
    "http://127.0.0.1:4173",
]

async def verify_admin_key(x_api_key: str = Header(..., alias="x-api-key")):
    # SEC-6: Constant-time comparison to prevent timing attacks
    if not hmac.compare_digest(x_api_key, ADMIN_API_KEY):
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

# CORS — SEC-7: Use explicit origin list instead of wildcard.
# Chrome extensions don't send Origin on simple requests, so they work
# with any CORS config. The admin panel (Vite) needs explicit origins.
app.add_middleware(
    CORSMiddleware,
    allow_origins=ADMIN_CORS_ORIGINS + ["chrome-extension://*"],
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


# ─── Analysis Pipeline Helper ────────────────────────────────

async def run_analysis(url: str, dom_features: DomFeatures | None = None) -> dict:
    """
    Unified analysis pipeline to extract features, run ML models,
    check similarities, verify SSL, and call Google Safe Browsing.
    Used by both /analyze and /admin/inspect to eliminate code duplication.
    """
    # Step 1: Extract features (CPU-bound — offload to thread pool)
    try:
        features = await asyncio.to_thread(extract_features, url)
    except Exception as e:
        logger.warning("Feature extraction failed for %s: %s", url, e)
        features = {}

    # Step 2: ML model prediction (CPU-bound — offload to thread pool)
    ml_result = await asyncio.to_thread(predictor.predict, features)
    prediction = ml_result["prediction"]
    confidence = ml_result["confidence"]

    # Step 3: Domain similarity check (CPU-bound — offload to thread pool)
    similarity = await asyncio.to_thread(check_similarity, url)

    # Step 4: Calculate risk score
    # Base score from ML confidence
    # LOGIC-1: Increased phishing multiplier from 0.6 to 0.85 so highly confident ML predictions
    # can independently trigger the "dangerous" threshold (> 65) without requiring other penalties.
    if prediction == "phishing":
        risk_score = confidence * 0.85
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

    if dom_features:
        dom = dom_features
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
    ssl_res = None
    if url.startswith("https://"):
        # CRASH-2: Offload blocking SSL handshake to thread pool
        ssl_res = await asyncio.to_thread(verify_ssl, url)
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

    if dom_features:
        dom = dom_features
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

    risk_level, recommendation = _get_risk_level(risk_score)

    return {
        "prediction": prediction,
        "confidence": confidence,
        "risk_score": risk_score,
        "risk_level": risk_level,
        "features": features,
        "similarity": similarity,
        "reasons": reasons,
        "safe_browsing_result": safe_browsing_result,
        "recommendation": recommendation,
        "ssl_res": ssl_res,
        "ssl_expired": ssl_expired,
        "ssl_invalid": ssl_invalid
    }


# ─── Endpoints ────────────────────────────────────────────────

@app.post("/analyze", response_model=AnalyzeResponse)
@limiter.limit("30/minute")
async def analyze_url(request: Request, body: AnalyzeRequest):
    """
    Analyze a URL for phishing indicators.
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

    res = await run_analysis(url, body.dom_features)
    prediction = res["prediction"]
    confidence = res["confidence"]
    risk_score = res["risk_score"]
    risk_level = res["risk_level"]
    reasons = res["reasons"]
    similarity = res["similarity"]
    safe_browsing_result = res["safe_browsing_result"]
    recommendation = res["recommendation"]
    ssl_res = res["ssl_res"]

    # Extract SSL info to pass to the client
    res_ssl_issuer = "None"
    res_ssl_days_to_expiry = 0
    res_ssl_valid = False
    if url.startswith("https://") and ssl_res:
        res_ssl_issuer = ssl_res.get("issuer", "None")
        res_ssl_days_to_expiry = ssl_res.get("days_to_expiry", 0)
        res_ssl_valid = ssl_res.get("has_ssl", False) and not res["ssl_expired"] and not res["ssl_invalid"]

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
@limiter.limit("10/minute")
async def get_trusted_domains(request: Request):
    """Return the canonical trusted domains list.

    The Chrome extension fetches this on startup so that the backend
    is the single source of truth — no more duplicated whitelist.
    SEC-5: Rate-limited to prevent enumeration abuse.
    """
    return {"domains": TRUSTED_DOMAINS}


class FeedbackRequest(BaseModel):
    url: str
    predicted_label: str
    correct_label: str
    user_feedback: str

    @field_validator("url")
    @classmethod
    def validate_feedback_url(cls, v: str) -> str:
        v = v.strip()
        if len(v) > 2048:
            raise ValueError("URL exceeds maximum length")
        if not v.startswith(("http://", "https://")):
            raise ValueError("URL must start with http:// or https://")
        return v

    @field_validator("correct_label")
    @classmethod
    def validate_correct_label(cls, v: str) -> str:
        if v not in ("phishing", "legitimate"):
            raise ValueError("correct_label must be 'phishing' or 'legitimate'")
        return v

    @field_validator("user_feedback")
    @classmethod
    def validate_user_feedback(cls, v: str) -> str:
        if v not in ("correct", "wrong"):
            raise ValueError("user_feedback must be 'correct' or 'wrong'")
        return v


@app.post("/feedback")
@limiter.limit("5/minute")
async def receive_feedback(request: Request, body: FeedbackRequest):
    """
    Receive user feedback (correct/wrong) on a scanned URL.
    Updates the local threat database dynamically.
    SEC-2: Rate-limited to 5/min per IP to prevent data poisoning.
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
async def get_flagged_domains(
    page: int | None = None,
    limit: int | None = None,
    admin_key: str = Depends(verify_admin_key)
):
    """Retrieve the active watch-list and confirmed threat domains with optional pagination (PERF-5)."""
    database = db.get_db()
    if page is not None or limit is not None:
        p = page if page is not None and page >= 1 else 1
        l = limit if limit is not None and 1 <= limit <= 1000 else 50
        skip = (p - 1) * l
        cursor = database["flagged_domains"].find({}, {"_id": 0}).skip(skip).limit(l)
        records = await cursor.to_list(length=l)
        return records
    else:
        cursor = database["flagged_domains"].find({}, {"_id": 0})
        records = await cursor.to_list(length=1000)
        return records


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
async def get_admin_feedback(
    page: int | None = None,
    limit: int | None = None,
    admin_key: str = Depends(verify_admin_key)
):
    """Retrieve all user feedback logs with optional pagination (PERF-5)."""
    database = db.get_db()
    if page is not None or limit is not None:
        p = page if page is not None and page >= 1 else 1
        l = limit if limit is not None and 1 <= limit <= 1000 else 50
        skip = (p - 1) * l
        cursor = database["feedback"].find({}, {"_id": 0}).skip(skip).limit(l)
        records = await cursor.to_list(length=l)
        return records
    else:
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
    """Inspect any domain using the shared feature extraction and ML pipeline (LOGIC-4)."""
    domain = body.domain.strip()
    if not domain:
        raise HTTPException(status_code=400, detail="Domain cannot be empty")
        
    url = normalize_domain_to_url(domain)
    res = await run_analysis(url, None)
    
    return {
        "domain": domain,
        "url": url,
        "prediction": res["prediction"],
        "confidence": res["confidence"],
        "risk_score": res["risk_score"],
        "risk_level": res["risk_level"],
        "features": res["features"],
        "similarity": res["similarity"],
        "reasons": res["reasons"]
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




