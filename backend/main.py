"""
PhishGuard AI — FastAPI Backend
Main application entry point with /analyze and /health endpoints.
"""

from contextlib import asynccontextmanager
from urllib.parse import urlparse

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel, field_validator

from feature_extractor import extract_features
from similarity import check_similarity
from safe_browsing import check_safe_browsing
from predictor import PhishingPredictor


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
    "vercel.app", "netlify.app", "herokuapp.com",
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
    print("=" * 50)
    print("  PhishGuard AI - Backend Server")
    print(f"   Model loaded: {predictor.model_loaded}")
    print("   Endpoints: POST /analyze, GET /health")
    print("   Server is ready!")
    print("=" * 50)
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


# ─── Load Model at Startup ───────────────────────────────────

predictor = PhishingPredictor()


# ─── Request / Response Models ────────────────────────────────

class AnalyzeRequest(BaseModel):
    url: str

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
async def analyze_url(request: AnalyzeRequest):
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
    url = request.url

    # Step 0: Trusted domain fast-path (eliminates false positives)
    if _is_trusted_domain(url):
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
        )

    # Step 1: Extract features
    try:
        features = extract_features(url)
    except Exception:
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

    # Cap at 100
    risk_score = min(int(risk_score), 100)

    # Step 5: Run Google Safe Browsing check (always, regardless of risk score)
    safe_browsing_result = {"is_flagged": False, "threat_type": None}
    try:
        safe_browsing_result = check_safe_browsing(url)
    except Exception:
        pass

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

    if features.get("suspecious_tld", 0) == 1:
        reasons.append("Suspicious top-level domain detected")

    if safe_browsing_result["is_flagged"]:
        threat = safe_browsing_result["threat_type"]
        reasons.append(f"Flagged by Google Safe Browsing ({threat})")

    if features.get("shortening_service", 0) == 1:
        reasons.append("URL uses a shortening service")

    # ─── Final risk level & recommendation ────────────────────

    risk_level, recommendation = _get_risk_level(risk_score)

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
    )


@app.get("/health")
async def health_check():
    """Health check endpoint."""
    return {
        "status": "ok",
        "model_loaded": predictor.model_loaded,
    }



