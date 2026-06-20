# PhishGuard AI

AI-powered phishing detection Chrome extension backed by an XGBoost ML model and Google Safe Browsing API.

## Architecture

```
phishguard/
├── backend/                    # FastAPI + XGBoost ML backend
│   ├── main.py                 # API server (/analyze, /health)
│   ├── feature_extractor.py    # 55 URL-based feature extraction
│   ├── predictor.py            # XGBoost model + heuristic fallback
│   ├── similarity.py           # Fuzzy brand-domain matching (rapidfuzz)
│   ├── safe_browsing.py        # Google Safe Browsing API v4
│   ├── models/                 # Pre-trained .pkl model files
│   └── tests/                  # pytest test suite
├── extension/                  # Chrome Extension (Manifest V3)
│   ├── manifest.json           # Extension configuration
│   ├── background.js           # Service worker — auto-scans every tab
│   ├── popup.html / popup.js   # Popup UI showing scan results
│   ├── dashboard.html / .js    # Full-page scan history dashboard
│   └── styles.css / dashboard.css
└── .gitignore
```

## Detection Pipeline

1. **Feature Extraction** — 55 URL-based features (length, char counts, TLD checks, etc.)
2. **ML Prediction** — XGBoost classifier with heuristic fallback
3. **Domain Similarity** — Fuzzy matching against known brands (Google, PayPal, etc.)
4. **Risk Scoring** — Weighted combination of ML confidence + similarity + keyword hints
5. **Google Safe Browsing** — Cross-check against Google's threat database
6. **Warning Injection** — Banner injected into suspicious/dangerous pages

## Quick Start

### Backend Setup

```bash
cd backend
python -m venv .venv
# Windows
.venv\Scripts\activate
# macOS/Linux
source .venv/bin/activate

pip install -r requirements.txt

# Configure API key
cp .env.example .env
# Edit .env and add your Google Safe Browsing API key
```

Get a free API key from the [Google Cloud Console](https://console.cloud.google.com/apis/credentials) → Enable the **Safe Browsing API**.

### Run the Backend

```bash
cd backend
uvicorn main:app --reload --host 0.0.0.0 --port 8000
```

The API will be available at `http://localhost:8000`. Check health at `GET /health`.

### Load the Extension

1. Open `chrome://extensions/` in Chrome
2. Enable **Developer mode** (top-right toggle)
3. Click **Load unpacked**
4. Select the `extension/` folder
5. Browse any website — PhishGuard will auto-analyze it

## API Endpoints

| Method | Path       | Description                        |
|--------|------------|------------------------------------|
| POST   | `/analyze` | Analyze a URL for phishing signals |
| GET    | `/health`  | Health check + model status        |

### Example Request

```bash
curl -X POST http://localhost:8000/analyze \
  -H "Content-Type: application/json" \
  -d '{"url": "https://example.com"}'
```

## Testing

```bash
cd backend
pytest tests/ -v
```

## Rate Limiting

The `/analyze` endpoint is rate-limited to **30 requests/minute** per IP to prevent abuse.

## License

This project is for educational purposes.
