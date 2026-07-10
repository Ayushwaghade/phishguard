"""Tests for PhishGuard API endpoints."""

import sys
import os
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from fastapi.testclient import TestClient
from main import app

client = TestClient(app)


class TestHealthEndpoint:
    def test_health_returns_200(self):
        response = client.get("/health", headers={"x-api-key": "changeme"})
        assert response.status_code == 200

    def test_health_has_status(self):
        response = client.get("/health", headers={"x-api-key": "changeme"})
        data = response.json()
        assert data["status"] == "ok"
        assert "model_loaded" in data


class TestAnalyzeEndpoint:
    def test_trusted_domain(self):
        response = client.post("/analyze", json={"url": "https://google.com"})
        assert response.status_code == 200
        data = response.json()
        assert data["risk_level"] == "safe"
        assert data["prediction"] == "legitimate"
        assert data["confidence"] == 99.0

    def test_valid_url(self):
        response = client.post("/analyze", json={"url": "https://example.com"})
        assert response.status_code == 200
        data = response.json()
        assert "risk_level" in data
        assert "prediction" in data
        assert "risk_score" in data
        assert data["risk_score"] >= 0
        assert data["risk_score"] <= 100

    def test_invalid_url_no_scheme(self):
        """URLs without http/https scheme should be rejected."""
        response = client.post("/analyze", json={"url": "not-a-url"})
        assert response.status_code == 422

    def test_invalid_url_too_long(self):
        """URLs over 2048 chars should be rejected."""
        long_url = "https://example.com/" + "a" * 2100
        response = client.post("/analyze", json={"url": long_url})
        assert response.status_code == 422

    def test_missing_url_field(self):
        response = client.post("/analyze", json={})
        assert response.status_code == 422

    def test_response_has_all_fields(self):
        response = client.post("/analyze", json={"url": "https://example.com"})
        data = response.json()
        required = ["url", "prediction", "confidence", "risk_score",
                     "risk_level", "reasons", "safe_browsing_flagged",
                     "recommendation"]
        for field in required:
            assert field in data, f"Missing field: {field}"
