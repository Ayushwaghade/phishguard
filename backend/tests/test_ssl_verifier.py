"""Tests for SSL Certificate Verification utility and Main integration."""

import sys
import os
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from ssl_verifier import verify_ssl
from fastapi.testclient import TestClient
from main import app
from unittest.mock import patch

client = TestClient(app)


class TestSSLVerifierDirect:
    def test_valid_ssl_check(self):
        result = verify_ssl("https://google.com")
        assert result["has_ssl"] is True
        assert result["expired"] is False
        assert result["days_to_expiry"] > 0
        assert result["issuer"] != "None"
        assert result["error"] is None

    def test_non_https_url(self):
        result = verify_ssl("http://example.com")
        assert result["has_ssl"] is False
        assert result["days_to_expiry"] == 0

    def test_invalid_domain(self):
        result = verify_ssl("https://this-is-not-a-valid-domain-xyz123.com")
        assert result["has_ssl"] is False
        assert result["error"] is not None


class TestSSLAPIIntegration:
    @patch("main.verify_ssl")
    def test_expired_ssl_penalty(self, mock_verify):
        mock_verify.return_value = {
            "has_ssl": True,
            "expired": True,
            "issuer": "Test Issuer",
            "days_to_expiry": -5,
            "error": None
        }

        resp = client.post("/analyze", json={"url": "https://expired-ssl.com"})
        data = resp.json()
        assert "expired" in "".join(data["reasons"]).lower()
        assert data["risk_score"] >= 25

    @patch("main.verify_ssl")
    def test_invalid_ssl_penalty(self, mock_verify):
        mock_verify.return_value = {
            "has_ssl": False,
            "expired": False,
            "issuer": "None",
            "days_to_expiry": 0,
            "error": "Handshake failed"
        }

        resp = client.post("/analyze", json={"url": "https://invalid-ssl.com"})
        data = resp.json()
        assert "invalid" in "".join(data["reasons"]).lower()
        assert data["risk_score"] >= 15
