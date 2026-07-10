"""Tests for PhishGuard risk scoring logic in the /analyze endpoint."""

import sys
import os
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from fastapi.testclient import TestClient
from main import app, _get_risk_level, _is_trusted_domain

client = TestClient(app)


class TestRiskLevelMapping:
    """Test the _get_risk_level helper function."""

    def test_safe_threshold(self):
        level, rec = _get_risk_level(0)
        assert level == "safe"

    def test_safe_upper_bound(self):
        level, rec = _get_risk_level(40)
        assert level == "safe"

    def test_suspicious_lower_bound(self):
        level, rec = _get_risk_level(41)
        assert level == "suspicious"

    def test_suspicious_upper_bound(self):
        level, rec = _get_risk_level(65)
        assert level == "suspicious"

    def test_dangerous_lower_bound(self):
        level, rec = _get_risk_level(66)
        assert level == "dangerous"

    def test_dangerous_max(self):
        level, rec = _get_risk_level(100)
        assert level == "dangerous"

    def test_returns_recommendation(self):
        _, rec = _get_risk_level(0)
        assert isinstance(rec, str) and len(rec) > 0


class TestTrustedDomainChecks:
    """Test the _is_trusted_domain helper."""

    def test_exact_match(self):
        assert _is_trusted_domain("https://google.com") is True

    def test_subdomain_match(self):
        assert _is_trusted_domain("https://mail.google.com") is True

    def test_unknown_domain(self):
        assert _is_trusted_domain("https://evil-phish.tk") is False

    def test_similar_but_not_trusted(self):
        assert _is_trusted_domain("https://googl3.com") is False

    def test_invalid_url(self):
        assert _is_trusted_domain("not-a-url") is False


class TestRiskScoreComposition:
    """Test that the /analyze endpoint computes risk scores correctly."""

    def test_trusted_domain_gets_zero_risk(self):
        resp = client.post("/analyze", json={"url": "https://google.com"})
        data = resp.json()
        assert data["risk_score"] == 0
        assert data["risk_level"] == "safe"

    def test_risk_score_range(self):
        """Risk score should always be between 0 and 100."""
        resp = client.post("/analyze", json={"url": "https://example.com"})
        data = resp.json()
        assert 0 <= data["risk_score"] <= 100

    def test_skip_whitelist_flag(self):
        """skip_whitelist=True should force analysis even on trusted domains."""
        resp = client.post("/analyze", json={
            "url": "https://google.com",
            "skip_whitelist": True,
        })
        data = resp.json()
        # Should still analyze — result may or may not be safe
        assert "risk_score" in data
        assert "prediction" in data

    def test_ip_url_has_reasons(self):
        """URL with IP address should have at least one reason."""
        resp = client.post("/analyze", json={"url": "http://192.168.1.1/login"})
        data = resp.json()
        assert len(data["reasons"]) > 0
        assert any("IP address" in r for r in data["reasons"])

    def test_http_url_penalty(self):
        """HTTP (no HTTPS) should be flagged in reasons."""
        resp = client.post("/analyze", json={"url": "http://example.com"})
        data = resp.json()
        assert any("HTTP" in r or "HTTPS" in r for r in data["reasons"])

    def test_suspicious_tld_flagged(self):
        resp = client.post("/analyze", json={"url": "http://example.tk/login"})
        data = resp.json()
        assert data["risk_score"] > 0

    def test_shortening_service_flagged(self):
        resp = client.post("/analyze", json={"url": "https://bit.ly/abc123"})
        data = resp.json()
        assert any("shortening" in r.lower() for r in data["reasons"])


class TestTrustedDomainsEndpoint:
    """Test the /trusted-domains endpoint."""

    def test_returns_200(self):
        resp = client.get("/trusted-domains")
        assert resp.status_code == 200

    def test_returns_domains_list(self):
        resp = client.get("/trusted-domains")
        data = resp.json()
        assert "domains" in data
        assert isinstance(data["domains"], list)
        assert len(data["domains"]) > 0

    def test_contains_known_domains(self):
        resp = client.get("/trusted-domains")
        domains = resp.json()["domains"]
        assert "google.com" in domains
        assert "paypal.com" in domains
