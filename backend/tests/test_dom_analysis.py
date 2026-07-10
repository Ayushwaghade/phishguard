"""Tests for page-content analysis via DOM features passed to /analyze endpoint."""

import sys
import os
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from fastapi.testclient import TestClient
from main import app

client = TestClient(app)


class TestDomAnalysisPenalties:
    def test_default_dom_no_penalty(self):
        resp = client.post("/analyze", json={
            "url": "https://example.com",
            "dom_features": {}
        })
        assert resp.status_code == 200
        data_default = resp.json()

        # Compare with baseline without dom_features field at all
        resp_baseline = client.post("/analyze", json={
            "url": "https://example.com"
        })
        data_baseline = resp_baseline.json()

        assert data_default["risk_score"] == data_baseline["risk_score"]

    def test_password_field_penalty(self):
        resp = client.post("/analyze", json={
            "url": "https://example.com",
            "dom_features": {
                "has_password_field": True
            }
        })
        data = resp.json()
        assert any("password" in r.lower() or "credentials" in r.lower() for r in data["reasons"])
        
        resp_baseline = client.post("/analyze", json={"url": "https://example.com"})
        assert data["risk_score"] > resp_baseline.json()["risk_score"]

    def test_external_form_action_penalty(self):
        resp = client.post("/analyze", json={
            "url": "https://example.com",
            "dom_features": {
                "has_external_form_action": True
            }
        })
        data = resp.json()
        assert any("external domain" in r.lower() or "external form" in r.lower() for r in data["reasons"])

    def test_hidden_iframe_penalty(self):
        resp = client.post("/analyze", json={
            "url": "https://example.com",
            "dom_features": {
                "has_hidden_iframe": True
            }
        })
        data = resp.json()
        assert any("iframe" in r.lower() for r in data["reasons"])

    def test_right_click_disabled_penalty(self):
        resp = client.post("/analyze", json={
            "url": "https://example.com",
            "dom_features": {
                "is_right_click_disabled": True
            }
        })
        data = resp.json()
        assert any("right-click" in r.lower() or "context menu" in r.lower() for r in data["reasons"])

    def test_brand_mismatch_penalty(self):
        # Page title has "paypal" but domain is example.com
        resp = client.post("/analyze", json={
            "url": "https://example.com",
            "dom_features": {
                "page_title": "Welcome to Paypal - Sign In"
            }
        })
        data = resp.json()
        assert any("brand" in r.lower() or "impersonation" in r.lower() for r in data["reasons"])
        assert any("PAYPAL" in r for r in data["reasons"])

    def test_brand_exact_no_mismatch_penalty(self):
        # Page title has "paypal" and domain is paypal.com (trusted)
        resp = client.post("/analyze", json={
            "url": "https://paypal.com",
            "dom_features": {
                "page_title": "Welcome to Paypal - Sign In"
            }
        })
        data = resp.json()
        # Trusted domains should fast-path to risk score 0
        assert data["risk_score"] == 0
        assert not any("impersonation" in r.lower() for r in data["reasons"])
