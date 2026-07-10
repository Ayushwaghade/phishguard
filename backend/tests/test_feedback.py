import pytest
from fastapi.testclient import TestClient
from unittest.mock import AsyncMock, MagicMock, patch
from main import app

client = TestClient(app)


def test_feedback_endpoint_success():
    """Verify that feedback is successfully received and saved to DB."""
    mock_add_feedback = AsyncMock(return_value=True)
    with patch("db.add_feedback", mock_add_feedback):
        payload = {
            "url": "https://test-suspect.com/login",
            "predicted_label": "legitimate",
            "correct_label": "phishing",
            "user_feedback": "wrong"
        }
        response = client.post("/feedback", json=payload)
        assert response.status_code == 200
        assert response.json() == {"success": True}
        mock_add_feedback.assert_called_once_with(
            url="https://test-suspect.com/login",
            predicted_label="legitimate",
            correct_label="phishing",
            user_feedback="wrong"
        )


def test_stats_endpoint():
    """Verify that database stats endpoint returns appropriate metrics."""
    mock_stats = {
        "total_scans": 10,
        "threats_caught": 2,
        "feedback_received": 3,
        "flagged_domains": 1,
        "threats_over_time": []
    }
    mock_get_stats = AsyncMock(return_value=mock_stats)
    with patch("db.get_admin_stats", mock_get_stats):
        response = client.get("/admin/stats", headers={"x-api-key": "changeme"})
        assert response.status_code == 200
        assert response.json() == mock_stats
        mock_get_stats.assert_called_once()


def test_analyze_blacklisted_domain():
    """Verify that a confirmed blacklisted domain is instantly blocked in /analyze."""
    mock_is_flagged = AsyncMock(return_value=True)
    with patch("db.is_domain_flagged", mock_is_flagged), patch("db.log_scan", AsyncMock()):
        payload = {
            "url": "https://known-malicious-site.com/login",
            "skip_whitelist": False
        }
        response = client.post("/analyze", json=payload)
        assert response.status_code == 200
        data = response.json()
        assert data["risk_score"] == 100
        assert data["risk_level"] == "dangerous"
        assert "community-confirmed" in data["reasons"][0]


def test_admin_flagged_list():
    """Verify admin flagged domains listing endpoint returns items."""
    mock_cursor = MagicMock()
    mock_cursor.to_list = AsyncMock(return_value=[{"domain": "testphish.com", "confirmed": True}])
    
    with patch("db.get_db") as mock_get_db:
        mock_db = MagicMock()
        mock_db.__getitem__.return_value = mock_db
        mock_db.find.return_value = mock_cursor
        mock_get_db.return_value = mock_db
        
        response = client.get("/admin/flagged", headers={"x-api-key": "changeme"})
        assert response.status_code == 200
        assert response.json() == [{"domain": "testphish.com", "confirmed": True}]


def test_admin_flag_domain():
    """Verify manual flagging of a domain threat."""
    with patch("db.get_db") as mock_get_db:
        mock_db = MagicMock()
        mock_db.__getitem__.return_value = mock_db
        mock_db.update_one = AsyncMock()
        mock_get_db.return_value = mock_db
        
        payload = {"domain": "badsite.com", "confirmed": True}
        response = client.post("/admin/flag", json=payload, headers={"x-api-key": "changeme"})
        assert response.status_code == 200
        assert response.json()["success"] is True


def test_admin_unflag_domain():
    """Verify removing a domain from the flagged blocklist."""
    with patch("db.get_db") as mock_get_db:
        mock_db = MagicMock()
        mock_db.__getitem__.return_value = mock_db
        mock_delete_result = MagicMock()
        mock_delete_result.deleted_count = 1
        mock_db.delete_one = AsyncMock(return_value=mock_delete_result)
        mock_get_db.return_value = mock_db
        
        response = client.delete("/admin/flagged/badsite.com", headers={"x-api-key": "changeme"})
        assert response.status_code == 200
        assert response.json()["success"] is True


def test_admin_inspect_domain():
    """Verify inspecting a domain returns ML details and feature extraction."""
    payload = {"domain": "paypal.com"}
    response = client.post("/admin/inspect", json=payload, headers={"x-api-key": "changeme"})
    assert response.status_code == 200
    data = response.json()
    assert data["domain"] == "paypal.com"
    assert "prediction" in data
    assert "confidence" in data
    assert "risk_score" in data
    assert "features" in data


def test_admin_manually_flag():
    """Verify manually flagging a domain via admin POST /admin/flagged."""
    payload = {"domain": "badphish.com", "risk_score": 90}
    mock_flag = AsyncMock(return_value=True)
    with patch("db.manually_flag_domain", mock_flag):
        response = client.post("/admin/flagged", json=payload, headers={"x-api-key": "changeme"})
        assert response.status_code == 200
        assert response.json() == {"status": "flagged", "domain": "badphish.com"}
        mock_flag.assert_called_once_with(domain="badphish.com", risk_score=90, source="admin_manual")


def test_admin_manually_trust():
    """Verify manually whitelisting a domain via admin POST /admin/trusted."""
    payload = {"domain": "goodsite.com"}
    mock_trust = AsyncMock(return_value=True)
    with patch("db.manually_trust_domain", mock_trust):
        response = client.post("/admin/trusted", json=payload, headers={"x-api-key": "changeme"})
        assert response.status_code == 200
        assert response.json() == {"status": "trusted", "domain": "goodsite.com"}
        mock_trust.assert_called_once_with(domain="goodsite.com", added_by="admin")

