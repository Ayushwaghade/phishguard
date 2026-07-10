"""Tests for PhishGuard ML predictor and heuristic fallback."""

import sys
import os
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from predictor import PhishingPredictor


class TestPredictorInit:
    """Test predictor initialization and model loading."""

    def test_default_model_loads(self):
        """The shipped model should load without errors."""
        predictor = PhishingPredictor()
        assert predictor.model_loaded is True

    def test_model_object_exists(self):
        predictor = PhishingPredictor()
        assert predictor.model is not None

    def test_feature_names_loaded(self):
        predictor = PhishingPredictor()
        assert predictor.feature_names is not None
        assert len(predictor.feature_names) == 55

    def test_invalid_model_dir_falls_back(self):
        """Should use heuristic fallback when model dir doesn't exist."""
        predictor = PhishingPredictor(model_dir="/nonexistent/path")
        assert predictor.model_loaded is False
        assert predictor.model is None


class TestModelPrediction:
    """Test ML model predictions with real features."""

    def setup_method(self):
        self.predictor = PhishingPredictor()

    def _make_features(self, **overrides):
        """Create a feature dict with safe defaults, applying overrides."""
        from feature_extractor import _get_feature_names
        features = {name: 0 for name in _get_feature_names()}
        features.update(overrides)
        return features

    def test_returns_valid_prediction(self):
        features = self._make_features()
        result = self.predictor.predict(features)
        assert result["prediction"] in ("phishing", "legitimate")
        assert 0 <= result["confidence"] <= 100

    def test_safe_features_predict_legitimate(self):
        """All-zero features (clean URL) should lean towards legitimate."""
        features = self._make_features(
            length_url=20,
            length_hostname=10,
            https_token=0,
        )
        result = self.predictor.predict(features)
        assert result["prediction"] == "legitimate"

    def test_suspicious_features_increase_confidence(self):
        """Features indicating phishing should produce higher confidence."""
        features = self._make_features(
            ip=1,
            https_token=1,
            suspecious_tld=1,
            phish_hints=5,
            nb_subdomains=4,
            random_domain=1,
            prefix_suffix=1,
            length_url=200,
        )
        result = self.predictor.predict(features)
        assert result["confidence"] > 50

    def test_missing_features_handled(self):
        """Model should handle incomplete feature dicts without crashing."""
        partial_features = {"length_url": 50, "ip": 0}
        result = self.predictor.predict(partial_features)
        assert result["prediction"] in ("phishing", "legitimate")
        assert 0 <= result["confidence"] <= 100

    def test_empty_features_handled(self):
        """Empty dict should not crash."""
        result = self.predictor.predict({})
        assert result["prediction"] in ("phishing", "legitimate")


class TestHeuristicFallback:
    """Test the heuristic fallback when model is unavailable."""

    def setup_method(self):
        # Force heuristic mode by pointing to non-existent model dir
        self.predictor = PhishingPredictor(model_dir="/nonexistent/path")
        assert self.predictor.model_loaded is False

    def _make_features(self, **overrides):
        from feature_extractor import _get_feature_names
        features = {name: 0 for name in _get_feature_names()}
        features.update(overrides)
        return features

    def test_clean_url_is_legitimate(self):
        features = self._make_features(length_url=25)
        result = self.predictor.predict(features)
        assert result["prediction"] == "legitimate"

    def test_ip_address_raises_score(self):
        features = self._make_features(ip=1)
        result = self.predictor.predict(features)
        # IP address adds 20 points → score = 20, still under threshold
        # but confidence should reflect the suspicion
        assert result["confidence"] > 0

    def test_many_signals_predict_phishing(self):
        """Stacking multiple suspicious signals should trigger phishing."""
        features = self._make_features(
            ip=1,                    # +20
            length_url=160,          # +20 (>75 and >150)
            phish_hints=4,           # +20
            suspecious_tld=1,        # +15
            https_token=1,           # +10
        )
        result = self.predictor.predict(features)
        assert result["prediction"] == "phishing"
        assert result["confidence"] >= 80

    def test_long_url_increases_score(self):
        clean = self._make_features(length_url=30)
        suspicious = self._make_features(length_url=200)
        r_clean = self.predictor.predict(clean)
        r_suspicious = self.predictor.predict(suspicious)
        # Longer URL should shift confidence
        assert r_suspicious["confidence"] != r_clean["confidence"]

    def test_confidence_never_exceeds_100(self):
        # Max out all signals
        features = self._make_features(
            ip=1,
            length_url=300,
            phish_hints=10,
            suspecious_tld=1,
            prefix_suffix=1,
            https_token=1,
            shortening_service=1,
            ratio_digits_url=0.5,
            nb_subdomains=5,
            random_domain=1,
        )
        result = self.predictor.predict(features)
        assert result["confidence"] <= 100

    def test_confidence_never_below_zero(self):
        features = self._make_features()
        result = self.predictor.predict(features)
        assert result["confidence"] >= 0
