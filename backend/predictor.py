"""
PhishGuard AI — ML Predictor
Loads pre-trained XGBoost model and runs phishing predictions.
"""

import logging
import os
import joblib
import pandas as pd
import numpy as np

logger = logging.getLogger("phishguard")


class PhishingPredictor:
    """Loads a pre-trained XGBoost model and predicts phishing probability."""

    def __init__(self, model_dir: str = None):
        """
        Initialize the predictor by loading the model and feature names.

        Args:
            model_dir: Path to the directory containing .pkl files.
                       Defaults to 'models/' relative to this file.
        """
        if model_dir is None:
            model_dir = os.path.join(os.path.dirname(__file__), "models")

        model_path = os.path.join(model_dir, "xgboost_phishguard.pkl")
        features_path = os.path.join(model_dir, "feature_names.pkl")

        self.model = None
        self.feature_names = None
        self.model_loaded = False

        try:
            self.model = joblib.load(model_path)
            self.feature_names = joblib.load(features_path)
            self.model_loaded = True
            logger.info("Model loaded successfully from %s", model_path)
            logger.info("Feature names loaded: %d features", len(self.feature_names))
        except Exception as e:
            logger.warning("Model loading failed: %s", e)
            logger.warning("Predictor will use heuristic fallback mode")

    def predict(self, features: dict) -> dict:
        """
        Run prediction on extracted features.

        Args:
            features: Dictionary of 55 URL features.

        Returns:
            {
                "prediction": "phishing" or "legitimate",
                "confidence": float (0-100)
            }
        """
        if not self.model_loaded or self.model is None:
            return self._heuristic_predict(features)

        try:
            # Build DataFrame in the exact column order the model expects
            df = pd.DataFrame([features])

            # Reorder columns to match feature_names.pkl
            # Fill missing features with 0
            for col in self.feature_names:
                if col not in df.columns:
                    df[col] = 0

            df = df[self.feature_names]

            # Run prediction
            prediction = self.model.predict(df)[0]

            # Get probability scores
            if hasattr(self.model, "predict_proba"):
                probabilities = self.model.predict_proba(df)[0]
                confidence = float(max(probabilities) * 100)
            else:
                confidence = 85.0  # Default confidence if model doesn't support proba

            label = "phishing" if prediction == 1 else "legitimate"

            return {
                "prediction": label,
                "confidence": round(confidence, 2),
            }

        except Exception as e:
            logger.warning("Prediction error: %s", e)
            return self._heuristic_predict(features)

    def _heuristic_predict(self, features: dict) -> dict:
        """
        Fallback heuristic prediction when model is unavailable.
        Uses feature values to make a basic phishing assessment.
        """
        score = 0

        # IP address usage is suspicious
        if features.get("ip", 0) == 1:
            score += 20

        # Long URLs are suspicious
        url_length = features.get("length_url", 0)
        if url_length > 75:
            score += 10
        if url_length > 150:
            score += 10

        # Phishing keywords
        phish_hints = features.get("phish_hints", 0)
        score += min(phish_hints * 5, 20)

        # Suspicious TLD
        if features.get("suspecious_tld", 0) == 1:
            score += 15

        # Hyphen in domain
        if features.get("prefix_suffix", 0) == 1:
            score += 10

        # HTTP instead of HTTPS
        if features.get("https_token", 0) == 1:
            score += 10

        # URL shortener
        if features.get("shortening_service", 0) == 1:
            score += 10

        # High digit ratio
        if features.get("ratio_digits_url", 0) > 0.3:
            score += 10

        # Many subdomains
        if features.get("nb_subdomains", 0) > 2:
            score += 10

        # Random domain
        if features.get("random_domain", 0) == 1:
            score += 10

        # Determine prediction
        if score >= 40:
            return {
                "prediction": "phishing",
                "confidence": round(min(score + 40, 98), 2),
            }
        else:
            return {
                "prediction": "legitimate",
                "confidence": round(max(100 - score * 1.5, 55), 2),
            }
