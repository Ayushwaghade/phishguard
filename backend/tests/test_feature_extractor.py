"""Tests for PhishGuard feature extraction."""

from feature_extractor import extract_features, _is_ip_address


class TestIPDetection:
    def test_valid_ipv4(self):
        assert _is_ip_address("192.168.1.1") is True

    def test_valid_ipv4_public(self):
        assert _is_ip_address("8.8.8.8") is True

    def test_hostname_not_ip(self):
        assert _is_ip_address("google.com") is False

    def test_empty_string(self):
        assert _is_ip_address("") is False


class TestBasicFeatures:
    def test_https_url(self):
        features = extract_features("https://www.google.com")
        assert features["https_token"] == 0  # HTTPS present
        assert features["ip"] == 0

    def test_http_url(self):
        features = extract_features("http://example.com")
        assert features["https_token"] == 1  # No HTTPS

    def test_ip_url(self):
        features = extract_features("http://192.168.1.1/login")
        assert features["ip"] == 1

    def test_shortening_service(self):
        features = extract_features("https://bit.ly/abc123")
        assert features["shortening_service"] == 1

    def test_normal_url_not_shortened(self):
        features = extract_features("https://github.com/user/repo")
        assert features["shortening_service"] == 0

    def test_suspicious_tld(self):
        features = extract_features("http://example.tk/login")
        assert features["suspecious_tld"] == 1

    def test_normal_tld(self):
        features = extract_features("https://example.com")
        assert features["suspecious_tld"] == 0

    def test_phish_hints_detection(self):
        features = extract_features("https://evil.com/login/verify/password")
        assert features["phish_hints"] >= 3

    def test_url_length(self):
        features = extract_features("https://example.com")
        assert features["length_url"] == len("https://example.com")

    def test_character_counts(self):
        url = "https://example.com/path?q=1&r=2"
        features = extract_features(url)
        assert features["nb_dots"] == url.count(".")
        assert features["nb_qm"] == 1
        assert features["nb_and"] == 1
        assert features["nb_eq"] == 2


class TestFeatureCompleteness:
    def test_returns_dict(self):
        features = extract_features("https://example.com")
        assert isinstance(features, dict)

    def test_all_values_numeric(self):
        features = extract_features("https://example.com")
        for key, value in features.items():
            assert isinstance(value, (int, float)), f"{key} is {type(value)}"

    def test_handles_malformed_url(self):
        """Should not crash on garbage input."""
        features = extract_features("not-a-url-at-all")
        assert isinstance(features, dict)
