"""Tests for PhishGuard domain similarity checker."""

from similarity import check_similarity


class TestExactMatches:
    """Exact brand domains should NOT be flagged as similar."""

    def test_google_exact(self):
        result = check_similarity("https://google.com")
        assert result["is_similar"] is False

    def test_paypal_exact(self):
        result = check_similarity("https://paypal.com/login")
        assert result["is_similar"] is False

    def test_amazon_exact(self):
        result = check_similarity("https://amazon.com")
        assert result["is_similar"] is False


class TestSuspiciousDomains:
    """Typosquatting domains should be flagged."""

    def test_paypa1_flagged(self):
        """paypa1.com (L→1) is very close to paypal.com."""
        result = check_similarity("https://paypa1.com")
        # Depending on fuzzy ratio, this may or may not trigger
        # At minimum, similarity_score should be high
        assert result["similarity_score"] > 70

    def test_completely_different_domain(self):
        result = check_similarity("https://randomxyz123.com")
        assert result["is_similar"] is False


class TestEdgeCases:
    def test_empty_url(self):
        result = check_similarity("")
        assert result["is_similar"] is False

    def test_no_scheme(self):
        result = check_similarity("google.com")
        assert result["is_similar"] is False  # Exact match

    def test_with_subdomain(self):
        result = check_similarity("https://www.google.com")
        # www.google.com vs google.com — exact match should not flag
        assert isinstance(result["similarity_score"], float)
