"""Shared pytest fixtures for PhishGuard tests."""

import sys
import os

# Ensure backend modules are importable from tests/
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
