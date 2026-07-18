"""Shared pytest configuration for the auth-service test suite.

POST /auth/token is now service-authenticated: it requires the
``AUTH_TOKEN_SERVICE_KEY`` secret, presented in the ``X-Service-Key`` header.
Configure a deterministic key for the whole test session so token-minting
tests can reach the endpoint, and expose the matching header for callers.
"""

import os

import pytest

TEST_SERVICE_KEY = "test-service-key"
os.environ["AUTH_TOKEN_SERVICE_KEY"] = TEST_SERVICE_KEY

SERVICE_KEY_HEADERS = {"X-Service-Key": TEST_SERVICE_KEY}


@pytest.fixture
def service_key_headers() -> dict:
    """Headers authorizing a call to POST /auth/token."""
    return dict(SERVICE_KEY_HEADERS)
