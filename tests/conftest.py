"""Pytest fixtures for SSRF Security Testing Backend."""

import pytest
from fastapi.testclient import TestClient

from app.main import create_app


@pytest.fixture()
def client() -> TestClient:
    """Return a fresh FastAPI TestClient instance."""
    return TestClient(create_app())
