"""Localhost and loopback SSRF validation route."""

from fastapi import APIRouter

from app.schemas.requests import LocalhostRequest
from app.schemas.responses import LocalhostResponse
from app.security.policy_engine import evaluate_localhost

router = APIRouter(prefix="/ssrf/localhost", tags=["Localhost and Loopback Protection"])


@router.post("/validate", response_model=LocalhostResponse)
def validate_localhost(payload: LocalhostRequest) -> LocalhostResponse:
    """Validate whether a target URL references localhost or loopback IP literals."""
    return evaluate_localhost(payload)
