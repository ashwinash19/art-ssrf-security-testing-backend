"""Simulated redirect destination SSRF validation route."""

from fastapi import APIRouter

from app.schemas.requests import RedirectRequest
from app.schemas.responses import RedirectResponse
from app.security.policy_engine import evaluate_redirect

router = APIRouter(prefix="/ssrf/redirect", tags=["Redirect Destination Validation"])


@router.post("/validate", response_model=RedirectResponse)
def validate_redirect(payload: RedirectRequest) -> RedirectResponse:
    """Validate an initial URL and every simulated redirect hop independently."""
    return evaluate_redirect(payload)
