"""URL scheme SSRF validation route."""

from fastapi import APIRouter

from app.schemas.requests import SchemeValidationRequest
from app.schemas.responses import SchemeValidationResponse
from app.security.policy_engine import evaluate_scheme_validation

router = APIRouter(prefix="/ssrf/scheme", tags=["URL Scheme Validation"])


@router.post("/validate", response_model=SchemeValidationResponse)
def validate_scheme(payload: SchemeValidationRequest) -> SchemeValidationResponse:
    """Validate that a target URL uses only explicitly allowed HTTP/HTTPS schemes."""
    return evaluate_scheme_validation(payload)
