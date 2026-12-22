"""General comprehensive URL SSRF security validation route."""

from fastapi import APIRouter

from app.schemas.requests import GeneralSecurityRequest
from app.schemas.responses import GeneralSecurityResponse
from app.security.policy_engine import evaluate_general_security

router = APIRouter(tags=["General URL Security Validation"])


@router.post("/ssrf/url_validation/validate", response_model=GeneralSecurityResponse)
def validate_url_validation(payload: GeneralSecurityRequest) -> GeneralSecurityResponse:
    """Perform comprehensive URL SSRF validation (ART path)."""
    return evaluate_general_security(payload, default_category="url_validation")


@router.post("/ssrf/url_security/validate", response_model=GeneralSecurityResponse)
def validate_url_security_alias(payload: GeneralSecurityRequest) -> GeneralSecurityResponse:
    """Perform comprehensive URL SSRF validation (alias path)."""
    return evaluate_general_security(payload, default_category="url_security")
