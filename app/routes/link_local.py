"""Link-local address SSRF validation route."""

from fastapi import APIRouter

from app.schemas.requests import LinkLocalRequest
from app.schemas.responses import LinkLocalResponse
from app.security.policy_engine import evaluate_link_local

router = APIRouter(prefix="/ssrf/link_local", tags=["Link-Local Address Protection"])


@router.post("/validate", response_model=LinkLocalResponse)
def validate_link_local(payload: LinkLocalRequest) -> LinkLocalResponse:
    """Validate whether a target URL contains IPv4 or IPv6 link-local addresses."""
    return evaluate_link_local(payload)
