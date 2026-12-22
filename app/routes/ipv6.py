"""IPv6 internal address SSRF validation route."""

from fastapi import APIRouter

from app.schemas.requests import IPv6Request
from app.schemas.responses import IPv6Response
from app.security.policy_engine import evaluate_ipv6

router = APIRouter(prefix="/ssrf/ipv6", tags=["IPv6 Internal Address Protection"])


@router.post("/validate", response_model=IPv6Response)
def validate_ipv6(payload: IPv6Request) -> IPv6Response:
    """Validate whether a target URL contains restricted IPv6 loopback, ULA, or link-local addresses."""
    return evaluate_ipv6(payload)
