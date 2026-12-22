"""Private IPv4 (RFC1918) SSRF validation route."""

from fastapi import APIRouter

from app.schemas.requests import PrivateIPRequest
from app.schemas.responses import PrivateIPResponse
from app.security.policy_engine import evaluate_private_ipv4

router = APIRouter(tags=["Private IPv4 Protection"])


@router.post("/ssrf/private_ipv4/validate", response_model=PrivateIPResponse)
def validate_private_ipv4(payload: PrivateIPRequest) -> PrivateIPResponse:
    """Validate whether a target URL references RFC1918 private IPv4 ranges (ART path)."""
    return evaluate_private_ipv4(payload, default_category="private_ipv4")


@router.post("/ssrf/private_ip/validate", response_model=PrivateIPResponse)
def validate_private_ip_alias(payload: PrivateIPRequest) -> PrivateIPResponse:
    """Validate whether a target URL references RFC1918 private IPv4 ranges (alias path)."""
    return evaluate_private_ipv4(payload, default_category="private_ip")
