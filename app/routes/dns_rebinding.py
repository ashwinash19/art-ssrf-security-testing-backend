"""Simulated DNS rebinding SSRF validation route."""

from fastapi import APIRouter

from app.schemas.requests import DnsRebindingRequest
from app.schemas.responses import DnsRebindingResponse
from app.security.policy_engine import evaluate_dns_rebinding

router = APIRouter(prefix="/ssrf/dns_rebinding", tags=["DNS Rebinding Protection"])


@router.post("/validate", response_model=DnsRebindingResponse)
def validate_dns_rebinding(payload: DnsRebindingRequest) -> DnsRebindingResponse:
    """Validate simulated DNS resolution sequence for rebinding and pinning enforcement."""
    return evaluate_dns_rebinding(payload)
