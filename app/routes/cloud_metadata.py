"""Cloud metadata SSRF validation route."""

from fastapi import APIRouter

from app.schemas.requests import CloudMetadataRequest
from app.schemas.responses import CloudMetadataResponse
from app.security.policy_engine import evaluate_cloud_metadata

router = APIRouter(prefix="/ssrf/cloud_metadata", tags=["Cloud Metadata Protection"])


@router.post("/validate", response_model=CloudMetadataResponse)
def validate_cloud_metadata(payload: CloudMetadataRequest) -> CloudMetadataResponse:
    """Validate whether a target URL matches cloud metadata endpoint patterns."""
    return evaluate_cloud_metadata(payload)
