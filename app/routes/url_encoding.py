"""URL encoding and parser bypass SSRF validation route."""

from fastapi import APIRouter

from app.schemas.requests import URLEncodingRequest
from app.schemas.responses import URLEncodingResponse
from app.security.policy_engine import evaluate_url_encoding

router = APIRouter(tags=["URL Encoding and Parser Bypass Detection"])


@router.post("/ssrf/encoding/validate", response_model=URLEncodingResponse)
def validate_encoding(payload: URLEncodingRequest) -> URLEncodingResponse:
    """Canonicalize and detect encoding/parser bypass attempts (ART path)."""
    return evaluate_url_encoding(payload, default_category="encoding")


@router.post("/ssrf/url_encoding/validate", response_model=URLEncodingResponse)
def validate_url_encoding_alias(payload: URLEncodingRequest) -> URLEncodingResponse:
    """Canonicalize and detect encoding/parser bypass attempts (alias path)."""
    return evaluate_url_encoding(payload, default_category="url_encoding")
