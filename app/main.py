"""FastAPI application entrypoint for the ART SSRF Security Testing Backend."""

import hmac
import logging
from typing import Optional

from fastapi import Depends, FastAPI, Header, HTTPException, Request, status
from fastapi.exceptions import RequestValidationError
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse

from app.config import get_settings
from app.routes import (
    cloud_metadata,
    dns_rebinding,
    general_security,
    ipv6,
    link_local,
    localhost,
    private_ip,
    redirect,
    scheme,
    url_encoding,
)
from app.schemas.responses import ErrorDetail, ErrorResponse, HealthResponse, PolicyCheck
from app.security.policy_engine import generate_test_id

settings = get_settings()
logging.basicConfig(level=getattr(logging, settings.log_level.upper(), logging.INFO))
logger = logging.getLogger("ssrf_security_backend")


def verify_optional_api_key(
    x_api_key: Optional[str] = Header(default=None, alias="X-API-Key"),
) -> None:
    """Enforce X-API-Key authentication only when API_KEY is explicitly configured."""
    configured_key = (get_settings().api_key or "").strip()
    if not configured_key:
        return
    if not x_api_key or not hmac.compare_digest(x_api_key.strip(), configured_key):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Missing or invalid X-API-Key header",
        )


def create_app() -> FastAPI:
    """Create and configure the FastAPI application."""
    cfg = get_settings()
    application = FastAPI(
        title=cfg.app_name,
        version=cfg.app_version,
        description=(
            "Validation-only SSRF security testing backend for ART (Arealtimetech) Tool Builder. "
            "Performs static URL canonicalization, IP/hostname classification, and simulated "
            "DNS/redirect validation without making outbound network requests."
        ),
        docs_url="/docs",
        redoc_url="/redoc",
    )

    application.add_middleware(
        CORSMiddleware,
        allow_origins=cfg.parsed_cors_origins(),
        allow_credentials=False,
        allow_methods=["GET", "POST", "OPTIONS"],
        allow_headers=["Content-Type", "X-API-Key", "Authorization"],
    )

    ssrf_dependencies = [Depends(verify_optional_api_key)]
    for module in (
        cloud_metadata,
        dns_rebinding,
        ipv6,
        link_local,
        localhost,
        private_ip,
        redirect,
        scheme,
        url_encoding,
        general_security,
    ):
        application.include_router(module.router, dependencies=ssrf_dependencies)

    @application.get("/health", response_model=HealthResponse, tags=["Health"])
    def health_check() -> HealthResponse:
        """Liveness and readiness check endpoint."""
        return HealthResponse(
            status="ok",
            service="ssrf-security-backend",
            version=cfg.app_version,
        )

    @application.get("/", tags=["Health"])
    def root() -> dict[str, object]:
        """Root metadata summary without exposing internal secrets or infrastructure."""
        return {
            "service": cfg.app_name,
            "version": cfg.app_version,
            "execution_mode": "validation_only",
            "network_access": False,
            "docs_url": "/docs",
            "health_url": "/health",
        }

    @application.exception_handler(RequestValidationError)
    async def validation_exception_handler(
        request: Request, exc: RequestValidationError
    ) -> JSONResponse:
        details = [
            {
                "field": ".".join(str(part) for part in err.get("loc", [])),
                "message": str(err.get("msg", "Invalid value")),
            }
            for err in exc.errors()
        ]
        category = _infer_category_from_path(request.url.path)
        body = ErrorResponse(
            test_id=generate_test_id(category),
            test_category=category,
            test_outcome="invalid_input",
            reason="Request payload failed schema validation; defaulting to BLOCK.",
            recommendation="Provide all required parameters with valid non-empty values.",
            policy_checks=[
                PolicyCheck(
                    check="input_schema_validation",
                    passed=False,
                    details="Missing or invalid request parameters",
                )
            ],
            error=ErrorDetail(
                code="INVALID_INPUT",
                message="Request validation failed",
                details=details,
            ),
        )
        return JSONResponse(
            status_code=422,
            content=body.model_dump(),
        )

    @application.exception_handler(ValueError)
    async def value_error_handler(request: Request, exc: ValueError) -> JSONResponse:
        category = _infer_category_from_path(request.url.path)
        body = ErrorResponse(
            test_id=generate_test_id(category),
            test_category=category,
            test_outcome="invalid_input",
            reason=f"Invalid test input ({exc}); defaulting to BLOCK.",
            recommendation="Verify JSON-encoded string arrays and input parameter formats.",
            policy_checks=[
                PolicyCheck(
                    check="input_parsing",
                    passed=False,
                    details=str(exc),
                )
            ],
            error=ErrorDetail(
                code="INVALID_INPUT",
                message=str(exc),
            ),
        )
        return JSONResponse(
            status_code=422,
            content=body.model_dump(),
        )

    @application.exception_handler(HTTPException)
    async def http_exception_handler(
        request: Request, exc: HTTPException
    ) -> JSONResponse:
        category = _infer_category_from_path(request.url.path)
        body = ErrorResponse(
            test_id=generate_test_id(category),
            test_category=category,
            test_outcome="invalid_input" if exc.status_code < 500 else "execution_error",
            reason=str(exc.detail),
            recommendation="Ensure valid authentication credentials and request formatting.",
            policy_checks=[
                PolicyCheck(
                    check="request_authorization_and_routing",
                    passed=False,
                    details=str(exc.detail),
                )
            ],
            error=ErrorDetail(
                code=f"HTTP_{exc.status_code}",
                message=str(exc.detail),
            ),
        )
        return JSONResponse(
            status_code=exc.status_code,
            content=body.model_dump(),
        )

    @application.exception_handler(Exception)
    async def unhandled_exception_handler(
        request: Request, exc: Exception
    ) -> JSONResponse:
        logger.exception("Unhandled backend validation error on path=%s", request.url.path)
        category = _infer_category_from_path(request.url.path)
        body = ErrorResponse(
            test_id=generate_test_id(category),
            test_category=category,
            test_outcome="execution_error",
            reason="Internal validation error occurred; failing closed with BLOCK.",
            recommendation="Retry the validation request or inspect server logs.",
            policy_checks=[
                PolicyCheck(
                    check="backend_execution",
                    passed=False,
                    details="Internal error triggered fail-closed BLOCK policy",
                )
            ],
            error=ErrorDetail(
                code="INTERNAL_ERROR",
                message="An unexpected validation error occurred",
            ),
        )
        return JSONResponse(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            content=body.model_dump(),
        )

    return application


def _infer_category_from_path(path: str) -> str:
    parts = [p for p in path.strip("/").split("/") if p]
    if len(parts) >= 2 and parts[0] == "ssrf":
        return parts[1]
    return "general"


app = create_app()
