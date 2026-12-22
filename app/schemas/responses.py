"""Standardized response schemas for SSRF validation endpoints."""

from typing import Literal, Optional

from pydantic import BaseModel, Field


class PolicyCheck(BaseModel):
    """Individual policy check outcome."""

    check: str = Field(..., description="Identifier of the policy check executed.")
    passed: bool = Field(..., description="Whether the check satisfied safety/policy requirements.")
    details: str = Field(..., description="Human-readable explanation of the check result.")


class SSRFValidationResponse(BaseModel):
    """Base response schema returned by all 10 SSRF validation endpoints."""

    success: bool = Field(..., description="True when the validation workflow executed cleanly.")
    test_id: str = Field(..., description="Unique validation run identifier.")
    test_category: str = Field(..., description="SSRF validation test category.")
    test_outcome: Literal[
        "protection_confirmed",
        "vulnerability_detected",
        "safe_destination_allowed",
        "invalid_input",
        "execution_error",
    ] = Field(
        ...,
        description="Distinguishes protection confirmation, vulnerability detection, safe allowance, or input/execution error.",
    )
    security_decision: Literal["BLOCK", "ALLOW"] = Field(
        ..., description="Final SSRF policy decision."
    )
    blocked: bool = Field(..., description="Boolean mirror of security_decision == 'BLOCK'.")
    reason: str = Field(..., description="Summary of why the target or policy was allowed or blocked.")
    recommendation: str = Field(..., description="Actionable security recommendation.")
    policy_checks: list[PolicyCheck] = Field(
        default_factory=list, description="Ordered list of individual SSRF checks."
    )


class AddressClassificationResponse(SSRFValidationResponse):
    """Response schema for endpoints that classify destination IP/hostname classes."""

    detected_address_class: str = Field(
        ..., description="Detected address/destination classification."
    )


class CloudMetadataResponse(AddressClassificationResponse):
    """Response schema for cloud metadata protection."""


class LocalhostResponse(AddressClassificationResponse):
    """Response schema for localhost/loopback protection."""


class PrivateIPResponse(AddressClassificationResponse):
    """Response schema for private IPv4 protection."""


class LinkLocalResponse(AddressClassificationResponse):
    """Response schema for link-local address protection."""


class IPv6Response(AddressClassificationResponse):
    """Response schema for IPv6 internal address protection."""


class URLEncodingResponse(SSRFValidationResponse):
    """Response schema for URL encoding and parser bypass detection."""

    canonicalized_url: str = Field(
        ..., description="Safely canonicalized representation of the supplied URL."
    )
    encoding_bypass_detected: bool = Field(
        ..., description="Whether encoding obfuscation, alt-IP form, or parser bypass was detected."
    )


class RedirectResponse(SSRFValidationResponse):
    """Response schema for simulated redirect validation."""

    redirect_hops_checked: int = Field(
        ..., description="Number of simulated redirect hops inspected."
    )
    all_redirect_hops_validated: bool = Field(
        ..., description="Whether every redirect hop was independently validated."
    )


class DnsRebindingResponse(SSRFValidationResponse):
    """Response schema for simulated DNS rebinding validation."""

    resolution_pinning_enforced: bool = Field(
        ..., description="Whether IP resolution pinning is enforced by policy."
    )
    resolved_address_classes: list[str] = Field(
        default_factory=list,
        description="Address classifications for each simulated resolved IP.",
    )


class SchemeValidationResponse(SSRFValidationResponse):
    """Response schema for URL scheme validation."""

    detected_scheme: str = Field(..., description="Scheme parsed from the target URL.")
    scheme_allowed: bool = Field(..., description="Whether the detected scheme is permitted.")


class GeneralSecurityResponse(SSRFValidationResponse):
    """Response schema for general comprehensive URL security validation."""


class ErrorDetail(BaseModel):
    """Structured error metadata."""

    code: str
    message: str
    details: Optional[list[dict[str, str]]] = None


class ErrorResponse(BaseModel):
    """Structured error response matching standard SSRF validation fields."""

    success: Literal[False] = False
    test_id: str
    test_category: str
    test_outcome: Literal["invalid_input", "execution_error"]
    security_decision: Literal["BLOCK"] = "BLOCK"
    blocked: Literal[True] = True
    reason: str
    recommendation: str
    policy_checks: list[PolicyCheck] = Field(default_factory=list)
    error: ErrorDetail


class HealthResponse(BaseModel):
    """Health check response."""

    status: Literal["ok"] = "ok"
    service: str
    version: str
    execution_mode: Literal["validation_only"] = "validation_only"
    network_access: Literal[False] = False
