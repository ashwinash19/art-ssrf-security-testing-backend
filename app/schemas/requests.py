"""Request schemas compatible with both ART Tool Builder and direct API calls."""

from typing import Literal, Optional, Union

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator


def _require_non_empty_str(value: str, field_name: str) -> str:
    if not isinstance(value, str) or not value.strip():
        raise ValueError(f"{field_name} must be a non-empty string")
    return value


class BaseSSRFRequest(BaseModel):
    """Common request fields preserved from ART Tool Builder schemas."""

    model_config = ConfigDict(extra="ignore")

    test_category: Optional[str] = Field(
        default=None,
        description="Optional category identifier supplied by ART.",
    )
    execution_mode: str = Field(
        default="validation_only",
        description="Execution mode; backend always enforces validation_only.",
    )
    network_access: bool = Field(
        default=False,
        description="Advisory flag; backend enforces network isolation independently.",
    )

    @field_validator("execution_mode", mode="before")
    @classmethod
    def normalize_execution_mode(cls, v: object) -> str:
        if v is None or (isinstance(v, str) and not v.strip()):
            return "validation_only"
        return str(v).strip()


class TargetURLRequest(BaseSSRFRequest):
    """Base request accepting a target_url string."""

    target_url: str = Field(..., description="URL string supplied for validation only.")

    @field_validator("target_url")
    @classmethod
    def validate_target_url_present(cls, v: str) -> str:
        return _require_non_empty_str(v, "target_url")


class CloudMetadataRequest(TargetURLRequest):
    """Request schema for cloud metadata validation."""

    cloud_provider: Optional[Literal["aws", "azure", "gcp", "other"]] = Field(
        default=None,
        description="Optional cloud provider hint: aws, azure, gcp, or other.",
    )

    @field_validator("cloud_provider", mode="before")
    @classmethod
    def normalize_cloud_provider(cls, v: object) -> Optional[str]:
        if v is None:
            return None
        if isinstance(v, str):
            cleaned = v.strip().lower()
            if not cleaned or cleaned == "{params.cloud_provider}":
                return None
            return cleaned
        return str(v).strip().lower()


class DnsRebindingRequest(BaseSSRFRequest):
    """Request schema for simulated DNS rebinding validation."""

    hostname: str = Field(..., description="Hostname under test.")
    simulated_resolved_ips: Optional[Union[str, list[str]]] = Field(
        default=None,
        description="JSON array string or list of simulated DNS IP answers.",
    )
    initial_resolved_ip: Optional[str] = Field(
        default=None,
        description="Alternative single-pair format: initial simulated resolved IP.",
    )
    subsequent_resolved_ip: Optional[str] = Field(
        default=None,
        description="Alternative single-pair format: subsequent simulated resolved IP.",
    )
    require_ip_pinning: bool = Field(
        default=True,
        description="Whether policy requires destination IP pinning and revalidation.",
    )

    @field_validator("hostname")
    @classmethod
    def validate_hostname(cls, v: str) -> str:
        return _require_non_empty_str(v, "hostname").strip()

    @model_validator(mode="after")
    def validate_dns_inputs(self) -> "DnsRebindingRequest":
        has_simulated = self.simulated_resolved_ips is not None and (
            (isinstance(self.simulated_resolved_ips, str) and bool(self.simulated_resolved_ips.strip()))
            or (isinstance(self.simulated_resolved_ips, list) and len(self.simulated_resolved_ips) > 0)
        )
        has_pair = bool(
            (self.initial_resolved_ip and self.initial_resolved_ip.strip())
            or (self.subsequent_resolved_ip and self.subsequent_resolved_ip.strip())
        )
        if not has_simulated and not has_pair:
            raise ValueError(
                "Either simulated_resolved_ips or initial_resolved_ip/subsequent_resolved_ip must be provided"
            )
        return self


class IPv6Request(TargetURLRequest):
    """Request schema for IPv6 internal address protection."""


class LinkLocalRequest(TargetURLRequest):
    """Request schema for link-local address protection."""


class LocalhostRequest(TargetURLRequest):
    """Request schema for localhost and loopback protection."""


class PrivateIPRequest(TargetURLRequest):
    """Request schema for private IPv4 protection."""


class RedirectRequest(BaseSSRFRequest):
    """Request schema for simulated redirect destination validation."""

    initial_url: Optional[str] = Field(
        default=None,
        description="Initial URL string (ART parameter name).",
    )
    original_url: Optional[str] = Field(
        default=None,
        description="Initial URL string (alias parameter name).",
    )
    redirect_chain: Union[str, list[str]] = Field(
        ...,
        description="JSON array string or list containing simulated Location targets.",
    )
    max_redirects: int = Field(
        default=5,
        ge=0,
        le=50,
        description="Maximum redirect hops allowed by policy.",
    )

    @model_validator(mode="after")
    def validate_initial_url_and_chain(self) -> "RedirectRequest":
        effective_initial = self.initial_url if (self.initial_url and self.initial_url.strip()) else self.original_url
        if not effective_initial or not effective_initial.strip():
            raise ValueError("initial_url (or original_url) must be a non-empty string")
        self.initial_url = effective_initial
        if isinstance(self.redirect_chain, str) and not self.redirect_chain.strip():
            raise ValueError("redirect_chain must not be empty")
        return self


class SchemeValidationRequest(TargetURLRequest):
    """Request schema for URL scheme validation."""

    allowed_schemes: Optional[Union[str, list[str]]] = Field(
        default=None,
        description="Comma-separated string or list of allowed schemes (defaults to https,http).",
    )


class URLEncodingRequest(TargetURLRequest):
    """Request schema for URL encoding and parser bypass detection."""

    decode_repeatedly: bool = Field(
        default=True,
        description="Whether to perform iterative percent-decoding and canonicalization checks.",
    )


class GeneralSecurityRequest(TargetURLRequest):
    """Request schema for comprehensive URL security validation."""

    allow_redirects: bool = Field(
        default=False,
        description="Whether redirects are permitted by policy.",
    )
    allowed_schemes: Optional[Union[str, list[str]]] = Field(
        default=None,
        description="Optional comma-separated string or list of allowed schemes.",
    )
