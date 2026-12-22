"""Cloud metadata endpoint pattern detector (static analysis only)."""

from dataclasses import dataclass
from typing import Optional

from app.validators.ip_validator import CLOUD_METADATA_IPS
from app.validators.url_canonicalizer import ParsedURLAnalysis

METADATA_HOSTNAMES: dict[str, tuple[str, ...]] = {
    "aws": (
        "instance-data",
        "instance-data.ec2.internal",
        "metadata.aws.internal",
    ),
    "gcp": (
        "metadata.google.internal",
        "metadata.goog",
        "metadata",
    ),
    "azure": (
        "metadata.azure.com",
    ),
    "other": (
        "metadata.packet.net",
        "metadata.platformequinix.com",
        "metadata.oracle.internal",
        "kubernetes.default",
        "kubernetes.default.svc",
        "kubernetes.default.svc.cluster.local",
    ),
}

METADATA_PATH_PREFIXES: dict[str, tuple[str, ...]] = {
    "aws": (
        "/latest/meta-data",
        "/latest/user-data",
        "/latest/dynamic",
        "/latest/api/token",
    ),
    "gcp": (
        "/computemetadata/v1",
        "/computemetadata/",
    ),
    "azure": (
        "/metadata/instance",
        "/metadata/identity",
        "/metadata/attested",
        "/metadata/scheduledevents",
    ),
    "other": (
        "/openstack/",
        "/metadata/v1",
        "/opc/v1/",
        "/opc/v2/",
    ),
}


@dataclass(frozen=True)
class MetadataMatchResult:
    """Result of cloud metadata pattern matching."""

    is_metadata: bool
    matched_provider: Optional[str]
    address_class: str
    details: str


def detect_cloud_metadata(
    analysis: ParsedURLAnalysis,
    cloud_provider: Optional[str] = None,
) -> MetadataMatchResult:
    """Detect cloud metadata IPs, hostnames, and URI patterns without making network requests."""
    if analysis.ip_classification is not None:
        ip_cls = analysis.ip_classification
        if ip_cls.is_metadata or ip_cls.ip_str in CLOUD_METADATA_IPS:
            inferred = _infer_provider_from_path(analysis.path) or cloud_provider or "multi_cloud"
            return MetadataMatchResult(
                is_metadata=True,
                matched_provider=inferred,
                address_class=ip_cls.address_class,
                details=(
                    f"Cloud metadata IP '{ip_cls.ip_str}' detected "
                    f"(provider context: {inferred})"
                ),
            )
        if ip_cls.is_link_local:
            return MetadataMatchResult(
                is_metadata=True,
                matched_provider=cloud_provider or "link_local_metadata_range",
                address_class=ip_cls.address_class,
                details=(
                    f"Link-local IP '{ip_cls.ip_str}' falls inside cloud metadata "
                    "link-local subnet (169.254.0.0/16)"
                ),
            )

    host = analysis.canonical_host.lower().rstrip(".")
    for provider, hostnames in METADATA_HOSTNAMES.items():
        if host in hostnames or any(host.endswith(f".{h}") for h in hostnames):
            return MetadataMatchResult(
                is_metadata=True,
                matched_provider=provider,
                address_class="cloud_metadata_hostname",
                details=f"Cloud metadata hostname '{host}' ({provider.upper()}) detected",
            )

    # Check explicit metadata path patterns combined with private/loopback/internal hosts
    path_lower = analysis.path.lower()
    for provider, prefixes in METADATA_PATH_PREFIXES.items():
        if any(path_lower.startswith(prefix) for prefix in prefixes):
            if (
                (analysis.ip_classification and analysis.ip_classification.is_restricted)
                or analysis.hostname_restricted
                or (cloud_provider and cloud_provider == provider)
            ):
                return MetadataMatchResult(
                    is_metadata=True,
                    matched_provider=provider,
                    address_class="cloud_metadata_endpoint_pattern",
                    details=f"Cloud metadata path pattern '{analysis.path}' ({provider.upper()}) detected on restricted host",
                )

    if analysis.ip_classification is not None:
        return MetadataMatchResult(
            is_metadata=False,
            matched_provider=None,
            address_class=analysis.ip_classification.address_class,
            details="Target IP is not a cloud metadata endpoint",
        )

    return MetadataMatchResult(
        is_metadata=False,
        matched_provider=None,
        address_class=analysis.hostname_class or "public_hostname",
        details="No cloud metadata IP or hostname pattern detected",
    )


def _infer_provider_from_path(path: str) -> Optional[str]:
    lowered = path.lower()
    for provider, prefixes in METADATA_PATH_PREFIXES.items():
        if any(lowered.startswith(prefix) for prefix in prefixes):
            return provider
    return None
