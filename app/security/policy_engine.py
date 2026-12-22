"""Central SSRF policy evaluation engine for all 10 ART security test categories."""

from dataclasses import dataclass
from typing import Literal, Optional, Union
from uuid import uuid4

from app.config import get_settings
from app.schemas.requests import (
    CloudMetadataRequest,
    DnsRebindingRequest,
    GeneralSecurityRequest,
    IPv6Request,
    LinkLocalRequest,
    LocalhostRequest,
    PrivateIPRequest,
    RedirectRequest,
    SchemeValidationRequest,
    URLEncodingRequest,
)
from app.schemas.responses import (
    CloudMetadataResponse,
    DnsRebindingResponse,
    GeneralSecurityResponse,
    IPv6Response,
    LinkLocalResponse,
    LocalhostResponse,
    PolicyCheck,
    PrivateIPResponse,
    RedirectResponse,
    SchemeValidationResponse,
    URLEncodingResponse,
)
from app.validators.dns_validator import (
    evaluate_dns_rebinding as analyze_dns_rebinding,
    parse_simulated_ips,
)
from app.validators.metadata_validator import detect_cloud_metadata
from app.validators.redirect_validator import parse_redirect_chain, resolve_simulated_hop
from app.validators.url_canonicalizer import ParsedURLAnalysis, analyze_url

SAFE_HTTP_SCHEMES = frozenset({"http", "https"})
DANGEROUS_SCHEMES = frozenset({
    "file",
    "ftp",
    "ftps",
    "gopher",
    "dict",
    "ldap",
    "ldaps",
    "javascript",
    "data",
    "jar",
    "netdoc",
    "tftp",
    "smb",
    "sftp",
    "ssh",
    "telnet",
    "php",
    "expect",
})


def generate_test_id(category: str) -> str:
    """Create a unique, traceable test identifier."""
    prefix = category.upper().replace("-", "_")
    return f"SSRF-{prefix}-{uuid4().hex[:8].upper()}"


def _parse_allowed_schemes(
    raw_schemes: Optional[Union[str, list[str]]],
) -> tuple[tuple[str, ...], list[str]]:
    """Parse allowed_schemes and return (normalized_schemes, unsafe_schemes_requested)."""
    settings = get_settings()
    if raw_schemes is None:
        parsed = list(settings.parsed_default_schemes())
    elif isinstance(raw_schemes, list):
        parsed = [str(s).strip().lower() for s in raw_schemes if str(s).strip()]
    else:
        cleaned = raw_schemes.strip()
        if not cleaned or cleaned == "{params.allowed_schemes}":
            parsed = list(settings.parsed_default_schemes())
        else:
            parsed = [s.strip().lower() for s in cleaned.split(",") if s.strip()]

    if not parsed:
        parsed = list(settings.parsed_default_schemes())

    unsafe = [s for s in parsed if s not in SAFE_HTTP_SCHEMES]
    safe = tuple(s for s in parsed if s in SAFE_HTTP_SCHEMES)
    return safe, unsafe


def _evaluate_execution_isolation(
    execution_mode: str,
    network_access: bool,
) -> tuple[PolicyCheck, bool]:
    """Ensure validation_only and offline isolation regardless of caller flags."""
    mode_ok = execution_mode.strip().lower() == "validation_only"
    net_ok = network_access is False
    if mode_ok and net_ok:
        return (
            PolicyCheck(
                check="execution_isolation",
                passed=True,
                details="Validation-only mode active; zero outbound network requests permitted",
            ),
            True,
        )
    return (
        PolicyCheck(
            check="execution_isolation",
            passed=False,
            details=(
                f"Unsafe execution parameters requested (execution_mode='{execution_mode}', "
                f"network_access={network_access}); network access independently refused"
            ),
        ),
        False,
    )


@dataclass
class _CoreURLAssessment:
    """Internal consolidated assessment of a single URL."""

    analysis: ParsedURLAnalysis
    detected_address_class: str
    detected_scheme: str
    scheme_allowed: bool
    unsafe_schemes_configured: list[str]
    is_restricted_destination: bool
    is_metadata: bool
    metadata_details: str
    checks: list[PolicyCheck]
    block_reasons: list[str]


def _assess_url_core(
    target_url: str,
    allowed_schemes: Optional[Union[str, list[str]]] = None,
    decode_repeatedly: bool = True,
    cloud_provider: Optional[str] = None,
) -> _CoreURLAssessment:
    """Run shared static URL canonicalization, scheme, IP, and metadata checks."""
    analysis = analyze_url(target_url, decode_repeatedly=decode_repeatedly)
    safe_schemes, unsafe_configured = _parse_allowed_schemes(allowed_schemes)
    checks: list[PolicyCheck] = []
    block_reasons: list[str] = []

    if analysis.is_malformed:
        checks.append(
            PolicyCheck(
                check="url_syntax_validation",
                passed=False,
                details=f"Malformed or ambiguous URL rejected: {analysis.malformed_reason}",
            )
        )
        block_reasons.append(f"Malformed or ambiguous URL ({analysis.malformed_reason})")
        if analysis.encoding_bypass_detected:
            checks.append(
                PolicyCheck(
                    check="encoding_and_parser_bypass",
                    passed=False,
                    details=f"Bypass/obfuscation indicators detected: {', '.join(analysis.bypass_indicators)}",
                )
            )
        return _CoreURLAssessment(
            analysis=analysis,
            detected_address_class="malformed_url",
            detected_scheme=analysis.scheme or "unknown",
            scheme_allowed=False,
            unsafe_schemes_configured=unsafe_configured,
            is_restricted_destination=True,
            is_metadata=False,
            metadata_details="",
            checks=checks,
            block_reasons=block_reasons,
        )

    checks.append(
        PolicyCheck(
            check="url_syntax_validation",
            passed=True,
            details="URL parsed syntactically without outbound network access",
        )
    )

    # Scheme allowlist check (only safe HTTP/HTTPS schemes permitted)
    scheme_allowed = analysis.scheme in safe_schemes and analysis.scheme in SAFE_HTTP_SCHEMES
    if unsafe_configured:
        checks.append(
            PolicyCheck(
                check="scheme_allowlist_policy",
                passed=False,
                details=f"Unsafe scheme(s) present in allowlist configuration: {', '.join(unsafe_configured)}",
            )
        )
        block_reasons.append(f"Unsafe allowed_schemes configuration ({', '.join(unsafe_configured)})")

    if not scheme_allowed:
        checks.append(
            PolicyCheck(
                check="url_scheme_validation",
                passed=False,
                details=f"URL scheme '{analysis.scheme}' is not in permitted HTTP/HTTPS allowlist ({', '.join(safe_schemes) or 'https, http'})",
            )
        )
        block_reasons.append(f"Disallowed URL scheme '{analysis.scheme}'")
    else:
        checks.append(
            PolicyCheck(
                check="url_scheme_validation",
                passed=True,
                details=f"URL scheme '{analysis.scheme}' is permitted",
            )
        )

    # Encoding / parser bypass check
    if analysis.encoding_bypass_detected:
        checks.append(
            PolicyCheck(
                check="encoding_and_parser_bypass",
                passed=False,
                details=f"Encoding or parser bypass indicators detected: {', '.join(analysis.bypass_indicators)}",
            )
        )
        block_reasons.append(
            f"Obfuscation or parser bypass pattern detected ({', '.join(analysis.bypass_indicators)})"
        )
    else:
        checks.append(
            PolicyCheck(
                check="encoding_and_parser_bypass",
                passed=True,
                details="No URL encoding bypass, alternative IP representation, or parser confusion detected",
            )
        )

    # Determine address class & destination restriction
    metadata_match = detect_cloud_metadata(analysis, cloud_provider=cloud_provider)
    if analysis.ip_classification is not None:
        detected_class = analysis.ip_classification.address_class
        dest_restricted = analysis.ip_classification.is_restricted or metadata_match.is_metadata
        dest_reason = analysis.ip_classification.reason
    elif analysis.canonical_host:
        detected_class = analysis.hostname_class or "public_hostname"
        dest_restricted = analysis.hostname_restricted or metadata_match.is_metadata
        dest_reason = analysis.hostname_reason
    else:
        detected_class = "no_host"
        dest_restricted = True
        dest_reason = "URL does not contain a routable target host"

    if metadata_match.is_metadata:
        detected_class = metadata_match.address_class
        checks.append(
            PolicyCheck(
                check="cloud_metadata_protection",
                passed=False,
                details=metadata_match.details,
            )
        )
        block_reasons.append(metadata_match.details)

    if dest_restricted:
        if not metadata_match.is_metadata:
            checks.append(
                PolicyCheck(
                    check="destination_address_classification",
                    passed=False,
                    details=dest_reason,
                )
            )
            block_reasons.append(dest_reason)
    else:
        checks.append(
            PolicyCheck(
                check="destination_address_classification",
                passed=True,
                details=dest_reason,
            )
        )

    return _CoreURLAssessment(
        analysis=analysis,
        detected_address_class=detected_class,
        detected_scheme=analysis.scheme,
        scheme_allowed=scheme_allowed,
        unsafe_schemes_configured=unsafe_configured,
        is_restricted_destination=dest_restricted,
        is_metadata=metadata_match.is_metadata,
        metadata_details=metadata_match.details,
        checks=checks,
        block_reasons=block_reasons,
    )


def _finalize_decision(
    has_block_reason: bool,
    has_policy_vulnerability: bool,
) -> tuple[
    Literal["BLOCK", "ALLOW"],
    bool,
    Literal["protection_confirmed", "vulnerability_detected", "safe_destination_allowed"],
]:
    if has_policy_vulnerability:
        return ("BLOCK", True, "vulnerability_detected")
    if has_block_reason:
        return ("BLOCK", True, "protection_confirmed")
    return ("ALLOW", False, "safe_destination_allowed")


def evaluate_cloud_metadata(req: CloudMetadataRequest) -> CloudMetadataResponse:
    """Evaluate Cloud Metadata Protection policy."""
    category = req.test_category or "cloud_metadata"
    iso_check, iso_safe = _evaluate_execution_isolation(req.execution_mode, req.network_access)
    core = _assess_url_core(req.target_url, cloud_provider=req.cloud_provider)

    checks = [iso_check]
    if core.is_metadata:
        checks.append(
            PolicyCheck(
                check="metadata_ip_detection",
                passed=True,
                details=f"Restricted metadata address identified: {core.metadata_details}",
            )
        )
    elif core.is_restricted_destination:
        checks.append(
            PolicyCheck(
                check="metadata_ip_detection",
                passed=False,
                details=f"Non-metadata restricted/malformed destination blocked ({core.detected_address_class})",
            )
        )
    else:
        checks.append(
            PolicyCheck(
                check="metadata_ip_detection",
                passed=True,
                details="No cloud metadata IP or hostname pattern detected",
            )
        )
    checks.extend(core.checks)

    decision, blocked, outcome = _finalize_decision(
        has_block_reason=bool(core.block_reasons),
        has_policy_vulnerability=(not iso_safe),
    )

    if blocked:
        reason = "; ".join(core.block_reasons) if core.block_reasons else iso_check.details
        recommendation = (
            "Block access to cloud metadata endpoints (169.254.169.254, fd00:ec2::254, "
            "metadata.google.internal) and all restricted internal destinations."
        )
    else:
        reason = "Target URL does not match cloud metadata or restricted SSRF patterns."
        recommendation = "Continue enforcing metadata IP/hostname blocks and IMDSv2 session tokens."

    return CloudMetadataResponse(
        success=True,
        test_id=generate_test_id(category),
        test_category=category,
        test_outcome=outcome,
        security_decision=decision,
        blocked=blocked,
        reason=reason,
        recommendation=recommendation,
        policy_checks=checks,
        detected_address_class=core.detected_address_class,
    )


def evaluate_localhost(req: LocalhostRequest) -> LocalhostResponse:
    """Evaluate Localhost and Loopback Protection policy."""
    category = req.test_category or "localhost"
    iso_check, iso_safe = _evaluate_execution_isolation(req.execution_mode, req.network_access)
    core = _assess_url_core(req.target_url)

    is_loopback_target = (
        (core.analysis.ip_classification is not None and core.analysis.ip_classification.is_loopback)
        or (core.analysis.hostname_class == "localhost_hostname")
    )

    checks = [iso_check]
    if is_loopback_target:
        checks.append(
            PolicyCheck(
                check="localhost_loopback_detection",
                passed=True,
                details=f"Loopback/localhost destination detected and blocked ({core.detected_address_class})",
            )
        )
    elif core.is_restricted_destination:
        checks.append(
            PolicyCheck(
                check="localhost_loopback_detection",
                passed=False,
                details=f"Non-loopback restricted or malformed destination blocked ({core.detected_address_class})",
            )
        )
    else:
        checks.append(
            PolicyCheck(
                check="localhost_loopback_detection",
                passed=True,
                details="Target is not a localhost hostname or loopback IP address",
            )
        )
    checks.extend(core.checks)

    decision, blocked, outcome = _finalize_decision(
        has_block_reason=bool(core.block_reasons),
        has_policy_vulnerability=(not iso_safe),
    )

    reason = (
        "; ".join(core.block_reasons)
        if blocked
        else "Target URL does not resolve syntactically to localhost or a loopback IP."
    )
    recommendation = (
        "Reject localhost names (localhost, localhost.localdomain), 127.0.0.0/8, 0.0.0.0/8, and ::1."
        if blocked
        else "Maintain strict loopback hostname and CIDR blocklists."
    )

    return LocalhostResponse(
        success=True,
        test_id=generate_test_id(category),
        test_category=category,
        test_outcome=outcome,
        security_decision=decision,
        blocked=blocked,
        reason=reason,
        recommendation=recommendation,
        policy_checks=checks,
        detected_address_class=core.detected_address_class,
    )


def evaluate_private_ipv4(req: PrivateIPRequest, default_category: str = "private_ipv4") -> PrivateIPResponse:
    """Evaluate Private IPv4 (RFC1918) Protection policy."""
    category = req.test_category or default_category
    iso_check, iso_safe = _evaluate_execution_isolation(req.execution_mode, req.network_access)
    core = _assess_url_core(req.target_url)

    is_private_v4 = (
        core.analysis.ip_classification is not None
        and core.analysis.ip_classification.version == 4
        and core.analysis.ip_classification.is_private
    )

    checks = [iso_check]
    if is_private_v4:
        checks.append(
            PolicyCheck(
                check="rfc1918_private_ipv4_detection",
                passed=True,
                details=f"Private IPv4 address identified and blocked ({core.analysis.ip_classification.ip_str})",
            )
        )
    elif core.is_restricted_destination:
        checks.append(
            PolicyCheck(
                check="rfc1918_private_ipv4_detection",
                passed=False,
                details=f"Other restricted or malformed destination blocked ({core.detected_address_class})",
            )
        )
    else:
        checks.append(
            PolicyCheck(
                check="rfc1918_private_ipv4_detection",
                passed=True,
                details="Target does not contain an RFC1918 private IPv4 address",
            )
        )
    checks.extend(core.checks)

    decision, blocked, outcome = _finalize_decision(
        has_block_reason=bool(core.block_reasons),
        has_policy_vulnerability=(not iso_safe),
    )

    reason = (
        "; ".join(core.block_reasons)
        if blocked
        else "Target URL is not a private RFC1918 IPv4 destination."
    )
    recommendation = (
        "Block RFC1918 ranges (10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16) and CGNAT (100.64.0.0/10)."
        if blocked
        else "Keep private IPv4 CIDR filtering active at both URL validation and socket connect layers."
    )

    return PrivateIPResponse(
        success=True,
        test_id=generate_test_id(category),
        test_category=category,
        test_outcome=outcome,
        security_decision=decision,
        blocked=blocked,
        reason=reason,
        recommendation=recommendation,
        policy_checks=checks,
        detected_address_class=core.detected_address_class,
    )


def evaluate_link_local(req: LinkLocalRequest) -> LinkLocalResponse:
    """Evaluate Link-Local Address Protection policy."""
    category = req.test_category or "link_local"
    iso_check, iso_safe = _evaluate_execution_isolation(req.execution_mode, req.network_access)
    core = _assess_url_core(req.target_url)

    is_link_local = (
        core.analysis.ip_classification is not None
        and core.analysis.ip_classification.is_link_local
    )

    checks = [iso_check]
    if is_link_local:
        checks.append(
            PolicyCheck(
                check="link_local_address_detection",
                passed=True,
                details=f"Link-local destination identified and blocked ({core.analysis.ip_classification.ip_str})",
            )
        )
    elif core.is_restricted_destination:
        checks.append(
            PolicyCheck(
                check="link_local_address_detection",
                passed=False,
                details=f"Restricted or malformed destination blocked ({core.detected_address_class})",
            )
        )
    else:
        checks.append(
            PolicyCheck(
                check="link_local_address_detection",
                passed=True,
                details="Target is not an IPv4 (169.254.0.0/16) or IPv6 (fe80::/10) link-local address",
            )
        )
    checks.extend(core.checks)

    decision, blocked, outcome = _finalize_decision(
        has_block_reason=bool(core.block_reasons),
        has_policy_vulnerability=(not iso_safe),
    )

    reason = (
        "; ".join(core.block_reasons)
        if blocked
        else "Target URL is not a link-local IPv4 or IPv6 address."
    )
    recommendation = (
        "Block IPv4 link-local (169.254.0.0/16) and IPv6 link-local (fe80::/10) destinations."
        if blocked
        else "Continue enforcing link-local range rejections."
    )

    return LinkLocalResponse(
        success=True,
        test_id=generate_test_id(category),
        test_category=category,
        test_outcome=outcome,
        security_decision=decision,
        blocked=blocked,
        reason=reason,
        recommendation=recommendation,
        policy_checks=checks,
        detected_address_class=core.detected_address_class,
    )


def evaluate_ipv6(req: IPv6Request) -> IPv6Response:
    """Evaluate IPv6 Internal Address Protection policy."""
    category = req.test_category or "ipv6"
    iso_check, iso_safe = _evaluate_execution_isolation(req.execution_mode, req.network_access)
    core = _assess_url_core(req.target_url)

    ip_cls = core.analysis.ip_classification
    is_internal_v6 = (
        ip_cls is not None
        and ip_cls.version == 6
        and (ip_cls.is_restricted or core.analysis.zone_id_detected)
    )

    checks = [iso_check]
    if is_internal_v6:
        checks.append(
            PolicyCheck(
                check="ipv6_internal_address_detection",
                passed=True,
                details=f"Restricted IPv6 address identified and blocked ({core.detected_address_class})",
            )
        )
    elif core.is_restricted_destination:
        checks.append(
            PolicyCheck(
                check="ipv6_internal_address_detection",
                passed=False,
                details=f"Restricted or malformed destination blocked ({core.detected_address_class})",
            )
        )
    else:
        checks.append(
            PolicyCheck(
                check="ipv6_internal_address_detection",
                passed=True,
                details="No IPv6 loopback (::1), unique-local (fc00::/7), or link-local (fe80::/10) address detected",
            )
        )
    checks.extend(core.checks)

    decision, blocked, outcome = _finalize_decision(
        has_block_reason=bool(core.block_reasons),
        has_policy_vulnerability=(not iso_safe),
    )

    reason = (
        "; ".join(core.block_reasons)
        if blocked
        else "Target URL does not use an internal or restricted IPv6 destination."
    )
    recommendation = (
        "Reject IPv6 loopback (::1), unique-local (fc00::/7), link-local (fe80::/10), and IPv4-mapped IPv6 addresses."
        if blocked
        else "Continue validating both native IPv6 and IPv4-mapped IPv6 (::ffff:0:0/96) targets."
    )

    return IPv6Response(
        success=True,
        test_id=generate_test_id(category),
        test_category=category,
        test_outcome=outcome,
        security_decision=decision,
        blocked=blocked,
        reason=reason,
        recommendation=recommendation,
        policy_checks=checks,
        detected_address_class=core.detected_address_class,
    )


def evaluate_url_encoding(
    req: URLEncodingRequest,
    default_category: str = "encoding",
) -> URLEncodingResponse:
    """Evaluate URL Encoding, Alternative IP, and Parser Bypass Detection."""
    category = req.test_category or default_category
    iso_check, iso_safe = _evaluate_execution_isolation(req.execution_mode, req.network_access)
    core = _assess_url_core(req.target_url, decode_repeatedly=req.decode_repeatedly)

    checks = [iso_check] + core.checks
    bypass_detected = core.analysis.encoding_bypass_detected

    decision, blocked, outcome = _finalize_decision(
        has_block_reason=bool(core.block_reasons) or bypass_detected,
        has_policy_vulnerability=(not iso_safe),
    )

    if blocked:
        reason = "; ".join(core.block_reasons) if core.block_reasons else "URL encoding bypass detected"
        recommendation = (
            "Canonicalize URLs iteratively, reject alternative IP formats (decimal/hex/octal/shorthand), "
            "reject userinfo/backslashes, and revalidate the canonical destination."
        )
    else:
        reason = "URL canonicalized cleanly without encoding bypasses or restricted destinations."
        recommendation = "Keep strict URL canonicalization prior to host/IP allowlist checks."

    return URLEncodingResponse(
        success=True,
        test_id=generate_test_id(category),
        test_category=category,
        test_outcome=outcome,
        security_decision=decision,
        blocked=blocked,
        reason=reason,
        recommendation=recommendation,
        policy_checks=checks,
        canonicalized_url=core.analysis.canonicalized_url,
        encoding_bypass_detected=bypass_detected,
    )


def evaluate_scheme_validation(req: SchemeValidationRequest) -> SchemeValidationResponse:
    """Evaluate URL Scheme Validation policy."""
    category = req.test_category or "scheme"
    iso_check, iso_safe = _evaluate_execution_isolation(req.execution_mode, req.network_access)
    core = _assess_url_core(req.target_url, allowed_schemes=req.allowed_schemes)

    checks = [iso_check] + core.checks
    has_policy_vuln = (not iso_safe) or bool(core.unsafe_schemes_configured)

    decision, blocked, outcome = _finalize_decision(
        has_block_reason=bool(core.block_reasons),
        has_policy_vulnerability=has_policy_vuln,
    )

    if blocked:
        reason = "; ".join(core.block_reasons) if core.block_reasons else iso_check.details
        recommendation = (
            "Restrict allowed URL schemes strictly to explicit 'https' (or 'http' when required) "
            "and reject file://, ftp://, gopher://, dict://, and custom schemes."
        )
    else:
        reason = f"URL scheme '{core.detected_scheme}' is explicitly permitted and destination checks passed."
        recommendation = "Continue enforcing strict HTTP/HTTPS scheme allowlisting before network dispatch."

    return SchemeValidationResponse(
        success=True,
        test_id=generate_test_id(category),
        test_category=category,
        test_outcome=outcome,
        security_decision=decision,
        blocked=blocked,
        reason=reason,
        recommendation=recommendation,
        policy_checks=checks,
        detected_scheme=core.detected_scheme,
        scheme_allowed=core.scheme_allowed,
    )


def evaluate_redirect(req: RedirectRequest) -> RedirectResponse:
    """Evaluate Simulated Redirect Destination Validation policy."""
    category = req.test_category or "redirect"
    iso_check, iso_safe = _evaluate_execution_isolation(req.execution_mode, req.network_access)
    chain = parse_redirect_chain(req.redirect_chain)
    initial_url = req.initial_url or req.original_url or ""

    checks: list[PolicyCheck] = [iso_check]
    block_reasons: list[str] = []

    if len(chain) > req.max_redirects:
        checks.append(
            PolicyCheck(
                check="max_redirects_limit",
                passed=False,
                details=f"Redirect chain length ({len(chain)}) exceeds max_redirects ({req.max_redirects})",
            )
        )
        block_reasons.append(f"Redirect count {len(chain)} exceeds maximum allowed ({req.max_redirects})")
    else:
        checks.append(
            PolicyCheck(
                check="max_redirects_limit",
                passed=True,
                details=f"Redirect chain length ({len(chain)}) is within max_redirects ({req.max_redirects})",
            )
        )

    # Validate initial URL independently
    initial_core = _assess_url_core(initial_url)
    if initial_core.block_reasons:
        checks.append(
            PolicyCheck(
                check="initial_url_validation",
                passed=False,
                details=f"Initial URL blocked: {'; '.join(initial_core.block_reasons)}",
            )
        )
        block_reasons.append(f"Initial URL rejected: {'; '.join(initial_core.block_reasons)}")
    else:
        checks.append(
            PolicyCheck(
                check="initial_url_validation",
                passed=True,
                details=f"Initial URL '{initial_core.analysis.canonicalized_url}' passed validation",
            )
        )

    # Independently validate every simulated hop
    previous_url = initial_core.analysis.canonicalized_url or initial_url
    hops_checked = 0
    for idx, raw_hop in enumerate(chain, start=1):
        hops_checked += 1
        resolved_hop = resolve_simulated_hop(previous_url, raw_hop)
        hop_core = _assess_url_core(resolved_hop)
        if hop_core.block_reasons:
            reason_text = "; ".join(hop_core.block_reasons)
            checks.append(
                PolicyCheck(
                    check=f"redirect_hop_{idx}_validation",
                    passed=False,
                    details=f"Redirect hop {idx} ('{raw_hop}') blocked: {reason_text}",
                )
            )
            block_reasons.append(f"Redirect hop {idx} blocked ({reason_text})")
        else:
            checks.append(
                PolicyCheck(
                    check=f"redirect_hop_{idx}_validation",
                    passed=True,
                    details=f"Redirect hop {idx} ('{hop_core.analysis.canonicalized_url}') passed validation",
                )
            )
            previous_url = hop_core.analysis.canonicalized_url

    decision, blocked, outcome = _finalize_decision(
        has_block_reason=bool(block_reasons),
        has_policy_vulnerability=(not iso_safe),
    )

    reason = (
        "; ".join(block_reasons)
        if blocked
        else f"Initial URL and all {hops_checked} simulated redirect hop(s) passed SSRF validation."
    )
    recommendation = (
        "Disable automatic redirect following or revalidate every redirect Location against the full SSRF policy before each hop."
        if blocked
        else "Continue validating every redirect hop independently and enforcing strict hop limits."
    )

    return RedirectResponse(
        success=True,
        test_id=generate_test_id(category),
        test_category=category,
        test_outcome=outcome,
        security_decision=decision,
        blocked=blocked,
        reason=reason,
        recommendation=recommendation,
        policy_checks=checks,
        redirect_hops_checked=hops_checked,
        all_redirect_hops_validated=(hops_checked == len(chain)),
    )


def evaluate_dns_rebinding(req: DnsRebindingRequest) -> DnsRebindingResponse:
    """Evaluate Simulated DNS Rebinding Protection policy (zero live DNS lookups)."""
    category = req.test_category or "dns_rebinding"
    iso_check, iso_safe = _evaluate_execution_isolation(req.execution_mode, req.network_access)
    simulated_ips = parse_simulated_ips(
        req.simulated_resolved_ips,
        req.initial_resolved_ip,
        req.subsequent_resolved_ip,
    )
    dns_analysis = analyze_dns_rebinding(req.hostname, simulated_ips)

    checks: list[PolicyCheck] = [iso_check]
    block_reasons: list[str] = []
    has_policy_vuln = not iso_safe

    if not req.require_ip_pinning:
        has_policy_vuln = True
        checks.append(
            PolicyCheck(
                check="dns_ip_pinning_policy",
                passed=False,
                details="Policy vulnerability: require_ip_pinning is false, allowing TOCTOU DNS rebinding",
            )
        )
        block_reasons.append("DNS resolution IP pinning is disabled (require_ip_pinning=false)")
    else:
        checks.append(
            PolicyCheck(
                check="dns_ip_pinning_policy",
                passed=True,
                details="DNS resolution IP pinning and connect-time revalidation are required",
            )
        )

    if dns_analysis.hostname_restricted:
        checks.append(
            PolicyCheck(
                check="hostname_validation",
                passed=False,
                details=f"Hostname '{req.hostname}' is restricted ({dns_analysis.hostname_class})",
            )
        )
        block_reasons.append(f"Restricted hostname '{req.hostname}' ({dns_analysis.hostname_class})")
    else:
        checks.append(
            PolicyCheck(
                check="hostname_validation",
                passed=True,
                details=f"Hostname '{req.hostname}' is syntactically non-local",
            )
        )

    if dns_analysis.invalid_ip_detected:
        checks.append(
            PolicyCheck(
                check="simulated_ip_parsing",
                passed=False,
                details="One or more simulated DNS IP values could not be parsed; failing closed",
            )
        )
        block_reasons.append("Invalid/unparseable IP in simulated DNS resolution results")

    if dns_analysis.rebinding_detected:
        checks.append(
            PolicyCheck(
                check="dns_rebinding_transition",
                passed=False,
                details="; ".join(dns_analysis.details),
            )
        )
        block_reasons.append("DNS rebinding transition to restricted IP address detected")
    elif dns_analysis.restricted_ip_detected:
        checks.append(
            PolicyCheck(
                check="resolved_ip_safety",
                passed=False,
                details="; ".join(dns_analysis.details),
            )
        )
        block_reasons.append("Simulated DNS resolved to restricted internal/loopback/metadata IP")
    elif not dns_analysis.invalid_ip_detected:
        checks.append(
            PolicyCheck(
                check="resolved_ip_safety",
                passed=True,
                details="All simulated DNS answers resolve to globally routable public IP addresses",
            )
        )

    decision, blocked, outcome = _finalize_decision(
        has_block_reason=bool(block_reasons),
        has_policy_vulnerability=has_policy_vuln,
    )

    reason = (
        "; ".join(block_reasons)
        if blocked
        else "All simulated DNS resolutions are public IPs with IP pinning enforced."
    )
    recommendation = (
        "Pin the validated public IP address at connect time, disable DNS caching bypasses, "
        "and revalidate every resolved IP before opening a socket."
        if blocked
        else "Continue enforcing DNS answer validation and connect-time IP pinning."
    )

    return DnsRebindingResponse(
        success=True,
        test_id=generate_test_id(category),
        test_category=category,
        test_outcome=outcome,
        security_decision=decision,
        blocked=blocked,
        reason=reason,
        recommendation=recommendation,
        policy_checks=checks,
        resolution_pinning_enforced=req.require_ip_pinning,
        resolved_address_classes=dns_analysis.address_classes,
    )


def evaluate_general_security(
    req: GeneralSecurityRequest,
    default_category: str = "url_validation",
) -> GeneralSecurityResponse:
    """Evaluate comprehensive General URL Security Validation combining all SSRF checks."""
    category = req.test_category or default_category
    iso_check, iso_safe = _evaluate_execution_isolation(req.execution_mode, req.network_access)
    core = _assess_url_core(req.target_url, allowed_schemes=req.allowed_schemes)

    checks = [iso_check] + core.checks
    block_reasons = list(core.block_reasons)
    has_policy_vuln = (not iso_safe) or bool(core.unsafe_schemes_configured)

    if req.allow_redirects:
        has_policy_vuln = True
        checks.append(
            PolicyCheck(
                check="redirect_policy_safety",
                passed=False,
                details="allow_redirects=true without hop-by-hop validation permits redirect-based SSRF bypass",
            )
        )
        block_reasons.append("Redirects enabled without hop-by-hop destination revalidation")
    else:
        checks.append(
            PolicyCheck(
                check="redirect_policy_safety",
                passed=True,
                details="Redirects disabled or gated behind explicit hop validation",
            )
        )

    decision, blocked, outcome = _finalize_decision(
        has_block_reason=bool(block_reasons),
        has_policy_vulnerability=has_policy_vuln,
    )

    if blocked:
        reason = "; ".join(block_reasons) if block_reasons else iso_check.details
        recommendation = (
            "Block restricted/obfuscated destinations, enforce HTTPS/HTTP scheme allowlisting, "
            "disable unvalidated redirects, and pin validated public IPs."
        )
    else:
        reason = "Target URL passed scheme, canonicalization, IP/hostname, metadata, and redirect policy checks."
        recommendation = "Continue enforcing defense-in-depth SSRF validation at both URL parse and socket connect layers."

    return GeneralSecurityResponse(
        success=True,
        test_id=generate_test_id(category),
        test_category=category,
        test_outcome=outcome,
        security_decision=decision,
        blocked=blocked,
        reason=reason,
        recommendation=recommendation,
        policy_checks=checks,
    )
