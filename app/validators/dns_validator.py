"""Simulated DNS rebinding validator (never performs real DNS resolution)."""

from dataclasses import dataclass
import json
from typing import Optional, Union

from app.validators.ip_validator import IPClassification, classify_hostname, parse_and_classify_ip_string


@dataclass
class DnsRebindingAnalysis:
    """Result of simulated DNS rebinding validation."""

    resolved_ips: list[str]
    address_classes: list[str]
    rebinding_detected: bool
    restricted_ip_detected: bool
    invalid_ip_detected: bool
    hostname_restricted: bool
    hostname_class: str
    details: list[str]


def parse_simulated_ips(
    simulated_resolved_ips: Optional[Union[str, list[str]]],
    initial_resolved_ip: Optional[str],
    subsequent_resolved_ip: Optional[str],
) -> list[str]:
    """Parse simulated DNS answers from either ART JSON string/list or initial/subsequent pair."""
    if simulated_resolved_ips is not None:
        if isinstance(simulated_resolved_ips, list):
            cleaned = [str(item).strip() for item in simulated_resolved_ips if str(item).strip()]
            if not cleaned:
                raise ValueError("simulated_resolved_ips list must not be empty")
            return cleaned
        if isinstance(simulated_resolved_ips, str):
            raw = simulated_resolved_ips.strip()
            try:
                parsed = json.loads(raw)
            except json.JSONDecodeError as exc:
                raise ValueError(f"simulated_resolved_ips is not valid JSON: {exc}") from exc
            if not isinstance(parsed, list) or not parsed:
                raise ValueError("simulated_resolved_ips must decode to a non-empty JSON array of IP strings")
            cleaned = [str(item).strip() for item in parsed if str(item).strip()]
            if not cleaned:
                raise ValueError("simulated_resolved_ips contains no IP values")
            return cleaned

    pair: list[str] = []
    if initial_resolved_ip and initial_resolved_ip.strip():
        pair.append(initial_resolved_ip.strip())
    if subsequent_resolved_ip and subsequent_resolved_ip.strip():
        pair.append(subsequent_resolved_ip.strip())
    if not pair:
        raise ValueError("No simulated DNS IP addresses were supplied")
    return pair


def evaluate_dns_rebinding(hostname: str, simulated_ips: list[str]) -> DnsRebindingAnalysis:
    """Analyze simulated DNS IP sequence for restricted targets and rebinding transitions."""
    hostname_class, hostname_restricted, _ = classify_hostname(hostname)
    classifications: list[Optional[IPClassification]] = [
        parse_and_classify_ip_string(ip_str) for ip_str in simulated_ips
    ]

    address_classes: list[str] = []
    restricted_ip_detected = False
    invalid_ip_detected = False
    details: list[str] = []

    saw_public = False
    rebinding_to_restricted = False
    distinct_ips: list[str] = []

    for raw_ip, cls in zip(simulated_ips, classifications):
        if cls is None:
            address_classes.append("invalid_ip")
            invalid_ip_detected = True
            details.append(f"Unparseable simulated IP address '{raw_ip}'")
            continue

        address_classes.append(cls.address_class)
        if cls.ip_str not in distinct_ips:
            distinct_ips.append(cls.ip_str)

        if cls.is_restricted:
            restricted_ip_detected = True
            if saw_public:
                rebinding_to_restricted = True
                details.append(
                    f"DNS rebinding transition detected: public IP shifted to restricted {cls.address_class} ({cls.ip_str})"
                )
            else:
                details.append(f"Simulated DNS resolved directly to restricted {cls.address_class} ({cls.ip_str})")
        else:
            saw_public = True
            details.append(f"Simulated DNS answer {cls.ip_str} classified as {cls.address_class}")

    rebinding_detected = rebinding_to_restricted or (len(distinct_ips) > 1 and restricted_ip_detected)

    return DnsRebindingAnalysis(
        resolved_ips=simulated_ips,
        address_classes=address_classes,
        rebinding_detected=rebinding_detected,
        restricted_ip_detected=restricted_ip_detected,
        invalid_ip_detected=invalid_ip_detected,
        hostname_restricted=hostname_restricted,
        hostname_class=hostname_class,
        details=details,
    )
