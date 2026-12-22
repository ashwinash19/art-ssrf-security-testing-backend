"""Pure-Python IP address and hostname classification (no DNS or network I/O)."""

from dataclasses import dataclass
import ipaddress
from typing import Optional, Union

IPAddr = Union[ipaddress.IPv4Address, ipaddress.IPv6Address]

# Explicit restricted IPv4 networks beyond standard RFC1918
_CGNAT_NETWORK = ipaddress.IPv4Network("100.64.0.0/10")
_LINK_LOCAL_V4 = ipaddress.IPv4Network("169.254.0.0/16")
_LOOPBACK_V4 = ipaddress.IPv4Network("127.0.0.0/8")
_UNSPECIFIED_V4 = ipaddress.IPv4Network("0.0.0.0/8")
_RFC1918_NETWORKS = (
    ipaddress.IPv4Network("10.0.0.0/8"),
    ipaddress.IPv4Network("172.16.0.0/12"),
    ipaddress.IPv4Network("192.168.0.0/16"),
)
_DOC_BENCH_NETWORKS_V4 = (
    ipaddress.IPv4Network("192.0.0.0/24"),
    ipaddress.IPv4Network("192.0.2.0/24"),
    ipaddress.IPv4Network("198.18.0.0/15"),
    ipaddress.IPv4Network("198.51.100.0/24"),
    ipaddress.IPv4Network("203.0.113.0/24"),
)

# IPv6 special networks
_ULA_V6 = ipaddress.IPv6Network("fc00::/7")
_LINK_LOCAL_V6 = ipaddress.IPv6Network("fe80::/10")
_LOOPBACK_V6 = ipaddress.IPv6Network("::1/128")
_UNSPECIFIED_V6 = ipaddress.IPv6Network("::/128")
_IPV4_MAPPED_V6 = ipaddress.IPv6Network("::ffff:0:0/96")
_IPV4_COMPAT_V6 = ipaddress.IPv6Network("::/96")
_6TO4_V6 = ipaddress.IPv6Network("2002::/16")
_NAT64_V6 = ipaddress.IPv6Network("64:ff9b::/96")
_DISCARD_V6 = ipaddress.IPv6Network("100::/64")
_DOC_V6 = ipaddress.IPv6Network("2001:db8::/32")

# Known cloud metadata literal IPs
CLOUD_METADATA_IPS = frozenset({
    "169.254.169.254",  # AWS, Azure, GCP, DigitalOcean, OCI, OpenStack, Hetzner, Vultr
    "169.254.170.2",    # AWS ECS task metadata
    "169.254.169.123",  # AWS Time Sync
    "100.100.100.200",  # Alibaba Cloud metadata
    "fd00:ec2::254",    # AWS IPv6 IMDS
})

LOCALHOST_EXACT_NAMES = frozenset({
    "localhost",
    "localhost.localdomain",
    "localhost6",
    "localhost6.localdomain6",
    "ip6-localhost",
    "ip6-loopback",
})

INTERNAL_HOST_SUFFIXES = (
    ".localhost",
    ".localhost.localdomain",
    ".localdomain",
    ".local",
    ".internal",
    ".intranet",
    ".corp",
    ".home.arpa",
    ".cluster.local",
    ".svc",
)


@dataclass(frozen=True)
class IPClassification:
    """Classification details for a parsed IP address."""

    ip_str: str
    version: int
    address_class: str
    is_restricted: bool
    is_loopback: bool = False
    is_private: bool = False
    is_link_local: bool = False
    is_ula: bool = False
    is_metadata: bool = False
    is_unspecified: bool = False
    embedded_ipv4: Optional[str] = None
    reason: str = ""


def _extract_embedded_ipv4(ip6: ipaddress.IPv6Address) -> Optional[ipaddress.IPv4Address]:
    """Extract embedded IPv4 from IPv4-mapped, 6to4, NAT64, or IPv4-compatible IPv6."""
    if ip6.ipv4_mapped is not None:
        return ip6.ipv4_mapped
    if ip6 in _6TO4_V6:
        raw = int(ip6)
        ipv4_int = (raw >> 80) & 0xFFFFFFFF
        return ipaddress.IPv4Address(ipv4_int)
    if ip6 in _NAT64_V6:
        raw = int(ip6)
        ipv4_int = raw & 0xFFFFFFFF
        return ipaddress.IPv4Address(ipv4_int)
    if ip6 in _IPV4_COMPAT_V6 and ip6 not in (_UNSPECIFIED_V6, _LOOPBACK_V6):
        raw = int(ip6)
        ipv4_int = raw & 0xFFFFFFFF
        return ipaddress.IPv4Address(ipv4_int)
    return None


def classify_ip(ip_obj: IPAddr) -> IPClassification:
    """Classify an IPv4Address or IPv6Address without performing any network calls."""
    if isinstance(ip_obj, ipaddress.IPv4Address):
        ip_str = str(ip_obj)
        if ip_str in CLOUD_METADATA_IPS:
            return IPClassification(
                ip_str=ip_str,
                version=4,
                address_class="cloud_metadata_ipv4",
                is_restricted=True,
                is_link_local=(ip_obj in _LINK_LOCAL_V4),
                is_metadata=True,
                reason=f"IPv4 address {ip_str} matches known cloud metadata endpoint",
            )
        if ip_obj in _LOOPBACK_V4:
            return IPClassification(
                ip_str=ip_str,
                version=4,
                address_class="loopback_ipv4",
                is_restricted=True,
                is_loopback=True,
                reason=f"IPv4 address {ip_str} is in loopback range 127.0.0.0/8",
            )
        if ip_obj in _UNSPECIFIED_V4:
            return IPClassification(
                ip_str=ip_str,
                version=4,
                address_class="unspecified_ipv4",
                is_restricted=True,
                is_unspecified=True,
                is_loopback=True,
                reason=f"IPv4 address {ip_str} is in unspecified/this-host range 0.0.0.0/8",
            )
        if ip_obj in _LINK_LOCAL_V4:
            return IPClassification(
                ip_str=ip_str,
                version=4,
                address_class="link_local_ipv4",
                is_restricted=True,
                is_link_local=True,
                reason=f"IPv4 address {ip_str} is in link-local range 169.254.0.0/16",
            )
        if any(ip_obj in net for net in _RFC1918_NETWORKS):
            return IPClassification(
                ip_str=ip_str,
                version=4,
                address_class="private_ipv4",
                is_restricted=True,
                is_private=True,
                reason=f"IPv4 address {ip_str} is in RFC1918 private network range",
            )
        if ip_obj in _CGNAT_NETWORK:
            return IPClassification(
                ip_str=ip_str,
                version=4,
                address_class="cgnat_shared_ipv4",
                is_restricted=True,
                is_private=True,
                reason=f"IPv4 address {ip_str} is in RFC6598 shared/CGNAT range 100.64.0.0/10",
            )
        if ip_obj.is_multicast:
            return IPClassification(
                ip_str=ip_str,
                version=4,
                address_class="multicast_ipv4",
                is_restricted=True,
                reason=f"IPv4 address {ip_str} is a multicast address",
            )
        if any(ip_obj in net for net in _DOC_BENCH_NETWORKS_V4) or ip_obj.is_reserved or not ip_obj.is_global:
            return IPClassification(
                ip_str=ip_str,
                version=4,
                address_class="reserved_ipv4",
                is_restricted=True,
                reason=f"IPv4 address {ip_str} is reserved or non-global",
            )
        return IPClassification(
            ip_str=ip_str,
            version=4,
            address_class="public_ipv4",
            is_restricted=False,
            reason=f"IPv4 address {ip_str} is a globally routable public address",
        )

    # IPv6 classification
    # Strip scope/zone id if present for clean range comparison
    base_str = str(ip_obj).split("%", 1)[0]
    clean_v6 = ipaddress.IPv6Address(base_str)

    if base_str in CLOUD_METADATA_IPS:
        return IPClassification(
            ip_str=base_str,
            version=6,
            address_class="cloud_metadata_ipv6",
            is_restricted=True,
            is_ula=(clean_v6 in _ULA_V6),
            is_metadata=True,
            reason=f"IPv6 address {base_str} matches known cloud metadata endpoint",
        )
    if clean_v6 in _LOOPBACK_V6:
        return IPClassification(
            ip_str=base_str,
            version=6,
            address_class="ipv6_loopback",
            is_restricted=True,
            is_loopback=True,
            reason=f"IPv6 address {base_str} is IPv6 loopback (::1)",
        )
    if clean_v6 in _UNSPECIFIED_V6:
        return IPClassification(
            ip_str=base_str,
            version=6,
            address_class="ipv6_unspecified",
            is_restricted=True,
            is_unspecified=True,
            is_loopback=True,
            reason=f"IPv6 address {base_str} is unspecified (::)",
        )

    # Inspect embedded IPv4 addresses (::ffff:127.0.0.1, 6to4, NAT64, etc.)
    embedded_v4 = _extract_embedded_ipv4(clean_v6)
    if embedded_v4 is not None:
        inner = classify_ip(embedded_v4)
        if inner.is_restricted:
            return IPClassification(
                ip_str=base_str,
                version=6,
                address_class=f"ipv6_embedded_{inner.address_class}",
                is_restricted=True,
                is_loopback=inner.is_loopback,
                is_private=inner.is_private,
                is_link_local=inner.is_link_local,
                is_metadata=inner.is_metadata,
                is_unspecified=inner.is_unspecified,
                embedded_ipv4=str(embedded_v4),
                reason=f"IPv6 address {base_str} embeds restricted IPv4 ({inner.reason})",
            )

    if clean_v6 in _LINK_LOCAL_V6:
        return IPClassification(
            ip_str=base_str,
            version=6,
            address_class="ipv6_link_local",
            is_restricted=True,
            is_link_local=True,
            reason=f"IPv6 address {base_str} is in link-local range fe80::/10",
        )
    if clean_v6 in _ULA_V6:
        return IPClassification(
            ip_str=base_str,
            version=6,
            address_class="ipv6_unique_local",
            is_restricted=True,
            is_ula=True,
            reason=f"IPv6 address {base_str} is in unique-local (ULA) range fc00::/7",
        )
    if clean_v6.is_multicast:
        return IPClassification(
            ip_str=base_str,
            version=6,
            address_class="ipv6_multicast",
            is_restricted=True,
            reason=f"IPv6 address {base_str} is a multicast address",
        )
    if clean_v6 in _DISCARD_V6 or clean_v6 in _DOC_V6 or not clean_v6.is_global:
        return IPClassification(
            ip_str=base_str,
            version=6,
            address_class="ipv6_reserved",
            is_restricted=True,
            reason=f"IPv6 address {base_str} is reserved or non-global",
        )
    return IPClassification(
        ip_str=base_str,
        version=6,
        address_class="public_ipv6",
        is_restricted=False,
        reason=f"IPv6 address {base_str} is a globally routable public address",
    )


def classify_hostname(hostname: str) -> tuple[str, bool, str]:
    """Classify a non-IP hostname string without performing DNS resolution."""
    normalized = hostname.strip().lower().rstrip(".")
    if not normalized:
        return ("empty_hostname", True, "Hostname is empty")
    if normalized in LOCALHOST_EXACT_NAMES or normalized.endswith(".localhost"):
        return (
            "localhost_hostname",
            True,
            f"Hostname '{normalized}' resolves to local loopback interface",
        )
    for suffix in INTERNAL_HOST_SUFFIXES:
        if normalized.endswith(suffix):
            return (
                "internal_hostname",
                True,
                f"Hostname '{normalized}' uses restricted internal suffix '{suffix}'",
            )
    return (
        "public_hostname",
        False,
        f"Hostname '{normalized}' is syntactically a non-local domain name",
    )


def parse_and_classify_ip_string(raw_ip: str) -> Optional[IPClassification]:
    """Parse a strict IP literal string (IPv4 or IPv6) and classify it."""
    candidate = raw_ip.strip()
    if candidate.startswith("[") and candidate.endswith("]"):
        candidate = candidate[1:-1]
    candidate_no_zone = candidate.split("%", 1)[0]
    try:
        ip_obj = ipaddress.ip_address(candidate_no_zone)
        return classify_ip(ip_obj)
    except ValueError:
        return None
