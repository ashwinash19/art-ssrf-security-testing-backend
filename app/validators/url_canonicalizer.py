"""Safe offline URL parsing, canonicalization, and bypass detection."""

from dataclasses import dataclass, field
import ipaddress
import re
from typing import Optional
import unicodedata
from urllib.parse import unquote, urlsplit

from app.config import get_settings
from app.validators.ip_validator import IPClassification, classify_hostname, classify_ip

_SCHEME_RE = re.compile(r"^[a-zA-Z][a-zA-Z0-9+.-]*$")
_CONTROL_CHAR_RE = re.compile(r"[\x00-\x1f\x7f]")
_HEX_PART_RE = re.compile(r"^0[xX][0-9a-fA-F]+$")
_OCT_PART_RE = re.compile(r"^0[0-7]+$")
_DEC_PART_RE = re.compile(r"^(?:0|[1-9][0-9]*)$")
_INVALID_OCT_RE = re.compile(r"^0[0-9]+$")
_PCT_SEQ_RE = re.compile(r"%[0-9a-fA-F]{2}")
_BAD_PCT_RE = re.compile(r"%(?![0-9a-fA-F]{2})")


@dataclass
class ParsedURLAnalysis:
    """Comprehensive static analysis of a URL string."""

    raw_url: str
    canonicalized_url: str
    scheme: str = ""
    raw_host: str = ""
    canonical_host: str = ""
    port: Optional[int] = None
    path: str = ""
    query: str = ""
    is_valid: bool = False
    is_malformed: bool = False
    malformed_reason: str = ""
    encoding_bypass_detected: bool = False
    bypass_indicators: list[str] = field(default_factory=list)
    ip_representation_type: Optional[str] = None
    ip_classification: Optional[IPClassification] = None
    hostname_class: Optional[str] = None
    hostname_restricted: bool = False
    hostname_reason: str = ""
    zone_id_detected: bool = False


def parse_alternative_ipv4(host: str) -> tuple[Optional[ipaddress.IPv4Address], Optional[str], Optional[str]]:
    """
    Parse standard or alternative IPv4 forms (integer, hex, octal, shorthand) purely in Python.

    Returns: (IPv4Address or None, representation_type or None, error_if_invalid_numeric)
    """
    if not host or "." not in host and not (
        _HEX_PART_RE.match(host) or _OCT_PART_RE.match(host) or _DEC_PART_RE.match(host) or _INVALID_OCT_RE.match(host)
    ):
        return (None, None, None)

    parts = host.split(".")
    if len(parts) > 4 or any(p == "" for p in parts):
        return (None, None, None)

    # Check if every part looks numeric (decimal, hex, or octal-like)
    parsed_vals: list[int] = []
    formats: set[str] = set()

    for part in parts:
        if _HEX_PART_RE.match(part):
            formats.add("hex")
            parsed_vals.append(int(part, 16))
        elif _OCT_PART_RE.match(part):
            formats.add("octal")
            parsed_vals.append(int(part, 8))
        elif _INVALID_OCT_RE.match(part):
            # e.g. 089 or 09 in an IPv4-like token -> ambiguous/malformed numeric IP
            return (None, "invalid_octal_ipv4", f"Invalid octal-like IPv4 segment '{part}'")
        elif _DEC_PART_RE.match(part):
            formats.add("decimal")
            parsed_vals.append(int(part, 10))
        else:
            # At least one segment is a non-numeric domain label
            return (None, None, None)

    # Convert 1, 2, 3, or 4 parts according to inet_aton semantics
    if len(parsed_vals) == 4:
        if any(v > 255 for v in parsed_vals):
            return (None, "out_of_range_ipv4", "IPv4 octet exceeds 255")
        ip_int = (parsed_vals[0] << 24) | (parsed_vals[1] << 16) | (parsed_vals[2] << 8) | parsed_vals[3]
    elif len(parsed_vals) == 3:
        if parsed_vals[0] > 255 or parsed_vals[1] > 255 or parsed_vals[2] > 0xFFFF:
            return (None, "out_of_range_ipv4", "3-part IPv4 segment out of range")
        ip_int = (parsed_vals[0] << 24) | (parsed_vals[1] << 16) | parsed_vals[2]
    elif len(parsed_vals) == 2:
        if parsed_vals[0] > 255 or parsed_vals[1] > 0xFFFFFF:
            return (None, "out_of_range_ipv4", "2-part IPv4 segment out of range")
        ip_int = (parsed_vals[0] << 24) | parsed_vals[1]
    else:
        if parsed_vals[0] > 0xFFFFFFFF:
            return (None, "out_of_range_ipv4", "32-bit integer IPv4 exceeds 4294967295")
        ip_int = parsed_vals[0]

    ip_obj = ipaddress.IPv4Address(ip_int)

    if len(parts) == 4 and formats == {"decimal"}:
        rep_type = "standard_ipv4"
    elif len(parts) == 1 and formats == {"decimal"}:
        rep_type = "integer_ipv4"
    elif "hex" in formats and "octal" in formats:
        rep_type = "mixed_radix_ipv4"
    elif formats == {"hex"} or "hex" in formats:
        rep_type = "hex_ipv4"
    elif "octal" in formats:
        rep_type = "octal_ipv4"
    else:
        rep_type = "shorthand_ipv4"

    return (ip_obj, rep_type, None)


def _iterative_unquote(text: str, max_passes: int) -> tuple[str, int]:
    """Decode percent-encoded strings repeatedly up to max_passes."""
    current = text
    passes = 0
    for _ in range(max_passes):
        decoded = unquote(current)
        if decoded == current:
            break
        current = decoded
        passes += 1
    return current, passes


def analyze_url(raw_url: str, decode_repeatedly: bool = True) -> ParsedURLAnalysis:
    """Safely parse, canonicalize, and analyze a URL string without network I/O."""
    settings = get_settings()
    indicators: list[str] = []

    if not isinstance(raw_url, str) or not raw_url.strip():
        return ParsedURLAnalysis(
            raw_url=raw_url or "",
            canonicalized_url="",
            is_malformed=True,
            malformed_reason="URL is empty or whitespace",
        )

    if len(raw_url) > settings.max_url_length:
        return ParsedURLAnalysis(
            raw_url=raw_url[:128] + "...",
            canonicalized_url="",
            is_malformed=True,
            malformed_reason=f"URL exceeds maximum allowed length ({settings.max_url_length})",
        )

    trimmed = raw_url.strip()
    if trimmed != raw_url:
        indicators.append("leading_or_trailing_whitespace")

    if _CONTROL_CHAR_RE.search(trimmed):
        indicators.append("control_characters_in_url")
        return ParsedURLAnalysis(
            raw_url=raw_url,
            canonicalized_url="",
            is_malformed=True,
            malformed_reason="URL contains control characters or CR/LF/NUL bytes",
            encoding_bypass_detected=True,
            bypass_indicators=indicators,
        )

    if any(ch.isspace() for ch in trimmed):
        indicators.append("embedded_whitespace")
        return ParsedURLAnalysis(
            raw_url=raw_url,
            canonicalized_url="",
            is_malformed=True,
            malformed_reason="URL contains embedded whitespace",
            encoding_bypass_detected=True,
            bypass_indicators=indicators,
        )

    # Detect backslash parser confusion before parsing
    if "\\" in trimmed:
        indicators.append("backslash_parser_confusion")

    # Check protocol-relative URLs (//host/path)
    if trimmed.startswith("//"):
        indicators.append("protocol_relative_url")
        return ParsedURLAnalysis(
            raw_url=raw_url,
            canonicalized_url=trimmed,
            is_malformed=True,
            malformed_reason="Protocol-relative URL missing explicit scheme",
            encoding_bypass_detected=True,
            bypass_indicators=indicators,
        )

    # Check scheme syntax early
    if ":" not in trimmed:
        return ParsedURLAnalysis(
            raw_url=raw_url,
            canonicalized_url="",
            is_malformed=True,
            malformed_reason="URL is missing scheme delimiter ':'",
        )

    # Check for scheme without // when http/https or generic authority confusion (e.g. http:127.0.0.1)
    raw_scheme_part, raw_rest = trimmed.split(":", 1)
    if "%" in raw_scheme_part:
        indicators.append("encoded_scheme")
        raw_scheme_decoded, _ = _iterative_unquote(raw_scheme_part, settings.max_decode_iterations)
        scheme_candidate = raw_scheme_decoded.lower()
    else:
        scheme_candidate = raw_scheme_part.lower()

    if not _SCHEME_RE.match(scheme_candidate):
        return ParsedURLAnalysis(
            raw_url=raw_url,
            canonicalized_url="",
            scheme=scheme_candidate,
            is_malformed=True,
            malformed_reason=f"Invalid URL scheme syntax '{raw_scheme_part}'",
            encoding_bypass_detected=bool(indicators),
            bypass_indicators=indicators,
        )

    # For HTTP/HTTPS-like authority schemes, require '//' immediately after ':'
    if scheme_candidate in ("http", "https", "ftp", "ws", "wss", "gopher", "dict", "ldap", "ldaps"):
        if not raw_rest.startswith("//"):
            indicators.append("missing_double_slash_after_scheme")
            return ParsedURLAnalysis(
                raw_url=raw_url,
                canonicalized_url="",
                scheme=scheme_candidate,
                is_malformed=True,
                malformed_reason=f"URL with scheme '{scheme_candidate}' is missing '//' authority delimiter",
                encoding_bypass_detected=True,
                bypass_indicators=indicators,
            )

    # Normalize backslashes only for analysis after flagging parser confusion
    normalized_for_split = trimmed.replace("\\", "/")

    try:
        parsed = urlsplit(normalized_for_split)
    except ValueError as exc:
        return ParsedURLAnalysis(
            raw_url=raw_url,
            canonicalized_url="",
            scheme=scheme_candidate,
            is_malformed=True,
            malformed_reason=f"URL parsing error: {exc}",
            encoding_bypass_detected=bool(indicators),
            bypass_indicators=indicators,
        )

    netloc = parsed.netloc
    path = parsed.path or ""
    query = parsed.query or ""

    # Check malformed percent sequences in authority/path
    if _BAD_PCT_RE.search(netloc):
        indicators.append("malformed_percent_encoding_in_authority")
        return ParsedURLAnalysis(
            raw_url=raw_url,
            canonicalized_url="",
            scheme=scheme_candidate,
            is_malformed=True,
            malformed_reason="URL authority contains malformed percent-encoding",
            encoding_bypass_detected=True,
            bypass_indicators=indicators,
        )

    # Check userinfo '@' / multiple '@' confusion
    if "@" in netloc:
        indicators.append("userinfo_in_authority")
        if netloc.count("@") > 1:
            indicators.append("multiple_at_signs_parser_confusion")
        _, host_port = netloc.rsplit("@", 1)
    else:
        host_port = netloc

    # Check percent-encoding in authority or double-encoding anywhere in URL
    if _PCT_SEQ_RE.search(host_port):
        indicators.append("percent_encoded_authority")

    # Decode authority repeatedly if enabled
    decode_passes = settings.max_decode_iterations if decode_repeatedly else 1
    decoded_host_port, host_passes = _iterative_unquote(host_port, decode_passes)
    if host_passes > 1:
        indicators.append("double_percent_encoding_in_authority")
    if decoded_host_port != host_port:
        if _CONTROL_CHAR_RE.search(decoded_host_port):
            indicators.append("encoded_control_characters_in_authority")
            return ParsedURLAnalysis(
                raw_url=raw_url,
                canonicalized_url="",
                scheme=scheme_candidate,
                is_malformed=True,
                malformed_reason="Decoded URL authority contains control characters",
                encoding_bypass_detected=True,
                bypass_indicators=indicators,
            )
        if any(ch in decoded_host_port for ch in ("@", "/", "\\", "#", "?")):
            indicators.append("encoded_delimiter_parser_bypass")

    # Also check path/query for double-encoding or null-byte / CRLF injection
    decoded_path, path_passes = _iterative_unquote(path, decode_passes)
    decoded_query, query_passes = _iterative_unquote(query, decode_passes)
    if path_passes > 1 or query_passes > 1 or "%25" in raw_url.lower():
        indicators.append("double_percent_encoding_detected")
    if _CONTROL_CHAR_RE.search(decoded_path) or _CONTROL_CHAR_RE.search(decoded_query):
        indicators.append("encoded_control_characters_in_path_or_query")

    # Extract host & port from decoded_host_port cleanly
    working_hp = decoded_host_port.strip()
    if any(ch in working_hp for ch in ("@", "/", "\\", "#")) and "[" not in working_hp:
        # Handle encoded '@' / '/' inside authority after decoding
        if "@" in working_hp:
            working_hp = working_hp.rsplit("@", 1)[1]
        for delim in ("/", "\\", "#", "?"):
            if delim in working_hp:
                working_hp = working_hp.split(delim, 1)[0]

    raw_host = ""
    port: Optional[int] = None
    zone_id_detected = False

    if working_hp.startswith("["):
        end_bracket = working_hp.find("]")
        if end_bracket == -1:
            return ParsedURLAnalysis(
                raw_url=raw_url,
                canonicalized_url="",
                scheme=scheme_candidate,
                is_malformed=True,
                malformed_reason="Unclosed IPv6 bracket '[' in URL authority",
                encoding_bypass_detected=bool(indicators),
                bypass_indicators=indicators,
            )
        raw_host = working_hp[1:end_bracket]
        remainder = working_hp[end_bracket + 1 :]
        if remainder:
            if not remainder.startswith(":"):
                return ParsedURLAnalysis(
                    raw_url=raw_url,
                    canonicalized_url="",
                    scheme=scheme_candidate,
                    is_malformed=True,
                    malformed_reason=f"Unexpected characters after IPv6 literal: '{remainder}'",
                    encoding_bypass_detected=bool(indicators),
                    bypass_indicators=indicators,
                )
            port_str = remainder[1:]
            if not port_str.isdigit() or not (1 <= int(port_str) <= 65535):
                return ParsedURLAnalysis(
                    raw_url=raw_url,
                    canonicalized_url="",
                    scheme=scheme_candidate,
                    is_malformed=True,
                    malformed_reason=f"Invalid port '{port_str}'",
                    encoding_bypass_detected=bool(indicators),
                    bypass_indicators=indicators,
                )
            port = int(port_str)
    else:
        if "]" in working_hp:
            return ParsedURLAnalysis(
                raw_url=raw_url,
                canonicalized_url="",
                scheme=scheme_candidate,
                is_malformed=True,
                malformed_reason="Unmatched ']' bracket in URL authority",
                encoding_bypass_detected=bool(indicators),
                bypass_indicators=indicators,
            )
        if ":" in working_hp:
            if working_hp.count(":") > 1:
                return ParsedURLAnalysis(
                    raw_url=raw_url,
                    canonicalized_url="",
                    scheme=scheme_candidate,
                    is_malformed=True,
                    malformed_reason="Unbracketed IPv6 or multiple colons in URL authority",
                    encoding_bypass_detected=bool(indicators),
                    bypass_indicators=indicators,
                )
            raw_host, port_str = working_hp.split(":", 1)
            if port_str:
                if not port_str.isdigit() or not (1 <= int(port_str) <= 65535):
                    return ParsedURLAnalysis(
                        raw_url=raw_url,
                        canonicalized_url="",
                        scheme=scheme_candidate,
                        is_malformed=True,
                        malformed_reason=f"Invalid port '{port_str}'",
                        encoding_bypass_detected=bool(indicators),
                        bypass_indicators=indicators,
                    )
                port = int(port_str)
        else:
            raw_host = working_hp

    # For non-HTTP schemes like file:///etc/passwd, empty host is expected and scheme check handles it;
    # for HTTP/HTTPS/WS/FTP schemes, an empty host is malformed.
    if not raw_host:
        if scheme_candidate in ("http", "https", "ftp", "ws", "wss", "gopher", "dict"):
            return ParsedURLAnalysis(
                raw_url=raw_url,
                canonicalized_url="",
                scheme=scheme_candidate,
                is_malformed=True,
                malformed_reason=f"URL with scheme '{scheme_candidate}' has an empty host",
                encoding_bypass_detected=bool(indicators),
                bypass_indicators=indicators,
            )
        canonical_no_host = f"{scheme_candidate}://{path}"
        return ParsedURLAnalysis(
            raw_url=raw_url,
            canonicalized_url=canonical_no_host,
            scheme=scheme_candidate,
            path=decoded_path,
            query=decoded_query,
            is_valid=True,
            is_malformed=False,
            encoding_bypass_detected=bool(indicators),
            bypass_indicators=indicators,
        )

    # Unicode NFKC normalization check (catches fullwidth digits/dots like １２７．０．０．１)
    nfkc_host = unicodedata.normalize("NFKC", raw_host)
    if nfkc_host != raw_host:
        indicators.append("unicode_nfkc_normalization_changed_host")

    # Handle IPv6 zone IDs (e.g., fe80::1%eth0 or fe80::1%25eth0)
    host_for_ip = nfkc_host
    if "%" in host_for_ip:
        zone_id_detected = True
        indicators.append("ipv6_zone_id_present")
        host_for_ip = host_for_ip.split("%", 1)[0]

    ip_classification: Optional[IPClassification] = None
    rep_type: Optional[str] = None
    canonical_host = nfkc_host.lower()

    # 1. Try IPv6 literal if brackets were used or ':' in host_for_ip
    if ":" in host_for_ip or working_hp.startswith("["):
        try:
            ip6_obj = ipaddress.IPv6Address(host_for_ip)
            ip_classification = classify_ip(ip6_obj)
            rep_type = "ipv6_literal"
            canonical_host = f"[{ip_classification.ip_str}]"
        except ValueError as exc:
            return ParsedURLAnalysis(
                raw_url=raw_url,
                canonicalized_url="",
                scheme=scheme_candidate,
                raw_host=raw_host,
                is_malformed=True,
                malformed_reason=f"Invalid IPv6 literal '{raw_host}': {exc}",
                encoding_bypass_detected=bool(indicators),
                bypass_indicators=indicators,
                zone_id_detected=zone_id_detected,
            )
    else:
        # 2. Check standard or alternative IPv4 (decimal int, hex, octal, shorthand)
        alt_ip, alt_rep, alt_err = parse_alternative_ipv4(host_for_ip)
        if alt_err is not None:
            indicators.append("malformed_alternative_ipv4")
            return ParsedURLAnalysis(
                raw_url=raw_url,
                canonicalized_url="",
                scheme=scheme_candidate,
                raw_host=raw_host,
                is_malformed=True,
                malformed_reason=alt_err,
                encoding_bypass_detected=True,
                bypass_indicators=indicators,
                ip_representation_type=alt_rep,
            )
        if alt_ip is not None:
            ip_classification = classify_ip(alt_ip)
            rep_type = alt_rep
            canonical_host = ip_classification.ip_str
            if alt_rep != "standard_ipv4":
                indicators.append(f"alternative_ip_representation:{alt_rep}")
        else:
            # 3. Domain hostname (validate ASCII/IDNA syntactically without DNS)
            hostname_to_check = nfkc_host.rstrip(".")
            if nfkc_host.endswith(".") and not nfkc_host.endswith(".."):
                # Trailing FQDN dot on localhost. or metadata.google.internal.
                indicators.append("trailing_dot_fqdn")
            if not hostname_to_check or ".." in hostname_to_check or hostname_to_check.startswith("."):
                return ParsedURLAnalysis(
                    raw_url=raw_url,
                    canonicalized_url="",
                    scheme=scheme_candidate,
                    raw_host=raw_host,
                    is_malformed=True,
                    malformed_reason=f"Malformed hostname '{raw_host}'",
                    encoding_bypass_detected=bool(indicators),
                    bypass_indicators=indicators,
                )
            try:
                ascii_host = hostname_to_check.encode("idna").decode("ascii").lower()
            except UnicodeError as exc:
                indicators.append("invalid_idna_hostname")
                return ParsedURLAnalysis(
                    raw_url=raw_url,
                    canonicalized_url="",
                    scheme=scheme_candidate,
                    raw_host=raw_host,
                    is_malformed=True,
                    malformed_reason=f"Invalid internationalized hostname '{raw_host}': {exc}",
                    encoding_bypass_detected=True,
                    bypass_indicators=indicators,
                )
            if ascii_host != hostname_to_check.lower():
                indicators.append("idna_punycode_conversion")
            canonical_host = ascii_host

    hostname_class = None
    hostname_restricted = False
    hostname_reason = ""
    if ip_classification is None:
        hostname_class, hostname_restricted, hostname_reason = classify_hostname(canonical_host)

    port_suffix = f":{port}" if port is not None else ""
    canonical_path = decoded_path if decoded_path else "/"
    query_suffix = f"?{decoded_query}" if decoded_query else ""
    canonicalized_url = f"{scheme_candidate}://{canonical_host}{port_suffix}{canonical_path}{query_suffix}"

    return ParsedURLAnalysis(
        raw_url=raw_url,
        canonicalized_url=canonicalized_url,
        scheme=scheme_candidate,
        raw_host=raw_host,
        canonical_host=canonical_host,
        port=port,
        path=decoded_path,
        query=decoded_query,
        is_valid=True,
        is_malformed=False,
        encoding_bypass_detected=bool(indicators),
        bypass_indicators=indicators,
        ip_representation_type=rep_type,
        ip_classification=ip_classification,
        hostname_class=hostname_class,
        hostname_restricted=hostname_restricted,
        hostname_reason=hostname_reason,
        zone_id_detected=zone_id_detected,
    )
