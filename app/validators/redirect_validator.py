"""Simulated redirect chain parser (never follows HTTP redirects)."""

import json
from typing import Union
from urllib.parse import urljoin


def parse_redirect_chain(redirect_chain: Union[str, list[str]]) -> list[str]:
    """Parse simulated redirect Location targets from a JSON array string or list."""
    if isinstance(redirect_chain, list):
        return [str(hop) for hop in redirect_chain]

    if isinstance(redirect_chain, str):
        raw = redirect_chain.strip()
        try:
            parsed = json.loads(raw)
        except json.JSONDecodeError as exc:
            raise ValueError(f"redirect_chain is not valid JSON: {exc}") from exc
        if not isinstance(parsed, list):
            raise ValueError("redirect_chain must decode to a JSON array of URL strings")
        return [str(hop) for hop in parsed]

    raise ValueError("redirect_chain must be a JSON array string or list of URL strings")


def resolve_simulated_hop(previous_url: str, hop_location: str) -> str:
    """
    Resolve relative Location headers purely syntactically against the previous URL.

    Protocol-relative ('//host') and explicit-scheme URLs are preserved for strict validation.
    """
    stripped = hop_location.strip()
    if not stripped:
        return ""
    if "://" in stripped or stripped.startswith("//"):
        return stripped
    # Reject bare scheme like file:/etc/passwd before urljoin
    if ":" in stripped.split("/", 1)[0]:
        return stripped
    return urljoin(previous_url, stripped)
