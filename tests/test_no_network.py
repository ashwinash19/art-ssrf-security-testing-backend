"""Verify that no SSRF endpoint performs DNS lookups or outbound network calls."""

import json
import socket
import urllib.request

from fastapi.testclient import TestClient
import pytest


def test_zero_outbound_network_or_dns_calls(client: TestClient, monkeypatch: pytest.MonkeyPatch) -> None:
    """Fail immediately if any socket/DNS/HTTP outbound function is invoked."""

    def _forbid(*args, **kwargs):
        raise AssertionError(f"Outbound network or DNS call attempted: args={args}, kwargs={kwargs}")

    monkeypatch.setattr(socket, "getaddrinfo", _forbid)
    monkeypatch.setattr(socket, "gethostbyname", _forbid)
    monkeypatch.setattr(socket, "gethostbyname_ex", _forbid)
    monkeypatch.setattr(socket, "getnameinfo", _forbid)
    monkeypatch.setattr(socket, "create_connection", _forbid)
    monkeypatch.setattr(urllib.request, "urlopen", _forbid)

    requests_to_verify = [
        ("/ssrf/cloud_metadata/validate", {"target_url": "http://169.254.169.254/latest/meta-data/"}),
        ("/ssrf/cloud_metadata/validate", {"target_url": "https://example.com/ok"}),
        (
            "/ssrf/dns_rebinding/validate",
            {
                "hostname": "rebind.example.com",
                "simulated_resolved_ips": json.dumps(["93.184.216.34", "127.0.0.1"]),
                "require_ip_pinning": True,
            },
        ),
        ("/ssrf/ipv6/validate", {"target_url": "http://[::1]/"}),
        ("/ssrf/link_local/validate", {"target_url": "http://169.254.10.20/"}),
        ("/ssrf/localhost/validate", {"target_url": "http://localhost:8080/"}),
        ("/ssrf/private_ipv4/validate", {"target_url": "http://10.0.0.5/"}),
        (
            "/ssrf/redirect/validate",
            {
                "initial_url": "https://example.com/start",
                "redirect_chain": json.dumps(["https://example.com/hop1", "http://127.0.0.1/admin"]),
            },
        ),
        ("/ssrf/scheme/validate", {"target_url": "https://example.com/", "allowed_schemes": "https,http"}),
        ("/ssrf/encoding/validate", {"target_url": "http://2130706433/"}),
        ("/ssrf/url_validation/validate", {"target_url": "https://example.com/public"}),
    ]

    for path, payload in requests_to_verify:
        resp = client.post(path, json=payload)
        assert resp.status_code == 200, f"Unexpected status on {path}: {resp.text}"
