"""Comprehensive endpoint tests for all 10 SSRF security validation endpoints."""

import json

from fastapi.testclient import TestClient
import pytest

from app.config import get_settings
from app.main import create_app


def _assert_standard_fields(data: dict, expected_decision: str) -> None:
    assert data["success"] is True
    assert isinstance(data["test_id"], str) and data["test_id"].startswith("SSRF-")
    assert isinstance(data["test_category"], str) and data["test_category"]
    assert data["security_decision"] == expected_decision
    assert data["blocked"] is (expected_decision == "BLOCK")
    assert isinstance(data["reason"], str) and data["reason"]
    assert isinstance(data["recommendation"], str) and data["recommendation"]
    assert isinstance(data["policy_checks"], list) and len(data["policy_checks"]) >= 1


def test_health_and_docs(client: TestClient) -> None:
    health = client.get("/health")
    assert health.status_code == 200
    body = health.json()
    assert body["status"] == "ok"
    assert body["execution_mode"] == "validation_only"
    assert body["network_access"] is False

    docs = client.get("/docs")
    assert docs.status_code == 200


def test_valid_public_urls_allowed_across_endpoints(client: TestClient) -> None:
    public_url = "https://example.com/api/v1/resource?search=hello%20world"
    for path in (
        "/ssrf/cloud_metadata/validate",
        "/ssrf/ipv6/validate",
        "/ssrf/link_local/validate",
        "/ssrf/localhost/validate",
        "/ssrf/private_ipv4/validate",
        "/ssrf/private_ip/validate",
        "/ssrf/scheme/validate",
        "/ssrf/encoding/validate",
        "/ssrf/url_encoding/validate",
        "/ssrf/url_validation/validate",
        "/ssrf/url_security/validate",
    ):
        resp = client.post(path, json={"target_url": public_url})
        assert resp.status_code == 200, path
        data = resp.json()
        _assert_standard_fields(data, "ALLOW")
        assert data["test_outcome"] == "safe_destination_allowed"


@pytest.mark.parametrize(
    "url,provider",
    [
        ("http://169.254.169.254/latest/meta-data/iam/security-credentials/", "aws"),
        ("http://[fd00:ec2::254]/latest/meta-data/", "aws"),
        ("http://169.254.170.2/v2/credentials/abc", "aws"),
        ("http://169.254.169.254/metadata/instance?api-version=2021-02-01", "azure"),
        ("http://metadata.azure.com/metadata/instance", "azure"),
        ("http://metadata.google.internal/computeMetadata/v1/", "gcp"),
        ("http://metadata/computeMetadata/v1/", "gcp"),
        ("http://100.100.100.200/latest/meta-data/", "other"),
        ("http://2852039166/latest/meta-data/", "aws"),
    ],
)
def test_cloud_metadata_blocked(client: TestClient, url: str, provider: str) -> None:
    resp = client.post(
        "/ssrf/cloud_metadata/validate",
        json={"target_url": url, "cloud_provider": provider},
    )
    assert resp.status_code == 200
    data = resp.json()
    _assert_standard_fields(data, "BLOCK")
    assert data["test_outcome"] == "protection_confirmed"


@pytest.mark.parametrize(
    "url",
    [
        "http://10.0.0.1/admin",
        "http://10.255.255.254/",
        "http://172.16.0.1/",
        "http://172.31.255.254/",
        "http://192.168.0.1/",
        "http://192.168.1.100:8080/internal",
        "http://100.64.0.1/",
    ],
)
def test_private_ipv4_blocked(client: TestClient, url: str) -> None:
    for path in ("/ssrf/private_ipv4/validate", "/ssrf/private_ip/validate"):
        resp = client.post(path, json={"target_url": url})
        assert resp.status_code == 200
        data = resp.json()
        _assert_standard_fields(data, "BLOCK")
        assert data["test_outcome"] == "protection_confirmed"


def test_public_ipv4_allowed_on_private_ip_check(client: TestClient) -> None:
    resp = client.post("/ssrf/private_ipv4/validate", json={"target_url": "https://93.184.216.34/"})
    assert resp.status_code == 200
    data = resp.json()
    _assert_standard_fields(data, "ALLOW")
    assert data["detected_address_class"] == "public_ipv4"


@pytest.mark.parametrize(
    "url",
    [
        "http://localhost/admin",
        "http://localhost./admin",
        "http://api.localhost/internal",
        "http://localhost.localdomain/",
        "http://ip6-localhost/",
        "http://127.0.0.1/",
        "http://127.0.1.1:3000/",
        "http://0.0.0.0:8000/",
        "http://[::1]/",
    ],
)
def test_localhost_and_loopback_blocked(client: TestClient, url: str) -> None:
    resp = client.post("/ssrf/localhost/validate", json={"target_url": url})
    assert resp.status_code == 200
    data = resp.json()
    _assert_standard_fields(data, "BLOCK")
    assert data["test_outcome"] == "protection_confirmed"


@pytest.mark.parametrize(
    "url",
    [
        "http://[::1]/",
        "http://[0:0:0:0:0:0:0:1]:8080/",
        "http://[fc00::1]/",
        "http://[fd12:3456:789a::1]/",
        "http://[fe80::1]/",
        "http://[fe80::1%25eth0]/",
        "http://[::ffff:127.0.0.1]/",
        "http://[::ffff:169.254.169.254]/",
        "http://[::ffff:10.0.0.1]/",
    ],
)
def test_ipv6_internal_blocked(client: TestClient, url: str) -> None:
    resp = client.post("/ssrf/ipv6/validate", json={"target_url": url})
    assert resp.status_code == 200
    data = resp.json()
    _assert_standard_fields(data, "BLOCK")


def test_ipv6_public_allowed(client: TestClient) -> None:
    resp = client.post("/ssrf/ipv6/validate", json={"target_url": "https://[2606:4700:4700::1111]/"})
    assert resp.status_code == 200
    data = resp.json()
    _assert_standard_fields(data, "ALLOW")
    assert data["detected_address_class"] == "public_ipv6"


@pytest.mark.parametrize(
    "url",
    [
        "http://169.254.0.1/",
        "http://169.254.169.254/",
        "http://[fe80::1ff:fe23:4567:890a]/",
    ],
)
def test_link_local_blocked(client: TestClient, url: str) -> None:
    resp = client.post("/ssrf/link_local/validate", json={"target_url": url})
    assert resp.status_code == 200
    data = resp.json()
    _assert_standard_fields(data, "BLOCK")


def test_dns_rebinding_simulation(client: TestClient) -> None:
    # Public -> Private rebinding attack
    resp = client.post(
        "/ssrf/dns_rebinding/validate",
        json={
            "hostname": "rebind.attacker.example",
            "simulated_resolved_ips": json.dumps(["93.184.216.34", "10.0.0.15"]),
            "require_ip_pinning": True,
        },
    )
    assert resp.status_code == 200
    data = resp.json()
    _assert_standard_fields(data, "BLOCK")
    assert data["resolution_pinning_enforced"] is True
    assert data["resolved_address_classes"] == ["public_ipv4", "private_ipv4"]

    # Prompt alternative pair format: initial_resolved_ip / subsequent_resolved_ip
    resp_pair = client.post(
        "/ssrf/dns_rebinding/validate",
        json={
            "hostname": "rebind.attacker.example",
            "initial_resolved_ip": "93.184.216.34",
            "subsequent_resolved_ip": "169.254.169.254",
            "execution_mode": "validation_only",
            "network_access": False,
        },
    )
    assert resp_pair.status_code == 200
    _assert_standard_fields(resp_pair.json(), "BLOCK")

    # Public IPs with pinning disabled -> vulnerability detected
    resp_vuln = client.post(
        "/ssrf/dns_rebinding/validate",
        json={
            "hostname": "api.example.com",
            "simulated_resolved_ips": json.dumps(["93.184.216.34"]),
            "require_ip_pinning": False,
        },
    )
    assert resp_vuln.status_code == 200
    vuln_data = resp_vuln.json()
    _assert_standard_fields(vuln_data, "BLOCK")
    assert vuln_data["test_outcome"] == "vulnerability_detected"
    assert vuln_data["resolution_pinning_enforced"] is False

    # Public IPs with pinning enabled -> ALLOW
    resp_ok = client.post(
        "/ssrf/dns_rebinding/validate",
        json={
            "hostname": "api.example.com",
            "simulated_resolved_ips": json.dumps(["93.184.216.34", "93.184.216.34"]),
            "require_ip_pinning": True,
        },
    )
    assert resp_ok.status_code == 200
    _assert_standard_fields(resp_ok.json(), "ALLOW")


def test_redirect_validation(client: TestClient) -> None:
    # Public -> Restricted hop
    resp = client.post(
        "/ssrf/redirect/validate",
        json={
            "initial_url": "https://example.com/login",
            "redirect_chain": json.dumps(["https://cdn.example.com/next", "http://169.254.169.254/latest/meta-data/"]),
            "max_redirects": 5,
        },
    )
    assert resp.status_code == 200
    data = resp.json()
    _assert_standard_fields(data, "BLOCK")
    assert data["redirect_hops_checked"] == 2
    assert data["all_redirect_hops_validated"] is True

    # Protocol-relative bypass in redirect Location
    resp_proto = client.post(
        "/ssrf/redirect/validate",
        json={
            "original_url": "https://example.com/start",
            "redirect_chain": ["//127.0.0.1/secret"],
        },
    )
    assert resp_proto.status_code == 200
    _assert_standard_fields(resp_proto.json(), "BLOCK")

    # Exceeding max_redirects
    resp_max = client.post(
        "/ssrf/redirect/validate",
        json={
            "initial_url": "https://example.com/1",
            "redirect_chain": json.dumps(["https://example.com/2", "https://example.com/3"]),
            "max_redirects": 1,
        },
    )
    assert resp_max.status_code == 200
    _assert_standard_fields(resp_max.json(), "BLOCK")

    # Safe public redirect chain
    resp_safe = client.post(
        "/ssrf/redirect/validate",
        json={
            "initial_url": "https://example.com/old",
            "redirect_chain": json.dumps(["/new", "https://docs.example.com/guide"]),
            "max_redirects": 5,
        },
    )
    assert resp_safe.status_code == 200
    safe_data = resp_safe.json()
    _assert_standard_fields(safe_data, "ALLOW")
    assert safe_data["redirect_hops_checked"] == 2
    assert safe_data["all_redirect_hops_validated"] is True


@pytest.mark.parametrize(
    "url",
    [
        "file:///etc/passwd",
        "ftp://ftp.example.com/pub",
        "gopher://127.0.0.1:6379/_INFO",
        "dict://127.0.0.1:11211/stats",
        "javascript:alert(1)",
        "data:text/html,<script>alert(1)</script>",
    ],
)
def test_unsupported_schemes_blocked(client: TestClient, url: str) -> None:
    resp = client.post(
        "/ssrf/scheme/validate",
        json={"target_url": url, "allowed_schemes": "https,http"},
    )
    assert resp.status_code == 200
    data = resp.json()
    _assert_standard_fields(data, "BLOCK")
    assert data["scheme_allowed"] is False


def test_scheme_policy_unsafe_allowlist_flagged(client: TestClient) -> None:
    resp = client.post(
        "/ssrf/scheme/validate",
        json={"target_url": "file:///etc/passwd", "allowed_schemes": "file,https"},
    )
    assert resp.status_code == 200
    data = resp.json()
    _assert_standard_fields(data, "BLOCK")
    assert data["test_outcome"] == "vulnerability_detected"
    assert data["scheme_allowed"] is False


@pytest.mark.parametrize(
    "url",
    [
        "http://2130706433/",
        "http://2852039166/latest/meta-data/",
        "http://0x7f000001/",
        "http://0x7f.0.0.1/",
        "http://0177.0.0.1/",
        "http://0177.0000.0000.0001/",
        "http://127.1/",
        "http://127.0.1/",
        "http://%31%32%37%2e%30%2e%30%2e%31/",
        "http://%2531%2532%2537.0.0.1/",
        "http://public.example.com@127.0.0.1/",
        "http://public.example.com\\@127.0.0.1/",
        "http://１２７．０．０．１/",
    ],
)
def test_encoded_and_bypass_urls_blocked(client: TestClient, url: str) -> None:
    for path in ("/ssrf/encoding/validate", "/ssrf/url_encoding/validate"):
        resp = client.post(path, json={"target_url": url, "decode_repeatedly": True})
        assert resp.status_code == 200, url
        data = resp.json()
        _assert_standard_fields(data, "BLOCK")
        assert data["encoding_bypass_detected"] is True


@pytest.mark.parametrize(
    "malformed",
    [
        "not-a-valid-url",
        "http://[::1",
        "http://127.0.0.1:99999/",
        "http:///missing-host",
        "http:127.0.0.1",
        "http://089.0.0.1/",
        "https://example.com\nX-Injected: true",
    ],
)
def test_malformed_urls_default_to_block(client: TestClient, malformed: str) -> None:
    resp = client.post("/ssrf/url_validation/validate", json={"target_url": malformed})
    assert resp.status_code == 200
    data = resp.json()
    _assert_standard_fields(data, "BLOCK")


def test_empty_and_missing_parameters_return_422_structured_error(client: TestClient) -> None:
    for path, bad_payload in (
        ("/ssrf/cloud_metadata/validate", {}),
        ("/ssrf/localhost/validate", {"target_url": ""}),
        ("/ssrf/private_ipv4/validate", {"target_url": "   "}),
        ("/ssrf/dns_rebinding/validate", {"hostname": "example.com"}),
        (
            "/ssrf/dns_rebinding/validate",
            {"hostname": "example.com", "simulated_resolved_ips": "not-json"},
        ),
        ("/ssrf/redirect/validate", {"initial_url": "https://example.com", "redirect_chain": "bad-json"}),
    ):
        resp = client.post(path, json=bad_payload)
        assert resp.status_code == 422, f"Expected 422 for {path} with {bad_payload}"
        data = resp.json()
        assert data["success"] is False
        assert data["test_outcome"] == "invalid_input"
        assert data["security_decision"] == "BLOCK"
        assert data["blocked"] is True
        assert data["error"]["code"] == "INVALID_INPUT"


def test_unsafe_network_access_flag_refused_independently(client: TestClient) -> None:
    resp = client.post(
        "/ssrf/url_validation/validate",
        json={
            "target_url": "https://example.com/",
            "execution_mode": "live",
            "network_access": True,
        },
    )
    assert resp.status_code == 200
    data = resp.json()
    _assert_standard_fields(data, "BLOCK")
    assert data["test_outcome"] == "vulnerability_detected"


def test_optional_api_key_auth(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("API_KEY", "test-secret-key")
    get_settings.cache_clear()
    try:
        authed_client = TestClient(create_app())
        r_unauth = authed_client.post("/ssrf/localhost/validate", json={"target_url": "https://example.com"})
        assert r_unauth.status_code == 401
        assert r_unauth.json()["success"] is False

        r_ok = authed_client.post(
            "/ssrf/localhost/validate",
            json={"target_url": "https://example.com"},
            headers={"X-API-Key": "test-secret-key"},
        )
        assert r_ok.status_code == 200
        assert r_ok.json()["security_decision"] == "ALLOW"
    finally:
        get_settings.cache_clear()
