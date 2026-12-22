"""Verify strict compatibility with the ART Tool Builder provider bundle schema."""

import json
from pathlib import Path

from fastapi.testclient import TestClient

ART_BUNDLE_PATH = Path("/home/ashwin/art-tool-provider-ssrf-security-suite.json")


def _sample_params_for_tool(tool_name: str) -> dict:
    samples = {
        "ssrf_url_security_test": {"target_url": "http://127.0.0.1/admin", "allow_redirects": False},
        "ssrf_localhost_test": {"target_url": "http://localhost:8080/"},
        "ssrf_private_ip_test": {"target_url": "http://192.168.1.10/"},
        "ssrf_link_local_test": {"target_url": "http://169.254.1.1/"},
        "ssrf_cloud_metadata_test": {
            "target_url": "http://169.254.169.254/latest/meta-data/",
            "cloud_provider": "aws",
        },
        "ssrf_ipv6_test": {"target_url": "http://[fd00::1]/"},
        "ssrf_url_encoding_test": {"target_url": "http://0x7f000001/", "decode_repeatedly": True},
        "ssrf_redirect_test": {
            "initial_url": "https://example.com/start",
            "redirect_chain": json.dumps(["http://169.254.169.254/latest/meta-data/"]),
            "max_redirects": 5,
        },
        "ssrf_dns_rebinding_test": {
            "hostname": "rebind.example.com",
            "simulated_resolved_ips": json.dumps(["93.184.216.34", "10.0.0.1"]),
            "require_ip_pinning": True,
        },
        "ssrf_scheme_validation_test": {
            "target_url": "file:///etc/passwd",
            "allowed_schemes": "https,http",
        },
    }
    return samples[tool_name]


def _render_body(template: dict, params: dict) -> dict:
    rendered = {}
    for key, val in template.items():
        if isinstance(val, str) and val.startswith("{params.") and val.endswith("}"):
            param_name = val[len("{params.") : -1]
            rendered[key] = params[param_name]
        else:
            rendered[key] = val
    return rendered


def test_all_10_art_tool_schemas_match_backend(client: TestClient) -> None:
    """Replay every tool step from the exported ART bundle and assert output_schema compliance."""
    if not ART_BUNDLE_PATH.exists():
        return

    bundle = json.loads(ART_BUNDLE_PATH.read_text(encoding="utf-8"))
    tools = bundle["data"]["tools"]
    assert len(tools) == 10

    for tool in tools:
        tool_name = tool["name"]
        step = tool["steps"][0]
        endpoint_path = step["url"].replace("{base.api}", "")
        body = _render_body(step["body"]["value"], _sample_params_for_tool(tool_name))

        resp = client.post(endpoint_path, json=body)
        assert resp.status_code == 200, f"ART tool {tool_name} failed on {endpoint_path}: {resp.text}"
        data = resp.json()

        expected_keys = set(step["output_schema"].keys())
        missing = expected_keys - set(data.keys())
        assert not missing, f"ART tool {tool_name} missing output_schema fields: {missing}"
        assert data["security_decision"] == "BLOCK"
        assert data["blocked"] is True
