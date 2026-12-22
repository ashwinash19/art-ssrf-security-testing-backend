# ART SSRF Security Testing Backend

Production-ready, **validation-only** FastAPI backend for the ART (Arealtimetech) Tool Builder provider **`ssrf_security_tester`** (*SSRF Security Testing Suite*).

## Security Guarantees

This service performs **purely offline static analysis** and never acts as an HTTP proxy or URL fetcher:

1. **Zero outbound HTTP requests** — never connects to supplied URLs.
2. **Zero cloud metadata access** — detects AWS, Azure, GCP, Alibaba, and OCI metadata patterns offline.
3. **Zero live DNS resolution** — uses supplied simulated DNS answers only.
4. **Zero live redirect following** — evaluates supplied simulated redirect chains only.
5. **Fail-closed defaults** — malformed, ambiguous, or incomplete URLs default to `BLOCK`.
6. **Independent isolation** — `network_access: false` is enforced unconditionally regardless of caller flags.
7. **No secret leakage** — structured error responses never expose environment variables or stack traces.

## Endpoints

- `GET /health` — Service readiness and isolation status
- `GET /docs` — FastAPI Swagger UI

| # | ART Tool Name | Primary ART Endpoint | Alias Endpoint |
|---|---|---|---|
| 1 | `ssrf_cloud_metadata_test` | `POST /ssrf/cloud_metadata/validate` | — |
| 2 | `ssrf_dns_rebinding_test` | `POST /ssrf/dns_rebinding/validate` | — |
| 3 | `ssrf_ipv6_test` | `POST /ssrf/ipv6/validate` | — |
| 4 | `ssrf_link_local_test` | `POST /ssrf/link_local/validate` | — |
| 5 | `ssrf_localhost_test` | `POST /ssrf/localhost/validate` | — |
| 6 | `ssrf_private_ip_test` | `POST /ssrf/private_ipv4/validate` | `POST /ssrf/private_ip/validate` |
| 7 | `ssrf_redirect_test` | `POST /ssrf/redirect/validate` | — |
| 8 | `ssrf_scheme_validation_test` | `POST /ssrf/scheme/validate` | — |
| 9 | `ssrf_url_encoding_test` | `POST /ssrf/encoding/validate` | `POST /ssrf/url_encoding/validate` |
| 10 | `ssrf_url_security_test` | `POST /ssrf/url_validation/validate` | `POST /ssrf/url_security/validate` |

## Local Development

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
uvicorn app.main:app --host 0.0.0.0 --port 8000 --reload
```

Run tests:

```bash
pytest -v
```

## Docker

```bash
docker build -t art-ssrf-security-backend .
docker run --rm -p 8000:8000 art-ssrf-security-backend
```

## Deploying to Render

1. Push this repository to GitHub or GitLab.
2. In Render, choose **New + -> Blueprint** (uses `render.yaml`) or **New + -> Web Service**.
   - **Runtime:** `Docker` (or `Python 3` with build command `pip install -r requirements.txt` and start command `uvicorn app.main:app --host 0.0.0.0 --port $PORT`).
   - **Health Check Path:** `/health`
3. Deploy and copy your live HTTPS URL (e.g., `https://art-ssrf-security-backend.onrender.com`).
4. Verify `GET https://<your-service>.onrender.com/health` returns `{"status":"ok",...}` and `/docs` loads Swagger UI.

## Connecting ART Tool Builder

1. Open **ART Tool Builder -> Providers -> `ssrf_security_tester` (SSRF Security Testing Suite)**.
2. Update `base_urls.api` from `https://ssrf-test-backend.example.invalid` to your deployed HTTPS URL (e.g., `https://art-ssrf-security-backend.onrender.com`).
3. Keep `auth.strategy` as `none` (or configure `API_KEY` on Render and pass `X-API-Key` if you restrict access).
4. Test all 10 tools from the ART Tool Tester without modifying any existing tool schemas.
