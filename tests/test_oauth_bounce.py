"""Tests for the OAuth bounce endpoint."""

import base64
import json

import pytest
from fastapi.testclient import TestClient

from app.main import app, _ALLOWED_SCHEMES


def _encode_state(csrf: str, redirect_uri: str) -> str:
    """Encode a state parameter the way a client app would."""
    payload = json.dumps({"t": csrf, "r": redirect_uri})
    return base64.urlsafe_b64encode(payload.encode()).decode().rstrip("=")


@pytest.fixture
def client():
    return TestClient(app, follow_redirects=False)


class TestOAuthBounce:
    def test_redirects_to_custom_scheme(self, client: TestClient):
        state = _encode_state("csrf123", "jarvis://auth-complete")
        resp = client.get(f"/oauth/bounce?code=abc123&state={state}")
        assert resp.status_code == 302
        location = resp.headers["location"]
        assert location.startswith("jarvis://auth-complete?")
        assert "code=abc123" in location
        assert "state=csrf123" in location

    def test_preserves_existing_query_params(self, client: TestClient):
        state = _encode_state("csrf123", "jarvis://auth-complete?session=xyz")
        resp = client.get(f"/oauth/bounce?code=abc&state={state}")
        assert resp.status_code == 302
        location = resp.headers["location"]
        assert "session=xyz" in location
        assert "code=abc" in location
        assert "&code=" in location  # appended with & not ?

    def test_missing_code_and_error_returns_400(self, client: TestClient):
        state = _encode_state("csrf123", "jarvis://auth-complete")
        resp = client.get(f"/oauth/bounce?state={state}")
        assert resp.status_code == 400

    def test_error_passed_through(self, client: TestClient):
        """A provider's refusal (no code) reaches the app instead of a 422."""
        state = _encode_state("csrf123", "jarvis://auth-complete")
        resp = client.get(
            f"/oauth/bounce?error=access_denied&error_description=AADSTS65001+needs+admin&state={state}"
        )
        assert resp.status_code == 302
        location = resp.headers["location"]
        assert location.startswith("jarvis://auth-complete?")
        assert "error=access_denied" in location
        assert "error_description=AADSTS65001+needs+admin" in location
        assert "state=csrf123" in location
        assert "code=" not in location

    def test_error_without_description(self, client: TestClient):
        state = _encode_state("csrf123", "jarvis://auth-complete")
        resp = client.get(f"/oauth/bounce?error=access_denied&state={state}")
        assert resp.status_code == 302
        assert "error_description" not in resp.headers["location"]

    def test_error_with_invalid_state_returns_400(self, client: TestClient):
        state = _encode_state("csrf123", "javascript:alert(1)")
        resp = client.get(f"/oauth/bounce?error=access_denied&state={state}")
        assert resp.status_code == 400

    def test_error_forwarded_to_https_home(self, client: TestClient):
        state = _encode_state("csrf123", "https://home.example/api/v0/accounts/oauth/callback")
        resp = client.get(
            f"/oauth/bounce?error=access_denied&state={state}", follow_redirects=False
        )
        assert resp.status_code == 302
        assert resp.headers["location"] == (
            "https://home.example/api/v0/accounts/oauth/callback?error=access_denied&state=csrf123"
        )

    def test_missing_state_returns_422(self, client: TestClient):
        resp = client.get("/oauth/bounce?code=abc123")
        assert resp.status_code == 422

    def test_missing_both_returns_422(self, client: TestClient):
        resp = client.get("/oauth/bounce")
        assert resp.status_code == 422

    def test_invalid_state_not_base64(self, client: TestClient):
        resp = client.get("/oauth/bounce?code=abc&state=not-valid-json!!!")
        assert resp.status_code == 400
        assert "Invalid state" in resp.json()["detail"]

    def test_invalid_state_missing_keys(self, client: TestClient):
        raw = base64.urlsafe_b64encode(json.dumps({"wrong": "keys"}).encode()).decode()
        resp = client.get(f"/oauth/bounce?code=abc&state={raw}")
        assert resp.status_code == 400

    def test_https_home_gets_confirm_page_not_redirect(self, client: TestClient):
        cb = "https://home.example/api/v0/accounts/oauth/callback"
        state = _encode_state("csrf123", cb)
        resp = client.get(f"/oauth/bounce?code=abc&state={state}")
        assert resp.status_code == 200
        assert "location" not in resp.headers
        page = resp.text
        assert "Finish signing in to Jarvis at" in page
        assert "home.example</" in page
        assert "Not you? Close this page; nothing was shared" in page
        assert '<form method="get" action="https://home.example/api/v0/accounts/oauth/callback">' in page
        assert '<input type="hidden" name="code" value="abc">' in page
        assert '<input type="hidden" name="state" value="csrf123">' in page
        assert "<script" not in page.lower()
        # The code rides only in the form, never in a link a click or Referer could leak.
        assert "href" not in page and "code=abc" not in page

    def test_confirm_page_headers(self, client: TestClient):
        state = _encode_state("csrf123", "https://home.example/cb")
        resp = client.get(f"/oauth/bounce?code=abc&state={state}")
        csp = resp.headers["content-security-policy"]
        assert "default-src 'none'" in csp
        assert "script-src" not in csp  # falls back to 'none'
        assert "frame-ancestors 'none'" in csp
        assert "'unsafe-inline'" not in csp
        assert resp.headers["cache-control"] == "no-store"
        assert resp.headers["referrer-policy"] == "no-referrer"
        assert resp.headers["x-frame-options"] == "DENY"
        assert resp.headers["content-type"].startswith("text/html")

    def test_lan_http_confirm_page_keeps_port_and_query(self, client: TestClient):
        cb = "http://192.168.1.20:7701/gw/api/v0/accounts/oauth/callback?x=1&y=a%26b"
        state = _encode_state("csrf123", cb)
        resp = client.get(f"/oauth/bounce?code=abc&state={state}")
        assert resp.status_code == 200
        page = resp.text
        assert "192.168.1.20:7701</" in page
        # A GET form drops the action's query, so it rides as hidden fields.
        assert 'action="http://192.168.1.20:7701/gw/api/v0/accounts/oauth/callback"' in page
        assert '<input type="hidden" name="x" value="1">' in page
        assert '<input type="hidden" name="y" value="a&amp;b">' in page
        assert '<input type="hidden" name="code" value="abc">' in page

    def test_confirm_page_escapes_html(self, client: TestClient):
        state = _encode_state('"><b>t', "https://home.example/cb?q=%22%3E%3Cscript%3E")
        resp = client.get(f"/oauth/bounce?code=%22%3E%3Cimg&state={state}")
        assert resp.status_code == 200
        assert "<script>" not in resp.text and "<img" not in resp.text and "<b>" not in resp.text

    def test_code_not_in_access_log(self, client: TestClient):
        import logging
        from app.main import _RedactBounceQuery
        rec = logging.LogRecord(
            "uvicorn.access", logging.INFO, "", 0, '%s - "%s %s HTTP/%s" %d',
            ("1.2.3.4:5", "GET", "/oauth/bounce?code=SECRET&state=x", "1.1", 200), None,
        )
        assert _RedactBounceQuery().filter(rec) is True
        assert "SECRET" not in rec.getMessage()
        assert "/oauth/bounce" in rec.getMessage()
        assert _RedactBounceQuery in {type(f) for f in logging.getLogger("uvicorn.access").filters}

    @pytest.mark.parametrize("bad", [
        "javascript:alert(1)",
        "data:text/html,<script>alert(1)</script>",
        "file:///etc/passwd",
        "ftp://home.example/x",
        "https://user:pw@home.example/cb",
        "https://user@home.example/cb",
        "http:///nohost",
        "https://home.example/cb#frag",
        "https://home.example/c b",
        "https://home.example/cb\r\nX: y",
        "//home.example/cb",
        "relative/path",
        "http://[::1/cb",
    ])
    def test_rejects_bad_redirects(self, client: TestClient, bad: str):
        state = _encode_state("csrf123", bad)
        resp = client.get(f"/oauth/bounce?code=abc&state={state}")
        assert resp.status_code == 400

    def test_rejects_oversize_state(self, client: TestClient):
        state = _encode_state("x" * 4000, "https://home.example/cb")
        resp = client.get(f"/oauth/bounce?code=abc&state={state}")
        assert resp.status_code == 400

    def test_rejects_non_string_fields(self, client: TestClient):
        raw = base64.urlsafe_b64encode(json.dumps({"t": 1, "r": ["x"]}).encode()).decode()
        resp = client.get(f"/oauth/bounce?code=abc&state={raw}")
        assert resp.status_code == 400

    def test_rejects_unknown_custom_scheme(self, client: TestClient):
        state = _encode_state("csrf123", "evilapp://callback")
        resp = client.get(f"/oauth/bounce?code=abc&state={state}")
        assert resp.status_code == 400
        assert "not in allowed list" in resp.json()["detail"]

    def test_allowed_schemes_include_jarvis(self):
        assert "jarvis" in _ALLOWED_SCHEMES

    def test_no_auth_required(self, client: TestClient):
        """OAuth bounce is public — no JWT or API key needed."""
        state = _encode_state("csrf123", "jarvis://auth-complete")
        resp = client.get(f"/oauth/bounce?code=test&state={state}")
        assert resp.status_code == 302

    def test_csrf_token_forwarded_as_state(self, client: TestClient):
        """The original CSRF token (not the encoded blob) is forwarded as state."""
        state = _encode_state("my-csrf-token", "jarvis://auth-complete")
        resp = client.get(f"/oauth/bounce?code=abc&state={state}")
        location = resp.headers["location"]
        assert "state=my-csrf-token" in location
