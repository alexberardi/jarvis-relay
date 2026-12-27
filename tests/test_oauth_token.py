"""Tests for the OAuth token exchange endpoint (/oauth/token)."""

import logging
from unittest.mock import patch
from urllib.parse import parse_qs

import httpx
import jwt
import pytest
from fastapi.testclient import TestClient

from app.main import GOOGLE_TOKEN_URL, MICROSOFT_TOKEN_URL, app
from conftest import _test_settings

TOKEN_JSON = {
    "access_token": "ya29.ACCESS-SECRET",
    "expires_in": 3599,
    "refresh_token": "1//REFRESH-SECRET",
    "token_type": "Bearer",
    "id_token": "eyJ.ID-SECRET",
}

EXCHANGE = {
    "grant_type": "authorization_code",
    "code": "4/CODE-SECRET",
    "code_verifier": "VERIFIER-SECRET",
    "redirect_uri": "https://relay.example/oauth/bounce",
    "client_id": "google-test-id",
}


def _jwt_headers(household_id: str = "test-household-123") -> dict[str, str]:
    token = jwt.encode({"household_id": household_id, "exp": 9999999999}, "test-secret-key", algorithm="HS256")
    return {"Authorization": f"Bearer {token}", "X-Household-Id": household_id}


@pytest.fixture
def client():
    # POST /oauth/token needs the household JWT /v1/register mints; every test sends one.
    return TestClient(app, headers=_jwt_headers())


def _form(req: httpx.Request) -> dict[str, str]:
    return {k: v[0] for k, v in parse_qs(req.content.decode()).items()}


class TestOAuthTokenExchange:
    def test_google_exchange_forwards_secret_and_verifier(self, client, httpx_mock):
        httpx_mock.add_response(url=GOOGLE_TOKEN_URL, method="POST", json=TOKEN_JSON)
        resp = client.post("/oauth/token?provider=google", data=EXCHANGE)
        assert resp.status_code == 200
        assert resp.json() == TOKEN_JSON
        assert resp.headers["cache-control"] == "no-store"
        sent = _form(httpx_mock.get_request())
        assert sent == {
            "grant_type": "authorization_code",
            "code": "4/CODE-SECRET",
            "code_verifier": "VERIFIER-SECRET",
            "redirect_uri": "https://relay.example/oauth/bounce",
            "client_id": "google-test-id",
            "client_secret": "google-test-secret-XYZ",
        }

    def test_microsoft_uses_common_authority(self, client, httpx_mock):
        assert "/common/" in MICROSOFT_TOKEN_URL
        httpx_mock.add_response(url=MICROSOFT_TOKEN_URL, method="POST", json=TOKEN_JSON)
        resp = client.post(
            "/oauth/token?provider=microsoft",
            data={**EXCHANGE, "client_id": "ignored-client-id"},
        )
        assert resp.status_code == 200
        sent = _form(httpx_mock.get_request())
        assert sent["client_id"] == "ms-test-id"
        assert sent["client_secret"] == "ms-test-secret-ABC"

    def test_refresh_passes_through(self, client, httpx_mock):
        httpx_mock.add_response(url=GOOGLE_TOKEN_URL, method="POST", json={"access_token": "new"})
        resp = client.post(
            "/oauth/token?provider=google",
            data={"grant_type": "refresh_token", "refresh_token": "1//R", "client_id": "x"},
        )
        assert resp.status_code == 200
        assert resp.json() == {"access_token": "new"}
        sent = _form(httpx_mock.get_request())
        assert sent == {
            "grant_type": "refresh_token",
            "refresh_token": "1//R",
            "client_id": "google-test-id",
            "client_secret": "google-test-secret-XYZ",
        }

    def test_missing_code_verifier_is_400_and_provider_not_called(self, client, httpx_mock):
        data = {k: v for k, v in EXCHANGE.items() if k != "code_verifier"}
        resp = client.post("/oauth/token?provider=google", data=data)
        assert resp.status_code == 400
        assert resp.json()["error"] == "invalid_request"
        assert httpx_mock.get_requests() == []

    @pytest.mark.parametrize("data", [
        {k: v for k, v in EXCHANGE.items() if k != "code"},
        {k: v for k, v in EXCHANGE.items() if k != "redirect_uri"},
        {"grant_type": "refresh_token"},
    ])
    def test_missing_fields_are_400(self, client, httpx_mock, data):
        resp = client.post("/oauth/token?provider=google", data=data)
        assert resp.status_code == 400
        assert httpx_mock.get_requests() == []

    def test_unsupported_grant(self, client):
        resp = client.post("/oauth/token?provider=google", data={"grant_type": "password"})
        assert resp.status_code == 400
        assert resp.json()["error"] == "unsupported_grant_type"

    def test_provider_error_passes_through(self, client, httpx_mock):
        err = {"error": "invalid_grant", "error_description": "Bad Request"}
        httpx_mock.add_response(url=GOOGLE_TOKEN_URL, method="POST", status_code=400, json=err)
        resp = client.post("/oauth/token?provider=google", data=EXCHANGE)
        assert resp.status_code == 400
        assert resp.json() == err

    def test_provider_5xx_is_502(self, client, httpx_mock):
        httpx_mock.add_response(url=GOOGLE_TOKEN_URL, method="POST", status_code=503, text="down")
        resp = client.post("/oauth/token?provider=google", data=EXCHANGE)
        assert resp.status_code == 502

    def test_provider_unreachable_is_502(self, client, httpx_mock):
        httpx_mock.add_exception(httpx.ConnectError("boom"))
        resp = client.post("/oauth/token?provider=google", data=EXCHANGE)
        assert resp.status_code == 502

    def test_unknown_provider_is_400(self, client):
        assert client.post("/oauth/token?provider=github", data=EXCHANGE).status_code == 400
        assert client.post("/oauth/token", data=EXCHANGE).status_code == 400
        assert client.get("/oauth/token?provider=github").status_code == 400

    def test_unconfigured_provider_is_503(self, client, httpx_mock):
        s = _test_settings().model_copy(update={"microsoft_client_secret": ""})
        with patch("app.main.get_settings", return_value=s):
            post = client.post("/oauth/token?provider=microsoft", data=EXCHANGE)
            get = client.get("/oauth/token?provider=microsoft")
        assert post.status_code == 503
        assert post.json()["error"] == "not configured"
        assert get.status_code == 503
        assert httpx_mock.get_requests() == []

    def test_liveness_probe_when_configured(self, client):
        resp = client.get("/oauth/token?provider=google")
        assert resp.status_code == 200
        assert resp.json() == {"provider": "google", "configured": True}

    def test_rate_limited_per_ip(self, client, httpx_mock):
        httpx_mock.add_response(url=GOOGLE_TOKEN_URL, method="POST", json=TOKEN_JSON, is_reusable=True)
        headers = {"Fly-Client-IP": "203.0.113.9"}
        codes = [
            client.post("/oauth/token?provider=google", data=EXCHANGE, headers=headers).status_code
            for _ in range(6)
        ]
        assert codes == [200] * 5 + [429]
        # Another IP (and household) is unaffected.
        other = client.post(
            "/oauth/token?provider=google", data=EXCHANGE,
            headers={**_jwt_headers("other-home"), "Fly-Client-IP": "203.0.113.10"},
        )
        assert other.status_code == 200

    @pytest.mark.parametrize("headers", [
        {},
        {"X-Household-Id": "test-household-123"},
        {"Authorization": _jwt_headers()["Authorization"]},
        {"Authorization": "Bearer not-a-jwt", "X-Household-Id": "test-household-123"},
        {**_jwt_headers("other-home"), "X-Household-Id": "test-household-123"},
    ])
    def test_household_jwt_required(self, httpx_mock, headers):
        resp = TestClient(app).post("/oauth/token?provider=google", data=EXCHANGE, headers=headers)
        assert resp.status_code == 401
        assert httpx_mock.get_requests() == []

    def test_liveness_probe_needs_no_jwt(self):
        assert TestClient(app).get("/oauth/token?provider=google").status_code == 200

    def test_rate_limited_per_household(self, client, httpx_mock):
        httpx_mock.add_response(url=GOOGLE_TOKEN_URL, method="POST", json=TOKEN_JSON, is_reusable=True)
        codes = [
            client.post(
                "/oauth/token?provider=google", data=EXCHANGE, headers={"Fly-Client-IP": f"203.0.113.{i}"}
            ).status_code
            for i in range(6)
        ]
        assert codes == [200] * 5 + [429]
        # Another household on a fresh IP is unaffected.
        other = client.post(
            "/oauth/token?provider=google", data=EXCHANGE,
            headers={**_jwt_headers("other-home"), "Fly-Client-IP": "198.51.100.1"},
        )
        assert other.status_code == 200

    def test_secrets_never_logged(self, client, httpx_mock, caplog):
        caplog.set_level(logging.DEBUG)
        httpx_mock.add_response(url=GOOGLE_TOKEN_URL, method="POST", json=TOKEN_JSON)
        httpx_mock.add_response(
            url=GOOGLE_TOKEN_URL, method="POST", status_code=400, json={"error": "invalid_grant"}
        )
        client.post("/oauth/token?provider=google", data=EXCHANGE)
        client.post(
            "/oauth/token?provider=google",
            data={"grant_type": "refresh_token", "refresh_token": "1//REFRESH-IN-SECRET"},
        )
        text = caplog.text
        assert "provider=google" in text
        for secret in (
            "google-test-secret-XYZ", "CODE-SECRET", "VERIFIER-SECRET", "REFRESH-IN-SECRET",
            "ACCESS-SECRET", "REFRESH-SECRET", "ID-SECRET",
        ):
            assert secret not in text
